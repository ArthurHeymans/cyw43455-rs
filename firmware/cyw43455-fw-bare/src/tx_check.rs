//! On-air TX check: sends probe requests and counts what other stations answer.
//!
//! A probe response addressed to us can only exist if a frame really left the antenna. The
//! ACK count comes from the MAC's own TX status.

use crate::d11::{D11Core, RxEnabled, Suspended, delay_us};
use crate::d11_queue::{MAC_HDR_OFFSET, RxQueue, TxQueue};
use crate::dma64::RING_LEN;
use crate::phy::{self, HeardAp, PhyError};
use crate::report;
use cyw43455_fw::d11_report::{TX_REPORT_ADDR, TX_REPORT_MAGIC, TxReport};
use cyw43455_fw::scan::Channel;
use cyw43455_fw::tx::{AckPolicy, BROADCAST, MacAddr, ProbeRequest, TxOutcome};
use zerocopy::little_endian::U32;

/// Locally administered address used for the check.
const STATION: MacAddr = [0x02, 0x43, 0x45, 0x55, 0x00, 0x01];
const CHANNEL: u8 = 1;
const CHANSPEC: u16 = Channel::new(CHANNEL).unwrap().chanspec();
const LISTEN_MS: u32 = 500;

/// Whether `buf` is an intact probe response from `ap` to us.
fn is_probe_response(buf: &[u8], ap: MacAddr) -> bool {
    const PROBE_RESPONSE: u8 = 0x50;
    const RX_STATUS_1: usize = 16;
    const FCS_ERROR: u8 = 1;
    let Some(header) = buf.get(MAC_HDR_OFFSET..MAC_HDR_OFFSET + 24) else {
        return false;
    };
    buf[RX_STATUS_1] & FCS_ERROR == 0
        && header[0] == PROBE_RESPONSE
        && header[4..10] == STATION
        && header[16..22] == ap
}

pub fn run_and_report(core: D11Core<Suspended>, rx: RxQueue, ap: Option<HeardAp>) {
    let mut report = TxReport::default();
    match run(core, rx, ap, &mut report) {
        Ok(()) => report.state = U32::new(1),
        Err(e) => {
            report.state = U32::new(0xE300);
            report.err_code = U32::new(e as u32);
        }
    }
    unsafe { report::publish(TX_REPORT_ADDR, &report, TX_REPORT_MAGIC) };
}

fn run(
    mut core: D11Core<Suspended>,
    mut rx: RxQueue,
    ap: Option<HeardAp>,
    report: &mut TxReport,
) -> Result<(), PhyError> {
    let ap = ap
        .filter(|ap| ap.channel == CHANNEL)
        .ok_or(PhyError::NoAccessPoint)?;
    report.peer = ap.bssid;

    phy::set_channel_1(&mut core.phy())?;
    core.write_shm16_checked(phy::SHM_CURRENT_CHANNEL, CHANSPEC);
    core.set_station_address(STATION);

    let mut tx = unsafe { TxQueue::start() }.map_err(|_| PhyError::DmaError)?;
    let mut mac = core.enable_rx();

    let checked = exchange(&mut mac, &mut rx, &mut tx, ap.bssid, report);
    report.macintstatus = U32::new(mac.macintstatus());
    // Turn the MAC off even if the check failed.
    mac.disable_rx().map_err(|_| PhyError::MacSuspendTimeout)?;
    checked
}

fn exchange(
    mac: &mut D11Core<RxEnabled>,
    rx: &mut RxQueue,
    tx: &mut TxQueue,
    ap: MacAddr,
    report: &mut TxReport,
) -> Result<(), PhyError> {
    let send = |tx: &mut TxQueue, sequence, destination, ack| {
        tx.send(&ProbeRequest {
            destination,
            source: STATION,
            ssid: &[],
            chanspec: CHANSPEC,
            sequence,
            ack,
        })
        .map_err(|_| PhyError::TxQueue)
    };
    send(tx, 1, BROADCAST, AckPolicy::None)?;
    report.queued += 1;
    let mut unacked = [None; 4];
    for (sequence, slot) in (2..).zip(&mut unacked) {
        *slot = Some(send(tx, sequence, ap, AckPolicy::Immediate)?);
        report.queued += 1;
        report.ack_requested += 1;
    }

    for _ in 0..LISTEN_MS {
        delay_us(1000);
        // More completions than the ring has slots means the FIFO reads garbage.
        for _ in 0..RING_LEN {
            let Some(status) = mac.take_tx_status().map_err(|_| PhyError::TxStatus)? else {
                break;
            };
            report.completed += 1;
            report.attempts += u32::from(status.attempts);
            let slot = unacked.iter_mut().find(|id| **id == Some(status.frame_id));
            if let (TxOutcome::Acked, Some(slot)) = (status.outcome, slot) {
                *slot = None;
                report.acked += 1;
            }
        }
        rx.drain(|buf| report.probe_responses += u32::from(is_probe_response(buf, ap)));
    }
    Ok(())
}
