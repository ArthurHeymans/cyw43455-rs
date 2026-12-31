//! On-air TX check: sends probe requests and counts what other stations answer.
//!
//! A probe response addressed to us can only exist if a frame really left the antenna. The
//! ACK count comes from the MAC's own TX status.

use crate::d11::{D11Core, RxEnabled, Suspended, Voice, delay_us};
use crate::d11_queue::{RawFrame, RxQueue, TxQueue};
use crate::dma64::RingMemory;
use crate::phy::{self, HeardAp, PhyError};
use crate::report;
use cyw43455_fw::d11_report::{TX_REPORT_ADDR, TX_REPORT_MAGIC, TxReport};
use cyw43455_fw::dot11::{self, BROADCAST, Header, Kind, MacAddr};
use cyw43455_fw::rate::Rate;
use cyw43455_fw::spectrum::Spectrum;
use cyw43455_fw::tx::{TxFrame, TxOutcome};
use zerocopy::little_endian::U32;

/// Locally administered address used for the check.
const STATION: MacAddr = [0x02, 0x43, 0x45, 0x55, 0x00, 0x01];
const LISTEN_MS: u32 = 500;
const TX_LEN: usize = 16;
type VoiceQueue = TxQueue<Voice, TX_LEN>;

#[unsafe(link_section = ".buffers")]
static TX_MEMORY: RingMemory<TX_LEN> = RingMemory::new();

/// Whether `raw` is an intact probe response from `ap` to us.
fn is_probe_response(raw: RawFrame, ap: MacAddr) -> bool {
    raw.intact()
        .and_then(|received| dot11::split(received.frame))
        .is_some_and(|(header, _)| {
            header.kind == Kind::ProbeResponse as u8
                && header.receiver == STATION
                && header.transmitter == ap
        })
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
    let ap = ap.ok_or(PhyError::NoAccessPoint)?;
    report.peer = ap.bssid;

    let spectrum = Spectrum::narrow(ap.channel);
    phy::tune(&mut core, spectrum)?;
    core.set_station_address(STATION);

    let mut tx = unsafe { TxQueue::start(&TX_MEMORY) }.map_err(|_| PhyError::DmaError)?;
    let mut mac = core.enable_rx();

    let checked = exchange(&mut mac, &mut rx, &mut tx, ap, report);
    report.macintstatus = U32::new(mac.macintstatus());
    // Turn the MAC off even if the check failed.
    mac.disable_rx().map_err(|_| PhyError::MacSuspendTimeout)?;
    checked
}

fn exchange(
    mac: &mut D11Core<RxEnabled>,
    rx: &mut RxQueue,
    tx: &mut VoiceQueue,
    ap: HeardAp,
    report: &mut TxReport,
) -> Result<(), PhyError> {
    /// Any network, then the 802.11b rates and the 802.11g rates.
    const ELEMENTS: &[u8] = &[
        0, 0, 1, 8, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24, 50, 4, 0x30, 0x48, 0x60, 0x6C,
    ];
    let send = |tx: &mut VoiceQueue, destination, rate, is_counted| {
        tx.send(
            &TxFrame {
                header: Header::management(Kind::ProbeRequest, STATION, destination),
                fourth: None,
                body: &[ELEMENTS],
                rates: [rate; 3],
                spectrum: Spectrum::narrow(ap.channel),
                sealed: false,
                qos: None,
            },
            is_counted,
        )
        .map_err(|_| PhyError::TxQueue)
    };
    send(tx, BROADCAST, Rate::Dsss1, false)?;
    report.queued += 1;
    let mut unacked = [Rate::Dsss1, Rate::Ofdm6, Rate::Ofdm24, Rate::Ofdm54].map(Some);
    for rate in unacked.into_iter().flatten() {
        send(tx, ap.bssid, rate, true)?;
        report.queued += 1;
        report.ack_requested += 1;
    }

    for _ in 0..LISTEN_MS {
        delay_us(1000);
        // More completions than the ring has slots means the FIFO reads garbage.
        for _ in 0..TX_LEN {
            let Some(status) = mac.take_tx_status().map_err(|_| PhyError::TxStatus)? else {
                break;
            };
            report.completed += 1;
            let series = tx.complete(&status);
            let series = series.and_then(|frame| frame.series);
            let rate = series.map(|[rate, ..]| rate);
            let tries = status.attempts(series.unwrap_or([Rate::Dsss1; 3]));
            report.attempts += u32::from(tries[0].made);
            let slot = unacked
                .iter_mut()
                .find(|slot| slot.is_some() && **slot == rate);
            if let (TxOutcome::Acked, Some(slot)) = (status.outcome, slot) {
                *slot = None;
                report.acked += 1;
            }
        }
        rx.drain(|buf| report.probe_responses += u32::from(is_probe_response(buf, ap.bssid)));
    }
    Ok(())
}
