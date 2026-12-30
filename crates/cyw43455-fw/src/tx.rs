//! `corerev 54` TX DMA header (4-byte prefix + 124-byte `D11AcTxh`), TX status decoding,
//! and the probe request used to verify transmission.
//!
//! Header layout from stock 7.45.265 `wlc_get_txh_info` (`0x001A_598C`) and a probe request
//! captured from stock at `wlc_txfifo` (`0x001A_D2F4`).

use core::num::NonZeroU8;
use cyw43455_regs::tx::{
    MacTxControlHigh, MacTxControlLow, TxFrameId, TxStatusWord0, TxStatusWord2,
};
use tock_registers::LocalRegisterCopy;
use zerocopy::little_endian::U16;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

pub const D11AC_TX_PREFIX_LEN: usize = 4;
pub const D11AC_TXH_LEN: usize = 0x7C;
pub const D11AC_FULL_TXH_LEN: usize = D11AC_TX_PREFIX_LEN + D11AC_TXH_LEN;
pub const D11AC_TXH_NUM_RATES: usize = 4;
pub const D11_PHY_HDR_LEN: usize = 6;
pub const FCS_LEN: usize = 4;

/// `corerev 54` 4-byte TX descriptor prefix observed in live stock 7.45.265 (`02 00 00 00`).
pub const D11AC_TX_PREFIX: [u8; D11AC_TX_PREFIX_LEN] = [0x02, 0x00, 0x00, 0x00];

/// Per-packet info (`20` bytes, offset `0x00..0x14` inside `D11AcTxh`).
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct D11AcTxhPkt {
    pub tso_info: U16,
    pub mac_tx_control_low: U16,
    pub mac_tx_control_high: U16,
    pub chanspec: U16,
    pub iv_offset: u8,
    pub pkt_cache_len: u8,
    pub frame_len: U16,
    pub tx_frame_id: U16,
    pub seq: U16,
    pub tstamp: U16,
    pub tx_status: U16,
}

/// Per-rate info (`20` bytes, 4 entries at offset `0x14..0x64` inside `D11AcTxh`).
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct D11AcTxhRate {
    pub phy_tx_control_word0: U16,
    pub phy_tx_control_word1: U16,
    pub phy_tx_control_word2: U16,
    pub plcp: [u8; D11_PHY_HDR_LEN],
    pub fbw_info: U16,
    pub tx_rate: U16,
    pub rts_cts_control: U16,
    pub bfm0: U16,
}

/// Per-cache info (`24` bytes, offset `0x64..0x7C` inside `D11AcTxh`).
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct D11AcTxhCache {
    pub bss_id_enc_alg: u8,
    pub key_idx: u8,
    pub prime_mpdu_max: u8,
    pub fallback_mpdu_max: u8,
    pub ampdu_dur: U16,
    pub ba_win: u8,
    pub max_agg_len: u8,
    pub tkip_ph1_key: [u8; 10],
    pub tsc_pn: [u8; 6],
}

/// Full 124-byte (`0x7C`) 802.11ac D11 TX DMA header.
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct D11AcTxh {
    pub pkt_info: D11AcTxhPkt,
    pub rate_info: [D11AcTxhRate; D11AC_TXH_NUM_RATES],
    pub cache_info: D11AcTxhCache,
}

const _: () = {
    assert!(core::mem::size_of::<D11AcTxhPkt>() == 20);
    assert!(core::mem::size_of::<D11AcTxhRate>() == 20);
    assert!(core::mem::size_of::<D11AcTxhCache>() == 24);
    assert!(core::mem::size_of::<D11AcTxh>() == D11AC_TXH_LEN);
};

pub type MacAddr = [u8; 6];
pub const BROADCAST: MacAddr = [0xFF; 6];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxBuildError {
    BufferTooSmall,
    SsidTooLong,
}

/// The four EDCA transmit queues.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum TxFifo {
    Background = 0,
    BestEffort = 1,
    Video = 2,
    /// Stock also uses this one for management frames.
    Voice = 3,
}

/// Identifies a frame in its TX status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameId(u16);

impl FrameId {
    /// The ID holds the low 10 bits of `sequence`.
    pub fn new(fifo: TxFifo, sequence: u16) -> Self {
        Self((TxFrameId::QUEUE.val(fifo as u16) + TxFrameId::SEQUENCE.val(sequence)).value)
    }
}

/// Whether the MAC waits for an ACK and retries, or sends once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckPolicy {
    None,
    Immediate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxOutcome {
    Acked,
    /// Sent, but no ACK came. Always the case for frames that do not ask for one.
    NotAcked,
    /// The MAC dropped the frame without sending it, for this reason.
    Suppressed(NonZeroU8),
}

/// Completion of one frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxStatus {
    pub frame_id: FrameId,
    pub outcome: TxOutcome,
    pub attempts: u16,
}

impl TxStatus {
    /// Decodes the first of the two 4-word packages the TX status FIFO holds per frame.
    pub fn from_package(words: [u32; 4]) -> Self {
        let w0 = LocalRegisterCopy::<u32, TxStatusWord0::Register>::new(words[0]);
        let w2 = LocalRegisterCopy::<u32, TxStatusWord2::Register>::new(words[2]);
        let reason = NonZeroU8::new(w0.read(TxStatusWord0::SUPPRESS_REASON) as u8);
        Self {
            frame_id: FrameId(w0.read(TxStatusWord0::FRAME_ID) as u16),
            outcome: match reason {
                Some(reason) => TxOutcome::Suppressed(reason),
                None if w0.is_set(TxStatusWord0::ACK_RECEIVED) => TxOutcome::Acked,
                None => TxOutcome::NotAcked,
            },
            attempts: w2.read(TxStatusWord2::ATTEMPTS) as u16,
        }
    }
}

/// PLCP header of a 1 Mbps DSSS frame. Hardware fills in the CRC (last two bytes).
fn dsss_1mbps_plcp(air_len: u16) -> [u8; D11_PHY_HDR_LEN] {
    let [lo, hi] = (air_len * 8).to_le_bytes();
    [0x0A, 0x04, lo, hi, 0, 0]
}

/// TX header for an unencrypted management frame at 1 Mbps. `air_len` includes the FCS.
fn mgmt_tx_header(
    air_len: u16,
    chanspec: u16,
    frame_id: FrameId,
    sequence: u16,
    ack: AckPolicy,
) -> D11AcTxh {
    let control = MacTxControlLow::IGNORE_PMQ::SET
        + MacTxControlLow::AUTO_SEQUENCE::SET
        + MacTxControlLow::START_MSDU::SET
        + match ack {
            AckPolicy::None => MacTxControlLow::IMMEDIATE_ACK::CLEAR,
            AckPolicy::Immediate => MacTxControlLow::IMMEDIATE_ACK::SET,
        };
    let mut header = D11AcTxh {
        pkt_info: D11AcTxhPkt {
            mac_tx_control_low: U16::new(control.value),
            mac_tx_control_high: U16::new(MacTxControlHigh::SINGLE_ATTEMPT_COUNT::SET.value),
            chanspec: U16::new(chanspec),
            iv_offset: 24,
            frame_len: U16::new(air_len),
            tx_frame_id: U16::new(frame_id.0),
            seq: U16::new(sequence << 4),
            ..Default::default()
        },
        ..Default::default()
    };
    header.rate_info[0] = D11AcTxhRate {
        phy_tx_control_word0: U16::new(0x0044),
        phy_tx_control_word1: U16::new(0x0008),
        plcp: dsss_1mbps_plcp(air_len),
        fbw_info: U16::new(0x0003),
        tx_rate: U16::new(2), // 500 kbps units
        rts_cts_control: U16::new(0x0020),
        ..Default::default()
    };
    header
}

/// A wildcard or directed 802.11 probe request.
#[derive(Clone, Copy, Debug)]
pub struct ProbeRequest<'a> {
    pub destination: MacAddr,
    pub source: MacAddr,
    pub ssid: &'a [u8],
    pub chanspec: u16,
    pub sequence: u16,
    pub ack: AckPolicy,
}

impl ProbeRequest<'_> {
    /// Writes prefix, TX header and frame for `fifo` into `out` and returns the DMA length.
    pub fn write_to(&self, fifo: TxFifo, out: &mut [u8]) -> Result<usize, TxBuildError> {
        const RATES: &[u8] = &[1, 8, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24];
        const EXTENDED_RATES: &[u8] = &[50, 4, 0x30, 0x48, 0x60, 0x6C];
        const PROBE_REQUEST: [u8; 2] = [0x40, 0x00];

        let ssid_len = u8::try_from(self.ssid.len())
            .ok()
            .filter(|&len| len <= 32)
            .ok_or(TxBuildError::SsidTooLong)?;
        let sequence = (self.sequence << 4).to_le_bytes();
        let frame: [&[u8]; 10] = [
            &PROBE_REQUEST,
            &[0; 2], // duration
            &self.destination,
            &self.source,
            &self.destination, // BSSID
            &sequence,
            &[0, ssid_len],
            self.ssid,
            RATES,
            EXTENDED_RATES,
        ];
        let frame_len: usize = frame.iter().map(|part| part.len()).sum();
        let header = mgmt_tx_header(
            (frame_len + FCS_LEN) as u16,
            self.chanspec,
            FrameId::new(fifo, self.sequence),
            self.sequence,
            self.ack,
        );

        let total = D11AC_FULL_TXH_LEN + frame_len;
        let mut rest = out.get_mut(..total).ok_or(TxBuildError::BufferTooSmall)?;
        for part in [&D11AC_TX_PREFIX[..], header.as_bytes()]
            .into_iter()
            .chain(frame)
        {
            let (dst, tail) = rest.split_at_mut(part.len());
            dst.copy_from_slice(part);
            rest = tail;
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// First 0x30 bytes stock 7.45.265 handed to the TX FIFO for a probe request on
    /// channel 1 (108 bytes on air). The rest of its header is zero.
    const STOCK_PROBE_REQUEST: [u8; 0x30] = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4A, 0x02, 0x00, 0x01, 0x10, 0x18, 0x00, 0x6C,
        0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x44, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x0A, 0x04, 0x60, 0x03, 0x00, 0x00, 0x03, 0x00, 0x02, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];

    #[test]
    fn header_matches_stock_capture() {
        let header = mgmt_tx_header(
            0x6C,
            0x1001,
            FrameId::new(TxFifo::Voice, 0),
            0,
            AckPolicy::None,
        );
        let (captured, zeros) = header.as_bytes().split_at(0x30 - D11AC_TX_PREFIX_LEN);
        assert_eq!(D11AC_TX_PREFIX, STOCK_PROBE_REQUEST[..D11AC_TX_PREFIX_LEN]);
        assert_eq!(captured, &STOCK_PROBE_REQUEST[D11AC_TX_PREFIX_LEN..]);
        assert!(zeros.iter().all(|&b| b == 0));
    }

    /// Status words read on a Pi 5: a broadcast, a unicast frame the AP acknowledged, and
    /// a unicast frame nobody answered.
    #[test]
    fn decodes_captured_tx_status() {
        let status = |sequence, outcome, attempts| TxStatus {
            frame_id: FrameId::new(TxFifo::Background, sequence),
            outcome,
            attempts,
        };
        for (words, expected) in [
            ([0x0020_0103, 1, 1, 0], status(1, TxOutcome::NotAcked, 1)),
            (
                [0x0040_8103, 2, 0x0001_0001, 0],
                status(2, TxOutcome::Acked, 1),
            ),
            ([0x0040_0103, 2, 7, 0], status(2, TxOutcome::NotAcked, 7)),
        ] {
            assert_eq!(TxStatus::from_package(words), expected);
        }
    }
}
