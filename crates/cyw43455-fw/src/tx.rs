//! `corerev 54` TX DMA header (4-byte prefix + 124-byte `D11AcTxh`), TX status decoding,
//! and frames to send.
//!
//! Header layout from stock 7.45.265 `wlc_get_txh_info` (`0x001A_598C`) and frames captured
//! from stock at `wlc_txfifo` (`0x001A_D2F4`).

use crate::dot11::{Header, is_group};
use crate::keys::MIC_LEN;
use crate::rate::Rate;
use crate::scan::Channel;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameTooLong;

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

/// Which modulation the PHY uses for a frame (`phy_tx_control_word0` and `word1`).
fn phy_control(rate: Rate) -> [U16; 2] {
    match rate {
        Rate::Dsss1 => [0x0044, 0x0008],
        _ => [0x0045, 0x0000],
    }
    .map(U16::new)
}

/// PLCP header of a frame of `air_len` bytes. The hardware fills in parity and CRC.
fn plcp(rate: Rate, air_len: u16) -> [u8; D11_PHY_HDR_LEN] {
    match rate.ofdm_signal() {
        None => {
            let [lo, hi] = (air_len * 8).to_le_bytes();
            [0x0A, 0x04, lo, hi, 0, 0]
        }
        Some(signal) => {
            let [a, b, c, _] = (u32::from(air_len) << 5 | u32::from(signal)).to_le_bytes();
            [a, b, c, 0, 0, 0]
        }
    }
}

/// How the hardware calls AES-CCMP.
pub const CIPHER_AES: u8 = 5;
/// Where the hardware keeps the key we share with the access point. The slots before it are for
/// group keys, by their index.
pub const PAIRWISE_KEY_SLOT: u8 = 4;

/// A frame to send. The hardware fills in the sequence number and the check sequence.
#[derive(Clone, Copy, Debug)]
pub struct TxFrame<'a> {
    pub header: Header,
    /// What follows the header, in pieces.
    pub body: &'a [&'a [u8]],
    pub rate: Rate,
    /// Slower rates for when the first one keeps failing, fastest first. The same rate again
    /// does nothing.
    pub fallback: [Rate; 2],
    pub channel: Channel,
    /// Whether the hardware encrypts the body after its CCMP header and adds the check value.
    pub sealed: bool,
}

impl TxFrame<'_> {
    fn header(&self, id: FrameId, air_len: u16) -> D11AcTxh {
        // Only one station can answer.
        let ack = match is_group(self.header.receiver) {
            true => MacTxControlLow::IMMEDIATE_ACK::CLEAR,
            false => MacTxControlLow::IMMEDIATE_ACK::SET,
        };
        let control = MacTxControlLow::IGNORE_PMQ::SET
            + MacTxControlLow::AUTO_SEQUENCE::SET
            + MacTxControlLow::START_MSDU::SET
            + ack;
        let mut header = D11AcTxh {
            pkt_info: D11AcTxhPkt {
                mac_tx_control_low: U16::new(control.value),
                mac_tx_control_high: U16::new(MacTxControlHigh::SINGLE_ATTEMPT_COUNT::SET.value),
                chanspec: U16::new(self.channel.chanspec()),
                iv_offset: size_of::<Header>() as u8,
                frame_len: U16::new(air_len),
                tx_frame_id: U16::new(id.0),
                ..Default::default()
            },
            cache_info: match self.sealed {
                true => D11AcTxhCache {
                    bss_id_enc_alg: CIPHER_AES << 4,
                    key_idx: PAIRWISE_KEY_SLOT,
                    ..Default::default()
                },
                false => Default::default(),
            },
            ..Default::default()
        };
        let [second, third] = self.fallback;
        let mut rates = heapless::Vec::<Rate, 3>::new();
        for rate in [self.rate, second, third] {
            if rates.last().is_none_or(|&last| rate < last) {
                // At most three.
                let _ = rates.push(rate);
            }
        }
        for (info, &rate) in header.rate_info.iter_mut().zip(&rates) {
            /// The hardware looks no further.
            const LAST_RATE: u16 = 0x0020;
            let [phy_tx_control_word0, phy_tx_control_word1] = phy_control(rate);
            *info = D11AcTxhRate {
                phy_tx_control_word0,
                phy_tx_control_word1,
                plcp: plcp(rate, air_len),
                fbw_info: U16::new(0x0003),
                tx_rate: U16::new(rate.units_of_500_kbps()),
                rts_cts_control: U16::new(match Some(&rate) == rates.last() {
                    true => LAST_RATE,
                    false => 0,
                }),
                ..Default::default()
            };
        }
        header
    }

    /// Writes prefix, TX header and frame into `out` and returns the DMA length.
    pub fn write_to(&self, id: FrameId, out: &mut [u8]) -> Result<usize, FrameTooLong> {
        let body_len: usize = self.body.iter().map(|part| part.len()).sum();
        let frame_len = size_of::<Header>() + body_len;
        let mut header = self.header;
        if !is_group(header.receiver) {
            header.duration = U16::new(self.rate.ack_duration_us());
        }
        let total = D11AC_FULL_TXH_LEN + frame_len;
        let mut rest = out.get_mut(..total).ok_or(FrameTooLong)?;
        let mic_len = if self.sealed { MIC_LEN } else { 0 };
        let tx_header = self.header(id, (frame_len + mic_len + FCS_LEN) as u16);
        for part in [
            &D11AC_TX_PREFIX[..],
            tx_header.as_bytes(),
            header.as_bytes(),
        ]
        .iter()
        .chain(self.body)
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
    use crate::dot11::{BROADCAST, Kind, MacAddr};

    /// Start of what stock 7.45.265 handed to the TX FIFO for a broadcast probe request of 108
    /// bytes at 1 Mbps and an authentication request of 45 bytes at 6 Mbps, both on channel 1.
    /// The rest of the header is zero.
    #[rustfmt::skip]
    const STOCK_FRAMES: [(Kind, MacAddr, Rate, u16, u16, [u8; 44]); 2] = [
        (Kind::ProbeRequest, BROADCAST, Rate::Dsss1, 0, 108, [
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4A, 0x02, 0x00, 0x01, 0x10,
            0x18, 0x00, 0x6C, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x44, 0x00, 0x08, 0x00, 0x00, 0x00, 0x0A, 0x04, 0x60, 0x03, 0x00, 0x00,
            0x03, 0x00, 0x02, 0x00, 0x20, 0x00, 0x00, 0x00,
        ]),
        (Kind::Authentication, [2, 0, 0, 0, 0, 1], Rate::Ofdm6, 0x30, 45, [
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x4A, 0x02, 0x00, 0x01, 0x10,
            0x18, 0x00, 0x2D, 0x00, 0x03, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0xAB, 0x05, 0x00, 0x00, 0x00, 0x00,
            0x03, 0x00, 0x0C, 0x00, 0x20, 0x00, 0x00, 0x00,
        ]),
    ];

    #[test]
    fn header_matches_stock_capture() {
        for (kind, receiver, rate, sequence, air_len, stock) in STOCK_FRAMES {
            let body = [0; 128];
            let frame = TxFrame {
                header: Header::management(kind, [2; 6], receiver),
                body: &[&body[..usize::from(air_len) - size_of::<Header>() - FCS_LEN]],
                rate,
                fallback: [rate; 2],
                channel: Channel::new(1).unwrap(),
                sealed: false,
            };
            let mut out = [0; 512];
            let len = frame.write_to(FrameId::new(TxFifo::Voice, sequence), &mut out);
            assert_eq!(len, Ok(D11AC_FULL_TXH_LEN + usize::from(air_len) - FCS_LEN));
            assert_eq!(out[..stock.len()], stock);
            assert!(out[stock.len()..D11AC_FULL_TXH_LEN].iter().all(|&b| b == 0));
        }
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
