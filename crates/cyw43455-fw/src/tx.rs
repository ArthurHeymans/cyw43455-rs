//! `corerev 54` TX DMA header (4-byte prefix + 124-byte `D11AcTxh`), TX status decoding,
//! and frames to send.
//!
//! Header layout from stock 7.45.265 `wlc_get_txh_info` (`0x001A_598C`) and frames captured
//! from stock at `wlc_txfifo` (`0x001A_D2F4`).

use crate::aggregation::WINDOW;
use crate::dot11::{Header, Kind, MacAddr, is_group};
use crate::keys::MIC_LEN;
use crate::rate::{Attempts, Coding, Rate, Series};
use crate::spectrum::Spectrum;
use core::num::NonZeroU8;
use cyw43455_regs::tx::{MacTxControlHigh, MacTxControlLow, TxFrameId, TxStatusWord0};
use heapless::Vec;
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

    pub fn is_on(self, fifo: TxFifo) -> bool {
        LocalRegisterCopy::<u16, TxFrameId::Register>::new(self.0).read(TxFrameId::QUEUE)
            == fifo as u16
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

/// Completion of one frame, or of an aggregate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxStatus {
    /// The first frame.
    pub frame_id: FrameId,
    /// How many frames are done, in the order they were queued.
    pub frames: usize,
    pub outcome: TxOutcome,
    /// Attempts and successes, or only attempts for a frame with a single rate.
    counts: [u8; 8],
}

impl TxStatus {
    /// Decodes the first of the two 4-word packages the TX status FIFO holds per frame.
    pub fn from_package(words: [u32; 4]) -> Self {
        let w0 = LocalRegisterCopy::<u32, TxStatusWord0::Register>::new(words[0]);
        let [a, b, c, d] = words[2].to_le_bytes();
        let [e, f, g, h] = words[3].to_le_bytes();
        let reason = NonZeroU8::new(w0.read(TxStatusWord0::SUPPRESS_REASON) as u8);
        Self {
            frame_id: FrameId(w0.read(TxStatusWord0::FRAME_ID) as u16),
            frames: (w0.read(TxStatusWord0::FRAMES) as usize).max(1),
            outcome: match reason {
                Some(reason) => TxOutcome::Suppressed(reason),
                None if w0.is_set(TxStatusWord0::ACK_RECEIVED) => TxOutcome::Acked,
                None => TxOutcome::NotAcked,
            },
            counts: [a, b, c, d, e, f, g, h],
        }
    }

    /// How the frame went, which was sent with `series`.
    pub fn attempts(&self, series: Series) -> [Attempts; 3] {
        let mut out = [Attempts::default(); 3];
        let mut counts = self.counts.as_chunks::<2>().0.iter();
        let mut used = 0;
        for (n, &rate) in series.iter().enumerate() {
            if n > 0 && rate == series[n - 1] {
                continue;
            }
            if let Some(&[made, succeeded]) = counts.next() {
                out[n] = Attempts { made, succeeded };
                used += 1;
            }
        }
        // The hardware only counts the successes of aggregates and of frames with several rates.
        if used == 1 {
            let acked = u8::from(self.outcome == TxOutcome::Acked);
            out[0].succeeded = out[0].succeeded.max(acked);
        }
        out
    }
}

/// Which modulation the PHY uses for a frame (`phy_tx_control_word0` to `word2`), and in a wide
/// block also which part of it.
fn phy_control(rate: Rate, spectrum: Spectrum) -> [U16; 3] {
    const WHOLE_80_MHZ: u16 = 0x8000;
    let primary = u16::from(spectrum.position());
    match rate {
        Rate::Dsss1 => [0x0044, 0x0008, 0],
        Rate::Ht(mcs, _) => [0x0046, primary, u16::from(mcs.number())],
        Rate::Vht80(mcs, _) => {
            // In half dB, from stock. That is enough because the distortion of the amplifier is
            // corrected (see `predistortion`).
            let less_power = if mcs.number() == 9 { 2 } else { 0 };
            [
                WHOLE_80_MHZ | 0x0047,
                less_power << 3,
                u16::from(mcs.number()),
            ]
        }
        _ => [0x0045, primary, 0],
    }
    .map(U16::new)
}

/// PLCP header of a frame of `air_len` bytes. The hardware fills in parity and CRC, and the
/// length of an aggregate.
fn plcp(rate: Rate, air_len: u16) -> [u8; D11_PHY_HDR_LEN] {
    let [lo, hi] = air_len.to_le_bytes();
    if let Rate::Ht(mcs, coding) = rate {
        /// Smoothing recommended, not a sounding frame, a reserved bit that is one, and short
        /// guard intervals.
        const HT_FLAGS: u8 = 1 << 0 | 1 << 1 | 1 << 2 | 1 << 7;
        const LDPC: u8 = 1 << 6;
        let flags = match coding {
            Coding::Convolutional => HT_FLAGS,
            Coding::Ldpc => HT_FLAGS | LDPC,
        };
        return [mcs.number(), lo, hi, flags, 0, 0];
    }
    if let Rate::Vht80(mcs, coding) = rate {
        /// 80 MHz, one stream, no group. The hardware adds the length.
        const SIGNAL_A1: u32 = 0x80_0006;
        /// Short guard intervals, and a reserved bit that is one.
        const SIGNAL_A2: u32 = 1 << 0 | 1 << 9;
        const LDPC: u32 = 1 << 2;
        let coding = match coding {
            Coding::Convolutional => 0,
            Coding::Ldpc => LDPC,
        };
        let [a, b, c, _] = SIGNAL_A1.to_le_bytes();
        let [d, e, f, _] = (SIGNAL_A2 | coding | u32::from(mcs.number()) << 4).to_le_bytes();
        return [a, b, c, d, e, f];
    }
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
    pub fourth: Option<MacAddr>,
    /// What follows the header, in pieces.
    pub body: &'a [&'a [u8]],
    pub rates: Series,
    pub spectrum: Spectrum,
    /// Whether the hardware encrypts the body after its CCMP header and adds the check value.
    pub sealed: bool,
    /// For QoS data. Without it, the hardware numbers the frame.
    pub qos: Option<Qos>,
}

/// What QoS data frames have in addition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Qos {
    pub stream: u8,
    pub sequence: u16,
    /// Whether the hardware may send it together with others. Needs an agreement with the
    /// receiver.
    pub aggregate: bool,
}

impl Qos {
    /// The field behind the header. The rest of it is about power saving and rare policies.
    const fn control(self) -> [u8; 2] {
        [self.stream, 0]
    }
}

impl<'a> TxFrame<'a> {
    /// An unsealed, non-QoS frame sent at a single rate with three addresses.
    pub const fn plain(
        header: Header,
        body: &'a [&'a [u8]],
        rate: Rate,
        spectrum: Spectrum,
    ) -> Self {
        Self {
            header,
            fourth: None,
            body,
            rates: [rate; 3],
            spectrum,
            sealed: false,
            qos: None,
        }
    }

    /// The rates in the order the hardware tries them.
    fn distinct_rates(&self) -> Vec<Rate, 3> {
        let mut rates = Vec::new();
        for rate in self.rates {
            if rates.last() != Some(&rate) {
                // At most three.
                let _ = rates.push(rate);
            }
        }
        rates
    }

    fn header_len(&self) -> usize {
        let fourth_len = self.fourth.map_or(0, |address| address.len());
        size_of::<Header>() + fourth_len + if self.qos.is_some() { 2 } else { 0 }
    }

    fn header(&self, id: FrameId, air_len: u16) -> D11AcTxh {
        let rates = self.distinct_rates();
        // Only one station can answer.
        let ack = match is_group(self.header.receiver) {
            true => MacTxControlLow::IMMEDIATE_ACK::CLEAR,
            false => MacTxControlLow::IMMEDIATE_ACK::SET,
        };
        let attempt_count = match rates.len() {
            1 => MacTxControlHigh::SINGLE_ATTEMPT_COUNT::SET,
            _ => MacTxControlHigh::SINGLE_ATTEMPT_COUNT::CLEAR,
        };
        let kind = match self.qos {
            None => MacTxControlLow::AUTO_SEQUENCE::SET,
            Some(_) => MacTxControlLow::QOS_DATA::SET,
        };
        let aggregate = self.qos.is_some_and(|qos| qos.aggregate);
        let aggregation = match aggregate {
            true => MacTxControlLow::AGGREGATE::SET + MacTxControlLow::AGGREGATE_FALLBACK::SET,
            false => MacTxControlLow::AGGREGATE::CLEAR,
        };
        let control = MacTxControlLow::IGNORE_PMQ::SET
            + MacTxControlLow::START_MSDU::SET
            + kind
            + aggregation
            + ack;
        let mut cache_info = D11AcTxhCache::default();
        if self.sealed {
            cache_info.bss_id_enc_alg = CIPHER_AES << 4;
            cache_info.key_idx = PAIRWISE_KEY_SLOT;
        }
        if aggregate {
            /// Frames in one aggregate, at the first rate and after that.
            const FRAMES_MAX: u8 = 32;
            /// The longest time on the air, in microseconds.
            const DURATION_MAX_US: u16 = 5413;
            cache_info.prime_mpdu_max = FRAMES_MAX;
            cache_info.fallback_mpdu_max = FRAMES_MAX;
            cache_info.ampdu_dur = U16::new(DURATION_MAX_US);
            cache_info.ba_win = WINDOW as u8 - 1;
            cache_info.max_agg_len = match self.rates[0] {
                Rate::Vht80(..) => 20,
                _ => 16,
            };
        }
        let mut header = D11AcTxh {
            pkt_info: D11AcTxhPkt {
                mac_tx_control_low: U16::new(control.value),
                mac_tx_control_high: U16::new(match aggregate {
                    true => 0,
                    false => attempt_count.value,
                }),
                chanspec: U16::new(self.spectrum.chanspec()),
                iv_offset: self.header_len() as u8,
                frame_len: U16::new(air_len),
                tx_frame_id: U16::new(id.0),
                seq: U16::new(self.qos.map_or(0, |qos| qos.sequence << 4)),
                ..Default::default()
            },
            cache_info,
            ..Default::default()
        };
        for (i, (info, &rate)) in header.rate_info.iter_mut().zip(&rates).enumerate() {
            /// The hardware looks no further.
            const LAST_RATE: u16 = 0x0020;
            /// Announce aggregates with RTS and CTS at 24 Mbps, the last try at 12 Mbps.
            const RTS_24_MBPS: u16 = 0x0905;
            const RTS_12_MBPS: u16 = 0x0A05;
            let is_last = i + 1 == rates.len();
            let protection = match (aggregate, is_last) {
                (false, _) => 0,
                (true, false) => RTS_24_MBPS,
                (true, true) => RTS_12_MBPS,
            };
            let [
                phy_tx_control_word0,
                phy_tx_control_word1,
                phy_tx_control_word2,
            ] = phy_control(rate, self.spectrum);
            *info = D11AcTxhRate {
                phy_tx_control_word0,
                phy_tx_control_word1,
                phy_tx_control_word2,
                plcp: plcp(rate, air_len),
                fbw_info: U16::new(0x0003),
                tx_rate: U16::new(rate.units_of_500_kbps()),
                rts_cts_control: U16::new(protection | if is_last { LAST_RATE } else { 0 }),
                ..Default::default()
            };
        }
        header
    }

    /// How many bytes to leave free in a buffer at a multiple of 4, so that copying the payload
    /// moves whole words.
    pub fn lead(&self) -> usize {
        let Some((payload, start)) = self.body.split_last() else {
            return 0;
        };
        let start: usize = start.iter().map(|part| part.len()).sum();
        let offset = D11AC_FULL_TXH_LEN + self.header_len() + start;
        (payload.as_ptr() as usize).wrapping_sub(offset) % 4
    }

    /// Writes prefix, TX header and frame into `out` and returns the DMA length.
    pub fn write_to(&self, id: FrameId, out: &mut [u8]) -> Result<usize, FrameTooLong> {
        let body_len: usize = self.body.iter().map(|part| part.len()).sum();
        let frame_len = self.header_len() + body_len;
        let mut header = self.header;
        let qos = self.qos.map(Qos::control);
        if let Some(qos) = self.qos {
            header.kind = Kind::QosData as u8;
            header.sequence = U16::new(qos.sequence << 4);
        }
        if !is_group(header.receiver) {
            header.duration = U16::new(self.rates[0].ack_duration_us());
        }
        let total = D11AC_FULL_TXH_LEN + frame_len;
        let mut rest = out.get_mut(..total).ok_or(FrameTooLong)?;
        let mic_len = if self.sealed { MIC_LEN } else { 0 };
        let tx_header = self.header(id, (frame_len + mic_len + FCS_LEN) as u16);
        for part in [
            &D11AC_TX_PREFIX[..],
            tx_header.as_bytes(),
            header.as_bytes(),
            self.fourth.as_ref().map_or(&[], |address| &address[..]),
            qos.as_ref().map_or(&[], |qos| &qos[..]),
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
    use crate::dot11::{BROADCAST, MacAddr, flags};
    use crate::rate::{HtScheme, VhtScheme};
    use crate::scan::Channel;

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
                fourth: None,
                body: &[&body[..usize::from(air_len) - size_of::<Header>() - FCS_LEN]],
                rates: [rate; 3],
                spectrum: Spectrum::narrow(Channel::FIRST),
                sealed: false,
                qos: None,
            };
            let mut out = [0; 512];
            let len = frame.write_to(FrameId::new(TxFifo::Voice, sequence), &mut out);
            assert_eq!(len, Ok(D11AC_FULL_TXH_LEN + usize::from(air_len) - FCS_LEN));
            assert_eq!(out[..stock.len()], stock);
            assert!(out[stock.len()..D11AC_FULL_TXH_LEN].iter().all(|&b| b == 0));
        }
    }

    /// What stock 7.45.265 put in front of an encrypted data frame of 1694 bytes while it
    /// sent aggregates.
    #[rustfmt::skip]
    const STOCK_AGGREGATE: [u8; D11AC_FULL_TXH_LEN] = [
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x47, 0x00, 0x00, 0x01, 0x10,
            0x1A, 0x00, 0x9E, 0x06, 0x01, 0x1E, 0xE0, 0x43, 0x00, 0x00, 0x00, 0x00,
            0x46, 0x00, 0x00, 0x00, 0x07, 0x00, 0x07, 0x72, 0x00, 0xC7, 0x00, 0x00,
            0x03, 0x00, 0x90, 0x00, 0x05, 0x09, 0x00, 0x00, 0x46, 0x00, 0x00, 0x00,
            0x04, 0x00, 0x04, 0x72, 0x00, 0xC7, 0x00, 0x00, 0x03, 0x00, 0x56, 0x00,
            0x05, 0x09, 0x00, 0x00, 0x46, 0x00, 0x00, 0x00, 0x03, 0x00, 0x03, 0x72,
            0x00, 0xC7, 0x00, 0x00, 0x03, 0x00, 0x39, 0x00, 0x05, 0x09, 0x00, 0x00,
            0x46, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02, 0x72, 0x00, 0xC7, 0x00, 0x00,
            0x03, 0x00, 0x2B, 0x00, 0x25, 0x0A, 0x00, 0x00, 0x50, 0x04, 0x20, 0x20,
            0x25, 0x15, 0x3F, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    /// The same on channel 52 at 80 MHz.
    #[rustfmt::skip]
    const STOCK_AGGREGATE_80_MHZ: [u8; D11AC_FULL_TXH_LEN] = [
            0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x47, 0x00, 0x00, 0x3A, 0xE0,
            0x1A, 0x00, 0x9E, 0x06, 0x09, 0x40, 0xF0, 0x19, 0x00, 0x00, 0x00, 0x00,
            0x47, 0x80, 0x10, 0x00, 0x09, 0x00, 0x06, 0x00, 0x80, 0x95, 0x02, 0x00,
            0x03, 0x00, 0x62, 0x03, 0x05, 0x09, 0x00, 0x00, 0x47, 0x80, 0x00, 0x00,
            0x07, 0x00, 0x06, 0x00, 0x80, 0x75, 0x02, 0x00, 0x03, 0x00, 0x8A, 0x02,
            0x05, 0x09, 0x00, 0x00, 0x47, 0x80, 0x00, 0x00, 0x06, 0x00, 0x06, 0x00,
            0x80, 0x65, 0x02, 0x00, 0x03, 0x00, 0x49, 0x02, 0x05, 0x09, 0x00, 0x00,
            0x47, 0x80, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x80, 0x55, 0x02, 0x00,
            0x03, 0x00, 0x08, 0x02, 0x25, 0x09, 0x00, 0x00, 0x50, 0x04, 0x20, 0x20,
            0x25, 0x15, 0x3F, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn aggregate_header_matches_stock_capture() {
        let rate = Rate::Ht(HtScheme::new(7).unwrap(), Coding::Ldpc);
        check_aggregate(&STOCK_AGGREGATE, rate, Spectrum::narrow(Channel::FIRST));
        let rate = Rate::Vht80(VhtScheme::new(9).unwrap(), Coding::Ldpc);
        let wide = Channel::new(52).and_then(Spectrum::wide).unwrap();
        check_aggregate(&STOCK_AGGREGATE_80_MHZ, rate, wide);
    }

    fn check_aggregate(stock: &[u8; D11AC_FULL_TXH_LEN], rate: Rate, spectrum: Spectrum) {
        let stock = D11AcTxh::ref_from_bytes(&stock[D11AC_TX_PREFIX_LEN..]).unwrap();
        let frame = TxFrame {
            header: Header {
                flags: flags::TO_NETWORK | flags::PROTECTED,
                ..Header::management(Kind::QosData, [2; 6], [2, 0, 0, 0, 0, 1])
            },
            body: &[&[0; 1694 - 26 - MIC_LEN - FCS_LEN]],
            rates: [rate; 3],
            fourth: None,
            spectrum,
            sealed: true,
            qos: Some(Qos {
                stream: 0,
                sequence: stock.pkt_info.seq.get() >> 4,
                aggregate: true,
            }),
        };
        let mut out = [0; 2048];
        let id = FrameId(stock.pkt_info.tx_frame_id.get());
        assert_eq!(
            frame.write_to(id, &mut out),
            Ok(D11AC_FULL_TXH_LEN + 1694 - MIC_LEN - FCS_LEN)
        );
        let ours = D11AcTxh::ref_from_bytes(&out[D11AC_TX_PREFIX_LEN..D11AC_FULL_TXH_LEN]).unwrap();
        assert_eq!(ours.pkt_info.as_bytes(), stock.pkt_info.as_bytes());
        assert_eq!(ours.cache_info.as_bytes(), stock.cache_info.as_bytes());

        let (ours, stock) = (&ours.rate_info[0], &stock.rate_info[0]);
        assert_eq!(ours.phy_tx_control_word0, stock.phy_tx_control_word0);
        assert_eq!(ours.phy_tx_control_word1, stock.phy_tx_control_word1);
        assert_eq!(ours.phy_tx_control_word2, stock.phy_tx_control_word2);
        assert_eq!(ours.tx_rate, stock.tx_rate);
        // The hardware fills in the length.
        assert_eq!((ours.plcp[0], ours.plcp[3]), (stock.plcp[0], stock.plcp[3]));
    }

    /// Status words read on a Pi 5: a unicast frame the access point acknowledged, one nobody
    /// answered at a single rate, one nobody answered at 54, 24 and 6 Mbps, and an aggregate.
    #[test]
    fn decodes_captured_tx_status() {
        let single = [Rate::Ofdm6; 3];
        let several = [Rate::Ofdm54, Rate::Ofdm24, Rate::Ofdm6];
        let tried = |made, succeeded| Attempts { made, succeeded };
        let none = Attempts::default();
        for (words, frames, series, outcome, attempts) in [
            (
                [0x0040_8103, 2, 1, 0],
                1,
                single,
                TxOutcome::Acked,
                [tried(1, 1), none, none],
            ),
            (
                [0x0040_0103, 2, 7, 0],
                1,
                single,
                TxOutcome::NotAcked,
                [tried(7, 0), none, none],
            ),
            (
                [0x0083_0103, 5, 0x0001_0003, 3],
                1,
                several,
                TxOutcome::NotAcked,
                [tried(3, 0), tried(1, 0), tried(3, 0)],
            ),
            (
                [0x7601_8D03, 0x3B0, 0x0C0C, 0],
                13,
                single,
                TxOutcome::Acked,
                [tried(12, 12), none, none],
            ),
        ] {
            let status = TxStatus::from_package(words);
            assert_eq!(u32::from(status.frame_id.0), words[0] >> 16);
            assert_eq!(status.frames, frames);
            assert_eq!(status.outcome, outcome);
            assert_eq!(status.attempts(series), attempts);
        }
    }
}
