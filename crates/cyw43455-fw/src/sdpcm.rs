//! SDPCM framing (4-byte hardware header + 8-byte software header) and the
//! 8-byte SDIO RX DMA hardware status header used on CYW43455 Function 2.

use zerocopy::little_endian::U16;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

pub const SDPCM_HW_HDR_LEN: usize = 4;
pub const SDPCM_SW_HDR_LEN: usize = 8;
pub const SDPCM_HDR_LEN: usize = SDPCM_HW_HDR_LEN + SDPCM_SW_HDR_LEN;
pub const RX_HW_HDR_LEN: usize = 8;

/// Error bits in `RxHwHeader::flags` (`RXF_CRC | RXF_WOOS | RXF_WF_TERM | RXF_ABORT`).
pub const RXF_ERR_MASK: u16 = 0x000F;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Channel {
    Control = 0,
    Event = 1,
    Data = 2,
    Glom = 3,
    Test = 15,
}

impl TryFrom<u8> for Channel {
    type Error = Error;

    fn try_from(val: u8) -> Result<Self, Self::Error> {
        match val & 0x0F {
            0 => Ok(Self::Control),
            1 => Ok(Self::Event),
            2 => Ok(Self::Data),
            3 => Ok(Self::Glom),
            15 => Ok(Self::Test),
            other => Err(Error::UnknownChannel(other)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    TooShort { actual: usize },
    BadRxFlags { flags: u16 },
    HwLenMismatch { hw_len: usize, sdpcm_len: usize },
    BadChecksum { len: u16, cksum: u16 },
    BadLength { hdr_len: usize, buf_len: usize },
    BadDataOffset { data_offset: usize, hdr_len: usize },
    UnknownChannel(u8),
    BufferTooSmall { needed: usize, actual: usize },
}

/// 8-byte hardware status header prepended by SDIO DMA64 (`RO = 8`).
/// Matches stock `FUN_0019b800`: word 0 is frame byte length, word 1 low nibble is error flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct RxHwHeader {
    pub len: U16,
    pub flags: U16,
    pub reserved: [u8; 4],
}

impl RxHwHeader {
    pub fn frame_len(self) -> usize {
        self.len.get() as usize
    }

    pub fn err_flags(self) -> u16 {
        self.flags.get() & RXF_ERR_MASK
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct SdpcmHeader {
    pub len: U16,
    pub cksum: U16,
    pub seq: u8,
    pub chan_flags: u8,
    pub next_len: u8,
    pub data_offset: u8,
    pub flow_ctrl: u8,
    pub max_seq: u8,
    pub reserved: [u8; 2],
}

/// Validated view over a decoded SDPCM frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub seq: u8,
    pub channel: Channel,
    pub flags: u8,
    pub max_seq: u8,
    pub payload: &'a [u8],
}

impl SdpcmHeader {
    pub fn new(total_len: u16, seq: u8, channel: Channel, data_offset: u8, max_seq: u8) -> Self {
        Self {
            len: U16::new(total_len),
            cksum: U16::new(!total_len),
            seq,
            chan_flags: channel as u8,
            next_len: 0,
            data_offset,
            flow_ctrl: 0,
            max_seq,
            reserved: [0; 2],
        }
    }

    pub fn channel(self) -> Result<Channel, Error> {
        Channel::try_from(self.chan_flags)
    }

    pub fn flags(self) -> u8 {
        self.chan_flags >> 4
    }

    pub fn total_len(self) -> usize {
        self.len.get() as usize
    }

    pub fn validate(self, buf_len: usize) -> Result<Channel, Error> {
        let len = self.len.get();
        let cksum = self.cksum.get();
        if cksum != !len {
            return Err(Error::BadChecksum { len, cksum });
        }
        let hdr_len = len as usize;
        if hdr_len < SDPCM_HDR_LEN || hdr_len > buf_len {
            return Err(Error::BadLength { hdr_len, buf_len });
        }
        let doff = self.data_offset as usize;
        if doff < SDPCM_HDR_LEN || doff > hdr_len {
            return Err(Error::BadDataOffset {
                data_offset: doff,
                hdr_len,
            });
        }
        self.channel()
    }
}

/// Parses a bare SDPCM frame (without the 8-byte DMA RX hardware header).
pub fn decode(frame: &[u8]) -> Result<Frame<'_>, Error> {
    if frame.len() < SDPCM_HDR_LEN {
        return Err(Error::TooShort {
            actual: frame.len(),
        });
    }
    let (hdr, _) = SdpcmHeader::ref_from_prefix(frame).map_err(|_| Error::TooShort {
        actual: frame.len(),
    })?;
    let channel = hdr.validate(frame.len())?;
    let doff = hdr.data_offset as usize;
    let total = hdr.total_len();
    Ok(Frame {
        seq: hdr.seq,
        channel,
        flags: hdr.flags(),
        max_seq: hdr.max_seq,
        payload: &frame[doff..total],
    })
}

/// Parses a full RX DMA buffer containing the 8-byte `RxHwHeader` followed by SDPCM.
/// Enforces `flags & 0xF == 0` and `hw.len == sdpcm.len`, matching stock `FUN_0019b800`.
pub fn decode_rx(raw: &[u8]) -> Result<Frame<'_>, Error> {
    if raw.len() < RX_HW_HDR_LEN + SDPCM_HDR_LEN {
        return Err(Error::TooShort { actual: raw.len() });
    }
    let (hw, sdpcm) =
        RxHwHeader::ref_from_prefix(raw).map_err(|_| Error::TooShort { actual: raw.len() })?;
    let err_flags = hw.err_flags();
    if err_flags != 0 {
        return Err(Error::BadRxFlags { flags: err_flags });
    }
    let hw_len = hw.frame_len();
    if hw_len < SDPCM_HDR_LEN || hw_len > sdpcm.len() {
        return Err(Error::BadLength {
            hdr_len: hw_len,
            buf_len: sdpcm.len(),
        });
    }
    let frame = decode(&sdpcm[..hw_len])?;
    let (shdr, _) = SdpcmHeader::ref_from_prefix(sdpcm).map_err(|_| Error::TooShort {
        actual: sdpcm.len(),
    })?;
    if shdr.total_len() != hw_len {
        return Err(Error::HwLenMismatch {
            hw_len,
            sdpcm_len: shdr.total_len(),
        });
    }
    Ok(frame)
}

/// Writes the header of a frame whose `payload_len` bytes already follow it. Returns the length
/// of the whole frame.
pub fn write_header(
    header: &mut [u8],
    seq: u8,
    channel: Channel,
    max_seq: u8,
    payload_len: usize,
) -> Result<usize, Error> {
    let needed = SDPCM_HDR_LEN + payload_len;
    let too_small = Error::BufferTooSmall {
        needed,
        actual: header.len(),
    };
    let total = u16::try_from(needed).map_err(|_| too_small)?;
    SdpcmHeader::new(total, seq, channel, SDPCM_HDR_LEN as u8, max_seq)
        .write_to_prefix(header)
        .map_err(|_| too_small)?;
    Ok(needed)
}

/// Changes how far the receiver of a finished frame may send.
pub fn set_credit(frame: &mut [u8], max_seq: u8) {
    if let Ok((header, _)) = SdpcmHeader::mut_from_prefix(frame) {
        header.max_seq = max_seq;
    }
}

/// Writes an SDPCM frame with a standard 12-byte header into `dst`.
pub fn encode(
    dst: &mut [u8],
    seq: u8,
    channel: Channel,
    max_seq: u8,
    payload: &[u8],
) -> Result<usize, Error> {
    let actual = dst.len();
    let (header, body) = dst
        .split_at_mut_checked(SDPCM_HDR_LEN)
        .ok_or(Error::TooShort { actual })?;
    let total = write_header(header, seq, channel, max_seq, payload.len())?;
    body.get_mut(..payload.len())
        .ok_or(Error::BufferTooSmall {
            needed: total,
            actual,
        })?
        .copy_from_slice(payload);
    Ok(total)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    /// Verbatim 33-byte SDPCM frame captured from CYW43455C0 `rxbuf0[8..41]` on Pi 5.
    const CAPTURED_PI5_SDPCM: &[u8] = &[
        0x21, 0x00, 0xde, 0xff, // len=33, cksum=~33
        0x01, 0x02, 0x00, 0x0c, // seq=1, chan=Data(2), next_len=0, doff=12
        0x00, 0x00, 0x00, 0x00, // flow_ctrl=0, max_seq=0, reserved
        b'p', b'i', b'n', b'g', b'-', b'f', b'r', b'o', b'm', b'-', b'p', b'i', b'5', b'-', b't',
        b'o', b'-', b'r', b'u', b's', b't',
    ];

    fn wrap_rx(sdpcm: &[u8], hw_len: u16, flags: u16) -> std::vec::Vec<u8> {
        let mut raw = std::vec![0u8; RX_HW_HDR_LEN + sdpcm.len().max(hw_len as usize)];
        raw[0..2].copy_from_slice(&hw_len.to_le_bytes());
        raw[2..4].copy_from_slice(&flags.to_le_bytes());
        raw[RX_HW_HDR_LEN..RX_HW_HDR_LEN + sdpcm.len()].copy_from_slice(sdpcm);
        raw
    }

    #[test]
    fn decodes_captured_pi5_sdpcm_frame() {
        let frame = decode(CAPTURED_PI5_SDPCM).unwrap();
        assert_eq!(frame.seq, 1);
        assert_eq!(frame.channel, Channel::Data);
        assert_eq!(frame.flags, 0);
        assert_eq!(frame.payload, b"ping-from-pi5-to-rust");
    }

    #[test]
    fn rejects_bad_rx_hw_flags() {
        let raw = wrap_rx(CAPTURED_PI5_SDPCM, 33, 0x0001); // RXF_CRC
        assert_eq!(decode_rx(&raw), Err(Error::BadRxFlags { flags: 1 }));
    }

    #[test]
    fn rejects_hw_len_mismatch() {
        // hw_len=34 passes SDPCM bounds (33 <= 34) and hits HwLenMismatch.
        let raw = wrap_rx(CAPTURED_PI5_SDPCM, 34, 0);
        assert_eq!(
            decode_rx(&raw),
            Err(Error::HwLenMismatch {
                hw_len: 34,
                sdpcm_len: 33,
            })
        );
    }

    #[test]
    fn rejects_bad_checksum() {
        let mut buf = CAPTURED_PI5_SDPCM.to_vec();
        buf[2] ^= 0x01;
        assert!(matches!(decode(&buf), Err(Error::BadChecksum { .. })));
    }

    #[test]
    fn rejects_short_data_offset() {
        let mut buf = CAPTURED_PI5_SDPCM.to_vec();
        buf[7] = 4; // less than SDPCM_HDR_LEN (12)
        assert!(matches!(decode(&buf), Err(Error::BadDataOffset { .. })));
    }

    #[test]
    fn rejects_unknown_channel() {
        let mut buf = CAPTURED_PI5_SDPCM.to_vec();
        buf[5] = 9;
        assert_eq!(decode(&buf), Err(Error::UnknownChannel(9)));
    }
}
