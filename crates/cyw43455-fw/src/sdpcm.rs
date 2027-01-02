//! SDPCM framing (4-byte hardware header + 8-byte software header) and the
//! 8-byte SDIO RX DMA hardware status header used on CYW43455 Function 2.

use tock_registers::{LocalRegisterCopy, register_bitfields};
use zerocopy::little_endian::U16;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

register_bitfields! [u8,
    ChanFlags [
        CHANNEL OFFSET(0) NUMBITS(4) [],
        FLAGS OFFSET(4) NUMBITS(4) [],
        IS_LIST OFFSET(7) NUMBITS(1) [],
    ],
];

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
    BadChecksum { len: u16, cksum: u16 },
    BadLength { hdr_len: usize, buf_len: usize },
    BadDataOffset { data_offset: usize, hdr_len: usize },
    UnknownChannel(u8),
    BufferTooSmall { needed: usize, actual: usize },
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
#[repr(C)]
pub struct HwHeader {
    len: U16,
    cksum: U16,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
#[repr(C)]
pub struct SwHeader {
    seq: u8,
    chan_flags: u8,
    next_len: u8,
    data_offset: u8,
    flow_ctrl: u8,
    max_seq: u8,
    reserved: [u8; 2],
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
#[repr(C)]
pub struct SdpcmHeader {
    hw: HwHeader,
    sw: SwHeader,
}

/// What follows the first 4 bytes of a frame if the host sends bundles. The length there is that
/// of the whole bundle in the first frame of one.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
#[repr(C)]
struct BundleHeader {
    /// Without the first 4 bytes and without the padding.
    len: U16,
    reserved: u8,
    is_last: u8,
    reserved_2: U16,
    /// Bytes between this frame and the next.
    padding: U16,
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
            hw: HwHeader {
                len: U16::new(total_len),
                cksum: U16::new(!total_len),
            },
            sw: SwHeader {
                seq,
                chan_flags: channel as u8,
                next_len: 0,
                data_offset,
                flow_ctrl: 0,
                max_seq,
                reserved: [0; 2],
            },
        }
    }

    pub fn channel(self) -> Result<Channel, Error> {
        Channel::try_from(self.sw.chan_flags)
    }

    pub fn flags(self) -> u8 {
        LocalRegisterCopy::<u8, ChanFlags::Register>::new(self.sw.chan_flags).read(ChanFlags::FLAGS)
    }

    pub fn total_len(self) -> usize {
        self.hw.len.get() as usize
    }

    pub fn validate(self, buf_len: usize) -> Result<Channel, Error> {
        let len = self.hw.len.get();
        let cksum = self.hw.cksum.get();
        if cksum != !len {
            return Err(Error::BadChecksum { len, cksum });
        }
        let hdr_len = len as usize;
        if hdr_len < SDPCM_HDR_LEN || hdr_len > buf_len {
            return Err(Error::BadLength { hdr_len, buf_len });
        }
        let doff = self.sw.data_offset as usize;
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
    let doff = hdr.sw.data_offset as usize;
    let total = hdr.total_len();
    Ok(Frame {
        seq: hdr.sw.seq,
        channel,
        flags: hdr.flags(),
        max_seq: hdr.sw.max_seq,
        payload: &frame[doff..total],
    })
}

/// Parses the first frame of what is left of a bundle: `left` bytes, of which `bundle` has the
/// first. Also returns how many of them the frame takes up.
pub fn decode_bundled(bundle: &[u8], left: usize) -> Result<(Frame<'_>, usize), Error> {
    const BUNDLED_HDR_LEN: usize = SDPCM_HDR_LEN + size_of::<BundleHeader>();
    let too_short = Error::TooShort {
        actual: bundle.len(),
    };
    let (hw, rest) = HwHeader::ref_from_prefix(bundle).map_err(|_| too_short)?;
    let (len, cksum) = (hw.len.get(), hw.cksum.get());
    if cksum != !len {
        return Err(Error::BadChecksum { len, cksum });
    }
    let (header, rest) = BundleHeader::ref_from_prefix(rest).map_err(|_| too_short)?;
    let (sw, _) = SwHeader::ref_from_prefix(rest).map_err(|_| too_short)?;
    let hdr_len = SDPCM_HW_HDR_LEN + usize::from(header.len.get());
    let data_offset = usize::from(sw.data_offset);
    let frame = bundle.get(..hdr_len).ok_or(Error::BadLength {
        hdr_len,
        buf_len: bundle.len(),
    })?;
    let payload = frame
        .get(data_offset..)
        .filter(|_| data_offset >= BUNDLED_HDR_LEN)
        .ok_or(Error::BadDataOffset {
            data_offset,
            hdr_len,
        })?;
    let flags_reg = LocalRegisterCopy::<u8, ChanFlags::Register>::new(sw.chan_flags);
    let frame = Frame {
        seq: sw.seq,
        channel: Channel::try_from(flags_reg.read(ChanFlags::CHANNEL))?,
        flags: flags_reg.read(ChanFlags::FLAGS),
        max_seq: sw.max_seq,
        payload,
    };
    let used = hdr_len + usize::from(header.padding.get());
    // The first length is that of the whole bundle, those after it are of one frame.
    let len = usize::from(len);
    let is_last = header.is_last != 0;
    if (len != left && len != hdr_len) || used > left || is_last != (used == left) {
        return Err(Error::BadLength {
            hdr_len: used,
            buf_len: left,
        });
    }
    Ok((frame, used))
}

fn write_header_with_flags(
    header: &mut [u8],
    seq: u8,
    channel: Channel,
    extra_flags: u8,
    max_seq: u8,
    payload_len: usize,
) -> Result<usize, Error> {
    let needed = SDPCM_HDR_LEN + payload_len;
    let too_small = Error::BufferTooSmall {
        needed,
        actual: header.len(),
    };
    let total = u16::try_from(needed).map_err(|_| too_small)?;
    let mut hdr = SdpcmHeader::new(total, seq, channel, SDPCM_HDR_LEN as u8, max_seq);
    hdr.sw.chan_flags |= extra_flags;
    hdr.write_to_prefix(header).map_err(|_| too_small)?;
    Ok(needed)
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
    write_header_with_flags(header, seq, channel, 0, max_seq, payload_len)
}

/// Writes the frame that announces a bundle, whose parts have these lengths. Returns its length.
pub fn write_list(frame: &mut [u8], seq: u8, max_seq: u8, lens: &[u16]) -> Result<usize, Error> {
    let too_small = Error::BufferTooSmall {
        needed: SDPCM_HDR_LEN + size_of_val(lens),
        actual: frame.len(),
    };
    let (header, list) = frame.split_at_mut_checked(SDPCM_HDR_LEN).ok_or(too_small)?;
    let (entries, _) =
        <[U16]>::mut_from_prefix_with_elems(list, lens.len()).map_err(|_| too_small)?;
    for (entry, &len) in entries.iter_mut().zip(lens) {
        *entry = U16::new(len);
    }
    write_header_with_flags(
        header,
        seq,
        Channel::Glom,
        ChanFlags::IS_LIST::SET.value,
        max_seq,
        size_of_val(lens),
    )
}

/// Sets what is only known when a finished frame goes out.
pub fn set_order(frame: &mut [u8], seq: u8, max_seq: u8) {
    if let Ok((header, _)) = SdpcmHeader::mut_from_prefix(frame) {
        header.sw.seq = seq;
        header.sw.max_seq = max_seq;
    }
}

/// Changes how far the receiver of a finished frame may send.
pub fn set_credit(frame: &mut [u8], max_seq: u8) {
    if let Ok((header, _)) = SdpcmHeader::mut_from_prefix(frame) {
        header.sw.max_seq = max_seq;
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

    #[test]
    fn decodes_captured_pi5_sdpcm_frame() {
        let frame = decode(CAPTURED_PI5_SDPCM).unwrap();
        assert_eq!(frame.seq, 1);
        assert_eq!(frame.channel, Channel::Data);
        assert_eq!(frame.flags, 0);
        assert_eq!(frame.payload, b"ping-from-pi5-to-rust");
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
