//! BCDC, the command and data framing `brcmfmac` speaks inside SDPCM frames.

use core::fmt;
use tock_registers::{LocalRegisterCopy, register_bitfields};
use zerocopy::little_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

register_bitfields! [u32,
    CommandLen [
        OUT OFFSET(0) NUMBITS(16) [],
    ],
    CommandFlags [
        ERROR OFFSET(0) NUMBITS(1) [],
        SET OFFSET(1) NUMBITS(1) [],
        /// Request ID and interface index, which a reply repeats.
        ECHO OFFSET(12) NUMBITS(20) [],
    ],
];

/// Result codes `brcmfmac` knows (`BCME_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum CommandError {
    Failed = -1,
    BadArgument = -2,
    BufferTooShort = -14,
    Busy = -16,
    NotAssociated = -17,
    Unsupported = -23,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Get,
    Set,
}

/// Header of a command and of its reply.
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
struct CommandHeader {
    command: U32,
    len: U32,
    flags: U32,
    status: U32,
}

const GET_VARIABLE: u32 = 262;
const SET_VARIABLE: u32 = 263;

/// What a command addresses: a numbered setting or a named variable ("iovar").
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    Number(u32),
    Variable(&'a [u8]),
}

impl fmt::Display for Target<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(number) => write!(f, "#{number}"),
            Self::Variable(name) => write!(f, "{}", name.escape_ascii()),
        }
    }
}

pub struct Command<'a> {
    pub direction: Direction,
    pub target: Target<'a>,
    /// Arguments: for a variable, what follows its name.
    pub argument: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// Parses the command in `request`, runs `handler`, and writes the reply into `out`.
///
/// The handler writes the answer of a GET into the buffer it is given. Like stock, the reply
/// always has the length of the request, and repeats its payload unless a GET replaces it.
pub fn reply(
    request: &[u8],
    out: &mut [u8],
    handler: impl FnOnce(&Command, &mut [u8]) -> Result<(), CommandError>,
) -> Result<usize, Malformed> {
    let (header, payload) = CommandHeader::read_from_prefix(request).map_err(|_| Malformed)?;
    // The frame may be padded. A GET may also ask for more than it sends.
    let wanted = LocalRegisterCopy::<u32, CommandLen::Register>::new(header.len.get())
        .read(CommandLen::OUT) as usize;
    let payload = &payload[..payload.len().min(wanted)];
    let req_flags = LocalRegisterCopy::<u32, CommandFlags::Register>::new(header.flags.get());
    let direction = if req_flags.is_set(CommandFlags::SET) {
        Direction::Set
    } else {
        Direction::Get
    };
    let (target, argument) = match header.command.get() {
        GET_VARIABLE | SET_VARIABLE => {
            let end = payload.iter().position(|&b| b == 0).ok_or(Malformed)?;
            (Target::Variable(&payload[..end]), &payload[end + 1..])
        }
        number => (Target::Number(number), payload),
    };

    let (reply_header, reply_payload) =
        CommandHeader::mut_from_prefix(out).map_err(|_| Malformed)?;
    // The host may ask for more than we can send.
    let len = wanted.min(reply_payload.len());
    let reply_payload = &mut reply_payload[..len];
    let echoed = payload.len().min(len);
    reply_payload[..echoed].copy_from_slice(&payload[..echoed]);
    reply_payload[echoed..].fill(0);

    let result = handler(
        &Command {
            direction,
            target,
            argument,
        },
        match direction {
            Direction::Get => &mut *reply_payload,
            Direction::Set => &mut [],
        },
    );
    let reply_flags = CommandFlags::ECHO.val(req_flags.read(CommandFlags::ECHO))
        + CommandFlags::ERROR.val(u32::from(result.is_err()));
    *reply_header = CommandHeader {
        command: header.command,
        len: U32::new(if result.is_ok() { len as u32 } else { 0 }),
        flags: U32::new(reply_flags.value),
        status: U32::new(result.err().map_or(0, |error| error as i32 as u32)),
    };
    Ok(size_of::<CommandHeader>() + len)
}

/// Header in front of Ethernet frames and events.
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub struct DataHeader {
    flags: u8,
    priority: u8,
    interface: u8,
    /// Firmware signalling data between this header and the frame, in words.
    signal_words: u8,
}

impl DataHeader {
    const VERSION_2: u8 = 2 << 4;

    pub const fn for_interface(interface: u8) -> Self {
        Self {
            flags: Self::VERSION_2,
            priority: 0,
            interface,
            signal_words: 0,
        }
    }

    /// Splits the payload of a data frame from the host: this header, then the Ethernet frame.
    pub fn strip(payload: &[u8]) -> Option<&[u8]> {
        let (header, rest) = Self::ref_from_prefix(payload).ok()?;
        rest.get(4 * usize::from(header.signal_words)..)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The unsupported `txbf` set, as recorded between `brcmfmac` and stock
    /// 7.45.265 on a Pi 5 (SDPCM headers removed).
    const TXBF: &[u8] = &[
        0x07, 0x01, 0, 0, 0x09, 0, 0, 0, 0x02, 0, 0x10, 0, 0, 0, 0, 0, b't', b'x', b'b', b'f', 0,
        1, 0, 0, 0,
    ];
    const TXBF_REPLY: &[u8] = &[
        0x07, 0x01, 0, 0, 0, 0, 0, 0, 0x01, 0, 0x10, 0, 0xE9, 0xFF, 0xFF, 0xFF, b't', b'x', b'b',
        b'f', 0, 1, 0, 0, 0,
    ];

    #[test]
    fn refuses_a_variable_like_stock() {
        let mut out = [0xAA; 64];
        let len = reply(TXBF, &mut out, |command, _| {
            assert_eq!(command.direction, Direction::Set);
            assert!(command.target == Target::Variable(b"txbf"));
            assert_eq!(command.argument, [1, 0, 0, 0]);
            Err(CommandError::Unsupported)
        });
        assert_eq!(&out[..len.unwrap()], TXBF_REPLY);
    }

    #[test]
    fn a_reply_never_exceeds_the_buffer() {
        // GET #262 "ver" with a 256-byte buffer, answered into 40 bytes.
        let request = [
            &[0x06, 1, 0, 0, 0, 1, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0][..],
            b"ver\0",
        ]
        .concat();
        let mut out = [0; 40];
        let len = reply(&request, &mut out, |_, answer| {
            answer[0] = 0x55;
            Ok(())
        });
        assert_eq!(len, Ok(40));
        assert_eq!(out[16], 0x55);
    }
}
