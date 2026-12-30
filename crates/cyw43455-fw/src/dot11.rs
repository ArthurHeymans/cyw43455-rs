//! 802.11 frames.

use crate::scan::Channel;
use heapless::Vec;
use zerocopy::little_endian::U16;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

pub type MacAddr = [u8; 6];
pub const BROADCAST: MacAddr = [0xFF; 6];

pub const fn is_group(address: MacAddr) -> bool {
    address[0] & 1 != 0
}

/// First byte of the frame control field of the frames we handle: type and subtype.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    AssociationRequest = 0x00,
    AssociationResponse = 0x10,
    ProbeRequest = 0x40,
    ProbeResponse = 0x50,
    Beacon = 0x80,
    Disassociation = 0xA0,
    Authentication = 0xB0,
    Deauthentication = 0xC0,
    Action = 0xD0,
    Data = 0x08,
    QosData = 0x88,
}

impl TryFrom<u8> for Kind {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, ()> {
        Ok(match value {
            0x00 => Self::AssociationRequest,
            0x10 => Self::AssociationResponse,
            0x40 => Self::ProbeRequest,
            0x50 => Self::ProbeResponse,
            0x80 => Self::Beacon,
            0xA0 => Self::Disassociation,
            0xB0 => Self::Authentication,
            0xC0 => Self::Deauthentication,
            0xD0 => Self::Action,
            0x08 => Self::Data,
            0x88 => Self::QosData,
            _ => return Err(()),
        })
    }
}

/// Second byte of the frame control field.
pub mod flags {
    pub const TO_NETWORK: u8 = 1 << 0;
    pub const FROM_NETWORK: u8 = 1 << 1;
    pub const MORE_FRAGMENTS: u8 = 1 << 2;
    pub const RETRY: u8 = 1 << 3;
    pub const PROTECTED: u8 = 1 << 6;
    /// In QoS frames: another header field follows.
    pub const ORDER: u8 = 1 << 7;
}

/// The part of the header every frame with three addresses has.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
#[repr(C)]
pub struct Header {
    pub kind: u8,
    pub flags: u8,
    pub duration: U16,
    pub receiver: MacAddr,
    pub transmitter: MacAddr,
    /// The network for management frames, else the station at the other end.
    pub third: MacAddr,
    pub sequence: U16,
}

impl Header {
    /// A management frame to `access_point`, or to everyone.
    pub fn management(kind: Kind, station: MacAddr, access_point: MacAddr) -> Self {
        Self {
            kind: kind as u8,
            flags: 0,
            duration: U16::ZERO,
            receiver: access_point,
            transmitter: station,
            third: access_point,
            sequence: U16::ZERO,
        }
    }
}

/// Why a station was sent away, or why it leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reason(pub u16);

impl Reason {
    pub const LEAVING: Self = Self(3);
    pub const INACTIVITY: Self = Self(4);
}

/// A management frame a station cares about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Management<'a> {
    Beacon(Beacon<'a>),
    Authentication {
        transaction: u16,
        status: u16,
    },
    Association {
        status: u16,
        elements: &'a [u8],
    },
    /// Deauthentication or disassociation, as the kind says.
    Dismissal(Kind, Reason),
    BlockAck(BlockAck),
}

/// Frames that set up block acknowledgement, without which frames cannot be aggregated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockAck {
    /// The sender of data asks. `start` is the first sequence number.
    Request {
        token: u8,
        stream: u8,
        window: u16,
        start: u16,
    },
    Response {
        token: u8,
        status: u16,
        stream: u8,
        window: u16,
    },
    /// Either side ends it. `from_sender` tells whether the sender of data does.
    End { stream: u8, from_sender: bool },
}

impl BlockAck {
    const CATEGORY: u8 = 3;
    /// Acknowledge each aggregate right away.
    const IMMEDIATE: u16 = 1 << 1;

    fn parameters(stream: u8, window: u16) -> [u8; 2] {
        (Self::IMMEDIATE | u16::from(stream & 0xF) << 2 | window << 6).to_le_bytes()
    }

    fn parse(body: &[u8]) -> Option<Self> {
        let word = |at: usize| Some(u16::from_le_bytes(*body.get(at..)?.first_chunk()?));
        let stream = |parameters: u16| (parameters >> 2 & 0xF) as u8;
        let (&[category, action, token], _) = body.split_first_chunk()?;
        match (category, action) {
            (Self::CATEGORY, 0) => Some(Self::Request {
                token,
                stream: stream(word(3)?),
                window: word(3)? >> 6,
                start: word(7)? >> 4,
            }),
            (Self::CATEGORY, 1) => Some(Self::Response {
                token,
                status: word(3)?,
                stream: stream(word(5)?),
                window: word(5)? >> 6,
            }),
            (Self::CATEGORY, 2) => Some(Self::End {
                stream: (word(2)? >> 12) as u8,
                from_sender: word(2)? & 1 << 11 != 0,
            }),
            _ => None,
        }
    }

    /// The body of the action frame.
    pub fn body(self) -> Vec<u8, 9> {
        const NO_TIMEOUT: [u8; 2] = [0; 2];
        let mut out = Vec::new();
        // The longest one has nine bytes.
        let mut add = |bytes: &[u8]| {
            let _ = out.extend_from_slice(bytes);
        };
        match self {
            Self::Request {
                token,
                stream,
                window,
                start,
            } => {
                add(&[Self::CATEGORY, 0, token]);
                add(&Self::parameters(stream, window));
                add(&NO_TIMEOUT);
                add(&(start << 4).to_le_bytes());
            }
            Self::Response {
                token,
                status,
                stream,
                window,
            } => {
                add(&[Self::CATEGORY, 1, token]);
                add(&status.to_le_bytes());
                add(&Self::parameters(stream, window));
                add(&NO_TIMEOUT);
            }
            Self::End {
                stream,
                from_sender,
            } => {
                const UNSPECIFIED: [u8; 2] = [1, 0];
                let parameters = u16::from(stream) << 12 | u16::from(from_sender) << 11;
                add(&[Self::CATEGORY, 2]);
                add(&parameters.to_le_bytes());
                add(&UNSPECIFIED);
            }
        }
        out
    }
}

/// Ethernet type of the frames that set up keys.
pub const EAPOL: [u8; 2] = [0x88, 0x8E];

/// Splits a frame into its header and body.
pub fn split(frame: &mut [u8]) -> Option<(Header, &mut [u8])> {
    let (header, body) = Header::mut_from_prefix(frame).ok()?;
    Some((*header, body))
}

impl<'a> Management<'a> {
    /// `None` if this is something else or cut short.
    pub fn parse(header: &Header, body: &'a [u8]) -> Option<Self> {
        let word = |at: usize| Some(u16::from_le_bytes(*body.get(at..)?.first_chunk()?));
        Some(match Kind::try_from(header.kind).ok()? {
            Kind::Beacon | Kind::ProbeResponse => Self::Beacon(Beacon::parse(header, body)?),
            // The word before these is the algorithm.
            Kind::Authentication => Self::Authentication {
                transaction: word(2)?,
                status: word(4)?,
            },
            // Capability, status, association ID, elements.
            Kind::AssociationResponse => Self::Association {
                status: word(2)?,
                elements: complete_elements(body.get(6..)?),
            },
            kind @ (Kind::Deauthentication | Kind::Disassociation) => {
                Self::Dismissal(kind, Reason(word(0)?))
            }
            Kind::Action => Self::BlockAck(BlockAck::parse(body)?),
            _ => return None,
        })
    }
}

/// A received beacon or probe response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Beacon<'a> {
    pub bssid: MacAddr,
    pub interval: u16,
    pub capability: u16,
    /// Information elements, up to the last complete one.
    pub elements: &'a [u8],
}

pub mod element {
    pub const SSID: u8 = 0;
    pub const RATES: u8 = 1;
    pub const DS_PARAMETER: u8 = 3;
    pub const HT_CAPABILITIES: u8 = 45;
    pub const EXTENDED_RATES: u8 = 50;
    pub const VENDOR: u8 = 221;
    /// RSN: WPA2 and newer.
    pub const SECURITY: u8 = 48;
}

impl<'a> Beacon<'a> {
    fn parse(header: &Header, body: &'a [u8]) -> Option<Self> {
        /// Timestamp, interval and capability.
        const FIXED_LEN: usize = 12;
        let (fixed, elements) = body.split_at_checked(FIXED_LEN)?;
        Some(Self {
            bssid: header.third,
            interval: u16::from_le_bytes([fixed[8], fixed[9]]),
            capability: u16::from_le_bytes([fixed[10], fixed[11]]),
            elements: complete_elements(elements),
        })
    }

    /// The elements that fit into `len` bytes.
    pub fn elements_up_to(&self, len: usize) -> &'a [u8] {
        complete_elements(&self.elements[..self.elements.len().min(len)])
    }

    /// Whether the sender is on `channel`, as far as it says. We also hear its neighbours.
    pub fn is_on(&self, channel: Channel) -> bool {
        find_element(self.elements, element::DS_PARAMETER)
            .and_then(|data| data.first())
            .is_none_or(|&number| number == channel.number())
    }

    /// Whether the access point knows QoS.
    pub fn has_qos(&self) -> bool {
        /// Microsoft's element, version 1.
        const PARAMETERS: [u8; 6] = [0x00, 0x50, 0xF2, 2, 1, 1];
        Elements(self.elements)
            .any(|(id, data)| id == element::VENDOR && data.starts_with(&PARAMETERS))
    }

    pub fn ssid(&self) -> &'a [u8] {
        find_element(self.elements, element::SSID)
            .filter(|ssid| ssid.len() <= 32)
            .unwrap_or(&[])
    }

    /// Whether it tells the name of the network. Beacons of hidden networks do not.
    pub fn is_named(&self) -> bool {
        self.ssid().iter().any(|&byte| byte != 0)
    }
}

/// Iterates over complete information elements as `(id, data)`.
struct Elements<'a>(&'a [u8]);

impl<'a> Iterator for Elements<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (&[id, len], rest) = self.0.split_first_chunk()?;
        let (data, rest) = rest.split_at_checked(usize::from(len))?;
        self.0 = rest;
        Some((id, data))
    }
}

pub fn find_element(elements: &[u8], id: u8) -> Option<&[u8]> {
    Elements(elements).find_map(|(found, data)| (found == id).then_some(data))
}

/// Cuts off an incomplete element at the end.
fn complete_elements(elements: &[u8]) -> &[u8] {
    let complete = Elements(elements).map(|(_, data)| 2 + data.len()).sum();
    &elements[..complete]
}

/// SNAP header that says an Ethernet type follows.
const SNAP: [u8; 6] = [0xAA, 0xAA, 0x03, 0, 0, 0];

/// Header of an Ethernet frame.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
#[repr(C)]
pub struct EthernetHeader {
    pub destination: MacAddr,
    pub source: MacAddr,
    /// Ethernet type, or the length in old-style frames.
    pub kind: [u8; 2],
}

/// An Ethernet frame as it goes into an 802.11 data frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outgoing<'a> {
    pub header: Header,
    /// Goes between the header and the payload.
    pub encapsulation: [u8; 8],
    pub payload: &'a [u8],
}

impl<'a> Outgoing<'a> {
    /// Addresses a frame of `station` to the one it names, through `access_point`. `None` if it
    /// is too short, not an Ethernet II frame, or from someone else: the access point does not
    /// know others behind us.
    pub fn from_ethernet(frame: &'a [u8], station: MacAddr, access_point: MacAddr) -> Option<Self> {
        /// Smaller values are lengths.
        const FIRST_TYPE: u16 = 0x600;
        let (ethernet, payload) = EthernetHeader::ref_from_prefix(frame).ok()?;
        if u16::from_be_bytes(ethernet.kind) < FIRST_TYPE || ethernet.source != station {
            return None;
        }
        let mut encapsulation = [0; 8];
        encapsulation[..6].copy_from_slice(&SNAP);
        encapsulation[6..].copy_from_slice(&ethernet.kind);
        Some(Self {
            header: Header {
                kind: Kind::Data as u8,
                flags: flags::TO_NETWORK,
                duration: U16::ZERO,
                receiver: access_point,
                transmitter: ethernet.source,
                third: ethernet.destination,
                sequence: U16::ZERO,
            },
            encapsulation,
            payload,
        })
    }
}

/// A sender's request to forget about its frames before a sequence number, which it gave up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockAckRequest {
    pub receiver: MacAddr,
    pub transmitter: MacAddr,
    pub stream: u8,
    pub start: u16,
}

impl BlockAckRequest {
    pub fn parse(frame: &[u8]) -> Option<Self> {
        const KIND: u8 = 0x84;
        let (&[kind, _, _, _, addresses @ .., c0, c1, s0, s1], _) =
            frame.split_first_chunk::<20>()?;
        (kind == KIND).then_some(Self {
            receiver: *addresses.first_chunk()?,
            transmitter: *addresses.last_chunk()?,
            stream: (u16::from_le_bytes([c0, c1]) >> 12) as u8,
            start: u16::from_le_bytes([s0, s1]) >> 4,
        })
    }
}

/// The body of a data frame from an access point: its QoS stream, if it has one, and what
/// follows. `None` if it is something else, a fragment, or in a format we never agree to.
pub fn data_body<'a>(header: &Header, body: &'a mut [u8]) -> Option<(Option<u8>, &'a mut [u8])> {
    const DIRECTION: u8 = flags::TO_NETWORK | flags::FROM_NETWORK;
    const FRAGMENT: u16 = 0xF;
    /// Several Ethernet frames in one.
    const AGGREGATE: u8 = 1 << 7;
    let is_fragment =
        header.flags & flags::MORE_FRAGMENTS != 0 || header.sequence.get() & FRAGMENT != 0;
    if header.flags & DIRECTION != flags::FROM_NETWORK || is_fragment {
        return None;
    }
    match Kind::try_from(header.kind).ok()? {
        Kind::Data => Some((None, body)),
        Kind::QosData => {
            let (qos, body) = body.split_first_chunk_mut::<2>()?;
            let is_plain = header.flags & flags::ORDER == 0 && qos[0] & AGGREGATE == 0;
            is_plain.then_some((Some(qos[0] & 0xF), body))
        }
        _ => None,
    }
}

/// Turns the unencrypted data of a frame from an access point into an Ethernet header and
/// payload.
pub fn to_ethernet<'a>(header: &Header, data: &'a [u8]) -> Option<(EthernetHeader, &'a [u8])> {
    let (kind, payload) = data.strip_prefix(&SNAP)?.split_first_chunk()?;
    Some((
        EthernetHeader {
            destination: header.receiver,
            source: header.third,
            kind: *kind,
        },
        payload,
    ))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::prelude::rust_2024::*;

    #[test]
    fn block_ack_frames_survive() {
        for frame in [
            BlockAck::Request {
                token: 7,
                stream: 5,
                window: 64,
                start: 0xABC,
            },
            BlockAck::Response {
                token: 7,
                status: 37,
                stream: 5,
                window: 64,
            },
            BlockAck::End {
                stream: 5,
                from_sender: true,
            },
        ] {
            assert_eq!(BlockAck::parse(&frame.body()), Some(frame));
        }
    }

    const AP: MacAddr = [2, 0, 0, 0, 0, 1];
    const STATION: MacAddr = [2, 0, 0, 0, 0, 2];
    const FAR: MacAddr = [2, 0, 0, 0, 0, 3];

    /// The way out and back changes nothing but the direction.
    #[test]
    fn carries_ethernet_frames() {
        let ethernet = [&FAR[..], &STATION, &[0x08, 0x06], b"payload"].concat();
        let sent = Outgoing::from_ethernet(&ethernet, STATION, AP).unwrap();
        assert_eq!((sent.header.receiver, sent.header.third), (AP, FAR));
        assert_eq!(sent.encapsulation, [0xAA, 0xAA, 3, 0, 0, 0, 0x08, 0x06]);

        let mut body = [&sent.encapsulation[..], sent.payload].concat();
        let answer = Header {
            flags: flags::FROM_NETWORK,
            receiver: STATION,
            transmitter: AP,
            third: FAR,
            ..sent.header
        };
        let (header, payload) = to_ethernet(&answer, &body).unwrap();
        assert_eq!((header.destination, header.source), (STATION, FAR));
        assert_eq!((header.kind, payload), ([0x08, 0x06], &b"payload"[..]));

        let fragment = Header {
            sequence: U16::new(1),
            ..answer
        };
        assert_eq!(data_body(&fragment, &mut body), None);
        assert_eq!(data_body(&sent.header, &mut body), None);
        assert_eq!(
            data_body(&answer, &mut body.clone()),
            Some((None, &mut body[..]))
        );
    }
}
