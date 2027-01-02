//! 802.11 frames.

use crate::scan::Channel;
use heapless::Vec;
use zerocopy::little_endian::{U16, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

pub type MacAddr = [u8; 6];
pub const BROADCAST: MacAddr = [0xFF; 6];

/// The numbers an access point gives to stations.
pub const STATION_IDS: core::ops::RangeInclusive<u16> = 1..=2007;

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
    /// A data frame without data.
    Null = 0x48,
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
            0x48 => Self::Null,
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

/// Whose data goes over a link.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Role {
    /// Only our own.
    #[default]
    Station,
    /// Also that of others behind us. Data frames then have a fourth address, because the sender
    /// and the receiver on the air are not the ends. The access point must support this.
    Bridge,
}

/// The part of the header every frame has that we handle.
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
    /// The network for management frames, else the station at the other end. With four
    /// addresses, the destination.
    pub third: MacAddr,
    pub sequence: U16,
}

impl Header {
    /// An empty frame with four addresses. It tells the access point that we are a bridge. The
    /// fourth address is ours.
    pub fn bridge_greeting(station: MacAddr, access_point: MacAddr) -> Self {
        Self {
            flags: BOTH_WAYS,
            ..Self::empty(station, access_point)
        }
    }

    /// An empty frame. The microcode adds whether we sleep.
    pub fn empty(station: MacAddr, access_point: MacAddr) -> Self {
        Self {
            flags: flags::TO_NETWORK,
            ..Self::management(Kind::Null, station, access_point)
        }
    }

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
        /// Our number in this network.
        id: u16,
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

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct AddbaRequestWire {
    category: u8,
    action: u8,
    token: u8,
    parameters: U16,
    timeout: U16,
    start: U16,
}

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct AddbaResponseWire {
    category: u8,
    action: u8,
    token: u8,
    status: U16,
    parameters: U16,
    timeout: U16,
}

#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct DelbaWire {
    category: u8,
    action: u8,
    parameters: U16,
    reason: U16,
}

#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct AuthBodyWire {
    algorithm: U16,
    transaction: U16,
    status: U16,
}

#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct AssocResponseWire {
    capability: U16,
    status: U16,
    id: U16,
}

#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct BeaconFixedWire {
    timestamp: U64,
    interval: U16,
    capability: U16,
}

impl BlockAck {
    const CATEGORY: u8 = 3;
    /// Acknowledge each aggregate right away.
    const IMMEDIATE: u16 = 1 << 1;

    fn parameters(stream: u8, window: u16) -> U16 {
        U16::new(Self::IMMEDIATE | u16::from(stream & 0xF) << 2 | window << 6)
    }

    fn parse(body: &[u8]) -> Option<Self> {
        let stream = |parameters: u16| (parameters >> 2 & 0xF) as u8;
        let &[category, action, ..] = body else {
            return None;
        };
        match (category, action) {
            (Self::CATEGORY, 0) => {
                let (wire, _) = AddbaRequestWire::ref_from_prefix(body).ok()?;
                let parameters = wire.parameters.get();
                Some(Self::Request {
                    token: wire.token,
                    stream: stream(parameters),
                    window: parameters >> 6,
                    start: wire.start.get() >> 4,
                })
            }
            (Self::CATEGORY, 1) => {
                let (wire, _) = AddbaResponseWire::ref_from_prefix(body).ok()?;
                let parameters = wire.parameters.get();
                Some(Self::Response {
                    token: wire.token,
                    status: wire.status.get(),
                    stream: stream(parameters),
                    window: parameters >> 6,
                })
            }
            (Self::CATEGORY, 2) => {
                let (wire, _) = DelbaWire::ref_from_prefix(body).ok()?;
                let parameters = wire.parameters.get();
                Some(Self::End {
                    stream: (parameters >> 12) as u8,
                    from_sender: parameters & 1 << 11 != 0,
                })
            }
            _ => None,
        }
    }

    /// The body of the action frame.
    pub fn body(self) -> Vec<u8, 9> {
        let mut out = Vec::new();
        match self {
            Self::Request {
                token,
                stream,
                window,
                start,
            } => {
                let wire = AddbaRequestWire {
                    category: Self::CATEGORY,
                    action: 0,
                    token,
                    parameters: Self::parameters(stream, window),
                    timeout: U16::ZERO,
                    start: U16::new(start << 4),
                };
                let _ = out.extend_from_slice(wire.as_bytes());
            }
            Self::Response {
                token,
                status,
                stream,
                window,
            } => {
                let wire = AddbaResponseWire {
                    category: Self::CATEGORY,
                    action: 1,
                    token,
                    status: U16::new(status),
                    parameters: Self::parameters(stream, window),
                    timeout: U16::ZERO,
                };
                let _ = out.extend_from_slice(wire.as_bytes());
            }
            Self::End {
                stream,
                from_sender,
            } => {
                const UNSPECIFIED: u16 = 1;
                let wire = DelbaWire {
                    category: Self::CATEGORY,
                    action: 2,
                    parameters: U16::new(u16::from(stream) << 12 | u16::from(from_sender) << 11),
                    reason: U16::new(UNSPECIFIED),
                };
                let _ = out.extend_from_slice(wire.as_bytes());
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
        Some(match Kind::try_from(header.kind).ok()? {
            Kind::Beacon | Kind::ProbeResponse => Self::Beacon(Beacon::parse(header, body)?),
            Kind::Authentication => {
                let (wire, _) = AuthBodyWire::ref_from_prefix(body).ok()?;
                Self::Authentication {
                    transaction: wire.transaction.get(),
                    status: wire.status.get(),
                }
            }
            Kind::AssociationResponse => {
                let (wire, rest) = AssocResponseWire::ref_from_prefix(body).ok()?;
                Self::Association {
                    status: wire.status.get(),
                    // The top bits are always set.
                    id: wire.id.get() & 0x3FFF,
                    elements: complete_elements(rest),
                }
            }
            kind @ (Kind::Deauthentication | Kind::Disassociation) => {
                let (reason, _) = U16::ref_from_prefix(body).ok()?;
                Self::Dismissal(kind, Reason(reason.get()))
            }
            Kind::Action => Self::BlockAck(BlockAck::parse(body)?),
            _ => return None,
        })
    }
}

/// An announced move to another channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelSwitch {
    /// `None` if we cannot go there.
    pub to: Option<Channel>,
    /// Nobody may send until then.
    pub silent: bool,
    /// How many beacons there are until then, with that on the new channel.
    pub count: u8,
}

/// What a beacon says about frames that wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Traffic<'a> {
    /// Every how many beacons the access point sends frames for everyone.
    pub group_period: u8,
    first: u8,
    /// One bit per station, from byte `first` on.
    map: &'a [u8],
}

impl Traffic<'_> {
    /// Whether there are frames for station `id`.
    pub fn is_waiting_for(&self, id: u16) -> bool {
        usize::from(id / 8)
            .checked_sub(usize::from(self.first))
            .and_then(|at| self.map.get(at))
            .is_some_and(|bits| bits & 1 << (id % 8) != 0)
    }
}

/// A received beacon or probe response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Beacon<'a> {
    /// Whether it is a probe response.
    pub is_answer: bool,
    pub bssid: MacAddr,
    /// The clock of the sender, in us.
    pub timestamp: u64,
    pub interval: u16,
    pub capability: u16,
    /// Information elements, up to the last complete one.
    pub elements: &'a [u8],
}

pub mod element {
    pub const SSID: u8 = 0;
    pub const RATES: u8 = 1;
    pub const DS_PARAMETER: u8 = 3;
    /// For whom the access point has frames.
    pub const TRAFFIC: u8 = 5;
    pub const CHANNEL_SWITCH: u8 = 37;
    pub const HT_CAPABILITIES: u8 = 45;
    pub const EXTENDED_RATES: u8 = 50;
    pub const EXTENDED_CHANNEL_SWITCH: u8 = 60;
    /// Its first byte is the primary channel. At 5 GHz, only this element has it.
    pub const HT_OPERATION: u8 = 61;
    pub const VHT_CAPABILITIES: u8 = 191;
    pub const VHT_OPERATION: u8 = 192;
    pub const VENDOR: u8 = 221;
    /// RSN: WPA2 and newer.
    pub const SECURITY: u8 = 48;
}

/// The center of the block of 80 MHz that an access point says it uses.
pub fn center_of_80_mhz(elements: &[u8]) -> Option<u8> {
    /// 80 MHz, or wider: then this is the half with the primary channel. Other values are for
    /// narrower networks, or an older way to announce wider ones.
    const WIDTH_80_MHZ: u8 = 1;
    match *find_element(elements, element::VHT_OPERATION)? {
        [WIDTH_80_MHZ, center, _, _, _, ..] => Some(center),
        _ => None,
    }
}

impl<'a> Beacon<'a> {
    fn parse(header: &Header, body: &'a [u8]) -> Option<Self> {
        let (fixed, elements) = BeaconFixedWire::ref_from_prefix(body).ok()?;
        Some(Self {
            is_answer: header.kind == Kind::ProbeResponse as u8,
            bssid: header.third,
            timestamp: fixed.timestamp.get(),
            interval: fixed.interval.get(),
            capability: fixed.capability.get(),
            elements: complete_elements(elements),
        })
    }

    /// The elements that fit into `len` bytes.
    pub fn elements_up_to(&self, len: usize) -> &'a [u8] {
        complete_elements(&self.elements[..self.elements.len().min(len)])
    }

    /// Whether the sender is on `channel`, as far as it says. We also hear its neighbours.
    pub fn is_on(&self, channel: Channel) -> bool {
        [element::DS_PARAMETER, element::HT_OPERATION]
            .into_iter()
            .filter_map(|id| find_element(self.elements, id)?.first())
            .all(|&number| number == channel.number())
    }

    /// The move to another channel that the access point announces.
    pub fn channel_switch(&self) -> Option<ChannelSwitch> {
        /// From this operating class on, channel numbers are for 6 GHz.
        const FIRST_6_GHZ: u8 = 131;
        let element = |id| find_element(self.elements, id);
        let (silent, number, count) = match (
            element(element::CHANNEL_SWITCH),
            element(element::EXTENDED_CHANNEL_SWITCH),
        ) {
            // The short element cannot say that the number is for another band.
            (Some(&[_, one, _]), Some(&[_, class, other, _]))
                if one != other || class >= FIRST_6_GHZ =>
            {
                (1, 0, 0)
            }
            (Some(&[silent, number, count]), _) => (silent, number, count),
            (_, Some(&[silent, class, number, count])) if class < FIRST_6_GHZ => {
                (silent, number, count)
            }
            (None, None) => return None,
            // We do not understand where it goes.
            _ => (1, 0, 0),
        };
        Some(ChannelSwitch {
            to: Channel::new(number),
            silent: silent != 0,
            count,
        })
    }

    /// For whom the access point has frames. `None` for a probe response.
    pub fn traffic(&self) -> Option<Traffic<'a>> {
        /// Of the third byte. The rest of it is the number of the first byte of the map.
        const GROUP: u8 = 1 << 0;
        let &[count, group_period, control, ref map @ ..] =
            find_element(self.elements, element::TRAFFIC)?
        else {
            return None;
        };
        (count < group_period && !map.is_empty()).then_some(Traffic {
            group_period,
            first: control & !GROUP,
            map,
        })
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
    /// The source, if it may be someone behind us.
    pub fourth: Option<MacAddr>,
    /// Goes between the header and the payload.
    pub encapsulation: [u8; 8],
    pub payload: &'a [u8],
}

impl<'a> Outgoing<'a> {
    /// Addresses a frame to the one it names, through `access_point`. `None` if it is too short,
    /// not an Ethernet II frame, or from someone other than `station` when we are no bridge.
    pub fn from_ethernet(
        frame: &'a [u8],
        role: Role,
        station: MacAddr,
        access_point: MacAddr,
    ) -> Option<Self> {
        /// Smaller values are lengths.
        const FIRST_TYPE: u16 = 0x600;
        let (ethernet, payload) = EthernetHeader::ref_from_prefix(frame).ok()?;
        // The key exchange is always between us and the access point.
        let role = match ethernet.kind {
            EAPOL => Role::Station,
            _ => role,
        };
        let is_ours = ethernet.source == station;
        if u16::from_be_bytes(ethernet.kind) < FIRST_TYPE || (role == Role::Station && !is_ours) {
            return None;
        }
        let mut encapsulation = [0; 8];
        encapsulation[..6].copy_from_slice(&SNAP);
        encapsulation[6..].copy_from_slice(&ethernet.kind);
        let (flags, fourth) = match role {
            Role::Station => (flags::TO_NETWORK, None),
            Role::Bridge => (BOTH_WAYS, Some(ethernet.source)),
        };
        Some(Self {
            header: Header {
                kind: Kind::Data as u8,
                flags,
                duration: U16::ZERO,
                receiver: access_point,
                transmitter: station,
                third: ethernet.destination,
                sequence: U16::ZERO,
            },
            fourth,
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

#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct BarFrameWire {
    kind: u8,
    flags: u8,
    duration: U16,
    receiver: MacAddr,
    transmitter: MacAddr,
    control: U16,
    start: U16,
}

impl BlockAckRequest {
    pub fn parse(frame: &[u8]) -> Option<Self> {
        const KIND: u8 = 0x84;
        let (wire, _) = BarFrameWire::ref_from_prefix(frame).ok()?;
        (wire.kind == KIND).then_some(Self {
            receiver: wire.receiver,
            transmitter: wire.transmitter,
            stream: (wire.control.get() >> 12) as u8,
            start: wire.start.get() >> 4,
        })
    }
}

/// Marks a frame with four addresses.
const BOTH_WAYS: u8 = flags::TO_NETWORK | flags::FROM_NETWORK;

/// The QoS stream of a received data frame, if it has one. `body` is what follows `header`.
pub fn qos_stream(header: &Header, body: &[u8]) -> Option<u8> {
    let fourth_len = match header.flags & BOTH_WAYS {
        BOTH_WAYS => size_of::<MacAddr>(),
        _ => 0,
    };
    (header.kind == Kind::QosData as u8)
        .then(|| body.get(fourth_len).map(|control| control & 0xF))
        .flatten()
}

/// What a data frame from an access point carries.
#[derive(Debug, PartialEq, Eq)]
pub struct Data<'a> {
    pub destination: MacAddr,
    pub source: MacAddr,
    pub stream: Option<u8>,
    /// Still encrypted, if the header says so.
    pub body: &'a mut [u8],
}

impl<'a> Data<'a> {
    /// `None` if this is something else, a fragment, or in a format we never agree to.
    pub fn parse(header: &Header, body: &'a mut [u8]) -> Option<Self> {
        const FRAGMENT: u16 = 0xF;
        /// Several Ethernet frames in one.
        const AGGREGATE: u8 = 1 << 7;
        if header.flags & flags::MORE_FRAGMENTS != 0 || header.sequence.get() & FRAGMENT != 0 {
            return None;
        }
        let stream = qos_stream(header, body);
        let (destination, source, body) = match header.flags & BOTH_WAYS {
            flags::FROM_NETWORK => (header.receiver, header.third, body),
            BOTH_WAYS => {
                let (&mut source, body) = body.split_first_chunk_mut()?;
                (header.third, source, body)
            }
            _ => return None,
        };
        let body = match Kind::try_from(header.kind).ok()? {
            Kind::Data => body,
            Kind::QosData => {
                let (qos, body) = body.split_first_chunk_mut::<2>()?;
                if header.flags & flags::ORDER != 0 || qos[0] & AGGREGATE != 0 {
                    return None;
                }
                body
            }
            _ => return None,
        };
        Some(Self {
            destination,
            source,
            stream,
            body,
        })
    }
}

/// Whether a data frame has the format that `role` calls for.
///
/// To a bridge, the access point sends frames for everyone twice: once for all its stations, and
/// once for the bridge with four addresses.
pub fn fits_role(header: &Header, kind: [u8; 2], role: Role) -> bool {
    let has_four = header.flags & BOTH_WAYS == BOTH_WAYS;
    match role {
        Role::Station => !has_four,
        Role::Bridge => has_four || !is_group(header.receiver) || kind == EAPOL,
    }
}

/// Splits the unencrypted data of a frame into its Ethernet type and payload.
pub fn payload(data: &[u8]) -> Option<([u8; 2], &[u8])> {
    let (kind, payload) = data.strip_prefix(&SNAP)?.split_first_chunk()?;
    Some((*kind, payload))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::prelude::rust_2024::*;

    const AP: MacAddr = [2, 0, 0, 0, 0, 1];
    const STATION: MacAddr = [2, 0, 0, 0, 0, 2];
    const FAR: MacAddr = [2, 0, 0, 0, 0, 3];

    /// The way out and back changes nothing but the direction.
    #[test]
    fn carries_ethernet_frames() {
        const BEHIND: MacAddr = [2, 0, 0, 0, 0, 9];
        const ARP: [u8; 2] = [0x08, 0x06];
        let ethernet =
            |source: MacAddr, kind: [u8; 2]| [&FAR[..], &source, &kind, b"payload"].concat();
        let send = |source: MacAddr, kind: [u8; 2], role| {
            let frame = ethernet(source, kind);
            Outgoing::from_ethernet(&frame, role, STATION, AP)
                .map(|sent| (sent.header, sent.fourth, sent.encapsulation))
        };
        assert_eq!(send(BEHIND, ARP, Role::Station), None);
        assert_eq!(send(BEHIND, EAPOL, Role::Bridge), None);
        assert_eq!(
            send(STATION, EAPOL, Role::Bridge),
            send(STATION, EAPOL, Role::Station)
        );

        for (source, role) in [(STATION, Role::Station), (BEHIND, Role::Bridge)] {
            let (header, fourth, encapsulation) = send(source, ARP, role).unwrap();
            assert_eq!(encapsulation, [0xAA, 0xAA, 3, 0, 0, 0, 0x08, 0x06]);
            assert_eq!((header.receiver, header.transmitter), (AP, STATION));
            assert_eq!((header.third, fourth.unwrap_or(STATION)), (FAR, source));

            let answer = Header {
                flags: fourth.map_or(flags::FROM_NETWORK, |_| BOTH_WAYS),
                receiver: STATION,
                transmitter: AP,
                third: fourth.map_or(FAR, |_| BEHIND),
                ..header
            };
            let mut body = [fourth.map_or(&[][..], |_| &FAR), b"rest"].concat();
            let expected = Data {
                destination: source,
                source: FAR,
                stream: None,
                body: &mut b"rest".to_vec(),
            };
            assert_eq!(Data::parse(&answer, &mut body), Some(expected));
            assert!(fits_role(&answer, ARP, role));

            let fragment = Header {
                sequence: U16::new(1),
                ..answer
            };
            assert_eq!(Data::parse(&fragment, &mut body), None);
        }
    }

    /// The access point sends a bridge its own copy of frames for everyone.
    #[test]
    fn a_bridge_gets_group_frames_once() {
        let for_everyone = Header {
            flags: flags::FROM_NETWORK,
            receiver: BROADCAST,
            third: FAR,
            ..Header::management(Kind::Data, STATION, AP)
        };
        assert!(fits_role(&for_everyone, [0x08, 0x06], Role::Station));
        assert!(!fits_role(&for_everyone, [0x08, 0x06], Role::Bridge));
        let own_copy = Header {
            flags: BOTH_WAYS,
            receiver: STATION,
            third: BROADCAST,
            ..for_everyone
        };
        assert!(fits_role(&own_copy, [0x08, 0x06], Role::Bridge));
        assert!(!fits_role(&own_copy, [0x08, 0x06], Role::Station));
    }

    #[test]
    fn finds_out_whether_frames_wait() {
        let mut recorded = *include_bytes!("../tests/data/join_beacon.bin");
        let (header, body) = split(&mut recorded).unwrap();
        let Some(Management::Beacon(recorded)) = Management::parse(&header, body) else {
            std::panic!("not a beacon");
        };
        let traffic = recorded.traffic().unwrap();
        assert_eq!(traffic.group_period, 2);
        assert!(!STATION_IDS.into_iter().any(|id| traffic.is_waiting_for(id)));

        let elements = |tim: &'static [u8]| Beacon {
            is_answer: false,
            elements: tim,
            ..recorded
        };
        // The map starts at byte 2. There are also frames for everyone.
        let beacon = elements(&[element::TRAFFIC, 5, 0, 2, 2 | 1, 0x02, 0x80]);
        let traffic = beacon.traffic().unwrap();
        for id in STATION_IDS {
            assert_eq!(traffic.is_waiting_for(id), [17, 31].contains(&id), "{id}");
        }
        // Cut short, or with a count that cannot be.
        for tim in [
            &[element::TRAFFIC, 3, 0, 2, 0][..],
            &[element::TRAFFIC, 4, 2, 2, 0, 0],
            &[element::TRAFFIC, 4, 0, 0, 0, 0],
        ] {
            assert_eq!(elements(tim).traffic(), None);
        }
    }
}
