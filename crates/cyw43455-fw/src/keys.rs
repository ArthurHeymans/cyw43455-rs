//! Which data frames may pass on a link, and their encryption: CCMP with 128-bit keys, the
//! cipher of WPA2.
//!
//! The host does the key exchange and installs the keys here.

use crate::dot11::{self, Data, EthernetHeader, Header, MacAddr, Role, flags, is_group};
use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

/// `brcmf_wsec_key_le`, the argument of the `wsec_key` variable.
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct KeyRequest {
    index: U32,
    len: U32,
    data: [u8; 32],
    pad_1: [u8; 72],
    algorithm: U32,
    flags: U32,
    pad_2: [u8; 12],
    has_receive_counter: U32,
    pad_3: [u8; 4],
    receive_counter_high: U32,
    receive_counter_low: U16,
    pad_4: [u8; 10],
    /// All zero for a group key.
    peer: MacAddr,
}

/// A change to the keys that the host asks for.
#[derive(Clone, PartialEq, Eq)]
pub enum KeyCommand {
    Install {
        slot: Slot,
        key: [u8; 16],
        /// Frames up to this number are old.
        received: u64,
    },
    Remove(Slot),
}

/// Does not show the key.
impl core::fmt::Debug for KeyCommand {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Install { slot, .. } => write!(f, "Install({slot:?})"),
            Self::Remove(slot) => write!(f, "Remove({slot:?})"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// Between us and the access point.
    Pairwise,
    /// For frames to everyone. WPA2 uses the indices 1 to 3.
    Group(GroupIndex),
}

impl GroupIndex {
    pub const fn number(self) -> u8 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupIndex(u8);

impl Slot {
    pub const ALL: [Self; 4] = [
        Self::Pairwise,
        Self::Group(GroupIndex(1)),
        Self::Group(GroupIndex(2)),
        Self::Group(GroupIndex(3)),
    ];

    /// WPA2 only has the pairwise key at index 0. The host removes keys by index alone.
    fn from_index(index: u32) -> Option<Self> {
        match index {
            0 => Some(Self::Pairwise),
            1..=3 => Some(Self::Group(GroupIndex(index as u8))),
            _ => None,
        }
    }
}

impl KeyCommand {
    /// Parses the argument of the `wsec_key` variable. `None` if we do not have the cipher.
    pub fn parse(argument: &[u8]) -> Option<Self> {
        const NONE: u32 = 0;
        const AES_CCM: u32 = 4;
        let (request, _) = KeyRequest::ref_from_prefix(argument).ok()?;
        let slot = Slot::from_index(request.index.get())?;
        match (request.algorithm.get(), request.len.get()) {
            (NONE, _) | (_, 0) => Some(Self::Remove(slot)),
            (AES_CCM, 16) if (slot == Slot::Pairwise) == (request.peer != [0; 6]) => {
                Some(Self::Install {
                    slot,
                    key: *request.data.first_chunk()?,
                    received: match request.has_receive_counter.get() {
                        0 => 0,
                        _ => {
                            u64::from(request.receive_counter_high.get()) << 16
                                | u64::from(request.receive_counter_low.get())
                        }
                    },
                })
            }
            _ => None,
        }
    }
}

/// QoS streams, and one more for frames without QoS. Each counts its frames on its own.
const STREAMS: usize = 17;

fn stream_slot(stream: Option<u8>) -> usize {
    stream.map_or(STREAMS - 1, |stream| usize::from(stream) % (STREAMS - 1))
}

/// Length of the header in front of the encrypted part.
pub const CCMP_HEADER_LEN: usize = 8;
/// Length of the check value behind the encrypted part.
pub const MIC_LEN: usize = 8;

/// Says that a CCMP header has all eight bytes. The index of the key is above it.
const EXTENDED: u8 = 1 << 5;

/// What we keep track of for a key. The hardware has the key itself.
struct Key {
    bytes: [u8; 16],
    /// Removed keys stay until the link ends, so that their counters survive if the host
    /// installs them again: a repeated frame would pass.
    in_use: bool,
    /// Number of the last frame received in each stream.
    received: [u64; STREAMS],
}

impl Key {
    const fn new(bytes: [u8; 16], received: u64) -> Self {
        Self {
            bytes,
            in_use: true,
            received: [received; STREAMS],
        }
    }

    /// Whether a frame with this header is newer than the last one of its stream.
    fn accept(&mut self, stream: Option<u8>, ccmp: [u8; CCMP_HEADER_LEN]) -> bool {
        let number = frame_number(ccmp);
        let last = &mut self.received[stream_slot(stream)];
        let is_new = number > *last;
        if is_new {
            *last = number;
        }
        is_new
    }
}

fn frame_number(ccmp: [u8; CCMP_HEADER_LEN]) -> u64 {
    let [n0, n1, _, _, n2, n3, n4, n5] = ccmp;
    u64::from_le_bytes([n0, n1, n2, n3, n4, n5, 0, 0])
}

/// How to send a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Envelope {
    Plain,
    /// The hardware encrypts what follows this header with the pairwise key.
    Sealed([u8; CCMP_HEADER_LEN]),
}

/// What became of the encryption of a received frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seal {
    /// The hardware found a key, and the check value was right.
    Opened,
    Broken,
}

/// The way data takes over a link. On a secured link nothing but the key exchange passes until
/// there is a key.
pub struct Port {
    pub role: Role,
    secured: bool,
    /// Number of the last encrypted frame sent. It goes on when the key changes: a queued frame
    /// may only get encrypted after that, and a repeated number gives the data away.
    sent: u64,
    pairwise: Option<Key>,
    group: [Option<Key>; 3],
    /// Whether the last frame of the key exchange came encrypted. We answer the same way: if the
    /// access point repeats its last message, it has not installed the new key yet.
    exchange_sealed: bool,
}

impl Port {
    /// `sent` is where [`Self::last_sent`] of the link before got to.
    pub fn new(secured: bool, role: Role, sent: u64) -> Self {
        Self {
            role,
            secured,
            sent,
            pairwise: None,
            group: [const { None }; 3],
            exchange_sealed: false,
        }
    }

    fn key(&mut self, slot: Slot) -> &mut Option<Key> {
        match slot {
            Slot::Pairwise => &mut self.pairwise,
            Slot::Group(GroupIndex(index)) => &mut self.group[usize::from(index) - 1],
        }
    }

    /// Whether a received frame is surely from the access point and new, so that its sequence
    /// number counts. Anyone can send other frames in its name, or repeat an old one with another
    /// sequence number, which the encryption does not cover.
    pub fn trusts(&self, header: &Header, body: &mut [u8], seal: Seal) -> bool {
        !self.secured || self.is_new(header, body, seal).unwrap_or(false)
    }

    fn is_new(&self, header: &Header, body: &mut [u8], seal: Seal) -> Option<bool> {
        let Data { stream, body, .. } = Data::parse(header, body)?;
        let ccmp = body.first_chunk()?;
        let key = match Slot::from_index(u32::from(ccmp[3] >> 6))? {
            Slot::Pairwise => &self.pairwise,
            Slot::Group(GroupIndex(index)) => &self.group[usize::from(index) - 1],
        };
        let is_opened = header.flags & flags::PROTECTED != 0 && seal == Seal::Opened;
        let last = key.as_ref()?.received[stream_slot(stream)];
        Some(is_opened && frame_number(*ccmp) > last)
    }

    pub fn last_sent(&self) -> u64 {
        self.sent
    }

    /// Notes a change of the keys. The caller also has to tell the hardware. Returns whether a
    /// key took the place of another. Frames received before that must not pass any more, or
    /// their numbers would count for the new key.
    pub fn apply(&mut self, command: &KeyCommand) -> bool {
        match *command {
            KeyCommand::Install {
                slot,
                key,
                received,
            } => match self.key(slot) {
                Some(old) if old.bytes == key => {
                    old.in_use = true;
                    false
                }
                old => old.replace(Key::new(key, received)).is_some(),
            },
            KeyCommand::Remove(slot) => {
                if let Some(key) = self.key(slot) {
                    key.in_use = false;
                }
                false
            }
        }
    }

    /// Whether data may pass.
    pub fn is_open(&self) -> bool {
        !self.secured || self.pairwise.as_ref().is_some_and(|key| key.in_use)
    }

    /// How to send a frame with this Ethernet type. `None` if it must not be sent now.
    pub fn envelope(&mut self, kind: [u8; 2]) -> Option<Envelope> {
        let is_plain = kind == dot11::EAPOL && !self.exchange_sealed;
        if !self.secured || is_plain {
            return Some(Envelope::Plain);
        }
        self.pairwise.as_ref().filter(|key| key.in_use)?;
        const LAST_NUMBER: u64 = (1 << 48) - 1;
        if self.sent == LAST_NUMBER {
            return None;
        }
        self.sent += 1;
        let [n0, n1, n2, n3, n4, n5, ..] = self.sent.to_le_bytes();
        // Pairwise keys have index 0.
        Some(Envelope::Sealed([n0, n1, 0, EXTENDED, n2, n3, n4, n5]))
    }

    /// Turns the body of a received data frame into an Ethernet frame. `None` if it must not
    /// pass. `seal` tells what the hardware did, if the frame was encrypted.
    pub fn open<'a>(
        &mut self,
        header: &Header,
        body: &'a mut [u8],
        seal: Seal,
    ) -> Option<(EthernetHeader, &'a [u8])> {
        let Data {
            destination,
            source,
            stream,
            body,
        } = Data::parse(header, body)?;
        let sealed = header.flags & flags::PROTECTED != 0;
        let data = match (self.secured, sealed) {
            (true, true) => self.unwrap(header, stream, body, seal)?,
            (_, false) => &*body,
            (false, true) => return None,
        };
        let (kind, payload) = dot11::payload(data)?;
        let is_exchange = kind == dot11::EAPOL;
        if self.secured && !sealed && (!is_exchange || is_group(header.receiver)) {
            return None;
        }
        // Even a bridge does not pass on the key exchange of others.
        if !dot11::fits_role(header, kind, self.role)
            || (is_exchange && destination != header.receiver)
        {
            return None;
        }
        if is_exchange {
            self.exchange_sealed = sealed;
        }
        let ethernet = EthernetHeader {
            destination,
            source,
            kind,
        };
        Some((ethernet, payload))
    }

    /// Takes the CCMP header and check value off a decrypted body.
    fn unwrap<'a>(
        &mut self,
        header: &Header,
        stream: Option<u8>,
        body: &'a [u8],
        seal: Seal,
    ) -> Option<&'a [u8]> {
        let (&ccmp, rest) = body.split_first_chunk::<CCMP_HEADER_LEN>()?;
        let (data, _) = rest.split_last_chunk::<MIC_LEN>()?;
        let info = ccmp[3];
        let slot = Slot::from_index(u32::from(info >> 6))?;
        if seal != Seal::Opened
            || info & EXTENDED == 0
            || (slot == Slot::Pairwise) == is_group(header.receiver)
        {
            return None;
        }
        self.key(slot)
            .as_mut()
            .filter(|key| key.in_use)?
            .accept(stream, ccmp)
            .then_some(data)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::prelude::rust_2024::*;

    const IP: [u8; 2] = [0x08, 0x00];
    const FROM_AP: Header = Header {
        kind: dot11::Kind::Data as u8,
        flags: flags::FROM_NETWORK,
        duration: U16::ZERO,
        receiver: [2; 6],
        transmitter: [4; 6],
        third: [4; 6],
        sequence: U16::ZERO,
    };

    fn install() -> KeyCommand {
        KeyCommand::Install {
            slot: Slot::Pairwise,
            key: [7; 16],
            received: 0,
        }
    }

    fn plain(kind: [u8; 2]) -> [u8; 9] {
        [0xAA, 0xAA, 3, 0, 0, 0, kind[0], kind[1], 1]
    }

    #[test]
    fn never_repeats_a_frame_number() {
        let mut port = Port::new(true, Role::Station, 0);
        let number = |port: &mut Port| match port.envelope(IP) {
            Some(Envelope::Sealed(header)) => Some(header[0]),
            _ => None,
        };
        assert_eq!(number(&mut port), None);
        port.apply(&install());
        assert_eq!(number(&mut port), Some(1));
        port.apply(&install());
        assert_eq!(number(&mut port), Some(2));
        port.apply(&KeyCommand::Remove(Slot::Pairwise));
        assert_eq!(number(&mut port), None);
        port.apply(&install());
        assert_eq!(number(&mut port), Some(3));
        // The queue may still have frames for the old key.
        let other = KeyCommand::Install {
            slot: Slot::Pairwise,
            key: [8; 16],
            received: 0,
        };
        assert!(port.apply(&other));
        assert_eq!(number(&mut port), Some(4));
    }

    /// Message 3 of 4 again, after we installed the key: our answer to the first got lost.
    #[test]
    fn answers_the_key_exchange_as_it_came() {
        let mut port = Port::new(true, Role::Station, 0);
        let open = |port: &mut Port, kind| {
            port.open(&FROM_AP, &mut plain(kind), Seal::Broken)
                .is_some()
        };
        assert_eq!(port.envelope(IP), None);
        assert!(!open(&mut port, IP));
        assert!(open(&mut port, dot11::EAPOL));
        port.apply(&install());
        assert!(matches!(port.envelope(IP), Some(Envelope::Sealed(_))));
        assert!(!open(&mut port, IP));
        assert!(open(&mut port, dot11::EAPOL));
        assert_eq!(port.envelope(dot11::EAPOL), Some(Envelope::Plain));

        assert_eq!(
            Port::new(false, Role::Station, 0).envelope(IP),
            Some(Envelope::Plain)
        );
    }

    /// The third address names the destination then, and only the receiver was checked.
    #[test]
    fn a_bridge_keeps_the_key_exchange_to_itself() {
        let mut port = Port::new(true, Role::Bridge, 0);
        let mut open = |third| {
            let header = Header {
                flags: flags::FROM_NETWORK | flags::TO_NETWORK,
                third,
                ..FROM_AP
            };
            let mut body = [&[4; 6][..], &plain(dot11::EAPOL)].concat();
            port.open(&header, &mut body, Seal::Broken).is_some()
        };
        assert!(!open([9; 6]));
        assert!(open(FROM_AP.receiver));
    }

    #[test]
    fn only_passes_new_frames_with_a_good_seal() {
        let mut port = Port::new(true, Role::Station, 0);
        port.apply(&install());
        let header = Header {
            flags: FROM_AP.flags | flags::PROTECTED,
            ..FROM_AP
        };
        let sealed = |number: u8| {
            let mut body = [0; 8 + 9 + 8];
            body[..8].copy_from_slice(&[number, 0, 0, EXTENDED, 0, 0, 0, 0]);
            body[8..17].copy_from_slice(&plain(IP));
            body
        };
        let mut open = |number, seal| {
            let is_trusted = port.trusts(&header, &mut sealed(number), seal);
            let mut body = sealed(number);
            let passed = port.open(&header, &mut body, seal);
            assert_eq!(is_trusted, passed.is_some());
            passed.map(|(_, payload)| payload.len())
        };
        assert_eq!(open(5, Seal::Broken), None);
        assert_eq!(open(5, Seal::Opened), Some(1));
        assert_eq!(open(5, Seal::Opened), None);
        assert_eq!(open(4, Seal::Opened), None);
        assert_eq!(open(6, Seal::Opened), Some(1));
    }
}
