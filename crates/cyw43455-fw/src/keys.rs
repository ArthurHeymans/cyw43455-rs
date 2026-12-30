//! Which data frames may pass on a link, and their encryption: CCMP with 128-bit keys, the
//! cipher of WPA2.
//!
//! The host does the key exchange and installs the keys here.

use crate::dot11::{self, EthernetHeader, Header, MacAddr, flags, is_group};
use aes::Aes128;
use ccm::aead::{AeadInOut, KeyInit};
use ccm::consts::{U8, U13};
use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

type Ccm = ccm::Ccm<Aes128, U8, U13>;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupIndex(u8);

impl Slot {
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

struct Key {
    bytes: [u8; 16],
    cipher: Ccm,
    /// Removed keys stay until the link ends, so that their counters survive if the host
    /// installs them again: a repeated frame number gives the data away.
    in_use: bool,
    /// Number of the last frame sent. Never used twice with a key.
    sent: u64,
    /// Number of the last frame received in each stream.
    received: [u64; STREAMS],
}

/// Length of the header in front of the encrypted part.
pub const CCMP_HEADER_LEN: usize = 8;
/// Length of the check value behind the encrypted part.
pub const MIC_LEN: usize = 8;

/// Says that a CCMP header has all eight bytes. The index of the key is above it.
const EXTENDED: u8 = 1 << 5;

/// The part of the header the check value covers. `tid` is the QoS stream, if there is one.
fn authenticated(header: &Header, tid: Option<u8>) -> ([u8; 24], usize) {
    /// The hardware may change these when it sends the frame again.
    const CHANGING_FLAGS: u8 = flags::RETRY | 1 << 4 | 1 << 5;
    /// Subtype bits other than the one for QoS.
    const CHANGING_KIND: u8 = 0x70;
    const FRAGMENT: u16 = 0xF;
    let mut out = [0; 24];
    out[0] = header.kind & !CHANGING_KIND;
    out[1] = header.flags & !CHANGING_FLAGS | flags::PROTECTED;
    out[2..8].copy_from_slice(&header.receiver);
    out[8..14].copy_from_slice(&header.transmitter);
    out[14..20].copy_from_slice(&header.third);
    out[20..22].copy_from_slice(&(header.sequence.get() & FRAGMENT).to_le_bytes());
    match tid {
        Some(tid) => {
            out[22] = tid;
            (out, 24)
        }
        None => (out, 22),
    }
}

fn nonce(header: &Header, tid: Option<u8>, number: u64) -> [u8; 13] {
    let mut out = [0; 13];
    out[0] = tid.unwrap_or(0);
    out[1..7].copy_from_slice(&header.transmitter);
    out[7..].copy_from_slice(&number.to_be_bytes()[2..]);
    out
}

impl Key {
    fn new(key: [u8; 16], received: u64) -> Self {
        Self {
            bytes: key,
            cipher: Ccm::new(&key.into()),
            in_use: true,
            sent: 0,
            received: [received; STREAMS],
        }
    }

    /// Encrypts `body` in place. It must have room for the CCMP header in front of the data and
    /// for the check value behind it.
    fn seal(&mut self, header: &Header, body: &mut [u8]) -> Option<()> {
        let (ccmp, rest) = body.split_first_chunk_mut::<CCMP_HEADER_LEN>()?;
        let (data, mic) = rest.split_last_chunk_mut::<MIC_LEN>()?;
        const LAST_NUMBER: u64 = (1 << 48) - 1;
        if self.sent == LAST_NUMBER {
            return None;
        }
        self.sent += 1;
        let [n0, n1, n2, n3, n4, n5, ..] = self.sent.to_le_bytes();
        // Pairwise keys have index 0.
        *ccmp = [n0, n1, 0, EXTENDED, n2, n3, n4, n5];
        let (aad, aad_len) = authenticated(header, None);
        let tag = self
            .cipher
            .encrypt_inout_detached(
                &nonce(header, None, self.sent).into(),
                &aad[..aad_len],
                data.into(),
            )
            .ok()?;
        mic.copy_from_slice(&tag);
        Some(())
    }

    /// Decrypts `body` in place and returns the data. `None` if it was tampered with or is a
    /// repetition.
    fn open<'a>(
        &mut self,
        header: &Header,
        tid: Option<u8>,
        body: &'a mut [u8],
    ) -> Option<&'a mut [u8]> {
        let (&mut [n0, n1, _, _, n2, n3, n4, n5], rest) = body.split_first_chunk_mut()?;
        let number = u64::from_le_bytes([n0, n1, n2, n3, n4, n5, 0, 0]);
        let received = &mut self.received[stream_slot(tid)];
        if number <= *received {
            return None;
        }
        let (data, mic) = rest.split_last_chunk_mut::<MIC_LEN>()?;
        let (aad, aad_len) = authenticated(header, tid);
        self.cipher
            .decrypt_inout_detached(
                &nonce(header, tid, number).into(),
                &aad[..aad_len],
                (&mut *data).into(),
                &(*mic).into(),
            )
            .ok()?;
        *received = number;
        Some(data)
    }
}

/// How to send a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    Plain,
    /// With [`Port::seal`].
    Sealed,
}

/// The key is missing or used up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CannotSeal;

/// The way data takes over a link. On a secured link nothing but the key exchange passes until
/// there is a key.
pub struct Port {
    secured: bool,
    pairwise: Option<Key>,
    group: [Option<Key>; 3],
    /// Whether the last frame of the key exchange came encrypted. We answer the same way: if the
    /// access point repeats its last message, it has not installed the new key yet.
    exchange_sealed: bool,
}

impl Port {
    pub fn new(secured: bool) -> Self {
        Self {
            secured,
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

    pub fn apply(&mut self, command: KeyCommand) {
        match command {
            KeyCommand::Install {
                slot,
                key,
                received,
            } => match self.key(slot) {
                Some(old) if old.bytes == key => old.in_use = true,
                old => *old = Some(Key::new(key, received)),
            },
            KeyCommand::Remove(slot) => {
                if let Some(key) = self.key(slot) {
                    key.in_use = false;
                }
            }
        }
    }

    fn pairwise(&mut self) -> Option<&mut Key> {
        self.pairwise.as_mut().filter(|key| key.in_use)
    }

    /// How to send a frame with this Ethernet type. `None` if it must not be sent now.
    pub fn protection(&mut self, kind: [u8; 2]) -> Option<Protection> {
        let has_key = self.pairwise().is_some();
        match (self.secured, kind == dot11::EAPOL) {
            (false, _) => Some(Protection::Plain),
            (true, true) if !self.exchange_sealed => Some(Protection::Plain),
            (true, _) => has_key.then_some(Protection::Sealed),
        }
    }

    /// Encrypts the body of a frame to the access point in place. It must have room for the CCMP
    /// header in front of the data and for the check value behind it.
    pub fn seal(&mut self, header: &Header, body: &mut [u8]) -> Result<(), CannotSeal> {
        self.pairwise()
            .and_then(|key| key.seal(header, body))
            .ok_or(CannotSeal)
    }

    /// Turns the body of a received data frame into an Ethernet frame. `None` if it must not
    /// pass.
    pub fn open<'a>(
        &mut self,
        header: &Header,
        body: &'a mut [u8],
    ) -> Option<(EthernetHeader, &'a [u8])> {
        let (stream, body) = dot11::data_body(header, body)?;
        let sealed = header.flags & flags::PROTECTED != 0;
        let data = match (self.secured, sealed) {
            (true, true) => self.unseal(header, stream, body)?,
            (_, false) => body,
            (false, true) => return None,
        };
        let (ethernet, payload) = dot11::to_ethernet(header, data)?;
        let is_exchange = ethernet.kind == dot11::EAPOL;
        if self.secured && !sealed && (!is_exchange || is_group(header.receiver)) {
            return None;
        }
        if is_exchange {
            self.exchange_sealed = sealed;
        }
        Some((ethernet, payload))
    }

    fn unseal<'a>(
        &mut self,
        header: &Header,
        stream: Option<u8>,
        body: &'a mut [u8],
    ) -> Option<&'a mut [u8]> {
        let info = *body.get(3)?;
        if info & EXTENDED == 0 {
            return None;
        }
        let slot = Slot::from_index(u32::from(info >> 6))?;
        if (slot == Slot::Pairwise) == is_group(header.receiver) {
            return None;
        }
        self.key(slot)
            .as_mut()
            .filter(|key| key.in_use)?
            .open(header, stream, body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CCMP test vector of IEEE 802.11 (annex M.6.4).
    const KEY: [u8; 16] = [
        0xC9, 0x7C, 0x1F, 0x67, 0xCE, 0x37, 0x11, 0x85, 0x51, 0x4A, 0x8A, 0x19, 0xF2, 0xBD, 0xD5,
        0x2F,
    ];
    const NUMBER: u64 = 0xB503_9776_E70C;
    const HEADER: [u8; 24] = [
        0x08, 0x48, 0xC3, 0x2C, 0x0F, 0xD2, 0xE1, 0x28, 0xA5, 0x7C, 0x50, 0x30, 0xF1, 0x84, 0x44,
        0x08, 0xAB, 0xAE, 0xA5, 0xB8, 0xFC, 0xBA, 0x80, 0x33,
    ];
    const PLAIN: [u8; 20] = [
        0xF8, 0xBA, 0x1A, 0x55, 0xD0, 0x2F, 0x85, 0xAE, 0x96, 0x7B, 0xB6, 0x2F, 0xB6, 0xCD, 0xA8,
        0xEB, 0x7E, 0x78, 0xA0, 0x50,
    ];
    const SEALED: [u8; 36] = [
        0x0C, 0xE7, 0x00, 0x20, 0x76, 0x97, 0x03, 0xB5, 0xF3, 0xD0, 0xA2, 0xFE, 0x9A, 0x3D, 0xBF,
        0x23, 0x42, 0xA6, 0x43, 0xE4, 0x32, 0x46, 0xE8, 0x0C, 0x3C, 0x04, 0xD0, 0x19, 0x78, 0x45,
        0xCE, 0x0B, 0x16, 0xF9, 0x76, 0x23,
    ];

    #[test]
    fn matches_the_standard() {
        let header = Header::ref_from_bytes(&HEADER).unwrap();
        let mut key = Key::new(KEY, 0);
        key.sent = NUMBER - 1;
        let mut body = [0; 36];
        body[8..28].copy_from_slice(&PLAIN);
        key.seal(header, &mut body).unwrap();
        assert_eq!(body, SEALED);

        assert_eq!(
            key.open(header, None, &mut body).as_deref(),
            Some(&PLAIN[..])
        );
        // The same frame again, and a changed one.
        assert!(key.open(header, None, &mut SEALED.clone()).is_none());
        let mut changed = SEALED;
        changed[20] ^= 1;
        assert!(Key::new(KEY, 0).open(header, None, &mut changed).is_none());
    }

    fn install() -> KeyCommand {
        KeyCommand::Install {
            slot: Slot::Pairwise,
            key: KEY,
            received: 0,
        }
    }

    #[test]
    fn never_repeats_a_frame_number() {
        let header = Header::ref_from_bytes(&HEADER).unwrap();
        let mut port = Port::new(true);
        let send = |port: &mut Port| {
            let mut body = [0; 36];
            port.seal(header, &mut body).map(|()| body[0])
        };
        assert_eq!(send(&mut port), Err(CannotSeal));
        port.apply(install());
        assert_eq!(send(&mut port), Ok(1));
        port.apply(install());
        assert_eq!(send(&mut port), Ok(2));
        port.apply(KeyCommand::Remove(Slot::Pairwise));
        assert_eq!(send(&mut port), Err(CannotSeal));
        port.apply(install());
        assert_eq!(send(&mut port), Ok(3));
    }

    /// Message 3 of 4 again, after we installed the key: our answer to the first got lost.
    #[test]
    fn answers_the_key_exchange_as_it_came() {
        const IP: [u8; 2] = [0x08, 0x00];
        let header = Header {
            flags: flags::FROM_NETWORK,
            receiver: [2; 6],
            ..*Header::ref_from_bytes(&HEADER).unwrap()
        };
        let header = Header {
            sequence: U16::new(0),
            ..header
        };
        let plain = |kind: [u8; 2]| [0xAA, 0xAA, 3, 0, 0, 0, kind[0], kind[1], 1];

        let mut port = Port::new(true);
        assert_eq!(port.protection(IP), None);
        assert!(port.open(&header, &mut plain(IP)).is_none());
        assert!(port.open(&header, &mut plain(dot11::EAPOL)).is_some());
        port.apply(install());
        assert_eq!(port.protection(IP), Some(Protection::Sealed));
        assert!(port.open(&header, &mut plain(IP)).is_none());
        assert!(port.open(&header, &mut plain(dot11::EAPOL)).is_some());
        assert_eq!(port.protection(dot11::EAPOL), Some(Protection::Plain));

        assert_eq!(Port::new(false).protection(IP), Some(Protection::Plain));
    }
}
