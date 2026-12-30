//! Scan requests from the host ("escan") and the results we report.

use crate::tx::MacAddr;
use zerocopy::little_endian::{I16, U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// A 2.4 GHz channel, 1 to 13.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel(u8);

impl Channel {
    pub const MAX: u8 = 13;

    pub const fn new(number: u8) -> Option<Self> {
        match number {
            1..=Self::MAX => Some(Self(number)),
            _ => None,
        }
    }

    pub const fn number(self) -> u8 {
        self.0
    }

    /// The channel at 20 MHz, as the host and the microcode encode it.
    pub const fn chanspec(self) -> u16 {
        0x1000 | self.0 as u16
    }

    /// `None` for other bands and wider channels.
    pub fn from_chanspec(chanspec: u16) -> Option<Self> {
        let [number, _] = chanspec.to_le_bytes();
        Self::new(number).filter(|channel| channel.chanspec() == chanspec)
    }
}

/// Channels still to visit, lowest first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChannelSet(u16);

impl ChannelSet {
    /// Every channel this firmware can receive on.
    pub const ALL: Self = Self(((1 << Channel::MAX) - 1) << 1);

    pub fn insert(&mut self, channel: Channel) {
        self.0 |= 1 << channel.0;
    }

    pub fn pop(&mut self) -> Option<Channel> {
        let channel = Channel::new(self.0.trailing_zeros() as u8)?;
        self.0 &= !(1 << channel.0);
        Some(channel)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanRequest {
    /// The host's number for this scan. Every result repeats it.
    pub sync_id: u16,
    pub channels: ChannelSet,
    pub dwell_ms: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanCommand {
    Start(ScanRequest),
    Abort,
}

/// Fixed part of version 1 of the request. Channels and SSIDs follow.
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct EscanParams {
    version: U32,
    action: U16,
    sync_id: U16,
    ssid_len: U32,
    ssid: [u8; 32],
    bssid: MacAddr,
    bss_type: u8,
    scan_type: u8,
    probes: U32,
    active_ms: U32,
    passive_ms: U32,
    home_ms: U32,
    channel_count: U16,
    ssid_count: U16,
}

impl ScanCommand {
    /// Parses the argument of the `escan` variable. `default_dwell_ms` applies if it does not
    /// say how long to listen.
    pub fn parse(argument: &[u8], default_dwell_ms: u32) -> Option<Self> {
        const VERSION: u32 = 1;
        const START: u16 = 1;
        const ABORT: u16 = 3;
        const DEFAULT: u32 = u32::MAX;
        const MAX_DWELL_MS: u32 = 500;

        let (params, rest) = EscanParams::ref_from_prefix(argument).ok()?;
        if params.version.get() != VERSION {
            return None;
        }
        match params.action.get() {
            START => {}
            ABORT => return Some(Self::Abort),
            _ => return None,
        }
        let (listed, _) =
            <[U16]>::ref_from_prefix_with_elems(rest, usize::from(params.channel_count.get()))
                .ok()?;
        let mut channels = ChannelSet::default();
        // Channels of other bands are skipped: we do not offer them, but the host may ask.
        listed
            .iter()
            .filter_map(|chanspec| Channel::from_chanspec(chanspec.get()))
            .for_each(|channel| channels.insert(channel));
        Some(Self::Start(ScanRequest {
            sync_id: params.sync_id.get(),
            channels: if listed.is_empty() {
                ChannelSet::ALL
            } else {
                channels
            },
            dwell_ms: match params.passive_ms.get() {
                0 | DEFAULT => default_dwell_ms,
                ms => ms,
            }
            .min(MAX_DWELL_MS),
        }))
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

impl<'a> Beacon<'a> {
    /// Parses an 802.11 frame without FCS. `None` if it is another kind of frame.
    pub fn parse(frame: &'a [u8]) -> Option<Self> {
        const BEACON: u8 = 0x80;
        const PROBE_RESPONSE: u8 = 0x50;
        const HEADER_LEN: usize = 24;
        /// Timestamp, interval and capability.
        const FIXED_LEN: usize = 12;

        if !matches!(frame.first(), Some(&(BEACON | PROBE_RESPONSE))) {
            return None;
        }
        let body = frame.get(HEADER_LEN..)?;
        let (fixed, elements) = body.split_at_checked(FIXED_LEN)?;
        let complete = Elements(elements).map(|(_, data)| 2 + data.len()).sum();
        Some(Self {
            bssid: *frame[16..].first_chunk()?,
            interval: u16::from_le_bytes([fixed[8], fixed[9]]),
            capability: u16::from_le_bytes([fixed[10], fixed[11]]),
            elements: &elements[..complete],
        })
    }

    fn element(&self, id: u8) -> Option<&'a [u8]> {
        Elements(self.elements).find_map(|(found, data)| (found == id).then_some(data))
    }

    /// Whether the sender is on `channel`, as far as it says. We also hear its neighbours.
    pub fn is_on(&self, channel: Channel) -> bool {
        const DS_PARAMETER: u8 = 3;
        self.element(DS_PARAMETER)
            .and_then(|data| data.first())
            .is_none_or(|&number| number == channel.number())
    }

    /// Whether it tells the name of the network. Beacons of hidden networks do not.
    pub fn is_named(&self) -> bool {
        self.ssid().iter().any(|&byte| byte != 0)
    }

    pub fn ssid(&self) -> &'a [u8] {
        const SSID: u8 = 0;
        self.element(SSID)
            .filter(|ssid| ssid.len() <= 32)
            .unwrap_or(&[])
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

/// `brcmf_escan_result_le` with one `brcmf_bss_info_le`. The elements follow.
#[derive(IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
struct EscanHeader {
    total_len: U32,
    version: U32,
    sync_id: U16,
    bss_count: U16,
}

#[derive(IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
struct EscanResult {
    header: EscanHeader,
    bss: BssInfo,
}

#[derive(IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
struct BssInfo {
    version: U32,
    length: U32,
    bssid: MacAddr,
    beacon_period: U16,
    capability: U16,
    ssid_len: u8,
    ssid: [u8; 32],
    pad_rates: u8,
    rate_count: U32,
    rates: [u8; 16],
    chanspec: U16,
    atim_window: U16,
    dtim_period: u8,
    pad_rssi: u8,
    rssi: I16,
    noise: i8,
    ht_capable: u8,
    pad_ht: [u8; 2],
    ht_capabilities: U32,
    control_channel: u8,
    pad_reserved: [u8; 3],
    reserved: U32,
    flags: u8,
    reserved_2: [u8; 3],
    basic_mcs: [u8; 16],
    elements_offset: U16,
    pad_elements: [u8; 2],
    elements_len: U32,
    snr: U16,
    pad_end: [u8; 2],
}

/// `version` of the BSS record and the result.
const BSS_VERSION: u32 = 109;

/// Writes the data of an escan event that reports `beacon`. `None` if it does not fit.
pub fn write_result(
    out: &mut [u8],
    sync_id: u16,
    beacon: &Beacon,
    channel: Channel,
    rssi: i16,
) -> Option<usize> {
    let ssid = beacon.ssid();
    let mut padded_ssid = [0; 32];
    padded_ssid[..ssid.len()].copy_from_slice(ssid);
    let bss_len = size_of::<BssInfo>() + beacon.elements.len();
    let total_len = size_of::<EscanHeader>() + bss_len;
    let (header, elements) = out
        .get_mut(..total_len)?
        .split_at_mut(size_of::<EscanResult>());
    elements.copy_from_slice(beacon.elements);
    EscanResult {
        header: EscanHeader {
            total_len: U32::new(total_len as u32),
            version: U32::new(BSS_VERSION),
            sync_id: U16::new(sync_id),
            bss_count: U16::new(1),
        },
        bss: BssInfo {
            version: U32::new(BSS_VERSION),
            length: U32::new(bss_len as u32),
            bssid: beacon.bssid,
            beacon_period: U16::new(beacon.interval),
            capability: U16::new(beacon.capability),
            ssid_len: ssid.len() as u8,
            ssid: padded_ssid,
            pad_rates: 0,
            rate_count: U32::ZERO,
            rates: [0; 16],
            chanspec: U16::new(channel.chanspec()),
            atim_window: U16::ZERO,
            dtim_period: 0,
            pad_rssi: 0,
            rssi: I16::new(rssi),
            noise: 0,
            ht_capable: 0,
            pad_ht: [0; 2],
            ht_capabilities: U32::ZERO,
            control_channel: channel.number(),
            pad_reserved: [0; 3],
            reserved: U32::ZERO,
            flags: 0,
            reserved_2: [0; 3],
            basic_mcs: [0; 16],
            elements_offset: U16::new(size_of::<BssInfo>() as u16),
            pad_elements: [0; 2],
            elements_len: U32::new(beacon.elements.len() as u32),
            snr: U16::ZERO,
            pad_end: [0; 2],
        },
    }
    .write_to(header)
    .ok()?;
    Some(total_len)
}

/// Writes the data of the event that ends a scan.
pub fn write_end(out: &mut [u8], sync_id: u16) -> Option<usize> {
    EscanHeader {
        total_len: U32::new(size_of::<EscanHeader>() as u32),
        version: U32::new(BSS_VERSION),
        sync_id: U16::new(sync_id),
        bss_count: U16::ZERO,
    }
    .write_to_prefix(out)
    .ok()?;
    Some(size_of::<EscanHeader>())
}
