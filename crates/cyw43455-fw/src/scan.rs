//! Scan requests from the host ("escan") and the results we report.

use crate::dot11::{Beacon, MacAddr};
use zerocopy::little_endian::{I16, U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// A 2.4 GHz channel, 1 to 13.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel(u8);

impl Channel {
    pub const MAX: u8 = 13;
    pub const FIRST: Self = Self(1);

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

/// `brcmf_escan_result_le`. Records follow.
#[derive(IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
struct EscanHeader {
    total_len: U32,
    version: U32,
    sync_id: U16,
    bss_count: U16,
}

/// `brcmf_bss_info_le`. The elements follow.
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

/// Writes the record of an access point. `None` if it does not fit.
pub fn write_network(
    out: &mut [u8],
    beacon: &Beacon,
    channel: Channel,
    rssi: i16,
) -> Option<usize> {
    let ssid = beacon.ssid();
    let mut padded_ssid = [0; 32];
    padded_ssid[..ssid.len()].copy_from_slice(ssid);
    let len = size_of::<BssInfo>() + beacon.elements.len();
    let (record, elements) = out.get_mut(..len)?.split_at_mut(size_of::<BssInfo>());
    elements.copy_from_slice(beacon.elements);
    BssInfo {
        version: U32::new(BSS_VERSION),
        length: U32::new(len as u32),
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
    }
    .write_to(record)
    .ok()?;
    Some(len)
}

/// Writes the data of an escan event that reports `beacon`. `None` if it does not fit.
pub fn write_result(
    out: &mut [u8],
    sync_id: u16,
    beacon: &Beacon,
    channel: Channel,
    rssi: i16,
) -> Option<usize> {
    let (header, record) = out.split_at_mut_checked(size_of::<EscanHeader>())?;
    let total_len = header.len() + write_network(record, beacon, channel, rssi)?;
    escan_header(total_len, sync_id, 1).write_to(header).ok()?;
    Some(total_len)
}

fn escan_header(total_len: usize, sync_id: u16, bss_count: u16) -> EscanHeader {
    EscanHeader {
        total_len: U32::new(total_len as u32),
        version: U32::new(BSS_VERSION),
        sync_id: U16::new(sync_id),
        bss_count: U16::new(bss_count),
    }
}

/// Writes the data of the event that ends a scan.
pub fn write_end(out: &mut [u8], sync_id: u16) -> Option<usize> {
    let len = size_of::<EscanHeader>();
    escan_header(len, sync_id, 0).write_to_prefix(out).ok()?;
    Some(len)
}
