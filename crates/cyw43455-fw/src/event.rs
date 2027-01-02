//! Firmware events: Ethernet frames with Broadcom's own EtherType, sent to `brcmfmac`.

use crate::bcdc::DataHeader;
use crate::dot11::MacAddr;
use zerocopy::big_endian::{U16, U32};
use zerocopy::{Immutable, IntoBytes, KnownLayout};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum EventCode {
    SetSsid = 0,
    DeauthenticatedByPeer = 6,
    DisassociatedByPeer = 12,
    Link = 16,
    EscanResult = 69,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum EventStatus {
    Success = 0,
    Failed = 1,
    NoNetworks = 3,
    Aborted = 4,
    Partial = 8,
}

#[derive(IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
struct EventHeader {
    bcdc: DataHeader,
    destination: MacAddr,
    source: MacAddr,
    ethertype: U16,
    subtype: U16,
    length: U16,
    header_version: u8,
    oui: [u8; 3],
    user_subtype: U16,
    version: U16,
    flags: U16,
    event: U32,
    status: U32,
    reason: U32,
    auth_type: U32,
    data_len: U32,
    address: MacAddr,
    interface_name: [u8; 16],
    interface: u8,
    bss_config: u8,
}

pub const EVENT_HEADER_LEN: usize = size_of::<EventHeader>();

/// What an event says besides its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub code: EventCode,
    pub status: EventStatus,
    pub reason: u32,
    /// Only for [`EventCode::Link`]: whether the link is up.
    pub link_up: bool,
    /// The station it is about.
    pub address: MacAddr,
}

/// Writes an event for the host interface `station` into `out`. `fill` writes its data and
/// returns the length.
///
/// Returns the length of the frame, or `None` if it does not fit.
pub fn write_event(
    out: &mut [u8],
    station: MacAddr,
    event: Event,
    fill: impl FnOnce(&mut [u8]) -> Option<usize>,
) -> Option<usize> {
    const ETHERTYPE_LINK_CONTROL: u16 = 0x886C;
    const VENDOR_SUBTYPE_LONG: u16 = 0x8001;
    const BROADCOM_OUI: [u8; 3] = [0x00, 0x10, 0x18];
    const USER_SUBTYPE_EVENT: u16 = 1;

    let (header, data) = out.split_at_mut_checked(EVENT_HEADER_LEN)?;
    let data_len = fill(data)?;
    let total_len = EVENT_HEADER_LEN.checked_add(data_len)?;
    let length = u16::try_from(total_len).ok()?;
    let data_len_u32 = u32::try_from(data_len).ok()?;
    let mut interface_name = [0; 16];
    interface_name[..3].copy_from_slice(b"wl0");
    EventHeader {
        bcdc: DataHeader::for_interface(0),
        destination: station,
        source: station,
        ethertype: U16::new(ETHERTYPE_LINK_CONTROL),
        subtype: U16::new(VENDOR_SUBTYPE_LONG),
        length: U16::new(length),
        header_version: 0,
        oui: BROADCOM_OUI,
        user_subtype: U16::new(USER_SUBTYPE_EVENT),
        version: U16::new(2),
        flags: U16::new(u16::from(event.link_up)),
        event: U32::new(event.code as u32),
        status: U32::new(event.status as u32),
        reason: U32::new(event.reason),
        auth_type: U32::ZERO,
        data_len: U32::new(data_len_u32),
        address: event.address,
        interface_name,
        interface: 0,
        bss_config: 0,
    }
    .write_to(header)
    .ok()?;
    Some(total_len)
}
