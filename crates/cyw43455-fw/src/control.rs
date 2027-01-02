//! Answers the commands of `brcmfmac`.
//!
//! Anything this firmware does not do is refused as unsupported, which makes the driver turn
//! the feature off. Settings that only tune behavior we do not have yet are accepted.

use crate::bcdc::{Command, CommandError, Direction, Target};
use crate::dot11::{Beacon, MacAddr, Role};
use crate::event::EventCode;
use crate::keys::KeyCommand;
use crate::scan::{self, Channel, ScanCommand};
use crate::spectrum::Spectrum;
use crate::station::{JoinRequest, Station};
use heapless::Vec;
use zerocopy::little_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes};

/// Identity of the chip, as measured on it.
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct RevisionInfo {
    pub vendor: U32,
    pub device: U32,
    pub radio_revision: U32,
    pub chip_revision: U32,
    pub core_revision: U32,
    pub board: U32,
    pub board_vendor: U32,
    pub board_revision: U32,
    pub driver_revision: U32,
    pub microcode_revision: U32,
    pub bus: U32,
    pub chip: U32,
    pub phy_type: U32,
    pub phy_revision: U32,
    pub analog_revision: U32,
    pub chip_package: U32,
    pub nvram_revision: U32,
}

/// Work a command asks the rest of the firmware to do.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "short-lived, and there is no heap"
)]
pub enum Request {
    Scan(ScanCommand),
    SetAddress(MacAddr),
    /// The security element for the association request.
    SetSecurity(Vec<u8, 64>),
    ChangeKey(KeyCommand),
    SetRole(Role),
    /// Whether to sleep when there is nothing to do.
    SetPowerSave(bool),
    /// After how many milliseconds without traffic.
    SetIdleTime(u32),
    Join(JoinRequest),
    Leave,
}

/// `brcmfmac` takes the word after the last space as the version.
const VERSION: &[u8] =
    concat!("wl0: cyw43455-rs version ", env!("CARGO_PKG_VERSION"), "\n").as_bytes();

/// One bit per event code.
const EVENT_MASK_LEN: usize = 27;

pub struct Control {
    revision: RevisionInfo,
    event_mask: [u8; EVENT_MASK_LEN],
    /// How long a scan listens on each channel unless it says otherwise.
    passive_dwell_ms: u32,
    /// How stations prove who they are (`WPA_AUTH_*`). The host reads it back.
    key_management: [u8; 4],
    /// The ciphers in use (`wsec`). The host reads it back.
    ciphers: [u8; 4],
    role: Role,
    /// The host puts several frames into one transfer, with one more header each.
    gets_bundles: bool,
}

/// Copies `value` to the start of the answer.
fn answer(out: &mut [u8], value: &[u8]) -> Result<(), CommandError> {
    out.get_mut(..value.len())
        .ok_or(CommandError::BufferTooShort)?
        .copy_from_slice(value);
    Ok(())
}

const BAND_5G: u32 = 1;
const BAND_2G: u32 = 2;

impl Control {
    pub fn new(revision: RevisionInfo) -> Self {
        Self {
            revision,
            event_mask: [0; EVENT_MASK_LEN],
            // Longer than the usual 102 ms between beacons.
            passive_dwell_ms: 110,
            key_management: [0; 4],
            ciphers: [0; 4],
            role: Role::default(),
            gets_bundles: false,
        }
    }

    pub const fn gets_bundles(&self) -> bool {
        self.gets_bundles
    }

    pub fn wants(&self, event: EventCode) -> bool {
        let code = event as usize;
        self.event_mask[code / 8] & 1 << (code % 8) != 0
    }

    /// Runs one command. A GET writes its answer to `out`.
    pub fn handle(
        &mut self,
        command: &Command,
        station: &Station,
        out: &mut [u8],
    ) -> Result<Option<Request>, CommandError> {
        match (command.direction, command.target) {
            (Direction::Get, Target::Number(number)) => {
                self.get_number(number, station, out).map(|()| None)
            }
            (Direction::Get, Target::Variable(name)) => self
                .get_variable(name, command.argument, station, out)
                .map(|()| None),
            (Direction::Set, Target::Number(number)) => self.set_number(number, command.argument),
            (Direction::Set, Target::Variable(name)) => self.set_variable(name, command.argument),
        }
    }

    fn get_number(
        &self,
        number: u32,
        station: &Station,
        out: &mut [u8],
    ) -> Result<(), CommandError> {
        const GET_VERSION: u32 = 1;
        const GET_BSSID: u32 = 23;
        const GET_REVISION_INFO: u32 = 98;
        const GET_NETWORK: u32 = 136;
        const GET_BANDS: u32 = 140;

        /// Selects the 802.11ac chanspec format.
        const INTERFACE_VERSION: u32 = 2;

        match number {
            GET_VERSION => answer(out, U32::new(INTERFACE_VERSION).as_bytes()),
            GET_REVISION_INFO => answer(out, self.revision.as_bytes()),
            GET_BSSID => {
                let ap = station.link().ok_or(CommandError::NotAssociated)?;
                answer(out, &ap.bssid)
            }
            GET_NETWORK => {
                /// The record follows the buffer length, which the host fills in.
                const RECORD: usize = 4;
                let record = out.get_mut(RECORD..).ok_or(CommandError::BufferTooShort)?;
                let (ap, details) = station
                    .link()
                    .zip(station.details())
                    .ok_or(CommandError::NotAssociated)?;
                let beacon = Beacon {
                    is_answer: false,
                    bssid: ap.bssid,
                    timestamp: 0,
                    interval: details.interval,
                    capability: details.capability,
                    elements: &details.beacon_elements,
                };
                scan::write_network(record, &beacon, ap.spectrum.primary(), details.rssi)
                    .map(|_| ())
                    .ok_or(CommandError::BufferTooShort)
            }
            GET_BANDS => answer(out, [2, BAND_5G, BAND_2G].map(U32::new).as_bytes()),
            _ => Err(CommandError::Unsupported),
        }
    }

    fn get_variable(
        &self,
        name: &[u8],
        // What some of them are about, a number.
        argument: &[u8],
        station: &Station,
        out: &mut [u8],
    ) -> Result<(), CommandError> {
        const WIDTH_20_MHZ: u32 = 1 << 0;
        const WIDTH_80_MHZ: u32 = 1 << 2;
        const CHANNEL_VALID: u32 = 0b11;
        const CHANNEL_RADAR: u32 = 1 << 3;
        /// The host may listen on the channel but not start transmitting on it.
        const CHANNEL_PASSIVE: u32 = 1 << 5;

        /// Default access parameters of the four queues, as stock reports them. We do not use
        /// them: every frame goes through one queue.
        const ACCESS_PARAMETERS: [u8; 16] = [
            0x03, 0xA4, 0, 0, 0x27, 0xA4, 0, 0, 0x42, 0x43, 0x5E, 0, 0x62, 0x32, 0x2F, 0,
        ];

        let number = |value: u32| U32::new(value);
        let about = U32::read_from_prefix(argument).map_or(0, |(value, _)| value.get());
        let details = || station.details().ok_or(CommandError::NotAssociated);
        match name {
            b"cur_etheraddr" => answer(out, &station.address()),
            b"ver" => answer(out, VERSION),
            b"cap" => answer(out, b"sta\0"),
            b"event_msgs" => {
                let len = out.len().min(EVENT_MASK_LEN);
                answer(out, &self.event_mask[..len])
            }
            b"country" => {
                let mut country = [0; 12];
                country[..2].copy_from_slice(b"US");
                country[8..10].copy_from_slice(b"US");
                answer(out, &country)
            }
            // `brcmfmac` reports our channel as one with 802.11n. If we said that we do not have
            // that, Linux would take it for a forbidden channel and leave the network.
            b"nmode" => answer(out, number(1).as_bytes()),
            b"vhtmode" => answer(out, number(1).as_bytes()),
            // If these left out what we use, Linux would leave the network a minute later.
            b"bw_cap" => answer(
                out,
                number(match about {
                    BAND_5G => WIDTH_20_MHZ | WIDTH_80_MHZ,
                    _ => WIDTH_20_MHZ,
                })
                .as_bytes(),
            ),
            b"rxchain" => answer(out, number(1).as_bytes()),
            b"chanspecs" => {
                // The host wants the narrow ones first.
                let narrow = Channel::all().map(Spectrum::narrow);
                let channels = narrow.chain(Channel::all().filter_map(Spectrum::wide));
                let n = channels.clone().count();
                let (count, list) =
                    U32::mut_from_prefix(out).map_err(|_| CommandError::BufferTooShort)?;
                let (entries, _) = <[U32]>::mut_from_prefix_with_elems(list, n)
                    .map_err(|_| CommandError::BufferTooShort)?;
                *count = number(n as u32);
                for (entry, channel) in entries.iter_mut().zip(channels) {
                    *entry = number(u32::from(channel.chanspec()));
                }
                Ok(())
            }
            b"chanspec" => answer(
                out,
                number(u32::from(station.spectrum().chanspec())).as_bytes(),
            ),
            b"wpa_auth" => answer(out, &self.key_management),
            b"wsec" => answer(out, &self.ciphers),
            b"4addr" => answer(out, number(u32::from(self.role == Role::Bridge)).as_bytes()),
            b"assoc_info" => {
                let details = details()?;
                let lens = [
                    &details.request_elements[..],
                    &details.response_elements[..],
                ];
                answer(
                    out,
                    lens.map(|elements| U32::new(elements.len() as u32))
                        .as_bytes(),
                )
            }
            b"assoc_req_ies" => answer(out, &details()?.request_elements),
            b"assoc_resp_ies" => answer(out, &details()?.response_elements),
            b"wme_ac_sta" => answer(out, &ACCESS_PARAMETERS),
            b"per_chan_info" => {
                let radar = match u16::try_from(about)
                    .ok()
                    .and_then(Channel::from_chanspec)
                {
                    Some(channel) if channel.is_shared_with_radar() => CHANNEL_RADAR,
                    _ => 0,
                };
                answer(
                    out,
                    number(CHANNEL_VALID | CHANNEL_PASSIVE | radar).as_bytes(),
                )
            }
            _ => Err(CommandError::Unsupported),
        }
    }

    fn set_variable(
        &mut self,
        name: &[u8],
        argument: &[u8],
    ) -> Result<Option<Request>, CommandError> {
        match name {
            b"cur_etheraddr" => {
                let address = argument.first_chunk().ok_or(CommandError::BufferTooShort)?;
                Ok(Some(Request::SetAddress(*address)))
            }
            b"wpaie" => Vec::from_slice(argument)
                .map(|element| Some(Request::SetSecurity(element)))
                .map_err(|_| CommandError::BadArgument),
            b"wpa_auth" => {
                self.key_management =
                    *argument.first_chunk().ok_or(CommandError::BufferTooShort)?;
                Ok(None)
            }
            // Open, or whatever works. The host handles the keys, so that is open as well.
            b"auth" => match argument.first_chunk() {
                Some([0 | 2, 0, 0, 0]) => Ok(None),
                _ => Err(CommandError::Unsupported),
            },
            // Which ciphers the host will install keys for: none, or AES.
            b"wsec" => match argument.first_chunk() {
                Some(&ciphers @ [0 | 4, 0, 0, 0]) => {
                    self.ciphers = ciphers;
                    Ok(None)
                }
                _ => Err(CommandError::Unsupported),
            },
            b"wsec_key" => KeyCommand::parse(argument)
                .map(|key| Some(Request::ChangeKey(key)))
                .ok_or(CommandError::Unsupported),
            // Ours, for the patch in `tools/linux`. Stock has nothing like it.
            b"4addr" => {
                self.role = match argument.first_chunk() {
                    Some([0, 0, 0, 0]) => Role::Station,
                    Some(_) => Role::Bridge,
                    None => return Err(CommandError::BufferTooShort),
                };
                Ok(Some(Request::SetRole(self.role)))
            }
            b"join" => JoinRequest::parse(argument)
                .map(|join| Some(Request::Join(join)))
                .ok_or(CommandError::BadArgument),
            b"event_msgs" => {
                let len = argument.len().min(EVENT_MASK_LEN);
                self.event_mask = [0; EVENT_MASK_LEN];
                self.event_mask[..len].copy_from_slice(&argument[..len]);
                Ok(None)
            }
            b"escan" => ScanCommand::parse(argument, self.passive_dwell_ms)
                .map(|scan| Some(Request::Scan(scan)))
                .ok_or(CommandError::BadArgument),
            b"bus:rxglom" => {
                self.gets_bundles = argument.first().is_some_and(|&on| on != 0);
                Ok(None)
            }
            // Our bundles have what a Pi 5 asks for.
            b"bus:txglomalign" => Ok(None),
            // Extra elements for probe requests, which we do not send, and for association
            // requests, where access points do not need them.
            b"vndr_ie" => Ok(None),
            // Regulatory data. We have our own channel list and only listen.
            b"clmload" => Ok(None),
            b"mpc" | b"join_pref" | b"bcn_timeout" | b"roam_off" => Ok(None),
            b"pm2_sleep_ret" => {
                /// The access point needs some time to send us what it kept. The host does not
                /// ask for more than the upper limit.
                const IDLE_MS: core::ops::RangeInclusive<u32> = 50..=2000;
                let ms = argument.first_chunk().ok_or(CommandError::BadArgument)?;
                let ms = u32::from_le_bytes(*ms).clamp(*IDLE_MS.start(), *IDLE_MS.end());
                Ok(Some(Request::SetIdleTime(ms)))
            }
            // The receiver does not filter yet, so every group address already gets through.
            b"mcast_list" | b"allmulti" => Ok(None),
            _ => Err(CommandError::Unsupported),
        }
    }

    fn set_number(
        &mut self,
        number: u32,
        argument: &[u8],
    ) -> Result<Option<Request>, CommandError> {
        const UP: u32 = 2;
        const DOWN: u32 = 3;
        const SET_PROMISCUOUS: u32 = 10;
        const SET_INFRASTRUCTURE: u32 = 20;
        /// The old scan command. `brcmfmac` only uses it to abort an `escan`.
        const SCAN: u32 = 50;
        const LEAVE: u32 = 52;
        const SET_ROAM_TRIGGER: u32 = 55;
        const SET_ROAM_DELTA: u32 = 57;
        const SET_POWER_SAVE: u32 = 86;
        const SET_SCAN_CHANNEL_TIME: u32 = 185;
        const SET_SCAN_UNASSOCIATED_TIME: u32 = 187;
        /// Whether the access point may exchange data with us. [`Port`](crate::keys::Port)
        /// decides that by the keys.
        const AUTHORIZE: u32 = 121;
        const DEAUTHORIZE: u32 = 122;
        const SET_WEP_RESTRICT: u32 = 205;
        const SET_FAKE_FRAGMENTS: u32 = 219;
        const SET_SCAN_PASSIVE_TIME: u32 = 258;

        match number {
            UP
            | DOWN
            | SET_PROMISCUOUS
            | SET_INFRASTRUCTURE
            | SET_ROAM_TRIGGER
            | SET_ROAM_DELTA
            | SET_SCAN_CHANNEL_TIME
            | SET_SCAN_UNASSOCIATED_TIME
            | AUTHORIZE
            | DEAUTHORIZE
            | SET_WEP_RESTRICT
            | SET_FAKE_FRAGMENTS => Ok(None),
            SET_SCAN_PASSIVE_TIME => {
                let (ms, _) =
                    U32::read_from_prefix(argument).map_err(|_| CommandError::BufferTooShort)?;
                self.passive_dwell_ms = ms.get();
                Ok(None)
            }
            SET_POWER_SAVE => {
                /// Two ways to fetch frames from the access point. We only have the second one.
                const ON: core::ops::RangeInclusive<u32> = 1..=2;
                const OFF: u32 = 0;
                let mode = argument.first_chunk().ok_or(CommandError::BufferTooShort)?;
                match u32::from_le_bytes(*mode) {
                    OFF => Ok(Some(Request::SetPowerSave(false))),
                    mode if ON.contains(&mode) => Ok(Some(Request::SetPowerSave(true))),
                    _ => Err(CommandError::BadArgument),
                }
            }
            LEAVE => Ok(Some(Request::Leave)),
            SCAN => Ok(Some(Request::Scan(ScanCommand::Abort))),
            _ => Err(CommandError::Unsupported),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::bcdc;
    use zerocopy::FromZeros;

    /// The command behind `iw scan`, as `brcmfmac` sent it to stock 7.45.265 on a Pi 5.
    const ESCAN_COMMAND: &[u8] = include_bytes!("../tests/data/escan_command.bin");

    #[test]
    fn starts_the_recorded_scan() {
        let mut control = Control::new(RevisionInfo::new_zeroed());
        let mut out = [0; 256];
        let mut action = None;
        let len = bcdc::reply(ESCAN_COMMAND, &mut out, |command, answer| {
            action = control.handle(command, &Station::new([0; 6]), answer)?;
            Ok(())
        });
        // Stock's reply also had the 186 bytes the command declares, without its padding.
        assert_eq!(len, Ok(16 + 186));
        let Some(Request::Scan(ScanCommand::Start(mut request))) = action else {
            panic!("no scan: {action:?}");
        };
        assert_eq!((request.sync_id, request.dwell_ms), (0x1234, 110));
        // It has one name, which is empty and stands for every network.
        assert!(request.ssids.is_empty());
        // The driver left out 12 and 13, which its country did not allow.
        let expected = Channel::all().filter(|channel| !matches!(channel.number(), 12 | 13));
        assert!(core::iter::from_fn(|| request.channels.pop()).eq(expected));
    }

    #[test]
    fn takes_the_names_of_hidden_networks() {
        /// Offset of the argument, and of the names behind the 36 channels in it.
        const ARGUMENT: usize = 22;
        const NAMES: usize = 72 + 72;
        let parse = |names: &[&[u8]], count: u8| {
            let mut argument = ESCAN_COMMAND[ARGUMENT..][..NAMES].to_vec();
            argument[70] = count;
            for name in names {
                argument.extend((name.len() as u32).to_le_bytes());
                argument.extend(*name);
                argument.extend(std::iter::repeat_n(0, 32_usize.saturating_sub(name.len())));
            }
            match ScanCommand::parse(&argument, 110) {
                Some(ScanCommand::Start(request)) => request.ssids,
                other => panic!("no scan: {other:?}"),
            }
        };
        // As `wpa_supplicant` asks for a hidden network and all others.
        assert_eq!(parse(&[b"test network", b""], 2), [b"test network"]);
        // Fewer than it says, more than we take, and one that is too long.
        assert_eq!(parse(&[b"a"], 9), [b"a"]);
        assert_eq!(parse(&[&b"a"[..]; 12], 12).len(), 10);
        assert!(parse(&[&[1; 33]], 1).is_empty());
    }
}
