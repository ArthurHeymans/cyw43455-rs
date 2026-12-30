//! Answers the commands of `brcmfmac`.
//!
//! Anything this firmware does not do is refused as unsupported, which makes the driver turn
//! the feature off. Settings that only tune behavior we do not have yet are accepted.

use crate::bcdc::{Command, CommandError, Direction, Target};
use crate::event::EventCode;
use crate::scan::{Channel, ScanCommand};
use crate::tx::MacAddr;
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Scan(ScanCommand),
}

/// `brcmfmac` takes the word after the last space as the version.
const VERSION: &[u8] =
    concat!("wl0: cyw43455-rs version ", env!("CARGO_PKG_VERSION"), "\n").as_bytes();

/// One bit per event code.
const EVENT_MASK_LEN: usize = 27;

pub struct Control {
    station: MacAddr,
    revision: RevisionInfo,
    event_mask: [u8; EVENT_MASK_LEN],
    /// How long a scan listens on each channel unless it says otherwise.
    passive_dwell_ms: u32,
}

/// Copies `value` to the start of the answer.
fn answer(out: &mut [u8], value: &[u8]) -> Result<(), CommandError> {
    out.get_mut(..value.len())
        .ok_or(CommandError::BufferTooShort)?
        .copy_from_slice(value);
    Ok(())
}

impl Control {
    pub fn new(station: MacAddr, revision: RevisionInfo) -> Self {
        Self {
            station,
            revision,
            event_mask: [0; EVENT_MASK_LEN],
            // Longer than the usual 102 ms between beacons.
            passive_dwell_ms: 110,
        }
    }

    pub fn station(&self) -> MacAddr {
        self.station
    }

    pub fn wants(&self, event: EventCode) -> bool {
        let code = event as usize;
        self.event_mask[code / 8] & 1 << (code % 8) != 0
    }

    /// Runs one command. A GET writes its answer to `out`.
    pub fn handle(
        &mut self,
        command: &Command,
        out: &mut [u8],
    ) -> Result<Option<Action>, CommandError> {
        match (command.direction, command.target) {
            (Direction::Get, Target::Number(number)) => self.get_number(number, out).map(|()| None),
            (Direction::Get, Target::Variable(name)) => self.get_variable(name, out).map(|()| None),
            (Direction::Set, Target::Number(number)) => self.set_number(number, command.argument),
            (Direction::Set, Target::Variable(name)) => self.set_variable(name, command.argument),
        }
    }

    fn get_number(&self, number: u32, out: &mut [u8]) -> Result<(), CommandError> {
        const GET_VERSION: u32 = 1;
        const GET_REVISION_INFO: u32 = 98;
        const GET_BANDS: u32 = 140;

        /// Selects the 802.11ac chanspec format.
        const INTERFACE_VERSION: u32 = 2;
        const BAND_2G: u32 = 2;

        match number {
            GET_VERSION => answer(out, &INTERFACE_VERSION.to_le_bytes()),
            GET_REVISION_INFO => answer(out, self.revision.as_bytes()),
            GET_BANDS => answer(out, [1, BAND_2G].map(U32::new).as_bytes()),
            _ => Err(CommandError::Unsupported),
        }
    }

    fn get_variable(&self, name: &[u8], out: &mut [u8]) -> Result<(), CommandError> {
        const WIDTH_20_MHZ: u32 = 1;
        const CHANNEL_VALID: u32 = 0b11;
        /// The host may listen on the channel but not start transmitting on it.
        const CHANNEL_PASSIVE: u32 = 1 << 5;

        let number = |value: u32| value.to_le_bytes();
        match name {
            b"cur_etheraddr" => answer(out, &self.station),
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
            // No 802.11n or 802.11ac yet.
            b"nmode" | b"vhtmode" => answer(out, &number(0)),
            b"bw_cap" => answer(out, &number(WIDTH_20_MHZ)),
            b"rxchain" => answer(out, &number(1)),
            b"chanspecs" => {
                let channels = (1..=Channel::MAX).filter_map(Channel::new);
                let (count, list) = out
                    .split_first_chunk_mut::<4>()
                    .ok_or(CommandError::BufferTooShort)?;
                *count = number(channels.clone().count() as u32);
                let entries = list.as_chunks_mut().0;
                if entries.len() < usize::from(Channel::MAX) {
                    return Err(CommandError::BufferTooShort);
                }
                for (entry, channel) in entries.iter_mut().zip(channels) {
                    *entry = number(u32::from(channel.chanspec()));
                }
                Ok(())
            }
            b"chanspec" => answer(out, &number(0x1001)),
            b"per_chan_info" => answer(out, &number(CHANNEL_VALID | CHANNEL_PASSIVE)),
            _ => Err(CommandError::Unsupported),
        }
    }

    fn set_variable(
        &mut self,
        name: &[u8],
        argument: &[u8],
    ) -> Result<Option<Action>, CommandError> {
        match name {
            b"cur_etheraddr" => {
                self.station = *argument.first_chunk().ok_or(CommandError::BufferTooShort)?;
                Ok(None)
            }
            b"event_msgs" => {
                let len = argument.len().min(EVENT_MASK_LEN);
                self.event_mask = [0; EVENT_MASK_LEN];
                self.event_mask[..len].copy_from_slice(&argument[..len]);
                Ok(None)
            }
            b"escan" => ScanCommand::parse(argument, self.passive_dwell_ms)
                .map(|scan| Some(Action::Scan(scan)))
                .ok_or(CommandError::BadArgument),
            // We never bundle frames, so any alignment works.
            b"bus:txglomalign" => Ok(None),
            // Regulatory data. We have our own channel list and only listen.
            b"clmload" => Ok(None),
            b"mpc" | b"join_pref" | b"bcn_timeout" | b"roam_off" | b"pm2_sleep_ret" => Ok(None),
            // The receiver does not filter yet, so every group address already gets through.
            b"mcast_list" | b"allmulti" => Ok(None),
            _ => Err(CommandError::Unsupported),
        }
    }

    fn set_number(&mut self, number: u32, argument: &[u8]) -> Result<Option<Action>, CommandError> {
        const UP: u32 = 2;
        const DOWN: u32 = 3;
        const SET_PROMISCUOUS: u32 = 10;
        const SET_INFRASTRUCTURE: u32 = 20;
        /// The old scan command. `brcmfmac` only uses it to abort an `escan`.
        const SCAN: u32 = 50;
        const SET_ROAM_TRIGGER: u32 = 55;
        const SET_ROAM_DELTA: u32 = 57;
        const SET_POWER_SAVE: u32 = 86;
        const SET_SCAN_CHANNEL_TIME: u32 = 185;
        const SET_SCAN_UNASSOCIATED_TIME: u32 = 187;
        const SET_FAKE_FRAGMENTS: u32 = 219;
        const SET_SCAN_PASSIVE_TIME: u32 = 258;

        match number {
            UP
            | DOWN
            | SET_PROMISCUOUS
            | SET_INFRASTRUCTURE
            | SET_ROAM_TRIGGER
            | SET_ROAM_DELTA
            | SET_POWER_SAVE
            | SET_SCAN_CHANNEL_TIME
            | SET_SCAN_UNASSOCIATED_TIME
            | SET_FAKE_FRAGMENTS => Ok(None),
            SET_SCAN_PASSIVE_TIME => {
                let ms = argument.first_chunk().ok_or(CommandError::BufferTooShort)?;
                self.passive_dwell_ms = u32::from_le_bytes(*ms);
                Ok(None)
            }
            SCAN => Ok(Some(Action::Scan(ScanCommand::Abort))),
            _ => Err(CommandError::Unsupported),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bcdc;
    use zerocopy::FromZeros;

    /// The command behind `iw scan`, as `brcmfmac` sent it to stock 7.45.265 on a Pi 5.
    const ESCAN_COMMAND: &[u8] = include_bytes!("../tests/data/escan_command.bin");

    #[test]
    fn starts_the_recorded_scan() {
        let mut control = Control::new([0; 6], RevisionInfo::new_zeroed());
        let mut out = [0; 256];
        let mut action = None;
        let len = bcdc::reply(ESCAN_COMMAND, &mut out, |command, answer| {
            action = control.handle(command, answer)?;
            Ok(())
        });
        // Stock's reply also had the 186 bytes the command declares, without its padding.
        assert_eq!(len, Ok(16 + 186));
        let Some(Action::Scan(ScanCommand::Start(mut request))) = action else {
            panic!("no scan: {action:?}");
        };
        assert_eq!((request.sync_id, request.dwell_ms), (0x1234, 110));
        // The driver listed 36 channels. Only these are in the 2.4 GHz band.
        let visited = core::iter::from_fn(|| request.channels.pop()).map(Channel::number);
        assert!(visited.eq(1..=11));
    }
}
