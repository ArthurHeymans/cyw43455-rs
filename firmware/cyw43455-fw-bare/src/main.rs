//! Firmware that `brcmfmac` loads in place of Broadcom's.

#![no_std]
#![no_main]

use cyw43455_fw::bcdc::{Command, CommandError};
use cyw43455_fw::control::{Control, RevisionInfo};
use cyw43455_fw::dot11::MacAddr;
use cyw43455_fw::scan::Channel;
use cyw43455_fw::spectrum::Spectrum;
use cyw43455_fw_bare::host::{self, Handler, HostLink, NoRoom};
use cyw43455_fw_bare::mac::{Clock, Mac};
use cyw43455_fw_bare::radio::{Addresses, Radio};
use cyw43455_fw_bare::reorder::Pool;
use cyw43455_fw_bare::{boot, d11, halt_always, log};
use zerocopy::little_endian::U32;

/// Tells `brcmfmac` that we have no address, so that it makes up a random one unless the board
/// has its own.
const NO_ADDRESS: MacAddr = [0x00, 0x90, 0x4C, 0xC5, 0x12, 0x38];

/// Read from a Pi 5 through stock 7.45.265. The driver only shows these.
fn revision() -> RevisionInfo {
    RevisionInfo {
        vendor: U32::new(0x14E4),
        device: U32::new(0x43AB),
        radio_revision: U32::new(0x0058_030B),
        chip_revision: U32::new(6),
        core_revision: U32::new(54),
        board: U32::new(0x06E4),
        board_vendor: U32::new(0x14E4),
        board_revision: U32::new(0x1304),
        driver_revision: U32::new(0),
        microcode_revision: U32::new(1043 << 16 | 2170),
        bus: U32::ZERO,
        chip: U32::new(0x4345),
        phy_type: U32::new(11),
        phy_revision: U32::new(20),
        analog_revision: U32::ZERO,
        chip_package: U32::new(2),
        nvram_revision: U32::ZERO,
    }
}

const ADDRESSES: Addresses = Addresses {
    station: NO_ADDRESS,
    access_point: None,
};

fn start_radio() -> Option<Radio> {
    match unsafe { d11::bring_up_and_report() } {
        Ok(Some(core)) => match Radio::start(core, Spectrum::narrow(Channel::FIRST), ADDRESSES) {
            Ok(radio) => {
                log!("radio: ready");
                return Some(radio);
            }
            Err(error) => log!("radio: {error:?}"),
        },
        Ok(None) => log!("radio: the image has no microcode"),
        Err(error) => log!("mac: {error:?}"),
    }
    None
}

struct Firmware {
    control: Control,
    mac: Mac,
}

impl Handler for Firmware {
    fn command(&mut self, command: &Command, out: &mut [u8]) -> Result<(), CommandError> {
        let result = self
            .control
            .handle(command, self.mac.station(), out)
            .and_then(|request| request.map_or(Ok(()), |request| self.mac.execute(request)));
        if let Err(error) = result {
            log!("{:?} {}: {error:?}", command.direction, command.target);
        }
        result
    }

    fn transmit(&mut self, frame: &[u8]) -> Result<(), NoRoom> {
        self.mac.transmit(frame)
    }

    fn gets_bundles(&self) -> bool {
        self.control.gets_bundles()
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_main() -> ! {
    boot::init();
    let Ok(mut host) = (unsafe { HostLink::start() }) else {
        halt_always!(0xD001)
    };
    log!("cyw43455-rs {}", env!("CARGO_PKG_VERSION"));

    let Some(pool) = Pool::take() else {
        halt_always!(0xD004)
    };
    let mut firmware = Firmware {
        control: Control::new(revision()),
        mac: Mac::new(start_radio(), NO_ADDRESS, pool),
    };
    let mut clock = Clock::start();
    loop {
        if host.has_left() {
            host::wait_for_reset();
        }
        let room = firmware.mac.room();
        host.poll(&mut firmware, room);
        let Firmware { control, mac } = &mut firmware;
        mac.poll(clock.now(), &mut host, control);
    }
}
