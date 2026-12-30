//! Firmware that `brcmfmac` loads in place of Broadcom's.

#![no_std]
#![no_main]

use cyw43455_fw::control::{Action, Control, RevisionInfo};
use cyw43455_fw_bare::host::{self, HostLink};
use cyw43455_fw_bare::radio::Radio;
use cyw43455_fw_bare::scanner::{Reported, Scanner};
use cyw43455_fw_bare::{boot, d11, halt_always, log};
use zerocopy::little_endian::U32;

/// Tells `brcmfmac` that we have no address, so that it makes up a random one unless the board
/// has its own.
const NO_ADDRESS: [u8; 6] = [0x00, 0x90, 0x4C, 0xC5, 0x12, 0x38];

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

fn start_radio() -> Scanner {
    match unsafe { d11::bring_up_and_report() } {
        Ok(Some(core)) => match Radio::start(core) {
            Ok(radio) => {
                log!("radio: ready");
                return Scanner::Idle(radio);
            }
            Err(error) => log!("radio: {error:?}"),
        },
        Ok(None) => log!("radio: the image has no microcode"),
        Err(error) => log!("mac: {error:?}"),
    }
    Scanner::Broken(None)
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_main() -> ! {
    boot::init();
    let Ok(mut host) = (unsafe { HostLink::start() }) else {
        halt_always!(0xD001)
    };
    log!("cyw43455-rs {}", env!("CARGO_PKG_VERSION"));

    let mut scanner = start_radio();
    let mut reported = Reported::default();
    let mut control = Control::new(NO_ADDRESS, revision());
    loop {
        if host.has_left() {
            host::wait_for_reset();
        }
        let mut action = None;
        host.poll(|command, out| {
            let result = control.handle(command, out).and_then(|action| {
                if let Some(Action::Scan(scan)) = action {
                    scanner.accepts(scan)?;
                }
                Ok(action)
            });
            if let Err(error) = result {
                log!("{:?} {}: {error:?}", command.direction, command.target);
            }
            action = result?;
            Ok(())
        });
        if let Some(Action::Scan(command)) = action {
            scanner = scanner.command(command, &mut reported);
        }
        scanner = scanner.poll(&mut host, &control, &mut reported);
    }
}
