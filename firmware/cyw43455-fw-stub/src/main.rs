#![no_std]
#![no_main]

use core::panic::PanicInfo;
use cyw43455_fw::BCM43455C0_7_45_265;
use cyw43455_regs::MacControl;

/// Entry point linked at `PATCHSTART` (`0x228AD4`) for hybrid Cortex-R4 patches.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.cyw43455_rs_init")]
pub extern "C" fn cyw43455_rs_init(maccontrol: u32) -> u32 {
    let flags = (MacControl::EN_MAC::SET + MacControl::PSM_RUN::SET).value
        | (maccontrol & MacControl::PROMISC::SET.value);
    BCM43455C0_7_45_265.patch_start().0 ^ flags
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
