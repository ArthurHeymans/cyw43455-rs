//! Cortex-R4 exception handling and telemetry fault publication.
//!
//! The vectors at `0x04..0x1C`, which `_start` installs, branch to these RAM addresses:
//! - Undef:    `0x00199C00` (offset `0x00`)
//! - SVC:      `0x00199C1C` (offset `0x1C`)
//! - Prefetch: `0x00199C38` (offset `0x38`)
//! - Data:     `0x00199C5A` (offset `0x5A`)
//! - Reserved: `0x00199C7C` (offset `0x7C`)
//! - IRQ:      `0x00199C9E` (offset `0x9E`)
//! - FIQ:      `0x00199CC0` (offset `0xC0`)

use crate::console::{self, Trap};
use crate::host;
use core::arch::{asm, global_asm};
use core::fmt;
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use cyw43455_fw::telemetry::{TELEMETRY_ADDR, Telemetry};
use cyw43455_regs::sdiodev;
use zerocopy::little_endian::U32;

pub const STATE_RUNNING: u32 = 1;
pub const STATE_FAULT: u32 = 0xFA17;
pub const STATE_PANIC: u32 = 0xDEAD;
pub const STATE_HALT: u32 = 0xBADC;

global_asm!(
    ".section .exc_tramp, \"ax\"",
    ".thumb",
    ".global _exc_tramp_base",
    "_exc_tramp_base:",
    ".org 0x00",
    ".thumb_func",
    "movs r0, #1",
    "mov  r1, lr",
    "mrs  r2, spsr",
    "b.w  _cyw_exc_common",
    ".org 0x1c",
    ".thumb_func",
    "movs r0, #2",
    "mov  r1, lr",
    "mrs  r2, spsr",
    "b.w  _cyw_exc_common",
    ".org 0x38",
    ".thumb_func",
    "movs r0, #3",
    "mov  r1, lr",
    "mrs  r2, spsr",
    "b.w  _cyw_exc_common",
    ".org 0x5a",
    ".thumb_func",
    "movs r0, #4",
    "mov  r1, lr",
    "mrs  r2, spsr",
    "b.w  _cyw_exc_common",
    ".org 0x7c",
    ".thumb_func",
    "movs r0, #5",
    "mov  r1, lr",
    "mrs  r2, spsr",
    "b.w  _cyw_exc_common",
    ".org 0x9e",
    ".thumb_func",
    "movs r0, #6",
    "mov  r1, lr",
    "mrs  r2, spsr",
    "b.w  _cyw_exc_common",
    ".org 0xc0",
    ".thumb_func",
    "movs r0, #7",
    "mov  r1, lr",
    "mrs  r2, spsr",
    "b.w  _cyw_exc_common",
    ".align 2",
    ".thumb_func",
    "_cyw_exc_common:",
    "ldr sp, =0x0025EF00",
    "b.w cyw_exception_handler",
);

#[inline]
pub fn telemetry_ptr() -> *mut Telemetry {
    TELEMETRY_ADDR as *mut Telemetry
}

fn read_dfsr() -> u32 {
    let v: u32;
    unsafe {
        asm!("mrc p15, 0, {v}, c5, c0, 0", v = out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

fn read_dfar() -> u32 {
    let v: u32;
    unsafe {
        asm!("mrc p15, 0, {v}, c6, c0, 0", v = out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

fn read_ifsr() -> u32 {
    let v: u32;
    unsafe {
        asm!("mrc p15, 0, {v}, c5, c0, 1", v = out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

fn read_ifar() -> u32 {
    let v: u32;
    unsafe {
        asm!("mrc p15, 0, {v}, c6, c0, 2", v = out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

pub fn read_cpsr() -> u32 {
    let v: u32;
    unsafe { asm!("mrs {v}, cpsr", v = out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// Tells the host that we crashed and why. `brcmfmac` then saves our memory and reloads us.
fn crash(reason: fmt::Arguments<'_>, trap: Option<Trap>) -> ! {
    crate::log!("{reason}");
    if let Some(trap) = trap {
        console::publish_trap(trap);
    }
    host::tell_host(sdiodev::HMB_DATA_FIRMWARE_HALTED);
    host::wait_for_reset()
}

/// Reporting a crash may crash as well. This stops there, so that the first one stays on record.
fn stop_if_crashing() {
    static CRASHING: AtomicBool = AtomicBool::new(false);
    if CRASHING.load(Ordering::Relaxed) {
        loop {
            core::hint::spin_loop();
        }
    }
    CRASHING.store(true, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
pub extern "C" fn cyw_exception_handler(kind: u32, lr: u32, spsr: u32) -> ! {
    stop_if_crashing();
    let tel = telemetry_ptr();
    let is_thumb = (spsr & (1 << 5)) != 0;
    let pc = match kind {
        1 => lr.wrapping_sub(if is_thumb { 2 } else { 4 }), // Undef
        3 | 6 | 7 => lr.wrapping_sub(4),                    // Prefetch / IRQ / FIQ
        4 => lr.wrapping_sub(8),                            // Data abort
        _ => lr,
    };
    unsafe {
        ptr::write_volatile(&raw mut (*tel).exc_kind, U32::new(kind));
        ptr::write_volatile(&raw mut (*tel).exc_pc, U32::new(pc));
        ptr::write_volatile(&raw mut (*tel).exc_lr, U32::new(lr));
        ptr::write_volatile(&raw mut (*tel).exc_spsr, U32::new(spsr));
        ptr::write_volatile(&raw mut (*tel).exc_dfsr, U32::new(read_dfsr()));
        ptr::write_volatile(&raw mut (*tel).exc_dfar, U32::new(read_dfar()));
        ptr::write_volatile(&raw mut (*tel).exc_ifsr, U32::new(read_ifsr()));
        ptr::write_volatile(&raw mut (*tel).exc_ifar, U32::new(read_ifar()));
        ptr::write_volatile(&raw mut (*tel).cpsr, U32::new(read_cpsr()));
        crate::mmio::dmb();
        ptr::write_volatile(&raw mut (*tel).state, U32::new(STATE_FAULT));
    }
    let trap = Trap {
        kind,
        pc,
        cpsr: read_cpsr(),
        spsr,
        r0_to_r13: [0; 14],
        lr,
        current_pc: pc,
    };
    crash(format_args!("exception {kind} at {pc:#010x}"), Some(trap))
}

pub fn halt_code(code: u32, line: u32) -> ! {
    stop_if_crashing();
    let tel = telemetry_ptr();
    unsafe {
        ptr::write_volatile(&raw mut (*tel).exc_kind, U32::new(code));
        ptr::write_volatile(&raw mut (*tel).exc_pc, U32::new(line));
        crate::mmio::dmb();
        ptr::write_volatile(&raw mut (*tel).state, U32::new(STATE_HALT));
    }
    crash(format_args!("halt {code:#x} at line {line}"), None)
}

#[macro_export]
macro_rules! halt_always {
    ($code:expr) => {
        $crate::exception::halt_code($code, line!())
    };
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    stop_if_crashing();
    let tel = telemetry_ptr();
    unsafe {
        ptr::write_volatile(&raw mut (*tel).state, U32::new(STATE_PANIC));
    }
    crash(format_args!("{info}"), None)
}
