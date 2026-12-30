//! Entry point, exception vectors and the setup every program needs.

use crate::{exception, halt_always, mpu, pmu};
use core::arch::{asm, global_asm};
use core::ptr;

global_asm!(
    // Exception vectors. The CPU takes them from address 0, so each branch is encoded for
    // that address, not for where the image is linked. The SDIO loader writes the first word
    // there to start us, and `_start` copies the rest. They are zero after power-on.
    ".section .vectors, \"ax\"",
    ".align 2",
    ".thumb",
    ".global _vectors",
    "_vectors:",
    "b.w . + 0x00198080",        // Reset -> _start
    "b.w . + 0x00199C00 - 0x04", // Undefined instruction
    "b.w . + 0x00199C1C - 0x08", // Supervisor call
    "b.w . + 0x00199C38 - 0x0C", // Prefetch abort
    "b.w . + 0x00199C5A - 0x10", // Data abort
    "b.w . + 0x00199C7C - 0x14", // Reserved
    "b.w . + 0x00199C9E - 0x18", // IRQ
    "b.w . + 0x00199CC0 - 0x1C", // FIQ
    ".section .text.start, \"ax\"",
    ".align 2",
    ".thumb",
    ".thumb_func",
    ".global _start",
    "_start:",
    // SVC mode, IRQ/FIQ masked.
    "mrs r0, cpsr",
    "bic r0, r0, #0x1f",
    "orr r0, r0, #0xd3",
    "msr cpsr_cf, r0",
    // Install the exception vectors.
    "ldr r0, =_vectors",
    "movs r1, #0",
    "ldmia r0, {{r2-r9}}",
    "stmia r1, {{r2-r9}}",
    "dsb",
    "isb",
    // Main stack sits well below telemetry (0x0025F000) and exception stack (0x0025EF00).
    "ldr sp, =0x0025E000",
    // Zero .bss.
    "ldr r0, =_sbss",
    "ldr r1, =_ebss",
    "movs r2, #0",
    "1:",
    "cmp r0, r1",
    "bcs 2f",
    "str r2, [r0], #4",
    "b 1b",
    "2:",
    "bl rust_main",
    "3:",
    "wfi",
    "b 3b",
);

fn enable_cycle_counter() {
    unsafe {
        asm!(
            "mcr p15, 0, {pmcr}, c9, c12, 0",
            "mcr p15, 0, {en},   c9, c12, 1",
            pmcr = in(reg) 0x5u32,
            en = in(reg) (1u32 << 31),
            options(nomem, nostack, preserves_flags),
        );
    }
}

pub fn read_pmccntr() -> u32 {
    let val: u32;
    unsafe {
        asm!("mrc p15, 0, {v}, c9, c13, 0", v = out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

/// Sets up memory protection, the cycle counter and the clocks, and clears the telemetry page.
/// Returns the system control register.
pub fn init() -> u32 {
    unsafe { ptr::write_bytes(exception::telemetry_ptr(), 0, 1) };
    // The memory map comes first: MMIO must be Device memory before anything touches it.
    let sctlr = mpu::init();
    enable_cycle_counter();
    if pmu::init().is_err() {
        halt_always!(0xC10C);
    }
    sctlr
}
