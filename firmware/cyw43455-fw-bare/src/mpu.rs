//! ARM Cortex-R4 MPU initialization matching stock CYW43455C0 7.45.265 (`0x199FB0`).
//!
//! Region 0: 4 GiB base 0x0, Shareable Device (catches all MMIO at `0x1800_0000..`).
//! Region 1: 256 MiB base 0x0, Normal WB Shareable (`DRACR=0x030F`: TEX=1, C=1, B=1, S=1,
//! AP=RW/RW; overrides mask ROM + TCM SRAM).

use core::arch::asm;
use cyw43455_regs::mpu;

#[inline]
pub fn dsb() {
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
}

#[inline]
pub fn isb() {
    unsafe { asm!("isb sy", options(nostack, preserves_flags)) };
}

fn read_mpuir() -> u32 {
    let v: u32;
    unsafe {
        asm!("mrc p15, 0, {v}, c0, c0, 4", v = out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

fn read_sctlr() -> u32 {
    let v: u32;
    unsafe {
        asm!("mrc p15, 0, {v}, c1, c0, 0", v = out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

fn write_sctlr(v: u32) {
    unsafe { asm!("mcr p15, 0, {v}, c1, c0, 0", v = in(reg) v, options(nostack, preserves_flags)) };
}

fn set_region(idx: u32, drbar: u32, drsr: u32, dracr: u32) {
    unsafe {
        asm!(
            "mcr p15, 0, {idx}, c6, c2, 0",
            "mcr p15, 0, {drsr}, c6, c1, 2",
            "mcr p15, 0, {drbar}, c6, c1, 0",
            "mcr p15, 0, {dracr}, c6, c1, 4",
            idx = in(reg) idx,
            drsr = in(reg) drsr,
            drbar = in(reg) drbar,
            dracr = in(reg) dracr,
            options(nostack, preserves_flags),
        );
    }
}

/// Programs stock's two MPU regions and enables `SCTLR.M` with `DSB; ISB`.
/// Returns the updated `SCTLR` value.
pub fn init() -> u32 {
    let mpuir = read_mpuir();
    let dregions = (mpuir >> 8) & 0xFF;
    if dregions < 2 {
        crate::halt_always!(0xE010);
    }

    let sctlr = read_sctlr();
    dsb();
    isb();
    write_sctlr(sctlr & !1);
    dsb();
    isb();

    set_region(0, mpu::R0_DRBAR, mpu::R0_DRSR, mpu::R0_DRACR);
    set_region(1, mpu::R1_DRBAR, mpu::R1_DRSR, mpu::R1_DRACR);

    let enabled = sctlr | 1;
    dsb();
    isb();
    write_sctlr(enabled);
    dsb();
    isb();
    // Unmask asynchronous aborts (CPSR.A) so buffered MMIO errors reach the Data Abort vector.
    unsafe { asm!("cpsie a", options(nomem, nostack)) };
    read_sctlr()
}
