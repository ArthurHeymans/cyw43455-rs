//! ARM Cortex-R4 MPU initialization matching stock CYW43455C0 7.45.265 (`0x199FB0`),
//! plus a 1 KiB no-access stack guard at the bottom of the 20 KiB main stack.
//!
//! Region 0: 4 GiB base 0x0, Shareable Device (catches all MMIO at `0x1800_0000..`).
//! Region 1: 256 MiB base 0x0, Normal WB Shareable (`DRACR=0x030F`: TEX=1, C=1, B=1, S=1,
//! AP=RW/RW; overrides mask ROM + TCM SRAM).
//! Region 2: 1 KiB base `0x0025_9000`, NoAccess/XN (guard between `.late_buffers` ending
//! at `0x0025_9000` and the main stack growing down from `0x0025_E000`).

pub use aarch32_cpu::asm::{dsb, isb};
use aarch32_cpu::pmsav7::{AccessPerms, Config, MemAttr, Mpu, Region, RegionSize};
use aarch32_cpu::register::Sctlr;
use core::arch::asm;

/// Bottom of the 20 KiB main stack (`0x0025_9000..0x0025_E000`), immediately above `.late_buffers`.
/// Best-effort guard: catches overflows that touch `[0x259000, 0x259400)` before reaching
/// `.late_buffers`, though a single large stack frame without stack probing can step past 1 KiB.
const STACK_GUARD_BASE: *mut u8 = 0x0025_9000 as *mut u8;

/// Programs stock's two MPU regions plus the stack guard and enables `SCTLR.M` with `DSB; ISB`.
/// Returns the updated `SCTLR` value.
pub fn init() -> u32 {
    // SAFETY: called once during single-core early boot.
    let mut mpu = unsafe { Mpu::new() };
    if mpu.num_dregions() < 3 {
        crate::halt_always!(0xE010);
    }

    let sctlr = Sctlr::read();
    dsb();
    isb();
    mpu.disable();
    dsb();
    isb();

    let regions = [
        Region {
            base: core::ptr::null_mut(),
            size: RegionSize::_4G,
            subregion_mask: 0,
            enabled: true,
            no_exec: false,
            mem_attr: MemAttr::Device { shareable: true },
            access_perms: AccessPerms::ReadWrite,
        },
        Region {
            base: core::ptr::null_mut(),
            size: RegionSize::_256M,
            subregion_mask: 0,
            enabled: true,
            no_exec: false,
            mem_attr: MemAttr::WriteBackWriteAlloc { shareable: true },
            access_perms: AccessPerms::ReadWrite,
        },
        Region {
            base: STACK_GUARD_BASE,
            size: RegionSize::_1K,
            subregion_mask: 0,
            enabled: true,
            no_exec: true,
            mem_attr: MemAttr::WriteBackWriteAlloc { shareable: true },
            access_perms: AccessPerms::NoAccess,
        },
    ];
    if mpu
        .configure(&Config {
            background_config: sctlr.br(),
            iregions: &[],
            dregions: &regions,
        })
        .is_err()
    {
        crate::halt_always!(0xE011);
    }

    dsb();
    isb();
    mpu.enable();
    dsb();
    isb();
    // Unmask asynchronous aborts (CPSR.A) so buffered MMIO errors reach the Data Abort vector.
    unsafe { asm!("cpsie a", options(nomem, nostack)) };
    Sctlr::read().raw_value()
}
