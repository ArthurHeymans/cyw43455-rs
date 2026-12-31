//! ARM Cortex-R4 MPU initialization matching stock CYW43455C0 7.45.265 (`0x199FB0`).
//!
//! Region 0: 4 GiB base 0x0, Shareable Device (catches all MMIO at `0x1800_0000..`).
//! Region 1: 256 MiB base 0x0, Normal WB Shareable (`DRACR=0x030F`: TEX=1, C=1, B=1, S=1,
//! AP=RW/RW; overrides mask ROM + TCM SRAM).

pub use aarch32_cpu::asm::{dsb, isb};
use aarch32_cpu::pmsav7::{AccessPerms, Config, MemAttr, Mpu, Region, RegionSize};
use aarch32_cpu::register::Sctlr;
use core::arch::asm;

/// Programs stock's two MPU regions and enables `SCTLR.M` with `DSB; ISB`.
/// Returns the updated `SCTLR` value.
pub fn init() -> u32 {
    // SAFETY: called once during single-core early boot.
    let mut mpu = unsafe { Mpu::new() };
    if mpu.num_dregions() < 2 {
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
