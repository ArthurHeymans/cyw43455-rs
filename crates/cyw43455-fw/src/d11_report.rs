//! Shared `#![no_std]` D11 bring-up report and ucode/initvals staging header.

use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

/// TCM SRAM staging address for host-supplied `ucode.bin` + `templateram.bin` + `initvals.bin`.
/// Lives above SDIO RX buffers (`0x0024_4000`) and below main stack (`0x0025_E000`).
pub const UCODE_STAGE_ADDR: u32 = 0x0024_4000;
pub const UCODE_STAGE_MAGIC: [u8; 8] = *b"CYWUCOD2";
pub const UCODE_STAGE_MAX_BYTES: usize = 0x18000; // 96 KiB

/// Address of `D11Report` in the telemetry page (immediately after `Telemetry`).
pub const D11_REPORT_ADDR: u32 = 0x0025_F400;
pub const D11_REPORT_MAGIC: [u8; 8] = *b"CYWD11R2";

/// Address of `PhyReport` in the telemetry page (immediately after `D11Report`).
pub const PHY_REPORT_ADDR: u32 = 0x0025_F500;
pub const PHY_REPORT_MAGIC: [u8; 8] = *b"CYWPHY01";

#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct UcodeStageHeader {
    pub magic: [u8; 8],
    pub ucode_len: U32,
    pub tpl_len: U32,
    pub initvals_len: U32,
}

/// 8-byte D11 initvals record (`{ addr: u16, size: u16, value: u32 }`), matching `0x0004_881C`.
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct InitVal {
    pub addr: U16,
    pub size: U16,
    pub value: U32,
}

#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct D11Report {
    pub magic: [u8; 8],
    pub state: U32,
    pub err_code: U32,
    pub clk_ctl_st: U32,
    pub machwcap: U32,
    pub phyversion: U32,
    pub phydebug: U32,
    pub maccontrol: U32,
    pub shm_test_ok: U32,
    pub amt_test_ok: U32,
    pub ucode_bytes: U32,
    pub ucode_rb_ok: U32,
    pub tpl_offset: U32,
    pub tpl_bytes: U32,
    pub psmdebug_0: U32,
    pub psmdebug_1: U32,
    pub tsf_0: U32,
    pub tsf_1: U32,
    pub bom_rev_major: U32,
    pub bom_rev_minor: U32,
    pub ucode_dbgst: U32,
    pub ucode_w0_wrote: U32,
    pub ucode_w0_read: U32,
    pub amt_rb_mac_lo: U32,
    pub amt_rb_mac_hi_attr: U32,
    pub poison_ok: U32,
    pub ucode_mismatches: U32,
    pub ucode_first_bad_idx: U32,
    pub initvals_applied: U32,
    pub dbgst_after_initvals: U32,
}

#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct PhyReport {
    pub magic: [u8; 8],
    pub state: U32,
    pub err_code: U32,
    pub radio_id: U32,
    pub phyversion: U32,
    pub phybbconfig: U32,
    pub phy_regs: [U32; 4],
    pub radio_regs: [U32; 4],
    pub phy_write_ok: U32,
    pub phy_wr_wrote: U32,
    pub phy_wr_read: U32,
    pub maccontrol: U32,
    pub psmdebug: U32,
}
