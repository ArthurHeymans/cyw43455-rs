//! Shared `#![no_std]` D11 bring-up report and ucode/initvals staging header.

use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

/// TCM SRAM staging address for host-supplied `ucode.bin` + `templateram.bin` + `initvals.bin`.
/// Lives above SDIO RX buffers (`0x0024_4000`) and below main stack (`0x0025_E000`).
pub const UCODE_STAGE_ADDR: u32 = 0x0024_4000;
pub const UCODE_STAGE_MAGIC: [u8; 8] = *b"CYWUCOD2";
/// Up to the stack.
pub const UCODE_STAGE_MAX_BYTES: usize = 0x15000;

/// Address of `D11Report` in the telemetry page (immediately after `Telemetry`).
pub const D11_REPORT_ADDR: u32 = 0x0025_F400;
pub const D11_REPORT_MAGIC: [u8; 8] = *b"CYWD11R2";

/// Address of `PhyReport` in the telemetry page (immediately after `D11Report`).
pub const PHY_REPORT_ADDR: u32 = 0x0025_F500;
pub const PHY_REPORT_MAGIC: [u8; 8] = *b"CYWPHY01";

/// Address of `RxReport` in the telemetry page (immediately after `PhyReport`).
pub const RX_REPORT_ADDR: u32 = 0x0025_F600;
pub const RX_REPORT_MAGIC: [u8; 8] = *b"CYWRX001";
pub const RX_SAMPLE_LEN: usize = 160;

/// Address of `TxReport` in the telemetry page, after `RxReport`.
pub const TX_REPORT_ADDR: u32 = 0x0025_F800;
pub const TX_REPORT_MAGIC: [u8; 8] = *b"CYWTX002";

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

/// 24-byte Broadcom D11 RX DMA header (`struct d11rxhdr_le` in `brcmsmac/d11.h`).
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct D11RxHdr {
    pub rx_frame_size: U16,
    pub pad: U16,
    pub phy_rx_status: [U16; 6],
    pub rx_status1: U16,
    pub rx_status2: U16,
    pub rx_tsf_time: U16,
    pub rx_chan: U16,
}

#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct RxReport {
    pub magic: [u8; 8],
    pub state: U32,
    pub err_code: U32,
    pub rc_cal: [U32; 3],
    pub radio_pll_status: U32,
    pub channel_tuned: U32,
    pub freq_mhz: U32,
    pub maccontrol: U32,
    pub macintstatus: U32,
    pub psmdebug: U32,
    pub tsf_0: U32,
    pub tsf_1: U32,
    pub d11_rx_ctrl: U32,
    pub d11_rx_status0: U32,
    pub d11_rx_status1: U32,
    pub rx_frames: U32,
    pub beacon_frames: U32,
    pub mgmt_frames: U32,
    pub data_frames: U32,
    pub ctrl_frames: U32,
    pub fcs_ok_frames: U32,
    pub last_hw_len: U32,
    pub sample_len: U32,
    pub sample: [u8; RX_SAMPLE_LEN],
    pub sample_bcn_len: U32,
    pub sample_bcn: [u8; RX_SAMPLE_LEN],
    pub pll_ch: [U32; 3],
    pub dbg_phy: [U32; 6],
    pub dbg_rad: [U32; 4],
    pub d11_phydebug: U32,
    pub shm_dbgst: U32,
}

impl Default for RxReport {
    fn default() -> Self {
        Self {
            magic: [0; 8],
            state: U32::default(),
            err_code: U32::default(),
            rc_cal: [U32::default(); 3],
            radio_pll_status: U32::default(),
            channel_tuned: U32::default(),
            freq_mhz: U32::default(),
            maccontrol: U32::default(),
            macintstatus: U32::default(),
            psmdebug: U32::default(),
            tsf_0: U32::default(),
            tsf_1: U32::default(),
            d11_rx_ctrl: U32::default(),
            d11_rx_status0: U32::default(),
            d11_rx_status1: U32::default(),
            rx_frames: U32::default(),
            beacon_frames: U32::default(),
            mgmt_frames: U32::default(),
            data_frames: U32::default(),
            ctrl_frames: U32::default(),
            fcs_ok_frames: U32::default(),
            last_hw_len: U32::default(),
            sample_len: U32::default(),
            sample: [0; RX_SAMPLE_LEN],
            sample_bcn_len: U32::default(),
            sample_bcn: [0; RX_SAMPLE_LEN],
            pll_ch: [U32::default(); 3],
            dbg_phy: [U32::default(); 6],
            dbg_rad: [U32::default(); 4],
            d11_phydebug: U32::default(),
            shm_dbgst: U32::default(),
        }
    }
}

/// Result of the on-air TX check (`CYWTX002`).
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct TxReport {
    pub magic: [u8; 8],
    pub state: U32,
    pub err_code: U32,
    /// Frames handed to the TX FIFO, and how many of those asked for an ACK.
    pub queued: U32,
    pub ack_requested: U32,
    pub completed: U32,
    pub acked: U32,
    /// Transmissions over the air, including retries.
    pub attempts: U32,
    /// Probe responses addressed to our MAC.
    pub probe_responses: U32,
    pub macintstatus: U32,
    /// AP the unicast frames went to.
    pub peer: [u8; 6],
    pub pad: [u8; 2],
}

const _: () = {
    assert!(RX_REPORT_ADDR as usize + core::mem::size_of::<RxReport>() <= TX_REPORT_ADDR as usize);
};
