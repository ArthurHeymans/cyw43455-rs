//! Verified addresses for CYW43455 / BCM43455C0 firmware 7.45.265 (28bca26 CY).
//!
//! Addresses are Thumb/ROM/RAM virtual addresses on the ARM Cortex-R4.
//! Note: code symbols are even addresses; set bit 0 when forming Thumb function pointers.

use crate::{RamAddr, RomAddr};

pub const HEAP_START_LITERAL: RamAddr = RamAddr(0x0020_29EC);
pub const CONSOLE_PTR_GLOBAL: RamAddr = RamAddr(0x0019_8738);
pub const GLOBAL_PKTPOOL_PTR: RamAddr = RamAddr(0x0019_86CC);

/// Boot, trap, and reclaim functions.
pub mod boot {
    use super::*;
    pub const HNDRTE_RESET_ENTRY: RamAddr = RamAddr(0x0019_8080);
    pub const HNDRTE_BOOT_INIT: RamAddr = RamAddr(0x0019_9DBC);
    pub const HNDRTE_START: RamAddr = RamAddr(0x0019_CAF6);
    pub const HNDRTE_CORE_INIT: RamAddr = RamAddr(0x0020_2910);
    pub const HNDRTE_FIRMWARE_ATTACH: RamAddr = RamAddr(0x0020_3E58);
    pub const HNDRTE_HEAP_INIT: RamAddr = RamAddr(0x0020_265C);
    pub const HNDRTE_RECLAIM_SECTIONS: RamAddr = RamAddr(0x0019_A3EC);
    pub const HNDRTE_TRAP_DISPATCH: RamAddr = RamAddr(0x0019_AB1C);
    pub const HNDRTE_IRQ_EVENT_PROCESS: RamAddr = RamAddr(0x0019_A584);
    pub const FP_APPLY_TO_TCAM: RamAddr = RamAddr(0x0020_2F00);
    pub const FP_RELEASE_CONFIG_MEMORY: RamAddr = RamAddr(0x0020_2E7C);
}

/// Allocator, packet buffer, libc, and console helpers.
pub mod runtime {
    use super::*;
    pub const HNDRTE_MALLOC: RamAddr = RamAddr(0x0019_A1DC);
    pub const HNDRTE_FREE: RamAddr = RamAddr(0x0019_A2EC);
    pub const HNDRTE_PKTGET: RamAddr = RamAddr(0x0019_F04C);
    pub const HNDRTE_PKTFREE: RamAddr = RamAddr(0x0019_F090);
    pub const HNDRTE_PKT_ALLOC: RamAddr = RamAddr(0x0019_A87C);
    pub const MEMCPY: RamAddr = RamAddr(0x0019_A0F8);
    pub const MEMCMP: RamAddr = RamAddr(0x0019_A0D2);
    pub const MEMSET: RomAddr = RomAddr(0x0000_37E8);
    pub const MEMMOVE: RomAddr = RomAddr(0x0000_37A0);
    pub const STRCMP: RomAddr = RomAddr(0x0000_3900);
    pub const HNDRTE_PRINTF: RomAddr = RomAddr(0x0000_3834);
    pub const HNDRTE_CONSOLE_PUTC: RomAddr = RomAddr(0x0000_8D30);
    pub const HNDRTE_CONSOLE_FLUSH: RomAddr = RomAddr(0x0000_8C04);
}

/// SDIO, BCDC, IOCTL/IOVAR, and module registration entrypoints.
pub mod host {
    use super::*;
    pub const SDPCMD_SENDUP: RamAddr = RamAddr(0x0019_B9F4);
    pub const SDPCMD_TX: RamAddr = RamAddr(0x0019_B460);
    pub const SDPCMD_TXSUBMIT: RamAddr = RamAddr(0x0019_B2A8);
    pub const PROTO_RX_DATA_CHAIN: RamAddr = RamAddr(0x0019_C940);
    pub const PROTO_CTRLDISPATCH: RamAddr = RamAddr(0x0019_C240);
    pub const PROTO_PKT_HEADER_PUSH: RamAddr = RamAddr(0x0019_C698);
    pub const PROTO_PKT_HEADER_PULL: RamAddr = RamAddr(0x0019_C76C);
    pub const DNGL_SENDPKT: RamAddr = RamAddr(0x0019_C8C8);
    pub const DNGL_BUS_SEND: RamAddr = RamAddr(0x0019_BFC8);
    pub const DNGL_DEV_IOCTL: RomAddr = RomAddr(0x0000_655C);
    pub const WL_DEV_IOCTL: RomAddr = RomAddr(0x0001_F230);
    pub const WLC_IOCTL: RamAddr = RamAddr(0x001A_A124);
    pub const WLC_IOCTL_PATCHMOD: RamAddr = RamAddr(0x001A_9D10);
    pub const WLC_IOCTL_MODULE_DISPATCH: RomAddr = RomAddr(0x0002_5A6C);
    pub const _WLC_IOCTL: RomAddr = RomAddr(0x0002_03B8);
    pub const WLC_IOVAR_OP: RamAddr = RamAddr(0x001A_432C);
    pub const WLC_MODULE_REGISTER: RamAddr = RamAddr(0x0020_B7BA);
    pub const WLC_MODULE_ADD_IOCTL_FN: RamAddr = RamAddr(0x0020_B860);
    pub const WLC_CAP_BUILD: RamAddr = RamAddr(0x001A_5508);
    pub const WLC_MONITOR_ATTACH: RamAddr = RamAddr(0x0021_2FE4);
    pub const MONITOR_DOIOVAR: RomAddr = RomAddr(0x0006_8EA4);
}

/// TX/RX data path and bridging/ARP/WDS anchors.
pub mod datapath {
    use super::*;
    /// Candidate host -> wireless Ethernet hook: `(ctx, ifp, pkt_chain)`.
    pub const WL_TX_ETHERNET_PACKET_CHAIN: RamAddr = RamAddr(0x001A_2830);
    /// Candidate wireless -> host Ethernet hook: `(wl_ctx, ifp_or_null, pkt)`.
    pub const WL_RX_SENDUP_ETHERNET: RamAddr = RamAddr(0x001A_2F68);
    /// Decapsulated Ethernet RX dispatch (incl. A-MSDU subframes).
    pub const WLC_RX_ETHERNET_DISPATCH: RamAddr = RamAddr(0x001B_2288);
    pub const WLC_SENDPKT: RamAddr = RamAddr(0x001B_1D48);
    pub const WL_ARP_PARSE: RamAddr = RamAddr(0x0019_F654);
    pub const WL_ARP_RECV_PROC: RamAddr = RamAddr(0x0019_F774);
    pub const WL_ARP_SEND_PROC: RomAddr = RomAddr(0x0001_8AB0);
    pub const WLC_L2_FILTER_PROXY_ARP: RomAddr = RomAddr(0x0006_2958);
    pub const WLC_L2_FILTER_PROXY_ARP_WRAP: RomAddr = RomAddr(0x0006_2CA8);
    pub const WLC_AMSDU_VALIDATE_SUBFRAME_ADDRS: RamAddr = RamAddr(0x001B_83F0);
    pub const WLC_RX_AMSDU_DEAGGREGATE: RamAddr = RamAddr(0x001B_8474);
    pub const WL_ADD_IF: RomAddr = RomAddr(0x0001_EB6C);
    pub const WL_DEL_IF: RomAddr = RomAddr(0x0001_EBEC);
    pub const WL_ALLOC_IF: RomAddr = RomAddr(0x0001_EE28);
}

/// D11 core, ucode loader, SHM, AMT/RCMTA, and AC-PHY entrypoints.
pub mod d11 {
    use super::*;
    pub const WLC_UCODE_WRITE: RomAddr = RomAddr(0x0004_86E8);
    pub const WLC_UCODE_WRITE_BL_HOOK: RamAddr = RamAddr(0x0020_EF68);
    pub const WLC_READ_SHM: RomAddr = RomAddr(0x0004_9C0C);
    pub const WLC_READ_SHM_PATCH: RamAddr = RamAddr(0x001C_0130);
    pub const WLC_WRITE_SHM: RomAddr = RomAddr(0x0004_A8C4);
    pub const WLC_WRITE_SHM_PATCH: RamAddr = RamAddr(0x001C_01C4);
    pub const OBJMEM_READ16: RomAddr = RomAddr(0x0004_82F8);
    pub const OBJMEM_READ32: RomAddr = RomAddr(0x0004_831C);
    pub const OBJMEM_WRITE16: RomAddr = RomAddr(0x0004_845C);
    pub const AMT_ALLOC_SLOT: RomAddr = RomAddr(0x0006_75D8);
    pub const AMT_ALLOC_RA_BSSID: RomAddr = RomAddr(0x0006_74C8);
    pub const AMT_READ_ENTRY: RomAddr = RomAddr(0x0004_9B8C);
    pub const WLC_BMAC_CORERESET: RomAddr = RomAddr(0x0004_9204);
    pub const TEMPLATERAM_GET: RamAddr = RamAddr(0x0021_F0AC);
    pub const ACPHY_CAL: RamAddr = RamAddr(0x001D_D578);
    pub const ACPHY_PAPD_CAL: RamAddr = RamAddr(0x001D_9988);
    pub const ACPHY_CAL_CACHE_RESTORE: RamAddr = RamAddr(0x001D_DAA8);
    pub const ACPHY_SET_REGTBL_BW: RamAddr = RamAddr(0x001D_C38C);
}
