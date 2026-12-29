#![no_std]

use tock_registers::register_bitfields;

/// SDIO Function 1 backplane access registers and window geometry.
pub mod sdio {
    pub const FUNC1_SBADDR_LOW: u32 = 0x1000A;
    pub const FUNC1_SBADDR_MID: u32 = 0x1000B;
    pub const FUNC1_SBADDR_HIGH: u32 = 0x1000C;
    pub const FUNC1_CHIPCLKCSR: u32 = 0x1000E;

    pub const BACKPLANE_WINDOW_MASK: u32 = 0xFFFF_8000;
    pub const BACKPLANE_OFFSET_MASK: u32 = 0x0000_7FFF;
    pub const BACKPLANE_WINDOW_SIZE: u32 = 0x0000_8000;
    pub const BACKPLANE_ACCESS_4B_FLAG: u32 = 0x0000_8000;

    pub const CHIPCOMMON_BASE: u32 = 0x1800_0000;
    pub const CHIPID_BCM43455_C0: u32 = 0x1526_4345;
}

/// ARM Cortex-R4 wrapper control constants.
pub mod armcr4 {
    pub const IOCTL_CPUHALT: u32 = 0x0020;
}

/// D11 MAC core register offsets.
pub mod d11 {
    pub const MACCONTROL_OFFSET: usize = 0x120;
    pub const PSM_MACCONTROL_H_OFFSET: usize = 0x482;
    pub const TXE_CTL_OFFSET: usize = 0x500;
    pub const TXE_PHYCTL_OFFSET: usize = 0x50C;
}

register_bitfields! [u8,
    /// SDIO Function 1 `CHIPCLKCSR` (`0x1000E`).
    pub ChipClkCsr [
        FORCE_ALP OFFSET(0) NUMBITS(1) [],
        FORCE_HT OFFSET(1) NUMBITS(1) [],
        FORCE_ILP OFFSET(2) NUMBITS(1) [],
        ALP_AVAIL_REQ OFFSET(3) NUMBITS(1) [],
        HT_AVAIL_REQ OFFSET(4) NUMBITS(1) [],
        FORCE_HW_CLKREQ_OFF OFFSET(5) NUMBITS(1) [],
        ALP_AVAIL OFFSET(6) NUMBITS(1) [],
        HT_AVAIL OFFSET(7) NUMBITS(1) [],
    ],
];

register_bitfields! [u32,
    /// D11 `maccontrol` (`0x120`).
    pub MacControl [
        EN_MAC OFFSET(0) NUMBITS(1) [],
        PSM_RUN OFFSET(1) NUMBITS(1) [],
        PSM_JMP_0 OFFSET(2) NUMBITS(1) [],
        SHM_EN OFFSET(8) NUMBITS(1) [],
        SHM_UPPER OFFSET(9) NUMBITS(1) [],
        IHR_EN OFFSET(10) NUMBITS(1) [],
        EN_PSMDBG OFFSET(13) NUMBITS(1) [],
        GPOUT_SEL OFFSET(14) NUMBITS(2) [],
        BIGEND OFFSET(16) NUMBITS(1) [],
        INFRA OFFSET(17) NUMBITS(1) [],
        AP OFFSET(18) NUMBITS(1) [],
        LOCK_RADIO OFFSET(19) NUMBITS(1) [],
        BCNS_PROMISC OFFSET(20) NUMBITS(1) [],
        PHYLOCK OFFSET(21) NUMBITS(1) [],
        KEEPCONTROL OFFSET(22) NUMBITS(1) [],
        KEEPBADFCS OFFSET(23) NUMBITS(1) [],
        PROMISC OFFSET(24) NUMBITS(1) [],
        HPS OFFSET(25) NUMBITS(1) [],
        WAKE OFFSET(26) NUMBITS(1) [],
        TBTTHOLD OFFSET(28) NUMBITS(1) [],
        DISCARD_PMQ OFFSET(30) NUMBITS(1) [],
        GMODE OFFSET(31) NUMBITS(1) [],
    ],
];

register_bitfields! [u16,
    /// Upper half of D11 `maccontrol` as seen by the PSM (`0x482`, `spr041`).
    pub PsmMacControlH [
        BIGEND OFFSET(0) NUMBITS(1) [],
        INFRA OFFSET(1) NUMBITS(1) [],
        AP OFFSET(2) NUMBITS(1) [],
        LOCK_RADIO OFFSET(3) NUMBITS(1) [],
        BCNS_PROMISC OFFSET(4) NUMBITS(1) [],
        PHYLOCK OFFSET(5) NUMBITS(1) [],
        KEEPCONTROL OFFSET(6) NUMBITS(1) [],
        KEEPBADFCS OFFSET(7) NUMBITS(1) [],
        PROMISC OFFSET(8) NUMBITS(1) [],
        HPS OFFSET(9) NUMBITS(1) [],
        WAKE OFFSET(10) NUMBITS(1) [],
        TBTTHOLD OFFSET(12) NUMBITS(1) [],
        DISCARD_PMQ OFFSET(14) NUMBITS(1) [],
        GMODE OFFSET(15) NUMBITS(1) [],
    ],
];
