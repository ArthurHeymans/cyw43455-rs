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

/// ARM Cortex-R4 wrapper control constants and known BCMA core IDs.
pub mod armcr4 {
    pub const IOCTL_CPUHALT: u32 = 0x0020;
    pub const CORE_CHIPCOMMON: u32 = 0x800;
    pub const CORE_80211: u32 = 0x812;
    pub const CORE_SDIO_DEV: u32 = 0x829;
    pub const CORE_ARM_CR4: u32 = 0x83E;
}

/// ChipCommon MMIO register offsets (relative to `sdio::CHIPCOMMON_BASE`).
pub mod chipcommon {
    pub const CHIPID_OFFSET: usize = 0x000;
    pub const CAPABILITIES_OFFSET: usize = 0x004;
    pub const CORECONTROL_OFFSET: usize = 0x008;
    pub const UART0_OFFSET: usize = 0x300;
    pub const EROMPTR_OFFSET: usize = 0x0FC;
}

/// AXI/BCMA wrapper offsets (relative to a core's `wrapbase`).
pub mod bcma {
    pub const IOCTL_OFFSET: usize = 0x408;
    pub const RESET_CTL_OFFSET: usize = 0x800;
}

/// SDIO device core (`0x18004000`, `rev 21`) register offsets.
pub mod sdiodev {
    pub const CORECONTROL_OFFSET: usize = 0x000;
    pub const CORESTATUS_OFFSET: usize = 0x004;
    pub const INTSTATUS_OFFSET: usize = 0x020;
    pub const HOSTINTMASK_OFFSET: usize = 0x024;
    pub const INTMASK_OFFSET: usize = 0x028;
    pub const TOSBMAILBOX_OFFSET: usize = 0x040;
    pub const TOHOSTMAILBOX_OFFSET: usize = 0x044;
    pub const TOSBMAILBOXDATA_OFFSET: usize = 0x048;
    pub const TOHOSTMAILBOXDATA_OFFSET: usize = 0x04C;
    pub const XMT0_OFFSET: usize = 0x200;
    pub const RCV0_OFFSET: usize = 0x220;

    /// `tohostmailbox` bit notifying host of queued F2 frames (`I_HMB_FRAME_IND`).
    pub const HMB_FRAME_IND: u32 = 1 << 2;
    /// `corestatus` bit indicating Function 2 is enabled by the host.
    pub const CORESTATUS_F2_ENABLED: u32 = 1 << 2;

    /// Host-owned mailbox status bits in `intstatus` (`I_HMB_SW0..3`).
    /// Firmware must NEVER write-1-to-clear these bits.
    pub const I_HMB_SW_MASK: u32 = 0x0000_00F0;
    /// DMA error bits (`I_PC | I_PD | I_DE | I_RU | I_RO | I_XU`).
    pub const I_ERRORS: u32 =
        (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 15);
    /// Device-owned bits safe for firmware to W1C-acknowledge (`I_RI | I_XI | I_ERRORS`).
    pub const I_DEVICE_DMA_ACK: u32 = (1 << 16) | (1 << 24) | I_ERRORS;
}

/// Stock ARM Cortex-R4 MPU region descriptors from CYW43455C0 7.45.265 (`0x199FB0`).
pub mod mpu {
    /// Region 0: 4 GiB base 0x0, Shareable Device (AP=RW/RW, TEX=0, C=0, B=1, S=1).
    pub const R0_DRBAR: u32 = 0x0000_0000;
    pub const R0_DRSR: u32 = 0x0000_003F;
    pub const R0_DRACR: u32 = 0x0000_0305;

    /// Region 1: 256 MiB base 0x0, Normal WB Shareable (AP=RW/RW, TEX=1, C=1, B=1, S=1).
    /// Covers mask ROM and TCM SRAM while leaving MMIO (`0x1800_0000..`) as Device.
    pub const R1_DRBAR: u32 = 0x0000_0000;
    pub const R1_DRSR: u32 = 0x0000_0037;
    pub const R1_DRACR: u32 = 0x0000_030F;
}

/// 64-bit Broadcom DMA engine register offsets (relative to `XMT0`/`RCV0`).
pub mod dma64 {
    pub const CONTROL_OFFSET: usize = 0x00;
    pub const PTR_OFFSET: usize = 0x04;
    pub const ADDRLOW_OFFSET: usize = 0x08;
    pub const ADDRHIGH_OFFSET: usize = 0x0C;
    pub const STATUS0_OFFSET: usize = 0x10;
    pub const STATUS1_OFFSET: usize = 0x14;

    pub const RING_ALIGN: usize = 0x2000;
    pub const DESC_SIZE: usize = 16;
}

/// D11 MAC core register offsets.
pub mod d11 {
    pub const MACCONTROL_OFFSET: usize = 0x120;
    pub const PSM_MACCONTROL_H_OFFSET: usize = 0x482;
    pub const TXE_CTL_OFFSET: usize = 0x500;
    pub const TXE_PHYCTL_OFFSET: usize = 0x50C;
}

register_bitfields! [u32,
    /// PL-368 DMP descriptor low word (entry kind; mask `0x7` ignores bit 3 extension flag).
    pub DmpDesc [
        VALID OFFSET(0) NUMBITS(1) [],
        KIND OFFSET(0) NUMBITS(4) [
            Empty = 0x0,
            Component = 0x1,
            MasterPort = 0x3,
            Address = 0x5,
            AddressExt = 0xD,
            Eot = 0xF,
        ],
    ],
    /// PL-368 DMP component descriptor word A.
    pub DmpCompA [
        CLASS OFFSET(4) NUMBITS(4) [],
        PARTNUM OFFSET(8) NUMBITS(12) [],
        DESIGNER OFFSET(20) NUMBITS(12) [],
    ],
    /// PL-368 DMP component descriptor word B.
    pub DmpCompB [
        NUM_MPORT OFFSET(4) NUMBITS(5) [],
        NUM_SPORT OFFSET(9) NUMBITS(5) [],
        NUM_MWRAP OFFSET(14) NUMBITS(5) [],
        NUM_SWRAP OFFSET(19) NUMBITS(5) [],
        REVISION OFFSET(24) NUMBITS(8) [],
    ],
    /// PL-368 DMP slave address descriptor.
    pub DmpAddr [
        SIZE_TYPE OFFSET(4) NUMBITS(2) [
            Sz4K = 0,
            Sz8K = 1,
            Sz16K = 2,
            SzDesc = 3,
        ],
        SLAVE_TYPE OFFSET(6) NUMBITS(2) [
            Slave = 0,
            Bridge = 1,
            SWrap = 2,
            MWrap = 3,
        ],
        PORT_NUM OFFSET(8) NUMBITS(4) [],
        ADDR_BASE OFFSET(12) NUMBITS(20) [],
    ],
    /// BCMA wrapper `IOCTL` register (`+0x408`).
    pub BcmaIoctl [
        CLK OFFSET(0) NUMBITS(1) [],
        FGC OFFSET(1) NUMBITS(1) [],
        CORE_BITS OFFSET(2) NUMBITS(12) [],
        PME_EN OFFSET(14) NUMBITS(1) [],
        BIST_EN OFFSET(15) NUMBITS(1) [],
    ],
    /// BCMA wrapper `RESET_CTL` register (`+0x800`).
    pub BcmaResetCtl [
        RESET OFFSET(0) NUMBITS(1) [],
    ],
    /// DMA64 transmit channel control register (`+0x00`).
    pub D64TxCtrl [
        XE OFFSET(0) NUMBITS(1) [],
        SE OFFSET(1) NUMBITS(1) [],
        LE OFFSET(2) NUMBITS(1) [],
        FL OFFSET(4) NUMBITS(1) [],
        PD OFFSET(11) NUMBITS(1) [],
        AE OFFSET(16) NUMBITS(2) [],
        BL OFFSET(18) NUMBITS(3) [
            Burst16 = 0,
            Burst32 = 1,
            Burst64 = 2,
            Burst128 = 3,
            Burst256 = 4,
            Burst512 = 5,
            Burst1024 = 6,
        ],
    ],
    /// DMA64 receive channel control register (`+0x00`).
    pub D64RxCtrl [
        RE OFFSET(0) NUMBITS(1) [],
        RO OFFSET(1) NUMBITS(7) [],
        FM OFFSET(8) NUMBITS(1) [],
        OC OFFSET(10) NUMBITS(1) [],
        PD OFFSET(11) NUMBITS(1) [],
        AE OFFSET(16) NUMBITS(2) [],
        BL OFFSET(18) NUMBITS(3) [
            Burst16 = 0,
            Burst32 = 1,
            Burst64 = 2,
            Burst128 = 3,
            Burst256 = 4,
            Burst512 = 5,
            Burst1024 = 6,
        ],
    ],
    /// DMA64 descriptor `ctrl1` word.
    pub D64DescCtrl1 [
        EOT OFFSET(28) NUMBITS(1) [],
        IOC OFFSET(29) NUMBITS(1) [],
        EOF OFFSET(30) NUMBITS(1) [],
        SOF OFFSET(31) NUMBITS(1) [],
    ],
    /// DMA64 descriptor `ctrl2` word.
    pub D64DescCtrl2 [
        BC OFFSET(0) NUMBITS(15) [],
        AE OFFSET(16) NUMBITS(2) [],
        PARITY OFFSET(18) NUMBITS(1) [],
    ],
    /// DMA64 channel status0 (`+0x10`).
    /// On CYW43455 SDIO device core rev 21 (non-4K-aligned descriptor mode),
    /// hardware exposes the low 16 bits of the descriptor address (measured
    /// `0xb700`/`0xaef0`/`0x2010` on live silicon).
    pub D64Status0 [
        CURR_DESC OFFSET(0) NUMBITS(16) [],
        STATE OFFSET(28) NUMBITS(4) [
            Disabled = 0,
            Active = 1,
            Idle = 2,
            Stopped = 3,
            Susp = 4,
        ],
    ],
    /// DMA64 channel status1 (`+0x14`).
    pub D64Status1 [
        ACTIVE_DESC OFFSET(0) NUMBITS(16) [],
        ERROR OFFSET(28) NUMBITS(4) [
            NoErr = 0,
            Dpe = 1,
            Dfu = 2,
            Dte = 3,
            Desre = 4,
            Coree = 5,
        ],
    ],
    /// SDIO device core `intstatus` / `intmask` (`+0x20`/`+0x28`).
    pub SdioInt [
        SMB_SW0 OFFSET(0) NUMBITS(1) [],
        SMB_SW1 OFFSET(1) NUMBITS(1) [],
        SMB_SW2 OFFSET(2) NUMBITS(1) [],
        SMB_SW3 OFFSET(3) NUMBITS(1) [],
        HMB_SW0 OFFSET(4) NUMBITS(1) [],
        HMB_SW1 OFFSET(5) NUMBITS(1) [],
        HMB_SW2 OFFSET(6) NUMBITS(1) [],
        HMB_SW3 OFFSET(7) NUMBITS(1) [],
        WR_OOSYNC OFFSET(8) NUMBITS(1) [],
        RD_OOSYNC OFFSET(9) NUMBITS(1) [],
        PC OFFSET(10) NUMBITS(1) [],
        PD OFFSET(11) NUMBITS(1) [],
        DE OFFSET(12) NUMBITS(1) [],
        RU OFFSET(13) NUMBITS(1) [],
        RO OFFSET(14) NUMBITS(1) [],
        XU OFFSET(15) NUMBITS(1) [],
        RI OFFSET(16) NUMBITS(1) [],
        BUSPWR OFFSET(17) NUMBITS(1) [],
        XMTDATA_AVAIL OFFSET(23) NUMBITS(1) [],
        XI OFFSET(24) NUMBITS(1) [],
        RF_TERM OFFSET(25) NUMBITS(1) [],
        WF_TERM OFFSET(26) NUMBITS(1) [],
        PCMCIA_XU OFFSET(27) NUMBITS(1) [],
        SBINT OFFSET(28) NUMBITS(1) [],
        CHIPACTIVE OFFSET(29) NUMBITS(1) [],
        SRESET OFFSET(30) NUMBITS(1) [],
        IOE2 OFFSET(31) NUMBITS(1) [],
    ],
];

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
