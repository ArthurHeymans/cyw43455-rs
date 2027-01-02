#![no_std]

use core::marker::PhantomData;
use tock_registers::{RegisterLongName, register_bitfields};

mod sealed {
    pub trait MmioPrimitive: tock_registers::UIntLike {
        const WIDTH: u32;
    }

    impl MmioPrimitive for u8 {
        const WIDTH: u32 = 1;
    }
    impl MmioPrimitive for u16 {
        const WIDTH: u32 = 2;
    }
    impl MmioPrimitive for u32 {
        const WIDTH: u32 = 4;
    }
    impl MmioPrimitive for u64 {
        const WIDTH: u32 = 8;
    }
}

/// Sealed unsigned integer widths valid for typed MMIO registers (`u8`, `u16`, `u32`, `u64`).
pub trait MmioPrimitive: sealed::MmioPrimitive {}
impl MmioPrimitive for u8 {}
impl MmioPrimitive for u16 {}
impl MmioPrimitive for u32 {}
impl MmioPrimitive for u64 {}

/// Typed register descriptor within an MMIO window (offset, access width, and bitfield type).
#[derive(Debug, PartialEq, Eq)]
pub struct BarReg<T: MmioPrimitive, R: RegisterLongName = ()> {
    offset: u32,
    _reg: PhantomData<(T, R)>,
}

impl<T: MmioPrimitive, R: RegisterLongName> Clone for BarReg<T, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: MmioPrimitive, R: RegisterLongName> Copy for BarReg<T, R> {}

impl<T: MmioPrimitive, R: RegisterLongName> BarReg<T, R> {
    #[must_use]
    pub(crate) const fn new(offset: u32) -> Self {
        Self {
            offset,
            _reg: PhantomData,
        }
    }

    #[must_use]
    pub const fn offset(self) -> u32 {
        self.offset
    }
}

/// Typed register descriptor for DMA-triggering registers (ring base addresses,
/// control, doorbell `PTR`) whose writes must remain `unsafe`.
#[derive(Debug, PartialEq, Eq)]
pub struct DmaBarReg<T: MmioPrimitive, R: RegisterLongName = ()> {
    offset: u32,
    _reg: PhantomData<(T, R)>,
}

impl<T: MmioPrimitive, R: RegisterLongName> Clone for DmaBarReg<T, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: MmioPrimitive, R: RegisterLongName> Copy for DmaBarReg<T, R> {}

impl<T: MmioPrimitive, R: RegisterLongName> DmaBarReg<T, R> {
    #[must_use]
    pub(crate) const fn new(offset: u32) -> Self {
        Self {
            offset,
            _reg: PhantomData,
        }
    }

    #[must_use]
    pub const fn offset(self) -> u32 {
        self.offset
    }
}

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
    pub const ARMCR4_BASE: u32 = 0x1800_2000;
    /// What connects the CPU to the other cores.
    pub const ARMCR4_WRAP_BASE: u32 = 0x1810_2000;
    pub const D11_BASE: u32 = 0x1800_1000;
    pub const SDIODEV_BASE: u32 = 0x1800_4000;
    pub const D11_WRAP_BASE: u32 = 0x1810_1000;
    pub const EROM_BASE: u32 = 0x1810_A000;
    pub const CHIPID_BCM43455_C0: u32 = 0x1526_4345;
}

/// The wrapper of the ARM core (`ARMCR4_WRAP_BASE`), which connects it to the other cores.
pub mod armcr4_wrap {
    use crate::BarReg;

    /// On which line each of the first four cores interrupts the CPU. No reset clears this.
    pub const INTERRUPT_LINES: BarReg<u32, InterruptLines::Register> = BarReg::new(0x000);

    tock_registers::register_bitfields! [u32,
        pub InterruptLines [
            /// The core has two lines. After power-on, this is 9.
            D11 OFFSET(8) NUMBITS(5) [
                /// What the microcode reports.
                Microcode = 1
            ]
        ]
    ];
}

/// Registers of the ARM Cortex-R4 core, and known BCMA core IDs.
pub mod armcr4 {
    use crate::BarReg;

    pub const CORECONTROL: BarReg<u32> = BarReg::new(0x000);
    /// Which cores may interrupt the CPU, one bit each.
    pub const INTERRUPT_MASK: BarReg<u32> = BarReg::new(0x018);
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
    pub const CLK_CTL_ST_OFFSET: usize = 0x1E0;
    pub const PMU_CONTROL_OFFSET: usize = 0x600;
    pub const MIN_RES_MASK_OFFSET: usize = 0x618;
    pub const MAX_RES_MASK_OFFSET: usize = 0x61C;
    pub const RES_TABLE_SEL_OFFSET: usize = 0x620;
    pub const RES_DEP_MASK_OFFSET: usize = 0x624;
    pub const RES_UPDN_TIMER_OFFSET: usize = 0x628;
    pub const CHIPCTL_ADDR_OFFSET: usize = 0x650;
    pub const CHIPCTL_DATA_OFFSET: usize = 0x654;
    /// `chipcontrol` register index holding template RAM base (`bits[25:16] << 8`).
    pub const PMU_CHIPCTL_TPL_REG: u32 = 4;
    pub const REGCTL_ADDR_OFFSET: usize = 0x658;
    pub const REGCTL_DATA_OFFSET: usize = 0x65C;
    pub const PLLCTL_ADDR_OFFSET: usize = 0x660;
    pub const PLLCTL_DATA_OFFSET: usize = 0x664;

    use crate::BarReg;

    pub const CHIPID: BarReg<u32> = BarReg::new(0x000);
    pub const CAPABILITIES: BarReg<u32> = BarReg::new(0x004);
    pub const CORECONTROL: BarReg<u32> = BarReg::new(0x008);
    pub const EROMPTR: BarReg<u32> = BarReg::new(0x0FC);
    pub const CLK_CTL_ST: BarReg<u32, ClockControlStatus::Register> = BarReg::new(0x1E0);
    pub const PMU_CONTROL: BarReg<u32, PmuControl::Register> = BarReg::new(0x600);
    pub const MIN_RES_MASK: BarReg<u32> = BarReg::new(0x618);
    /// Counts the slow clock, which never stops.
    pub const PMU_TIMER: BarReg<u32> = BarReg::new(0x614);
    pub const MAX_RES_MASK: BarReg<u32> = BarReg::new(0x61C);
    /// Asks for clocks for some time, or until it is cleared.
    pub const RES_REQUEST_TIMER: BarReg<u32> = BarReg::new(0x644);
    pub const RES_TABLE_SEL: BarReg<u32> = BarReg::new(0x620);
    pub const RES_DEP_MASK: BarReg<u32> = BarReg::new(0x624);
    pub const RES_UPDN_TIMER: BarReg<u32> = BarReg::new(0x628);
    pub const CHIPCTL_ADDR: BarReg<u32> = BarReg::new(0x650);
    pub const CHIPCTL_DATA: BarReg<u32> = BarReg::new(0x654);
    pub const REGCTL_ADDR: BarReg<u32> = BarReg::new(0x658);
    pub const REGCTL_DATA: BarReg<u32> = BarReg::new(0x65C);
    pub const PLLCTL_ADDR: BarReg<u32> = BarReg::new(0x660);
    pub const PLLCTL_DATA: BarReg<u32> = BarReg::new(0x664);

    tock_registers::register_bitfields! [u32,
        pub PmuControl [
            /// Crystal frequency code. 15 is 37.4 MHz.
            CRYSTAL_FREQUENCY OFFSET(2) NUMBITS(5) [],
            /// Do not keep the slow clock running while waiting.
            NO_ILP_ON_WAIT OFFSET(9) NUMBITS(1) [],
            /// Loads the `pllcontrol` words into the PLL.
            PLL_CONTROL_UPDATE OFFSET(10) NUMBITS(1) [],
            /// Crystal cycles (in units of 128 kHz) per slow-clock tick.
            ILP_DIVIDER OFFSET(16) NUMBITS(16) []
        ],
        pub ClockControlStatus [
            ALP_AVAILABLE OFFSET(16) NUMBITS(1) [],
            HT_AVAILABLE OFFSET(17) NUMBITS(1) []
        ],
        /// `chipcontrol` register 4 (`PMU_CHIPCTL_TPL_REG`): template RAM base is `TPL_BASE << 8`.
        pub ChipCtlTpl [
            TPL_BASE OFFSET(16) NUMBITS(10) []
        ]
    ];
}

/// AXI/BCMA wrapper offsets (relative to a core's `wrapbase`).
pub mod bcma {
    use crate::{BarReg, BcmaIoctl, BcmaResetCtl, D11Ioctl};

    pub const IOCTL_OFFSET: usize = 0x408;
    pub const RESET_CTL_OFFSET: usize = 0x800;
    pub const RESET_STATUS_OFFSET: usize = 0x804;

    pub const IOCTL: BarReg<u32, BcmaIoctl::Register> = BarReg::new(0x408);
    pub const D11_IOCTL: BarReg<u32, D11Ioctl::Register> = BarReg::new(0x408);
    pub const RESET_CTL: BarReg<u32, BcmaResetCtl::Register> = BarReg::new(0x800);
    pub const RESET_STATUS: BarReg<u32> = BarReg::new(0x804);
}

/// SDIO device core (`0x18004000`, `rev 21`) register offsets.
pub mod sdiodev {
    use crate::{BarReg, SdioInt};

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

    pub const CORECONTROL: BarReg<u32, CoreControl::Register> = BarReg::new(0x000);
    pub const CORESTATUS: BarReg<u32, CoreStatus::Register> = BarReg::new(0x004);
    pub const INTSTATUS: BarReg<u32, SdioInt::Register> = BarReg::new(0x020);
    pub const HOSTINTMASK: BarReg<u32, SdioInt::Register> = BarReg::new(0x024);
    pub const INTMASK: BarReg<u32, SdioInt::Register> = BarReg::new(0x028);
    /// After how many received frames, in the top byte, there is an interrupt.
    pub const RX_INTERRUPT: BarReg<u32> = BarReg::new(0x100);
    pub const TOSBMAILBOX: BarReg<u32> = BarReg::new(0x040);
    pub const TOHOSTMAILBOX: BarReg<u32, ToHostMailbox::Register> = BarReg::new(0x044);
    pub const TOSBMAILBOXDATA: BarReg<u32> = BarReg::new(0x048);
    pub const TOHOSTMAILBOXDATA: BarReg<u32, ToHostMailboxData::Register> = BarReg::new(0x04C);

    tock_registers::register_bitfields! [u32,
        pub CoreControl [
            F2_READY OFFSET(2) NUMBITS(1) []
        ],
        pub CoreStatus [
            F2_ENABLED OFFSET(2) NUMBITS(1) []
        ],
        pub ToHostMailbox [
            FRAME_IND OFFSET(2) NUMBITS(1) [],
            HOST_INT OFFSET(3) NUMBITS(1) []
        ],
        pub ToHostMailboxData [
            NAK_HANDLED OFFSET(0) NUMBITS(1) [],
            DEVICE_READY OFFSET(1) NUMBITS(1) [],
            FIRMWARE_READY OFFSET(3) NUMBITS(1) [],
            FIRMWARE_HALTED OFFSET(4) NUMBITS(1) [],
            VERSION OFFSET(16) NUMBITS(16) []
        ]
    ];

    /// `tohostmailbox` bit notifying host of queued F2 frames (`I_HMB_FRAME_IND`).
    pub const HMB_FRAME_IND: u32 = 1 << 2;
    /// `tohostmailbox` bit telling the host to read `tohostmailboxdata`.
    pub const HMB_HOST_INT: u32 = 1 << 3;
    /// `tohostmailboxdata` contents.
    pub const HMB_DATA_NAK_HANDLED: u32 = 1 << 0;
    pub const HMB_DATA_DEVICE_READY: u32 = 1 << 1;
    pub const HMB_DATA_FIRMWARE_READY: u32 = 1 << 3;
    pub const HMB_DATA_FIRMWARE_HALTED: u32 = 1 << 4;
    pub const HMB_DATA_VERSION_SHIFT: u32 = 16;
    /// Protocol version both sides must use.
    pub const SDPCM_VERSION: u32 = 4;
    /// `corestatus` bit indicating Function 2 is enabled by the host.
    pub const CORESTATUS_F2_ENABLED: u32 = 1 << 2;

    /// The host could not read a frame (`SMB_NAK`), in `intstatus`. It then ignores every frame
    /// until it gets [`HMB_DATA_NAK_HANDLED`].
    pub const I_SMB_NAK: u32 = 1 << 0;
    /// The host opened or closed Function 2 (`I_IOE2`), in `intstatus`.
    pub const I_F2_CHANGED: u32 = 1 << 31;
    /// Host-owned mailbox status bits in `intstatus` (`I_HMB_SW0..3`).
    /// Firmware must NEVER write-1-to-clear these bits.
    pub const I_HMB_SW_MASK: u32 = 0x0000_00F0;
    /// Frames from the host arrived.
    pub const I_RX: u32 = 1 << 16;
    /// DMA error bits (`I_PC | I_PD | I_DE | I_RU | I_RO | I_XU`).
    pub const I_ERRORS: u32 = (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 15);
    /// Device-owned bits safe for firmware to W1C-acknowledge (`I_RI | I_XI | I_ERRORS`).
    pub const I_DEVICE_DMA_ACK: u32 = (1 << 16) | (1 << 24) | I_ERRORS;
}

/// 64-bit Broadcom DMA engine register offsets (relative to `XMT0`/`RCV0`).
pub mod dma64 {
    use crate::{BarReg, D64RxCtrl, D64Status0, D64Status1, D64TxCtrl, DmaBarReg};

    pub const CONTROL_RAW: DmaBarReg<u32> = DmaBarReg::new(0x00);
    pub const TX_CONTROL: DmaBarReg<u32, D64TxCtrl::Register> = DmaBarReg::new(0x00);
    pub const RX_CONTROL: DmaBarReg<u32, D64RxCtrl::Register> = DmaBarReg::new(0x00);
    pub const PTR: DmaBarReg<u32> = DmaBarReg::new(0x04);
    pub const ADDRLOW: DmaBarReg<u32> = DmaBarReg::new(0x08);
    pub const ADDRHIGH: DmaBarReg<u32> = DmaBarReg::new(0x0C);
    pub const STATUS0: BarReg<u32, D64Status0::Register> = BarReg::new(0x10);
    pub const STATUS1: BarReg<u32, D64Status1::Register> = BarReg::new(0x14);

    pub const RING_ALIGN: usize = 0x2000;
    pub const DESC_SIZE: usize = 16;
}

/// D11 MAC core register offsets (`0x1800_1000`, `corerev 54`).
pub mod d11 {
    pub const MACCONTROL_OFFSET: usize = 0x120;
    pub const MACCOMMAND_OFFSET: usize = 0x124;
    pub const MACINTSTATUS_OFFSET: usize = 0x128;
    pub const MACINTMASK_OFFSET: usize = 0x12C;
    pub const TPLATEWRPTR_OFFSET: usize = 0x130;
    pub const TPLATEWRDATA_OFFSET: usize = 0x134;
    pub const PSMDEBUG_OFFSET: usize = 0x154;
    pub const PHYDEBUG_OFFSET: usize = 0x158;
    pub const MACHWCAP_OFFSET: usize = 0x15C;
    pub const OBJADDR_OFFSET: usize = 0x160;
    pub const OBJDATA_OFFSET: usize = 0x164;
    pub const OBJDATA_HI_OFFSET: usize = 0x166;
    pub const TSF_TIMERLOW_OFFSET: usize = 0x180;
    pub const TSF_TIMERHIGH_OFFSET: usize = 0x184;
    pub const CLK_CTL_ST_OFFSET: usize = 0x1E0;
    pub const RADIOREGADDR_OFFSET: usize = 0x3D8;
    pub const RADIOREGDATA_OFFSET: usize = 0x3DA;
    pub const PHYVERSION_OFFSET: usize = 0x3E0;
    pub const PHYBBCONFIG_OFFSET: usize = 0x3E2;
    pub const PHYANACORE_OFFSET: usize = 0x3E6;
    pub const PHYREGADDR_OFFSET: usize = 0x3FC;
    pub const PHYREGDATA_OFFSET: usize = 0x3FE;
    pub const XMTFIFODEF_OFFSET: usize = 0x406;
    pub const RXFIFO_START_OFFSET: usize = 0x42C;
    pub const RXFIFO_END_OFFSET: usize = 0x42E;
    pub const RXFIFO_BASE_OFFSET: usize = 0x43A;
    pub const RXFIFO_LIMIT_OFFSET: usize = 0x43C;
    pub const PSM_MACCONTROL_H_OFFSET: usize = 0x482;
    pub const TXE_CTL_OFFSET: usize = 0x500;
    pub const TXE_PHYCTL_OFFSET: usize = 0x50C;
    pub const TXFIFO_SZ_OFFSET: usize = 0x520;
    pub const TXQ_CTL_OFFSET: usize = 0x530;
    pub const TXQ_CTL_BUSY: u16 = 1 << 15;
    pub const TXQ_ARG0_OFFSET: usize = 0x532;
    pub const TXQ_ARG1_OFFSET: usize = 0x534;
    pub const TXQ_ARG2_OFFSET: usize = 0x536;
    pub const FIFO_ALLOC_CMD_OFFSET: usize = 0x540;
    pub const FIFO_ALLOC_BUSY: u16 = 1 << 0;
    pub const FIFO_ALLOC_SZ_OFFSET: usize = 0x542;
    pub const TXFIFO_CTL_OFFSET: usize = 0x548;
    pub const TXFIFO_START_OFFSET: usize = 0x54A;
    pub const TXFIFO_END_OFFSET: usize = 0x54C;
    pub const TXFIFO_DEF_OFFSET: usize = 0x54E;
    pub const TXFIFO_DEF2_OFFSET: usize = 0x550;
    pub const TXFIFO_EXTRA_OFFSET: usize = 0xB00;
    pub const TXFIFO_EXTRA2_OFFSET: usize = 0xB04;

    /// D11 TX status FIFO: four words, popped by reading them (`wlc_bmac_txstatus`, `0x001B_FDBC`).
    pub const TXSTATUS_OFFSET: usize = 0x170;

    /// D11 DMA64 RX FIFO 0 (`0x1800_1220`).
    pub const RCV0_OFFSET: usize = 0x220;
    /// D11 DMA64 TX FIFO 0 (`0x1800_1200`). Each further FIFO is one stride up.
    pub const XMT0_OFFSET: usize = 0x200;
    pub const XMT_STRIDE: usize = 0x40;

    /// SHM words the microcode copies to radio register `0x4A` per frame (`0x001D_08F8`).
    pub const SHM_TX_FILTER_OFDM: u32 = 0x190;
    pub const SHM_TX_FILTER_CCK: u32 = 0x192;

    /// Key PSM shared-memory (SHM) byte offsets (added for `FUN_001C_1408` FIFO setup).
    pub const SHM_FIFO_CFG_A: u32 = 0x19E;
    pub const SHM_FIFO_CFG_B: u32 = 0x1A0;
    pub const SHM_RX_CFG_80: u32 = 0x80;
    pub const SHM_RX_CFG_5C: u32 = 0x5C;

    /// BCMA wrapper IOCTL flags for D11 (`0x1810_1408`).
    pub const IOCTL_PHYCLOCKEN: u32 = 0x04;
    pub const IOCTL_PHYRESET: u32 = 0x08;
    pub const IOCTL_GMODE: u32 = 0x2000;

    /// `objaddr` (`+0x160`) selectors and auto-increment flags.
    pub const OBJADDR_UCM_SEL: u32 = 0x0000_0000;
    pub const OBJADDR_SHM_SEL: u32 = 0x0001_0000;
    pub const OBJADDR_SCR_SEL: u32 = 0x0002_0000;
    pub const OBJADDR_IHR_SEL: u32 = 0x0003_0000;
    pub const OBJADDR_AMT_SEL: u32 = 0x0004_0000;
    pub const OBJADDR_WINC: u32 = 0x0100_0000;
    pub const OBJADDR_RINC: u32 = 0x0200_0000;
    pub const OBJADDR_AUTO_INC: u32 = 0x0300_0000;

    /// Key PSM shared-memory (SHM) byte offsets.
    pub const SHM_BOM_REV_MAJOR: u32 = 0x00;
    pub const SHM_BOM_REV_MINOR: u32 = 0x02;
    pub const SHM_UCODE_DBGST: u32 = 0x40;
    /// Safe scratch byte offset for SHM round-trip self-test (while PSM is stopped).
    pub const SHM_SELFTEST_OFF: u32 = 0x20;

    use crate::{BarReg, D11ClkCtlSt, MacControl, PhyVersion, PsmMacControlH};

    pub const MACCONTROL: BarReg<u32, MacControl::Register> = BarReg::new(0x120);
    pub const MACCOMMAND: BarReg<u32> = BarReg::new(0x124);
    pub const MACINTSTATUS: BarReg<u32, MacIntStatus::Register> = BarReg::new(0x128);
    pub const MACINTMASK: BarReg<u32, MacIntStatus::Register> = BarReg::new(0x12C);
    pub const TPLATEWRPTR: BarReg<u32> = BarReg::new(0x130);
    pub const TPLATEWRDATA: BarReg<u32> = BarReg::new(0x134);
    pub const PSMDEBUG: BarReg<u32> = BarReg::new(0x154);
    pub const PHYDEBUG: BarReg<u32> = BarReg::new(0x158);
    pub const MACHWCAP: BarReg<u32> = BarReg::new(0x15C);
    pub const OBJADDR: BarReg<u32> = BarReg::new(0x160);
    pub const OBJDATA: BarReg<u32> = BarReg::new(0x164);
    pub const OBJDATA16: BarReg<u16> = BarReg::new(0x164);
    pub const OBJDATA_HI: BarReg<u16> = BarReg::new(0x166);
    pub const TXSTATUS: [BarReg<u32>; 4] = [
        BarReg::new(0x170),
        BarReg::new(0x174),
        BarReg::new(0x178),
        BarReg::new(0x17C),
    ];
    pub const TSF_TIMERLOW: BarReg<u32> = BarReg::new(0x180);
    pub const TSF_TIMERHIGH: BarReg<u32> = BarReg::new(0x184);
    pub const CLK_CTL_ST: BarReg<u32, D11ClkCtlSt::Register> = BarReg::new(0x1E0);
    pub const RADIOREGADDR: BarReg<u16> = BarReg::new(0x3D8);
    pub const RADIOREGDATA: BarReg<u16> = BarReg::new(0x3DA);
    pub const PHYVERSION: BarReg<u16, PhyVersion::Register> = BarReg::new(0x3E0);
    pub const PHYBBCONFIG: BarReg<u16> = BarReg::new(0x3E2);
    pub const PHYANACORE: BarReg<u16> = BarReg::new(0x3E6);
    pub const PHYREGADDR: BarReg<u16> = BarReg::new(0x3FC);
    pub const PHYREGADDR_DATA: BarReg<u32> = BarReg::new(0x3FC);
    pub const PHYREGDATA: BarReg<u16> = BarReg::new(0x3FE);
    pub const XMTFIFODEF: BarReg<u16> = BarReg::new(0x406);
    pub const RX_STATE: BarReg<u16> = BarReg::new(0x41A);
    pub const RXFIFO_START: BarReg<u16> = BarReg::new(0x42C);
    pub const RXFIFO_END: BarReg<u16> = BarReg::new(0x42E);
    pub const RXFIFO_BASE: BarReg<u16> = BarReg::new(0x43A);
    pub const RXFIFO_LIMIT: BarReg<u16> = BarReg::new(0x43C);
    pub const PSM_MACCONTROL_H: BarReg<u16, PsmMacControlH::Register> = BarReg::new(0x482);
    pub const TXE_CTL: BarReg<u16> = BarReg::new(0x500);
    pub const TXE_PHYCTL: BarReg<u16> = BarReg::new(0x50C);
    pub const TXFIFO_SZ: BarReg<u16> = BarReg::new(0x520);
    pub const TXQ_CTL: BarReg<u16, TxqCtl::Register> = BarReg::new(0x530);
    pub const TXQ_ARG0: BarReg<u16> = BarReg::new(0x532);
    pub const TXQ_ARG1: BarReg<u16> = BarReg::new(0x534);
    pub const TXQ_ARG2: BarReg<u16> = BarReg::new(0x536);
    pub const FIFO_ALLOC_CMD: BarReg<u16, FifoAllocCmd::Register> = BarReg::new(0x540);
    pub const FIFO_ALLOC_SZ: BarReg<u16> = BarReg::new(0x542);
    pub const TXFIFO_CTL: BarReg<u16> = BarReg::new(0x548);
    pub const TXFIFO_START: BarReg<u16> = BarReg::new(0x54A);
    pub const TXFIFO_END: BarReg<u16> = BarReg::new(0x54C);
    pub const TXFIFO_DEF: BarReg<u16> = BarReg::new(0x54E);
    pub const TXFIFO_DEF2: BarReg<u16> = BarReg::new(0x550);
    pub const SLOT_TIME: BarReg<u16> = BarReg::new(0x684);
    pub const IFS_CONTROL: BarReg<u16, IfsControl::Register> = BarReg::new(0x688);
    pub const MEDIUM_STATE: BarReg<u16> = BarReg::new(0x690);
    pub const TXFIFO_EXTRA: BarReg<u16> = BarReg::new(0xB00);
    pub const TXFIFO_EXTRA2: BarReg<u16> = BarReg::new(0xB04);

    tock_registers::register_bitfields! [u32,
        pub MacIntStatus [
            MAC_SUSPENDED OFFSET(0) NUMBITS(1) [],
            RX_FRAME OFFSET(16) NUMBITS(1) [],
            /// The microcode woke up for a beacon, whether that comes or not.
            BEACON_DUE OFFSET(25) NUMBITS(1) []
        ]
    ];

    tock_registers::register_bitfields! [u16,
        pub TxqCtl [
            BUSY OFFSET(15) NUMBITS(1) []
        ],
        pub FifoAllocCmd [
            BUSY OFFSET(0) NUMBITS(1) []
        ],
        pub IfsControl [
            USE_QUEUES OFFSET(2) NUMBITS(1) []
        ]
    ];

    tock_registers::register_bitfields! [u8,
        /// D11 RX status header flags (`status[16]`).
        pub RxStatusFlags [
            FCS_ERROR OFFSET(0) NUMBITS(1) [],
            PADDED OFFSET(2) NUMBITS(1) [],
            DECRYPTED OFFSET(3) NUMBITS(1) [],
            DECRYPT_ERROR OFFSET(4) NUMBITS(1) []
        ]
    ];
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
        EXT OFFSET(3) NUMBITS(1) [],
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
        /// How many reads may be on the way at once: 1, 2, 4 or 8.
        MR OFFSET(6) NUMBITS(2) [ One = 0, Two = 1, Four = 2, Eight = 3 ],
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
        /// Each frame starts at a descriptor with `SOF` set.
        SH OFFSET(9) NUMBITS(1) [],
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
    /// D11 BCMA wrapper `IOCTL` (`0x1810_1408`).
    pub D11Ioctl [
        CLK OFFSET(0) NUMBITS(1) [],
        FGC OFFSET(1) NUMBITS(1) [],
        PHYCLOCKEN OFFSET(2) NUMBITS(1) [],
        PHYRESET OFFSET(3) NUMBITS(1) [],
        BW OFFSET(6) NUMBITS(2) [
            Bw10 = 0,
            Bw20 = 1,
            Bw40 = 2,
            Bw80 = 3,
        ],
        DAC OFFSET(8) NUMBITS(2) [],
        GMODE OFFSET(13) NUMBITS(1) [],
    ],
    /// D11 `clk_ctl_st` (`0x1E0`).
    pub D11ClkCtlSt [
        REQ_HT OFFSET(4) NUMBITS(1) [],
        REQ_D11PLL OFFSET(8) NUMBITS(1) [],
        REQ_PHYPLL OFFSET(9) NUMBITS(1) [],
        AVAIL_HT OFFSET(17) NUMBITS(1) [],
        AVAIL_D11PLL OFFSET(24) NUMBITS(1) [],
        AVAIL_PHYPLL OFFSET(25) NUMBITS(1) [],
    ],
];

register_bitfields! [u16,
    /// D11 `phyversion` (`0x3E0`). Stock reads `phyversion & 0xFF` for rev (`0x14` = 20).
    pub PhyVersion [
        REV OFFSET(0) NUMBITS(8) [],
        TYPE OFFSET(8) NUMBITS(4) [],
        ANALOG OFFSET(12) NUMBITS(4) [],
    ],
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

/// TX header control and TX status words of `corerev 54`.
pub mod tx {
    use tock_registers::register_bitfields;

    register_bitfields! [u16,
        /// First control word of `D11AcTxh`. Older cores put IMMEDIATE_ACK at bit 0. Here bit
        /// 0 selects a short header format, and the microcode hangs if we set it.
        pub MacTxControlLow [
            /// Together with AGGREGATE_FALLBACK: the frame may go into an aggregate.
            AGGREGATE OFFSET(6) NUMBITS(1) [],
            IMMEDIATE_ACK OFFSET(7) NUMBITS(1) [],
            AGGREGATE_FALLBACK OFFSET(8) NUMBITS(1) [],
            IGNORE_PMQ OFFSET(9) NUMBITS(1) [],
            /// Stock sets this instead of AUTO_SEQUENCE for QoS data.
            QOS_DATA OFFSET(10) NUMBITS(1) [],
            AUTO_SEQUENCE OFFSET(11) NUMBITS(1) [],
            START_MSDU OFFSET(14) NUMBITS(1) []
        ],
        pub MacTxControlHigh [
            /// The TX status has one attempt count instead of attempts and successes per rate.
            SINGLE_ATTEMPT_COUNT OFFSET(1) NUMBITS(1) []
        ],
        /// `TxFrameID` of the TX header, returned in the TX status.
        pub TxFrameId [
            /// The queue the frame is on. The MAC never sends a frame that names another one.
            QUEUE OFFSET(0) NUMBITS(3) [],
            SEQUENCE OFFSET(5) NUMBITS(10) []
        ]
    ];

    register_bitfields! [u32,
        pub TxStatusWord0 [
            VALID OFFSET(0) NUMBITS(1) [],
            /// Why the MAC gave up on the frame without sending it. 0 if it did send it.
            SUPPRESS_REASON OFFSET(4) NUMBITS(4) [],
            /// How many frames this is about: all of an aggregate, or one.
            FRAMES OFFSET(8) NUMBITS(7) [],
            ACK_RECEIVED OFFSET(15) NUMBITS(1) [],
            FRAME_ID OFFSET(16) NUMBITS(16) []
        ]
    ];
}

register_bitfields! [u16,
    /// Broadcom encoded channel specifier (`chanspec_t`).
    pub Chanspec [
        CHANNEL OFFSET(0) NUMBITS(8) [],
        SIDEBAND OFFSET(8) NUMBITS(3) [],
        BANDWIDTH OFFSET(11) NUMBITS(3) [
            Bw20 = 2,
            Bw40 = 3,
            Bw80 = 4,
        ],
        BAND OFFSET(14) NUMBITS(2) [
            Band5G = 3,
            Band2G = 0,
        ],
    ],
];

/// Reused AC-PHY and Radio 20691 indirect register bitfields.
pub mod acphy {
    use tock_registers::register_bitfields;

    register_bitfields! [u16,
        /// PHY `0x001` baseband reset control.
        pub Phy001 [
            BB_RESET OFFSET(14) NUMBITS(1) []
        ],
        /// PHY `0x16A` classifier control.
        pub Phy16A [
            CLASSIFIER_HOLD OFFSET(14) NUMBITS(1) [],
            CLASSIFIER_RESET OFFSET(15) NUMBITS(1) []
        ],
        /// PHY `0x19E` baseband / table clock gate.
        pub Phy19E [
            BB_MULT_EN OFFSET(0) NUMBITS(1) [],
            TABLE_LOCK OFFSET(1) NUMBITS(1) [],
            RX_ISOLATE OFFSET(6) NUMBITS(1) []
        ],
        /// PHY `0xD21` RX DC offset DAC (`I` and `Q` 6-bit fields).
        pub PhyD21 [
            DAC_I OFFSET(1) NUMBITS(6) [],
            DAC_Q OFFSET(9) NUMBITS(6) []
        ],
        /// Radio `0x39` VCO status (bit 2 clears once VCO calibration settles).
        pub RadioVcoStatus [
            BUSY OFFSET(2) NUMBITS(1) []
        ],
        /// Radio `0x3B` PLL status.
        pub RadioPllStatus [
            LOCKED OFFSET(8) NUMBITS(1) []
        ],
        /// Radio `0xAB` clock/bandwidth mux.
        pub RadioClkMux [
            CLK_CODE OFFSET(1) NUMBITS(3) []
        ],
        /// Radio `0x97` bias calibration status.
        pub RadioBiasCal [
            DONE OFFSET(0) NUMBITS(1) [],
            ENABLE OFFSET(1) NUMBITS(1) [],
            CODE OFFSET(7) NUMBITS(4) []
        ],
        /// Radio `0x8E` RC calibration control.
        pub RadioRcCalCtrl [
            P1 OFFSET(5) NUMBITS(1) [],
            P2 OFFSET(3) NUMBITS(2) []
        ],
        /// Radio `0x91` RC calibration status.
        pub RadioRcCalStatus [
            DONE OFFSET(0) NUMBITS(1) []
        ],
        /// Radio `0x92` / `0x93` RC calibration count.
        pub RadioRcCalCount [
            COUNT OFFSET(0) NUMBITS(13) []
        ]
    ];
}
