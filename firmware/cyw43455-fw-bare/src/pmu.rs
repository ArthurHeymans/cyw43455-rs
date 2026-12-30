//! Power management unit bring-up from a cold chip.
//!
//! After power-on only the crystal clock (ALP) runs. The backplane PLL (HT), which the CPU,
//! D11 core and PHY need, starts once the PMU knows how to sequence its power resources.
//! Values are the difference between a cold chip and one stock 7.45.265 has set up, read
//! over SDIO on a Pi 5 (37.4 MHz crystal).

use crate::mmio::CHIPCOMMON;
use cyw43455_regs::chipcommon as cc;
use cyw43455_regs::chipcommon::{ClockControlStatus, PmuControl};
use tock_registers::LocalRegisterCopy;

const CHIPCOMMON_BASE: usize = 0x1800_0000;
const CRYSTAL_KHZ: u32 = 37_400;

/// `chipcontrol` words: pad, LDO and clock-gating options.
const CHIP_CONTROL: &[(u32, u32)] = &[
    (0, 0x1018_421F),
    (1, 0x0481_1510),
    (2, 0x1511_5488),
    // Stock also sets bit 2 here, which tells `brcmfmac` that the chip can save its state and
    // power down. This firmware cannot.
    (3, 0x0F01_2C33),
    (4, 0xC048_0000),
    (5, 0x0000_3000),
    (6, 0x0000_0040),
];
const REGULATOR_CONTROL: &[(u32, u32)] = &[(4, 0x0802_0081)];
const PLL_CONTROL: &[(u32, u32)] = &[
    (0, 0x5080_0060),
    (1, 0x0C06_0803),
    (2, 0x0CB1_0806),
    (3, 0xE1B1_F7C9),
];
/// Power resources: index, mask of the resources it depends on, up/down delays.
#[rustfmt::skip]
const RESOURCES: &[(u32, u32, u32)] = &[
    (1, 0x0000_0001, 0x0001_0001),
    (2, 0x0000_0003, 0x000A_0004),
    (4, 0x0000_0007, 0x0001_0001),
    (5, 0x0000_1297, 0x0001_0001),
    (6, 0x0000_0517, 0x0001_0001),
    (7, 0x0000_0757, 0x000C_0001),
    (8, 0x0000_0003, 0x000A_0001),
    (9, 0x0000_0557, 0x0005_0001),
    (10, 0x0000_0003, 0x000A_0001),
    (11, 0x0000_0407, 0x0001_0001),
    (12, 0x0000_0757, 0x002C_0001),
    (13, 0x0000_17D7, 0x0002_0001),
    (16, 0x0000_1377, 0x0001_0001),
    (17, 0x0FC0_3FF7, 0x0001_0001),
    (19, 0x0FC2_3FF7, 0x0001_0001),
    (20, 0x0000_13F7, 0x0001_0001),
    (21, 0x0FDA_3FF7, 0x0001_0001),
    (22, 0x0700_3FD7, 0x0001_0001),
    (23, 0x0740_3FF7, 0x000A_000A),
    (24, 0x0000_07D7, 0x0013_0002),
    (25, 0x0000_07D7, 0x0013_0002),
    (26, 0x0000_0FD7, 0x0013_0002),
    (27, 0x07C0_3FF7, 0x0001_0001),
    (28, 0x0FCA_3FF7, 0x0005_0001),
    (29, 0x1FCA_3FF7, 0x0001_0001),
    (30, 0x3FFA_3FF7, 0x0001_0001),
];
/// Resources that may be turned on when a core asks for its clock.
const MAX_RESOURCES: u32 = 0x7FFF_FFFF;
/// Resources kept on: everything the HT clock needs. Stock drops to `1` when it sleeps.
const HT_RESOURCES: u32 = 0x3FCA_3FF7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HtClockTimeout;

fn read(offset: usize) -> u32 {
    CHIPCOMMON.read32(CHIPCOMMON_BASE + offset)
}

fn write(offset: usize, value: u32) {
    CHIPCOMMON.write32(CHIPCOMMON_BASE + offset, value);
}

fn write_indexed(address: usize, data: usize, words: &[(u32, u32)]) {
    for &(index, value) in words {
        write(address, index);
        write(data, value);
    }
}

/// Programs the PMU and waits for the HT clock.
pub fn init() -> Result<(), HtClockTimeout> {
    write_indexed(
        cc::CHIPCTL_ADDR_OFFSET,
        cc::CHIPCTL_DATA_OFFSET,
        CHIP_CONTROL,
    );
    write_indexed(
        cc::REGCTL_ADDR_OFFSET,
        cc::REGCTL_DATA_OFFSET,
        REGULATOR_CONTROL,
    );
    write_indexed(cc::PLLCTL_ADDR_OFFSET, cc::PLLCTL_DATA_OFFSET, PLL_CONTROL);
    for &(index, depends_on, delays) in RESOURCES {
        write(cc::RES_TABLE_SEL_OFFSET, index);
        write(cc::RES_DEP_MASK_OFFSET, depends_on);
        write(cc::RES_UPDN_TIMER_OFFSET, delays);
    }
    // Latch the PLL words, then let the PMU raise the resources.
    let mut control =
        LocalRegisterCopy::<u32, PmuControl::Register>::new(read(cc::PMU_CONTROL_OFFSET));
    control.modify(
        PmuControl::CRYSTAL_FREQUENCY.val(15)
            + PmuControl::ILP_DIVIDER.val(CRYSTAL_KHZ / 128)
            + PmuControl::NO_ILP_ON_WAIT::SET
            + PmuControl::PLL_CONTROL_UPDATE::SET,
    );
    write(cc::PMU_CONTROL_OFFSET, control.get());
    write(cc::MAX_RES_MASK_OFFSET, MAX_RESOURCES);
    write(cc::MIN_RES_MASK_OFFSET, HT_RESOURCES);

    (0..100_000)
        .map(|_| {
            LocalRegisterCopy::<u32, ClockControlStatus::Register>::new(read(cc::CLK_CTL_ST_OFFSET))
        })
        .any(|status| status.is_set(ClockControlStatus::HT_AVAILABLE))
        .then_some(())
        .ok_or(HtClockTimeout)
}
