//! Power management unit bring-up from a cold chip.
//!
//! After power-on only the crystal clock (ALP) runs. The backplane PLL (HT), which the CPU,
//! D11 core and PHY need, starts once the PMU knows how to sequence its power resources.
//! Values are the difference between a cold chip and one stock 7.45.265 has set up, read
//! over SDIO on a Pi 5 (37.4 MHz crystal).

use crate::mmio::CHIPCOMMON;
use cyw43455_regs::BarReg;
use cyw43455_regs::chipcommon as cc;
use cyw43455_regs::chipcommon::{ClockControlStatus, PmuControl};
use tock_registers::{Read, Write};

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
/// Resources kept on: everything the HT clock needs.
const HT_RESOURCES: u32 = 0x3FCA_3FF7;

/// Resources kept on while the radio sleeps, besides what they depend on. A core that asks for a
/// clock still gets it. This is the smallest set we found from which the host can wake the chip up
/// after a cold start. Stock uses `1`, but it prepares something for that which we do not know.
const SLEEP_RESOURCES: u32 = 0x000A_3FF7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HtClockTimeout;

fn write_indexed(address: BarReg<u32>, data: BarReg<u32>, words: &[(u32, u32)]) {
    let addr_reg = CHIPCOMMON.reg(address);
    let data_reg = CHIPCOMMON.reg(data);
    for &(index, value) in words {
        addr_reg.set(index);
        data_reg.set(value);
    }
}

/// Lets the PMU turn off what nobody uses.
pub fn set_sleeping(sleeping: bool) {
    let resources = if sleeping {
        SLEEP_RESOURCES
    } else {
        HT_RESOURCES
    };
    CHIPCOMMON.reg(cc::MIN_RES_MASK).set(resources);
}

/// Programs the PMU and waits for the HT clock.
pub fn init() -> Result<(), HtClockTimeout> {
    write_indexed(cc::CHIPCTL_ADDR, cc::CHIPCTL_DATA, CHIP_CONTROL);
    write_indexed(cc::REGCTL_ADDR, cc::REGCTL_DATA, REGULATOR_CONTROL);
    write_indexed(cc::PLLCTL_ADDR, cc::PLLCTL_DATA, PLL_CONTROL);
    let res_sel = CHIPCOMMON.reg(cc::RES_TABLE_SEL);
    let res_dep = CHIPCOMMON.reg(cc::RES_DEP_MASK);
    let res_timer = CHIPCOMMON.reg(cc::RES_UPDN_TIMER);
    for &(index, depends_on, delays) in RESOURCES {
        res_sel.set(index);
        res_dep.set(depends_on);
        res_timer.set(delays);
    }
    // Latch the PLL words, then let the PMU raise the resources.
    CHIPCOMMON.reg(cc::PMU_CONTROL).modify(
        PmuControl::CRYSTAL_FREQUENCY.val(15)
            + PmuControl::ILP_DIVIDER.val(CRYSTAL_KHZ / 128)
            + PmuControl::NO_ILP_ON_WAIT::SET
            + PmuControl::PLL_CONTROL_UPDATE::SET,
    );
    // Stock leaves a request for the HT clock here, which survives a reload. Then the clock would
    // never stop.
    CHIPCOMMON.reg(cc::RES_REQUEST_TIMER).set(0);
    CHIPCOMMON.reg(cc::MAX_RES_MASK).set(MAX_RESOURCES);
    CHIPCOMMON.reg(cc::MIN_RES_MASK).set(HT_RESOURCES);

    let clk_ctl = CHIPCOMMON.reg(cc::CLK_CTL_ST);
    (0..100_000)
        .any(|_| clk_ctl.is_set(ClockControlStatus::HT_AVAILABLE))
        .then_some(())
        .ok_or(HtClockTimeout)
}
