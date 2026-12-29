//! Milestone 4a: AC-PHY (`phytype 11`, `phyrev 20`) and Radio 20691 (`0.88.3.11`)
//! identity probe and `write_phy` readback/restore verification on a suspended D11 core.

use crate::d11::{D11Core, PhyReg, RadioId, RadioReg, Suspended};
use crate::mmio::dmb;
use core::ptr;
use cyw43455_fw::d11_report::{PHY_REPORT_ADDR, PHY_REPORT_MAGIC, PhyReport};
use cyw43455_regs::PhyVersion;
use zerocopy::little_endian::U32;

pub const EXPECTED_RADIO_REV: u8 = 0x58;
pub const EXPECTED_RADIO_ID: u16 = 0x030B;
const EXPECTED_PHY_TYPE: u16 = 11;
const EXPECTED_PHY_REV: u16 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PhyError {
    BadRadioId = 1,
    BadPhyVersion = 2,
    WriteReadbackMismatch = 3,
}

pub struct PhyIdentity {
    _radio_id: RadioId,
}

fn publish_report(rep: &PhyReport) {
    let dst = PHY_REPORT_ADDR as *mut PhyReport;
    let mut tmp = *rep;
    tmp.magic = [0; 8];
    unsafe {
        ptr::write_volatile(dst, tmp);
    }
    dmb();
    unsafe {
        ptr::write_volatile(dst as *mut [u8; 8], PHY_REPORT_MAGIC);
    }
    dmb();
}

/// Probes AC-PHY + Radio 20691 identity and verifies `write_phy` via safe save/write/
/// readback/restore on reg `0x6D8` (matches stock `0x001D_B938`). Leaves MAC suspended.
pub fn probe_and_report(core: &mut D11Core<Suspended>) -> Result<PhyIdentity, PhyError> {
    let mc = core.maccontrol();
    let psm = core.psmdebug();
    let mut phy = core.phy();

    let radio_id = phy.read_radio_id();
    let phyver = phy.phyversion();
    let bbcfg = phy.phybbconfig();

    let mut rep = PhyReport {
        radio_id: U32::new(radio_id.0),
        phyversion: U32::new(phyver.get() as u32),
        phybbconfig: U32::new(bbcfg as u32),
        maccontrol: U32::new(mc),
        psmdebug: U32::new(psm),
        ..PhyReport::default()
    };

    const PROBE_PHY_REGS: [u16; 4] = [0x00B, 0x00C, 0x400, 0x401];
    for (slot, &r) in rep.phy_regs.iter_mut().zip(PROBE_PHY_REGS.iter()) {
        if let Ok(reg) = PhyReg::try_from(r) {
            *slot = U32::new(phy.read_phy(reg) as u32);
        }
    }
    for (i, slot) in rep.radio_regs.iter_mut().enumerate() {
        if let Ok(reg) = RadioReg::try_from(i as u16) {
            *slot = U32::new(phy.read_radio(reg) as u32);
        }
    }

    // Verify 32-bit combined write_phy path (0x001D_FB16) using reg 0x6D8 (save/write/verify/restore).
    let mut wr_ok = false;
    if let Ok(test_reg) = PhyReg::try_from(0x6D8) {
        let orig = phy.read_phy(test_reg);
        let pattern = 0x5AA5u16;
        phy.write_phy(test_reg, pattern);
        let rb = phy.read_phy(test_reg);
        phy.write_phy(test_reg, orig);
        rep.phy_wr_wrote = U32::new(pattern as u32);
        rep.phy_wr_read = U32::new(rb as u32);
        wr_ok = rb == pattern;
        rep.phy_write_ok = U32::new(u32::from(wr_ok));
    }

    let result = if radio_id.rev() != EXPECTED_RADIO_REV || radio_id.id() != EXPECTED_RADIO_ID {
        Err(PhyError::BadRadioId)
    } else if phyver.read(PhyVersion::TYPE) != EXPECTED_PHY_TYPE
        || phyver.read(PhyVersion::REV) != EXPECTED_PHY_REV
    {
        Err(PhyError::BadPhyVersion)
    } else if !wr_ok {
        Err(PhyError::WriteReadbackMismatch)
    } else {
        Ok(PhyIdentity {
            _radio_id: radio_id,
        })
    };

    match result {
        Ok(_) => {
            rep.state = U32::new(1);
            rep.err_code = U32::new(0);
        }
        Err(e) => {
            rep.state = U32::new(0xE100);
            rep.err_code = U32::new(e as u32);
        }
    }

    publish_report(&rep);
    result
}
