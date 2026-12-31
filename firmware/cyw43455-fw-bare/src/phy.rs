//! Milestone 4a/4c: AC-PHY (`phytype 11`, `phyrev 20`) and Radio 20691 (`0.88.3.11`)
//! identity probe, 2.4 GHz init/RC-cal/PLL tune, and D11 RX FIFO 0 beacon capture.

use crate::d11::{D11Core, Phy, PhyReg, RadioId, RadioReg, Suspended, TxFilterCodes, delay_us};
use crate::d11_queue::RxQueue;
use crate::dma64::STATUS_LEN;
use crate::phy_setup::{self, Op};
use crate::phy_setup_5g;
use crate::phy_setup_width;
use crate::phy_tables::{self, ChanEntry20691};
use crate::report;
use cyw43455_fw::d11_report::{
    PHY_REPORT_ADDR, PHY_REPORT_MAGIC, PhyReport, RX_REPORT_ADDR, RX_REPORT_MAGIC, RX_SAMPLE_LEN,
    RxReport,
};
use cyw43455_fw::dot11::{self, Beacon, Management};
use cyw43455_fw::pll::Radio20691Pll;
use cyw43455_fw::power;
use cyw43455_fw::scan::{Band, Channel};
use cyw43455_fw::spectrum::{Spectrum, Width};
use cyw43455_regs::PhyVersion;
use cyw43455_regs::acphy::{
    Phy001, Phy16A, Phy19E, PhyD21, RadioBiasCal, RadioClkMux, RadioPllStatus, RadioRcCalCount,
    RadioRcCalCtrl, RadioRcCalStatus, RadioVcoStatus,
};
use tock_registers::LocalRegisterCopy;
use zerocopy::little_endian::U32;

pub const EXPECTED_RADIO_REV: u8 = 0x58;
pub const EXPECTED_RADIO_ID: u16 = 0x030B;
const EXPECTED_PHY_TYPE: u16 = 11;
const EXPECTED_PHY_REV: u16 = 20;

/// SHM word holding the current chanspec (`M_CURCHANNEL`).
const SHM_CURRENT_CHANNEL: u32 = 0x00A0;

/// An access point heard during the RX capture.
#[derive(Clone, Copy, Debug)]
pub struct HeardAp {
    pub channel: Channel,
    pub bssid: [u8; 6],
}

impl HeardAp {
    /// `None` if the beacon comes from another channel: the receiver also hears neighbours.
    fn from_beacon(tuned: u8, beacon: &Beacon) -> Option<Self> {
        let channel = Channel::new(tuned)?;
        beacon.is_on(channel).then_some(Self {
            channel,
            bssid: beacon.bssid,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PhyError {
    BadRadioId = 1,
    BadPhyVersion = 2,
    WriteReadbackMismatch = 3,
    UnknownChannel = 4,
    DmaError = 5,
    MacSuspendTimeout = 6,
    /// The RX capture heard no access point on the channel the TX check uses.
    NoAccessPoint = 7,
    TxQueue = 8,
    TxStatus = 9,
    RcCalibration = 10,
    PllUnlocked = 11,
}

pub struct PhyIdentity {
    _radio_id: RadioId,
}

fn publish_report(rep: &PhyReport) {
    unsafe { report::publish(PHY_REPORT_ADDR, rep, PHY_REPORT_MAGIC) };
}

fn publish_rx_report(rep: &RxReport) {
    unsafe { report::publish(RX_REPORT_ADDR, rep, RX_REPORT_MAGIC) };
}

/// Publishes a failed RX capture and passes the error on.
fn fail_rx(rep: &mut RxReport, state: u32, error: PhyError) -> PhyError {
    rep.state = U32::new(state);
    rep.err_code = U32::new(error as u32);
    publish_rx_report(rep);
    error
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
    let test_reg = PhyReg::new(0x6D8);
    let orig = phy.read_phy(test_reg);
    let pattern = 0x5AA5u16;
    phy.write_phy(test_reg, pattern);
    let rb = phy.read_phy(test_reg);
    phy.write_phy(test_reg, orig);
    rep.phy_wr_wrote = U32::new(pattern as u32);
    rep.phy_wr_read = U32::new(rb as u32);
    let wr_ok = rb == pattern;
    rep.phy_write_ok = U32::new(u32::from(wr_ok));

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

/// Runs stock Radio 20691 RC calibration (`FUN_001D_2354`) with params from `0x1F22F4+0x3E1`.
fn radio20691_rc_cal(phy: &mut Phy<'_>) -> Result<[RcCalSample; 3], PhyError> {
    const P1: [u16; 3] = [0x01, 0x01, 0x00];
    const P2: [u16; 3] = [0x00, 0x01, 0x02];
    const P3: [u16; 3] = [0x1C, 0x70, 0x40];
    const P4: [u16; 3] = [0x022D, 0x00F0, 0x010A];
    let mut results = [RcCalSample::default(); 3];

    let r3 = RadioReg::new(0x03);
    let r44 = RadioReg::new(0x44);
    let r4e = RadioReg::new(0x4E);
    let r8e = RadioReg::new(0x8E);
    let r8f = RadioReg::new(0x8F);
    let r90 = RadioReg::new(0x90);
    let r91 = RadioReg::new(0x91);
    let r92 = RadioReg::new(0x92);
    let r93 = RadioReg::new(0x93);
    let r94 = RadioReg::new(0x94);

    phy.mod_radio(r3, 0x0080, 0x0080);
    for (i, slot) in results.iter_mut().enumerate() {
        let mut ctrl = LocalRegisterCopy::<u16, RadioRcCalCtrl::Register>::new(phy.read_radio(r8e));
        ctrl.modify(RadioRcCalCtrl::P1.val(P1[i]) + RadioRcCalCtrl::P2.val(P2[i]));
        phy.write_radio(r8e, ctrl.get());
        phy.mod_radio(r8f, 0xFF00, P3[i] << 8);
        phy.write_radio(r90, P4[i]);
        if i == 2 {
            phy.mod_radio(r44, 0x0001, 0x0000);
            phy.mod_radio(r4e, 0x0008, 0x0008);
        }
        phy.mod_radio(r8e, 0x0001, 0x0000);
        phy.delay_us(1);
        phy.mod_radio(r8e, 0x0001, 0x0001);
        phy.delay_us(35);
        phy.mod_radio(r8f, 0x0001, 0x0001);
        let done = (0..100).any(|_| {
            phy.delay_us(100);
            LocalRegisterCopy::<u16, RadioRcCalStatus::Register>::new(phy.read_radio(r91))
                .is_set(RadioRcCalStatus::DONE)
        });
        phy.mod_radio(r8f, 0x0001, 0x0000);
        if !done {
            return Err(PhyError::RcCalibration);
        }
        let lo = LocalRegisterCopy::<u16, RadioRcCalCount::Register>::new(phy.read_radio(r92))
            .read(RadioRcCalCount::COUNT);
        let hi = LocalRegisterCopy::<u16, RadioRcCalCount::Register>::new(phy.read_radio(r93))
            .read(RadioRcCalCount::COUNT);
        *slot = RcCalSample { lo, hi };
        if i == 2 {
            let _ = phy.read_radio(r94);
            phy.mod_radio(r4e, 0x0008, 0x0000);
        }
        phy.mod_radio(r8e, 0x0001, 0x0000);
    }
    phy.mod_radio(r3, 0x0080, 0x0000);
    Ok(results)
}

/// Measured low/high counts from one Radio 20691 RC calibration pass.
#[derive(Clone, Copy, Debug, Default)]
pub struct RcCalSample {
    pub lo: u16,
    pub hi: u16,
}

impl RcCalSample {
    fn pack(self) -> U32 {
        U32::new((u32::from(self.hi) << 16) | u32::from(self.lo))
    }
}

/// Restarts the AGC and packet classifier (`0x001D_11F8`).
fn restart_classifier(phy: &mut Phy<'_>) {
    const CLASSIFIER: PhyReg = PhyReg::new(0x16A);
    let mut reg = LocalRegisterCopy::<u16, Phy16A::Register>::new(phy.read_phy(CLASSIFIER));
    reg.modify(Phy16A::CLASSIFIER_RESET::SET);
    phy.write_phy(CLASSIFIER, reg.get());
    reg.modify(Phy16A::CLASSIFIER_RESET::CLEAR);
    phy.write_phy(CLASSIFIER, reg.get());
    phy.delay_us(10);
}

/// Executes AC-PHY rev 20 & Radio 20691 bring-up (`0x1D2E30`, `0x1D231C`, `0x1D2354`, `0x1DDC74`).
fn init_acphy_2g(phy: &mut Phy<'_>) -> Result<([RcCalSample; 3], TxFilterCodes), PhyError> {
    // FUN_001d2e30: digital PHY clock/reset + Radio 20691 register init pairs (0x201298).
    phy.apply_batch(&phy_tables::BATCH_PHY_INIT_A);
    phy.delay_us(100);
    phy.write_phy(PhyReg::new(0x408), 6);
    for &(reg, val) in &phy_tables::RADIO_INIT_PAIRS {
        if let Ok(rr) = RadioReg::try_from(reg) {
            phy.write_radio(rr, val);
        }
    }
    phy.mod_radio(RadioReg::new(0xAA), 0x0008, 0x0008);
    phy.mod_radio(RadioReg::new(0xA6), 0x0800, 0x0000);
    phy.apply_batch(&phy_tables::BATCH_RAD_PWR_A);
    phy.apply_batch(&phy_tables::BATCH_RAD_PWR_B);
    phy.mod_radio(RadioReg::new(0x65), 0x3C00, 0x2000);
    phy.mod_radio(RadioReg::new(0x71), 0x3F00, 0x1600);
    phy.mod_radio(RadioReg::new(0x6F), 0x000F, 0x000F);
    phy.apply_batch(&phy_tables::BATCH_PHY_INIT_B);
    phy.delay_us(100);
    phy.apply_batch(&phy_tables::BATCH_PHY_INIT_C);

    // FUN_001d231c: Radio 20691 analog power-up + bias cal (0x1D2160).
    phy.apply_batch(&phy_tables::BATCH_RAD_INIT_A);
    phy.delay_us(200);
    phy.apply_batch(&phy_tables::BATCH_RAD_INIT_B);
    phy.apply_batch(&phy_tables::BATCH_RAD_INIT_C);
    phy.delay_us(100);
    let r97 = RadioReg::new(0x97);
    let r98 = RadioReg::new(0x98);
    let r9a = RadioReg::new(0x9A);
    let r9b = RadioReg::new(0x9B);
    phy.mod_radio(r98, 0x4000, 0x4000);
    phy.delay_us(100);
    phy.mod_radio(r98, 0x4000, 0x0000);
    phy.delay_us(100);
    let mut bias = LocalRegisterCopy::<u16, RadioBiasCal::Register>::new(phy.read_radio(r97));
    bias.modify(RadioBiasCal::ENABLE::SET);
    phy.write_radio(r97, bias.get());
    phy.delay_us(100);
    phy.mod_radio(r98, 0x4000, 0x4000);
    let mut ok = false;
    for _ in 0..101 {
        if LocalRegisterCopy::<u16, RadioBiasCal::Register>::new(phy.read_radio(r97))
            .is_set(RadioBiasCal::DONE)
        {
            ok = true;
            break;
        }
        phy.delay_us(100);
    }
    phy.mod_radio(r98, 0x4000, 0x0000);
    let mut bias = LocalRegisterCopy::<u16, RadioBiasCal::Register>::new(phy.read_radio(r97));
    bias.modify(RadioBiasCal::ENABLE::CLEAR);
    phy.write_radio(r97, bias.get());
    if ok {
        let v = LocalRegisterCopy::<u16, RadioBiasCal::Register>::new(phy.read_radio(r97))
            .read(RadioBiasCal::CODE);
        let next = if v == 0x0F { 0x0F } else { v + 1 };
        phy.mod_radio(r9b, 0x000F, next);
        phy.mod_radio(r9a, 0x0008, 0x0008);
    }
    phy.mod_radio(RadioReg::new(0x87), 0x00F0, 0x0080);
    phy.apply_batch(&phy_tables::BATCH_RAD_INIT_D);

    // FUN_001d2354: Radio 20691 RC calibration.
    let rc_cal = radio20691_rc_cal(phy)?;

    // FUN_001ddc74: AC-PHY core init + zero tables 3, 4, 0x5D.
    phy.write_phy(PhyReg::new(0x410), 0x0077);
    phy.apply_batch(&phy_tables::BATCH_ACPHY_CORE_A);
    for &(reg, val) in &[
        (0x728u16, 0x0080u16),
        (0x720, 0x0180),
        (0x729, 0x0000),
        (0x721, 0x5000),
        (0x645, 0x025C),
    ] {
        if let Ok(r) = PhyReg::try_from(reg) {
            phy.write_phy(r, val);
        }
    }
    let r73a = PhyReg::new(0x73A);
    let v = phy.read_phy(r73a);
    phy.write_phy(r73a, v | 0x0100);
    let r725 = PhyReg::new(0x725);
    let v = phy.read_phy(r725);
    phy.write_phy(r725, v | 0x0400);
    phy.mod_phy(PhyReg::new(0x729), 0x0001, 0x0000);
    phy.mod_phy(PhyReg::new(0x721), 0x0001, 0x0001);
    phy.apply_batch(&phy_tables::BATCH_ACPHY_CORE_B);
    write_switch_control(phy);
    phy.write_table_zero(3, 256, 32);
    phy.write_table_zero(4, 256, 8);
    phy.write_table_zero(0x5D, 128, 8);
    phy.mod_radio(RadioReg::new(0x42), 0x8000, 0x0000);

    // Program baseband filter bandwidth regs (0x47..0x4C) from measured RC cal (FUN_001D_08F8).
    let d0 = u64::from(rc_cal[0].hi.saturating_sub(rc_cal[0].lo));
    if d0 == 0 {
        // Zero filter codes would mute the transmitter.
        return Err(PhyError::RcCalibration);
    }
    let xtal_shift = 37_400_000u64 >> 12;
    let rc0 = ((0x18CA5u64 * d0) / xtal_shift) as u32;
    // 9-bit filter codes. Stock scales both from the first RC measurement (`0x001D_2354`).
    let filter_code = |scale: u32| ((rc0 * scale) >> 15).min(0x01FF) as u16;
    let tx_filter = TxFilterCodes {
        ofdm: filter_code(0x0202),
        cck: filter_code(0x003E),
    };
    let v47 = ((rc0 * 0x29D2) >> 15).min(0x1FFF) as u16;
    let v4b = ((rc0 * 0x202B) >> 15).min(0x1FFF) as u16;
    let v48 = ((rc0 * 0x28DE) >> 15).min(0x1FFF) as u16;
    let v49 = ((rc0 * 0x1952) >> 15).min(0x1FFF) as u16;
    phy.mod_radio(RadioReg::new(0x47), 0x1FFF, v47);
    phy.mod_radio(RadioReg::new(0x4B), 0x1FFF, v4b);
    phy.mod_radio(RadioReg::new(0x48), 0x1FFF, v48);
    phy.mod_radio(RadioReg::new(0x49), 0x1FFF, v49);
    phy.mod_radio(RadioReg::new(0x4A), 0x01FF, tx_filter.ofdm);
    phy.mod_radio(RadioReg::new(0x4C), 0x00FF, 0x0060);

    // FUN_001D_6838 + FUN_001D_784C + FUN_001D_73CC + FUN_001C_EC40 + FUN_001D_04C4 + FUN_001D_2B74:
    // Full AC-PHY rev 20 cold init & RFSEQ table 7 (TX/RX/LNA/TR switch state machine).
    let r19e = PhyReg::new(0x19E);
    let r40f = PhyReg::new(0x40F);
    phy.mod_phy(PhyReg::new(0x5AB), 0x4000, 0x4000);
    phy.write_phy(PhyReg::new(0x3C4), 0x0668);
    phy.mod_phy(r19e, 0x0200, 0x0200);
    phy.mod_phy(r19e, 0x003C, 0x0010);
    let mut v19e = LocalRegisterCopy::<u16, Phy19E::Register>::new(phy.read_phy(r19e));
    v19e.modify(Phy19E::BB_MULT_EN::SET);
    phy.write_phy(r19e, v19e.get());
    v19e.modify(Phy19E::BB_MULT_EN::CLEAR);
    phy.write_phy(r19e, v19e.get());
    phy.mod_phy(PhyReg::new(0x19F), 0x2000, 0x0000);
    phy.mod_phy(r40f, 0x4000, 0x0000);
    phy.mod_phy(PhyReg::new(0x176), 0x0010, 0x0010);
    phy.write_phy(PhyReg::new(0x1F2), 200);
    phy.write_phy(PhyReg::new(0x025), 0x0030);
    phy.mod_phy(r40f, 0x0200, 0x0000);
    phy.apply_batch(&phy_tables::BATCH_D6A4C);
    phy.apply_batch(&phy_tables::BATCH_D6A50);
    phy.apply_batch(&phy_tables::BATCH_D6A54);
    for &(reg, val) in &[(0x1E3u16, 0x0048u16), (0x197, 0x0018)] {
        if let Ok(r) = PhyReg::try_from(reg) {
            phy.write_phy(r, val);
        }
    }
    phy.apply_batch(&phy_tables::BATCH_D6A58);
    phy.apply_batch(&phy_tables::BATCH_D6A5C);
    phy.apply_batch(&phy_tables::BATCH_D6A60);
    phy.write_phy(PhyReg::new(0x400), 0x0000);
    phy.mod_phy(PhyReg::new(0x1CA), 0x1000, 0x1000);
    reset_baseband(phy);
    phy.mod_phy(PhyReg::new(0x072), 0x0004, 0x0004);
    phy.apply_batch(&phy_tables::BATCH_D6A64);
    phy.mod_phy(PhyReg::new(0x690), 0x0600, 0x0600);
    for &(reg, val) in &[
        (0x1E6u16, 0x0030u16),
        (0x160, 0x0029),
        (0x401, 0x1111),
        (0x020, 0x0012),
        (0x027, 0x02A8),
    ] {
        if let Ok(r) = PhyReg::try_from(reg) {
            phy.write_phy(r, val);
        }
    }
    // FUN_001d04c4: radio/phy misc defaults.
    phy.write_radio(RadioReg::new(0xEA), 0xFC00);
    phy.write_radio(RadioReg::new(0xEB), 0x003F);
    for &(reg, mask, val) in &[
        (0x500u16, 0x0400u16, 0x0400u16),
        (0xD21, 0x8000, 0x0000),
        (0x6F7, 0x0100, 0x0100),
        (0xC17, 0x0800, 0x0800),
        (0x1F7, 0xFF00, 0x2200),
    ] {
        if let Ok(r) = PhyReg::try_from(reg) {
            phy.mod_phy(r, mask, val);
        }
    }
    phy.apply_batch(&phy_tables::BATCH_D0648);
    phy.mod_phy(PhyReg::new(0x1A9), 0x4000, 0x0000);
    phy.mod_phy(PhyReg::new(0x29C), 0x1FE0, 0x0C00);
    phy.apply_batch(&phy_tables::BATCH_D064C);
    phy.mod_phy(PhyReg::new(0x298), 0xFF00, 0x7700);
    phy.mod_phy(PhyReg::new(0x3A9), 0x8000, 0x0000);
    phy.apply_batch(&phy_tables::BATCH_D6A68);

    // FUN_001d784c: populate RFSEQ table 7 + tables 0x19, 0x1A, 0x14, 2.
    phy.write_table_u16(7, 0x000, &phy_tables::T7_00);
    phy.write_table_u16(7, 0x010, &phy_tables::T7_10);
    phy.write_table_u16(7, 0x020, &phy_tables::T7_20);
    phy.write_table_u16(7, 0x070, &phy_tables::T7_70);
    phy.write_table_u16(7, 0x080, &phy_tables::T7_80);
    phy.write_table_u16(7, 0x090, &phy_tables::T7_90);
    phy.write_table_u16(7, 0x121, &phy_tables::T7_121);
    phy.write_table_u16(7, 0x131, &phy_tables::T7_121);
    phy.write_table_u16(7, 0x124, &phy_tables::T7_124);
    phy.write_table_u16(7, 0x137, &phy_tables::T7_124);
    for off in [0x3C6u16, 0x3C7, 0x3D6, 0x3D7, 0x3E6, 0x3E7] {
        phy.write_table_u16(7, off, &[0x0020]);
    }
    phy.write_table_u16(7, 0x0E7, &[0x0028]);
    phy.write_table_u16(7, 0x0E8, &[0x002B]);
    phy.write_table_u16(7, 0x14B, &[0x82C0]);
    phy.write_table_u32(0x19, 0, &phy_tables::T19);
    phy.write_table_u32(0x1A, 0, &phy_tables::T1A);
    phy.write_table_u48(0x14, 0, 0x0000, 0x0002, 0x0000);
    phy.write_table_u48(0x14, 1, 0x0034, 0x0003, 0x0000);
    phy.write_table_u48(0x14, 2, 0x0000, 0x0002, 0x0000);
    phy.write_table_u48(0x14, 3, 0x000C, 0x0003, 0x0000);
    phy.write_table_u48(0x14, 4, 0x4000, 0x0000, 0x0000);
    phy.write_table_u48(0x14, 5, 0x0000, 0x0000, 0x0000);
    phy.write_table_u8(2, 0, &phy_tables::T2);

    // FUN_001d73cc (20 MHz) + FUN_001cec40 (20 MHz 2.4 GHz).
    for &(reg, mask, val) in &[
        (0x076u16, 0x0010u16, 0x0010u16),
        (0x076, 0x0007, 0x0001),
        (0x140, 0x0800, 0x0800),
        (0x164, 0x0010, 0x0010),
        (0x180, 0x001F, 0x0015),
        (0x176, 0x0020, 0x0000),
        (0x1AE, 0x01FC, 0x0030),
        (0x1AE, 0xFE00, 0x1600),
        (0x1B5, 0x00FF, 0x0097),
        (0x312, 0x00FF, 0x0013),
        (0x313, 0xFF00, 0x1300),
        (0x361, 0x1FFF, 0x0080),
        (0x6ED, 0x00FF, 0x000A),
        (0x6EF, 0x00FF, 0x000F),
        (0x6EF, 0xFF00, 0x0E00),
        (0x73A, 0x0080, 0x0080),
        (0x725, 0x0200, 0x0200),
    ] {
        if let Ok(r) = PhyReg::try_from(reg) {
            phy.mod_phy(r, mask, val);
        }
    }
    // Set rfseq table 7 @ 0x142..0x14A bits [8:3] = 5 (20 MHz, FUN_001d7280).
    for idx in 0..9u16 {
        let lo = phy.read_table_u16(7, 0x142 + idx);
        let hi = phy.read_table_u16(7, 0x362 + idx);
        let mut combined = (lo as u32) | ((hi as u32) << 16);
        combined = (combined & !0x01F8) | (5 << 3) | (5 << 6);
        phy.write_table_u16(7, 0x142 + idx, &[combined as u16]);
        phy.write_table_u16(7, 0x362 + idx, &[(combined >> 16) as u16]);
    }
    phy.write_table_u16(7, 0x030, &phy_tables::T7_30);
    phy.write_table_u16(7, 0x0A0, &phy_tables::T7_A0);
    phy.write_table_u16(7, 0x040, &phy_tables::T7_40);
    phy.write_table_u16(7, 0x0B0, &phy_tables::T7_B0);
    phy.write_table_u16(7, 0x050, &phy_tables::T7_50);
    phy.write_table_u16(7, 0x0C0, &phy_tables::T7_C0);
    phy.apply_batch(&phy_tables::BATCH_D75B8);
    for &(reg, val) in &[(0x197u16, 0x0014u16), (0x198, 0x0010)] {
        if let Ok(r) = PhyReg::try_from(reg) {
            phy.write_phy(r, val);
        }
    }

    // FUN_001d2b74 (20 MHz, bw/clock mux): phy[0x175] and rad[0xAB].
    phy.apply_batch(&phy_tables::BATCH_D2D20);
    phy.apply_batch(&phy_tables::BATCH_D2D24);
    let rab = RadioReg::new(0xAB);
    // Clock code 3: this board sets bit 0 of its bandwidth options (`0x001D_2B74`).
    let mut clk_mux = LocalRegisterCopy::<u16, RadioClkMux::Register>::new(phy.read_radio(rab));
    clk_mux.modify(RadioClkMux::CLK_CODE.val(3));
    phy.write_radio(rab, clk_mux.get());
    phy.mod_phy(PhyReg::new(0x175), 0x0010, 0x0000);

    // FUN_001D_70B4 (2G RF/LNA/TR switch) + FUN_001D_70FC (CCA/ED thresholds).
    const BATCH_2G_RF_SW: [u16; 18] = [
        0x80C0, 0x0001, 0x0001, 0x80C1, 0x0040, 0x0000, 0x80C3, 0x0020, 0x0020, 0x80C1, 0x0400,
        0x0400, 0x80C3, 0x0010, 0x0010, 0x80C4, 0x0200, 0x0200,
    ];
    phy.apply_batch(&BATCH_2G_RF_SW);
    phy.mod_radio(RadioReg::new(0xCC), 0x007E, 0x0008);

    // FUN_001d35dc + FUN_001d36a4 + FUN_001d6c34 + FUN_001de506 + FUN_001dc74c:
    // Populate 2.4 GHz RX gain tables (0x0B, 0x44, 0x45) and initial AGC gains (0x6DC..0x6FE).
    phy.write_table_u8(0x0B, 0x10, &phy_tables::T0B_10_MAX);
    phy.write_table_u8(0x0B, 0x50, &phy_tables::T0B_10_MAX);
    phy.write_table_u8(0x0B, 0x20, &phy_tables::T0B_20_CLIP);
    phy.write_table_u8(0x0B, 0x60, &phy_tables::T0B_20_CLIP);
    phy.write_table_u8(0x44, 0x08, &phy_tables::T44_08_LNA1);
    phy.write_table_u8(0x45, 0x08, &phy_tables::T45_08_IDX);
    phy.write_table_u8(0x44, 0x10, &phy_tables::T44_10_LNA2);
    phy.write_table_u8(0x45, 0x10, &phy_tables::T45_10_IDX);
    phy.write_table_u8(0x44, 0x20, &phy_tables::T44_20_GAIN);
    phy.write_table_u8(0x45, 0x20, &phy_tables::T45_20_IDX);
    phy.write_table_u8(0x45, 0x73, &[2]);
    phy.write_table_u8(0x0B, 0x08, &phy_tables::T45_08_IDX);
    phy.write_table_u8(0x0B, 0x48, &phy_tables::T45_08_IDX);
    // Initial RX gain targets (FUN_001dc74c / FUN_001d484e, elna_on=0, 2.4 GHz):
    // phy[0x6DC..0x6E5] = lna1/lna2/tia/lpf codes, phy[0x6E8/0x6FE] = initgain clip, phy[0x6F9/0x6FA].
    for &(reg, val) in &[
        (0x6DCu16, 0x000Au16),
        (0x6DD, 0x0004),
        (0x6DE, 0x0008),
        (0x6DF, 0x0004),
        (0x6E0, 0x0006),
        (0x6E1, 0x0004),
        (0x6E2, 0x0004),
        (0x6E3, 0x0004),
        (0x6E4, 0x0002),
        (0x6E5, 0x0004),
    ] {
        if let Ok(r) = PhyReg::try_from(reg) {
            phy.write_phy(r, val);
        }
    }
    for &(reg, mask, val) in &[
        (0x6E8u16, 0xFF00u16, 0x3700u16),
        (0x6FE, 0xFF00, 0x3700),
        (0x6F9, 0x007F, 0x0002),
        (0x6FA, 0x0001, 0x0000),
        (0x40F, 0x2000, 0x0000),
    ] {
        if let Ok(r) = PhyReg::try_from(reg) {
            phy.mod_phy(r, mask, val);
        }
    }
    const CCA_REGS: [(u16, u16, u16); 13] = [
        (0xD10, 0x001C, 0x0018),
        (0xD11, 0x000F, 0x000F),
        (0xD12, 0x000F, 0x0002),
        (0xD13, 0x000F, 0x0004),
        (0xD14, 0x000F, 0x0005),
        (0xD15, 0x000F, 0x0006),
        (0xD16, 0x000F, 0x0008),
        (0xD17, 0x07FF, 0x0001),
        (0xD18, 0x07FF, 0x0050),
        (0xD19, 0x07FF, 0x0050),
        (0xD1A, 0x07FF, 0x0050),
        (0xD1B, 0x07FF, 0x0050),
        (0xD1C, 0x07FF, 0x0014),
    ];
    for &(reg, mask, val) in &CCA_REGS {
        if let Ok(pr) = PhyReg::try_from(reg) {
            phy.mod_phy(pr, mask, val);
        }
    }

    // FUN_001D_7064: run rfseq RX/TX switch sequence to ungate analog RX path.
    let r720 = PhyReg::new(0x720);
    let r728 = PhyReg::new(0x728);
    let r73e = PhyReg::new(0x73E);
    let r406 = PhyReg::new(0x406);
    let r400 = PhyReg::new(0x400);
    let r402 = PhyReg::new(0x402);
    let r403 = PhyReg::new(0x403);
    let r19e = PhyReg::new(0x19E);
    phy.mod_phy(r720, 0x0002, 0x0002);
    phy.mod_phy(r728, 0x0002, 0x0000);
    // FUN_001d6f48(1)
    phy.write_phy(r73e, 0x1C00);
    phy.mod_phy(r406, 0x0008, 0x0008);
    phy.mod_phy(r406, 0xF000, 0x0000);
    // FUN_001d6f94(0) and (1): trigger rfseq events 0 (RX) and 1 (TX)
    for ev_bit in [0x0001u16, 0x0002u16] {
        let s400 = phy.read_phy(r400);
        let s19e = phy.read_phy(r19e);
        let mut v19e = LocalRegisterCopy::<u16, Phy19E::Register>::new(s19e);
        v19e.modify(Phy19E::BB_MULT_EN::SET);
        phy.write_phy(r19e, v19e.get());
        let v400 = phy.read_phy(r400);
        phy.write_phy(r400, v400 | 0x0003);
        let v402 = phy.read_phy(r402);
        phy.write_phy(r402, v402 | ev_bit);
        for _ in 0..2000 {
            if (phy.read_phy(r403) & ev_bit) == 0 {
                break;
            }
            phy.delay_us(10);
        }
        phy.write_phy(r400, s400);
        phy.write_phy(r19e, s19e);
    }
    phy.mod_phy(r720, 0x0002, 0x0000);
    // FUN_001d6f48(0)
    phy.write_phy(r73e, 0x0000);
    phy.mod_phy(r406, 0x0008, 0x0000);

    // FUN_001D_0E7C + FUN_001D_0814 + FUN_001D_0E08: 2.4 GHz RX front-end, ADC, and FIR LUTs.
    phy.apply_batch(&phy_tables::BATCH_2G_RX_FE);
    phy.apply_batch(&phy_tables::BATCH_RAD_ADC_A);
    phy.apply_batch(&phy_tables::BATCH_RAD_ADC_B);
    for (i, &v) in phy_tables::RAD_RX_LUT_EF.iter().enumerate() {
        if let Ok(rr) = RadioReg::try_from(0xEF + i as u16) {
            phy.write_radio(rr, v as u16);
        }
    }
    for (i, &v) in phy_tables::RAD_RX_LUT_123.iter().enumerate() {
        if let Ok(rr) = RadioReg::try_from(0x123 + i as u16) {
            phy.write_radio(rr, v);
        }
    }

    // Restore normal 2.4 GHz RX path (FUN_001d851c exit): do NOT leave DC-cal override
    // (`rad[0xC4]`/`rad[0xBA]` bits 0..1) active, as that mutes/shorts the LNA input!
    phy.mod_radio(RadioReg::new(0xC4), 0x0003, 0x0000);
    phy.mod_radio(RadioReg::new(0xBA), 0x0003, 0x0000);
    phy.mod_phy(PhyReg::new(0x402), 0x8000, 0x8000);
    phy.apply_batch(&phy_tables::BATCH_PAPD_IDLE);

    // FUN_001D_11F8: reset RX baseband classifier/AGC (phy[0x16a] pulse bit 15).
    restart_classifier(phy);

    // FUN_001D_8490(0): enable 2.4 GHz RX front-end (phy[0x140] |= 7, DAT_001d8488).
    phy.mod_phy(PhyReg::new(0x140), 0x0007, 0x0007);
    for reg in [0x2EDu16, 0x2F1, 0x2F5, 0x2F9] {
        if let Ok(pr) = PhyReg::try_from(reg) {
            phy.mod_phy(pr, 0x0010, 0x0010);
        }
    }
    // FUN_001C_EF1C: enable 1-core RX chain/classifier config (phy[0x7F0..0x7F4]).
    for &(reg, mask, val) in &[
        (0x7F0u16, 0x0001u16, 0x0001u16),
        (0x7F0, 0x0002, 0x0000),
        (0x7F1, 0x001F, 0x0001),
        (0x7F1, 0x03E0, 0x0020),
        (0x7F2, 0x007F, 0x0005),
        (0x7F2, 0x3F80, 0x0280),
        (0x7F3, 0x007F, 0x0005),
        (0x7F4, 0x0007, 0x0007),
    ] {
        if let Ok(pr) = PhyReg::try_from(reg) {
            phy.mod_phy(pr, mask, val);
        }
    }
    // FUN_001C_E7F2(1): clear radio/phy 0x6D4 bit 14.
    phy.mod_phy(PhyReg::new(0x6D4), 0x4000, 0x0000);
    // FUN_001D_7C4E(1, 0): ungate RX gain table mux (phy[0x678] bit 2).
    phy.mod_phy(PhyReg::new(0x678), 0x0004, 0x0004);

    Ok((rc_cal, tx_filter))
}

fn vco_cal(phy: &mut Phy<'_>) {
    let r3f = RadioReg::new(0x3F);
    phy.mod_radio(r3f, 0x000F, 0x000F);
    phy.mod_radio(r3f, 0x0F00, 0x0F00);
    phy.mod_radio(RadioReg::new(0x35), 0x4000, 0x0000);
    phy.apply_batch(&phy_tables::BATCH_VCO_CAL);
    phy.delay_us(11);
    phy.mod_radio(RadioReg::new(0x24), 0x0001, 0x0001);
    phy.mod_radio(RadioReg::new(0x38), 0x0040, 0x0040);
    phy.delay_us(1);
    phy.mod_radio(RadioReg::new(0x2C), 0x2000, 0x2000);
}

/// Tells the PHY which lines to drive for each state of the front end. This board only has a
/// transmit/receive switch at 5 GHz, on lines 4 and 5 (`swctrlmap_5g` in its NVRAM).
fn write_switch_control(phy: &mut Phy<'_>) {
    const SWITCH_CONTROL: u16 = 0x0A;
    /// Block of 32 states, the states in it, and the lines for these.
    const ROWS: [(&[u16], &[u16], u16); 3] = [
        (&[0x00, 0x20, 0x40, 0x60], &[0x12, 0x13], 1 << 5),
        (&[0x00, 0x20, 0x40, 0x60], &[0x19], 1 << 4),
        (
            &[0xC0, 0xE0],
            &[0x0, 0x1, 0x4, 0x5, 0x8, 0x9, 0xC, 0xD],
            1 << 0,
        ),
    ];
    phy.write_table_zero(SWITCH_CONTROL, 256, 16);
    for (blocks, states, lines) in ROWS {
        for block in blocks {
            for state in states {
                phy.write_table_u16(SWITCH_CONTROL, block + state, &[lines]);
            }
        }
    }
}

fn synthesizer_entry(spectrum: Spectrum) -> Option<&'static ChanEntry20691> {
    let channels = match spectrum.primary().band() {
        Band::Ghz2 => &phy_tables::RADIO20691_2G_CHANNELS[..],
        Band::Ghz5 => phy_setup_5g::CHANNELS_5G,
    };
    channels.iter().find(|entry| entry.ch == spectrum.center())
}

/// Tunes Radio 20691 + AC-PHY rev 20 (`0x1D1938` + `0x1DC38C`).
fn tune_channel(
    phy: &mut Phy<'_>,
    spectrum: Spectrum,
    band_reset: bool,
) -> Result<(u16, u16), PhyError> {
    let entry = synthesizer_entry(spectrum).ok_or(PhyError::UnknownChannel)?;
    let pll = Radio20691Pll::for_spectrum(spectrum);
    let channel = spectrum.primary();
    let pick = |ghz2: u16, ghz5: u16| match channel.band() {
        Band::Ghz2 => ghz2,
        Band::Ghz5 => ghz5,
    };

    // Band select (FUN_001D_EC9C).
    phy.mod_phy(PhyReg::new(0x003), 0x0100, pick(0x0000, 0x0100));
    phy.mod_radio(RadioReg::new(0xC3), 0x0030, 0x0000);

    phy.apply_batch(&phy_tables::BATCH_TUNE_PRE);
    if band_reset {
        let r728 = PhyReg::new(0x728);
        phy.mod_phy(r728, 0x0100, 0x0100);
        phy.delay_us(1);
        phy.mod_phy(r728, 0x0100, 0x0000);
    }
    phy.mod_radio(RadioReg::new(0x2A), 0x0F00, 0x0F00);
    // PLL charge pump / loop filter setup (FUN_001D_03A8 -> 0x1FD012).
    phy.apply_batch(match channel.band() {
        Band::Ghz2 => &phy_tables::BATCH_2G_PLL_CFG,
        Band::Ghz5 => &phy_tables::BATCH_5G_PLL_CFG,
    });

    // Exact Radio 20691 PLL register order from FUN_001D_1938: five synthesized divider
    // and VCO-cal words followed by the 13 per-channel radio words (0xA6 precedes 0x1D).
    let synth = [
        (RadioReg::new(0x2C), pll.vcocal),
        (RadioReg::new(0x36), pll.div_int),
        (RadioReg::new(0x37), pll.div_frac),
        (RadioReg::new(0x18), pll.div4_int),
        (RadioReg::new(0x19), pll.div4_frac),
    ];
    for (reg, val) in synth {
        phy.write_radio(reg, val);
    }
    const ANALOG_WRITE_ORDER: [(RadioReg, usize); 13] = [
        (RadioReg::new(0xA6), 6),
        (RadioReg::new(0x1D), 0),
        (RadioReg::new(0x1E), 1),
        (RadioReg::new(0x20), 2),
        (RadioReg::new(0x1B), 3),
        (RadioReg::new(0x1C), 4),
        (RadioReg::new(0xA5), 5),
        (RadioReg::new(0xBC), 7),
        (RadioReg::new(0x55), 8),
        (RadioReg::new(0x58), 9),
        (RadioReg::new(0xAD), 10),
        (RadioReg::new(0x6A), 11),
        (RadioReg::new(0x70), 12),
    ];
    for &(reg, idx) in &ANALOG_WRITE_ORDER {
        phy.write_radio(reg, entry.analog[idx]);
    }
    phy.mod_radio(RadioReg::new(0x26), 0x0010, 0x0000);
    phy.apply_batch(&phy_tables::BATCH_TUNE_POST);

    const VCO_STATUS: RadioReg = RadioReg::new(0x39);
    for _ in 0..3 {
        vco_cal(phy);
        phy.delay_us(200);
        let status =
            LocalRegisterCopy::<u16, RadioVcoStatus::Register>::new(phy.read_radio(VCO_STATUS));
        if !status.is_set(RadioVcoStatus::BUSY) {
            break;
        }
    }
    // Post-tune RX path setup (FUN_001D_03E8 + FUN_001D_2B74 20MHz).
    phy.apply_batch(&phy_tables::BATCH_RX_POST_A);
    phy.apply_batch(match channel.band() {
        Band::Ghz2 => &phy_tables::BATCH_RX_POST_2G,
        Band::Ghz5 => &phy_tables::BATCH_RX_POST_5G,
    });
    let rab = RadioReg::new(0xAB);
    // Clock code 3: this board sets bit 0 of its bandwidth options (`0x001D_2B74`).
    let clock = match spectrum.width() {
        Width::Mhz20 => pick(3, 4),
        Width::Mhz80 => 0,
    };
    let mut clk_mux = LocalRegisterCopy::<u16, RadioClkMux::Register>::new(phy.read_radio(rab));
    clk_mux.modify(RadioClkMux::CLK_CODE.val(clock));
    phy.write_radio(rab, clk_mux.get());

    phy.mod_radio(RadioReg::new(0xC3), 0x0038, pick(0x0038, 0x0000));

    // AC-PHY channel-dependent frequency/resampler regs (FUN_001D_2A80 + 0x1CF626 + 0x1CF65A).
    let freq = u32::from(entry.freq_mhz);
    // At 5 GHz the reference is 2.25 times as fast.
    let cfo = ((3u64 * freq as u64) << 24) / u64::from(pick(3840, 8640));
    phy.write_phy(PhyReg::new(0x1A6), (cfo & 0xFFFF) as u16);
    phy.mod_phy(PhyReg::new(0x1A7), 0x03FF, ((cfo >> 16) & 0x03FF) as u16);
    phy.mod_phy(PhyReg::new(0x601), 0x0001, 0x0001);
    phy.write_phy(PhyReg::new(0x372), ((freq * 4 + 5) / 10) as u16);
    phy.write_phy(
        PhyReg::new(0x375),
        (((freq >> 1) + 0x0028_0000) / freq) as u16,
    );
    for reg in [0x31Cu16, 0x31D, 0x31E, 0x31F] {
        if let Ok(r) = PhyReg::try_from(reg) {
            phy.write_phy(r, pick(0x00FF, 0x00BF));
        }
    }
    phy.mod_phy(PhyReg::new(0x164), 0x0010, 0x0000);
    phy.mod_phy(PhyReg::new(0x30F), 0xC000, 0x0000);
    phy.mod_phy(PhyReg::new(0x600), 0x0008, 0x0008);
    let r19e = PhyReg::new(0x19E);
    let mut v19e = LocalRegisterCopy::<u16, Phy19E::Register>::new(phy.read_phy(r19e));
    v19e.modify(Phy19E::RX_ISOLATE::SET);
    phy.write_phy(r19e, v19e.get());
    phy.mod_phy(PhyReg::new(0x40A), 0x0200, 0x0200);
    phy.mod_radio(RadioReg::new(0x03), 0x0010, 0x0000);

    // Reset PHY RX/TX state machine (FUN_001D_61C8).
    reset_baseband(phy);

    // Wait for PLL lock (`0x001D_212E`), radio register 0x3B bit 8.
    const PLL_STATUS: RadioReg = RadioReg::new(0x3B);
    let status = (0..100)
        .map(|_| {
            phy.delay_us(10);
            phy.read_radio(PLL_STATUS)
        })
        .find(|&status| {
            LocalRegisterCopy::<u16, RadioPllStatus::Register>::new(status)
                .is_set(RadioPllStatus::LOCKED)
        })
        .ok_or(PhyError::PllUnlocked)?;
    phy.delay_us(120);
    Ok((entry.freq_mhz, status))
}

/// Brings up the PHY and radio for 2.4 GHz. Returns the raw RC calibration results.
pub fn init(core: &mut D11Core<Suspended>) -> Result<[RcCalSample; 3], PhyError> {
    let (rc_cal, tx_filter) = init_acphy_2g(&mut core.phy())?;
    core.apply_bs_initvals(&phy_tables::D11_BS_INITVALS_2G);
    core.set_tx_filter(tx_filter);
    Ok(rc_cal)
}

/// Table with the gain settings of the transmit power steps.
const TRANSMIT_GAIN: u16 = 0x20;
/// Table with the power for each reading of the power detector.
const POWER_CURVE: u16 = 0x40;
/// Table with the power offsets of the modulations.
const POWER_OFFSETS: u16 = 0x21;

pub(crate) fn write_registers(phy: &mut Phy<'_>, ops: &[Op]) {
    for op in ops {
        match *op {
            Op::Phy(reg, value) => phy.write_phy(reg, value),
            Op::Radio(reg, value) => phy.write_radio(reg, value),
        }
    }
}

/// Changes what [`apply_recorded_setup`] left into what a 5 GHz channel needs.
fn apply_recorded_setup_5g(phy: &mut Phy<'_>, channel: Channel) {
    write_registers(phy, phy_setup_5g::SETUP_5G_HT20);
    if channel.number() >= 100 {
        write_registers(phy, phy_setup_5g::SETUP_5G_UPPER);
    }
    for (step, &[first, second, third]) in (0..).zip(&phy_setup_5g::TRANSMIT_GAINS_5G) {
        phy.write_table_u48(TRANSMIT_GAIN, step, first, second, third);
    }
    for &(table, offset, values) in phy_setup_5g::TABLES_5G {
        phy.write_table_u16(table, offset, values);
    }
    for &(offset, values) in phy_setup_5g::POWER_OFFSETS_5G {
        phy.write_table_u32(POWER_OFFSETS, offset, values);
    }
    reset_baseband(phy);
}

/// Completes the channel setup with what stock was seen to write.
fn apply_recorded_setup(phy: &mut Phy<'_>) {
    write_registers(phy, phy_setup::SETUP_2G_HT20);
    for (step, &[first, second]) in (0..).zip(&phy_setup::TRANSMIT_GAINS) {
        phy.write_table_u48(
            TRANSMIT_GAIN,
            step,
            first,
            second,
            phy_setup::TRANSMIT_GAIN_LAST_WORD,
        );
    }
    phy.write_table_zero(POWER_OFFSETS, 24, 32);
    phy.write_table_u32(POWER_OFFSETS, 17, &[2]);
    for &(table, offset, values) in phy_setup::RECEIVE_TABLES_2G
        .iter()
        .chain(phy_setup::TRANSMIT_TABLES_2G)
    {
        phy.write_table_u16(table, offset, values);
    }
}

/// Sets what depends on the width.
fn apply_width(phy: &mut Phy<'_>, width: Width) {
    for (narrow, wide) in phy_setup_width::SETUP {
        match width {
            Width::Mhz20 => write_registers(phy, core::slice::from_ref(narrow)),
            Width::Mhz80 => write_registers(phy, core::slice::from_ref(wide)),
        }
    }
    match width {
        Width::Mhz20 => {}
        Width::Mhz80 => write_registers(phy, phy_setup_width::SETUP_80_MHZ),
    }
    reset_baseband(phy);
}

/// Sets how long the first step from receiving to transmitting takes (`0x001D_73CC`).
fn set_transmit_delay(phy: &mut Phy<'_>, spectrum: Spectrum) {
    let delay = match (spectrum.primary().band(), spectrum.width()) {
        (Band::Ghz2, _) => 0x5A,
        (Band::Ghz5, Width::Mhz20) => 0x3C,
        (Band::Ghz5, Width::Mhz80) => 0x08,
    };
    phy.write_table_u16(0x07, 0x070, &[delay]);
}

/// Matches the baseband clock to the channel (`0x001D_2954`).
fn set_resampler(phy: &mut Phy<'_>, spectrum: Spectrum, freq_mhz: u16) {
    let clock: u64 = match (spectrum.primary().band(), spectrum.width()) {
        (Band::Ghz2, _) => 2560,
        (Band::Ghz5, Width::Mhz20) => 6480,
        (Band::Ghz5, Width::Mhz80) => 8640,
    };
    let divisor = 3 * u64::from(freq_mhz);
    let ratio = ((clock << 24) + divisor / 2) / divisor;
    for (high, low) in [(0x602, 0x603), (0x606, 0x607)] {
        phy.write_phy(PhyReg::new(low), ratio as u16);
        phy.write_phy(PhyReg::new(high), (ratio >> 16) as u16);
    }
}

/// Moves everything that depends on the channel and its width.
pub fn tune(core: &mut D11Core<Suspended>, spectrum: Spectrum) -> Result<(), PhyError> {
    let channel = spectrum.primary();
    core.set_band(channel.band());
    core.set_width(spectrum.width());
    core.write_shm16_checked(SHM_CURRENT_CHANNEL, spectrum.chanspec());
    let phy = &mut core.phy();
    let (freq_mhz, _) = tune_channel(phy, spectrum, true)?;
    apply_recorded_setup(phy);
    if channel.band() == Band::Ghz5 {
        apply_recorded_setup_5g(phy, channel);
    }
    apply_width(phy, spectrum.width());
    phy.write_table_u16(POWER_CURVE, 0, &power::table(channel));
    set_resampler(phy, spectrum, freq_mhz);
    set_transmit_delay(phy, spectrum);
    calibrate_rx_dc_offset(phy, channel.band());
    Ok(())
}

/// Milestone 4c: initializes AC-PHY rev 20 + Radio 20691, applies 2.4 GHz band initvals
/// (including `MacControl::DISCARD_PMQ`), sets up RX FIFO 0
/// DMA64 (`0x1800_1220`), scans 2.4 GHz channels `[1, 6, 11]`, captures real 802.11
/// frames off the air, and publishes `CYWRX001` at `0x0025_F600`.
pub fn capture_rx_and_report(
    mut core: D11Core<Suspended>,
) -> Result<(D11Core<Suspended>, RxQueue, Option<HeardAp>), PhyError> {
    let mut heard = None;
    let mut rep = RxReport::default();

    // Bring up AC-PHY rev 20 + Radio 20691 + RC cal while MAC is suspended.
    let rc_cal = init(&mut core).map_err(|e| fail_rx(&mut rep, 0xE201, e))?;
    rep.rc_cal = rc_cal.map(RcCalSample::pack);

    let mut rx =
        unsafe { RxQueue::start() }.map_err(|_| fail_rx(&mut rep, 0xE200, PhyError::DmaError))?;

    let mut rx_frames = 0u32;
    let mut beacon_frames = 0u32;
    let mut mgmt_frames = 0u32;
    let mut data_frames = 0u32;
    let mut ctrl_frames = 0u32;
    let mut fcs_ok_frames = 0u32;

    for (ci, channel) in [1, 6, 11].into_iter().filter_map(Channel::new).enumerate() {
        core.set_band(channel.band());
        let (freq_mhz, pll_st) = {
            let mut phy = core.phy();
            tune_channel(&mut phy, Spectrum::narrow(channel), ci == 0)
                .map_err(|e| fail_rx(&mut rep, 0xE203, e))?
        };
        rep.pll_ch[ci] = U32::new(pll_st as u32);
        rep.channel_tuned = U32::new(channel.number().into());
        rep.freq_mhz = U32::new(freq_mhz as u32);
        rep.radio_pll_status = U32::new(pll_st as u32);

        // Set M_CURCHANNEL (0x00A0) = 2.4 GHz, 20 MHz, channel `ch`.
        core.write_shm16_checked(SHM_CURRENT_CHANNEL, channel.chanspec());
        let rx_core = core.enable_rx();
        rep.tsf_0 = U32::new(rx_core.tsf_low());

        for _ in 0..600 {
            delay_us(1000);
            rx.drain(|raw| {
                rx_frames = rx_frames.wrapping_add(1);
                rep.last_hw_len = U32::new(raw.data.len() as u32);

                let sample = (STATUS_LEN + raw.data.len()).min(RX_SAMPLE_LEN);
                let mut copy = [0; RX_SAMPLE_LEN];
                let bytes = raw.status.iter().chain(&*raw.data);
                copy.iter_mut()
                    .zip(bytes)
                    .for_each(|(to, &from)| *to = from);
                if rep.sample_len.get() == 0 {
                    rep.sample = copy;
                    rep.sample_len = U32::new(sample as u32);
                }
                let Some(received) = raw.intact() else {
                    return;
                };
                fcs_ok_frames = fcs_ok_frames.wrapping_add(1);
                /// Management, control, data.
                const TYPE: u8 = 0x0C;
                match received.frame.first().map(|kind| kind & TYPE) {
                    Some(0x00) => mgmt_frames = mgmt_frames.wrapping_add(1),
                    Some(0x04) => ctrl_frames = ctrl_frames.wrapping_add(1),
                    Some(0x08) => data_frames = data_frames.wrapping_add(1),
                    _ => {}
                }
                let Some((header, body)) = dot11::split(received.frame) else {
                    return;
                };
                if let Some(Management::Beacon(beacon)) = Management::parse(&header, body) {
                    heard = heard.or_else(|| HeardAp::from_beacon(channel.number(), &beacon));
                    beacon_frames = beacon_frames.wrapping_add(1);
                    if rep.sample_bcn_len.get() == 0 {
                        rep.sample_bcn = copy;
                        rep.sample_bcn_len = U32::new(sample as u32);
                    }
                }
            });
            if beacon_frames >= 3 && heard.is_some() {
                break;
            }
        }

        rep.tsf_1 = U32::new(rx_core.tsf_low());
        rep.maccontrol = U32::new(rx_core.maccontrol());
        rep.macintstatus = U32::new(rx_core.macintstatus());
        rep.psmdebug = U32::new(rx_core.psmdebug());
        rep.d11_rx_ctrl = U32::new(rx.channel().control());
        rep.d11_rx_status0 = U32::new(rx.channel().status0());
        rep.d11_rx_status1 = U32::new(rx.channel().status1());

        core = rx_core
            .disable_rx()
            .map_err(|_| fail_rx(&mut rep, 0xE202, PhyError::MacSuspendTimeout))?;

        if beacon_frames >= 3 && heard.is_some() {
            break;
        }
    }

    rep.d11_phydebug = U32::new(core.phydebug());
    rep.shm_dbgst = U32::new(core.read_dbgst() as u32);
    {
        let mut phy = core.phy();
        const DBG_PHY: [u16; 6] = [0x003, 0x047, 0x048, 0x049, 0x19E, 0x400];
        for (dst, &r) in rep.dbg_phy.iter_mut().zip(DBG_PHY.iter()) {
            if let Ok(pr) = PhyReg::try_from(r) {
                *dst = U32::new(phy.read_phy(pr) as u32);
            }
        }
        const DBG_RAD: [u16; 4] = [0x003, 0x026, 0x02C, 0x03B];
        for (dst, &r) in rep.dbg_rad.iter_mut().zip(DBG_RAD.iter()) {
            if let Ok(rr) = RadioReg::try_from(r) {
                *dst = U32::new(phy.read_radio(rr) as u32);
            }
        }
    }

    rep.rx_frames = U32::new(rx_frames);
    rep.beacon_frames = U32::new(beacon_frames);
    rep.mgmt_frames = U32::new(mgmt_frames);
    rep.data_frames = U32::new(data_frames);
    rep.ctrl_frames = U32::new(ctrl_frames);
    rep.fcs_ok_frames = U32::new(fcs_ok_frames);
    rep.state = U32::new(1);
    rep.err_code = U32::new(0);
    publish_rx_report(&rep);
    Ok((core, rx, heard))
}

/// Resets the baseband state machines (`0x001D_61C8`).
pub(crate) fn reset_baseband(phy: &mut Phy<'_>) {
    const BB_CONFIG: PhyReg = PhyReg::new(0x001);
    const FIFO_CONTROL: PhyReg = PhyReg::new(0x19E);
    phy.force_clock(true);
    let mut bb = LocalRegisterCopy::<u16, Phy001::Register>::new(phy.read_phy(BB_CONFIG));
    bb.modify(Phy001::BB_RESET::SET);
    phy.write_phy(BB_CONFIG, bb.get());
    phy.delay_us(1);
    let mut fifo = LocalRegisterCopy::<u16, Phy19E::Register>::new(phy.read_phy(FIFO_CONTROL));
    fifo.modify(Phy19E::BB_MULT_EN::SET);
    phy.write_phy(FIFO_CONTROL, fifo.get());
    phy.delay_us(1);
    phy.force_clock(false);
    phy.delay_us(1);
    let mut bb = LocalRegisterCopy::<u16, Phy001::Register>::new(phy.read_phy(BB_CONFIG));
    bb.modify(Phy001::BB_RESET::CLEAR);
    phy.write_phy(BB_CONFIG, bb.get());
    phy.delay_us(1);
    let mut fifo = LocalRegisterCopy::<u16, Phy19E::Register>::new(phy.read_phy(FIFO_CONTROL));
    fifo.modify(Phy19E::BB_MULT_EN::CLEAR);
    phy.write_phy(FIFO_CONTROL, fifo.get());
    phy.delay_us(2);
}

/// Connects or isolates the receive path (`0x001D_8490`).
pub(crate) fn set_rx_isolated(phy: &mut Phy<'_>, band: Band, isolated: bool) {
    let pick = |on: u16, off: u16| if isolated { on } else { off };
    // Bit 0 looks for 802.11b, which only exists at 2.4 GHz.
    let detectors = match band {
        Band::Ghz2 => 0x0007,
        Band::Ghz5 => 0x0006,
    };
    phy.mod_phy(PhyReg::new(0x140), 0x0007, pick(0x0004, detectors));
    for reg in [0x2ED, 0x2F1, 0x2F5, 0x2F9].map(PhyReg::new) {
        phy.mod_phy(reg, 0x0010, pick(0x0000, 0x0010));
    }
    phy.mod_phy(PhyReg::new(0x6D4), 0x4000, pick(0x4000, 0x0000));
}

/// Nulls the receiver's DC offset with its input disconnected (`0x001D_851C`, `0x001C_F1E8`).
fn calibrate_rx_dc_offset(phy: &mut Phy<'_>, band: Band) {
    const RX_GAIN: RadioReg = RadioReg::new(0xCC);
    const RX_OVERRIDE: PhyReg = PhyReg::new(0x402);
    const CLASSIFIER: PhyReg = PhyReg::new(0x16A);
    const FIFO_CONTROL: PhyReg = PhyReg::new(0x19E);
    const CCK_HOLD: PhyReg = PhyReg::new(0x339);
    const SAMPLE_I: PhyReg = PhyReg::new(0x698);
    const SAMPLE_Q: PhyReg = PhyReg::new(0x699);
    const OFFSET: PhyReg = PhyReg::new(0xD21);
    const PASSES: usize = 3;
    const SAMPLES: usize = 13;

    /// The offset DACs take 6-bit two's complement: I at bit 1, Q at bit 9.
    fn write_offset(phy: &mut Phy<'_>, [i, q]: [i32; 2]) {
        let field = |v: i32| (v.clamp(-0x20, 0x1F) & 0x3F) as u16;
        let mut reg = LocalRegisterCopy::<u16, PhyD21::Register>::new(phy.read_phy(OFFSET));
        reg.modify(PhyD21::DAC_I.val(field(i)) + PhyD21::DAC_Q.val(field(q)));
        phy.write_phy(OFFSET, reg.get());
    }

    // What disconnects the input: register, bits, their values.
    let input: [(RadioReg, u16, u16); 2] = match band {
        Band::Ghz2 => [
            (RadioReg::new(0xC4), 0x0003, 0x0003),
            (RadioReg::new(0xBA), 0x0003, 0x0002),
        ],
        Band::Ghz5 => [
            (RadioReg::new(0xB9), 0x0011, 0x0011),
            (RadioReg::new(0xAF), 0x8001, 0x8000),
        ],
    };
    let cck_hold = phy.read_phy(CCK_HOLD);
    set_rx_isolated(phy, band, true);
    phy.write_phy(CCK_HOLD, 0);
    reset_baseband(phy);

    // Bit 1 of the 2.4 GHz registers enables the override and is always cleared afterwards.
    let connected = input.map(|(reg, _, _)| phy.read_radio(reg) & !0x0002);
    let rx_gain = phy.read_radio(RX_GAIN);
    let classifier = LocalRegisterCopy::<u16, Phy16A::Register>::new(phy.read_phy(CLASSIFIER));
    let fifo_control = LocalRegisterCopy::<u16, Phy19E::Register>::new(phy.read_phy(FIFO_CONTROL));

    for (reg, bits, disconnected) in input {
        phy.mod_radio(reg, bits, disconnected);
    }
    phy.mod_phy(RX_OVERRIDE, 0x8000, 0x0000);
    phy.mod_radio(RX_GAIN, 0x007E, 0x0002);
    phy.delay_us(1);
    restart_classifier(phy);
    let mut cls_hold = LocalRegisterCopy::<u16, Phy16A::Register>::new(phy.read_phy(CLASSIFIER));
    cls_hold.modify(Phy16A::CLASSIFIER_HOLD::SET);
    phy.write_phy(CLASSIFIER, cls_hold.get());
    let mut fifo = LocalRegisterCopy::<u16, Phy19E::Register>::new(phy.read_phy(FIFO_CONTROL));
    fifo.modify(Phy19E::RX_ISOLATE::CLEAR);
    phy.write_phy(FIFO_CONTROL, fifo.get());

    let offset = (0..PASSES).fold([0; 2], |offset, _| {
        write_offset(phy, offset);
        let sum = (0..SAMPLES).fold([0; 2], |[i, q], _| {
            [
                i + i32::from(phy.read_phy(SAMPLE_I) as i16),
                q + i32::from(phy.read_phy(SAMPLE_Q) as i16),
            ]
        });
        [offset[0] - (sum[0] >> 11), offset[1] - (sum[1] >> 11)]
    });
    write_offset(phy, offset.map(|v| v.clamp(-0x0F, 0x0F)));

    let mut fifo_restore =
        LocalRegisterCopy::<u16, Phy19E::Register>::new(phy.read_phy(FIFO_CONTROL));
    fifo_restore.modify(Phy19E::RX_ISOLATE.val(fifo_control.read(Phy19E::RX_ISOLATE)));
    phy.write_phy(FIFO_CONTROL, fifo_restore.get());
    phy.mod_radio(RX_GAIN, 0x007E, rx_gain);
    for ((reg, bits, _), connected) in input.into_iter().zip(connected) {
        phy.mod_radio(reg, bits, connected);
    }
    phy.delay_us(2);
    let mut cls_release = classifier;
    cls_release.modify(Phy16A::CLASSIFIER_HOLD::CLEAR);
    phy.write_phy(CLASSIFIER, cls_release.get());
    phy.mod_phy(RX_OVERRIDE, 0x8000, 0x8000);
    restart_classifier(phy);
    set_rx_isolated(phy, band, false);
    phy.write_phy(CCK_HOLD, cck_hold);
    restart_classifier(phy);
}
