//! Pure-Rust typestate D11 MAC core (`0x1800_1000`, `corerev 54`) bring-up driver.
//!
//! Register sequences match CYW43455C0 7.45.265 Ghidra RE:
//! - `si_core_reset`: `0x0000_0A54`
//! - `clk_ctl_st` handshake: `0x0004_9198`
//! - `ucode` loader: `0x0004_86E8` (`objaddr = 0x0300_0000`)
//! - `templateram` writer: `0x0004_A8CC` (`tplatewrptr +0x130`, `tplatewrdata +0x134`)
//! - `PSM` start & suspend wait: `0x0004_A7AC` (`maccontrol = 0x0402_0402`, poll `MACSSPNDD`)
//! - `objmem`/`SHM`/`AMT`: `0x0004_82F8`, `0x0004_831C`, `0x0004_845C`, `0x0004_847C`, `0x0004_9B8C`

use crate::mmio::{CHIPCOMMON, RegisterWindow, dmb};
use core::marker::PhantomData;
use core::ptr;
use cyw43455_fw::d11_report::{
    D11_REPORT_ADDR, D11_REPORT_MAGIC, D11Report, InitVal, UCODE_STAGE_ADDR, UCODE_STAGE_MAGIC,
    UCODE_STAGE_MAX_BYTES, UcodeStageHeader,
};
use cyw43455_regs::{
    BcmaResetCtl, D11ClkCtlSt, D11Ioctl, MacControl, PhyVersion, bcma, chipcommon, d11,
};
use tock_registers::LocalRegisterCopy;
use zerocopy::FromBytes;
use zerocopy::little_endian::U32;

const D11_BASE: usize = 0x1800_1000;
const D11_WRAP_BASE: usize = 0x1810_1000;
const CC_BASE: usize = 0x1800_0000;

/// Private windows so external modules cannot bypass `D11Core<S>` typestate.
static D11: RegisterWindow = unsafe { RegisterWindow::new(D11_BASE, 0x1000) };
static D11_WRAP: RegisterWindow = unsafe { RegisterWindow::new(D11_WRAP_BASE, 0x1000) };

/// ARM Cortex-R4 clock inferred from 1 MHz D11 TSF measurement (~160 MHz).
const CYCLES_PER_US: u32 = 160;
/// Maximum SHM byte offset (corerev 54 has 0xD00+ 16-bit words -> < 0x2000 B).
const MAX_SHM_BYTE_OFF: u32 = 0x2000;
/// Maximum AMT slot count allocated by stock firmware (`0x0006_75D8`).
const MAX_AMT_SLOTS: u32 = 12;
/// Full hardware AMT slot count cleared by stock `0x0004_8334`.
const AMT_CLEAR_COUNT: u32 = 64;
/// Maximum template RAM end offset (byte address in template memory).
const MAX_TPL_END: u32 = 0x1_0000;
/// Distinct poison pattern written before ucode load to prove loader works.
const UCODE_POISON: u32 = 0x0000_A55A;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum D11Error {
    ResetStatus = 1,
    ClkTimeout = 2,
    NoStage = 3,
    BadStage = 4,
    PsmStartTimeout = 5,
    BadOffset = 6,
    PoisonFailed = 7,
    UcodeMismatch = 8,
}

#[derive(Clone, Copy, Debug)]
pub struct ShmOffset(u32);

impl TryFrom<u32> for ShmOffset {
    type Error = D11Error;
    fn try_from(byte_off: u32) -> Result<Self, Self::Error> {
        if (byte_off & 1) != 0 || byte_off >= MAX_SHM_BYTE_OFF {
            return Err(D11Error::BadOffset);
        }
        Ok(Self(byte_off))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AmtSlot(u32);

impl TryFrom<u32> for AmtSlot {
    type Error = D11Error;
    fn try_from(slot: u32) -> Result<Self, Self::Error> {
        if slot >= MAX_AMT_SLOTS {
            return Err(D11Error::BadOffset);
        }
        Ok(Self(slot))
    }
}

#[derive(Clone, Copy)]
enum ObjSel {
    Ucm,
    Shm,
    Amt,
}

impl ObjSel {
    const fn bits(self) -> u32 {
        match self {
            Self::Ucm => d11::OBJADDR_UCM_SEL,
            Self::Shm => d11::OBJADDR_SHM_SEL,
            Self::Amt => d11::OBJADDR_AMT_SEL,
        }
    }
}

struct ObjMem;

impl ObjMem {
    #[inline]
    fn read_shm16(off: ShmOffset) -> u16 {
        D11.write32(
            D11_BASE + d11::OBJADDR_OFFSET,
            ObjSel::Shm.bits() | (off.0 >> 2),
        );
        let data_off = if (off.0 & 2) != 0 {
            d11::OBJDATA_HI_OFFSET
        } else {
            d11::OBJDATA_OFFSET
        };
        D11.read16(D11_BASE + data_off)
    }

    #[inline]
    fn write_shm16(off: ShmOffset, val: u16) {
        D11.write32(
            D11_BASE + d11::OBJADDR_OFFSET,
            ObjSel::Shm.bits() | (off.0 >> 2),
        );
        let data_off = if (off.0 & 2) != 0 {
            d11::OBJDATA_HI_OFFSET
        } else {
            d11::OBJDATA_OFFSET
        };
        D11.write16(D11_BASE + data_off, val);
    }

    #[inline]
    fn read32(sel: ObjSel, byte_off: u32) -> u32 {
        D11.write32(D11_BASE + d11::OBJADDR_OFFSET, sel.bits() | (byte_off >> 2));
        D11.read32(D11_BASE + d11::OBJDATA_OFFSET)
    }

    #[inline]
    fn write32(sel: ObjSel, byte_off: u32, val: u32) {
        D11.write32(D11_BASE + d11::OBJADDR_OFFSET, sel.bits() | (byte_off >> 2));
        D11.write32(D11_BASE + d11::OBJDATA_OFFSET, val);
    }
}

/// Validated D11 initvals table that cannot bypass `D11Core<S>` typestate or `Phy<'_>`.
struct InitTable<'a>(&'a [InitVal]);

impl<'a> TryFrom<&'a [InitVal]> for InitTable<'a> {
    type Error = D11Error;

    fn try_from(records: &'a [InitVal]) -> Result<Self, Self::Error> {
        if records.is_empty() {
            return Err(D11Error::BadStage);
        }
        for iv in records {
            let addr = iv.addr.get() as usize;
            let sz = iv.size.get() as usize;
            let val = iv.value.get();
            let valid_size = sz == 2 || sz == 4;
            let high_ok = sz == 4 || (val >> 16) == 0;
            let allowed_addr = (0x100..0x1000).contains(&addr)
                && addr + sz <= 0x1000
                && addr.is_multiple_of(sz)
                && !(0x120..0x124).contains(&addr) // maccontrol
                && !(0x1E0..0x1E4).contains(&addr) // clk_ctl_st
                && !(0x200..0x380).contains(&addr) // DMA engines
                && !(0x3D8..0x400).contains(&addr); // radio/PHY indirect ports
            if !valid_size || !high_ok || !allowed_addr {
                return Err(D11Error::BadStage);
            }
        }
        Ok(Self(records))
    }
}

struct StagedImage<'a> {
    ucode: &'a [U32],
    tpl: &'a [U32],
    initvals: InitTable<'a>,
}

/// Parses and validates a host-staged `CYWUCOD2` image from `UCODE_STAGE_ADDR`,
/// then clears its magic so a later boot without staging cannot reuse it.
fn take_staged_image(tpl_offset: u32) -> Result<StagedImage<'static>, D11Error> {
    let hdr_ptr = UCODE_STAGE_ADDR as *mut u8;
    let hdr_bytes = unsafe { core::slice::from_raw_parts(hdr_ptr, size_of::<UcodeStageHeader>()) };
    let hdr = UcodeStageHeader::read_from_bytes(hdr_bytes).map_err(|_| D11Error::NoStage)?;
    if hdr.magic != UCODE_STAGE_MAGIC {
        return Err(D11Error::NoStage);
    }

    // Consume magic immediately so subsequent runs cannot accidentally boot stale SRAM.
    unsafe {
        ptr::write_bytes(hdr_ptr, 0, 8);
    }
    dmb();

    let ucode_len = hdr.ucode_len.get() as usize;
    let tpl_len = hdr.tpl_len.get() as usize;
    let iv_len = hdr.initvals_len.get() as usize;
    let total = size_of::<UcodeStageHeader>()
        .checked_add(ucode_len)
        .and_then(|v| v.checked_add(tpl_len))
        .and_then(|v| v.checked_add(iv_len))
        .ok_or(D11Error::BadStage)?;

    if ucode_len < 4
        || !ucode_len.is_multiple_of(4)
        || !tpl_len.is_multiple_of(4)
        || iv_len == 0
        || !iv_len.is_multiple_of(size_of::<InitVal>())
        || total > UCODE_STAGE_MAX_BYTES
    {
        return Err(D11Error::BadStage);
    }
    if tpl_offset.checked_add(tpl_len as u32).is_none_or(|e| e > MAX_TPL_END) {
        return Err(D11Error::BadStage);
    }

    let ucode_base = (UCODE_STAGE_ADDR as usize + size_of::<UcodeStageHeader>()) as *const u8;
    let ucode_bytes = unsafe { core::slice::from_raw_parts(ucode_base, ucode_len) };
    let tpl_bytes = unsafe { core::slice::from_raw_parts(ucode_base.add(ucode_len), tpl_len) };
    let iv_bytes =
        unsafe { core::slice::from_raw_parts(ucode_base.add(ucode_len + tpl_len), iv_len) };

    let ucode = <[U32]>::ref_from_bytes(ucode_bytes).map_err(|_| D11Error::BadStage)?;
    let tpl = <[U32]>::ref_from_bytes(tpl_bytes).map_err(|_| D11Error::BadStage)?;
    let raw_iv = <[InitVal]>::ref_from_bytes(iv_bytes).map_err(|_| D11Error::BadStage)?;
    let initvals = InitTable::try_from(raw_iv)?;

    Ok(StagedImage {
        ucode,
        tpl,
        initvals,
    })
}

#[derive(Clone, Copy, Debug)]
pub struct PhyReg(u16);

impl TryFrom<u16> for PhyReg {
    type Error = D11Error;
    fn try_from(reg: u16) -> Result<Self, Self::Error> {
        if reg > 0x1FFF {
            return Err(D11Error::BadOffset);
        }
        Ok(Self(reg))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RadioReg(u16);

impl TryFrom<u16> for RadioReg {
    type Error = D11Error;
    fn try_from(reg: u16) -> Result<Self, Self::Error> {
        if reg > 0x1FFF {
            return Err(D11Error::BadOffset);
        }
        Ok(Self(reg))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadioId(pub u32);

impl RadioId {
    pub fn rev(self) -> u8 {
        ((self.0 >> 16) & 0xFF) as u8
    }
    pub fn id(self) -> u16 {
        (self.0 & 0xFFFF) as u16
    }
}

pub struct Reset;
pub struct Clocked;
pub struct Loaded;
pub struct Suspended;

pub struct D11Core<S> {
    _state: PhantomData<S>,
}

/// Exclusive AC-PHY & Radio 20691 handle borrowed from `D11Core<Suspended>`.
/// Prevents PHY/radio register mutations while the MAC is live.
pub struct Phy<'a> {
    _core: &'a mut D11Core<Suspended>,
}

impl Phy<'_> {
    pub fn phyversion(&self) -> LocalRegisterCopy<u16, PhyVersion::Register> {
        LocalRegisterCopy::new(D11.read16(D11_BASE + d11::PHYVERSION_OFFSET))
    }

    pub fn phybbconfig(&self) -> u16 {
        D11.read16(D11_BASE + d11::PHYBBCONFIG_OFFSET)
    }

    /// Reads a 16-bit AC-PHY register via `phyregaddr` (`+0x3FC`) / `phyregdata` (`+0x3FE`).
    pub fn read_phy(&mut self, reg: PhyReg) -> u16 {
        D11.write16(D11_BASE + d11::PHYREGADDR_OFFSET, reg.0);
        let _ = D11.read16(D11_BASE + d11::PHYREGADDR_OFFSET);
        D11.read16(D11_BASE + d11::PHYREGDATA_OFFSET)
    }

    /// Writes a 16-bit AC-PHY register using stock's single 32-bit store (`0x001D_FB16`).
    pub fn write_phy(&mut self, reg: PhyReg, val: u16) {
        D11.write32(
            D11_BASE + d11::PHYREGADDR_OFFSET,
            (reg.0 as u32) | ((val as u32) << 16),
        );
    }

    /// Reads a 16-bit Radio 20691 register via `radioregaddr` (`+0x3D8`) / `radioregdata` (`+0x3DA`).
    pub fn read_radio(&mut self, reg: RadioReg) -> u16 {
        D11.write16(D11_BASE + d11::RADIOREGADDR_OFFSET, reg.0);
        D11.read16(D11_BASE + d11::RADIOREGDATA_OFFSET)
    }

    /// Reads the 32-bit BCM20691 radio ID matching Ghidra `0x001D_FADA` (`(reg0 << 16) | reg1`).
    pub fn read_radio_id(&mut self) -> RadioId {
        let hi = self.read_radio(RadioReg(0)) as u32;
        let lo = self.read_radio(RadioReg(1)) as u32;
        RadioId((hi << 16) | lo)
    }
}

fn delay_us(us: u32) {
    let target = us.saturating_mul(CYCLES_PER_US);
    let start = crate::read_pmccntr();
    while crate::read_pmccntr().wrapping_sub(start) < target {
        core::hint::spin_loop();
    }
}

fn wait_reset_status_clear() -> Result<(), D11Error> {
    for _ in 0..10_000 {
        if D11_WRAP.read32(D11_WRAP_BASE + bcma::RESET_STATUS_OFFSET) == 0 {
            return Ok(());
        }
        delay_us(1);
    }
    Err(D11Error::ResetStatus)
}

/// Resets D11 core (`0x1810_1000`) with `flags`, matching `si_core_reset` (`0x0000_0A54`).
///
/// # Safety
/// Must be called only once (exclusive ownership of the D11 core and wrapper).
unsafe fn reset_d11(flags: u32) -> Result<D11Core<Reset>, D11Error> {
    wait_reset_status_clear()?;
    D11_WRAP.write32(
        D11_WRAP_BASE + bcma::RESET_CTL_OFFSET,
        BcmaResetCtl::RESET::SET.value,
    );
    delay_us(10);
    wait_reset_status_clear()?;

    let ioctl_fgc = flags | (D11Ioctl::FGC::SET + D11Ioctl::CLK::SET).value;
    D11_WRAP.write32(D11_WRAP_BASE + bcma::IOCTL_OFFSET, ioctl_fgc);
    let _ = D11_WRAP.read32(D11_WRAP_BASE + bcma::IOCTL_OFFSET);
    wait_reset_status_clear()?;

    let mut cleared = false;
    for _ in 0..20 {
        if (D11_WRAP.read32(D11_WRAP_BASE + bcma::RESET_CTL_OFFSET)
            & BcmaResetCtl::RESET::SET.value)
            == 0
        {
            cleared = true;
            break;
        }
        wait_reset_status_clear()?;
        D11_WRAP.write32(D11_WRAP_BASE + bcma::RESET_CTL_OFFSET, 0);
        delay_us(10);
        wait_reset_status_clear()?;
    }
    if !cleared {
        return Err(D11Error::ResetStatus);
    }

    D11_WRAP.write32(
        D11_WRAP_BASE + bcma::IOCTL_OFFSET,
        flags | D11Ioctl::CLK::SET.value,
    );
    let _ = D11_WRAP.read32(D11_WRAP_BASE + bcma::IOCTL_OFFSET);
    delay_us(10);

    Ok(D11Core {
        _state: PhantomData,
    })
}

/// Executes the full PHY reset & analog power-up sequence matching Ghidra `0x0004_9928`
/// (`0x0004_9144` + `0x001E_3608`) before PLL lock and ucode load.
fn reset_and_power_phy() {
    let bw_mask = D11Ioctl::BW::Bw80.value
        | D11Ioctl::PHYRESET::SET.value
        | D11Ioctl::PHYCLOCKEN::SET.value
        | D11Ioctl::FGC::SET.value;
    let cur = D11_WRAP.read32(D11_WRAP_BASE + bcma::IOCTL_OFFSET);
    let step1 = (cur & !bw_mask)
        | (D11Ioctl::BW::Bw20
            + D11Ioctl::PHYRESET::SET
            + D11Ioctl::PHYCLOCKEN::SET
            + D11Ioctl::FGC::SET)
            .value;
    D11_WRAP.write32(D11_WRAP_BASE + bcma::IOCTL_OFFSET, step1);
    let _ = D11_WRAP.read32(D11_WRAP_BASE + bcma::IOCTL_OFFSET);
    delay_us(2);

    // DAC mode = 1 (mask 0x300, value 0x100) matching stock 0x0004_9144.
    let cur2 = D11_WRAP.read32(D11_WRAP_BASE + bcma::IOCTL_OFFSET);
    let step2 = (cur2 & !D11Ioctl::DAC.val(3).value) | D11Ioctl::DAC.val(1).value;
    D11_WRAP.write32(D11_WRAP_BASE + bcma::IOCTL_OFFSET, step2);
    let _ = D11_WRAP.read32(D11_WRAP_BASE + bcma::IOCTL_OFFSET);

    let phy_ctl_bits = (D11Ioctl::PHYRESET::SET + D11Ioctl::PHYCLOCKEN::SET + D11Ioctl::FGC::SET).value;
    let cur3 = D11_WRAP.read32(D11_WRAP_BASE + bcma::IOCTL_OFFSET);
    D11_WRAP.write32(D11_WRAP_BASE + bcma::IOCTL_OFFSET, cur3 & !phy_ctl_bits);
    let _ = D11_WRAP.read32(D11_WRAP_BASE + bcma::IOCTL_OFFSET);
    delay_us(1);

    let cur4 = D11_WRAP.read32(D11_WRAP_BASE + bcma::IOCTL_OFFSET);
    D11_WRAP.write32(
        D11_WRAP_BASE + bcma::IOCTL_OFFSET,
        cur4 | D11Ioctl::PHYCLOCKEN::SET.value,
    );
    let _ = D11_WRAP.read32(D11_WRAP_BASE + bcma::IOCTL_OFFSET);
    delay_us(1);

    // Power up analog PHY core (0x001E_3608).
    D11.write16(D11_BASE + d11::PHYANACORE_OFFSET, 0);
    delay_us(10);
}

impl D11Core<Reset> {
    /// Performs PHY reset (`0x0004_9928`) then requests D11 + PHY PLL clocks (`0x0004_9198`).
    fn enable_clocks(self) -> Result<D11Core<Clocked>, D11Error> {
        reset_and_power_phy();
        let req = (D11ClkCtlSt::REQ_D11PLL::SET + D11ClkCtlSt::REQ_PHYPLL::SET).value;
        let avail = (D11ClkCtlSt::AVAIL_D11PLL::SET + D11ClkCtlSt::AVAIL_PHYPLL::SET).value;
        let cur = D11.read32(D11_BASE + d11::CLK_CTL_ST_OFFSET);
        D11.write32(D11_BASE + d11::CLK_CTL_ST_OFFSET, cur | req);
        for _ in 0..20_000 {
            let st = D11.read32(D11_BASE + d11::CLK_CTL_ST_OFFSET);
            if (st & avail) == avail {
                // Enable IHR + WAKE and hold PSM at PC 0 (matching stock coreinit 0x0400_0404).
                let mc = (MacControl::IHR_EN::SET
                    + MacControl::WAKE::SET
                    + MacControl::PSM_JMP_0::SET)
                    .value;
                D11.write32(D11_BASE + d11::MACCONTROL_OFFSET, mc);
                return Ok(D11Core {
                    _state: PhantomData,
                });
            }
            delay_us(10);
        }
        Err(D11Error::ClkTimeout)
    }
}

impl D11Core<Clocked> {
    fn write_amt(&mut self, slot: AmtSlot, mac_lo: u32, mac_hi_attr: u32) {
        let off = slot.0 << 3;
        ObjMem::write32(ObjSel::Amt, off, mac_lo);
        ObjMem::write32(ObjSel::Amt, off + 4, mac_hi_attr);
    }

    fn read_amt(&self, slot: AmtSlot) -> (u32, u32) {
        let off = slot.0 << 3;
        (
            ObjMem::read32(ObjSel::Amt, off),
            ObjMem::read32(ObjSel::Amt, off + 4),
        )
    }

    /// Poisons ucode RAM with `UCODE_POISON` and verifies readback so a broken
    /// loader can never pass on stale SRAM retained across D11 core reset.
    fn poison_and_verify_ucode(&mut self, word_count: usize) -> bool {
        D11.write32(
            D11_BASE + d11::OBJADDR_OFFSET,
            d11::OBJADDR_AUTO_INC | ObjSel::Ucm.bits(),
        );
        let _ = D11.read32(D11_BASE + d11::OBJADDR_OFFSET);
        for _ in 0..word_count {
            D11.write32(D11_BASE + d11::OBJDATA_OFFSET, UCODE_POISON);
        }

        D11.write32(
            D11_BASE + d11::OBJADDR_OFFSET,
            d11::OBJADDR_RINC | ObjSel::Ucm.bits(),
        );
        let _ = D11.read32(D11_BASE + d11::OBJADDR_OFFSET);
        for _ in 0..word_count {
            let v = D11.read32(D11_BASE + d11::OBJDATA_OFFSET);
            if v != UCODE_POISON {
                return false;
            }
        }
        true
    }

    /// Loads `ucode` via `objaddr = 0x0300_0000` (`0x0004_86E8`), verifies EVERY word
    /// via `OBJADDR_RINC`, and writes template RAM via `tplatewrptr`/`tplatewrdata`.
    fn load_ucode_and_verify(
        self,
        img: &StagedImage<'_>,
        tpl_offset: u32,
    ) -> (D11Core<Loaded>, u32, u32, u32) {
        D11.write32(
            D11_BASE + d11::OBJADDR_OFFSET,
            d11::OBJADDR_AUTO_INC | ObjSel::Ucm.bits(),
        );
        let _ = D11.read32(D11_BASE + d11::OBJADDR_OFFSET);
        for w in img.ucode {
            D11.write32(D11_BASE + d11::OBJDATA_OFFSET, w.get());
        }

        // Full readback verification of every single 32-bit word.
        D11.write32(
            D11_BASE + d11::OBJADDR_OFFSET,
            d11::OBJADDR_RINC | ObjSel::Ucm.bits(),
        );
        let _ = D11.read32(D11_BASE + d11::OBJADDR_OFFSET);
        let mut mismatches = 0u32;
        let mut first_bad = u32::MAX;
        let mut w0_read = 0u32;
        for (i, w) in img.ucode.iter().enumerate() {
            let rb = D11.read32(D11_BASE + d11::OBJDATA_OFFSET);
            if i == 0 {
                w0_read = rb;
            }
            if rb != w.get() {
                if first_bad == u32::MAX {
                    first_bad = i as u32;
                }
                mismatches = mismatches.saturating_add(1);
            }
        }

        if !img.tpl.is_empty() {
            D11.write32(D11_BASE + d11::TPLATEWRPTR_OFFSET, tpl_offset);
            for w in img.tpl {
                D11.write32(D11_BASE + d11::TPLATEWRDATA_OFFSET, w.get());
            }
        }

        (
            D11Core {
                _state: PhantomData,
            },
            w0_read,
            mismatches,
            first_bad,
        )
    }
}

impl D11Core<Loaded> {
    /// Releases the D11 PSM matching stock `0x0004_A7AC`:
    /// clears `macintstatus`, sets `maccontrol = IHR_EN | WAKE | INFRA | PSM_RUN`
    /// (`0x0402_0402`), and polls `macintstatus` bit 0 (`MACSSPNDD`) up to 1 second.
    /// Releases the D11 PSM matching stock `0x0004_A7AC`, reads `M_UCODE_DBGST` before
    /// initvals overwrite it, clears AMT slots 0..63 (`0x0004_8334`), and applies the
    /// validated `InitTable` (`0x0004_881C`). Returns `(core, dbgst_pre, iv_applied)`.
    fn start_psm(self, initvals: &InitTable<'_>) -> Result<(D11Core<Suspended>, u16, u32), D11Error> {
        D11.write32(D11_BASE + d11::MACINTSTATUS_OFFSET, 0xFFFF_FFFF);
        let mc = (MacControl::IHR_EN::SET
            + MacControl::WAKE::SET
            + MacControl::INFRA::SET
            + MacControl::PSM_RUN::SET)
            .value;
        D11.write32(D11_BASE + d11::MACCONTROL_OFFSET, mc);

        let mut suspended = false;
        for _ in 0..100_000 {
            if (D11.read32(D11_BASE + d11::MACINTSTATUS_OFFSET) & 1) != 0 {
                suspended = true;
                break;
            }
            delay_us(10);
        }
        if !suspended {
            return Err(D11Error::PsmStartTimeout);
        }

        // Capture M_UCODE_DBGST (expected 3 = DBGST_SUSPENDED) before initvals zero it.
        let dbgst_pre = ShmOffset::try_from(d11::SHM_UCODE_DBGST)
            .map(ObjMem::read_shm16)
            .unwrap_or(0xFFFF);

        // Clear all 64 hardware AMT slots matching stock 0x0004_8334.
        for slot in 0..AMT_CLEAR_COUNT {
            let off = slot << 3;
            ObjMem::write32(ObjSel::Amt, off, 0);
            ObjMem::write32(ObjSel::Amt, off + 4, 0);
        }

        // Apply validated D11 initvals (0x001F_3D8C).
        let mut applied = 0u32;
        for iv in initvals.0 {
            let addr = D11_BASE + iv.addr.get() as usize;
            if iv.size.get() == 2 {
                D11.write16(addr, iv.value.get() as u16);
                applied += 1;
            } else {
                D11.write32(addr, iv.value.get());
                applied += 1;
            }
        }

        Ok((
            D11Core {
                _state: PhantomData,
            },
            dbgst_pre,
            applied,
        ))
    }
}

impl D11Core<Suspended> {
    pub fn phy(&mut self) -> Phy<'_> {
        Phy { _core: self }
    }

    pub fn psmdebug(&self) -> u32 {
        D11.read32(D11_BASE + d11::PSMDEBUG_OFFSET)
    }

    pub fn tsf_low(&self) -> u32 {
        D11.read32(D11_BASE + d11::TSF_TIMERLOW_OFFSET)
    }

    pub fn maccontrol(&self) -> u32 {
        D11.read32(D11_BASE + d11::MACCONTROL_OFFSET)
    }
}

fn publish_report(rep: &mut D11Report) {
    let dst = D11_REPORT_ADDR as *mut D11Report;
    // Write body first, then magic last with dmb() so host polling sees a complete report.
    let mut tmp = *rep;
    tmp.magic = [0; 8];
    unsafe {
        ptr::write_volatile(dst, tmp);
    }
    dmb();
    let magic_dst = dst as *mut [u8; 8];
    unsafe {
        ptr::write_volatile(magic_dst, D11_REPORT_MAGIC);
    }
    dmb();
    rep.magic = D11_REPORT_MAGIC;
}

/// Runs Milestone 3/4b D11 bring-up, SHM/AMT self-tests, poisons ucode RAM, loads &
/// verifies every word of `ucode`, writes `templateram`, starts PSM matching stock
/// `0x4A7AC`, applies validated initvals (`0x001F_3D8C`), and returns the live
/// `Suspended` handle.
///
/// # Safety
/// Must be called only once.
pub unsafe fn bring_up_and_report() -> Result<Option<D11Core<Suspended>>, D11Error> {
    let mut rep = D11Report {
        ucode_first_bad_idx: U32::new(u32::MAX),
        ..D11Report::default()
    };

    let core_rst = match unsafe { reset_d11(d11::IOCTL_PHYCLOCKEN | d11::IOCTL_GMODE) } {
        Ok(c) => c,
        Err(e) => {
            rep.state = U32::new(0xE001);
            rep.err_code = U32::new(e as u32);
            publish_report(&mut rep);
            return Err(e);
        }
    };

    let mut core_clk = match core_rst.enable_clocks() {
        Ok(c) => c,
        Err(e) => {
            rep.state = U32::new(0xE002);
            rep.err_code = U32::new(e as u32);
            publish_report(&mut rep);
            return Err(e);
        }
    };

    rep.clk_ctl_st = U32::new(D11.read32(D11_BASE + d11::CLK_CTL_ST_OFFSET));
    rep.machwcap = U32::new(D11.read32(D11_BASE + d11::MACHWCAP_OFFSET));
    rep.phyversion = U32::new(D11.read16(D11_BASE + d11::PHYVERSION_OFFSET) as u32);
    rep.phydebug = U32::new(D11.read32(D11_BASE + d11::PHYDEBUG_OFFSET));

    // SHM 16-bit read/write round-trip while PSM is stopped.
    if let Ok(off) = ShmOffset::try_from(d11::SHM_SELFTEST_OFF) {
        ObjMem::write_shm16(off, 0xA55A);
        let shm_rb = ObjMem::read_shm16(off);
        ObjMem::write_shm16(off, 0x0000);
        rep.shm_test_ok = U32::new(u32::from(shm_rb == 0xA55A));
    }

    // AMT slot 0 8-byte read/write round-trip, then clear slot so no stale MAC persists.
    if let Ok(slot0) = AmtSlot::try_from(0) {
        let mac_lo = 0x5545_4302u32;
        let mac_hi_attr = 0x8001_0100u32;
        core_clk.write_amt(slot0, mac_lo, mac_hi_attr);
        let (rb_lo, rb_hi) = core_clk.read_amt(slot0);
        core_clk.write_amt(slot0, 0, 0);
        rep.amt_rb_mac_lo = U32::new(rb_lo);
        rep.amt_rb_mac_hi_attr = U32::new(rb_hi);
        rep.amt_test_ok = U32::new(u32::from(rb_lo == mac_lo && rb_hi == mac_hi_attr));
    }

    // Template RAM base from ChipCommon PMU chipctl reg 4 bits[25:16] << 8
    // (ccrev 51 takes `FUN_0001_3210` in Ghidra `0x0021_F0E4`, mask 0x03FF_0000).
    CHIPCOMMON.write32(
        CC_BASE + chipcommon::CHIPCTL_ADDR_OFFSET,
        chipcommon::PMU_CHIPCTL_TPL_REG,
    );
    let chipctl4 = CHIPCOMMON.read32(CC_BASE + chipcommon::CHIPCTL_DATA_OFFSET);
    let tpl_offset = ((chipctl4 & 0x03FF_0000) >> 16) << 8;
    rep.tpl_offset = U32::new(tpl_offset);

    let img = match take_staged_image(tpl_offset) {
        Ok(i) => i,
        Err(D11Error::NoStage) => {
            rep.state = U32::new(1);
            rep.err_code = U32::new(D11Error::NoStage as u32);
            publish_report(&mut rep);
            return Ok(None);
        }
        Err(e) => {
            rep.state = U32::new(0xE004);
            rep.err_code = U32::new(e as u32);
            publish_report(&mut rep);
            return Err(e);
        }
    };

    let poison_ok = core_clk.poison_and_verify_ucode(img.ucode.len());
    rep.poison_ok = U32::new(u32::from(poison_ok));
    if !poison_ok {
        rep.state = U32::new(0xE007);
        rep.err_code = U32::new(D11Error::PoisonFailed as u32);
        publish_report(&mut rep);
        return Err(D11Error::PoisonFailed);
    }

    let w0_wrote = img.ucode[0].get();
    let (loaded, w0_read, mismatches, first_bad) = core_clk.load_ucode_and_verify(&img, tpl_offset);
    rep.ucode_bytes = U32::new((img.ucode.len() * 4) as u32);
    rep.ucode_w0_wrote = U32::new(w0_wrote);
    rep.ucode_w0_read = U32::new(w0_read);
    rep.ucode_rb_ok = U32::new(u32::from(w0_read == w0_wrote && mismatches == 0));
    rep.ucode_mismatches = U32::new(mismatches);
    rep.ucode_first_bad_idx = U32::new(first_bad);
    rep.tpl_bytes = U32::new((img.tpl.len() * 4) as u32);
    if mismatches != 0 || w0_read != w0_wrote {
        rep.state = U32::new(0xE008);
        rep.err_code = U32::new(D11Error::UcodeMismatch as u32);
        publish_report(&mut rep);
        return Err(D11Error::UcodeMismatch);
    }

    let (suspended, dbgst_pre, applied) = match loaded.start_psm(&img.initvals) {
        Ok(r) => r,
        Err(e) => {
            rep.state = U32::new(0xE005);
            rep.err_code = U32::new(e as u32);
            publish_report(&mut rep);
            return Err(e);
        }
    };

    rep.initvals_applied = U32::new(applied);
    rep.ucode_dbgst = U32::new(dbgst_pre as u32);
    if let Ok(dbg) = ShmOffset::try_from(d11::SHM_UCODE_DBGST) {
        rep.dbgst_after_initvals = U32::new(ObjMem::read_shm16(dbg) as u32);
    }

    rep.psmdebug_0 = U32::new(suspended.psmdebug());
    let tsf0 = suspended.tsf_low();
    rep.tsf_0 = U32::new(tsf0);
    delay_us(500);
    rep.psmdebug_1 = U32::new(suspended.psmdebug());
    let tsf1 = suspended.tsf_low();
    rep.tsf_1 = U32::new(tsf1);
    rep.maccontrol = U32::new(suspended.maccontrol());
    if let Ok(maj) = ShmOffset::try_from(d11::SHM_BOM_REV_MAJOR) {
        rep.bom_rev_major = U32::new(ObjMem::read_shm16(maj) as u32);
    }
    if let Ok(min) = ShmOffset::try_from(d11::SHM_BOM_REV_MINOR) {
        rep.bom_rev_minor = U32::new(ObjMem::read_shm16(min) as u32);
    }
    rep.state = U32::new(2);
    publish_report(&mut rep);
    Ok(Some(suspended))
}
