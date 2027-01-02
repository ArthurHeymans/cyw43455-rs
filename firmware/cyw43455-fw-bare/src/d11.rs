//! Pure-Rust typestate D11 MAC core (`0x1800_1000`, `corerev 54`) bring-up driver.
//!
//! Register sequences match CYW43455C0 7.45.265 Ghidra RE:
//! - `si_core_reset`: `0x0000_0A54`
//! - `clk_ctl_st` handshake: `0x0004_9198`
//! - `ucode` loader: `0x0004_86E8` (`objaddr = 0x0300_0000`)
//! - `templateram` writer: `0x0004_A8CC` (`tplatewrptr +0x130`, `tplatewrdata +0x134`)
//! - `PSM` start & suspend wait: `0x0004_A7AC` (`maccontrol = 0x0402_0402`, poll `MACSSPNDD`)
//! - `objmem`/`SHM`/`AMT`: `0x0004_82F8`, `0x0004_831C`, `0x0004_845C`, `0x0004_847C`, `0x0004_9B8C`

use crate::dma64::{self, Burst, FRAME_DATA_LEN};
use crate::mmio::{CHIPCOMMON, MmioWindow, dmb};
use crate::report;
use core::marker::PhantomData;
use core::ptr;
use cyw43455_fw::d11_report::{
    D11_REPORT_ADDR, D11_REPORT_MAGIC, D11Report, InitVal, UCODE_STAGE_ADDR, UCODE_STAGE_MAGIC,
    UCODE_STAGE_MAX_BYTES, UcodeStageHeader,
};
use cyw43455_fw::dot11::MacAddr;
use cyw43455_fw::keys::Slot;
use cyw43455_fw::power_save::{Clocks, Schedule};
use cyw43455_fw::scan::Band;
use cyw43455_fw::spectrum::Width;
use cyw43455_fw::station::Millis;
use cyw43455_fw::tx::{CIPHER_AES, PAIRWISE_KEY_SLOT, TxFifo, TxStatus};
use cyw43455_regs::tx::TxStatusWord0;
use cyw43455_regs::{
    BcmaResetCtl, D11ClkCtlSt, D11Ioctl, MacControl, PhyVersion, bcma, chipcommon, d11, sdio,
};
use tock_registers::{LocalRegisterCopy, Read, Write};
use zerocopy::FromBytes;
use zerocopy::little_endian::U32;

/// Private to this module so external modules cannot bypass `D11Core<S>` typestate.
static D11: MmioWindow = unsafe { MmioWindow::new(sdio::D11_BASE as usize, 0x1000) };
static D11_WRAP: MmioWindow = unsafe { MmioWindow::new(sdio::D11_WRAP_BASE as usize, 0x1000) };

/// Marker type for D11 RX FIFO 0 DMA64 channel (`0x1800_1220`).
pub struct D11Rx;

impl dma64::Direction for D11Rx {
    // Like stock.
    const BURST: Burst = Burst::Bytes32;
    fn window() -> MmioWindow {
        D11.subwindow(d11::RCV0_OFFSET as u32, 0x20)
    }
}

impl dma64::RxDirection for D11Rx {
    const MARKED_STARTS: bool = true;
}

/// A D11 TX DMA64 channel. Each one feeds its own queue of the MAC.
pub trait D11Tx: dma64::TxDirection {
    const FIFO: TxFifo;
}

/// For management frames, like stock, and to set up a link.
pub struct Voice;
/// For data.
pub struct BestEffort;

macro_rules! tx_channel {
    ($name:ident) => {
        impl dma64::Direction for $name {
            const BURST: Burst = Burst::Bytes32;
            fn window() -> MmioWindow {
                D11.subwindow(
                    (d11::XMT0_OFFSET + Self::FIFO as usize * d11::XMT_STRIDE) as u32,
                    0x20,
                )
            }
        }
        impl dma64::TxDirection for $name {}
        impl D11Tx for $name {
            const FIFO: TxFifo = TxFifo::$name;
        }
    };
}
tx_channel!(Voice);
tx_channel!(BestEffort);

/// ARM Cortex-R4 clock inferred from 1 MHz D11 TSF measurement (~160 MHz).
pub const CYCLES_PER_US: u32 = 160;
/// Maximum SHM byte offset (corerev 54 has 0xD00+ 16-bit words -> < 0x2000 B).
const MAX_SHM_BYTE_OFF: u32 = 0x2000;
/// Hardware address-match table size (`0x0004_8334`).
const AMT_SLOTS: u32 = 64;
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
    FifoSetupTimeout = 9,
    BadTxStatus = 10,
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

impl AmtSlot {
    /// Slot stock 7.45.265 keeps its own MAC address in.
    const STATION: Self = Self(63);
    /// Slot stock keeps the address of its access point in (`0x001A_B458`).
    const ACCESS_POINT: Self = Self(62);
}

impl TryFrom<u32> for AmtSlot {
    type Error = D11Error;
    fn try_from(slot: u32) -> Result<Self, Self::Error> {
        if slot >= AMT_SLOTS {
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
    fn write_amt(slot: AmtSlot, mac_lo: u32, mac_hi_attr: u32) {
        let off = slot.0 << 3;
        Self::write32(ObjSel::Amt, off, mac_lo);
        Self::write32(ObjSel::Amt, off + 4, mac_hi_attr);
    }

    fn write_address(slot: AmtSlot, [a, b, c, d, e, f]: MacAddr, attributes: u16) {
        Self::write_amt(
            slot,
            u32::from_le_bytes([a, b, c, d]),
            u32::from(u16::from_le_bytes([e, f])) | u32::from(attributes) << 16,
        );
    }

    fn read_amt(slot: AmtSlot) -> (u32, u32) {
        let off = slot.0 << 3;
        (
            Self::read32(ObjSel::Amt, off),
            Self::read32(ObjSel::Amt, off + 4),
        )
    }

    #[inline]
    fn read_shm16(off: ShmOffset) -> u16 {
        D11.reg(d11::OBJADDR).set(ObjSel::Shm.bits() | (off.0 >> 2));
        if (off.0 & 2) != 0 {
            D11.reg(d11::OBJDATA_HI).get()
        } else {
            D11.reg(d11::OBJDATA16).get()
        }
    }

    #[inline]
    fn write_shm16(off: ShmOffset, val: u16) {
        D11.reg(d11::OBJADDR).set(ObjSel::Shm.bits() | (off.0 >> 2));
        if (off.0 & 2) != 0 {
            D11.reg(d11::OBJDATA_HI).set(val);
        } else {
            D11.reg(d11::OBJDATA16).set(val);
        }
    }

    #[inline]
    fn read32(sel: ObjSel, byte_off: u32) -> u32 {
        D11.reg(d11::OBJADDR).set(sel.bits() | (byte_off >> 2));
        D11.reg(d11::OBJDATA).get()
    }

    #[inline]
    fn write32(sel: ObjSel, byte_off: u32, val: u32) {
        D11.reg(d11::OBJADDR).set(sel.bits() | (byte_off >> 2));
        D11.reg(d11::OBJDATA).set(val);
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
    if tpl_offset
        .checked_add(tpl_len as u32)
        .is_none_or(|e| e > MAX_TPL_END)
    {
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

/// Values of the 9-bit radio register `0x4A` for each modulation.
#[derive(Clone, Copy, Debug)]
pub struct TxFilterCodes {
    pub ofdm: u16,
    pub cck: u16,
}

impl PhyReg {
    pub const fn new(reg: u16) -> Self {
        assert!(reg <= 0x1FFF);
        Self(reg)
    }
}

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

impl RadioReg {
    pub const fn new(reg: u16) -> Self {
        assert!(reg <= 0x1FFF);
        Self(reg)
    }
}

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
pub struct RxEnabled;

pub struct D11Core<S> {
    _state: PhantomData<S>,
}

fn read_phy(reg: PhyReg) -> u16 {
    D11.reg(d11::PHYREGADDR).set(reg.0);
    let _ = D11.reg(d11::PHYREGADDR).get();
    D11.reg(d11::PHYREGDATA).get()
}

fn write_phy(reg: PhyReg, val: u16) {
    D11.reg(d11::PHYREGADDR_DATA)
        .set(u32::from(reg.0) | u32::from(val) << 16);
}

/// Exclusive AC-PHY & Radio 20691 handle borrowed from `D11Core<Suspended>`.
/// Prevents PHY/radio register mutations while the MAC is live.
pub struct Phy<'a> {
    _core: &'a mut D11Core<Suspended>,
}

impl Phy<'_> {
    pub fn phyversion(&self) -> LocalRegisterCopy<u16, PhyVersion::Register> {
        LocalRegisterCopy::new(D11.reg(d11::PHYVERSION).get())
    }

    pub fn phybbconfig(&self) -> u16 {
        D11.reg(d11::PHYBBCONFIG).get()
    }

    /// Reads a 16-bit AC-PHY register via `phyregaddr` (`+0x3FC`) / `phyregdata` (`+0x3FE`).
    pub fn read_phy(&mut self, reg: PhyReg) -> u16 {
        read_phy(reg)
    }

    /// Writes a 16-bit AC-PHY register using stock's single 32-bit store (`0x001D_FB16`).
    pub fn write_phy(&mut self, reg: PhyReg, val: u16) {
        write_phy(reg, val);
    }

    /// Read-modify-write a 16-bit AC-PHY register (`0x001E_3330`).
    pub fn mod_phy(&mut self, reg: PhyReg, mask: u16, val: u16) {
        let cur = self.read_phy(reg);
        self.write_phy(reg, (cur & !mask) | (val & mask));
    }

    /// Reads a 16-bit Radio 20691 register via `radioregaddr` (`+0x3D8`) / `radioregdata` (`+0x3DA`).
    pub fn read_radio(&mut self, reg: RadioReg) -> u16 {
        D11.reg(d11::RADIOREGADDR).set(reg.0);
        D11.reg(d11::RADIOREGDATA).get()
    }

    /// Writes a 16-bit Radio 20691 register via `radioregaddr` (`+0x3D8`) / `radioregdata` (`+0x3DA`)
    /// matching stock `0x001D_FACC`.
    pub fn write_radio(&mut self, reg: RadioReg, val: u16) {
        D11.reg(d11::RADIOREGADDR).set(reg.0);
        D11.reg(d11::RADIOREGDATA).set(val);
    }

    /// Read-modify-write a 16-bit Radio 20691 register (`0x001E_32BA`).
    pub fn mod_radio(&mut self, reg: RadioReg, mask: u16, val: u16) {
        let cur = self.read_radio(reg);
        self.write_radio(reg, (cur & !mask) | (val & mask));
    }

    /// Reads the 32-bit BCM20691 radio ID matching Ghidra `0x001D_FADA` (`(reg0 << 16) | reg1`).
    pub fn read_radio_id(&mut self) -> RadioId {
        let hi = self.read_radio(RadioReg(0)) as u32;
        let lo = self.read_radio(RadioReg(1)) as u32;
        RadioId((hi << 16) | lo)
    }

    /// Executes stock's compact AC-PHY/Radio batch register sequencer (`0x001E_3354`).
    pub fn apply_batch(&mut self, ops: &[u16]) {
        for op in BatchOps(ops) {
            match op {
                BatchOp::ModPhy(reg, mask, val) => self.mod_phy(reg, mask, val),
                BatchOp::AndPhy(reg, mask) => {
                    let v = self.read_phy(reg);
                    self.write_phy(reg, v & mask);
                }
                BatchOp::WritePhy(reg, val) => self.write_phy(reg, val),
                BatchOp::OrPhy(reg, bits) => {
                    let v = self.read_phy(reg);
                    self.write_phy(reg, v | bits);
                }
                BatchOp::ModRadio(reg, mask, val) => self.mod_radio(reg, mask, val),
                BatchOp::AndRadio(reg, mask) => {
                    let v = self.read_radio(reg);
                    self.write_radio(reg, v & mask);
                }
                BatchOp::WriteRadio(reg, val) => self.write_radio(reg, val),
                BatchOp::OrRadio(reg, bits) => {
                    let v = self.read_radio(reg);
                    self.write_radio(reg, v | bits);
                }
            }
        }
    }

    /// Keeps the D11 clock running, or lets the core gate it again (`0x001E_6F98`).
    pub fn force_clock(&mut self, on: bool) {
        let ioctl = D11_WRAP.reg(bcma::D11_IOCTL);
        ioctl.modify(D11Ioctl::FGC.val(u32::from(on)));
        let _ = ioctl.get();
    }

    pub fn delay_us(&self, us: u32) {
        delay_us(us);
    }

    /// Locks the PSM (`0x1E2038`/`0x1E21A0` simplified for suspended MAC), selects an AC-PHY
    /// indirect table (`0x001D_2D64`), runs `f`, and restores `PSM_LOCK`.
    fn with_table<R>(&mut self, table_id: u16, offset: u16, f: impl FnOnce(&mut Self) -> R) -> R {
        let saved = self.read_phy(PhyReg(0x19E));
        self.mod_phy(PhyReg(0x19E), 0x0002, 0x0002);
        self.write_phy(PhyReg(0x00D), table_id);
        self.write_phy(PhyReg(0x00E), offset);
        let result = f(self);
        self.mod_phy(PhyReg(0x19E), 0x0002, saved & 0x0002);
        result
    }

    pub fn write_table_zero(&mut self, table_id: u16, count: u16, width_bits: u16) {
        self.with_table(table_id, 0, |phy| {
            for _ in 0..count {
                if width_bits == 32 {
                    phy.write_phy(PhyReg(0x010), 0);
                }
                phy.write_phy(PhyReg(0x00F), 0);
            }
        });
    }

    pub fn write_table_u8(&mut self, table_id: u16, offset: u16, vals: &[u8]) {
        self.with_table(table_id, offset, |phy| {
            for &v in vals {
                phy.write_phy(PhyReg(0x00F), u16::from(v));
            }
        });
    }

    pub fn write_table_u16(&mut self, table_id: u16, offset: u16, vals: &[u16]) {
        self.with_table(table_id, offset, |phy| {
            for &v in vals {
                phy.write_phy(PhyReg(0x00F), v);
            }
        });
    }

    pub fn read_table_u16(&mut self, table_id: u16, offset: u16) -> u16 {
        self.with_table(table_id, offset, |phy| phy.read_phy(PhyReg(0x00F)))
    }

    pub fn write_table_u32(&mut self, table_id: u16, offset: u16, vals: &[u32]) {
        self.with_table(table_id, offset, |phy| {
            for &v in vals {
                phy.write_phy(PhyReg(0x010), (v >> 16) as u16);
                phy.write_phy(PhyReg(0x00F), v as u16);
            }
        });
    }

    /// 48-bit table entry write matching `0x001E_3750` (`0x011` then two writes to `0x3FE`).
    pub fn write_table_u48(&mut self, table_id: u16, offset: u16, w0: u16, w1: u16, w2: u16) {
        self.with_table(table_id, offset, |phy| {
            phy.write_phy(PhyReg(0x011), w0);
            D11.reg(d11::PHYREGDATA).set(w1);
            D11.reg(d11::PHYREGDATA).set(w2);
        });
    }
}

enum BatchOp {
    ModPhy(PhyReg, u16, u16),
    AndPhy(PhyReg, u16),
    WritePhy(PhyReg, u16),
    OrPhy(PhyReg, u16),
    ModRadio(RadioReg, u16, u16),
    AndRadio(RadioReg, u16),
    WriteRadio(RadioReg, u16),
    OrRadio(RadioReg, u16),
}

struct BatchOps<'a>(&'a [u16]);

impl Iterator for BatchOps<'_> {
    type Item = BatchOp;

    fn next(&mut self) -> Option<Self::Item> {
        let (&cmd, rest) = self.0.split_first()?;
        let reg = cmd & 0x1FFF;
        match cmd & 0xE000 {
            0x0000 => {
                let (&[mask, val], tail) = rest.split_first_chunk()?;
                self.0 = tail;
                Some(BatchOp::ModPhy(PhyReg(reg), mask, val))
            }
            0x2000 => {
                let (&mask, tail) = rest.split_first()?;
                self.0 = tail;
                Some(BatchOp::AndPhy(PhyReg(reg), mask))
            }
            0x4000 => {
                let (&val, tail) = rest.split_first()?;
                self.0 = tail;
                Some(BatchOp::WritePhy(PhyReg(reg), val))
            }
            0x6000 => {
                let (&bits, tail) = rest.split_first()?;
                self.0 = tail;
                Some(BatchOp::OrPhy(PhyReg(reg), bits))
            }
            0x8000 => {
                let (&[mask, val], tail) = rest.split_first_chunk()?;
                self.0 = tail;
                Some(BatchOp::ModRadio(RadioReg(reg), mask, val))
            }
            0xA000 => {
                let (&mask, tail) = rest.split_first()?;
                self.0 = tail;
                Some(BatchOp::AndRadio(RadioReg(reg), mask))
            }
            0xC000 => {
                let (&val, tail) = rest.split_first()?;
                self.0 = tail;
                Some(BatchOp::WriteRadio(RadioReg(reg), val))
            }
            0xE000 => {
                let (&bits, tail) = rest.split_first()?;
                self.0 = tail;
                Some(BatchOp::OrRadio(RadioReg(reg), bits))
            }
            _ => None,
        }
    }
}

pub(crate) fn delay_us(us: u32) {
    let target = us.saturating_mul(CYCLES_PER_US);
    let start = crate::boot::read_pmccntr();
    while crate::boot::read_pmccntr().wrapping_sub(start) < target {
        core::hint::spin_loop();
    }
}

/// Waits for a FIFO setup command to finish (`0x001C_1408` allows 200 us).
fn wait_command_done(mut is_busy: impl FnMut() -> bool) -> Result<(), D11Error> {
    for _ in 0..21 {
        if !is_busy() {
            return Ok(());
        }
        delay_us(10);
    }
    Err(D11Error::FifoSetupTimeout)
}

fn wait_reset_status_clear() -> Result<(), D11Error> {
    for _ in 0..10_000 {
        if D11_WRAP.reg(bcma::RESET_STATUS).get() == 0 {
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
    let reset_ctl = D11_WRAP.reg(bcma::RESET_CTL);
    let ioctl = D11_WRAP.reg(bcma::D11_IOCTL);

    wait_reset_status_clear()?;
    reset_ctl.write(BcmaResetCtl::RESET::SET);
    delay_us(10);
    wait_reset_status_clear()?;

    ioctl.set(flags | (D11Ioctl::FGC::SET + D11Ioctl::CLK::SET).value);
    let _ = ioctl.get();
    wait_reset_status_clear()?;

    let mut cleared = false;
    for _ in 0..20 {
        if !reset_ctl.is_set(BcmaResetCtl::RESET) {
            cleared = true;
            break;
        }
        wait_reset_status_clear()?;
        reset_ctl.set(0);
        delay_us(10);
        wait_reset_status_clear()?;
    }
    if !cleared {
        return Err(D11Error::ResetStatus);
    }

    ioctl.set(flags | D11Ioctl::CLK::SET.value);
    let _ = ioctl.get();
    delay_us(10);

    Ok(D11Core {
        _state: PhantomData,
    })
}

/// Executes the full PHY reset & analog power-up sequence matching Ghidra `0x0004_9928`
/// (`0x0004_9144` + `0x001E_3608`) before PLL lock and ucode load.
fn reset_and_power_phy() {
    let ioctl = D11_WRAP.reg(bcma::D11_IOCTL);
    ioctl.modify(
        D11Ioctl::BW::Bw20
            + D11Ioctl::PHYRESET::SET
            + D11Ioctl::PHYCLOCKEN::SET
            + D11Ioctl::FGC::SET,
    );
    let _ = ioctl.get();
    delay_us(2);

    // DAC mode = 1 (mask 0x300, value 0x100) matching stock 0x0004_9144.
    ioctl.modify(D11Ioctl::DAC.val(1));
    let _ = ioctl.get();

    ioctl.modify(D11Ioctl::PHYRESET::CLEAR + D11Ioctl::PHYCLOCKEN::CLEAR + D11Ioctl::FGC::CLEAR);
    let _ = ioctl.get();
    delay_us(1);

    ioctl.modify(D11Ioctl::PHYCLOCKEN::SET);
    let _ = ioctl.get();
    delay_us(1);

    // Power up analog PHY core (0x001E_3608).
    D11.reg(d11::PHYANACORE).set(0);
    delay_us(10);
}

impl D11Core<Reset> {
    /// Performs PHY reset (`0x0004_9928`) then requests D11 + PHY PLL clocks (`0x0004_9198`).
    fn enable_clocks(self) -> Result<D11Core<Clocked>, D11Error> {
        reset_and_power_phy();
        let clk_ctl = D11.reg(d11::CLK_CTL_ST);
        clk_ctl.modify(D11ClkCtlSt::REQ_D11PLL::SET + D11ClkCtlSt::REQ_PHYPLL::SET);
        for _ in 0..20_000 {
            if clk_ctl.matches_all(D11ClkCtlSt::AVAIL_D11PLL::SET + D11ClkCtlSt::AVAIL_PHYPLL::SET)
            {
                // Enable IHR + WAKE and hold PSM at PC 0 (matching stock coreinit 0x0400_0404).
                D11.reg(d11::MACCONTROL).write(
                    MacControl::IHR_EN::SET + MacControl::WAKE::SET + MacControl::PSM_JMP_0::SET,
                );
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
    /// Poisons ucode RAM with `UCODE_POISON` and verifies readback so a broken
    /// loader can never pass on stale SRAM retained across D11 core reset.
    fn poison_and_verify_ucode(&mut self, word_count: usize) -> bool {
        let objaddr = D11.reg(d11::OBJADDR);
        let objdata = D11.reg(d11::OBJDATA);
        objaddr.set(d11::OBJADDR_AUTO_INC | ObjSel::Ucm.bits());
        let _ = objaddr.get();
        for _ in 0..word_count {
            objdata.set(UCODE_POISON);
        }

        objaddr.set(d11::OBJADDR_RINC | ObjSel::Ucm.bits());
        let _ = objaddr.get();
        for _ in 0..word_count {
            if objdata.get() != UCODE_POISON {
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
        let objaddr = D11.reg(d11::OBJADDR);
        let objdata = D11.reg(d11::OBJDATA);
        objaddr.set(d11::OBJADDR_AUTO_INC | ObjSel::Ucm.bits());
        let _ = objaddr.get();
        for w in img.ucode {
            objdata.set(w.get());
        }

        // Full readback verification of every single 32-bit word.
        objaddr.set(d11::OBJADDR_RINC | ObjSel::Ucm.bits());
        let _ = objaddr.get();
        let mut mismatches = 0u32;
        let mut first_bad = u32::MAX;
        let mut w0_read = 0u32;
        for (i, w) in img.ucode.iter().enumerate() {
            let rb = objdata.get();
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
            D11.reg(d11::TPLATEWRPTR).set(tpl_offset);
            let tpl_data = D11.reg(d11::TPLATEWRDATA);
            for w in img.tpl {
                tpl_data.set(w.get());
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
    /// Releases the D11 PSM matching stock `0x0004_A7AC`, reads `M_UCODE_DBGST` before
    /// initvals overwrite it, clears AMT slots 0..63 (`0x0004_8334`), and applies the
    /// validated `InitTable` (`0x0004_881C`). Returns `(core, dbgst_pre, iv_applied)`.
    fn start_psm(
        self,
        initvals: &InitTable<'_>,
    ) -> Result<(D11Core<Suspended>, u16, u32), D11Error> {
        let macintstatus = D11.w1c_reg(d11::MACINTSTATUS);
        macintstatus.clear(0xFFFF_FFFF);
        D11.reg(d11::MACCONTROL).write(
            MacControl::IHR_EN::SET
                + MacControl::WAKE::SET
                + MacControl::INFRA::SET
                + MacControl::PSM_RUN::SET,
        );

        let mut suspended = false;
        for _ in 0..100_000 {
            if macintstatus.is_set(d11::MacIntStatus::MAC_SUSPENDED) {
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
        for slot in 0..AMT_SLOTS {
            let off = slot << 3;
            ObjMem::write32(ObjSel::Amt, off, 0);
            ObjMem::write32(ObjSel::Amt, off + 4, 0);
        }

        // Apply validated D11 initvals (0x001F_3D8C).
        let mut applied = 0u32;
        for iv in initvals.0 {
            let addr = u32::from(iv.addr.get());
            // SAFETY: initval table targets D11 MAC control/config offsets, not DMA rings.
            unsafe {
                if iv.size.get() == 2 {
                    D11.write16(addr, iv.value.get() as u16);
                } else {
                    D11.write32(addr, iv.value.get());
                }
            }
            applied += 1;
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

/// Settings of the microcode where stock differs from the defaults, from a snapshot with a link
/// on channel 1. What is known about them:
/// - `0x44`, `0x46`: after how many attempts to go on to the next rate of a frame, for short
///   and long frames.
/// - `0x5E` to `0x62`: host flags, which turn features on. Without them the receiver stops
///   during aggregates.
const MICROCODE_SETTINGS: [(ShmOffset, u16); 14] = [
    // The longest frame to receive. Stock has room for 1920 bytes.
    (ShmOffset(0x20), FRAME_DATA_LEN as u16),
    (ShmOffset(0x22), 0x0040),
    (ShmOffset(0x24), 0xFFFF),
    (ShmOffset(0x3C), 0x000A),
    (ShmOffset(0x44), 3),
    (ShmOffset(0x46), 2),
    (ShmOffset(0x4C), 0x0524),
    (HOST_FLAGS, 0x0110),
    (ShmOffset(0x60), 0x0020),
    (ShmOffset(0x62), 0x1288),
    (ShmOffset(0x78), 0x4060),
    (ShmOffset(0x7C), 0x0320),
    (ShmOffset(0x94), 0x0118),
    (ShmOffset(0xD4), 0x8090),
];

impl D11Core<Suspended> {
    pub fn phy(&mut self) -> Phy<'_> {
        Phy { _core: self }
    }

    pub fn psmdebug(&self) -> u32 {
        D11.reg(d11::PSMDEBUG).get()
    }

    pub fn tsf_low(&self) -> u32 {
        D11.reg(d11::TSF_TIMERLOW).get()
    }

    pub fn maccontrol(&self) -> u32 {
        D11.reg(d11::MACCONTROL).get()
    }

    pub fn phydebug(&self) -> u32 {
        D11.reg(d11::PHYDEBUG).get()
    }

    pub fn read_dbgst(&self) -> u16 {
        ShmOffset::try_from(d11::SHM_UCODE_DBGST)
            .map(ObjMem::read_shm16)
            .unwrap_or(0xFFFF)
    }

    /// Makes the MAC accept frames for `mac`, acknowledge them, and match ACKs to our frames.
    pub fn set_station_address(&mut self, mac: MacAddr) {
        /// Valid, and matches as receiver address.
        const ATTRIBUTES: u16 = 0x8008;
        ObjMem::write_address(AmtSlot::STATION, mac, ATTRIBUTES);
    }

    /// Hands the microcode the baseband filter codes it loads into radio register `0x4A`
    /// before each frame (end of stock `0x001D_08F8`). A zero code mutes the transmitter.
    pub fn set_tx_filter(&mut self, codes: TxFilterCodes) {
        self.write_shm16_checked(d11::SHM_TX_FILTER_OFDM, codes.ofdm);
        self.write_shm16_checked(d11::SHM_TX_FILTER_CCK, codes.cck);
    }

    /// Applies 2.4 GHz band-specific D11 initvals (`0x1F3B3C`), `intrcvlazy` (`+0x100`),
    /// `MacControl::DISCARD_PMQ | INFRA` (`FUN_001C_15F4` `0x0004_9780`), and `SHM[0x64] = 0x0480`
    /// matching `FUN_001C_0668` / `FUN_001C_15F4` / `FUN_0004_7B54`.
    pub fn apply_bs_initvals(&mut self, recs: &[(u16, u16, u32)]) {
        for &(addr, sz, val) in recs {
            let off = u32::from(addr);
            // SAFETY: band-specific initvals target D11 MAC config offsets, not DMA rings.
            unsafe {
                if sz == 2 {
                    D11.write16(off, val as u16);
                } else {
                    D11.write32(off, val);
                }
            }
        }
        // `0x001C_15F4` sets these two once the FIFOs are configured.
        D11.reg(d11::MACCONTROL)
            .modify(MacControl::INFRA::SET + MacControl::DISCARD_PMQ::SET + MacControl::GMODE::SET);
        // Stock 7.45.265 RX-path defaults from a live snapshot.
        D11.reg(d11::TXE_CTL).set(0x4000);
        D11.reg(d11::TXE_PHYCTL).set(0xFF00);
        // SAFETY: these offsets (`intrcvlazy`, TSF/GPIO/IFS/intmask) are non-DMA D11 config regs.
        unsafe {
            // intrcvlazy: deliver DMA RX immediately per frame (FRAME_CNT = 1, TIMEOUT = 0).
            D11.write32(0x100, 0x0100_0000);
            // Coreinit RX/TX/GPIO/TSF setup matching FUN_001C_15F4 + FUN_001C_044A.
            D11.write32(0x188, 0x8000_0000);
            D11.write32(0x18C, 0x0200_0000);
        }
        let ifs = D11.reg(d11::IFS_CONTROL);
        ifs.set(ifs.get() & 0x0FFF);
        unsafe { D11.write16(0x69C, 1) };
        // Like 0x001C_15F4, but there the queue for received frames may interrupt us as well.
        D11.w1c_reg(d11::MACINTSTATUS).clear(0x0000_4000);
        unsafe { D11.write32(0x024, 0x0001_0000) };
        D11.reg(d11::MACINTMASK)
            .write(d11::MacIntStatus::BEACON_DUE::SET);
        // FUN_0004976c(1): enable SICF_MPCLKE (0x10). SICF_GMODE (0x2000) must stay set at
        // 2.4 GHz, or MACCONTROL does not take GMODE.
        let ioctl = D11_WRAP.reg(bcma::D11_IOCTL);
        ioctl.set(ioctl.get() | 0x2010);
        let _ = ioctl.get();
        // Stock 7.45.265 clears FORCE_ALP/FORCE_HT bits in clk_ctl_st (0x030B_0040).
        D11.reg(d11::CLK_CTL_ST).set(0x030B_0040);
        // FUN_001c15f4: write M_MACHW_VER (0x16), M_MACHW_CAP_L (0xC0), M_MACHW_CAP_H (0xC2).
        let cap = D11.reg(d11::MACHWCAP).get();
        if let Ok(o) = ShmOffset::try_from(0x16) {
            ObjMem::write_shm16(o, 54);
        }
        if let Ok(o) = ShmOffset::try_from(0xC0) {
            ObjMem::write_shm16(o, cap as u16);
        }
        if let Ok(o) = ShmOffset::try_from(0xC2) {
            ObjMem::write_shm16(o, (cap >> 16) as u16);
        }
        if let Ok(o) = ShmOffset::try_from(0x64) {
            ObjMem::write_shm16(o, 0x0480);
        }
        for (offset, value) in MICROCODE_SETTINGS {
            ObjMem::write_shm16(offset, value);
        }
    }

    /// Configures D11 RX/TX FIFO memory bounds matching stock `FUN_001C_1408` and
    /// `coreinit` SHM settings (`0x19E`, `0x1A0`, `0x80`, `0x5C`).
    pub fn configure_fifos(&mut self) -> Result<(), D11Error> {
        if let Ok(o) = ShmOffset::try_from(d11::SHM_FIFO_CFG_A) {
            ObjMem::write_shm16(o, 0xFFFF);
        }
        if let Ok(o) = ShmOffset::try_from(d11::SHM_FIFO_CFG_B) {
            ObjMem::write_shm16(o, 0x2F00);
        }

        let hw_sz = (D11.reg(d11::MACHWCAP).get() & 0x0FF8) as u16;
        D11.reg(d11::RXFIFO_START).set(0x0000);
        D11.reg(d11::RXFIFO_END).set(0x3FFF);
        D11.reg(d11::RXFIFO_BASE).set(0x4000);
        D11.reg(d11::RXFIFO_LIMIT).set(0x7FFF);
        D11.reg(d11::XMTFIFODEF).set(0x0101);
        D11.reg(d11::XMTFIFODEF).set(0x0001);
        D11.reg(d11::FIFO_ALLOC_SZ).set(hw_sz);
        D11.reg(d11::FIFO_ALLOC_CMD).set(1);
        // The hardware builds its free-buffer list. Setting up the FIFOs before it is done
        // leaves them unusable.
        let fifo_alloc_cmd = D11.reg(d11::FIFO_ALLOC_CMD);
        wait_command_done(|| fifo_alloc_cmd.is_set(d11::FifoAllocCmd::BUSY))?;

        // Exact FIFO config table from stock DAT_001c15d8 (0x1F9576) and order DAT_001c15d4 (0x1F22A4).
        const FIFO_CFG: [u16; 14] = [
            0x0001, 0x0080, 0x0080, 0x0101, 0x0000, 0x0010, 0x0020, 0x0020, 0x0010, 0x0008, 0x0002,
            0x0060, 0x0000, 0x000A,
        ];
        const FIFO_ORDER: [u16; 9] = [7, 0, 1, 2, 3, 4, 5, 6, 8];
        for &idx in &FIFO_ORDER {
            let (s6, s9, u4, s10, s11) = if idx == 7 {
                (0x54u16, 0x50u16, 0x54u16, 0x54u16, 0x54u16)
            } else {
                // Stock reserves room for all of these. We leave them empty, which lets the data
                // queue hold two aggregates.
                const UNUSED: [u16; 4] = [0, 2, 4, 5];
                let word = match UNUSED.contains(&idx) {
                    true => 1,
                    false => FIFO_CFG[(idx as usize) + 5],
                };
                let (s10, s11) = if idx == 6 || idx == 8 {
                    let s = word << 1;
                    D11.reg(d11::TXFIFO_EXTRA).set(s);
                    (s.wrapping_add(3), s.wrapping_add(3))
                } else {
                    (word << 1, hw_sz.saturating_sub(0x54))
                };
                // FIFO_CFG byte[7] is set, so stock uses 1, 2 and 2 for every FIFO but 7.
                (1u16, 2u16, 2u16, s10, s11)
            };
            D11.reg(d11::TXFIFO_START).set(s11);
            D11.reg(d11::TXFIFO_END).set(s10);
            D11.reg(d11::TXFIFO_SZ).set(s6);
            D11.reg(d11::TXFIFO_DEF).set(u4 | (s9 << 11));
            D11.reg(d11::TXFIFO_EXTRA2).set(8);
            D11.reg(d11::TXFIFO_DEF2).set(0x740C);
            D11.reg(d11::TXFIFO_CTL).set(idx | 0x10);
        }

        // TX descriptor allocator table (0..84) matching FUN_001c1408.
        let txq_ctl = D11.reg(d11::TXQ_CTL);
        let mut s6: i16 = 1;
        for (i14, i12) in (3_i16..).zip(0..84u16) {
            let s11 = if i14 < 0x53 { i14 } else { 0x53 };
            D11.reg(d11::TXQ_ARG1).set(i12);
            D11.reg(d11::TXQ_ARG2).set(s11 as u16);
            D11.reg(d11::TXQ_ARG0).set(s11.wrapping_add(s6) as u16);
            txq_ctl.set(0x8007 | (i12 << 4));
            wait_command_done(|| txq_ctl.is_set(d11::TxqCtl::BUSY))?;
            s6 -= 1;
        }

        if let Ok(o) = ShmOffset::try_from(d11::SHM_RX_CFG_80) {
            ObjMem::write_shm16(o, 8);
        }
        if let Ok(o) = ShmOffset::try_from(d11::SHM_RX_CFG_5C) {
            ObjMem::write_shm16(o, 10);
        }
        Ok(())
    }

    /// Sets the clock of the baseband.
    pub fn set_width(&mut self, width: Width) {
        let ioctl = D11_WRAP.reg(bcma::D11_IOCTL);
        ioctl.modify(match width {
            Width::Mhz20 => D11Ioctl::BW::Bw20,
            Width::Mhz80 => D11Ioctl::BW::Bw80,
        });
        let _ = ioctl.get();
        delay_us(2);
    }

    /// Tells the MAC and its microcode which band they work in.
    pub fn set_band(&mut self, band: Band) {
        /// Stock only sets this at 2.4 GHz.
        const FLAG_2G: u16 = 1 << 4;
        let mut flags = ObjMem::read_shm16(HOST_FLAGS) & !FLAG_2G;
        let control = D11.reg(d11::MACCONTROL);
        match band {
            Band::Ghz2 => {
                flags |= FLAG_2G;
                control.modify(MacControl::GMODE::SET);
            }
            Band::Ghz5 => control.modify(MacControl::GMODE::CLEAR),
        }
        ObjMem::write_shm16(HOST_FLAGS, flags);
    }

    /// Enables D11 MAC RX in promiscuous monitor mode, clearing `macintstatus = 1`
    /// matching stock `0x001B_FF24` so a future suspend waits for a fresh `MACSSPNDD`.
    pub fn enable_rx(self) -> D11Core<RxEnabled> {
        // Also clear PHY lock bit as stock coreinit/chanspec does. Keep the band.
        let gmode = self.maccontrol() & MacControl::GMODE::SET.value;
        let mc = (MacControl::EN_MAC::SET
            + MacControl::PSM_RUN::SET
            + MacControl::IHR_EN::SET
            + MacControl::INFRA::SET
            + MacControl::BCNS_PROMISC::SET
            + MacControl::WAKE::SET
            + MacControl::DISCARD_PMQ::SET)
            .value
            | gmode;
        let macintstatus = D11.w1c_reg(d11::MACINTSTATUS);
        macintstatus.clear(0xFFFF_FFFF);
        D11.reg(d11::MACCONTROL).set(mc);
        // Stock 0x1BFF24 explicitly clears stale MACSSPNDD (bit 0).
        macintstatus.clear_bits(d11::MacIntStatus::MAC_SUSPENDED::SET);
        D11Core {
            _state: PhantomData,
        }
    }
}

/// Where the microcode learns what it should do.
const HOST_FLAGS: ShmOffset = ShmOffset(0x5E);

/// What the microcode knows about the beacons of the access point, in its memory.
mod sleep {
    use super::ShmOffset;

    pub const INTERVAL: ShmOffset = ShmOffset(0xE8E);
    pub const GROUP_PERIOD: ShmOffset = ShmOffset(0xE90);
    pub const FLAGS: ShmOffset = ShmOffset(0xE92);
    pub const MAY_SLEEP: u16 = 1 << 5;
    pub const NEXT_BEACON: ShmOffset = ShmOffset(0xE94);
    /// How far the clock of the access point is ahead of ours: the low bits of the number that
    /// the microcode updates with each beacon. It corrects the time of the next beacon as well.
    pub const AHEAD: [ShmOffset; 2] = [ShmOffset(0xEEE), ShmOffset(0xEF0)];
    pub const STATE: ShmOffset = ShmOffset(0x40);
    /// In [`HOST_FLAGS`](super::HOST_FLAGS): sleep until we wake it up.
    pub const NO_BEACONS: u16 = 1 << 9;
    pub const STATE_ACTIVE: u16 = 2;
    pub const STATE_ASLEEP: u16 = 4;
}

impl D11Core<RxEnabled> {
    /// Our clock, in us.
    fn time_us(&self) -> u64 {
        let high = || D11.reg(d11::TSF_TIMERHIGH).get();
        loop {
            let before = high();
            let low = self.tsf_low();
            if high() == before {
                return u64::from(before) << 32 | u64::from(low);
            }
        }
    }

    /// Whether the microcode sleeps. Then no frame arrives. It ends that with an interrupt, unless
    /// we wake it up.
    pub fn is_sleeping(&self) -> bool {
        ObjMem::read_shm16(sleep::STATE) == sleep::STATE_ASLEEP
    }

    /// Forgets that a beacon was due.
    pub fn acknowledge(&mut self) {
        D11.w1c_reg(d11::MACINTSTATUS)
            .clear_bits(d11::MacIntStatus::BEACON_DUE::SET);
    }

    /// From now on, every frame tells the access point that we sleep.
    pub fn announce_sleep(&mut self) {
        D11.reg(d11::MACCONTROL).modify(MacControl::HPS::SET);
    }

    /// Lets the microcode sleep between beacons. Only after [`Self::announce_sleep`].
    pub fn sleep(&mut self, schedule: Schedule, now: Millis) {
        let ahead_us = || {
            let [low, high] = sleep::AHEAD.map(|part| u32::from(ObjMem::read_shm16(part)));
            high << 16 | low
        };
        let mut ahead = ahead_us();
        // The microcode writes the parts one by one.
        loop {
            let again = ahead_us();
            if again == ahead {
                break;
            }
            ahead = again;
        }
        let next = schedule.next_beacon(Clocks {
            now,
            mac_us: self.time_us(),
            ahead_us: ahead,
        });
        ObjMem::write_shm16(sleep::NEXT_BEACON, next);
        ObjMem::write_shm16(sleep::GROUP_PERIOD, schedule.group_period().into());
        ObjMem::write_shm16(sleep::FLAGS, sleep::MAY_SLEEP);
        // Makes the rest valid.
        ObjMem::write_shm16(sleep::INTERVAL, schedule.interval_ticks());
        D11.reg(d11::MACCONTROL).modify(MacControl::WAKE::CLEAR);
    }

    /// Lets the microcode sleep until [`Self::wake`]. Only without an access point.
    pub fn sleep_until_woken(&mut self) {
        let flags = ObjMem::read_shm16(HOST_FLAGS);
        ObjMem::write_shm16(HOST_FLAGS, flags | sleep::NO_BEACONS);
        D11.reg(d11::MACCONTROL)
            .modify(MacControl::HPS::SET + MacControl::WAKE::CLEAR);
    }

    /// Wakes the microcode up, and stops telling the access point that we sleep. That takes up to
    /// 0.5 ms. Returns whether it woke up.
    pub fn wake(&mut self) -> bool {
        const LIMIT_US: u32 = 20_000;
        const STEP_US: u32 = 10;
        D11.reg(d11::MACCONTROL)
            .modify(MacControl::WAKE::SET + MacControl::HPS::CLEAR);
        let woke = (0..LIMIT_US / STEP_US).any(|_| {
            let is_active = ObjMem::read_shm16(sleep::STATE) == sleep::STATE_ACTIVE;
            if !is_active {
                delay_us(STEP_US);
            }
            is_active
        });
        ObjMem::write_shm16(sleep::INTERVAL, 0);
        let flags = ObjMem::read_shm16(HOST_FLAGS);
        ObjMem::write_shm16(HOST_FLAGS, flags & !sleep::NO_BEACONS);
        woke
    }

    /// Whether the channel counts as busy without a frame arriving: only its energy is above the
    /// limit.
    pub fn hears_only_energy(&self) -> bool {
        /// Set while a frame arrives, and while we send. Bit 13 also flickers when the receiver
        /// takes noise for a frame.
        const RX_BUSY: u16 = 0x1880;
        const MEDIUM_BUSY: u16 = 0x1820;
        const ENERGY_DETECT: PhyReg = PhyReg(0x34A);

        D11.reg(d11::RX_STATE).get() & RX_BUSY == 0
            && D11.reg(d11::MEDIUM_STATE).get() & MEDIUM_BUSY == MEDIUM_BUSY
            && read_phy(ENERGY_DETECT) & 3 != 0
    }

    /// Makes the receiver start over, with its gain for an idle channel.
    pub fn restart_receiver(&mut self) {
        const BB_CONFIG: PhyReg = PhyReg(0x001);
        const RESET_CCA: u16 = 1 << 14;
        let config = read_phy(BB_CONFIG) & !RESET_CCA;
        write_phy(BB_CONFIG, config | RESET_CCA);
        delay_us(1);
        write_phy(BB_CONFIG, config);
    }

    pub fn psmdebug(&self) -> u32 {
        D11.reg(d11::PSMDEBUG).get()
    }

    pub fn tsf_low(&self) -> u32 {
        D11.reg(d11::TSF_TIMERLOW).get()
    }

    pub fn maccontrol(&self) -> u32 {
        D11.reg(d11::MACCONTROL).get()
    }

    pub fn macintstatus(&self) -> u32 {
        D11.w1c_reg(d11::MACINTSTATUS).get()
    }

    /// Pops one completed frame from the TX status FIFO (`wlc_bmac_txstatus`, `0x001B_FDBC`).
    /// Each entry is two packages of four words. The second one holds timing data.
    pub fn take_tx_status(&mut self) -> Result<Option<TxStatus>, D11Error> {
        let Some(package) = Self::pop_tx_status_package()? else {
            return Ok(None);
        };
        Self::pop_tx_status_package()?.ok_or(D11Error::BadTxStatus)?;
        Ok(Some(TxStatus::from_package(package)))
    }

    /// `None` if the FIFO is empty. The other words may only be read after a valid first one,
    /// or they can belong to an entry that arrives in between.
    fn pop_tx_status_package() -> Result<Option<[u32; 4]>, D11Error> {
        let word = |n: usize| D11.reg(d11::TXSTATUS[n]).get();
        let first = LocalRegisterCopy::<u32, TxStatusWord0::Register>::new(word(0));
        if first.get() == u32::MAX {
            // What a core that is gone reads as.
            return Err(D11Error::BadTxStatus);
        }
        Ok(first
            .is_set(TxStatusWord0::VALID)
            .then(|| [first.get(), word(1), word(2), word(3)]))
    }

    /// Suspends the MAC cleanly and waits for `MACSSPNDD` (`0x001C_06F4` style).
    pub fn disable_rx(self) -> Result<D11Core<Suspended>, D11Error> {
        D11.reg(d11::MACCONTROL).write(
            MacControl::IHR_EN::SET
                + MacControl::WAKE::SET
                + MacControl::INFRA::SET
                + MacControl::DISCARD_PMQ::SET
                + MacControl::PSM_RUN::SET,
        );
        let macintstatus = D11.w1c_reg(d11::MACINTSTATUS);
        for _ in 0..50_000 {
            if macintstatus.is_set(d11::MacIntStatus::MAC_SUSPENDED) {
                return Ok(D11Core {
                    _state: PhantomData,
                });
            }
            delay_us(10);
        }
        Err(D11Error::PsmStartTimeout)
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Suspended {}
    impl Sealed for super::RxEnabled {}
}

/// D11 states in which the microcode is running.
pub trait Running: sealed::Sealed {}
impl Running for Suspended {}
impl Running for RxEnabled {}

/// These work in any state once the microcode runs.
impl<S: Running> D11Core<S> {
    /// Makes the hardware answer frames at a rate that every station knows: 6, 12 or 24 Mbps. By
    /// default it answers at the rate of the frame, and access points miss some of that.
    pub fn answer_at_basic_rates(&mut self) {
        /// Where the microcode finds the entry of the rate for an answer, by the low bits of the
        /// code that the frame's rate has in the SIGNAL field.
        const ANSWERS: u32 = 0x1F0;
        /// Codes of 6, 12 and 24 Mbps, each with those of the rates it answers.
        const BASIC: [(u32, &[u32]); 3] = [(3, &[7]), (2, &[6]), (1, &[0, 4, 5])];
        for (basic, others) in BASIC {
            let Ok(offset) = ShmOffset::try_from(ANSWERS + 2 * basic) else {
                continue;
            };
            let entry = ObjMem::read_shm16(offset);
            for other in others {
                self.write_shm16_checked(ANSWERS + 2 * other, entry);
            }
        }
    }

    /// Sets how long stations wait before they send: short slots if everyone in the network
    /// knows them, and the default access parameters of the four queues.
    pub fn set_access_timing(&mut self, short_slots: bool) {
        const SHM_SLOT_TIME: u32 = 0x10;
        /// Slot time in the register, in units of its own, and in microseconds.
        const SHORT: (u16, u16) = (0x0207, 9);
        const LONG: (u16, u16) = (0x0212, 20);
        const SHM_QUEUES: u32 = 0x240;
        const QUEUE_LEN: u32 = 0x20;
        /// Tells the microcode to take over new values.
        const CHANGED: u16 = 0x100;
        /// For background, best effort, video and voice: smallest and largest contention window,
        /// slots to wait, and how long to keep the medium (32 us units). From stock.
        const QUEUES: [[u16; 4]; 4] = [
            [15, 1023, 7, 0],
            [15, 1023, 3, 0],
            [7, 15, 2, 94],
            [3, 7, 2, 47],
        ];

        let (register, slot_us) = if short_slots { SHORT } else { LONG };
        D11.reg(d11::SLOT_TIME).set(register);
        D11.reg(d11::IFS_CONTROL)
            .modify(d11::IfsControl::USE_QUEUES::SET);
        self.write_shm16_checked(SHM_SLOT_TIME, slot_us);
        for (base, [min, max, slots, burst]) in
            (SHM_QUEUES..).step_by(QUEUE_LEN as usize).zip(QUEUES)
        {
            let values = [32 * burst, min, max, min, slots, 0, slots, CHANGED];
            for (offset, value) in (base..).step_by(2).zip(values) {
                self.write_shm16_checked(offset, value);
            }
        }
    }

    /// One word per address slot: which key its frames use, and the cipher. The first ones are
    /// for the group keys.
    const KEY_INDEX: u32 = 0x5E0;

    /// Loads a key. `peer` is who sends with the pairwise key.
    ///
    /// Layout from a snapshot of stock with a WPA2 link.
    pub fn set_key(&mut self, slot: Slot, peer: MacAddr, key: &[u8; 16]) -> Result<(), D11Error> {
        /// Word that holds the word offset of the key table.
        const KEY_TABLE_POINTER: ShmOffset = ShmOffset(0x56);
        let number = match slot {
            Slot::Pairwise => PAIRWISE_KEY_SLOT,
            Slot::Group(index) => index.number(),
        };
        let table = 2 * u32::from(ObjMem::read_shm16(KEY_TABLE_POINTER));
        let entry = table + 16 * u32::from(number);
        let key_index_off = ShmOffset::try_from(Self::KEY_INDEX + 2 * u32::from(number))?;
        let mut offsets = [ShmOffset(0); 8];
        for (dst, offset) in offsets.iter_mut().zip((entry..).step_by(2)) {
            *dst = ShmOffset::try_from(offset)?;
        }
        for (offset, word) in offsets.into_iter().zip(key.as_chunks().0) {
            ObjMem::write_shm16(offset, u16::from_le_bytes(*word));
        }
        let index = u16::from(number) << 4 | u16::from(CIPHER_AES);
        ObjMem::write_shm16(key_index_off, index);
        if slot == Slot::Pairwise {
            self.set_key_peer(peer, true);
        }
        Ok(())
    }

    /// Stops using a key for received frames.
    ///
    /// The key itself stays in the hardware until there is a new one. Frames in the queue may
    /// still need it: with zeros in its place, they would go out as good as unencrypted.
    pub fn remove_key(&mut self, slot: Slot, peer: MacAddr) {
        match slot {
            Slot::Pairwise => self.set_key_peer(peer, false),
            // We never send with it. Without a cipher, nothing gets decrypted.
            Slot::Group(index) => {
                self.write_shm16_checked(Self::KEY_INDEX + 2 * u32::from(index.number()), 0);
            }
        }
    }

    fn set_key_peer(&mut self, peer: MacAddr, is_valid: bool) {
        /// Valid, and matches as transmitter.
        const ATTRIBUTES: u16 = 0x8004;
        const PEER: AmtSlot = AmtSlot(0);
        ObjMem::write_address(PEER, peer, if is_valid { ATTRIBUTES } else { 0 });
    }

    pub fn write_shm16_checked(&self, byte_off: u32, val: u16) {
        if let Ok(o) = ShmOffset::try_from(byte_off) {
            ObjMem::write_shm16(o, val);
        }
    }

    /// Tells the MAC which access point we belong to (`0x001A_B458`).
    pub fn set_access_point(&mut self, bssid: Option<MacAddr>) {
        /// Valid, and we are associated.
        const ATTRIBUTES: u16 = 0x800E;
        /// The microcode's own flags for the slot. Stock sets this one for an access point.
        const SLOT_FLAGS: ShmOffset = ShmOffset(2 * (0x334 + AmtSlot::ACCESS_POINT.0));
        const IS_ACCESS_POINT: u16 = 1 << 2;
        let (address, attributes) = match bssid {
            Some(bssid) => (bssid, ATTRIBUTES),
            None => ([0; 6], 0),
        };
        if bssid.is_some() {
            let flags = ObjMem::read_shm16(SLOT_FLAGS);
            ObjMem::write_shm16(SLOT_FLAGS, flags | IS_ACCESS_POINT);
        }
        ObjMem::write_address(AmtSlot::ACCESS_POINT, address, attributes);
    }
}

fn read_tpl_offset() -> u32 {
    // Template RAM base from ChipCommon PMU chipctl reg 4 bits[25:16] << 8
    // (ccrev 51 takes `FUN_0001_3210` in Ghidra `0x0021_F0E4`, mask 0x03FF_0000).
    CHIPCOMMON
        .reg(chipcommon::CHIPCTL_ADDR)
        .set(chipcommon::PMU_CHIPCTL_TPL_REG);
    let chipctl4 = LocalRegisterCopy::<u32, chipcommon::ChipCtlTpl::Register>::new(
        CHIPCOMMON.reg(chipcommon::CHIPCTL_DATA).get(),
    );
    chipctl4.read(chipcommon::ChipCtlTpl::TPL_BASE) << 8
}

/// Brings up the D11 MAC core, loads staged `ucode`/`templateram`, starts PSM, applies
/// initvals, and configures FIFOs. Does not run selftest SHM/AMT/poison passes or publish
/// a telemetry report.
///
/// # Safety
/// Must be called only once.
pub unsafe fn bring_up() -> Result<Option<D11Core<Suspended>>, D11Error> {
    let core_rst = unsafe { reset_d11(d11::IOCTL_PHYCLOCKEN | d11::IOCTL_GMODE) }?;
    let core_clk = core_rst.enable_clocks()?;
    let tpl_offset = read_tpl_offset();
    let img = match take_staged_image(tpl_offset) {
        Ok(img) => img,
        Err(D11Error::NoStage) => return Ok(None),
        Err(e) => return Err(e),
    };
    let w0_wrote = img.ucode[0].get();
    let (loaded, w0_read, mismatches, _) = core_clk.load_ucode_and_verify(&img, tpl_offset);
    if mismatches != 0 || w0_read != w0_wrote {
        return Err(D11Error::UcodeMismatch);
    }
    let (mut suspended, _, _) = loaded.start_psm(&img.initvals)?;
    suspended.configure_fifos()?;
    Ok(Some(suspended))
}

fn publish_report(rep: &D11Report) {
    unsafe { report::publish(D11_REPORT_ADDR, rep, D11_REPORT_MAGIC) };
}

fn fail_report(rep: &mut D11Report, state: u32, err: D11Error) -> D11Error {
    rep.state = U32::new(state);
    rep.err_code = U32::new(err as u32);
    publish_report(rep);
    err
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

    let core_rst = unsafe { reset_d11(d11::IOCTL_PHYCLOCKEN | d11::IOCTL_GMODE) }
        .map_err(|e| fail_report(&mut rep, 0xE001, e))?;
    let mut core_clk = core_rst
        .enable_clocks()
        .map_err(|e| fail_report(&mut rep, 0xE002, e))?;

    rep.clk_ctl_st = U32::new(D11.reg(d11::CLK_CTL_ST).get());
    rep.machwcap = U32::new(D11.reg(d11::MACHWCAP).get());
    rep.phyversion = U32::new(D11.reg(d11::PHYVERSION).get() as u32);
    rep.phydebug = U32::new(D11.reg(d11::PHYDEBUG).get());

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
        ObjMem::write_amt(slot0, mac_lo, mac_hi_attr);
        let (rb_lo, rb_hi) = ObjMem::read_amt(slot0);
        ObjMem::write_amt(slot0, 0, 0);
        rep.amt_rb_mac_lo = U32::new(rb_lo);
        rep.amt_rb_mac_hi_attr = U32::new(rb_hi);
        rep.amt_test_ok = U32::new(u32::from(rb_lo == mac_lo && rb_hi == mac_hi_attr));
    }

    let tpl_offset = read_tpl_offset();
    rep.tpl_offset = U32::new(tpl_offset);

    let img = match take_staged_image(tpl_offset) {
        Ok(i) => i,
        Err(D11Error::NoStage) => {
            let _ = fail_report(&mut rep, 1, D11Error::NoStage);
            return Ok(None);
        }
        Err(e) => return Err(fail_report(&mut rep, 0xE004, e)),
    };

    let poison_ok = core_clk.poison_and_verify_ucode(img.ucode.len());
    rep.poison_ok = U32::new(u32::from(poison_ok));
    if !poison_ok {
        return Err(fail_report(&mut rep, 0xE007, D11Error::PoisonFailed));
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
        return Err(fail_report(&mut rep, 0xE008, D11Error::UcodeMismatch));
    }

    let (mut suspended, dbgst_pre, applied) = loaded
        .start_psm(&img.initvals)
        .map_err(|e| fail_report(&mut rep, 0xE005, e))?;

    // Stock does this right after the init table, before anything can use a FIFO.
    suspended
        .configure_fifos()
        .map_err(|e| fail_report(&mut rep, 0xE009, e))?;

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
    publish_report(&rep);
    Ok(Some(suspended))
}
