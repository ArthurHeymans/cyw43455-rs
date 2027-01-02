//! Barrier-aware MMIO accessors, `tock-registers`-compatible register handles,
//! and shared-RAM helpers (modeled on `fstart/crates/core/src/mmio.rs`).
//!
//! Writes: `dmb sy -> write_volatile -> dmb sy`; reads: `read_volatile -> dmb sy`.
//! DMA-triggering registers (`DmaBarReg` / `MmioDmaRegister`) keep writes `unsafe`.

#![expect(
    clippy::disallowed_methods,
    reason = "the barrier-aware accessors everything else uses"
)]

use core::arch::asm;
use core::marker::PhantomData;
use core::ptr;

use cyw43455_regs::{BarReg, DmaBarReg, MmioPrimitive, W1cBarReg, sdio};
use tock_registers::fields::FieldValue;
use tock_registers::{DataType, Read, Register, RegisterLongName, UIntLike, Write};

/// Full-system data memory barrier (`dmb sy`) without `nomem`, so the compiler
/// cannot reorder normal memory accesses past MMIO or DMA boundaries.
#[inline(always)]
pub fn dmb() {
    #[cfg(target_arch = "arm")]
    // SAFETY: `dmb sy` is a full-system data memory barrier with no side effects.
    unsafe {
        asm!("dmb sy", options(nostack, preserves_flags));
    }

    #[cfg(not(target_arch = "arm"))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// Marker pairing a primitive width `T` with a `tock-registers` bitfield `R`.
pub struct RegData<T: UIntLike, R: RegisterLongName>(PhantomData<(T, R)>);

impl<T: UIntLike, R: RegisterLongName> DataType for RegData<T, R> {
    type Value = T;
    type LongName = R;
}

/// Typed, barrier-aware handle to a single mapped MMIO register.
pub struct MmioRegister<T: UIntLike, R: RegisterLongName = ()> {
    address: usize,
    _reg: PhantomData<(T, R)>,
}

impl<T: UIntLike, R: RegisterLongName> Clone for MmioRegister<T, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: UIntLike, R: RegisterLongName> Copy for MmioRegister<T, R> {}

impl<T: UIntLike, R: RegisterLongName> MmioRegister<T, R> {
    /// # Safety
    /// `address` must be a permanently mapped, naturally aligned MMIO register of width `T`.
    pub const unsafe fn new(address: usize) -> Self {
        Self {
            address,
            _reg: PhantomData,
        }
    }
}

impl<T: UIntLike, R: RegisterLongName> Register for MmioRegister<T, R> {
    type DataType = RegData<T, R>;
}

impl<T: UIntLike, R: RegisterLongName> Read for MmioRegister<T, R> {
    #[inline(always)]
    fn get(self) -> T {
        // SAFETY: constructor guarantees a valid, mapped, aligned MMIO register.
        let val = unsafe { ptr::read_volatile(self.address as *const T) };
        dmb();
        val
    }
}

impl<T: UIntLike, R: RegisterLongName> Write for MmioRegister<T, R> {
    #[inline(always)]
    fn set(self, value: T) {
        dmb();
        // SAFETY: constructor guarantees a valid, mapped, aligned MMIO register.
        unsafe { ptr::write_volatile(self.address as *mut T, value) };
        dmb();
    }
}

/// Typed, barrier-aware handle to a DMA-triggering MMIO register (`ADDRLOW`,
/// `ADDRHIGH`, `CONTROL`, `PTR`). Reads are safe; writes remain `unsafe`.
pub struct MmioDmaRegister<T: UIntLike, R: RegisterLongName = ()> {
    address: usize,
    _reg: PhantomData<(T, R)>,
}

impl<T: UIntLike, R: RegisterLongName> Clone for MmioDmaRegister<T, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: UIntLike, R: RegisterLongName> Copy for MmioDmaRegister<T, R> {}

impl<T: UIntLike, R: RegisterLongName> MmioDmaRegister<T, R> {
    /// # Safety
    /// `address` must be a permanently mapped, naturally aligned MMIO register of width `T`.
    pub const unsafe fn new(address: usize) -> Self {
        Self {
            address,
            _reg: PhantomData,
        }
    }

    /// Writes a raw value to a DMA register.
    ///
    /// # Safety
    /// Caller must ensure any descriptor ring and packet buffers referenced by
    /// hardware are valid, aligned, and initialized.
    #[inline(always)]
    pub unsafe fn set(self, value: T) {
        dmb();
        unsafe { ptr::write_volatile(self.address as *mut T, value) };
        dmb();
    }

    /// Writes a typed `tock-registers` field value to a DMA register.
    ///
    /// # Safety
    /// Caller must ensure any descriptor ring and packet buffers referenced by
    /// hardware are valid, aligned, and initialized.
    #[inline(always)]
    pub unsafe fn write(self, field: FieldValue<T, R>) {
        unsafe { self.set(field.value) };
    }
}

impl<T: UIntLike, R: RegisterLongName> Register for MmioDmaRegister<T, R> {
    type DataType = RegData<T, R>;
}

impl<T: UIntLike, R: RegisterLongName> Read for MmioDmaRegister<T, R> {
    #[inline(always)]
    fn get(self) -> T {
        let val = unsafe { ptr::read_volatile(self.address as *const T) };
        dmb();
        val
    }
}

/// Typed, barrier-aware handle to a write-1-to-clear status register (`INTSTATUS`,
/// `MACINTSTATUS`). Deliberately does not implement `Write`, so `.modify()` cannot
/// compile and accidentally clear host-owned status bits.
pub struct MmioW1cRegister<T: UIntLike, R: RegisterLongName = ()> {
    address: usize,
    _reg: PhantomData<(T, R)>,
}

impl<T: UIntLike, R: RegisterLongName> Clone for MmioW1cRegister<T, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: UIntLike, R: RegisterLongName> Copy for MmioW1cRegister<T, R> {}

impl<T: UIntLike, R: RegisterLongName> MmioW1cRegister<T, R> {
    /// # Safety
    /// `address` must be a permanently mapped, naturally aligned MMIO register of width `T`.
    pub const unsafe fn new(address: usize) -> Self {
        Self {
            address,
            _reg: PhantomData,
        }
    }

    /// Writes `mask` to clear the 1-bits in the status register.
    #[inline(always)]
    pub fn clear(self, mask: T) {
        dmb();
        unsafe { ptr::write_volatile(self.address as *mut T, mask) };
        dmb();
    }

    /// Writes a typed `tock-registers` bitmask to clear the selected status bits.
    #[inline(always)]
    pub fn clear_bits(self, field: FieldValue<T, R>) {
        self.clear(field.value);
    }
}

impl<T: UIntLike, R: RegisterLongName> Register for MmioW1cRegister<T, R> {
    type DataType = RegData<T, R>;
}

impl<T: UIntLike, R: RegisterLongName> Read for MmioW1cRegister<T, R> {
    #[inline(always)]
    fn get(self) -> T {
        let val = unsafe { ptr::read_volatile(self.address as *const T) };
        dmb();
        val
    }
}

/// Bounded MMIO register window `[base, base + size)`.
#[derive(Clone, Copy)]
pub struct MmioWindow {
    base: usize,
    size: u32,
}

impl MmioWindow {
    /// # Safety
    /// `[base, base + size)` must be a permanently mapped Device MMIO range.
    #[must_use]
    pub const unsafe fn new(base: usize, size: u32) -> Self {
        assert!(base != 0, "MMIO window base must be non-null");
        assert!(size != 0, "MMIO window size must be non-zero");
        assert!(
            base.checked_add(size as usize - 1).is_some(),
            "MMIO window overflows address space"
        );
        Self { base, size }
    }

    #[must_use]
    pub const fn base(self) -> usize {
        self.base
    }

    #[must_use]
    pub const fn subwindow(self, offset: u32, size: u32) -> Self {
        assert!(size != 0, "MMIO subwindow size must be non-zero");
        let end = offset
            .checked_add(size)
            .expect("MMIO subwindow offset overflow");
        assert!(end <= self.size, "MMIO subwindow exceeds parent bounds");
        Self {
            base: self.base + offset as usize,
            size,
        }
    }

    #[inline]
    fn register_address(self, offset: u32, width: u32) -> usize {
        let Some(end) = offset.checked_add(width) else {
            crate::halt_always!(0xE001);
        };
        if width == 0 || end > self.size {
            crate::halt_always!(0xE001);
        }
        let addr = self.base + offset as usize;
        if !addr.is_multiple_of(width as usize) {
            crate::halt_always!(0xE001);
        }
        addr
    }

    #[inline]
    #[must_use]
    pub fn reg<T: MmioPrimitive, R: RegisterLongName>(
        self,
        reg: BarReg<T, R>,
    ) -> MmioRegister<T, R> {
        let addr = self.register_address(reg.offset(), T::WIDTH);
        // SAFETY: window bounds and natural alignment verified above.
        unsafe { MmioRegister::new(addr) }
    }

    #[inline]
    #[must_use]
    pub fn dma_reg<T: MmioPrimitive, R: RegisterLongName>(
        self,
        reg: DmaBarReg<T, R>,
    ) -> MmioDmaRegister<T, R> {
        let addr = self.register_address(reg.offset(), T::WIDTH);
        // SAFETY: window bounds and natural alignment verified above.
        unsafe { MmioDmaRegister::new(addr) }
    }

    #[inline]
    #[must_use]
    pub fn w1c_reg<T: MmioPrimitive, R: RegisterLongName>(
        self,
        reg: W1cBarReg<T, R>,
    ) -> MmioW1cRegister<T, R> {
        let addr = self.register_address(reg.offset(), T::WIDTH);
        // SAFETY: window bounds and natural alignment verified above.
        unsafe { MmioW1cRegister::new(addr) }
    }

    #[inline]
    #[must_use]
    pub fn read32(self, offset: u32) -> u32 {
        let addr = self.register_address(offset, 4);
        // SAFETY: window bounds and natural alignment verified above.
        unsafe { MmioRegister::<u32>::new(addr) }.get()
    }

    /// Raw 16-bit write by untyped offset (for validated initval tables).
    ///
    /// # Safety
    /// `offset` must not target a DMA control, address, or doorbell register.
    #[inline]
    pub unsafe fn write16(self, offset: u32, value: u16) {
        let addr = self.register_address(offset, 2);
        // SAFETY: window bounds and alignment verified above; caller upholds DMA contract.
        unsafe { MmioRegister::<u16>::new(addr) }.set(value);
    }

    /// Raw 32-bit write by untyped offset (for validated initval tables).
    ///
    /// # Safety
    /// `offset` must not target a DMA control, address, or doorbell register.
    #[inline]
    pub unsafe fn write32(self, offset: u32, value: u32) {
        let addr = self.register_address(offset, 4);
        // SAFETY: window bounds and alignment verified above; caller upholds DMA contract.
        unsafe { MmioRegister::<u32>::new(addr) }.set(value);
    }
}

/// Volatile read from host- or DMA-shared normal TCM SRAM (no MMIO device fence;
/// callers issue `dmb()` at publish/consume boundaries).
///
/// # Safety
/// `ptr` must be valid for reads, properly aligned, and initialized.
#[inline(always)]
pub unsafe fn shared_read<T: Copy>(ptr: *const T) -> T {
    unsafe { ptr::read_volatile(ptr) }
}

/// Volatile write to host- or DMA-shared normal TCM SRAM (no MMIO device fence;
/// callers issue `dmb()` at publish/consume boundaries).
///
/// # Safety
/// `ptr` must be valid for writes and properly aligned.
#[inline(always)]
pub unsafe fn shared_write<T: Copy>(ptr: *mut T, value: T) {
    unsafe { ptr::write_volatile(ptr, value) };
}

/// Volatile write to host-visible shared RAM bracketed by `dmb()` so earlier
/// payload writes are visible before the published flag/index/state word.
///
/// # Safety
/// `ptr` must be valid for writes and properly aligned.
#[inline(always)]
pub unsafe fn shared_publish<T: Copy>(ptr: *mut T, value: T) {
    dmb();
    unsafe { ptr::write_volatile(ptr, value) };
    dmb();
}

pub static ARMCR4: MmioWindow = unsafe { MmioWindow::new(sdio::ARMCR4_BASE as usize, 0x1000) };
pub static ARMCR4_WRAP: MmioWindow =
    unsafe { MmioWindow::new(sdio::ARMCR4_WRAP_BASE as usize, 0x1000) };
pub static CHIPCOMMON: MmioWindow =
    unsafe { MmioWindow::new(sdio::CHIPCOMMON_BASE as usize, 0x1000) };
pub static SDIODEV: MmioWindow = unsafe { MmioWindow::new(sdio::SDIODEV_BASE as usize, 0x1000) };
pub static EROM: MmioWindow = unsafe { MmioWindow::new(sdio::EROM_BASE as usize, 0x1000) };
