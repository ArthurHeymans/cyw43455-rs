//! Bounds- and alignment-checked register window (mirroring `xradio-open-firmware`).
//!
//! Safe `write32` is reserved for control registers that cannot redirect DMA, alter
//! memory access, or trigger bus masters. DMA ring base addresses, lengths, and
//! trigger (`PTR`/`CONTROL`) writes must go through `unsafe fn write_dma32`.

use core::arch::asm;

/// Data memory barrier without `nomem`, so the compiler cannot reorder normal
/// descriptor/buffer writes past a DMA trigger or buffer reads before `STATUS0`.
#[inline]
pub fn dmb() {
    unsafe { asm!("dmb sy", options(nostack, preserves_flags)) };
}

/// A range of device registers accessed by absolute address.
#[derive(Clone, Copy)]
pub struct RegisterWindow {
    start: usize,
    end: usize,
}

impl RegisterWindow {
    /// # Safety
    /// `start..start + len` must be a permanently mapped MMIO range mapped as Device.
    pub const unsafe fn new(start: usize, len: usize) -> Self {
        Self {
            start,
            end: start + len,
        }
    }

    fn checked<T>(&self, address: usize) -> *mut T {
        let width = size_of::<T>();
        if address < self.start || address > self.end - width || !address.is_multiple_of(width) {
            crate::halt_always!(0xE001);
        }
        address as *mut T
    }

    #[inline]
    pub fn read16(&self, address: usize) -> u16 {
        unsafe { self.checked::<u16>(address).read_volatile() }
    }

    /// Writes a non-DMA 16-bit control/data register.
    #[inline]
    pub fn write16(&self, address: usize, value: u16) {
        unsafe { self.checked::<u16>(address).write_volatile(value) }
    }

    #[inline]
    pub fn read32(&self, address: usize) -> u32 {
        unsafe { self.checked::<u32>(address).read_volatile() }
    }

    /// Writes a non-DMA control/status register.
    #[inline]
    pub fn write32(&self, address: usize, value: u32) {
        unsafe { self.checked::<u32>(address).write_volatile(value) }
    }

    /// Writes a DMA address, length, control, or doorbell (`PTR`) register.
    ///
    /// # Safety
    /// Caller must ensure any descriptor ring and packet buffers referenced by the
    /// hardware are valid, properly aligned, and published with `dmb()`.
    #[inline]
    pub unsafe fn write_dma32(&self, address: usize, value: u32) {
        unsafe { self.checked::<u32>(address).write_volatile(value) }
    }
}

pub static CHIPCOMMON: RegisterWindow = unsafe { RegisterWindow::new(0x1800_0000, 0x1000) };
pub static SDIODEV: RegisterWindow = unsafe { RegisterWindow::new(0x1800_4000, 0x1000) };
pub static EROM: RegisterWindow = unsafe { RegisterWindow::new(0x1810_A000, 0x1000) };
