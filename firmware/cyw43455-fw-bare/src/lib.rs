//! Bare-metal firmware for the CYW43455, shared by the `cyw43455-fw-bare` firmware that
//! `brcmfmac` loads and the `selftest` program that `tools/dump_rom/cyw_load.c` loads.

#![no_std]

pub mod boot;
pub mod console;
pub mod copy;
pub mod d11;
pub mod d11_queue;
pub mod dma64;
pub mod erom;
pub mod exception;
pub mod halt;
pub mod host;
pub mod mac;
pub mod mmio;
pub mod mpu;
pub mod phy;
pub mod phy_setup;
pub mod phy_setup_5g;
pub mod phy_setup_width;
pub mod phy_tables;
pub mod pmu;
pub mod predistortion;
pub mod radio;
pub mod reorder;
pub mod report;
pub mod sdio;
pub mod tx_check;

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};

/// Single-core, non-IRQ claim flag kept in `.bss`.
///
/// Uses plain relaxed load/store to avoid `ldrexb`/`strexb` exclusives on Shareable TCM RAM.
/// Never place an `OnceFlag` in unzeroed `.buffers` / `.late_buffers`.
pub struct OnceFlag(AtomicBool);

impl OnceFlag {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    pub fn claim(&self) -> bool {
        if self.0.load(Ordering::Relaxed) {
            return false;
        }
        self.0.store(true, Ordering::Relaxed);
        true
    }
}

impl Default for OnceFlag {
    fn default() -> Self {
        Self::new()
    }
}

/// Static `.bss` storage that hands out `&'static mut T` at most once.
pub struct TakeOnce<T> {
    taken: OnceFlag,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: single-core firmware with no IRQ access; `OnceFlag` ensures at most one `&mut T`.
unsafe impl<T> Sync for TakeOnce<T> {}

impl<T> TakeOnce<T> {
    pub const fn new() -> Self {
        Self {
            taken: OnceFlag::new(),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Initializes the slot and returns its mutable reference, or `None` if already taken.
    #[expect(
        clippy::mut_from_ref,
        reason = "OnceFlag guarantees the interior UnsafeCell is handed out at most once"
    )]
    pub fn take_with(&'static self, value: T) -> Option<&'static mut T> {
        if !self.taken.claim() {
            return None;
        }
        Some(unsafe { &mut *self.value.get() }.write(value))
    }

    /// Zero-initializes a `Copy` slot and returns its mutable reference, or `None` if already taken.
    #[expect(
        clippy::mut_from_ref,
        reason = "OnceFlag guarantees the interior UnsafeCell is handed out at most once"
    )]
    pub fn take_zeroed(&'static self) -> Option<&'static mut T>
    where
        T: zerocopy::FromZeros,
    {
        if !self.taken.claim() {
            return None;
        }
        let slot = self.value.get();
        // SAFETY: claimed once above; `T: FromZeros` guarantees all-zero bytes are valid.
        unsafe {
            core::ptr::write_bytes(slot, 0, 1);
            Some((*slot).assume_init_mut())
        }
    }
}

impl<T> Default for TakeOnce<T> {
    fn default() -> Self {
        Self::new()
    }
}
