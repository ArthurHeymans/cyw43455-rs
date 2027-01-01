//! Halts the CPU while there is nothing to do, so that its clock can stop.
//!
//! There are no interrupt handlers. The CPU does not take interrupts, but a pending one ends
//! `wfi`, and then the main loop looks for work as always.

use crate::boot::read_pmccntr;
use crate::d11::{CYCLES_PER_US, delay_us};
use crate::mmio::{ARMCR4, ARMCR4_WRAP, CHIPCOMMON};
use core::arch::asm;
use cyw43455_regs::{armcr4, armcr4_wrap, chipcommon};
use tock_registers::{Read, Write};

/// The slow clock, about 34 kHz. It differs from chip to chip.
fn slow_ticks() -> u32 {
    let timer = CHIPCOMMON.reg(chipcommon::PMU_TIMER);
    // It may change while we read it.
    loop {
        let ticks = timer.get();
        if ticks == timer.get() {
            return ticks;
        }
    }
}

pub struct Halt {
    slow_ticks_per_s: u32,
    /// Whether the last round had nothing to do, and what came since is still pending.
    ready: bool,
}

impl Halt {
    /// Lets the host and the radio end a halt.
    pub fn start() -> Self {
        const D11_CORE: u32 = 1 << 1;
        const SDIO_CORE: u32 = 1 << 4;
        /// From stock. Without these, the clock runs on.
        const STOP_CLOCK: u32 = 0b110;
        const CALIBRATION_MS: u32 = 10;

        ARMCR4_WRAP
            .reg(armcr4_wrap::INTERRUPT_LINES)
            .modify(armcr4_wrap::InterruptLines::D11::Microcode);
        ARMCR4.reg(armcr4::INTERRUPT_MASK).set(D11_CORE | SDIO_CORE);
        let control = ARMCR4.reg(armcr4::CORECONTROL);
        control.set(control.get() | STOP_CLOCK);

        let before = slow_ticks();
        delay_us(CALIBRATION_MS * 1000);
        let ticks = slow_ticks().wrapping_sub(before);
        Self {
            slow_ticks_per_s: (ticks * (1000 / CALIBRATION_MS)).max(1),
            ready: false,
        }
    }

    /// Halts the CPU until an interrupt, if it `is_quiet`: if there is nothing to do until the host
    /// or the radio reports something. Call this once per round of the main loop. Returns for how
    /// many microseconds the cycle counter stood still. The slow clock wraps after 35 hours, and time
    /// beyond that is lost.
    ///
    /// `acknowledge` clears the pending interrupts. That is one round before the halt, so that
    /// the next round handles what they were for, and what comes later ends the halt.
    pub fn poll(&mut self, is_quiet: bool, acknowledge: impl FnOnce()) -> u64 {
        if !is_quiet || !self.ready {
            if is_quiet {
                acknowledge();
            }
            self.ready = is_quiet;
            return 0;
        }
        self.ready = false;
        let (ticks, cycles) = (slow_ticks(), read_pmccntr());
        // SAFETY: this only waits.
        unsafe { asm!("dsb", "wfi", options(nostack, preserves_flags)) };
        let ticks = slow_ticks().wrapping_sub(ticks);
        let counted_us = read_pmccntr().wrapping_sub(cycles) / CYCLES_PER_US;
        let passed_us = u64::from(ticks) * 1_000_000 / u64::from(self.slow_ticks_per_s);
        passed_us.saturating_sub(u64::from(counted_us))
    }
}
