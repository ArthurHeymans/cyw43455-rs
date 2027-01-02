//! Reports the SDIO loader polls for in the telemetry page.

use crate::mmio::{shared_publish, shared_write};

/// Writes `report`, then the magic in its first 8 bytes, so the loader never reads half a report.
///
/// # Safety
/// `address` must be the reserved telemetry slot for `T`, and `T` must start with its magic.
pub unsafe fn publish<T: Copy>(address: u32, report: &T, magic: [u8; 8]) {
    let slot = address as *mut T;
    unsafe {
        shared_publish(slot.cast(), [0u8; 8]);
        shared_write(slot, *report);
        shared_publish(slot.cast(), magic);
    }
}
