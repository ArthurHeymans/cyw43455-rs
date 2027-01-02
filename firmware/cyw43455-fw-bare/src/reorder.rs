//! The memory for frames that arrive out of order.

use crate::OnceFlag;
use crate::dma64::FRAME_DATA_LEN;
use core::cell::UnsafeCell;
use cyw43455_fw::reorder::Frames;

/// For any frame we can receive.
pub type Sessions = cyw43455_fw::reorder::Sessions<FRAME_DATA_LEN>;

struct Memory(UnsafeCell<Frames<FRAME_DATA_LEN>>);
// `take_sessions` hands it out only once.
unsafe impl Sync for Memory {}

#[unsafe(link_section = ".buffers")]
static MEMORY: Memory = Memory(UnsafeCell::new([[0; FRAME_DATA_LEN]; _]));

/// `None` if they were taken before.
pub fn take_sessions() -> Option<Sessions> {
    static TAKEN: OnceFlag = OnceFlag::new();
    if !TAKEN.claim() {
        return None;
    }
    Some(Sessions::new(unsafe { &mut *MEMORY.0.get() }))
}
