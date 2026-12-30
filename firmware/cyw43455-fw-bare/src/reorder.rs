//! Keeps received frames until the ones before them have arrived.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};
use cyw43455_fw::aggregation::{Place, Reorder, WINDOW, distance};
use cyw43455_fw::keys::Seal;
use cyw43455_fw::station::Millis;

/// The longest data frame, with headers and check value.
const FRAME_LEN: usize = 1600;

#[derive(Clone, Copy)]
struct Kept {
    len: usize,
    seal: Seal,
}

type Frames = [[u8; FRAME_LEN]; WINDOW as usize];

struct Memory(UnsafeCell<Frames>);
// `Pool` hands out the frames, and there is only one.
unsafe impl Sync for Memory {}

#[unsafe(link_section = ".buffers")]
static MEMORY: Memory = Memory(UnsafeCell::new([[0; FRAME_LEN]; WINDOW as usize]));

/// Room for the frames of one session.
pub struct Pool(&'static mut Frames);

impl Pool {
    /// `None` if it was taken before.
    pub fn take() -> Option<Self> {
        static TAKEN: AtomicBool = AtomicBool::new(false);
        // One core, and nothing here runs from an interrupt.
        if TAKEN.load(Ordering::Relaxed) {
            return None;
        }
        TAKEN.store(true, Ordering::Relaxed);
        Some(Self(unsafe { &mut *MEMORY.0.get() }))
    }
}

/// An agreement that the access point may send aggregates in a QoS stream.
pub struct Session {
    pub stream: u8,
    window: Reorder,
    kept: [Kept; WINDOW as usize],
    /// Since when a frame has been missing.
    since: Millis,
}

impl Session {
    pub fn new(stream: u8, start: u16) -> Self {
        Self {
            stream,
            window: Reorder::new(start),
            kept: [Kept {
                len: 0,
                seal: Seal::Broken,
            }; WINDOW as usize],
            since: 0,
        }
    }

    /// Passes on what is in order now.
    fn release(&mut self, pool: &mut Pool, now: Millis, mut pass: impl FnMut(&mut [u8], Seal)) {
        while let Some(slot) = self.window.release() {
            let Kept { len, seal } = self.kept[slot];
            pass(&mut pool.0[slot][..len], seal);
            self.since = now;
        }
    }

    /// Stops waiting for frames before `start`.
    pub fn give_up_before(
        &mut self,
        start: u16,
        pool: &mut Pool,
        now: Millis,
        mut pass: impl FnMut(&mut [u8], Seal),
    ) {
        while let Some(slot) = self.window.give_up_before(start) {
            let Kept { len, seal } = self.kept[slot];
            pass(&mut pool.0[slot][..len], seal);
        }
        self.release(pool, now, pass);
    }

    /// Takes a frame, and passes on what is in order then.
    pub fn receive(
        &mut self,
        sequence: u16,
        frame: &mut [u8],
        seal: Seal,
        pool: &mut Pool,
        now: Millis,
        mut pass: impl FnMut(&mut [u8], Seal),
    ) {
        let is_beyond = matches!(distance(self.window.next(), sequence), WINDOW..0x800);
        if is_beyond {
            self.give_up_before(Reorder::start_for(sequence), pool, now, &mut pass);
        }
        if !self.window.is_waiting() {
            self.since = now;
        }
        match self.window.place(sequence) {
            Place::Now => pass(frame, seal),
            Place::Slot(slot) => {
                let len = frame.len().min(FRAME_LEN);
                pool.0[slot][..len].copy_from_slice(&frame[..len]);
                self.kept[slot] = Kept { len, seal };
            }
            Place::Repeated => {}
        }
        self.release(pool, now, pass);
    }

    /// Gives up on a frame that takes too long.
    pub fn poll(&mut self, pool: &mut Pool, now: Millis, pass: impl FnMut(&mut [u8], Seal)) {
        const PATIENCE_MS: Millis = 60;
        if now.wrapping_sub(self.since) < PATIENCE_MS {
            return;
        }
        if let Some(first) = self.window.first_kept() {
            self.give_up_before(first, pool, now, pass);
        }
    }
}
