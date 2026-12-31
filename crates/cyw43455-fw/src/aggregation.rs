//! Block acknowledgement: bookkeeping for frames that arrive or get acknowledged out of order.

/// Sequence numbers have 12 bits.
pub const SEQUENCES: u16 = 1 << 12;

/// How far `b` is ahead of `a`. Half of the numbers or more means it is behind.
pub const fn distance(a: u16, b: u16) -> u16 {
    b.wrapping_sub(a) % SEQUENCES
}

/// Most frames that may be on the way without an acknowledgement.
pub const WINDOW: u16 = 64;

/// Where a received frame goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// It is the next one.
    Now,
    /// Keep it in this slot until the ones before it are there.
    Slot(usize),
    /// We had it already.
    Repeated,
}

/// Puts received frames back in order.
#[derive(Clone, Debug)]
pub struct Reorder {
    /// The first frame that is missing.
    next: u16,
    /// How many frames the sender may have on the way.
    window: u16,
    /// One bit per occupied slot. A frame goes to the slot of its sequence number modulo
    /// [`WINDOW`].
    kept: u64,
}

const fn slot(sequence: u16) -> usize {
    (sequence % WINDOW) as usize
}

impl Reorder {
    /// `window` is what we agreed to, at most [`WINDOW`].
    pub fn new(start: u16, window: u16) -> Self {
        Self {
            next: start % SEQUENCES,
            window: window.clamp(1, WINDOW),
            kept: 0,
        }
    }

    /// The first frame that is missing.
    pub const fn next(&self) -> u16 {
        self.next
    }

    pub const fn is_waiting(&self) -> bool {
        self.kept != 0
    }

    /// The next frame to pass on from its slot. Call until `None` after each change.
    pub fn release(&mut self) -> Option<usize> {
        let slot = slot(self.next);
        if self.kept & 1 << slot == 0 {
            return None;
        }
        self.kept &= !(1 << slot);
        self.next = (self.next + 1) % SEQUENCES;
        Some(slot)
    }

    /// Stops waiting for frames before `start`. Returns the kept ones among them, in order, one
    /// per call.
    pub fn give_up_before(&mut self, start: u16) -> Option<usize> {
        while matches!(distance(self.next, start), 1..0x800) {
            if let Some(slot) = self.release() {
                return Some(slot);
            }
            self.next = (self.next + 1) % SEQUENCES;
        }
        None
    }

    /// The first frame we have, if we wait for one before it.
    pub fn first_kept(&self) -> Option<u16> {
        (0..WINDOW)
            .map(|ahead| (self.next + ahead) % SEQUENCES)
            .find(|&sequence| self.kept & 1 << slot(sequence) != 0)
    }

    /// Where the window must start before `sequence` has a place, if it has to move for that: the
    /// sender has given up what is before.
    pub fn start_for(&self, sequence: u16) -> Option<u16> {
        let ahead = distance(self.next, sequence);
        (self.window..0x800)
            .contains(&ahead)
            .then(|| distance(self.window - 1, sequence))
    }

    /// Whether a frame is new, but not the next one. First make room as for [`Self::place`].
    pub const fn must_wait(&self, sequence: u16) -> bool {
        let ahead = distance(self.next, sequence);
        ahead > 0 && ahead < self.window && self.kept & 1 << slot(sequence) == 0
    }

    /// Decides about a frame. First make room with [`Self::give_up_before`] and
    /// [`Self::start_for`].
    pub fn place(&mut self, sequence: u16) -> Place {
        if sequence == self.next {
            self.next = (self.next + 1) % SEQUENCES;
            Place::Now
        } else if self.must_wait(sequence) {
            self.kept |= 1 << slot(sequence);
            Place::Slot(slot(sequence))
        } else {
            Place::Repeated
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// What comes out when frames with these numbers arrive.
    fn pass(window: &mut Reorder, slots: &mut [u16; 64], arriving: &[u16]) -> Vec<u16> {
        let mut out = Vec::new();
        for &sequence in arriving {
            if let Some(start) = window.start_for(sequence) {
                while let Some(slot) = window.give_up_before(start) {
                    out.push(slots[slot]);
                }
            }
            match window.place(sequence) {
                Place::Now => out.push(sequence),
                Place::Slot(slot) => slots[slot] = sequence,
                Place::Repeated => {}
            }
            while let Some(slot) = window.release() {
                out.push(slots[slot]);
            }
        }
        out
    }

    #[test]
    fn restores_the_order() {
        // Across the end of the numbers, with a repetition.
        const AGREED: u16 = 32;
        let mut slots = [0; 64];
        let mut window = Reorder::new(4094, AGREED);
        assert_eq!(
            pass(&mut window, &mut slots, &[4094, 0, 1, 0, 4095, 2, 4095]),
            [4094, 4095, 0, 1, 2]
        );
        assert!(!window.is_waiting());

        // 3 never comes. The first frame past the agreed window pushes it out.
        assert_eq!(pass(&mut window, &mut slots, &[4, 5]), []);
        assert_eq!(window.first_kept(), Some(4));
        assert_eq!(pass(&mut window, &mut slots, &[2 + AGREED]), []);
        assert_eq!(pass(&mut window, &mut slots, &[3 + AGREED]), [4, 5]);
        assert_eq!(pass(&mut window, &mut slots, &[3]), []);
    }
}
