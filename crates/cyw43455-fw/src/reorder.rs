//! Keeps received frames until the ones before them have arrived.

use crate::aggregation::{Place, Reorder, SEQUENCES, WINDOW};
use crate::keys::Seal;
use crate::station::Millis;

/// How many frames can wait at the same time.
const FRAMES: usize = u64::BITS as usize;

/// Memory for the frames that wait, each up to `LEN` bytes long.
pub type Frames<const LEN: usize> = [[u8; LEN]; FRAMES];

/// How many QoS streams an access point uses. The other numbers are for reserved bandwidth.
const STREAMS: usize = 8;

#[derive(Clone, Copy)]
struct Kept {
    len: usize,
    seal: Seal,
}

struct Pool<const LEN: usize> {
    frames: &'static mut Frames<LEN>,
    kept: [Kept; FRAMES],
    /// One bit per free frame.
    free: u64,
}

impl<const LEN: usize> Pool<LEN> {
    /// Keeps a frame. Returns where, or `None` if there is no room.
    fn put(&mut self, frame: &[u8], seal: Seal) -> Option<u8> {
        if self.free == 0 {
            return None;
        }
        let at = self.free.trailing_zeros() as u8;
        let len = frame.len();
        self.frames[usize::from(at)][..len].copy_from_slice(frame);
        self.kept[usize::from(at)] = Kept { len, seal };
        self.free &= !(1 << at);
        Some(at)
    }

    /// Passes a frame on and makes room.
    fn pass(&mut self, at: u8, pass: impl FnOnce(&mut [u8], Seal)) {
        let Kept { len, seal } = self.kept[usize::from(at)];
        pass(&mut self.frames[usize::from(at)][..len], seal);
        self.free |= 1 << at;
    }
}

/// An agreement that the access point may send aggregates in a QoS stream.
struct Session {
    /// The request it came from: its token and first sequence number.
    request: (u8, u16),
    /// How many frames may be on the way.
    agreed: u16,
    window: Reorder,
    /// Where in the pool the frame of each slot is.
    places: [u8; WINDOW as usize],
    /// Since when a frame has been missing.
    since: Millis,
}

impl Session {
    /// Passes on what is in order now.
    fn release<const LEN: usize>(
        &mut self,
        pool: &mut Pool<LEN>,
        now: Millis,
        mut pass: impl FnMut(&mut [u8], Seal),
    ) {
        while let Some(slot) = self.window.release() {
            pool.pass(self.places[slot], &mut pass);
            self.since = now;
        }
    }

    /// Stops waiting for frames before `start`.
    fn give_up_before<const LEN: usize>(
        &mut self,
        start: u16,
        pool: &mut Pool<LEN>,
        now: Millis,
        mut pass: impl FnMut(&mut [u8], Seal),
    ) {
        while let Some(slot) = self.window.give_up_before(start) {
            pool.pass(self.places[slot], &mut pass);
        }
        self.release(pool, now, pass);
    }

    fn receive<const LEN: usize>(
        &mut self,
        sequence: u16,
        frame: &mut [u8],
        seal: Seal,
        pool: &mut Pool<LEN>,
        now: Millis,
        mut pass: impl FnMut(&mut [u8], Seal),
    ) {
        if let Some(start) = self.window.start_for(sequence) {
            self.give_up_before(start, pool, now, &mut pass);
        }
        if !self.window.is_waiting() {
            self.since = now;
        }
        let place = match self.window.must_wait(sequence) {
            true => pool.put(frame, seal),
            false => None,
        };
        if place.is_none() && self.window.must_wait(sequence) {
            // Without room, it is better to lose what is missing than this one.
            self.give_up_before(sequence, pool, now, &mut pass);
        }
        match (self.window.place(sequence), place) {
            (Place::Now, _) => pass(frame, seal),
            (Place::Slot(slot), Some(place)) => self.places[slot] = place,
            // A frame that must wait has a place, see above.
            (Place::Slot(_), None) | (Place::Repeated, _) => {}
        }
        self.release(pool, now, pass);
    }

    /// Drops the frames that wait.
    fn forget<const LEN: usize>(&mut self, pool: &mut Pool<LEN>, now: Millis) {
        while let Some(first) = self.window.first_kept() {
            self.give_up_before(first, pool, now, |_, _| {});
        }
    }
}

/// The agreements with an access point about aggregates it sends. They share the memory for
/// frames that wait.
pub struct Sessions<const LEN: usize> {
    pool: Pool<LEN>,
    streams: [Option<Session>; STREAMS],
}

impl<const LEN: usize> Sessions<LEN> {
    pub fn new(frames: &'static mut Frames<LEN>) -> Self {
        Self {
            pool: Pool {
                frames,
                kept: [Kept {
                    len: 0,
                    seal: Seal::Broken,
                }; FRAMES],
                free: u64::MAX,
            },
            streams: [const { None }; STREAMS],
        }
    }

    /// Ends all sessions and drops their frames.
    pub fn clear(&mut self) {
        self.streams = [const { None }; STREAMS];
        self.pool.free = u64::MAX;
    }

    /// Agrees to a request. Returns how many frames may be on the way, or `None` for a stream we
    /// do not support.
    pub fn start(
        &mut self,
        stream: u8,
        token: u8,
        start: u16,
        window: u16,
        now: Millis,
    ) -> Option<u16> {
        let session = self.streams.get_mut(usize::from(stream))?;
        // If our answer got lost, the access point asks again.
        if let Some(session) = session
            && session.request == (token, start)
        {
            return Some(session.agreed);
        }
        if let Some(mut old) = session.take() {
            old.forget(&mut self.pool, now);
        }
        let window = window.min(WINDOW);
        *session = Some(Session {
            request: (token, start),
            agreed: window,
            window: Reorder::new(start, window),
            places: [0; WINDOW as usize],
            since: now,
        });
        Some(window)
    }

    /// Ends a session and drops its frames. Returns the sequence number of the last frame it
    /// passed on or gave up.
    pub fn end(&mut self, stream: u8, now: Millis) -> Option<u16> {
        let mut session = self.streams.get_mut(usize::from(stream))?.take()?;
        session.forget(&mut self.pool, now);
        Some(session.window.next().wrapping_sub(1) % SEQUENCES)
    }

    /// Takes a frame, and passes on what is in order then. Returns whether the stream has a
    /// session. If not, nothing happens.
    pub fn receive(
        &mut self,
        stream: u8,
        sequence: u16,
        frame: &mut [u8],
        seal: Seal,
        now: Millis,
        pass: impl FnMut(&mut [u8], Seal),
    ) -> bool {
        let Some(Some(session)) = self.streams.get_mut(usize::from(stream)) else {
            return false;
        };
        session.receive(sequence, frame, seal, &mut self.pool, now, pass);
        true
    }

    /// Stops waiting for frames before `start` in a stream.
    pub fn skip(&mut self, stream: u8, start: u16, now: Millis, pass: impl FnMut(&mut [u8], Seal)) {
        if let Some(Some(session)) = self.streams.get_mut(usize::from(stream)) {
            session.give_up_before(start, &mut self.pool, now, pass);
        }
    }

    /// Whether frames wait for others.
    pub const fn is_waiting(&self) -> bool {
        self.pool.free != u64::MAX
    }

    /// Drops all frames that wait. The sessions go on.
    pub fn forget(&mut self, now: Millis) {
        for session in self.streams.iter_mut().flatten() {
            session.forget(&mut self.pool, now);
        }
    }

    /// Gives up on frames that take too long.
    pub fn poll(&mut self, now: Millis, mut pass: impl FnMut(&mut [u8], Seal)) {
        const PATIENCE_MS: Millis = 60;
        for session in self.streams.iter_mut().flatten() {
            if session.window.is_waiting()
                && now.wrapping_sub(session.since) >= PATIENCE_MS
                && let Some(first) = session.window.first_kept()
            {
                session.give_up_before(first, &mut self.pool, now, &mut pass);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::boxed::Box;
    use std::vec::Vec;

    const AGREED: u16 = 32;

    fn sessions() -> Sessions<2> {
        Sessions::new(Box::leak(Box::new([[0; 2]; FRAMES])))
    }

    /// Lets a frame arrive that contains its stream and number. Returns what gets passed on.
    fn receive(sessions: &mut Sessions<2>, stream: u8, number: u8) -> Vec<[u8; 2]> {
        let mut out = Vec::new();
        let mut frame = [stream, number];
        let sequence = u16::from(number);
        assert!(
            sessions.receive(stream, sequence, &mut frame, Seal::Opened, 0, |frame, _| {
                out.push([frame[0], frame[1]]);
            })
        );
        out
    }

    #[test]
    fn streams_do_not_disturb_each_other() {
        let mut sessions = sessions();
        for stream in [0, 7] {
            assert_eq!(sessions.start(stream, 1, 0, AGREED, 0), Some(AGREED));
        }
        assert_eq!(sessions.start(8, 1, 0, AGREED, 0), None);
        assert_eq!(sessions.start(1, 1, 0, WINDOW + 1, 0), Some(WINDOW));
        assert!(receive(&mut sessions, 0, 1).is_empty());
        assert!(receive(&mut sessions, 7, 1).is_empty());
        assert_eq!(receive(&mut sessions, 7, 0), [[7, 0], [7, 1]]);
        // Asked again after our answer got lost: nothing changes.
        assert_eq!(sessions.start(0, 1, 0, 64, 0), Some(AGREED));
        assert_eq!(receive(&mut sessions, 0, 0), [[0, 0], [0, 1]]);
        assert_eq!(sessions.end(0, 0), Some(1));
        assert_eq!(sessions.end(0, 0), None);
        assert!(!sessions.is_waiting());
    }

    #[test]
    fn loses_only_missing_frames_when_full() {
        let mut sessions = sessions();
        for stream in 0..STREAMS as u8 {
            sessions.start(stream, 1, 0, AGREED, 0);
            for number in 1..=8 {
                assert!(receive(&mut sessions, stream, number).is_empty());
            }
        }
        assert_eq!(sessions.pool.free, 0);
        // A repeated frame needs no room.
        assert!(receive(&mut sessions, 3, 5).is_empty());
        assert_eq!(receive(&mut sessions, 3, 0).len(), 9);
        assert!(receive(&mut sessions, 4, 9).is_empty());
        for number in 10..=16 {
            receive(&mut sessions, 4, number);
        }
        // No room any more, so number 0 is given up.
        assert_eq!(receive(&mut sessions, 5, 9).len(), 9);
        sessions.forget(0);
        assert!(!sessions.is_waiting());
    }
}
