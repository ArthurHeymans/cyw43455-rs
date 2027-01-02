//! When to sleep between beacons, and until when.
//!
//! The access point must know that we sleep, or what it sends us is lost. It then keeps frames
//! for us and says so in its beacons, for which the microcode wakes up by itself. It must also
//! know when we are back, or it goes on to keep them.

use crate::station::{LINK_TIMEOUT_MS, LISTEN_INTERVAL, Millis};
use crate::tx::FrameId;

/// When the access point sends its beacons, from the last one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// In units of 1024 us.
    interval: u16,
    group_period: u8,
    /// The clock of the access point when it sent this beacon.
    sent_us: u64,
    /// When we got it.
    heard: Millis,
}

/// Our time, as far as it matters for beacons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clocks {
    pub now: Millis,
    /// The clock of the MAC.
    pub mac_us: u64,
    /// How far the clock of the access point is ahead of that. Exact, but only the low
    /// [`Self::AHEAD_BITS`] bits.
    pub ahead_us: u32,
}

impl Clocks {
    const AHEAD_BITS: u32 = 23;
}

impl Schedule {
    /// The unit of the microcode for times, in us.
    const TICK_US: u64 = 128;
    const UNIT_US: u64 = 1024;

    /// `group_period` is every how many beacons there are frames for everyone. We wake up for
    /// those. `None` if we would sleep for too long.
    pub fn new(interval: u16, group_period: u8, sent_us: u64, heard: Millis) -> Option<Self> {
        /// So that we may miss one, although our clocks are not exact.
        const LONGEST_US: u64 = LINK_TIMEOUT_MS as u64 * 1000 / 2 - 100_000;
        let sleep_us = u64::from(interval) * u64::from(group_period) * Self::UNIT_US;
        ((1..=LONGEST_US).contains(&sleep_us) && u16::from(group_period) <= LISTEN_INTERVAL)
            .then_some(Self {
                interval,
                group_period,
                sent_us,
                heard,
            })
    }

    /// Fits, because we do not sleep for longer.
    pub const fn interval_ticks(self) -> u16 {
        self.interval * (Self::UNIT_US / Self::TICK_US) as u16
    }

    pub const fn group_period(self) -> u8 {
        self.group_period
    }

    const fn has_same_rhythm(self, other: Self) -> bool {
        self.interval == other.interval && self.group_period == other.group_period
    }

    /// Whether we heard one of the last beacons.
    const fn is_recent(self, now: Millis) -> bool {
        const MISSED: u32 = 3;
        // A unit is about a millisecond.
        now.wrapping_sub(self.heard) <= MISSED * self.interval as u32
    }

    /// The low bits of the time of the next beacon on the clock of the MAC, in ticks. The access
    /// point sends beacons at multiples of the interval on its clock.
    pub const fn next_beacon(self, clocks: Clocks) -> u16 {
        const UNUSED: u32 = u32::BITS - Clocks::AHEAD_BITS;
        // Good to some milliseconds.
        let passed_us = clocks.now.wrapping_sub(self.heard) as u64 * 1000;
        let about = self
            .sent_us
            .wrapping_add(passed_us)
            .wrapping_sub(clocks.mac_us);
        let off = (clocks.ahead_us.wrapping_sub(about as u32) << UNUSED).cast_signed() >> UNUSED;
        let there = clocks
            .mac_us
            .wrapping_add(about)
            .wrapping_add_signed(off as i64);

        let interval = self.interval as u64 * Self::UNIT_US;
        let left = interval - there % interval;
        (clocks.mac_us.wrapping_add(left) / Self::TICK_US) as u16
    }
}

/// An empty frame to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// It says that we sleep. Then call [`PowerSave::announced`].
    Announce,
    /// It says that we are awake.
    Return,
}

/// What the access point believes, as far as we know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Awake,
    /// We told it that we sleep with this frame, but do not know yet whether it heard us.
    Announced(FrameId, Millis),
    Asleep,
    /// We are awake, but it may believe that we sleep.
    Returning {
        /// The frame that said so, if it is not done yet.
        announcement: Option<FrameId>,
    },
}

/// How a link saves power.
#[derive(Debug)]
pub struct PowerSave {
    state: State,
    schedule: Option<Schedule>,
    /// When we last had something to do.
    busy: Millis,
    /// When we last said that we are awake, unless we slept since.
    told: Option<Millis>,
}

impl PowerSave {
    pub const fn new(now: Millis) -> Self {
        Self {
            state: State::Awake,
            schedule: None,
            busy: now,
            told: None,
        }
    }

    /// Whether the radio must be awake.
    pub const fn is_awake(&self) -> bool {
        matches!(self.state, State::Awake | State::Returning { .. })
    }

    const fn wake_up(&mut self, told: Option<Millis>, now: Millis) {
        self.busy = now;
        let announcement = match self.state {
            State::Announced(frame, _) => Some(frame),
            State::Asleep => None,
            State::Awake | State::Returning { .. } => return,
        };
        self.state = State::Returning { announcement };
        self.told = told;
    }

    /// Notes that we sent a frame with data. It also says that we are awake.
    pub const fn sent(&mut self, now: Millis) {
        self.wake_up(Some(now), now);
    }

    /// Notes that we received something, or that something else woke up the radio.
    pub const fn woke_up(&mut self, now: Millis) {
        self.wake_up(None, now);
    }

    /// Notes a change of channel. We stay awake until the next beacon.
    pub const fn moved(&mut self, now: Millis) {
        self.woke_up(now);
        self.busy = now;
        self.schedule = None;
    }

    /// Handles a beacon of the access point. `waiting` is whether it has frames for us.
    pub fn beacon(&mut self, schedule: Option<Schedule>, waiting: bool, now: Millis) {
        let is_steady = self
            .schedule
            .zip(schedule)
            .is_some_and(|(old, new)| old.has_same_rhythm(new));
        self.schedule = schedule;
        if !self.is_awake() && !is_steady {
            // The microcode wakes up for the old ones.
            self.woke_up(now);
        }
        if waiting {
            self.woke_up(now);
            if self.state == State::Awake {
                // It missed that we are.
                self.state = State::Returning { announcement: None };
            }
        }
    }

    /// Notes which frame announces that we sleep.
    pub const fn announced(&mut self, frame: FrameId, now: Millis) {
        self.state = State::Announced(frame, now);
    }

    /// Handles the end of a frame we sent. Returns when to wake up if we may sleep now.
    pub fn completed(&mut self, frame: FrameId, heard: bool, now: Millis) -> Option<Schedule> {
        match self.state {
            State::Announced(announcement, _) if frame == announcement => {
                self.state = State::Asleep;
                let schedule = self.schedule.filter(|last| heard && last.is_recent(now));
                if schedule.is_none() {
                    // It may have heard us even if we did not hear its answer.
                    self.woke_up(now);
                }
                return schedule;
            }
            State::Returning { announcement } if heard && announcement != Some(frame) => {
                self.state = State::Awake;
                self.busy = now;
            }
            _ => {}
        }
        None
    }

    /// Goes to sleep after `idle` without traffic, if that is allowed now.
    pub fn poll(&mut self, allowed: bool, idle: Millis, now: Millis) -> Option<Step> {
        /// How long to wait for an answer before we say again that we are awake.
        const PATIENCE_MS: Millis = 50;
        /// Our next frame then also ends the wait for the status of this one.
        const LOST_MS: Millis = 300;
        let is_lost = matches!(self.state, State::Announced(_, since)
            if now.wrapping_sub(since) >= LOST_MS);
        if !allowed || is_lost {
            self.woke_up(now);
        }
        match self.state {
            State::Returning { .. }
                if self
                    .told
                    .is_none_or(|told| now.wrapping_sub(told) >= PATIENCE_MS) =>
            {
                self.told = Some(now);
                Some(Step::Return)
            }
            State::Awake
                if allowed
                    && now.wrapping_sub(self.busy) >= idle
                    && self.schedule.is_some_and(|last| last.is_recent(now)) =>
            {
                Some(Step::Announce)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Clocks of stock 7.45.265 on a Pi 5 while it slept, in us.
    const MAC: u64 = 0x17E_9996;
    const AHEAD: u64 = 0x279_1E31_6AB8;
    const INTERVAL: u64 = 102_400;

    fn schedule(sent_us: u64, heard: Millis) -> Schedule {
        Schedule::new(100, 2, sent_us, heard).unwrap()
    }

    #[test]
    fn finds_the_next_beacon_like_stock() {
        const STOCK: u16 = 0x0048;
        // Some beacons ago.
        let sent = ((MAC + AHEAD) / INTERVAL - 2) * INTERVAL;
        let schedule = schedule(sent, 0);
        // We may handle a beacon late.
        for late in [0, 1, 30] {
            let ours = schedule.next_beacon(Clocks {
                now: ((MAC + AHEAD - sent) / 1000) as Millis - late,
                mac_us: MAC,
                ahead_us: (AHEAD & 0x7F_FFFF) as u32,
            });
            // It wakes up 0.3 ms early.
            assert!((0..4).contains(&ours.wrapping_sub(STOCK)), "{ours:#x}");
        }
        assert_eq!(schedule.interval_ticks(), 0x320);
    }

    #[test]
    fn clocks_may_wrap() {
        let ours = schedule(u64::MAX - 5000, Millis::MAX).next_beacon(Clocks {
            now: 4,
            mac_us: 0,
            ahead_us: 0,
        });
        assert_eq!(u64::from(ours), INTERVAL / 128);
    }

    #[test]
    fn does_not_sleep_for_long() {
        assert!(Schedule::new(100, 10, 0, 0).is_some());
        for (interval, group_period) in [(0, 1), (100, 0), (100, 11), (8192, 1)] {
            assert_eq!(Schedule::new(interval, group_period, 0, 0), None);
        }
    }

    fn frame(sequence: u16) -> FrameId {
        FrameId::new(crate::tx::TxFifo::Voice, sequence)
    }

    /// Sleeps since 1000.
    fn asleep() -> PowerSave {
        let mut power = PowerSave::new(0);
        assert_eq!(power.poll(true, 200, 1000), None, "no beacon yet");
        power.beacon(Some(schedule(0, 1000)), false, 1000);
        assert_eq!(power.poll(true, 200, 1000), Some(Step::Announce));
        power.announced(frame(1), 1000);
        assert_eq!(power.completed(frame(0), true, 1000), None);
        assert!(power.completed(frame(1), true, 1000).is_some());
        assert!(!power.is_awake());
        power
    }

    #[test]
    fn returns_until_the_access_point_hears_it() {
        let mut power = asleep();
        power.beacon(Some(schedule(0, 1100)), false, 1100);
        assert_eq!(power.poll(true, 200, 1100), None);
        power.beacon(Some(schedule(0, 1200)), true, 1200);
        assert_eq!(power.poll(true, 200, 1200), Some(Step::Return));
        assert_eq!(power.poll(true, 200, 1201), None);
        assert_eq!(power.completed(frame(2), false, 1202), None);
        assert_eq!(power.poll(true, 200, 1250), Some(Step::Return));
        assert_eq!(power.completed(frame(3), true, 1251), None);
        assert_eq!(power.poll(true, 200, 1450), None);
        assert_eq!(power.poll(true, 200, 1451), Some(Step::Announce));
    }

    #[test]
    fn data_tells_that_we_are_back() {
        let mut power = asleep();
        power.sent(1100);
        assert_eq!(power.poll(true, 200, 1101), None);
        power.completed(frame(2), true, 1102);
        assert_eq!(power.poll(false, 200, 1200), None);
    }

    #[test]
    fn traffic_cancels_an_announcement() {
        let mut power = PowerSave::new(0);
        power.beacon(Some(schedule(0, 0)), false, 0);
        assert_eq!(power.poll(true, 200, 200), Some(Step::Announce));
        power.announced(frame(1), 200);
        power.woke_up(201);
        // It heard that we sleep.
        assert_eq!(power.completed(frame(1), true, 202), None);
        assert_eq!(power.poll(true, 200, 202), Some(Step::Return));
        power.completed(frame(2), true, 203);
        assert_eq!(power.state, State::Awake);
    }

    #[test]
    fn does_not_wait_forever_for_a_lost_status() {
        let mut power = PowerSave::new(0);
        power.beacon(Some(schedule(0, 0)), false, 0);
        assert_eq!(power.poll(true, 200, 200), Some(Step::Announce));
        power.announced(frame(1), 200);
        assert_eq!(power.poll(true, 200, 499), None);
        assert_eq!(power.poll(true, 200, 500), Some(Step::Return));
        // Until then, the beacon got too old.
        assert_eq!(power.completed(frame(2), true, 501), None);
        assert_eq!(power.poll(true, 200, 701), None);
    }

    #[test]
    fn follows_a_change_of_the_schedule() {
        for new in [Schedule::new(100, 3, 0, 1100), None] {
            let mut power = asleep();
            power.beacon(new, false, 1100);
            assert_eq!(power.poll(true, 200, 1100), Some(Step::Return));
        }
    }

    #[test]
    fn does_not_repeat_itself_too_often() {
        let mut power = PowerSave::new(0);
        let returns = (0..1000)
            .filter(|&now| {
                power.beacon(Some(schedule(0, now)), true, now);
                let step = power.poll(false, 200, now);
                power.completed(frame(1), true, now);
                step == Some(Step::Return)
            })
            .count();
        assert_eq!(returns, 20);
    }
}
