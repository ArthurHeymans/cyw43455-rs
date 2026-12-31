//! Transmit rates and the choice between them.

use crate::dot11::{element, find_element};
use crate::scan::Band;
use crate::station::Millis;
use heapless::Vec;

/// The rates we send at. We receive every 802.11b/g rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rate {
    /// 1 Mbps. Every older access point knows it, but some only allow OFDM.
    Dsss1,
    Ofdm6,
    Ofdm9,
    Ofdm12,
    Ofdm18,
    Ofdm24,
    Ofdm36,
    Ofdm48,
    Ofdm54,
    /// 802.11n in a 20 MHz channel with one stream and short guard intervals: 7.2 to
    /// 72.2 Mbps.
    Ht(Mcs, Coding),
}

/// How 802.11n protects data against errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Coding {
    /// Every receiver knows it.
    Convolutional,
    /// Works with a weaker signal.
    Ldpc,
}

/// Modulation and coding scheme of 802.11n, 0 to 7.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mcs(u8);

impl Mcs {
    const COUNT: usize = 8;

    pub(crate) fn all() -> impl Iterator<Item = Self> {
        (0..Self::COUNT as u8).map(Self)
    }

    pub const fn number(self) -> u8 {
        self.0
    }
}

impl Rate {
    const LEGACY: [Self; 9] = [
        Self::Dsss1,
        Self::Ofdm6,
        Self::Ofdm9,
        Self::Ofdm12,
        Self::Ofdm18,
        Self::Ofdm24,
        Self::Ofdm36,
        Self::Ofdm48,
        Self::Ofdm54,
    ];

    /// How rate elements encode it.
    pub const fn units_of_500_kbps(self) -> u16 {
        match self {
            Self::Dsss1 => 2,
            Self::Ofdm6 => 12,
            Self::Ofdm9 => 18,
            Self::Ofdm12 => 24,
            Self::Ofdm18 => 36,
            Self::Ofdm24 => 48,
            Self::Ofdm36 => 72,
            Self::Ofdm48 => 96,
            Self::Ofdm54 => 108,
            // Rounded like stock does.
            Self::Ht(Mcs(mcs), _) => [14, 28, 43, 57, 86, 115, 130, 144][mcs as usize],
        }
    }

    /// RATE field of the OFDM SIGNAL symbol.
    pub(crate) const fn ofdm_signal(self) -> Option<u8> {
        Some(match self {
            Self::Dsss1 | Self::Ht(..) => return None,
            Self::Ofdm6 => 0xB,
            Self::Ofdm9 => 0xF,
            Self::Ofdm12 => 0xA,
            Self::Ofdm18 => 0xE,
            Self::Ofdm24 => 0x9,
            Self::Ofdm36 => 0xD,
            Self::Ofdm48 => 0x8,
            Self::Ofdm54 => 0xC,
        })
    }

    /// How long the medium stays busy after the frame: a gap of 10 or 16 us and the ACK.
    pub(crate) const fn ack_duration_us(self) -> u16 {
        match self {
            Self::Dsss1 => 314,
            Self::Ofdm6 | Self::Ofdm9 => 60,
            Self::Ofdm12 | Self::Ofdm18 | Self::Ht(..) => 48,
            _ => 44,
        }
    }
}

/// The rates both we and an access point know. Never empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rates {
    common: u16,
    /// 802.11n, if the access point has it with short guard intervals.
    pub ht: Option<Coding>,
    /// Every station of the network can receive this one.
    pub basic: Rate,
}

impl Rates {
    /// From the elements of a beacon. `None` if there is no common rate.
    pub fn from_elements(elements: &[u8], band: Band) -> Option<Self> {
        const BASIC: u8 = 0x80;
        let listed = || {
            [element::RATES, element::EXTENDED_RATES]
                .into_iter()
                .filter_map(|id| find_element(elements, id))
                .flatten()
                .copied()
        };
        let has = |rate: Rate, mask: u8| {
            listed().any(|value| u16::from(value & mask) == rate.units_of_500_kbps())
        };
        // 802.11b does not exist at 5 GHz, whatever a beacon there says.
        let exists = |rate: Rate| band == Band::Ghz2 || rate != Rate::Dsss1;
        let known = || {
            Rate::LEGACY
                .into_iter()
                .filter(|&rate| exists(rate) && has(rate, !BASIC))
        };
        let is_basic = |rate: Rate| {
            listed().any(|value| {
                value & BASIC != 0 && u16::from(value & !BASIC) == rate.units_of_500_kbps()
            })
        };
        // From the capability field.
        const LDPC: u8 = 1 << 0;
        /// Short guard interval at 20 MHz.
        const SHORT_GUARD: u8 = 1 << 5;
        let ht = find_element(elements, element::HT_CAPABILITIES)
            .and_then(|data| data.first())
            .filter(|&flags| flags & SHORT_GUARD != 0)
            .map(|flags| match flags & LDPC {
                0 => Coding::Convolutional,
                _ => Coding::Ldpc,
            });
        Some(Self {
            ht,
            common: known().fold(0, |set, rate| set | 1 << Self::bit(rate)),
            basic: known().find(|&rate| is_basic(rate)).or(known().next())?,
        })
    }

    /// Leaves out 802.11n.
    pub fn without_ht(self) -> Self {
        Self { ht: None, ..self }
    }

    /// What to send data at, slowest first: 802.11n rates if there are any, else the others.
    fn for_data(self) -> Vec<Rate, MAX_RATES> {
        if let Some(coding) = self.ht {
            return Mcs::all().map(|mcs| Rate::Ht(mcs, coding)).collect();
        }
        Rate::LEGACY
            .into_iter()
            .filter(|&rate| self.common & 1 << Self::bit(rate) != 0)
            .collect()
    }

    fn bit(rate: Rate) -> usize {
        Rate::LEGACY
            .iter()
            .position(|&other| other == rate)
            .unwrap_or(0)
    }
}

/// The rates to try for one frame, in this order. Repeating a rate has no effect.
pub type Series = [Rate; 3];

/// How the attempts at one rate of a [`Series`] went.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attempts {
    pub made: u8,
    pub succeeded: u8,
}

/// Most rates to choose from on one link.
const MAX_RATES: usize = Rate::LEGACY.len();
const _: () = assert!(Mcs::COUNT <= MAX_RATES);

/// Share of attempts that succeed, in 1/4096.
type Share = u32;
const ALL: Share = 4096;

#[derive(Clone, Copy, Debug)]
struct Record {
    rate: Rate,
    /// `None` until we tried it.
    success: Option<Share>,
    made: u32,
    succeeded: u32,
}

impl Record {
    /// Folds the attempts since the last time into the average.
    fn settle(&mut self) {
        if self.made == 0 {
            return;
        }
        let recent = ALL * self.succeeded / self.made;
        self.success = Some(match self.success {
            // One frame lost to a collision says little. A new rate must prove itself faster.
            Some(old) => (3 * old + recent) / 4,
            None => recent,
        });
        (self.made, self.succeeded) = (0, 0);
    }

    /// What the rate delivers, in frames per second.
    fn goodput(&self) -> u32 {
        self.goodput_with(self.success.unwrap_or(0))
    }

    fn goodput_with(&self, success: Share) -> u32 {
        const FRAME_BITS: u32 = 1500 * 8;
        /// Waiting for the medium, preamble and ACK.
        const OVERHEAD_US: u32 = 150;
        let airtime_us = OVERHEAD_US + 2 * FRAME_BITS / u32::from(self.rate.units_of_500_kbps());
        // Hardly ever working rates only waste time.
        if success < ALL / 10 {
            return 0;
        }
        1_000_000 / airtime_us * success / ALL
    }
}

/// Picks the rates for data frames: measures how often each one works, uses the one that
/// delivers most, and keeps trying others.
#[derive(Clone, Debug)]
pub struct RateControl {
    /// Slowest first.
    records: Vec<Record, { MAX_RATES }>,
    best: usize,
    /// Slower than `best` and reliable.
    fallback: usize,
    frames: u32,
    next_sample: usize,
    settled: Millis,
}

impl RateControl {
    const SETTLE_MS: Millis = 50;
    const FRAMES_PER_SAMPLE: u32 = 16;

    pub fn new(rates: Rates) -> Self {
        let records: Vec<Record, _> = rates
            .for_data()
            .into_iter()
            .map(|rate| Record {
                rate,
                success: None,
                made: 0,
                succeeded: 0,
            })
            .collect();
        /// 14 Mbps.
        const CAUTIOUS: u16 = 28;
        let best = records
            .iter()
            .rposition(|record| record.rate.units_of_500_kbps() <= CAUTIOUS)
            .unwrap_or(0);
        Self {
            records,
            best,
            fallback: 0,
            frames: 0,
            next_sample: 0,
            settled: 0,
        }
    }

    /// The rates for the next frame.
    pub fn series(&mut self) -> Series {
        let [best, fallback, slowest] = [self.best, self.fallback, 0].map(|n| self.records[n].rate);
        self.frames = self.frames.wrapping_add(1);
        if !self.frames.is_multiple_of(Self::FRAMES_PER_SAMPLE) {
            return [best, fallback, slowest];
        }
        // Try another rate now and then: one that would beat the best if it always worked. Two
        // steps up at most, or a bad link would lose too many frames to hopeless rates.
        let count = self.records.len();
        let target = self.records[self.best].goodput();
        let is_worth_it = |&n: &usize| {
            n != self.best && n <= self.best + 2 && self.records[n].goodput_with(ALL) > target
        };
        let sample = (1..=count)
            .map(|step| (self.next_sample + step) % count)
            .find(is_worth_it);
        let Some(sample) = sample else {
            return [best, fallback, slowest];
        };
        self.next_sample = sample;
        let sample = self.records[sample].rate;
        [sample, best.min(sample), fallback.min(sample)]
    }

    /// Learns how a frame went that was sent with `series`.
    pub fn report(&mut self, series: Series, attempts: [Attempts; 3], now: Millis) {
        for (rate, attempts) in series.into_iter().zip(attempts) {
            if let Some(record) = self.records.iter_mut().find(|record| record.rate == rate) {
                record.made += u32::from(attempts.made);
                record.succeeded += u32::from(attempts.succeeded);
            }
        }
        if now.wrapping_sub(self.settled) >= Self::SETTLE_MS {
            self.settled = now;
            self.settle();
        }
    }

    fn settle(&mut self) {
        self.records.iter_mut().for_each(Record::settle);
        let best = (0..self.records.len()).max_by_key(|&n| self.records[n].goodput());
        // Without any success, go down step by step.
        self.best = best
            .filter(|&n| self.records[n].goodput() > 0)
            .unwrap_or(self.best.saturating_sub(1));
        let is_reliable = |record: &Record| record.success.is_none_or(|share| share > ALL * 9 / 10);
        self.fallback = self.records[..self.best]
            .iter()
            .rposition(is_reliable)
            .unwrap_or(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rates of an access point that only allows OFDM: 6, 12 and 24 are basic.
    const OFDM_ONLY: &[u8] = &[1, 8, 0x8C, 18, 0x98, 36, 0xB0, 72, 96, 108];

    /// Sends frames over a link where `success` gives the share of attempts that work, in
    /// percent, with several frames on the way at any time. Returns the last best rate and how
    /// many of the last 1000 frames were lost.
    fn run(control: &mut RateControl, success: fn(Rate) -> u32) -> (Rate, usize) {
        let mut queue: Vec<Series, 14> = Vec::new();
        let mut dice = 1u32;
        let mut lost = 0;
        for n in 0..5000u32 {
            let _ = queue.push(control.series());
            if queue.len() < 14 {
                continue;
            }
            let series = queue.remove(0);
            let mut attempts = [Attempts::default(); 3];
            let arrived = series.iter().zip(&mut attempts).any(|(&rate, attempts)| {
                (0..2).any(|_| {
                    dice = dice.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    let works = (dice >> 16) % 100 < success(rate);
                    attempts.made += 1;
                    attempts.succeeded += u8::from(works);
                    works
                })
            });
            lost += usize::from(!arrived && n >= 4000);
            control.report(series, attempts, n);
        }
        (control.records[control.best].rate, lost)
    }

    #[test]
    fn finds_the_fastest_rate_that_works() {
        let rates = Rates::from_elements(OFDM_ONLY, Band::Ghz5).unwrap();
        let mut control = RateControl::new(rates);
        // Collisions happen at any rate and are no reason to slow down. The two fastest rates
        // deliver almost the same then.
        assert!(run(&mut control, |_| 85).0 >= Rate::Ofdm48);
        let weak = |rate| if rate <= Rate::Ofdm24 { 95 } else { 5 };
        let (best, lost) = run(&mut control, weak);
        assert_eq!(best, Rate::Ofdm24);
        assert!(lost < 5, "{lost}");
        assert_eq!(run(&mut control, |_| 95).0, Rate::Ofdm54);
    }

    #[test]
    fn notices_that_a_slower_rate_got_better() {
        let mut control = RateControl::new(Rates::from_elements(OFDM_ONLY, Band::Ghz5).unwrap());
        let before = |rate| if rate == Rate::Ofdm48 { 50 } else { 98 };
        assert_eq!(run(&mut control, before).0, Rate::Ofdm54);
        let after = |rate| if rate == Rate::Ofdm54 { 75 } else { 100 };
        assert_eq!(run(&mut control, after).0, Rate::Ofdm48);
    }

    #[test]
    fn finds_the_basic_rate() {
        assert_eq!(
            Rates::from_elements(OFDM_ONLY, Band::Ghz5).unwrap().basic,
            Rate::Ofdm6
        );
        // From an older access point nearby: its 802.11b rates are the basic ones.
        let mixed = [
            1, 8, 0x82, 0x84, 0x8B, 0x0C, 0x12, 0x96, 0x18, 0x24, 50, 4, 0x30, 0x48, 0x60, 0x6C,
        ];
        let basic = |band| Rates::from_elements(&mixed, band).unwrap().basic;
        assert_eq!(basic(Band::Ghz2), Rate::Dsss1);
        assert!(basic(Band::Ghz5) != Rate::Dsss1);
        assert_eq!(Rates::from_elements(&[1, 1, 0x84], Band::Ghz2), None);
    }
}
