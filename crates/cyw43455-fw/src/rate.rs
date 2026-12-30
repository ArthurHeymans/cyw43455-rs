//! Transmit rates and the choice between them.

use crate::dot11::{element, find_element};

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
}

impl Rate {
    const ALL: [Self; 9] = [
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
        }
    }

    /// RATE field of the OFDM SIGNAL symbol.
    pub(crate) const fn ofdm_signal(self) -> Option<u8> {
        Some(match self {
            Self::Dsss1 => return None,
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
            Self::Ofdm12 | Self::Ofdm18 => 48,
            _ => 44,
        }
    }
}

/// The rates both we and an access point know. Never empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rates {
    common: u16,
    /// Every station of the network can receive this one.
    pub basic: Rate,
}

impl Rates {
    /// From the elements of a beacon. `None` if there is no common rate.
    pub fn from_elements(elements: &[u8]) -> Option<Self> {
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
        let known = || Rate::ALL.into_iter().filter(|&rate| has(rate, !BASIC));
        let is_basic = |rate: Rate| {
            listed().any(|value| {
                value & BASIC != 0 && u16::from(value & !BASIC) == rate.units_of_500_kbps()
            })
        };
        Some(Self {
            common: known().fold(0, |set, rate| set | 1 << rate as u16),
            basic: known().find(|&rate| is_basic(rate)).or(known().next())?,
        })
    }

    fn iter(self) -> impl DoubleEndedIterator<Item = Rate> {
        Rate::ALL
            .into_iter()
            .filter(move |&rate| self.common & 1 << rate as u16 != 0)
    }
}

/// Picks the rate for data frames: slower after a loss, faster after a run of successes.
#[derive(Clone, Copy, Debug)]
pub struct RateControl {
    rates: Rates,
    current: Rate,
    successes: u16,
    /// Successes before we try a faster rate. Grows each time that fails.
    patience: u16,
}

impl RateControl {
    const PATIENCE_MIN: u16 = 10;
    const PATIENCE_MAX: u16 = 640;

    pub fn new(rates: Rates) -> Self {
        // A cautious start: the first frames set up the link.
        let current = rates
            .iter()
            .rfind(|&rate| rate <= Rate::Ofdm12)
            .unwrap_or(rates.basic);
        Self {
            rates,
            current,
            successes: 0,
            patience: Self::PATIENCE_MIN,
        }
    }

    pub fn rate(&self) -> Rate {
        self.current
    }

    fn slower(&self) -> Option<Rate> {
        self.rates.iter().rfind(|&rate| rate < self.current)
    }

    /// What to try if the current rate keeps failing.
    pub fn fallback(&self) -> [Rate; 2] {
        let slower = self.slower().unwrap_or(self.current);
        [slower, slower.min(self.rates.basic)]
    }

    /// Learns from a data frame sent at `rate`. Frames from before a change say nothing about
    /// the current rate.
    pub fn report(&mut self, rate: Rate, acknowledged: bool, attempts: u16) {
        const MANY_ATTEMPTS: u16 = 3;
        if rate != self.current {
            return;
        }
        if !acknowledged || attempts >= MANY_ATTEMPTS {
            if self.successes < Self::PATIENCE_MIN {
                self.patience = (2 * self.patience).min(Self::PATIENCE_MAX);
            }
            self.successes = 0;
            self.current = self.slower().unwrap_or(self.current);
            return;
        }
        self.successes = self.successes.saturating_add(1);
        if self.successes >= self.patience
            && let Some(faster) = self.rates.iter().find(|&rate| rate > self.current)
        {
            self.successes = 0;
            self.current = faster;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rates of an access point that only allows OFDM: 6, 12 and 24 are basic.
    const OFDM_ONLY: &[u8] = &[1, 8, 0x8C, 18, 0x98, 36, 0xB0, 72, 96, 108];

    #[test]
    fn follows_the_link() {
        let mut control = RateControl::new(Rates::from_elements(OFDM_ONLY).unwrap());
        assert_eq!(control.rate(), Rate::Ofdm12);
        (0..200).for_each(|_| control.report(control.rate(), true, 1));
        assert_eq!(control.rate(), Rate::Ofdm54);
        // Of several frames lost at one rate, only the first one counts.
        (0..5).for_each(|_| control.report(Rate::Ofdm54, false, 7));
        assert_eq!(control.rate(), Rate::Ofdm48);
        (0..20).for_each(|_| control.report(control.rate(), false, 7));
        assert_eq!(control.rate(), Rate::Ofdm6);
    }

    /// A link that carries up to 24 Mbps, with several frames on the way at any time.
    #[test]
    fn rarely_tries_what_does_not_work() {
        let mut control = RateControl::new(Rates::from_elements(OFDM_ONLY).unwrap());
        let mut queue = [control.rate(); 14];
        let lost = (0..5000)
            .filter(|n| {
                let sent = core::mem::replace(&mut queue[n % 14], control.rate());
                let works = sent <= Rate::Ofdm24;
                control.report(sent, works, if works { 1 } else { 7 });
                !works
            })
            .count();
        assert!(lost < 250, "{lost}");
    }

    #[test]
    fn finds_the_basic_rate() {
        assert_eq!(Rates::from_elements(OFDM_ONLY).unwrap().basic, Rate::Ofdm6);
        // From an older access point nearby: its 802.11b rates are the basic ones.
        let mixed = [
            1, 8, 0x82, 0x84, 0x8B, 0x0C, 0x12, 0x96, 0x18, 0x24, 50, 4, 0x30, 0x48, 0x60, 0x6C,
        ];
        assert_eq!(Rates::from_elements(&mixed).unwrap().basic, Rate::Dsss1);
        assert_eq!(Rates::from_elements(&[1, 1, 0x84]), None);
    }
}
