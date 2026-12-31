//! How much of the spectrum a link uses.

use crate::scan::{Band, Channel};
use cyw43455_regs::Chanspec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    Mhz20,
    Mhz80,
}

/// A 20 MHz channel, alone or as the primary one of a wider block. Beacons and frames for older
/// stations only use the primary channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spectrum {
    primary: Channel,
    width: Width,
}

/// Channel numbers count in steps of 5 MHz.
const CHANNEL_STEP: u8 = 4;
const CHANNELS_IN_80_MHZ: u8 = 4;

impl Spectrum {
    pub const fn narrow(primary: Channel) -> Self {
        Self {
            primary,
            width: Width::Mhz20,
        }
    }

    /// The block of 80 MHz around `primary`. `None` if it is in none.
    pub fn wide(primary: Channel) -> Option<Self> {
        let last_start = 149;
        (primary.band() == Band::Ghz5 && primary.number() < last_start + 16).then_some(Self {
            primary,
            width: Width::Mhz80,
        })
    }

    pub const fn primary(self) -> Channel {
        self.primary
    }

    pub const fn width(self) -> Width {
        self.width
    }

    /// Where the primary channel is in the block, counted from the lowest.
    pub const fn position(self) -> u8 {
        let first = match self.primary.number() {
            149.. => 149,
            _ => 36,
        };
        match self.width {
            Width::Mhz20 => 0,
            Width::Mhz80 => (self.primary.number() - first) / CHANNEL_STEP % CHANNELS_IN_80_MHZ,
        }
    }

    /// Number of the channel in the middle.
    pub const fn center(self) -> u8 {
        match self.width {
            Width::Mhz20 => self.primary.number(),
            Width::Mhz80 => self.primary.number() - CHANNEL_STEP * self.position() + 6,
        }
    }

    /// Center frequency in MHz of the tuned block.
    pub const fn center_freq_mhz(self) -> u16 {
        match self.width {
            Width::Mhz20 => self.primary.freq_mhz(),
            Width::Mhz80 => 5000 + 5 * self.center() as u16,
        }
    }

    /// As the host and the microcode encode it.
    pub const fn chanspec(self) -> u16 {
        match self.width {
            Width::Mhz20 => self.primary.chanspec(),
            Width::Mhz80 => {
                Chanspec::BAND::Band5G.value
                    | Chanspec::BANDWIDTH::Bw80.value
                    | (self.position() as u16) << Chanspec::SIDEBAND.shift
                    | self.center() as u16
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_block_of_a_channel() {
        let wide = |number| Channel::new(number).and_then(Spectrum::wide);
        // Stock 7.45.265 on channel 52 at 80 MHz.
        assert_eq!(wide(52).unwrap().chanspec(), 0xE03A);
        let centers = [36, 48, 64, 100, 128, 144, 149, 161].map(|n| wide(n).unwrap().center());
        assert_eq!(centers, [42, 42, 58, 106, 122, 138, 155, 155]);
        assert_eq!(wide(161).unwrap().position(), 3);
        assert_eq!((wide(1), wide(165)), (None, None));
    }
}
