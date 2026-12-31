//! Radio 20691 synthesizer divider and VCO calibration words for a 37.4 MHz crystal.

use crate::scan::Band;
use crate::spectrum::Spectrum;

/// Five frequency-determined words from stock `7.45.265` `chan_info_20691` (`0x20131C`).
///
/// The remaining 13 per-channel radio words are kept in the firmware's channel tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Radio20691Pll {
    /// Register `0x2C`: odd target value matching all 59 stock entries via
    /// `2 * floor(f_vco * 0.2506) + 1`. The `0.2506` factor is empirically fitted
    /// (valid range `[0.2505898, 0.2506050)` across those 59 entries; underlying
    /// constant and count bit-width are `guess`). Stock values span `0x0D85..0x0F35`;
    /// bit 13 (`0x2000`) is toggled separately during VCO calibration.
    pub vcocal: u16,
    /// Register `0x36`: integer part of `f_vco / 37.4 MHz`.
    pub div_int: u16,
    /// Register `0x37`: fractional part (Q16) of `f_vco / 37.4 MHz`.
    pub div_frac: u16,
    /// Register `0x18`: integer part of `4 * f_vco / 37.4 MHz`.
    pub div4_int: u16,
    /// Register `0x19`: fractional part (Q16) of `4 * f_vco / 37.4 MHz`.
    pub div4_frac: u16,
}

impl Radio20691Pll {
    /// Computes the five synthesizer register values for the center of `spectrum`.
    ///
    /// Radio 20691 runs its VCO at `3 * f_lo` on 2.4 GHz and `(4 / 3) * f_lo` on 5 GHz,
    /// against a `37.4 MHz` (`187 / 5 MHz`) crystal.
    pub fn for_spectrum(spectrum: Spectrum) -> Self {
        Self::compute(spectrum.primary().band(), spectrum.center_freq_mhz())
    }

    fn compute(band: Band, freq_mhz: u16) -> Self {
        let freq = u32::from(freq_mhz);
        let (vco_num, vco_den) = match band {
            Band::Ghz2 => (3u32, 1u32),
            Band::Ghz5 => (4u32, 3u32),
        };
        // Exact Q16.16 ratio `4 * f_vco / (187 / 5)`: floor(x) == floor(4 * x) >> 2.
        let div4 =
            (u64::from(freq) * u64::from(vco_num) * 20 * (1 << 16)) / (u64::from(vco_den) * 187);
        let div = div4 >> 2;
        let vcocal_half = (freq * vco_num * 2506) / (vco_den * 10_000);
        // Valid `Spectrum` center frequencies stay well below 16 bits for all five fields
        // (`div4_int <= 830`, `vcocal <= 3893`).
        Self {
            vcocal: (vcocal_half * 2 + 1) as u16,
            div_int: (div >> 16) as u16,
            div_frac: (div & 0xFFFF) as u16,
            div4_int: (div4 >> 16) as u16,
            div4_frac: (div4 & 0xFFFF) as u16,
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::scan::Channel;
    use std::path::PathBuf;

    /// Verifies all 59 entries in stock 7.45.265 `chan_info_20691` (`0x20131C` in RAM)
    /// when `dumps/ram.bin` is present locally. CI skips when the gitignored dump is absent.
    #[test]
    fn matches_stock_7_45_265_chan_info_table() {
        const TABLE_OFF: usize = 0x20131C - 0x198000;
        const ENTRY_LEN: usize = 40;
        const ENTRY_COUNT: usize = 59;

        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dumps/ram.bin");
        if !path.exists() {
            return;
        }
        let ram = std::fs::read(path).unwrap();
        let table = &ram[TABLE_OFF..TABLE_OFF + ENTRY_COUNT * ENTRY_LEN];

        for (i, row) in table.as_chunks::<ENTRY_LEN>().0.iter().enumerate() {
            let ch = row[0];
            let freq_mhz = u16::from_le_bytes([row[2], row[3]]);
            let band = if freq_mhz < 3000 {
                Band::Ghz2
            } else {
                Band::Ghz5
            };
            let word = |idx: usize| {
                let off = 4 + idx * 2;
                u16::from_le_bytes([row[off], row[off + 1]])
            };
            let expected = Radio20691Pll {
                vcocal: word(0),
                div_int: word(1),
                div_frac: word(2),
                div4_int: word(3),
                div4_frac: word(4),
            };
            let spectrum = Channel::new(ch).map(Spectrum::narrow).or_else(|| {
                Channel::all()
                    .filter_map(Spectrum::wide)
                    .find(|wide| wide.center() == ch)
            });
            let actual = match spectrum {
                Some(spec) => {
                    assert_eq!(spec.center_freq_mhz(), freq_mhz, "row {i} ch {ch}");
                    Radio20691Pll::for_spectrum(spec)
                }
                None => Radio20691Pll::compute(band, freq_mhz),
            };
            assert_eq!(actual, expected, "row {i} ch {ch} ({freq_mhz} MHz)");
        }
    }
}
