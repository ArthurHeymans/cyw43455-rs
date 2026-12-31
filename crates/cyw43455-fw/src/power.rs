//! What the transmit power detector should read, which the PHY controls the power with.

use crate::scan::{Band, Channel};

/// Fit of a detector: `pa*ga*` in the NVRAM of the board.
#[derive(Clone, Copy)]
struct Detector {
    a1: i32,
    b0: i32,
    b1: i32,
}

impl Detector {
    const fn new([a1, b0, b1]: [i32; 3]) -> Self {
        Self { a1, b0, b1 }
    }

    /// Power in quarters of a dBm at `reading`.
    fn power(self, reading: i32) -> i8 {
        const LOWEST: i32 = -8;
        let numerator = 32 * (16 * self.b0 + self.b1 * reading);
        let denominator = 32768 + self.a1 * reading;
        let rounded = (numerator + denominator / 2) / denominator;
        rounded.clamp(LOWEST, i8::MAX.into()) as i8
    }
}

/// The detectors for high and low power of a Raspberry Pi 5.
fn detectors(channel: Channel) -> [Detector; 2] {
    let fits = match (channel.band(), channel.number()) {
        (Band::Ghz2, _) => [[-129, 6525, -718], [-149, 4408, -601]],
        (Band::Ghz5, ..=48) => [[-185, 6836, -815], [-202, 4285, -574]],
        (Band::Ghz5, ..=64) => [[-186, 6838, -815], [-201, 4312, -578]],
        (Band::Ghz5, ..=144) => [[-184, 6859, -815], [-196, 4391, -586]],
        (Band::Ghz5, _) => [[-184, 6882, -818], [-201, 4294, -575]],
    };
    fits.map(Detector::new)
}

/// The PHY table that turns a reading into power: high detector above, low one below.
pub fn table(channel: Channel) -> [u16; 128] {
    let [high, low] = detectors(channel);
    core::array::from_fn(|reading| {
        let [high, low] = [high, low].map(|detector| detector.power(reading as i32));
        u16::from_be_bytes([high as u8, low as u8])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What stock 7.45.265 wrote for channel 36.
    const RECORDED: &[u8; 256] = include_bytes!("../tests/data/power_table_36.bin");

    #[test]
    fn matches_the_recorded_table() {
        let table = table(Channel::new(36).unwrap());
        assert_eq!(table.map(u16::to_le_bytes).as_flattened(), RECORDED);
    }
}
