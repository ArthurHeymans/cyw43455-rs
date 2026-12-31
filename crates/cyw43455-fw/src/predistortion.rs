//! What to change in a signal so that the power amplifier makes the right one of it.
//!
//! An amplifier near its limit makes loud parts of a signal less loud than they should be, and
//! shifts their phase. If the PHY knows how much, it can do the opposite in advance.

/// How loud each level is, in the lower half, and about 2^17 divided by that. The PHY needs this
/// next to the corrections (table 0x48, from stock).
#[rustfmt::skip]
pub static LEVELS: [u32; 128] = [
    0x0B5E002D, 0x0AE2002F, 0x0A3B0032, 0x09A70035, 0x09220038, 0x08AB003B, 0x081F003F, 0x07A20043,
    0x07340047, 0x06D2004B, 0x067A004F, 0x06170054, 0x05BF0059, 0x0571005E, 0x051E0064, 0x04D3006A,
    0x04910070, 0x044C0077, 0x040F007E, 0x03D90085, 0x03A1008D, 0x036F0095, 0x033D009E, 0x030B00A8,
    0x02E000B2, 0x02B900BC, 0x029200C7, 0x026D00D3, 0x024900E0, 0x022900ED, 0x020A00FB, 0x01EC010A,
    0x01D20119, 0x01B7012A, 0x019E013C, 0x0188014E, 0x01720162, 0x015D0177, 0x0149018E, 0x013701A5,
    0x012601BE, 0x011501D8, 0x010601F4, 0x00F70212, 0x00E90231, 0x00DC0253, 0x00D00276, 0x00C4029B,
    0x00B902C3, 0x00AF02ED, 0x00A50319, 0x009C0348, 0x0093037A, 0x008B03AF, 0x008303E6, 0x007C0422,
    0x00750460, 0x006E04A3, 0x006804E9, 0x00620533, 0x005D0582, 0x005805D6, 0x0053062E, 0x004E068C,
    0x004A06F0, 0x00460759, 0x004207C8, 0x003E083E, 0x003B08BB, 0x00370940, 0x003409CC, 0x00310A61,
    0x002F0AFE, 0x002C0BA5, 0x00290C55, 0x00270D11, 0x00250DD7, 0x00230EA9, 0x00210F87, 0x001F0FFF,
    0x001D0FFF, 0x001C0FFF, 0x001A0FFF, 0x00190FFF, 0x00170FFF, 0x00160FFF, 0x00150FFF, 0x00140FFF,
    0x00130FFF, 0x00110FFF, 0x00110FFF, 0x00100FFF, 0x000F0FFF, 0x000E0FFF, 0x000D0FFF, 0x000C0FFF,
    0x000C0FFF, 0x000B0FFF, 0x000A0FFF, 0x000A0FFF, 0x00090FFF, 0x00090FFF, 0x00080FFF, 0x00080FFF,
    0x00070FFF, 0x00070FFF, 0x00070FFF, 0x00060FFF, 0x00060FFF, 0x00060FFF, 0x00050FFF, 0x00050FFF,
    0x00050FFF, 0x00040FFF, 0x00040FFF, 0x00040FFF, 0x00040FFF, 0x00030FFF, 0x00030FFF, 0x00030FFF,
    0x00030FFF, 0x00030FFF, 0x00030FFF, 0x00020FFF, 0x00020FFF, 0x00020FFF, 0x00020FFF, 0x00020FFF,
];

fn loudness(level: usize) -> i64 {
    i64::from(LEVELS[level] & 0xFFFF)
}

/// The first step that says something. Below, noise is stronger than distortion.
pub const FIRST_STEP: usize = 5;
pub const LAST_STEP: usize = 60;
pub const STEPS: usize = LAST_STEP - FIRST_STEP + 1;

/// 1.0 for gains.
const ONE: i64 = 1 << 12;
/// How far above the gain of quiet signals to aim, from stock.
const TARGET_GAIN: i64 = 4465;
/// The largest correction that fits.
const LIMIT: i64 = ONE - 1;

/// The PHY hears its tone at more than 10000, and noise at less than 50.
const FAINT: i64 = 1000;
/// Between two steps, the gain of a real amplifier changes by up to 0.12.
const JUMP: i64 = ONE / 4;

/// What the PHY measured: how much of the tone, and how much a quarter of a period later.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    pub re: i16,
    pub im: i16,
}

/// What the PHY heard at one step: the tone after the amplifier, and as it was sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Heard {
    pub returned: Sample,
    pub sent: Sample,
}

/// What to multiply a signal with, less 1.0.
#[derive(Clone, Copy, Debug, Default)]
struct Correction {
    re: i64,
    im: i64,
}

impl Correction {
    /// The conjugate of sent / returned. `None` if there is no tone.
    fn new(heard: Heard) -> Option<Self> {
        let wide = |sample: Sample| (i64::from(sample.re), i64::from(sample.im));
        let ((re, im), (sent_re, sent_im)) = (wide(heard.returned), wide(heard.sent));
        let power = re * re + im * im;
        (power > FAINT * FAINT).then(|| Self {
            re: (re * sent_re + im * sent_im) / (power / ONE) - ONE,
            im: (im * sent_re - re * sent_im) / (power / ONE),
        })
    }

    fn gain(self) -> i64 {
        let re = self.re + ONE;
        (re * re + self.im * self.im).isqrt()
    }

    fn is_near(self, other: Self) -> bool {
        (self.re - other.re).abs() < JUMP && (self.im - other.im).abs() < JUMP
    }

    /// Two signed values of 13 bits.
    fn packed(self) -> u32 {
        const MASK: i64 = 0x1FFF;
        let field = |value: i64| (value.clamp(-LIMIT, LIMIT) & MASK) as u32;
        field(self.re) | field(self.im) << 13
    }
}

/// The corrections for each level (table 0x47), from what the PHY heard at [`FIRST_STEP`] to
/// [`LAST_STEP`]. `None` if that does not look like an amplifier.
pub fn corrections(heard: &[Heard; STEPS]) -> Option<[u32; 64]> {
    // How loud each step came out, and the correction that goes with it.
    let mut out = [(0, Correction::default()); STEPS];
    let mut previous = Correction::default();
    for (step, (out, &heard)) in (FIRST_STEP..).zip(out.iter_mut().zip(heard)) {
        let correction = Correction::new(heard).filter(|now| now.is_near(previous))?;
        previous = correction;
        let gain = correction.gain();
        if gain == 0 {
            return None;
        }
        *out = (loudness(step) * TARGET_GAIN / gain, correction);
    }

    // For each level that should come out: between which two steps is it?
    let mut table = [0; 64];
    let mut last = None;
    let mut level = (FIRST_STEP..=LAST_STEP).find(|&level| loudness(level) >= out[0].0)?;
    for pair in out.windows(2) {
        let [(below, quieter), (above, louder)] = *pair else {
            continue;
        };
        // At its limit, more input makes the output of an amplifier no louder.
        if below >= above {
            continue;
        }
        while level <= LAST_STEP && (below..=above).contains(&loudness(level)) {
            let wanted = loudness(level);
            let between = |from: i64, to: i64| {
                ((above - wanted) * from + (wanted - below) * to) / (above - below)
            };
            let correction = Correction {
                re: between(quieter.re, louder.re),
                im: between(quieter.im, louder.im),
            }
            .packed();
            table[level] = correction;
            last = Some(correction);
            level += 1;
        }
    }
    // Louder than what the amplifier can do: as much as possible.
    table[level..].fill(last?);
    // It can do most levels.
    (level > LAST_STEP / 2).then_some(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From a Pi 5 on channel 52 at 80 MHz.
    const HEARD: &[u8] = include_bytes!("../tests/data/amplifier_heard.bin");
    /// The same while the receiver was off.
    const NOISE: &[u8] = include_bytes!("../tests/data/amplifier_noise.bin");
    /// What stock 7.45.265 measured on the same Pi.
    const STOCK: &[u8] = include_bytes!("../tests/data/amplifier_corrections.bin");

    fn heard(recording: &[u8]) -> [Heard; STEPS] {
        let value = |at: usize| i16::from_le_bytes([recording[at], recording[at + 1]]);
        core::array::from_fn(|step| {
            let at = step * 8;
            Heard {
                returned: Sample {
                    re: value(at),
                    im: value(at + 2),
                },
                sent: Sample {
                    re: value(at + 4),
                    im: value(at + 6),
                },
            }
        })
    }

    fn unpacked(correction: u32) -> [i32; 2] {
        [0, 13].map(|shift| ((correction >> shift) as i32) << 19 >> 19)
    }

    #[test]
    fn corrects_like_stock() {
        // Two measurements differ by up to 4%.
        const CLOSE: i32 = ONE as i32 / 25;
        let ours = corrections(&heard(HEARD)).unwrap();
        let stock = STOCK
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c));
        // Above, the amplifier gives up, and the curve is too steep to compare.
        for (level, (ours, stock)) in ours.into_iter().zip(stock).enumerate().take(48) {
            for (ours, stock) in unpacked(ours).into_iter().zip(unpacked(stock)) {
                assert!((ours - stock).abs() < CLOSE, "{level}: {ours} {stock}");
            }
        }
    }

    #[test]
    fn noise_corrects_nothing() {
        assert_eq!(corrections(&heard(NOISE)), None);
    }

    #[test]
    fn one_wrong_reading_corrects_nothing() {
        let sample = |re, im| Sample { re, im };
        for (returned, sent) in [
            (sample(0, 0), sample(4096, 0)),
            (sample(4096, 0), sample(100, 0)),
            (sample(2000, 0), sample(i16::MIN, i16::MIN)),
            (sample(i16::MIN, i16::MIN), sample(1, 0)),
        ] {
            for step in [0, 25, STEPS - 1] {
                let mut heard = heard(HEARD);
                heard[step] = Heard { returned, sent };
                assert_eq!(corrections(&heard), None, "{step}");
            }
        }
    }
}
