//! Measures how the power amplifier distorts, and corrects it (`0x001D_AA08`, `0x001D_9988`).
//!
//! The PHY plays a tone at rising levels and compares it with what comes back over a path inside
//! the radio. The register values are from a trace of stock 7.45.265 on channel 52 of a Pi 5.

use crate::d11::{Phy, PhyReg, RadioReg};
use crate::phy::{reset_baseband, set_rx_isolated, write_registers};
use crate::phy_setup::{Op, phy, radio};
use cyw43455_fw::predistortion::{self, FIRST_STEP, Heard, LAST_STEP, STEPS, Sample};
use cyw43455_fw::scan::Band;

/// Sends the output of the amplifier to the receiver.
#[rustfmt::skip]
static LISTEN_TO_SELF: &[Op] = &[
    phy(0x401, 0x1111), phy(0x401, 0x6111), phy(0x73E, 0x0010), phy(0x73E, 0x0030),
    phy(0x73E, 0x1030), phy(0x73E, 0x1830), phy(0x73E, 0x1870), phy(0x73E, 0x1C70),
    radio(0x05D, 0x210B), radio(0x062, 0x0001), radio(0x062, 0x0003), radio(0x05D, 0x610B),
    phy(0x73A, 0x0180), phy(0x725, 0x0620), phy(0x739, 0x007E), phy(0x725, 0x0622),
    phy(0x73A, 0x0188), phy(0x725, 0x0662), phy(0x73A, 0x0198), phy(0x725, 0x06E2),
    phy(0x73A, 0x0198), phy(0x725, 0x07E2), phy(0x728, 0x4082), phy(0x720, 0x0382),
    phy(0x729, 0x0000), phy(0x721, 0x7001), phy(0x729, 0x0000), phy(0x721, 0x7401),
    phy(0x723, 0x0008), phy(0x735, 0x0200), phy(0x723, 0x0018), phy(0x723, 0x0818),
    phy(0x735, 0x3A00), phy(0x738, 0x0007), phy(0x678, 0x1E7C), radio(0x0B0, 0x4200),
    radio(0x0B9, 0x0980), radio(0x0B0, 0x4220), radio(0x0B9, 0x0980), radio(0x0B9, 0x0988),
    radio(0x0AF, 0x3801), radio(0x0B9, 0x0989), radio(0x0AF, 0xB801), radio(0x078, 0x0019),
    radio(0x0AE, 0x0200), radio(0x06D, 0x0000), radio(0x078, 0x001F), radio(0x0B7, 0x0060),
    radio(0x0AF, 0xF801), radio(0x0B9, 0x098B), phy(0x1A5, 0x0005), phy(0x1AA, 0x0000),
    phy(0x721, 0x7441), phy(0x729, 0x0000), phy(0x721, 0x7461), phy(0x729, 0x0000),
    phy(0x724, 0x0200), phy(0x736, 0x0000), phy(0x724, 0x0300), phy(0x736, 0x0100),
    phy(0x724, 0x0380), phy(0x736, 0x0100), phy(0x724, 0x03C0), phy(0x736, 0x0100),
    phy(0x724, 0x03E0), phy(0x736, 0x0100), phy(0x724, 0x03E8), phy(0x736, 0x0100),
    phy(0x724, 0x03F8), phy(0x736, 0x0100), phy(0x724, 0x03FC), phy(0x736, 0x0100),
    phy(0x724, 0x03FE), phy(0x736, 0x0100), phy(0x724, 0x03FF), phy(0x736, 0x0100),
    phy(0x724, 0x03FF), phy(0x736, 0x0110), phy(0x724, 0x03FF), phy(0x736, 0x0150),
    phy(0x724, 0x03FF), phy(0x736, 0x0151), phy(0x724, 0x03FF), phy(0x736, 0x0151),
    phy(0x721, 0x7561), phy(0x729, 0x0100), phy(0x721, 0x7761), phy(0x729, 0x0300),
    phy(0x721, 0x7761), phy(0x729, 0x0300), phy(0x721, 0x7769), phy(0x729, 0x0308),
    phy(0x721, 0x776D), phy(0x729, 0x030A), radio(0x0AB, 0x0040), radio(0x0E7, 0x0D02),
    radio(0x0DF, 0x0020), radio(0x081, 0x000A), radio(0x07F, 0x0204), radio(0x0D4, 0x0000),
    phy(0x722, 0x0002), phy(0x730, 0x0000),
];

/// Gets the measurement ready, with the correction off.
#[rustfmt::skip]
static PREPARE: &[Op] = &[
    phy(0x678, 0x1E7C), phy(0x126, 0x0080), phy(0x122, 0x0080), phy(0x123, 0x0040),
    phy(0x67C, 0x2994), phy(0x127, 0x0000), phy(0x67C, 0x29A4), phy(0x67C, 0x2AA4),
    phy(0x123, 0x0100), phy(0x67C, 0x2AA7), phy(0x67C, 0x2A97), phy(0x67C, 0x2997),
    phy(0x678, 0x1E7D), phy(0x67C, 0x2997), phy(0x121, 0x0085), phy(0x67A, 0x4000),
    phy(0x121, 0x0085), phy(0x123, 0x0000), phy(0x67C, 0x2999), phy(0x127, 0x0000),
    phy(0x128, 0x0000), phy(0x126, 0x0001), phy(0x121, 0x0085),
];

/// Undoes [`LISTEN_TO_SELF`].
#[rustfmt::skip]
static RESTORE: &[Op] = &[
    radio(0x078, 0x001E), radio(0x0AE, 0x0000), radio(0x0B9, 0x098B), radio(0x0B9, 0x088B),
    radio(0x0B0, 0x4A00), radio(0x0B9, 0x0889), radio(0x06D, 0x0000), radio(0x0B9, 0x0888),
    radio(0x0B9, 0x0880), phy(0x1A5, 0x0004), phy(0x1AA, 0x0000), radio(0x081, 0x0008),
    radio(0x0DF, 0x0020), radio(0x0E7, 0x0502), phy(0x401, 0x1111), phy(0x417, 0x0004),
    phy(0x416, 0x000D), phy(0x73E, 0x0000), radio(0x05D, 0x600B), radio(0x062, 0x0002),
    radio(0x062, 0x0000), radio(0x05D, 0x200B), phy(0x720, 0x0380), phy(0x721, 0x5001),
    phy(0x722, 0x0000), phy(0x723, 0x0000), phy(0x724, 0x0000), phy(0x725, 0x0600),
    phy(0x727, 0x0004), phy(0x726, 0x0000), phy(0x728, 0x4080), phy(0x729, 0x0000),
    phy(0x732, 0x0000), phy(0x733, 0x0000), phy(0x730, 0x0000), phy(0x731, 0x0000),
    phy(0x734, 0x0000), phy(0x735, 0x0000), phy(0x737, 0x0000), phy(0x738, 0x0000),
    phy(0x736, 0x0000), phy(0x739, 0x0000), phy(0x73A, 0x0180), phy(0x73B, 0x0000),
    phy(0x73C, 0x0010), phy(0x73D, 0x0000), phy(0x747, 0x0000), phy(0x690, 0x0600),
];

/// Makes the PHY play the samples in [`TONE`] in a loop, once it starts.
#[rustfmt::skip]
static LOOP: &[Op] = &[
    phy(0x471, 0x0002), phy(0x463, 0x004F), phy(0x461, 0xFFFF), phy(0x462, 0x003C),
    phy(0x400, 0x0001), phy(0x460, 0x0000), phy(0x382, 0x0000),
];

/// Starts or stops the tone.
fn play_tone(phy: &mut Phy<'_>, on: bool) {
    const PLAY: PhyReg = PhyReg::new(0x460);
    const START: u16 = 1 << 0;
    const STOP: u16 = 1 << 1;
    const FIFO_CONTROL: PhyReg = PhyReg::new(0x19E);
    // Like the tables, this only takes values with this clock.
    const CLOCK: u16 = 1 << 1;
    phy.mod_phy(FIFO_CONTROL, CLOCK, CLOCK);
    phy.write_phy(PLAY, if on { START } else { STOP });
    phy.mod_phy(FIFO_CONTROL, CLOCK, 0);
    if !on {
        phy.write_phy(PLAY, 0);
    }
}

const CORRECTIONS: u16 = 0x47;
/// How loud each level is, and one divided by that.
const LEVELS: u16 = 0x48;
const TONE: u16 = 0x0E;
/// Of the digital part of the transmitter.
const GAINS: u16 = 0x0C;
/// Where the PHY takes settings for a transmit power step from.
const SEQUENCER: u16 = 0x07;

/// What the PHY does to transmit, as far as the measurement changes it.
struct Transmit {
    /// The steps from receiving to transmitting, and how long each takes (`0x001D_2B74`).
    steps: [u16; 16],
    delays: [u16; 16],
    /// Of the radio.
    gain: [u16; 3],
    digital_gain: [u16; 2],
}

impl Transmit {
    const STEPS: u16 = 0x00;
    const DELAYS: u16 = 0x70;
    const GAIN: [u16; 3] = [0x100, 0x103, 0x106];
    const DIGITAL_GAIN: [u16; 2] = [0x63, 0x73];

    /// Like the normal steps, but without 0x42 and 0x84, which turn the receiver off.
    const KEEP_RECEIVING: Self = Self {
        steps: [
            0x00, 0x01, 0x05, 0x08, 0x02, 0x00, 0x06, 0x03, 0x0F, 0x04, 0x00, 0x35, 0x0F, 0x00,
            0x36, 0x1F,
        ],
        delays: [
            0x08, 0x06, 0x04, 0x04, 0x06, 0x02, 0x10, 0x26, 0x02, 0x05, 0x01, 0x04, 0xFA, 0xFA,
            0x02, 0x01,
        ],
        gain: [0xFF07, 0xF698, 0x0000],
        digital_gain: [0x0050; 2],
    };

    fn read(phy: &mut Phy<'_>) -> Self {
        let mut sequencer = |offset| phy.read_table_u16(SEQUENCER, offset);
        Self {
            steps: core::array::from_fn(|n| sequencer(Self::STEPS + n as u16)),
            delays: core::array::from_fn(|n| sequencer(Self::DELAYS + n as u16)),
            gain: Self::GAIN.map(sequencer),
            digital_gain: Self::DIGITAL_GAIN.map(|offset| phy.read_table_u16(GAINS, offset)),
        }
    }

    fn write(&self, phy: &mut Phy<'_>) {
        phy.write_table_u16(SEQUENCER, Self::STEPS, &self.steps);
        phy.write_table_u16(SEQUENCER, Self::DELAYS, &self.delays);
        for (offset, gain) in Self::GAIN.into_iter().zip(self.gain) {
            phy.write_table_u16(SEQUENCER, offset, &[gain]);
        }
        for (offset, gain) in Self::DIGITAL_GAIN.into_iter().zip(self.digital_gain) {
            phy.write_table_u16(GAINS, offset, &[gain]);
        }
    }
}

const SEQUENCER_MODE: PhyReg = PhyReg::new(0x400);
const SEQUENCER_STATUS: PhyReg = PhyReg::new(0x403);
/// The PHY is still switching to transmit.
const TO_TRANSMIT: u16 = 1 << 0;

const CORRECTION: PhyReg = PhyReg::new(0x678);
const CORRECTION_GAIN: PhyReg = PhyReg::new(0x679);
const POWER_CONTROL: PhyReg = PhyReg::new(0x070);
const MEASURE: PhyReg = PhyReg::new(0x124);
const MEASURING: u16 = 1 << 0;

/// 80 samples of a sine wave, real part in the upper half.
fn tone() -> [u32; 80] {
    /// A quarter of it.
    const QUARTER: [i32; 21] = [
        186, 185, 184, 181, 177, 172, 166, 159, 150, 141, 132, 121, 109, 97, 84, 71, 57, 43, 29,
        15, 0,
    ];
    let cosine = |n: usize| match n % 80 {
        n @ 0..=20 => QUARTER[n],
        n @ 21..=40 => -QUARTER[40 - n],
        n @ 41..=60 => -QUARTER[n - 40],
        n => QUARTER[80 - n],
    };
    core::array::from_fn(|n| {
        let part = |value: i32| value as u32 & 0x3FF;
        part(cosine(n)) << 10 | part(cosine(n + 60))
    })
}

fn write_corrections(phy: &mut Phy<'_>, corrections: &[u32; 64]) {
    const CLOCK: RadioReg = RadioReg::new(0xAB);
    const CLOCK_2: RadioReg = RadioReg::new(0xAC);
    for (index, correction) in (0..).zip(corrections) {
        // The table only takes values with this clock.
        phy.mod_radio(CLOCK, 1, 1);
        phy.write_radio(CLOCK_2, 1);
        phy.write_table_u32(CORRECTIONS, index, core::slice::from_ref(correction));
        phy.mod_radio(CLOCK, 1, 0);
        phy.write_radio(CLOCK_2, 0);
    }
}

/// Uses the corrections in the table.
pub fn enable(phy: &mut Phy<'_>) {
    write_registers(
        phy,
        &[
            // The gain that goes with them, from stock.
            Op::Phy(CORRECTION_GAIN, 0xF308),
            Op::Phy(CORRECTION, 0x1D11),
        ],
    );
}

/// Fills the table of corrections. Returns whether that worked; if not, the PHY corrects nothing.
/// Takes about 25 ms, in which the amplifier is on: only call this where we may send.
pub fn measure(phy: &mut Phy<'_>) -> bool {
    const CCK_HOLD: PhyReg = PhyReg::new(0x339);

    let normal = Transmit::read(phy);
    let power_control = phy.read_phy(POWER_CONTROL);
    let cck_hold = phy.read_phy(CCK_HOLD);
    let correction = phy.read_phy(CORRECTION);
    phy.write_phy(POWER_CONTROL, power_control & 0x1FFF);
    write_corrections(phy, &[0; 64]);
    phy.write_table_u32(LEVELS, 0, &predistortion::LEVELS);
    Transmit::KEEP_RECEIVING.write(phy);
    write_registers(phy, LISTEN_TO_SELF);
    set_rx_isolated(phy, Band::Ghz5, true);
    phy.write_phy(CCK_HOLD, 0);
    reset_baseband(phy);
    write_registers(phy, PREPARE);
    phy.write_table_u32(TONE, 0, &tone());

    let heard = play(phy);

    write_registers(phy, RESTORE);
    phy.write_phy(CORRECTION, correction);
    normal.write(phy);
    set_rx_isolated(phy, Band::Ghz5, false);
    phy.write_phy(CCK_HOLD, cck_hold);
    reset_baseband(phy);
    phy.write_phy(POWER_CONTROL, power_control);

    let corrections = heard.and_then(|heard| predistortion::corrections(&heard));
    if let Some(corrections) = &corrections {
        write_corrections(phy, corrections);
    }
    corrections.is_some()
}

/// Plays the tone and listens to it. `None` if the PHY does not finish.
fn play(phy: &mut Phy<'_>) -> Option<[Heard; STEPS]> {
    reset_baseband(phy);
    write_registers(phy, LOOP);
    play_tone(phy, true);
    // Changing the mode earlier breaks off the steps to transmitting.
    let transmitting = finishes(phy, SEQUENCER_STATUS, TO_TRANSMIT);
    phy.write_phy(SEQUENCER_MODE, 0);
    phy.write_radio(RadioReg::new(0xC4), 4);
    phy.write_radio(RadioReg::new(0xBA), 0);
    let heard = transmitting.then(|| listen(phy)).flatten();
    play_tone(phy, false);
    reset_baseband(phy);
    phy.write_radio(RadioReg::new(0xC4), 0);
    heard
}

/// Measures the tone at each level.
fn listen(phy: &mut Phy<'_>) -> Option<[Heard; STEPS]> {
    let mut heard = [Heard::default(); STEPS];
    let mut wait_us = 0;
    for step in 0..=LAST_STEP {
        // From stock: the first step it uses is played one louder.
        let level = if step == FIRST_STEP { step + 1 } else { step } as u16;
        phy.write_phy(PhyReg::new(0x120), level << 8 | level);
        phy.write_phy(PhyReg::new(0x125), level);
        phy.write_phy(PhyReg::new(0x129), 0);
        // So that the steps do not all start at the same point of the tone.
        wait_us = (wait_us + 23 * step as u32) % 32;
        phy.delay_us(10 + wait_us);
        phy.write_phy(MEASURE, MEASURING);
        // This takes 55 us.
        if !finishes(phy, MEASURE, MEASURING) {
            return None;
        }
        let Some(heard) = step.checked_sub(FIRST_STEP).map(|n| &mut heard[n]) else {
            continue;
        };
        if step >= 20 && step % 2 == 1 {
            phy.delay_us(1000);
        }
        let mut read = |reg| phy.read_phy(PhyReg::new(reg)) as i16;
        *heard = Heard {
            returned: Sample {
                re: read(0x670),
                im: read(0x671),
            },
            sent: Sample {
                re: read(0x674),
                im: read(0x675),
            },
        };
    }
    Some(heard)
}

/// Waits up to 1 ms until the PHY clears a bit.
fn finishes(phy: &mut Phy<'_>, reg: PhyReg, busy: u16) -> bool {
    (0..100).any(|_| {
        phy.delay_us(10);
        phy.read_phy(reg) & busy == 0
    })
}
