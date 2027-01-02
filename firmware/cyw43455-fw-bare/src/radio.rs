//! The radio with its frame queues, tuned to a channel.

use crate::boot::read_pmccntr;
use crate::d11::{
    BestEffort, CYCLES_PER_US, D11Core, D11Error, D11Tx, RxEnabled, Suspended, Voice,
};
use crate::d11_queue::{InFlight, Received, RxQueue, TxQueue, TxQueueError};
use crate::dma64::RingMemory;
use crate::log;
use crate::phy::{self, PhyError};
use crate::pmu;
use crate::predistortion;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};
use cyw43455_fw::dot11::MacAddr;
use cyw43455_fw::keys::Slot;
use cyw43455_fw::power_save::Schedule;
use cyw43455_fw::scan::Channel;
use cyw43455_fw::spectrum::{Spectrum, Width};
use cyw43455_fw::station::Millis;
use cyw43455_fw::tx::{FrameId, TxFrame, TxStatus};

const URGENT_LEN: usize = 8;
/// Two full aggregates.
const DATA_LEN: usize = 66;

#[unsafe(link_section = ".buffers")]
static URGENT_MEMORY: RingMemory<URGENT_LEN> = RingMemory::new();
#[unsafe(link_section = ".buffers")]
static DATA_MEMORY: RingMemory<DATA_LEN> = RingMemory::new();

/// Whose frames to receive.
#[derive(Clone, Copy)]
pub struct Addresses {
    /// Ours. Frames for it get acknowledged.
    pub station: MacAddr,
    /// The access point whose frames to everyone we want.
    pub access_point: Option<MacAddr>,
}

/// What the receiver makes of the channel.
enum Listening {
    Normal,
    /// Since this time, in CPU cycles, it has heard nothing but energy.
    Energy(u32),
    /// It still does after a restart, so the energy is real.
    Restarted,
}

struct Queues {
    rx: RxQueue,
    /// For management frames and the key exchange.
    urgent: TxQueue<Voice, URGENT_LEN>,
    data: TxQueue<BestEffort, DATA_LEN>,
}

/// Too large for the stack, where each change of the channel would move them.
struct QueuesPlace(UnsafeCell<MaybeUninit<Queues>>);

// Guarded by `QUEUES_TAKEN` so `Radio::start` hands it out at most once.
unsafe impl Sync for QueuesPlace {}

static QUEUES: QueuesPlace = QueuesPlace(UnsafeCell::new(MaybeUninit::uninit()));
static QUEUES_TAKEN: AtomicBool = AtomicBool::new(false);

pub struct Radio {
    core: D11Core<RxEnabled>,
    queues: &'static mut Queues,
    spectrum: Spectrum,
    listening: Listening,
    /// Where the corrections in the PHY are from.
    corrected: Option<Spectrum>,
    rest: Rest,
}

/// Whether the radio sleeps, between beacons or until we need it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rest {
    Awake,
    /// Our frames say that we sleep, but we do not yet.
    Announced,
    Asleep,
}

impl Radio {
    /// Sets up the radio and listens.
    pub fn start(
        mut core: D11Core<Suspended>,
        spectrum: Spectrum,
        addresses: Addresses,
    ) -> Result<Self, PhyError> {
        // One core, and nothing here runs from an interrupt. Plain load/store avoids
        // `ldrexb`/`strexb` on Shareable RAM (matching `reorder::take_sessions` and `dma64::take_joined`).
        assert!(
            !QUEUES_TAKEN.load(Ordering::Relaxed),
            "Radio::start called more than once"
        );
        QUEUES_TAKEN.store(true, Ordering::Relaxed);
        phy::init(&mut core)?;
        let rx = unsafe { RxQueue::start() }.map_err(|_| PhyError::DmaError)?;
        let urgent = unsafe { TxQueue::start(&URGENT_MEMORY) }.map_err(|_| PhyError::DmaError)?;
        let data = unsafe { TxQueue::start(&DATA_MEMORY) }.map_err(|_| PhyError::DmaError)?;
        Self::prepare(&mut core, spectrum, addresses)?;
        // Checked above: `QUEUES` is only handed out once.
        let place = unsafe { &mut *QUEUES.0.get() };
        Ok(Self {
            core: core.enable_rx(),
            queues: place.write(Queues { rx, urgent, data }),
            spectrum,
            listening: Listening::Normal,
            corrected: None,
            rest: Rest::Awake,
        })
    }

    fn prepare(
        core: &mut D11Core<Suspended>,
        spectrum: Spectrum,
        addresses: Addresses,
    ) -> Result<(), PhyError> {
        phy::tune(core, spectrum)?;
        core.set_station_address(addresses.station);
        core.set_access_point(addresses.access_point);
        core.set_access_timing(true);
        core.answer_at_basic_rates();
        Ok(())
    }

    /// Moves to another channel. What was received before is dropped.
    pub fn tune(
        mut self,
        spectrum: Spectrum,
        addresses: Addresses,
        may_send: bool,
    ) -> Result<Self, PhyError> {
        if !self.wake() {
            return Err(PhyError::MacSuspendTimeout);
        }
        let mut core = self
            .core
            .disable_rx()
            .map_err(|_| PhyError::MacSuspendTimeout)?;
        Self::prepare(&mut core, spectrum, addresses)?;
        let mut corrected = self.corrected;
        // Only the dense schemes that need a wide block need this. The station only asks for one
        // when it has a link there. After a failure, or if we may not send now, the rate control
        // leaves out what does not arrive, and the next change of channel tries again.
        if spectrum.width() == Width::Mhz80 {
            let phy = &mut core.phy();
            if corrected != Some(spectrum) {
                corrected = (may_send && predistortion::measure(phy)).then_some(spectrum);
                log!("radio: amplifier corrected: {}", corrected.is_some());
            }
            if corrected.is_some() {
                predistortion::enable(phy);
            }
        }
        // By now the last frame has arrived in memory.
        self.queues.rx.drain(|_| {});
        Ok(Self {
            core: core.enable_rx(),
            spectrum,
            listening: Listening::Normal,
            corrected,
            ..self
        })
    }

    /// Queues a frame that tells the access point that we sleep. Any other frame takes that back.
    pub fn announce_sleep(&mut self, frame: &TxFrame) -> Result<FrameId, TxQueueError> {
        if !self.wake() {
            return Err(TxQueueError::Asleep);
        }
        self.rest = Rest::Announced;
        self.core.announce_sleep();
        self.queues.urgent.send(frame, false)
    }

    /// Sleeps between beacons until there is something to do. Stays awake unless the last frame
    /// announced that, see [`Self::is_awake`].
    pub fn sleep(&mut self, schedule: Schedule, now: Millis) {
        if self.rest == Rest::Announced && self.is_idle() {
            self.rest = Rest::Asleep;
            self.core.sleep(schedule, now);
            pmu::set_sleeping(true);
        }
    }

    /// Sleeps until there is something to do. Only without an access point.
    pub fn sleep_until_needed(&mut self) {
        if self.rest == Rest::Awake && self.is_idle() {
            self.rest = Rest::Asleep;
            self.core.sleep_until_woken();
            pmu::set_sleeping(true);
        }
    }

    /// Clears what ends a halt of the CPU.
    pub fn acknowledge(&mut self) {
        self.core.acknowledge();
    }

    /// Whether nothing happens until a beacon is due, or until we wake the radio up.
    pub fn is_quiet(&self) -> bool {
        // In this order: no frame arrives once the microcode sleeps.
        self.rest == Rest::Asleep && self.core.is_sleeping() && self.queues.rx.is_empty()
    }

    pub fn is_awake(&self) -> bool {
        self.rest == Rest::Awake
    }

    /// Returns whether the radio is awake now. If not, it is of no use any more.
    #[must_use]
    pub fn wake(&mut self) -> bool {
        if self.rest == Rest::Awake {
            return true;
        }
        pmu::set_sleeping(false);
        if !self.core.wake() {
            log!("radio: does not wake up");
            return false;
        }
        self.rest = Rest::Awake;
        true
    }

    /// Loads a key into the hardware. Returns `false` if the radio could not wake or the key
    /// table offset in SHM was out of range.
    #[must_use]
    pub fn set_key(&mut self, slot: Slot, peer: MacAddr, key: &[u8; 16]) -> bool {
        if !self.wake() {
            return false;
        }
        if self.core.set_key(slot, peer, key).is_err() {
            log!("radio: key table offset out of range");
            return false;
        }
        true
    }

    /// Stops using a key for received frames.
    pub fn remove_key(&mut self, slot: Slot, peer: MacAddr) {
        if !self.wake() {
            return;
        }
        self.core.remove_key(slot, peer);
    }

    /// Changes whose frames to receive, on the channel we are on.
    pub fn set_access_point(&mut self, bssid: Option<MacAddr>) {
        if !self.wake() {
            return;
        }
        self.core.set_access_point(bssid);
    }

    pub fn spectrum(&self) -> Spectrum {
        self.spectrum
    }

    /// Where beacons come from.
    pub fn channel(&self) -> Channel {
        self.spectrum.primary()
    }

    /// Passes the next received frame to `f` if it is intact. Returns whether there was one.
    pub fn receive(&mut self, f: impl FnOnce(Received<'_>)) -> bool {
        self.queues.rx.take(|raw| {
            if let Some(received) = raw.intact() {
                f(received);
            }
        })
    }

    /// Frees a receiver that got stuck. Call this often.
    ///
    /// After a strong frame, the receiver at times keeps the gain it had for that. Its own noise
    /// then looks like a busy channel, for up to 60 ms, and we neither send nor answer.
    pub fn keep_receiver_going(&mut self) {
        /// Longer than what comes before the start of a frame is recognized.
        const LIMIT: u32 = 150 * CYCLES_PER_US;
        if self.rest == Rest::Asleep {
            return;
        }
        let now = read_pmccntr();
        self.listening = match (self.core.hears_only_energy(), &self.listening) {
            (false, _) => Listening::Normal,
            (true, Listening::Normal) => Listening::Energy(now),
            (true, &Listening::Energy(since)) if now.wrapping_sub(since) > LIMIT => {
                self.core.restart_receiver();
                Listening::Restarted
            }
            (true, _) => return,
        };
    }

    /// How many more data frames can be queued.
    pub fn room(&self) -> usize {
        self.queues.data.room()
    }

    /// Whether every queued frame is done.
    pub fn is_idle(&self) -> bool {
        self.queues.urgent.is_idle() && self.queues.data.is_idle()
    }

    /// Keeps frames queued from now on until [`Self::release`].
    pub fn hold(&mut self) {
        self.queues.urgent.hold();
        self.queues.data.hold();
    }

    pub fn is_held(&self) -> bool {
        self.queues.data.is_held()
    }

    /// Takes the frames held back out of the queues.
    pub fn cancel_held(&mut self) {
        self.queues.urgent.cancel_held();
        self.queues.data.cancel_held();
    }

    /// Sends the frames held back.
    pub fn release(&mut self) {
        self.queues.urgent.release();
        self.queues.data.release();
    }

    /// Queues a frame for the channel we are on in a scan, while others wait until we are back.
    pub fn send_away(&mut self, frame: &TxFrame) -> Result<FrameId, TxQueueError> {
        if !self.wake() {
            return Err(TxQueueError::Asleep);
        }
        self.queues.urgent.send_now(frame)
    }

    /// Queues a frame ahead of data.
    pub fn send_urgent(&mut self, frame: &TxFrame) -> Result<FrameId, TxQueueError> {
        if !self.wake() {
            return Err(TxQueueError::Asleep);
        }
        self.queues.urgent.send(frame, false)
    }

    pub fn send_data(&mut self, frame: &TxFrame) -> Result<FrameId, TxQueueError> {
        if !self.wake() {
            return Err(TxQueueError::Asleep);
        }
        self.queues.data.send(frame, true)
    }

    /// The next status of a frame that is done, with the frame if we waited for it.
    pub fn take_tx_status(&mut self) -> Result<Option<(TxStatus, Option<InFlight>)>, D11Error> {
        let status = self.core.take_tx_status()?;
        Ok(status.map(|status| {
            let frame = match status.frame_id.is_on(BestEffort::FIFO) {
                true => self.queues.data.complete(&status),
                false => self.queues.urgent.complete(&status),
            };
            (status, frame)
        }))
    }
}
