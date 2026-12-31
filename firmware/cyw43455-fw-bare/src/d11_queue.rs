//! D11 frame queues: RX FIFO 0 and TX FIFOs, each a DMA64 ring in TCM SRAM.

use crate::d11::{D11Rx, D11Tx};
use crate::dma64::{
    BUF_SIZE, Channel, Disabled, DmaError, Enabled, FrameRing, FrameRingMemory, Ring, RingMemory,
    STATUS_LEN,
};
use crate::mmio::dmb;
use core::slice;
use cyw43455_fw::keys::Seal;
use cyw43455_fw::rate::Series;
use cyw43455_fw::tx::{FrameId, TxFrame, TxStatus};
use heapless::Deque;

/// Receive buffers. More than an aggregate has frames.
const RX_LEN: usize = 48;

#[unsafe(link_section = ".late_buffers")]
static RX_MEMORY: FrameRingMemory<RX_LEN> = FrameRingMemory::new();

/// A received frame as the hardware leaves it.
pub struct RawFrame<'a> {
    pub status: &'a [u8; STATUS_LEN],
    /// Padding, PLCP header, 802.11 frame and check sequence.
    pub data: &'a mut [u8],
}

/// An intact 802.11 frame, without its check sequence.
pub struct Received<'a> {
    pub frame: &'a mut [u8],
    pub rssi: i16,
    /// Only means something for encrypted frames.
    pub seal: Seal,
}

impl<'a> RawFrame<'a> {
    /// `None` if the check sequence was wrong or the frame is cut short.
    pub fn intact(self) -> Option<Received<'a>> {
        const RSSI: usize = 9;
        const RX_STATUS_1: usize = 16;
        const FCS_ERROR: u8 = 1 << 0;
        /// Two bytes in front of the PLCP header align the payload. Frames whose header is not a
        /// multiple of four long, such as QoS data, come without.
        const PADDED: u8 = 1 << 2;
        const PADDING_LEN: usize = 2;
        const PLCP_LEN: usize = 6;
        const DECRYPTED: u8 = 1 << 3;
        const DECRYPT_ERROR: u8 = 1 << 4;
        const FCS_LEN: usize = 4;

        let status = self.status[RX_STATUS_1];
        let padding = if status & PADDED != 0 { PADDING_LEN } else { 0 };
        let end = self.data.len().checked_sub(FCS_LEN)?;
        let frame = self.data.get_mut(padding + PLCP_LEN..end)?;
        (status & FCS_ERROR == 0).then_some(Received {
            frame,
            rssi: i16::from(self.status[RSSI] as i8),
            seal: match status & (DECRYPTED | DECRYPT_ERROR) {
                DECRYPTED => Seal::Opened,
                _ => Seal::Broken,
            },
        })
    }
}

pub struct RxQueue {
    ring: FrameRing<RX_LEN>,
    channel: Channel<D11Rx, Enabled>,
    next: usize,
}

impl RxQueue {
    /// Resets the FIFO and posts every buffer.
    ///
    /// # Safety
    /// The D11 core must be clocked, and no other `RxQueue` may be alive.
    pub unsafe fn start() -> Result<Self, DmaError> {
        let disabled = unsafe { Channel::<D11Rx, Disabled>::reset_rx() }?;
        let ring = unsafe { FrameRing::new(&RX_MEMORY) };
        let channel = unsafe { disabled.enable_rx(ring.address(), STATUS_LEN) }?;
        // One frame stays unposted: CURR == PTR means an empty ring.
        unsafe { channel.write_ptr(ring.ptr_offset(RX_LEN - 1)) };
        Ok(Self {
            ring,
            channel,
            next: 0,
        })
    }

    pub fn channel(&self) -> &Channel<D11Rx, Enabled> {
        &self.channel
    }

    /// Calls `f` with each received frame and recycles its buffer. Handles at most one ring of
    /// buffers, so that a busy channel cannot hold up everything else.
    pub fn drain(&mut self, mut f: impl FnMut(RawFrame)) {
        for _ in 0..RX_LEN {
            if !self.take(&mut f) {
                break;
            }
        }
    }

    /// Passes the next received frame to `f` and recycles its buffer. Returns whether there was
    /// one.
    pub fn take(&mut self, f: impl FnOnce(RawFrame)) -> bool {
        let Some(len) = self.ring.received_len(self.next) else {
            return false;
        };
        let (status, data) = unsafe { self.ring.frame(self.next) };
        if let Some(data) = data.get_mut(..len) {
            f(RawFrame { status, data });
        }
        // The microcode drops longer frames. If one gets here anyway, what follows is its data and
        // must not be taken for the status of another frame.
        for _ in 0..FrameRing::<RX_LEN>::groups(len) {
            self.ring.post(self.next);
            unsafe { self.channel.write_ptr(self.ring.ptr_offset(self.next)) };
            self.next = (self.next + 1) % RX_LEN;
        }
        true
    }
}

/// A frame that has no TX status yet.
#[derive(Clone, Copy)]
struct InFlight {
    id: FrameId,
    /// The rates of a frame that carries data.
    series: Option<Series>,
}

/// One of the MAC's transmit queues, with `N` buffers.
pub struct TxQueue<D: D11Tx, const N: usize> {
    ring: Ring<N>,
    channel: Channel<D, Enabled>,
    next: usize,
    /// Tells frames apart in their TX status.
    sequence: u16,
    /// Oldest first.
    in_flight: Deque<InFlight, N>,
    /// If new frames wait in the ring until [`Self::release`]: how many do.
    held: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxQueueError {
    Full,
    TooLong,
}

impl<D: D11Tx, const N: usize> TxQueue<D, N> {
    /// Fewer than the ring has descriptors, so the ring never fills up.
    pub const CAPACITY: usize = N - 2;

    /// # Safety
    /// Call at most once per queue after the D11 core comes out of reset. The core must be
    /// clocked, and nothing else may use `memory`.
    pub unsafe fn start(memory: &'static RingMemory<N>) -> Result<Self, DmaError> {
        let ring = unsafe { Ring::new(memory) };
        let disabled = unsafe { Channel::<D, Disabled>::idle_after_core_reset() };
        let channel = unsafe { disabled.enable_tx(ring.address()) }?;
        Ok(Self {
            ring,
            channel,
            next: 0,
            sequence: 0,
            in_flight: Deque::new(),
            held: None,
        })
    }

    /// How many more frames can be queued.
    pub fn room(&self) -> usize {
        Self::CAPACITY - self.in_flight.len()
    }

    /// Whether every queued frame has its TX status.
    pub fn is_idle(&self) -> bool {
        self.in_flight.is_empty()
    }

    /// Keeps frames queued from now on in the ring.
    pub fn hold(&mut self) {
        self.held.get_or_insert(0);
    }

    pub fn is_held(&self) -> bool {
        self.held.is_some()
    }

    /// Takes the frames held back out of the queue. New ones still wait.
    pub fn cancel_held(&mut self) {
        let Some(held) = &mut self.held else { return };
        for _ in 0..core::mem::take(held) {
            // They are the last ones, and the hardware does not know about them.
            self.in_flight.pop_back();
            self.next = (self.next + N - 1) % N;
            self.sequence = self.sequence.wrapping_sub(1);
        }
    }

    /// Sends the frames held back.
    pub fn release(&mut self) {
        self.held = None;
        unsafe { self.channel.write_ptr(self.ring.ptr_offset(self.next)) };
    }

    /// Queues a frame. Data frames, for which `is_data` is set, report their rates when they
    /// are done.
    pub fn send(&mut self, frame: &TxFrame, is_data: bool) -> Result<(), TxQueueError> {
        if self.room() == 0 {
            return Err(TxQueueError::Full);
        }
        // Order buffer writes after observing that the hardware is done with the buffer.
        dmb();
        let id = FrameId::new(D::FIFO, self.sequence);
        let buf = self.ring.buf_addr(self.next) as *mut u8;
        let buf = unsafe { slice::from_raw_parts_mut(buf, BUF_SIZE) };
        let lead = frame.lead();
        let len = frame
            .write_to(id, &mut buf[lead..])
            .map_err(|_| TxQueueError::TooLong)?;
        self.sequence = self.sequence.wrapping_add(1);
        // There is room, as checked above.
        let _ = self.in_flight.push_back(InFlight {
            id,
            series: is_data.then_some(frame.rates),
        });
        self.ring.post_tx_part(self.next, lead, len, true, true);
        self.next = (self.next + 1) % N;
        match &mut self.held {
            Some(held) => *held += 1,
            None => unsafe { self.channel.write_ptr(self.ring.ptr_offset(self.next)) },
        }
        Ok(())
    }

    /// Notes that frames are done, together with older ones whose status got lost. Returns their
    /// rates if they carried data.
    pub fn complete(&mut self, status: &TxStatus) -> Option<Series> {
        let is_first = |frame: &InFlight| frame.id == status.frame_id;
        let first = self.in_flight.iter().position(is_first)?;
        let series = self.in_flight.iter().nth(first)?.series;
        for _ in 0..first + status.frames {
            self.in_flight.pop_front();
        }
        series
    }
}
