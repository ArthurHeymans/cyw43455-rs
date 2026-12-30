//! D11 frame queues: RX FIFO 0 and the voice TX FIFO, each a DMA64 ring in TCM SRAM.
//!
//! Both live in the microcode staging area, which is free once `d11::bring_up_and_report`
//! has loaded the microcode.

use crate::d11::{D11Rx, D11Tx};
use crate::dma64::{BUF_SIZE, Channel, Disabled, DmaError, Enabled, RING_LEN, Ring};
use crate::mmio::dmb;
use core::{ptr, slice};
use cyw43455_fw::keys::Seal;
use cyw43455_fw::rate::Series;
use cyw43455_fw::tx::{FrameId, TxFrame};
use heapless::Deque;

const RX_RING_ADDR: usize = 0x0024_4000;
const TX_RING_ADDR: usize = 0x0024_5000;
const RX_BUF_BASE: usize = 0x0024_6000;
const TX_BUF_BASE: usize = 0x0024_E000;

/// Bytes of receive status the hardware puts in front of each frame.
pub const RX_STATUS_LEN: usize = 36;
/// Receive offset stock sets in the DMA channel. Not the same as the length above.
const RX_DMA_OFFSET: usize = 38;

const _: () = {
    assert!(RX_BUF_BASE + RING_LEN * BUF_SIZE <= TX_BUF_BASE);
    assert!(TX_BUF_BASE + RING_LEN * BUF_SIZE <= 0x0025_C000); // 8 KiB left for the stack
};

/// An intact 802.11 frame, without its check sequence.
pub struct Received<'a> {
    pub frame: &'a mut [u8],
    pub rssi: i16,
    /// Only means something for encrypted frames.
    pub seal: Seal,
}

impl<'a> Received<'a> {
    /// Decodes a buffer of [`RxQueue`]. `None` if the check sequence was wrong or the frame is
    /// cut short.
    pub fn from_buffer(buf: &'a mut [u8]) -> Option<Self> {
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

        let status = *buf.get(RX_STATUS_1)?;
        let padding = if status & PADDED != 0 { PADDING_LEN } else { 0 };
        let start = RX_STATUS_LEN + padding + PLCP_LEN;
        let rssi = i16::from(buf[RSSI] as i8);
        let end = buf.len().checked_sub(FCS_LEN)?;
        let frame = buf.get_mut(start..end)?;
        (status & FCS_ERROR == 0).then_some(Self {
            frame,
            rssi,
            seal: match status & (DECRYPTED | DECRYPT_ERROR) {
                DECRYPTED => Seal::Opened,
                _ => Seal::Broken,
            },
        })
    }
}

pub struct RxQueue {
    ring: Ring<RING_LEN>,
    channel: Channel<D11Rx, Enabled>,
    next: usize,
    /// Bytes still to come of a frame that did not fit one buffer, which we drop.
    oversized: usize,
    /// The next buffer is marked filled, but its length still read 0 last time.
    length_missing: bool,
}

impl RxQueue {
    /// Resets the FIFO and posts every buffer.
    ///
    /// # Safety
    /// The D11 core must be clocked, nothing may use the microcode staging area any more, and
    /// no other `RxQueue` may be alive.
    pub unsafe fn start() -> Result<Self, DmaError> {
        let mut ring = unsafe { Ring::new(RX_RING_ADDR, RX_BUF_BASE) };
        let disabled = unsafe { Channel::<D11Rx, Disabled>::reset_rx() }?;
        ring.zero_descs();
        for idx in 0..RING_LEN {
            unsafe { ptr::write_bytes(ring.buf_addr(idx) as *mut u8, 0, BUF_SIZE) };
            ring.post_rx_desc(idx);
        }
        let channel = unsafe { disabled.enable_rx(RX_RING_ADDR as u32, RX_DMA_OFFSET) }?;
        unsafe { channel.write_ptr(ring.ptr_offset(RING_LEN - 1)) };
        Ok(Self {
            ring,
            channel,
            next: 0,
            oversized: 0,
            length_missing: false,
        })
    }

    pub fn channel(&self) -> &Channel<D11Rx, Enabled> {
        &self.channel
    }

    /// Calls `f` with each received buffer (status, PLCP, frame) and recycles it. Handles at
    /// most one ring of buffers, so that a busy channel cannot hold up everything else.
    pub fn drain(&mut self, mut f: impl FnMut(&mut [u8])) {
        for _ in 0..RING_LEN {
            if !self.take(&mut f) {
                break;
            }
        }
    }

    /// Recycles the next filled buffer, after passing it to `f` if it holds a whole frame.
    /// Returns whether there was one.
    pub fn take(&mut self, f: impl FnOnce(&mut [u8])) -> bool {
        match self.ring.idx_from_curr(self.channel.curr_desc_offset()) {
            Some(filled) if filled != self.next => {}
            _ => return false,
        }
        dmb();
        let buf = self.ring.buf_addr(self.next);
        if self.oversized > 0 {
            self.oversized = self.oversized.saturating_sub(BUF_SIZE);
        } else {
            let frame_len = unsafe { ptr::read_volatile(buf as *const u32) } as u16;
            // The descriptor can advance before the length is written. Look once more on
            // the next call, then give the buffer up.
            if frame_len == 0 && !self.length_missing {
                self.length_missing = true;
                return false;
            }
            self.length_missing = false;
            // The length counts everything after the status, padding included.
            let len = RX_STATUS_LEN + usize::from(frame_len);
            self.oversized = len.saturating_sub(BUF_SIZE);
            if frame_len > 0 && self.oversized == 0 {
                f(unsafe { slice::from_raw_parts_mut(buf as *mut u8, len) });
            }
        }
        // Clear the header so a stale length is never read, then hand the buffer back.
        // One descriptor stays unposted: CURR == PTR means an empty ring.
        unsafe { ptr::write_bytes(buf as *mut u8, 0, 64) };
        self.ring.post_rx_desc(self.next);
        unsafe { self.channel.write_ptr(self.ring.ptr_offset(self.next)) };
        self.next = (self.next + 1) % RING_LEN;
        true
    }
}

pub struct TxQueue {
    ring: Ring<RING_LEN>,
    channel: Channel<D11Tx, Enabled>,
    next: usize,
    /// Tells frames apart in their TX status.
    sequence: u16,
    /// Frames without a TX status yet, oldest first, and the rates of those that carry data.
    in_flight: Deque<(FrameId, Option<Series>), { Self::CAPACITY }>,
    /// Whether new frames wait in the ring until [`Self::release`].
    held: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxQueueError {
    Full,
    TooLong,
}

impl TxQueue {
    /// Fewer than the ring has descriptors, so the ring never fills up.
    pub const CAPACITY: usize = RING_LEN - 2;

    /// # Safety
    /// Call at most once after the D11 core comes out of reset. The core must be clocked, and
    /// nothing may use the microcode staging area any more.
    pub unsafe fn start() -> Result<Self, DmaError> {
        let mut ring = unsafe { Ring::new(TX_RING_ADDR, TX_BUF_BASE) };
        let disabled = unsafe { Channel::<D11Tx, Disabled>::idle_after_core_reset() };
        ring.zero_descs();
        let channel = unsafe { disabled.enable_tx(TX_RING_ADDR as u32) }?;
        Ok(Self {
            ring,
            channel,
            next: 0,
            sequence: 0,
            in_flight: Deque::new(),
            held: false,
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
        self.held = true;
    }

    pub fn is_held(&self) -> bool {
        self.held
    }

    /// Sends the frames held back.
    pub fn release(&mut self) {
        self.held = false;
        unsafe { self.channel.write_ptr(self.ring.ptr_offset(self.next)) };
    }

    /// Queues a frame. Data frames, for which `is_data` is set, report their rates when they are
    /// done.
    pub fn send(&mut self, frame: &TxFrame, is_data: bool) -> Result<(), TxQueueError> {
        if self.room() == 0 {
            return Err(TxQueueError::Full);
        }
        // Order buffer writes after observing that the hardware is done with the buffer.
        dmb();
        let id = FrameId::new(D11Tx::FIFO, self.sequence);
        let buf = self.ring.buf_addr(self.next) as *mut u8;
        let buf = unsafe { slice::from_raw_parts_mut(buf, BUF_SIZE) };
        let len = frame.write_to(id, buf).map_err(|_| TxQueueError::TooLong)?;
        self.sequence = self.sequence.wrapping_add(1);
        // There is room, as checked above.
        let _ = self
            .in_flight
            .push_back((id, is_data.then_some(frame.rates)));
        self.ring.post_tx_desc(self.next, len);
        self.next = (self.next + 1) % RING_LEN;
        if !self.held {
            unsafe { self.channel.write_ptr(self.ring.ptr_offset(self.next)) };
        }
        Ok(())
    }

    /// Notes that a frame is done, together with older ones whose status got lost. Returns its
    /// rates if it carried data.
    pub fn complete(&mut self, id: FrameId) -> Option<Series> {
        if !self.in_flight.iter().any(|&(other, _)| other == id) {
            return None;
        }
        while let Some((done, rate)) = self.in_flight.pop_front() {
            if done == id {
                return rate;
            }
        }
        None
    }
}
