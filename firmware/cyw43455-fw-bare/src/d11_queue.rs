//! D11 frame queues: RX FIFO 0 and the voice TX FIFO, each a DMA64 ring in TCM SRAM.
//!
//! Both live in the microcode staging area, which is free once `d11::bring_up_and_report`
//! has loaded the microcode.

use crate::d11::{D11Rx, D11Tx};
use crate::dma64::{BUF_SIZE, Channel, Disabled, DmaError, Enabled, RING_LEN, Ring};
use crate::mmio::dmb;
use core::{ptr, slice};
use cyw43455_fw::tx::{FrameId, ProbeRequest, TxBuildError};

const RX_RING_ADDR: usize = 0x0024_4000;
const TX_RING_ADDR: usize = 0x0024_5000;
const RX_BUF_BASE: usize = 0x0024_6000;
const TX_BUF_BASE: usize = 0x0024_E000;

/// Bytes of receive status the hardware puts in front of each frame.
pub const RX_STATUS_LEN: usize = 38;
/// The 802.11 header follows the receive status and a 6-byte PLCP header.
pub const MAC_HDR_OFFSET: usize = RX_STATUS_LEN + 6;

const _: () = {
    assert!(RX_BUF_BASE + RING_LEN * BUF_SIZE <= TX_BUF_BASE);
    assert!(TX_BUF_BASE + RING_LEN * BUF_SIZE <= 0x0025_C000); // 8 KiB left for the stack
};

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
        let channel = unsafe { disabled.enable_rx(RX_RING_ADDR as u32, RX_STATUS_LEN) }?;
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
    pub fn drain(&mut self, mut f: impl FnMut(&[u8])) {
        for _ in 0..RING_LEN {
            match self.ring.idx_from_curr(self.channel.curr_desc_offset()) {
                Some(filled) if filled != self.next => {}
                _ => break,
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
                    break;
                }
                self.length_missing = false;
                let len = RX_STATUS_LEN + usize::from(frame_len);
                self.oversized = len.saturating_sub(BUF_SIZE);
                if frame_len > 0 && self.oversized == 0 {
                    f(unsafe { slice::from_raw_parts(buf as *const u8, len) });
                }
            }
            // Clear the header so a stale length is never read, then hand the buffer back.
            // One descriptor stays unposted: CURR == PTR means an empty ring.
            unsafe { ptr::write_bytes(buf as *mut u8, 0, 64) };
            self.ring.post_rx_desc(self.next);
            unsafe { self.channel.write_ptr(self.ring.ptr_offset(self.next)) };
            self.next = (self.next + 1) % RING_LEN;
        }
    }
}

pub struct TxQueue {
    ring: Ring<RING_LEN>,
    channel: Channel<D11Tx, Enabled>,
    next: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxQueueError {
    Full,
    /// The channel does not point into our ring.
    Dma,
    Frame(TxBuildError),
}

impl TxQueue {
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
        })
    }

    /// Queues a frame and returns the ID its TX status will carry.
    pub fn send(&mut self, request: &ProbeRequest) -> Result<FrameId, TxQueueError> {
        if !self
            .ring
            .has_space(self.next, self.channel.curr_desc_offset())
            .ok_or(TxQueueError::Dma)?
        {
            return Err(TxQueueError::Full);
        }
        // Order buffer writes after observing that the hardware is done with the buffer.
        dmb();
        let buf = self.ring.buf_addr(self.next) as *mut u8;
        let len = request
            .write_to(D11Tx::FIFO, unsafe {
                slice::from_raw_parts_mut(buf, BUF_SIZE)
            })
            .map_err(TxQueueError::Frame)?;
        self.ring.post_tx_desc(self.next, len);
        self.next = (self.next + 1) % RING_LEN;
        unsafe { self.channel.write_ptr(self.ring.ptr_offset(self.next)) };
        Ok(FrameId::new(D11Tx::FIFO, request.sequence))
    }
}
