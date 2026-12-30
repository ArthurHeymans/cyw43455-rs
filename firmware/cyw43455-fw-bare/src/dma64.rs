//! Broadcom DMA64 descriptor ring and typestate channel driver for SDIO core rev 21.

use crate::mmio::{RegisterWindow, SDIODEV, dmb};
use core::marker::PhantomData;
use core::num::NonZeroUsize;
use core::ptr;
use cyw43455_fw::sdpcm::{RX_HW_HDR_LEN, RXF_ERR_MASK};
use cyw43455_regs::{
    D64DescCtrl1, D64DescCtrl2, D64RxCtrl, D64Status0, D64Status1, D64TxCtrl, dma64,
};
use tock_registers::LocalRegisterCopy;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Dma64Desc {
    pub ctrl1: u32,
    pub ctrl2: u32,
    pub addrlow: u32,
    pub addrhigh: u32,
}

/// Fixed TCM SRAM layout for SDIO F2 DMA64 rings and packet buffers.
/// Rings are 8 KiB aligned and live well above firmware code/rodata and below
/// the main stack (`0x0025_E000`) and telemetry (`0x0025_F000`).
pub const TX_RING_ADDR: usize = 0x0023_0000;
pub const RX_RING_ADDR: usize = 0x0023_2000;
pub const TX_BUF_BASE: usize = 0x0023_4000;
pub const RX_BUF_BASE: usize = 0x0023_C000;
pub const RING_LEN: usize = 16;
pub const BUF_SIZE: usize = 2048;

const MAX_ZERO_LEN_RETRIES: u32 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaError {
    Timeout,
}

pub trait Direction {
    const BASE: usize;
    fn window() -> &'static RegisterWindow;
}

pub trait TxDirection: Direction {}
pub trait RxDirection: Direction {}

pub struct Tx;
pub struct Rx;

impl TxDirection for Tx {}
impl RxDirection for Rx {}

impl Direction for Tx {
    const BASE: usize = 0x1800_4200;
    fn window() -> &'static RegisterWindow {
        &SDIODEV
    }
}

impl Direction for Rx {
    const BASE: usize = 0x1800_4220;
    fn window() -> &'static RegisterWindow {
        &SDIODEV
    }
}

pub struct Disabled;
pub struct Enabled;

pub struct Channel<D: Direction, S> {
    _dir: PhantomData<D>,
    _state: PhantomData<S>,
}

enum RxState {
    Header,
    Discard { remaining: NonZeroUsize },
}

/// What became of a received frame.
pub enum Response {
    /// The send buffer holds an answer of this length.
    Reply(usize),
    /// Handled, no answer.
    Done,
    /// Not handled. Offer the frame again next time.
    Later,
    Malformed,
}

pub enum RxOutcome {
    Empty,
    Handled,
    Sent,
    RxError,
    Dropped,
    Stalled,
}

fn wait_state<D: Direction>(target: D64Status0::STATE::Value) -> Result<(), DmaError> {
    let win = D::window();
    for _ in 0..50_000 {
        let s = LocalRegisterCopy::<u32, D64Status0::Register>::new(
            win.read32(D::BASE + dma64::STATUS0_OFFSET),
        );
        if s.read_as_enum(D64Status0::STATE) == Some(target) {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(DmaError::Timeout)
}

impl Channel<Tx, Disabled> {
    /// Stops the SDIO TX channel, which may still run when we take over the chip.
    ///
    /// Only for SDIO: the same suspend write to a D11 channel kills its TX queue until the
    /// next core reset. The queue still takes frames but never sends them.
    ///
    /// # Safety
    /// Caller must hold exclusive ownership of `Tx::BASE`.
    pub unsafe fn reset_tx() -> Result<Self, DmaError> {
        let win = Tx::window();
        unsafe {
            win.write_dma32(Tx::BASE + dma64::CONTROL_OFFSET, D64TxCtrl::SE::SET.value);
        }
        let mut suspended = false;
        for _ in 0..50_000 {
            let s = LocalRegisterCopy::<u32, D64Status0::Register>::new(
                win.read32(Tx::BASE + dma64::STATUS0_OFFSET),
            );
            match s.read_as_enum(D64Status0::STATE) {
                Some(D64Status0::STATE::Value::Disabled)
                | Some(D64Status0::STATE::Value::Idle)
                | Some(D64Status0::STATE::Value::Stopped) => {
                    suspended = true;
                    break;
                }
                _ => core::hint::spin_loop(),
            }
        }
        if !suspended {
            return Err(DmaError::Timeout);
        }
        unsafe {
            win.write_dma32(Tx::BASE + dma64::CONTROL_OFFSET, 0);
        }
        wait_state::<Tx>(D64Status0::STATE::Value::Disabled)?;
        Ok(Self {
            _dir: PhantomData,
            _state: PhantomData,
        })
    }
}

impl<D: TxDirection> Channel<D, Disabled> {
    /// Takes a channel that is idle because its core just came out of reset.
    ///
    /// # Safety
    /// The channel must not have been started since, and the caller must own it.
    pub const unsafe fn idle_after_core_reset() -> Self {
        Self {
            _dir: PhantomData,
            _state: PhantomData,
        }
    }

    /// Programs `ADDRLOW`/`ADDRHIGH` while disabled, enables `XE | PD | BL=Burst64`,
    /// and waits for `STATE == Idle`.
    ///
    /// # Safety
    /// `ring_addr` must point to a valid zeroed/initialized TX descriptor ring of `RING_LEN`.
    pub unsafe fn enable_tx(self, ring_addr: u32) -> Result<Channel<D, Enabled>, DmaError> {
        let win = D::window();
        dmb();
        unsafe {
            win.write_dma32(D::BASE + dma64::ADDRLOW_OFFSET, ring_addr);
            win.write_dma32(D::BASE + dma64::ADDRHIGH_OFFSET, 0);
            let ctrl = (D64TxCtrl::XE::SET + D64TxCtrl::PD::SET + D64TxCtrl::BL::Burst64).value;
            win.write_dma32(D::BASE + dma64::CONTROL_OFFSET, ctrl);
        }
        wait_state::<D>(D64Status0::STATE::Value::Idle)?;
        Ok(Channel {
            _dir: PhantomData,
            _state: PhantomData,
        })
    }
}

impl<D: RxDirection> Channel<D, Disabled> {
    /// Resets a DMA64 RX channel (`SDIO` or `D11`).
    ///
    /// # Safety
    /// Caller must hold exclusive ownership of `D::BASE`.
    pub unsafe fn reset_rx() -> Result<Self, DmaError> {
        let win = D::window();
        unsafe {
            win.write_dma32(D::BASE + dma64::CONTROL_OFFSET, 0);
        }
        wait_state::<D>(D64Status0::STATE::Value::Disabled)?;
        Ok(Self {
            _dir: PhantomData,
            _state: PhantomData,
        })
    }

    /// Programs `ADDRLOW`/`ADDRHIGH` while disabled, enables `RE | PD | RO | BL=Burst64`,
    /// and waits for `STATE == Idle`. Caller must populate RX descriptors before calling.
    ///
    /// # Safety
    /// `ring_addr` must point to a populated RX descriptor ring of `RING_LEN` entries.
    pub unsafe fn enable_rx(
        self,
        ring_addr: u32,
        rx_offset: usize,
    ) -> Result<Channel<D, Enabled>, DmaError> {
        let win = D::window();
        dmb();
        unsafe {
            win.write_dma32(D::BASE + dma64::ADDRLOW_OFFSET, ring_addr);
            win.write_dma32(D::BASE + dma64::ADDRHIGH_OFFSET, 0);
            let ctrl = (D64RxCtrl::RE::SET
                + D64RxCtrl::PD::SET
                + D64RxCtrl::RO.val(rx_offset as u32)
                + D64RxCtrl::BL::Burst64)
                .value;
            win.write_dma32(D::BASE + dma64::CONTROL_OFFSET, ctrl);
        }
        wait_state::<D>(D64Status0::STATE::Value::Idle)?;
        Ok(Channel {
            _dir: PhantomData,
            _state: PhantomData,
        })
    }
}

impl<D: Direction> Channel<D, Enabled> {
    #[inline]
    pub fn control(&self) -> u32 {
        D::window().read32(D::BASE + dma64::CONTROL_OFFSET)
    }

    #[inline]
    pub fn status0(&self) -> u32 {
        D::window().read32(D::BASE + dma64::STATUS0_OFFSET)
    }

    #[inline]
    pub fn status1(&self) -> u32 {
        D::window().read32(D::BASE + dma64::STATUS1_OFFSET)
    }

    #[inline]
    pub fn curr_desc_offset(&self) -> usize {
        let s0 = LocalRegisterCopy::<u32, D64Status0::Register>::new(self.status0());
        s0.read(D64Status0::CURR_DESC) as usize
    }

    #[inline]
    pub fn has_error(&self) -> bool {
        let s1 = LocalRegisterCopy::<u32, D64Status1::Register>::new(self.status1());
        s1.read(D64Status1::ERROR) != 0
    }

    /// Publishes descriptor/buffer writes with `dmb()` and updates `PTR`.
    ///
    /// # Safety
    /// All descriptors up to `ptr_off` must be valid and point to valid buffers.
    #[inline]
    pub unsafe fn write_ptr(&self, ptr_off: u16) {
        dmb();
        unsafe {
            D::window().write_dma32(D::BASE + dma64::PTR_OFFSET, ptr_off as u32);
        }
    }
}

/// Fixed-size DMA64 descriptor ring owning descriptors and buffers in TCM SRAM.
/// Enforces at most `N - 1` posted descriptors so `CURR == PTR` unambiguously means empty.
pub struct Ring<const N: usize> {
    desc_base: usize,
    buf_base: usize,
    /// Buffer that belongs to descriptor 0.
    first_buf: usize,
}

impl<const N: usize> Ring<N> {
    /// # Safety
    /// `desc_base` and `buf_base` must be exclusive, non-overlapping SRAM ranges sized for `N`.
    pub const unsafe fn new(desc_base: usize, buf_base: usize) -> Self {
        Self {
            desc_base,
            buf_base,
            first_buf: 0,
        }
    }

    #[inline]
    pub fn ptr_offset(&self, idx: usize) -> u16 {
        ((self.desc_base + (idx % N) * dma64::DESC_SIZE) & 0xFFFF) as u16
    }

    #[inline]
    pub fn idx_from_curr(&self, curr_off: usize) -> Option<usize> {
        let base_off = self.desc_base & 0xFFFF;
        let delta = curr_off.wrapping_sub(base_off) & 0xFFFF;
        if !delta.is_multiple_of(dma64::DESC_SIZE) {
            return None;
        }
        let idx = delta / dma64::DESC_SIZE;
        (idx < N).then_some(idx)
    }

    /// Whether descriptor `next` can be filled, given the channel's current descriptor. One
    /// stays free, because a full ring would look empty. `None` if `curr_off` is not in the ring.
    pub fn has_space(&self, next: usize, curr_off: usize) -> Option<bool> {
        self.idx_from_curr(curr_off)
            .map(|busy| (next + 1) % N != busy)
    }

    #[inline]
    pub fn buf_addr(&self, idx: usize) -> usize {
        self.buf_base + ((idx + self.first_buf) % N) * BUF_SIZE
    }

    #[inline]
    fn desc_ptr(&self, idx: usize) -> *mut Dma64Desc {
        (self.desc_base + (idx % N) * dma64::DESC_SIZE) as *mut Dma64Desc
    }

    pub fn zero_descs(&mut self) {
        unsafe {
            ptr::write_bytes(self.desc_base as *mut u8, 0, N * dma64::DESC_SIZE);
        }
    }

    /// # Safety
    /// `buf_addr` must point to a valid buffer of at least `ctrl2 & BC` bytes owned by this ring.
    pub unsafe fn write_desc(&mut self, idx: usize, ctrl1: u32, ctrl2: u32, buf_addr: u32) {
        let dst = self.desc_ptr(idx);
        unsafe {
            ptr::write_volatile(&raw mut (*dst).addrlow, buf_addr);
            ptr::write_volatile(&raw mut (*dst).addrhigh, 0);
            ptr::write_volatile(&raw mut (*dst).ctrl1, ctrl1);
            ptr::write_volatile(&raw mut (*dst).ctrl2, ctrl2);
        }
    }

    pub fn post_rx_desc(&mut self, idx: usize) {
        let mut c1 = 0u32;
        if idx == N - 1 {
            c1 |= D64DescCtrl1::EOT::SET.value;
        }
        let c2 = (BUF_SIZE as u32) & D64DescCtrl2::BC.mask;
        unsafe {
            self.write_desc(idx, c1, c2, self.buf_addr(idx) as u32);
        }
    }

    /// Length of the frame last posted at `idx`, 0 if there was none.
    pub fn posted_len(&self, idx: usize) -> usize {
        let ctrl2 = unsafe { ptr::read_volatile(&raw const (*self.desc_ptr(idx)).ctrl2) };
        (ctrl2 & D64DescCtrl2::BC.mask) as usize
    }

    /// Posts a single-descriptor TX frame (`SOF | EOF | IOC | [EOT]`, `len` bytes),
    /// matching stock `dma_txfast` (`0x0019_D9C0`: `0xE000_0000`).
    pub fn post_tx_desc(&mut self, idx: usize, len: usize) {
        assert!(len <= BUF_SIZE);
        let mut c1 = D64DescCtrl1::SOF::SET.value
            | D64DescCtrl1::EOF::SET.value
            | D64DescCtrl1::IOC::SET.value;
        if idx == N - 1 {
            c1 |= D64DescCtrl1::EOT::SET.value;
        }
        let c2 = (len as u32) & D64DescCtrl2::BC.mask;
        unsafe {
            self.write_desc(idx, c1, c2, self.buf_addr(idx) as u32);
        }
    }
}

/// Why a frame was not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// All buffers wait for the host. Try again later.
    Full,
    /// The frame is empty or does not fit a buffer.
    BadLength,
}

pub struct SdioDma {
    tx: Channel<Tx, Enabled>,
    rx: Channel<Rx, Enabled>,
    tx_ring: Ring<RING_LEN>,
    rx_ring: Ring<RING_LEN>,
    tx_out: usize,
    rx_in: usize,
    rx_offset: usize,
    rx_state: RxState,
    zero_len_retries: u32,
}

impl SdioDma {
    /// Initializes SDIO F2 TX and RX DMA64 rings.
    ///
    /// # Safety
    /// Must only be called once (exclusive ownership of `XMT0`, `RCV0`, and the fixed TCM rings).
    pub unsafe fn init(rx_offset: usize) -> Result<Self, DmaError> {
        let tx_dis = unsafe { Channel::<Tx, Disabled>::reset_tx()? };
        let rx_dis = unsafe { Channel::<Rx, Disabled>::reset_rx()? };

        let mut tx_ring = unsafe { Ring::<RING_LEN>::new(TX_RING_ADDR, TX_BUF_BASE) };
        let mut rx_ring = unsafe { Ring::<RING_LEN>::new(RX_RING_ADDR, RX_BUF_BASE) };
        tx_ring.zero_descs();
        rx_ring.zero_descs();

        // Populate RX descriptors BEFORE enabling RE.
        for i in 0..RING_LEN {
            rx_ring.post_rx_desc(i);
        }

        let rx = unsafe { rx_dis.enable_rx(RX_RING_ADDR as u32, rx_offset)? };
        // Post N - 1 descriptors (`PTR = idx N - 1`, leaving one empty gap).
        unsafe {
            rx.write_ptr(rx_ring.ptr_offset(RING_LEN - 1));
        }

        let tx = unsafe { tx_dis.enable_tx(TX_RING_ADDR as u32)? };

        Ok(Self {
            tx,
            rx,
            tx_ring,
            rx_ring,
            tx_out: 0,
            rx_in: 0,
            rx_offset,
            rx_state: RxState::Header,
            zero_len_retries: 0,
        })
    }

    /// Resets both queues.
    ///
    /// # Safety
    /// Nothing may use the queues afterwards.
    pub unsafe fn stop() {
        // Best effort: nobody is left to report a timeout to.
        let _ = unsafe { Channel::<Rx, Disabled>::reset_rx() };
        let _ = unsafe { Channel::<Tx, Disabled>::reset_tx() };
    }

    pub fn statuses(&self) -> (u32, u32, u32, u32) {
        (
            self.rx.status0(),
            self.rx.status1(),
            self.tx.status0(),
            self.tx.status1(),
        )
    }

    pub fn has_dma_error(&self) -> bool {
        self.rx.has_error() || self.tx.has_error()
    }

    /// How many frames can be queued. Besides the gap, the frame the host took last stays in
    /// the ring, in case it could not read it.
    pub fn tx_room(&self) -> usize {
        self.tx_unread()
            .map_or(0, |(_, unread)| (RING_LEN - 2).saturating_sub(unread))
    }

    fn tx_has_space(&self) -> bool {
        self.tx_room() > 0
    }

    /// First frame the host has not taken, and how many there are. The hardware stays on a
    /// frame until the host has read or discarded it.
    fn tx_unread(&self) -> Option<(usize, usize)> {
        let first = self.tx_ring.idx_from_curr(self.tx.curr_desc_offset())?;
        Some((first, (self.tx_out + RING_LEN - first) % RING_LEN))
    }

    fn repost_rx(&mut self, idx: usize) {
        let buf = self.rx_ring.buf_addr(idx) as *mut u8;
        unsafe {
            ptr::write_bytes(buf, 0, self.rx_offset.max(RX_HW_HDR_LEN));
        }
        self.rx_ring.post_rx_desc(idx);
        self.rx_in = (idx + 1) % RING_LEN;
        // Write PTR = idx (NOT idx + 1) so one gap descriptor always remains between
        // hardware CURR and PTR (matching dma64_rxidle(): CURR == PTR means empty).
        let ptr_off = self.rx_ring.ptr_offset(idx);
        unsafe {
            self.rx.write_ptr(ptr_off);
        }
    }

    /// Sends a frame that `fill` writes into a free buffer, returning its length.
    pub fn send(&mut self, fill: impl FnOnce(&mut [u8]) -> Option<usize>) -> Result<(), SendError> {
        if !self.tx_has_space() {
            return Err(SendError::Full);
        }
        // Order buffer writes after observing that the hardware is done with the buffer.
        dmb();
        let buf = self.tx_ring.buf_addr(self.tx_out) as *mut u8;
        let len = fill(unsafe { core::slice::from_raw_parts_mut(buf, BUF_SIZE) });
        self.commit_tx(len.ok_or(SendError::BadLength)?)
    }

    /// Starts the send queue over with the frame the host took last, followed by those it has not
    /// taken yet. `patch` can change each one first. Returns how many there are.
    pub fn replay(&mut self, mut patch: impl FnMut(&mut [u8])) -> Result<usize, DmaError> {
        let (unread, unread_count) = self.tx_unread().ok_or(DmaError::Timeout)?;
        let taken = (unread + RING_LEN - 1) % RING_LEN;
        // Before the first frame there is none to go back to.
        let (first, count) = match self.tx_ring.posted_len(taken) {
            0 => (unread, unread_count),
            _ => (taken, unread_count + 1),
        };
        let mut lens = [0; RING_LEN];
        for (n, len) in lens[..count].iter_mut().enumerate() {
            *len = self.tx_ring.posted_len(first + n);
        }

        let stopped = unsafe { Channel::<Tx, Disabled>::reset_tx() }?;
        self.tx_ring.zero_descs();
        // The hardware starts at descriptor 0 again, so that one gets the oldest frame's buffer.
        self.tx_ring.first_buf = (self.tx_ring.first_buf + first) % RING_LEN;
        self.tx = unsafe { stopped.enable_tx(TX_RING_ADDR as u32) }?;
        for (n, &len) in lens[..count].iter().enumerate() {
            let buf = self.tx_ring.buf_addr(n) as *mut u8;
            patch(unsafe { core::slice::from_raw_parts_mut(buf, len) });
            self.tx_ring.post_tx_desc(n, len);
        }
        self.tx_out = count;
        unsafe { self.tx.write_ptr(self.tx_ring.ptr_offset(count)) };
        Ok(count)
    }

    /// Sends `len` bytes of the buffer that was just filled.
    fn commit_tx(&mut self, len: usize) -> Result<(), SendError> {
        if !(1..=BUF_SIZE).contains(&len) {
            return Err(SendError::BadLength);
        }
        self.tx_ring.post_tx_desc(self.tx_out, len);
        self.tx_out = (self.tx_out + 1) % RING_LEN;
        unsafe { self.tx.write_ptr(self.tx_ring.ptr_offset(self.tx_out)) };
        Ok(())
    }

    /// Splits a pending RX frame and a free TX slot simultaneously without aliasing
    /// or copying through a stack buffer. Always computes multi-descriptor discard
    /// length before rejecting `flags != 0`, and never skips an unknown `hw_len == 0`.
    pub fn process_rx_with_tx(
        &mut self,
        f: impl FnOnce(&[u8], &mut [u8]) -> Response,
    ) -> RxOutcome {
        if !self.tx_has_space() {
            return RxOutcome::Empty;
        }
        let curr = self.rx.curr_desc_offset();
        let Some(curr_idx) = self.rx_ring.idx_from_curr(curr) else {
            return RxOutcome::Empty;
        };
        if curr_idx == self.rx_in {
            return RxOutcome::Empty;
        }
        // Order buffer reads strictly after observing updated STATUS0.
        dmb();

        let rx_idx = self.rx_in;
        if let RxState::Discard { remaining } = self.rx_state {
            let rem = remaining.get().saturating_sub(BUF_SIZE);
            self.rx_state = match NonZeroUsize::new(rem) {
                Some(r) => RxState::Discard { remaining: r },
                None => RxState::Header,
            };
            self.repost_rx(rx_idx);
            return RxOutcome::Dropped;
        }

        // Single aligned 32-bit volatile read loads (len, flags) atomically without tearing.
        let hdr_ptr = self.rx_ring.buf_addr(rx_idx) as *const u32;
        let word = unsafe { ptr::read_volatile(hdr_ptr) };
        let hw_len = (word & 0xFFFF) as usize;
        let hw_flags = ((word >> 16) as u16) & RXF_ERR_MASK;

        if hw_len == 0 {
            self.zero_len_retries = self.zero_len_retries.saturating_add(1);
            if self.zero_len_retries >= MAX_ZERO_LEN_RETRIES {
                return RxOutcome::Stalled;
            }
            return RxOutcome::Empty;
        }
        self.zero_len_retries = 0;

        // Compute multi-descriptor discard BEFORE checking flags so an errored
        // oversize frame never leaves continuation payload descriptors in Header state.
        let max_single = BUF_SIZE - self.rx_offset;
        if hw_len > max_single {
            let rem = self
                .rx_offset
                .saturating_add(hw_len)
                .saturating_sub(BUF_SIZE);
            if let Some(r) = NonZeroUsize::new(rem) {
                self.rx_state = RxState::Discard { remaining: r };
            }
            self.repost_rx(rx_idx);
            return RxOutcome::RxError;
        }

        if hw_flags != 0 {
            self.repost_rx(rx_idx);
            return RxOutcome::RxError;
        }

        let tx_idx = self.tx_out;
        let raw_len = self.rx_offset + hw_len;
        let rx_slice = unsafe {
            core::slice::from_raw_parts(self.rx_ring.buf_addr(rx_idx) as *const u8, raw_len)
        };
        let tx_slice = unsafe {
            core::slice::from_raw_parts_mut(self.tx_ring.buf_addr(tx_idx) as *mut u8, BUF_SIZE)
        };
        let response = f(rx_slice, tx_slice);
        if matches!(response, Response::Later) {
            return RxOutcome::Empty;
        }
        self.repost_rx(rx_idx);
        match response {
            Response::Reply(len) if self.commit_tx(len).is_ok() => RxOutcome::Sent,
            Response::Done => RxOutcome::Handled,
            Response::Later => RxOutcome::Empty,
            Response::Reply(_) | Response::Malformed => RxOutcome::RxError,
        }
    }
}
