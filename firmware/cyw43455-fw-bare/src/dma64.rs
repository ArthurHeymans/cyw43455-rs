//! Broadcom DMA64 descriptor ring and typestate channel driver for SDIO core rev 21.

use crate::mmio::{RegisterWindow, SDIODEV, dmb};
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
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

/// Receive buffers for frames from the host.
pub const RING_LEN: usize = 32;
pub const BUF_SIZE: usize = 2048;

const MAX_ZERO_LEN_RETRIES: u32 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaError {
    Timeout,
}

/// How much a channel moves at once.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Burst {
    Bytes32,
    Bytes64,
}

pub trait Direction {
    const BASE: usize;
    const BURST: Burst;
    fn window() -> &'static RegisterWindow;
}

pub trait TxDirection: Direction {}
pub trait RxDirection: Direction {
    /// Whether each frame starts at a descriptor marked for that, as in a [`FrameRing`].
    const MARKED_STARTS: bool;
}

pub struct Tx;
pub struct Rx;

impl TxDirection for Tx {}
impl RxDirection for Rx {
    const MARKED_STARTS: bool = false;
}

impl Direction for Tx {
    const BASE: usize = 0x1800_4200;
    const BURST: Burst = Burst::Bytes64;
    fn window() -> &'static RegisterWindow {
        &SDIODEV
    }
}

impl Direction for Rx {
    const BASE: usize = 0x1800_4220;
    const BURST: Burst = Burst::Bytes64;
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

/// A complete frame from the host, which starts with the oldest buffer and may fill several.
struct Arrived {
    /// With the status in front.
    len: usize,
    used: usize,
}

impl Arrived {
    fn buffers(&self) -> usize {
        self.len.div_ceil(BUF_SIZE)
    }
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

    /// Programs `ADDRLOW`/`ADDRHIGH` while disabled, enables `XE | PD`,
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
            let burst = match D::BURST {
                Burst::Bytes32 => D64TxCtrl::BL::Burst32,
                Burst::Bytes64 => D64TxCtrl::BL::Burst64,
            };
            // The MAC empties its buffer with each aggregate, and must have it full again for the
            // next one.
            let reads = match D::BURST {
                Burst::Bytes32 => D64TxCtrl::MR::Two,
                Burst::Bytes64 => D64TxCtrl::MR::One,
            };
            let ctrl = (D64TxCtrl::XE::SET + D64TxCtrl::PD::SET + burst + reads).value;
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

    /// Programs `ADDRLOW`/`ADDRHIGH` while disabled, enables `RE | PD | RO`,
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
            let burst = match D::BURST {
                Burst::Bytes32 => D64RxCtrl::BL::Burst32,
                Burst::Bytes64 => D64RxCtrl::BL::Burst64,
            };
            let starts = match D::MARKED_STARTS {
                true => D64RxCtrl::SH::SET,
                false => D64RxCtrl::SH::CLEAR,
            };
            let ctrl = (D64RxCtrl::RE::SET
                + starts
                + D64RxCtrl::PD::SET
                + D64RxCtrl::RO.val(rx_offset as u32)
                + burst)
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

/// Descriptors and buffers of a ring. The hardware wants the descriptors aligned.
#[repr(C, align(4096))]
struct RingLayout<const N: usize> {
    descriptors: [Dma64Desc; N],
    buffers: [[u8; BUF_SIZE]; N],
}

/// Memory for one [`Ring`]. Put it into the section `.buffers`, which is not cleared.
pub struct RingMemory<const N: usize>(UnsafeCell<MaybeUninit<RingLayout<N>>>);

// Only `Ring::new` hands out the memory, once.
unsafe impl<const N: usize> Sync for RingMemory<N> {}

impl<const N: usize> RingMemory<N> {
    pub const fn new() -> Self {
        Self(UnsafeCell::new(MaybeUninit::uninit()))
    }
}

impl<const N: usize> Default for RingMemory<N> {
    fn default() -> Self {
        Self::new()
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
    /// Takes `memory` and clears its descriptors.
    ///
    /// # Safety
    /// No other ring may use `memory`, neither may the hardware.
    pub unsafe fn new(memory: &'static RingMemory<N>) -> Self {
        let layout = memory.0.get().cast::<RingLayout<N>>();
        let ring = Self {
            desc_base: unsafe { &raw const (*layout).descriptors } as usize,
            buf_base: unsafe { &raw const (*layout).buffers } as usize,
            first_buf: 0,
        };
        ring.zero_descs();
        ring
    }

    /// Where the hardware finds the descriptors.
    pub fn address(&self) -> u32 {
        self.desc_base as u32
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

    #[inline]
    pub fn buf_addr(&self, idx: usize) -> usize {
        self.buf_base + ((idx + self.first_buf) % N) * BUF_SIZE
    }

    #[inline]
    fn desc_ptr(&self, idx: usize) -> *mut Dma64Desc {
        (self.desc_base + (idx % N) * dma64::DESC_SIZE) as *mut Dma64Desc
    }

    fn zero_descs(&self) {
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
            // A stale length must never be read.
            ptr::write_volatile(self.buf_addr(idx) as *mut u32, 0);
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

/// Bytes of status in front of each frame from the MAC.
pub const STATUS_LEN: usize = 40;

/// How stock cuts up the buffer of a frame. With one descriptor for all of it, the hardware stops
/// in the middle of a frame after some 10,000 frames at full speed.
const PIECES: [usize; 4] = [492, 492, 492, 240];

const FRAME_LEN: usize = 492 * 3 + 240;

/// The room for a frame after its status.
pub const FRAME_DATA_LEN: usize = FRAME_LEN - STATUS_LEN;

/// What the hardware writes for each frame. It writes in bursts of 32 bytes: with this alignment,
/// the part of the status that we use arrives in one go.
#[repr(C, align(64))]
struct FrameBuffer {
    status: [u8; STATUS_LEN],
    data: [u8; FRAME_DATA_LEN],
}

const _: () = assert!(size_of::<FrameBuffer>() >= FRAME_LEN);

#[repr(C, align(4096))]
struct FrameRingLayout<const N: usize> {
    descriptors: [[Dma64Desc; PIECES.len()]; N],
    frames: [FrameBuffer; N],
}

/// Memory for one [`FrameRing`]. Put it into the section `.buffers`, which is not cleared.
pub struct FrameRingMemory<const N: usize>(UnsafeCell<MaybeUninit<FrameRingLayout<N>>>);

// Only `FrameRing::new` hands out the memory, once.
unsafe impl<const N: usize> Sync for FrameRingMemory<N> {}

impl<const N: usize> FrameRingMemory<N> {
    pub const fn new() -> Self {
        Self(UnsafeCell::new(MaybeUninit::uninit()))
    }
}

impl<const N: usize> Default for FrameRingMemory<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// A receive ring for frames from the MAC, with several descriptors per frame. A short frame
/// leaves the last ones unused, and the next frame starts with the next group.
pub struct FrameRing<const N: usize>(*mut FrameRingLayout<N>);

impl<const N: usize> FrameRing<N> {
    /// Takes `memory` and posts all of it.
    ///
    /// # Safety
    /// No other ring may use `memory`, neither may the hardware.
    pub unsafe fn new(memory: &'static FrameRingMemory<N>) -> Self {
        let mut ring = Self(memory.0.get().cast());
        (0..N).for_each(|index| ring.post(index));
        ring
    }

    /// Where the hardware finds the descriptors.
    pub fn address(&self) -> u32 {
        self.0 as u32
    }

    fn descriptors(&self, index: usize) -> *mut Dma64Desc {
        unsafe { (&raw mut (*self.0).descriptors[index % N]).cast() }
    }

    fn buffer(&self, index: usize) -> *mut FrameBuffer {
        unsafe { &raw mut (*self.0).frames[index % N] }
    }

    /// The low half of the address of a frame's first descriptor, which the channel registers use.
    pub fn ptr_offset(&self, index: usize) -> u16 {
        self.descriptors(index) as usize as u16
    }

    /// The length of a frame, once the hardware is done with it.
    pub fn received_len(&self, index: usize) -> Option<usize> {
        // The hardware writes the status, which starts with the length, after the data.
        let len = unsafe { ptr::read_volatile(self.buffer(index).cast::<u16>()) };
        dmb();
        (len != 0).then_some(usize::from(len))
    }

    /// How many groups of descriptors a frame took. The hardware goes on with the next group if
    /// one is not enough, and fills that with data from its start.
    pub fn groups(len: usize) -> usize {
        (STATUS_LEN + len).div_ceil(FRAME_LEN)
    }

    /// The status and the data of a frame.
    ///
    /// # Safety
    /// The hardware must be done with the frame, and it must not be posted again while the
    /// references are in use.
    pub unsafe fn frame(
        &mut self,
        index: usize,
    ) -> (&mut [u8; STATUS_LEN], &mut [u8; FRAME_DATA_LEN]) {
        let buffer = unsafe { &mut *self.buffer(index) };
        (&mut buffer.status, &mut buffer.data)
    }

    /// Hands the buffer of a frame to the hardware.
    pub fn post(&mut self, index: usize) {
        let buffer = self.buffer(index).cast::<u8>();
        // A stale length must never be read.
        unsafe { ptr::write_bytes(buffer, 0, STATUS_LEN) };
        let mut address = buffer as u32;
        for (piece, len) in PIECES.into_iter().enumerate() {
            let is_last = index % N == N - 1 && piece == PIECES.len() - 1;
            let ctrl1 = match (piece, is_last) {
                (0, _) => D64DescCtrl1::SOF::SET.value,
                (_, true) => D64DescCtrl1::EOT::SET.value,
                _ => 0,
            };
            let descriptor = Dma64Desc {
                ctrl1,
                ctrl2: len as u32 & D64DescCtrl2::BC.mask,
                addrlow: address,
                addrhigh: 0,
            };
            unsafe { ptr::write_volatile(self.descriptors(index).add(piece), descriptor) };
            address += len as u32;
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

/// The two queues to and from the host. `N` is the number of send buffers.
pub struct SdioDma<const N: usize> {
    tx: Channel<Tx, Enabled>,
    rx: Channel<Rx, Enabled>,
    tx_ring: Ring<N>,
    rx_ring: Ring<RING_LEN>,
    tx_out: usize,
    rx_in: usize,
    rx_offset: usize,
    arrived: Option<Arrived>,
    /// For a part of a frame that continues in the first buffer.
    joined: [u8; BUF_SIZE],
    zero_len_retries: u32,
}

/// Stops both queues.
///
/// # Safety
/// Nothing may use the queues afterwards.
pub unsafe fn stop_sdio_queues() {
    // Best effort: nobody is left to report a timeout to.
    let _ = unsafe { Channel::<Rx, Disabled>::reset_rx() };
    let _ = unsafe { Channel::<Tx, Disabled>::reset_tx() };
}

impl<const N: usize> SdioDma<N> {
    /// Initializes SDIO F2 TX and RX DMA64 rings.
    ///
    /// # Safety
    /// Must only be called once (exclusive ownership of `XMT0`, `RCV0` and the memory).
    pub unsafe fn init(
        rx_offset: usize,
        tx_memory: &'static RingMemory<N>,
        rx_memory: &'static RingMemory<RING_LEN>,
    ) -> Result<Self, DmaError> {
        let tx_dis = unsafe { Channel::<Tx, Disabled>::reset_tx()? };
        let rx_dis = unsafe { Channel::<Rx, Disabled>::reset_rx()? };

        let tx_ring = unsafe { Ring::new(tx_memory) };
        let mut rx_ring = unsafe { Ring::new(rx_memory) };

        // Populate RX descriptors BEFORE enabling RE.
        for i in 0..RING_LEN {
            rx_ring.post_rx_desc(i);
        }

        let rx = unsafe { rx_dis.enable_rx(rx_ring.address(), rx_offset)? };
        // Post N - 1 descriptors (`PTR = idx N - 1`, leaving one empty gap).
        unsafe {
            rx.write_ptr(rx_ring.ptr_offset(RING_LEN - 1));
        }

        let tx = unsafe { tx_dis.enable_tx(tx_ring.address())? };

        Ok(Self {
            tx,
            rx,
            tx_ring,
            rx_ring,
            tx_out: 0,
            rx_in: 0,
            rx_offset,
            arrived: None,
            joined: [0; BUF_SIZE],
            zero_len_retries: 0,
        })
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
            .map_or(0, |(_, unread)| (N - 2).saturating_sub(unread))
    }

    fn tx_has_space(&self) -> bool {
        self.tx_room() > 0
    }

    /// First frame the host has not taken, and how many there are. The hardware stays on a
    /// frame until the host has read or discarded it.
    fn tx_unread(&self) -> Option<(usize, usize)> {
        let first = self.tx_ring.idx_from_curr(self.tx.curr_desc_offset())?;
        Some((first, (self.tx_out + N - first) % N))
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
        let taken = (unread + N - 1) % N;
        // Before the first frame there is none to go back to.
        let (first, count) = match self.tx_ring.posted_len(taken) {
            0 => (unread, unread_count),
            _ => (taken, unread_count + 1),
        };
        let mut lens = [0; N];
        for (n, len) in lens[..count].iter_mut().enumerate() {
            *len = self.tx_ring.posted_len(first + n);
        }

        let stopped = unsafe { Channel::<Tx, Disabled>::reset_tx() }?;
        self.tx_ring.zero_descs();
        // The hardware starts at descriptor 0 again, so that one gets the oldest frame's buffer.
        self.tx_ring.first_buf = (self.tx_ring.first_buf + first) % N;
        self.tx = unsafe { stopped.enable_tx(self.tx_ring.address()) }?;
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
        self.tx_out = (self.tx_out + 1) % N;
        unsafe { self.tx.write_ptr(self.tx_ring.ptr_offset(self.tx_out)) };
        Ok(())
    }

    /// Whether the oldest frame from the host is complete.
    fn next_arrived(&mut self) -> Result<Option<Arrived>, RxOutcome> {
        let current = self.rx.curr_desc_offset();
        let filled = match self.rx_ring.idx_from_curr(current) {
            Some(current) => (current + RING_LEN - self.rx_in) % RING_LEN,
            None => 0,
        };
        if filled == 0 {
            return Ok(None);
        }
        // Order buffer reads strictly after observing updated STATUS0.
        dmb();
        // Length and flags in one read, so that they belong together.
        let status = self.rx_ring.buf_addr(self.rx_in) as *const u32;
        let status = unsafe { ptr::read_volatile(status) };
        let len = (status & 0xFFFF) as usize;
        if len == 0 {
            self.zero_len_retries = self.zero_len_retries.saturating_add(1);
            return match self.zero_len_retries {
                MAX_ZERO_LEN_RETRIES.. => Err(RxOutcome::Stalled),
                _ => Ok(None),
            };
        }
        self.zero_len_retries = 0;
        let arrived = Arrived {
            len: self.rx_offset + len,
            used: self.rx_offset,
        };
        if arrived.buffers() > filled {
            return Ok(None);
        }
        if (status >> 16) as u16 & RXF_ERR_MASK != 0 {
            self.release(&arrived);
            return Err(RxOutcome::RxError);
        }
        Ok(Some(arrived))
    }

    fn release(&mut self, arrived: &Arrived) {
        for _ in 0..arrived.buffers() {
            self.repost_rx(self.rx_in);
        }
    }

    /// Offers `f` what is left of the oldest frame from the host, or its next [`BUF_SIZE`] bytes,
    /// and room for an answer. `f` also returns how much it used.
    pub fn receive(&mut self, f: impl FnOnce(&[u8], &mut [u8]) -> (Response, usize)) -> RxOutcome {
        if !self.tx_has_space() {
            return RxOutcome::Empty;
        }
        let mut arrived = match self.arrived.take() {
            Some(arrived) => arrived,
            None => match self.next_arrived() {
                Ok(Some(arrived)) => arrived,
                Ok(None) => return RxOutcome::Empty,
                Err(outcome) => return outcome,
            },
        };
        let start = self.rx_in * BUF_SIZE + arrived.used;
        let len = (arrived.len - arrived.used).min(BUF_SIZE);
        let until_end = (RING_LEN * BUF_SIZE).saturating_sub(start);
        // The buffers follow each other in memory, but the last one is followed by the first.
        let bytes = |start: usize, len: usize| unsafe {
            let base = self.rx_ring.buf_addr(0) as *const u8;
            core::slice::from_raw_parts(base.add(start), len)
        };
        let part = if len <= until_end {
            bytes(start, len)
        } else if until_end == 0 {
            bytes(start - RING_LEN * BUF_SIZE, len)
        } else {
            let (front, back) = self.joined[..len].split_at_mut(until_end);
            front.copy_from_slice(bytes(start, until_end));
            back.copy_from_slice(bytes(0, len - until_end));
            &self.joined[..len]
        };
        let answer = unsafe {
            let buffer = self.tx_ring.buf_addr(self.tx_out) as *mut u8;
            core::slice::from_raw_parts_mut(buffer, BUF_SIZE)
        };
        let (response, used) = f(part, answer);
        arrived.used += match response {
            Response::Later => 0,
            // Whatever follows cannot be found.
            Response::Malformed => arrived.len,
            Response::Reply(_) | Response::Done => used,
        };
        if arrived.used < arrived.len {
            self.arrived = Some(arrived);
        } else {
            self.release(&arrived);
        }
        match response {
            Response::Reply(len) if self.commit_tx(len).is_ok() => RxOutcome::Sent,
            Response::Done => RxOutcome::Handled,
            Response::Later => RxOutcome::Empty,
            Response::Reply(_) | Response::Malformed => RxOutcome::RxError,
        }
    }
}
