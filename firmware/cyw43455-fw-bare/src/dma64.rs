//! Broadcom DMA64 descriptor ring and typestate channel driver for SDIO core rev 21.

use crate::mmio::{MmioWindow, SDIODEV, dmb, shared_read, shared_write};
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use cyw43455_fw::sdpcm::{RX_HW_HDR_LEN, RXF_ERR_MASK};
use cyw43455_regs::{
    D64DescCtrl1, D64DescCtrl2, D64RxCtrl, D64Status0, D64Status1, D64TxCtrl, dma64, sdiodev,
};
use heapless::Vec;
use tock_registers::Read;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Dma64Desc {
    pub ctrl1: u32,
    pub ctrl2: u32,
    pub addrlow: u32,
    pub addrhigh: u32,
}

/// Receive buffers for frames from the host.
pub const RING_LEN: usize = 64;
pub const BUF_SIZE: usize = 2048;

const MAX_ZERO_LEN_RETRIES: u32 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaError {
    Timeout,
    BadRxOffset,
}

/// How much a channel moves at once.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Burst {
    Bytes32,
    Bytes64,
}

pub trait Direction {
    const BURST: Burst;
    fn window() -> MmioWindow;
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
    const BURST: Burst = Burst::Bytes64;
    fn window() -> MmioWindow {
        SDIODEV.subwindow(sdiodev::XMT0_OFFSET as u32, 0x20)
    }
}

impl Direction for Rx {
    const BURST: Burst = Burst::Bytes64;
    fn window() -> MmioWindow {
        SDIODEV.subwindow(sdiodev::RCV0_OFFSET as u32, 0x20)
    }
}

pub struct Disabled;
pub struct Enabled;

pub struct Channel<D: Direction, S> {
    _dir: PhantomData<D>,
    _state: PhantomData<S>,
}

/// What is left of a complete frame from the host. It starts in the oldest buffer and may go on in
/// the next ones.
struct Arrived {
    /// Where it ends, counted from the start of the oldest buffer.
    len: usize,
    /// Where the unused part starts.
    used: usize,
}

impl Arrived {
    fn buffers(&self) -> usize {
        self.len.div_ceil(BUF_SIZE)
    }
}

/// What was done with a frame from the host, or with one of a bundle.
pub enum Taken {
    /// It took up this much.
    Bytes(usize),
    /// Offer it again next time.
    Nothing,
    /// It makes no sense, so neither does what follows.
    Malformed,
}

pub enum Arrival {
    None,
    Handled,
    Bad,
    Stalled,
}

fn wait_state<D: Direction>(target: D64Status0::STATE::Value) -> Result<(), DmaError> {
    let status0 = D::window().reg(dma64::STATUS0);
    for _ in 0..50_000 {
        if status0.read_as_enum(D64Status0::STATE) == Some(target) {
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
    /// Caller must hold exclusive ownership of the SDIO TX channel.
    pub unsafe fn reset_tx() -> Result<Self, DmaError> {
        let win = Tx::window();
        let ctrl = win.dma_reg(dma64::TX_CONTROL);
        let status0 = win.reg(dma64::STATUS0);
        unsafe {
            ctrl.write(D64TxCtrl::SE::SET);
        }
        let mut suspended = false;
        for _ in 0..50_000 {
            match status0.read_as_enum(D64Status0::STATE) {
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
            ctrl.set(0);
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
        unsafe {
            win.dma_reg(dma64::ADDRLOW).set(ring_addr);
            win.dma_reg(dma64::ADDRHIGH).set(0);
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
            win.dma_reg(dma64::TX_CONTROL)
                .write(D64TxCtrl::XE::SET + D64TxCtrl::PD::SET + burst + reads);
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
    /// Caller must hold exclusive ownership of `D`'s channel.
    pub unsafe fn reset_rx() -> Result<Self, DmaError> {
        unsafe {
            D::window().dma_reg(dma64::RX_CONTROL).set(0);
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
        const MAX_RX_OFFSET: usize = (1 << 7) - 1;
        if rx_offset > MAX_RX_OFFSET || rx_offset > BUF_SIZE {
            return Err(DmaError::BadRxOffset);
        }
        let win = D::window();
        unsafe {
            win.dma_reg(dma64::ADDRLOW).set(ring_addr);
            win.dma_reg(dma64::ADDRHIGH).set(0);
            let burst = match D::BURST {
                Burst::Bytes32 => D64RxCtrl::BL::Burst32,
                Burst::Bytes64 => D64RxCtrl::BL::Burst64,
            };
            let starts = match D::MARKED_STARTS {
                true => D64RxCtrl::SH::SET,
                false => D64RxCtrl::SH::CLEAR,
            };
            win.dma_reg(dma64::RX_CONTROL).write(
                D64RxCtrl::RE::SET
                    + starts
                    + D64RxCtrl::PD::SET
                    + D64RxCtrl::RO.val(rx_offset as u32)
                    + burst,
            );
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
        D::window().dma_reg(dma64::CONTROL_RAW).get()
    }

    #[inline]
    pub fn status0(&self) -> u32 {
        D::window().reg(dma64::STATUS0).get()
    }

    #[inline]
    pub fn status1(&self) -> u32 {
        D::window().reg(dma64::STATUS1).get()
    }

    #[inline]
    pub fn curr_desc_offset(&self) -> usize {
        D::window().reg(dma64::STATUS0).read(D64Status0::CURR_DESC) as usize
    }

    #[inline]
    pub fn has_error(&self) -> bool {
        D::window().reg(dma64::STATUS1).read(D64Status1::ERROR) != 0
    }

    /// Publishes descriptor/buffer writes with `dmb()` and updates `PTR`.
    ///
    /// # Safety
    /// All descriptors up to `ptr_off` must be valid and point to valid buffers.
    #[inline]
    pub unsafe fn write_ptr(&self, ptr_off: u16) {
        unsafe {
            D::window().dma_reg(dma64::PTR).set(ptr_off as u32);
        }
    }
}

/// Descriptors and buffers of a ring. The hardware wants the descriptors aligned.
#[repr(C, align(4096))]
struct RingLayout<const N: usize> {
    descriptors: [Dma64Desc; N],
    buffers: [[u8; BUF_SIZE]; N],
}

/// Memory for one [`Ring`]. Put it into the section `.buffers`.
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
    /// Which buffer belongs to which descriptor.
    buffers: [u8; N],
}

impl<const N: usize> Ring<N> {
    /// Takes `memory` and clears it.
    ///
    /// # Safety
    /// No other ring may use `memory`, neither may the hardware.
    pub unsafe fn new(memory: &'static RingMemory<N>) -> Self {
        const {
            assert!(N > 1);
            assert!(size_of::<[Dma64Desc; N]>() <= 4096);
        }
        let layout = memory.0.get().cast::<RingLayout<N>>();
        let ring = Self {
            desc_base: unsafe { &raw const (*layout).descriptors } as usize,
            buf_base: unsafe { &raw const (*layout).buffers } as usize,
            buffers: core::array::from_fn(|n| n as u8),
        };
        // Also so that the buffers are initialized before anyone borrows them.
        unsafe { ptr::write_bytes(memory.0.get(), 0, 1) };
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
        self.buf_base + usize::from(self.buffers[idx % N]) * BUF_SIZE
    }

    /// Returns a mutable reference to slot `idx`'s buffer.
    ///
    /// # Safety
    /// Descriptor `idx` must not currently be posted to the DMA hardware.
    #[inline]
    pub(crate) unsafe fn buffer_mut(&mut self, idx: usize) -> &mut [u8; BUF_SIZE] {
        // SAFETY: caller guarantees hardware does not own descriptor `idx`.
        unsafe { &mut *(self.buf_addr(idx) as *mut [u8; BUF_SIZE]) }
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
            shared_write(&raw mut (*dst).addrlow, buf_addr);
            shared_write(&raw mut (*dst).addrhigh, 0);
            shared_write(&raw mut (*dst).ctrl1, ctrl1);
            shared_write(&raw mut (*dst).ctrl2, ctrl2);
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
            shared_write(self.buf_addr(idx) as *mut u32, 0);
            self.write_desc(idx, c1, c2, self.buf_addr(idx) as u32);
        }
    }

    fn read_desc(&self, idx: usize) -> Dma64Desc {
        unsafe { shared_read(self.desc_ptr(idx)) }
    }

    /// Posts a single-descriptor TX frame (`SOF | EOF | IOC | [EOT]`, `len` bytes),
    /// matching stock `dma_txfast` (`0x0019_D9C0`: `0xE000_0000`).
    pub fn post_tx_desc(&mut self, idx: usize, len: usize) {
        self.post_tx_part(idx, 0, len, TxPart::Whole);
    }

    /// Posts part of a TX frame: `len` bytes of the buffer from `offset`.
    pub fn post_tx_part(&mut self, idx: usize, offset: usize, len: usize, part: TxPart) {
        assert!(offset + len <= BUF_SIZE);
        let mut ctrl1 = match part {
            TxPart::Whole => {
                (D64DescCtrl1::SOF::SET + D64DescCtrl1::EOF::SET + D64DescCtrl1::IOC::SET).value
            }
            TxPart::First => D64DescCtrl1::SOF::SET.value,
            TxPart::Middle => 0,
            TxPart::Last => (D64DescCtrl1::EOF::SET + D64DescCtrl1::IOC::SET).value,
        };
        if idx % N == N - 1 {
            ctrl1 |= D64DescCtrl1::EOT::SET.value;
        }
        let ctrl2 = len as u32 & D64DescCtrl2::BC.mask;
        let address = (self.buf_addr(idx) + offset) as u32;
        unsafe { self.write_desc(idx, ctrl1, ctrl2, address) };
    }
}

/// Which position a descriptor occupies within a TX frame.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TxPart {
    Whole,
    First,
    Middle,
    Last,
}

impl TxPart {
    const fn from_bounds(first: bool, last: bool) -> Self {
        match (first, last) {
            (true, true) => Self::Whole,
            (true, false) => Self::First,
            (false, false) => Self::Middle,
            (false, true) => Self::Last,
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

/// Memory for one [`FrameRing`].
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
        const {
            assert!(N > 1);
            assert!(size_of::<[[Dma64Desc; PIECES.len()]; N]>() <= 4096);
        }
        // So that the buffers are initialized before anyone borrows them.
        unsafe { ptr::write_bytes(memory.0.get(), 0, 1) };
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
        let len = unsafe { shared_read(self.buffer(index).cast::<u16>()) };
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
            unsafe { shared_write(self.descriptors(index).add(piece), descriptor) };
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

/// Most frames in a bundle for the host.
pub const BUNDLE_LEN: usize = 16;

/// Room in front of every frame of a bundle, which the first one needs.
pub const BUNDLE_HEADROOM: usize = 12;

/// `brcmfmac` on a Pi 5 asks for parts that are multiples of this.
const BUNDLE_ALIGN: usize = 8;

struct JoinedMemory(UnsafeCell<[u8; BUF_SIZE]>);
// Only `take_joined` hands out the buffer, once.
unsafe impl Sync for JoinedMemory {}

static JOINED: JoinedMemory = JoinedMemory(UnsafeCell::new([0; BUF_SIZE]));

fn take_joined() -> &'static mut [u8; BUF_SIZE] {
    static TAKEN: AtomicBool = AtomicBool::new(false);
    // One core, and nothing here runs from an interrupt.
    assert!(
        !TAKEN.load(Ordering::Relaxed),
        "start_sdio_queues called more than once"
    );
    TAKEN.store(true, Ordering::Relaxed);
    unsafe { &mut *JOINED.0.get() }
}

/// Writes the headers of a bundle.
pub trait Headers {
    /// Finishes the header of a frame, in the order in which they go out.
    fn frame(&mut self, frame: &mut [u8]);
    /// Writes the frame that announces a bundle with parts of these lengths. Returns its length.
    fn list(&mut self, frame: &mut [u8], lens: &[u16]) -> usize;
    /// Writes what comes in front of the first frame of a bundle of `len` bytes.
    fn bundle(&mut self, header: &mut [u8], len: usize);
}

/// The queue to the host. `N` is the number of buffers.
pub struct ToHost<const N: usize> {
    channel: Channel<Tx, Enabled>,
    ring: Ring<N>,
    /// The first free buffer.
    next: usize,
    /// Lengths of frames waiting to go out together in a bundle.
    bundle: Vec<u16, BUNDLE_LEN>,
}

/// The queue from the host.
pub struct FromHost {
    channel: Channel<Rx, Enabled>,
    ring: Ring<RING_LEN>,
    /// The oldest buffer.
    first: usize,
    /// Bytes of status in front of each frame.
    offset: usize,
    arrived: Option<Arrived>,
    /// For a part of a frame that continues in the first buffer of the ring.
    joined: &'static mut [u8; BUF_SIZE],
    retries: u32,
}

/// Starts both queues. `offset` is the length of the status in front of each received frame.
///
/// # Safety
/// Must only be called once (exclusive ownership of `XMT0`, `RCV0` and the memory).
pub unsafe fn start_sdio_queues<const N: usize>(
    offset: usize,
    to_memory: &'static RingMemory<N>,
    from_memory: &'static RingMemory<RING_LEN>,
) -> Result<(ToHost<N>, FromHost), DmaError> {
    let joined = take_joined();

    let to_channel = unsafe { Channel::<Tx, Disabled>::reset_tx()? };
    let from_channel = unsafe { Channel::<Rx, Disabled>::reset_rx()? };
    let to_ring = unsafe { Ring::new(to_memory) };
    let mut from_ring = unsafe { Ring::new(from_memory) };
    // Populate RX descriptors BEFORE enabling RE.
    for i in 0..RING_LEN {
        from_ring.post_rx_desc(i);
    }
    let from_channel = unsafe { from_channel.enable_rx(from_ring.address(), offset)? };
    // Post N - 1 descriptors (`PTR = idx N - 1`, leaving one empty gap).
    unsafe { from_channel.write_ptr(from_ring.ptr_offset(RING_LEN - 1)) };
    let to_channel = unsafe { to_channel.enable_tx(to_ring.address())? };
    Ok((
        ToHost {
            channel: to_channel,
            ring: to_ring,
            next: 0,
            bundle: Vec::new(),
        },
        FromHost {
            channel: from_channel,
            ring: from_ring,
            first: 0,
            offset,
            arrived: None,
            joined,
            retries: 0,
        },
    ))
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

impl<const N: usize> ToHost<N> {
    pub fn statuses(&self) -> (u32, u32) {
        (self.channel.status0(), self.channel.status1())
    }

    pub fn has_error(&self) -> bool {
        self.channel.has_error()
    }

    /// How many frames can be queued.
    pub fn room(&self) -> usize {
        /// The gap, and what [`Self::replay`] may go back to: a bundle with its list.
        const KEPT: usize = BUNDLE_LEN + 2;
        let waiting = match self.bundle.len() {
            0 => 0,
            count => count + 1,
        };
        self.unread().map_or(0, |(_, unread)| {
            // One more for the list, if this starts a bundle.
            (N - 1).saturating_sub(KEPT + unread + waiting)
        })
    }

    fn has_room(&self) -> bool {
        self.room() > 0
    }

    /// Whether the host has nothing to read.
    pub fn is_idle(&self) -> bool {
        self.unread().is_some_and(|(_, unread)| unread == 0)
    }

    /// First frame the host has not taken, and how many there are. The hardware stays on a
    /// frame until the host has read or discarded it.
    fn unread(&self) -> Option<(usize, usize)> {
        let first = self.ring.idx_from_curr(self.channel.curr_desc_offset())?;
        Some((first, (self.next + N - first) % N))
    }

    /// Sends a frame that `fill` writes, after those that wait in a bundle.
    pub fn send(
        &mut self,
        headers: &mut impl Headers,
        fill: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Result<(), SendError> {
        if !self.has_room() {
            return Err(SendError::Full);
        }
        self.send_collected(headers);
        let index = self.next;
        let buffer = self.free_buffer(index);
        let len = fill(buffer)
            .filter(|len| (1..=BUF_SIZE).contains(len))
            .ok_or(SendError::BadLength)?;
        headers.frame(&mut buffer[..len]);
        self.ring.post_tx_desc(index, len);
        self.next = (index + 1) % N;
        unsafe { self.channel.write_ptr(self.ring.ptr_offset(self.next)) };
        Ok(())
    }

    /// Whether frames wait in the bundle.
    pub fn has_collected(&self) -> bool {
        !self.bundle.is_empty()
    }

    /// Adds a frame to the bundle. Returns whether that is full now.
    pub fn collect(
        &mut self,
        fill: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Result<bool, SendError> {
        if !self.has_room() || self.bundle.is_full() {
            return Err(SendError::Full);
        }
        let buffer = self.free_buffer(self.next + 1 + self.bundle.len());
        // Room for the padding.
        let room = BUF_SIZE - BUNDLE_ALIGN;
        let len = fill(&mut buffer[BUNDLE_HEADROOM..room]).ok_or(SendError::BadLength)?;
        let _ = self.bundle.push(len as u16);
        Ok(self.bundle.is_full())
    }

    /// Sends what waits. Returns whether there was something.
    pub fn send_collected(&mut self, headers: &mut impl Headers) -> bool {
        let count = self.bundle.len();
        let list = self.next;
        match count {
            0 => return false,
            1 => {
                // Without a list. Its buffer changes places with that of the frame.
                self.ring.buffers.swap(list, (list + 1) % N);
                let len = usize::from(self.bundle[0]);
                headers.frame(&mut self.free_buffer(list)[BUNDLE_HEADROOM..][..len]);
                self.ring
                    .post_tx_part(list, BUNDLE_HEADROOM, len, TxPart::Whole);
                self.next = (list + 1) % N;
            }
            _ => {
                let mut lens: Vec<u16, BUNDLE_LEN> = self.bundle.clone();
                lens[0] += BUNDLE_HEADROOM as u16;
                for len in &mut lens {
                    *len = len.next_multiple_of(BUNDLE_ALIGN as u16);
                }
                let total = lens.iter().copied().map(usize::from).sum();
                let len = headers.list(self.free_buffer(list), &lens);
                self.ring.post_tx_desc(list, len);
                for (n, &padded) in lens.iter().enumerate() {
                    let index = list + 1 + n;
                    let len = usize::from(self.bundle[n]);
                    let (front, frame) = self.free_buffer(index).split_at_mut(BUNDLE_HEADROOM);
                    let (frame, padding) = frame.split_at_mut(len);
                    padding[..BUNDLE_ALIGN].fill(0);
                    headers.frame(frame);
                    let offset = if n == 0 {
                        headers.bundle(front, total);
                        0
                    } else {
                        BUNDLE_HEADROOM
                    };
                    self.ring.post_tx_part(
                        index,
                        offset,
                        padded.into(),
                        TxPart::from_bounds(n == 0, n == count - 1),
                    );
                }
                self.next = (list + 1 + count) % N;
            }
        }
        self.bundle.clear();
        unsafe { self.channel.write_ptr(self.ring.ptr_offset(self.next)) };
        true
    }

    /// The buffer of a descriptor that the hardware does not have.
    fn free_buffer(&mut self, index: usize) -> &mut [u8] {
        // Order buffer writes after observing that the hardware is done with the buffer.
        dmb();
        // SAFETY: `free_buffer` is only called for descriptors not currently posted to DMA.
        unsafe { self.ring.buffer_mut(index) }
    }

    /// Starts the send queue over with the frame the host took last, followed by those it has not
    /// taken yet. `patch` can change the start of each one first. Returns how many there are.
    pub fn replay(&mut self, mut patch: impl FnMut(&mut [u8])) -> Result<usize, DmaError> {
        let (unread, mut count) = self.unread().ok_or(DmaError::Timeout)?;
        let starts = |descriptor: Dma64Desc| descriptor.ctrl1 & D64DescCtrl1::SOF::SET.value != 0;
        let ends = |descriptor: Dma64Desc| descriptor.ctrl1 & D64DescCtrl1::EOF::SET.value != 0;
        let mut first = unread;
        // Back to the start of the last frame. In front of a bundle is its list.
        for _ in 0..BUNDLE_LEN + 1 {
            let before = self.ring.read_desc(first + N - 1);
            // Before the first frame there is none to go back to.
            if before.ctrl2 == 0 {
                break;
            }
            first = (first + N - 1) % N;
            count += 1;
            if starts(before) && ends(before) {
                break;
            }
        }
        let empty = Dma64Desc {
            ctrl1: 0,
            ctrl2: 0,
            addrlow: 0,
            addrhigh: 0,
        };
        let mut queued = [empty; N];
        for (n, descriptor) in queued[..count].iter_mut().enumerate() {
            *descriptor = self.ring.read_desc(first + n);
        }

        let stopped = unsafe { Channel::<Tx, Disabled>::reset_tx() }?;
        self.ring.zero_descs();
        // The hardware starts at descriptor 0 again, so that one gets the oldest frame's buffer.
        self.ring.buffers.rotate_left(first);
        self.channel = unsafe { stopped.enable_tx(self.ring.address()) }?;
        for (n, &descriptor) in queued[..count].iter().enumerate() {
            let offset = descriptor.addrlow as usize - self.ring.buf_addr(n);
            let len = (descriptor.ctrl2 & D64DescCtrl2::BC.mask) as usize;
            if starts(descriptor) {
                patch(&mut self.free_buffer(n)[offset..][..len]);
            }
            self.ring.post_tx_part(
                n,
                offset,
                len,
                TxPart::from_bounds(starts(descriptor), ends(descriptor)),
            );
        }
        self.next = count;
        unsafe { self.channel.write_ptr(self.ring.ptr_offset(count)) };
        Ok(count)
    }
}

impl FromHost {
    pub fn statuses(&self) -> (u32, u32) {
        (self.channel.status0(), self.channel.status1())
    }

    pub fn has_error(&self) -> bool {
        self.channel.has_error()
    }

    /// Hands a buffer back to the hardware.
    fn post(&mut self, idx: usize) {
        let buf = self.ring.buf_addr(idx) as *mut u8;
        unsafe {
            ptr::write_bytes(buf, 0, self.offset.max(RX_HW_HDR_LEN));
        }
        self.ring.post_rx_desc(idx);
        self.first = (idx + 1) % RING_LEN;
        // Write PTR = idx (NOT idx + 1) so one gap descriptor always remains between
        // hardware CURR and PTR (matching dma64_rxidle(): CURR == PTR means empty).
        let ptr_off = self.ring.ptr_offset(idx);
        unsafe {
            self.channel.write_ptr(ptr_off);
        }
    }

    /// Whether nothing from the host is left, not even an incomplete frame.
    pub fn is_empty(&self) -> bool {
        self.arrived.is_none()
            && self.ring.idx_from_curr(self.channel.curr_desc_offset()) == Some(self.first)
    }

    /// Whether the host sent a bundle that is not used up.
    pub fn has_more(&self) -> bool {
        self.arrived.is_some()
    }

    /// Whether the oldest frame from the host is complete.
    fn next_arrived(&mut self) -> Result<Option<Arrived>, Arrival> {
        let current = self.channel.curr_desc_offset();
        let filled = match self.ring.idx_from_curr(current) {
            Some(current) => (current + RING_LEN - self.first) % RING_LEN,
            None => 0,
        };
        if filled == 0 {
            return Ok(None);
        }
        // Order buffer reads strictly after observing updated STATUS0.
        dmb();
        // Length and flags in one read, so that they belong together.
        let status = self.ring.buf_addr(self.first) as *const u32;
        let status = unsafe { shared_read(status) };
        let len = (status & 0xFFFF) as usize;
        if len == 0 {
            self.retries = self.retries.saturating_add(1);
            return match self.retries {
                MAX_ZERO_LEN_RETRIES.. => Err(Arrival::Stalled),
                _ => Ok(None),
            };
        }
        self.retries = 0;
        let arrived = Arrived {
            len: self.offset + len,
            used: self.offset,
        };
        if arrived.buffers() > filled {
            return Ok(None);
        }
        if (status >> 16) as u16 & RXF_ERR_MASK != 0 {
            self.release(&arrived);
            return Err(Arrival::Bad);
        }
        Ok(Some(arrived))
    }

    fn release(&mut self, arrived: &Arrived) {
        for _ in 0..arrived.buffers() {
            self.post(self.first);
        }
    }

    /// Offers `f` what is left of the oldest frame from the host, or its next [`BUF_SIZE`] bytes,
    /// and tells it how much is left in all.
    pub fn receive(&mut self, f: impl FnOnce(&[u8], usize) -> Taken) -> Arrival {
        let mut arrived = match self.arrived.take() {
            Some(arrived) => arrived,
            None => match self.next_arrived() {
                Ok(Some(arrived)) => arrived,
                Ok(None) => return Arrival::None,
                Err(outcome) => return outcome,
            },
        };
        let start = self.first * BUF_SIZE + arrived.used;
        let len = (arrived.len - arrived.used).min(BUF_SIZE);
        let until_end = (RING_LEN * BUF_SIZE).saturating_sub(start);
        // The buffers follow each other in memory, but the last one is followed by the first.
        let bytes = |start: usize, len: usize| unsafe {
            let base = self.ring.buf_addr(0) as *const u8;
            core::slice::from_raw_parts(base.add(start), len)
        };
        let part = if len <= until_end {
            bytes(start, len)
        } else {
            let (front, back) = self.joined[..len].split_at_mut(until_end);
            front.copy_from_slice(bytes(start, until_end));
            back.copy_from_slice(bytes(0, len - until_end));
            &self.joined[..len]
        };
        let taken = f(part, arrived.len - arrived.used);
        let arrival = match taken {
            Taken::Bytes(_) => Arrival::Handled,
            Taken::Nothing => Arrival::None,
            Taken::Malformed => Arrival::Bad,
        };
        arrived.used += match taken {
            Taken::Bytes(used) => used,
            Taken::Nothing => 0,
            Taken::Malformed => arrived.len,
        };
        if arrived.used < arrived.len {
            // The host already gets credit for the frames that are done, so their buffers must be
            // free again.
            while arrived.used >= BUF_SIZE {
                self.post(self.first);
                arrived.used -= BUF_SIZE;
                arrived.len -= BUF_SIZE;
            }
            self.arrived = Some(arrived);
        } else {
            self.release(&arrived);
        }
        arrival
    }
}
