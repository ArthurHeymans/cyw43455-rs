//! The link to `brcmfmac` over SDIO function 2.

use crate::dma64::{
    Arrival, BUNDLE_HEADROOM, DmaError, FromHost, Headers, RING_LEN, RingMemory, SendError, Taken,
    ToHost, start_sdio_queues, stop_sdio_queues,
};
use crate::mmio::{SDIODEV, dmb};
use crate::sdio::RX_STATUS_OFFSET;
use crate::{console, halt_always, log};
use cyw43455_fw::bcdc::{self, Command, CommandError, DataHeader};
use cyw43455_fw::dot11::EthernetHeader;
use cyw43455_fw::sdpcm::{self, Channel, SDPCM_HDR_LEN};
use cyw43455_regs::sdiodev;
use tock_registers::{Read, Write};
use zerocopy::IntoBytes;

/// Leaves a message in the mailbox. The host picks it up from its interrupt handler.
pub fn tell_host(message: u32) {
    // It may refer to memory we just wrote.
    dmb();
    SDIODEV.reg(sdiodev::TOHOSTMAILBOXDATA).set(message);
    SDIODEV
        .reg(sdiodev::TOHOSTMAILBOX)
        .write(sdiodev::ToHostMailbox::HOST_INT::SET);
}

/// Whether the host has the frame channel (SDIO function 2) open.
fn is_open() -> bool {
    SDIODEV
        .reg(sdiodev::CORESTATUS)
        .is_set(sdiodev::CoreStatus::F2_ENABLED)
}

/// Waits until the host closes the frame channel, then for it to reset us.
///
/// The host resets the CPU and the MAC, but not the SDIO core. If that still said we are ready,
/// the host would send its first command before the next firmware listens. Stock does not
/// recover from that.
pub fn wait_for_reset() -> ! {
    while is_open() {
        core::hint::spin_loop();
    }
    SDIODEV
        .reg(sdiodev::CORECONTROL)
        .modify(sdiodev::CoreControl::F2_READY::CLEAR);
    SDIODEV.reg(sdiodev::INTMASK).set(0);
    unsafe { stop_sdio_queues() };
    loop {
        core::hint::spin_loop();
    }
}

/// Takes what the host sends.
pub trait Handler {
    /// Carries out a command. A GET writes its answer to `out`.
    fn command(&mut self, command: &Command, out: &mut [u8]) -> Result<(), CommandError>;
    /// Sends an Ethernet frame.
    fn transmit(&mut self, frame: &[u8]) -> Result<(), NoRoom>;
    /// Whether the host sends its frames in bundles.
    fn gets_bundles(&self) -> bool;
}

/// The frame must be offered again later.
pub struct NoRoom;

/// Aggregates arrive from the air in one go, faster than the host reads.
const SEND_BUFFERS: usize = 64;

#[unsafe(link_section = ".buffers")]
static SEND_MEMORY: RingMemory<SEND_BUFFERS> = RingMemory::new();
#[unsafe(link_section = ".buffers")]
static RECEIVE_MEMORY: RingMemory<RING_LEN> = RingMemory::new();

pub struct HostLink {
    to_host: ToHost<SEND_BUFFERS>,
    from_host: FromHost,
    numbering: Numbering,
    /// Sequence number the host uses next.
    expected: u8,
    /// First sequence number the host may not use, as we last told it.
    announced: u8,
    /// Whether the host has opened the frame channel.
    opened: bool,
}

/// What goes into the header of a frame when it goes out.
struct Numbering {
    /// Sequence number of the next frame we send.
    sequence: u8,
    /// First sequence number the host may not use yet.
    credit: u8,
}

impl Numbering {
    fn next(&mut self) -> u8 {
        let sequence = self.sequence;
        self.sequence = sequence.wrapping_add(1);
        sequence
    }
}

impl Headers for Numbering {
    fn frame(&mut self, frame: &mut [u8]) {
        let sequence = self.next();
        sdpcm::set_order(frame, sequence, self.credit);
    }

    fn list(&mut self, frame: &mut [u8], lens: &[u16]) -> usize {
        // The buffer is large enough.
        sdpcm::write_list(frame, self.next(), self.credit, lens).unwrap_or(0)
    }

    fn bundle(&mut self, header: &mut [u8], len: usize) {
        // It comes after the first frame got its number, and has the same.
        let sequence = self.sequence.wrapping_sub(1);
        let payload_len = len - SDPCM_HDR_LEN;
        let _ = sdpcm::write_header(header, sequence, Channel::Glom, self.credit, payload_len);
    }
}

const _: () = assert!(BUNDLE_HEADROOM == SDPCM_HDR_LEN);
const _: () = assert!((HostLink::WINDOW as usize) < RING_LEN - 2);

impl HostLink {
    /// Frames the host may have on the way. A frame takes one buffer of the receive ring at most.
    /// One more may be in use, and one stays empty. If the ring overflows, the bus hangs.
    const WINDOW: u8 = 61;
    /// When this few are left, the host gets more. Early enough that it never has to wait, and
    /// seldom, because it costs a transfer unless there is a frame for the host anyway.
    const REFILL_AT: u8 = 40;
    /// Not worth a transfer by itself.
    const REFILL_LEAST: u8 = 8;

    /// The least the host may always send, so that commands get through. If it sends data
    /// instead, that waits, but not for long.
    const WINDOW_FOR_COMMANDS: u8 = 2;
    /// Free buffers to leave for replies and events.
    const RESERVED: usize = 4;

    /// Sets up the frame queues and tells the host we are ready.
    ///
    /// # Safety
    /// Takes the SDIO core and its queues. Call only once.
    pub unsafe fn start() -> Result<Self, DmaError> {
        SDIODEV.reg(sdiodev::RX_INTERRUPT).set(1 << 24);
        SDIODEV
            .reg(sdiodev::INTMASK)
            .set(sdiodev::I_RX | sdiodev::I_SMB_NAK | sdiodev::I_F2_CHANGED);
        SDIODEV
            .w1c_reg(sdiodev::INTSTATUS)
            .clear(sdiodev::I_DEVICE_DMA_ACK | sdiodev::I_SMB_NAK | sdiodev::I_F2_CHANGED);
        // Before anything that can fail, so that the host can read why.
        console::publish();
        let (to_host, from_host) =
            unsafe { start_sdio_queues(RX_STATUS_OFFSET, &SEND_MEMORY, &RECEIVE_MEMORY) }?;
        SDIODEV
            .reg(sdiodev::CORECONTROL)
            .modify(sdiodev::CoreControl::F2_READY::SET);
        tell_host(
            sdiodev::HMB_DATA_DEVICE_READY
                | sdiodev::HMB_DATA_FIRMWARE_READY
                | sdiodev::SDPCM_VERSION << sdiodev::HMB_DATA_VERSION_SHIFT,
        );
        Ok(Self {
            to_host,
            from_host,
            numbering: Numbering {
                sequence: 0,
                credit: Self::WINDOW,
            },
            expected: 0,
            announced: Self::WINDOW,
            opened: false,
        })
    }

    /// Whether the host has closed the frame channel, which it does before it stops us.
    pub fn has_left(&mut self) -> bool {
        // The interrupt status also tells if it opened and closed since we last looked.
        let status = SDIODEV.w1c_reg(sdiodev::INTSTATUS);
        let changed = status.get() & sdiodev::I_F2_CHANGED;
        if changed != 0 {
            status.clear(changed);
        }
        let open = is_open();
        self.opened |= open || changed != 0;
        self.opened && !open
    }

    /// Whether there is nothing to do until the host does something.
    pub fn is_quiet(&self) -> bool {
        self.to_host.is_idle() && !self.to_host.has_collected() && self.from_host.is_empty()
    }

    /// Forgets that frames arrived. The other interrupts are acknowledged where they are handled.
    pub fn acknowledge(&mut self) {
        SDIODEV.w1c_reg(sdiodev::INTSTATUS).clear(sdiodev::I_RX);
    }

    /// Handles a few frames from the host, and lets it send as many as there is `room` for.
    pub fn poll(&mut self, handler: &mut impl Handler, room: usize) {
        const FRAMES: usize = 4;
        for n in 0..room.clamp(1, FRAMES) {
            self.poll_once(handler, room.saturating_sub(n));
            if !self.from_host.has_more() {
                return;
            }
        }
    }

    fn poll_once(&mut self, handler: &mut impl Handler, room: usize) {
        let status = SDIODEV.w1c_reg(sdiodev::INTSTATUS).get();
        SDIODEV
            .w1c_reg(sdiodev::INTSTATUS)
            .clear(status & (sdiodev::I_DEVICE_DMA_ACK | sdiodev::I_SMB_NAK));
        if status & sdiodev::I_SMB_NAK != 0 {
            self.recover_failed_read();
        }

        self.update_credit(room);
        // While the host still reads, more frames can join.
        if self.to_host.is_idle() {
            self.send_collected();
        }
        let (to_host, numbering) = (&mut self.to_host, &mut self.numbering);
        let mut answered = false;
        let arrival = self.from_host.receive(|raw, left| {
            let decoded = match handler.gets_bundles() {
                true => sdpcm::decode_bundled(raw, left),
                false => sdpcm::decode(raw).map(|frame| (frame, left)),
            };
            let Ok((frame, len)) = decoded else {
                return Taken::Malformed;
            };
            match (frame.channel, DataHeader::strip(frame.payload)) {
                (Channel::Data, Some(ethernet)) => {
                    if let Err(NoRoom) = handler.transmit(ethernet) {
                        return Taken::Nothing;
                    }
                }
                (Channel::Control, _) => {
                    if to_host.room() == 0 {
                        return Taken::Nothing;
                    }
                    let sent = to_host.send(numbering, |out| {
                        let (header, answer) = out.split_at_mut(SDPCM_HDR_LEN);
                        let run = |command: &Command, out: &mut [u8]| handler.command(command, out);
                        let len = bcdc::reply(frame.payload, answer, run).ok()?;
                        sdpcm::write_header(header, 0, Channel::Control, 0, len).ok()
                    });
                    answered = true;
                    if sent.is_err() {
                        log!("host: a command makes no sense");
                    }
                }
                // The frames after it are fine.
                _ => {}
            }
            self.expected = frame.seq.wrapping_add(1);
            Taken::Bytes(len)
        });
        if answered {
            self.tell_about_frames();
        }
        match arrival {
            Arrival::None | Arrival::Handled => {}
            Arrival::Bad => log!("host: dropped a bad frame"),
            Arrival::Stalled => halt_always!(0xD002),
        }
        // Every frame we send carries the credit. Without any, send an empty one.
        let news = self.numbering.credit.wrapping_sub(self.announced);
        let left = self.announced.wrapping_sub(self.expected);
        if news >= Self::REFILL_LEAST && left <= Self::REFILL_AT
            || news > 0 && left <= Self::WINDOW_FOR_COMMANDS
        {
            // If the queue is full, the frames in it are read first anyway.
            if !self.send_collected() {
                let _ = self.send(Channel::Event, |_| Some(0));
            }
        }
    }

    /// Credit once given stays valid, so it only grows.
    fn update_credit(&mut self, room: usize) {
        let room = u8::try_from(room).unwrap_or(u8::MAX);
        let window = room.clamp(Self::WINDOW_FOR_COMMANDS, Self::WINDOW);
        let credit = self.expected.wrapping_add(window);
        if credit.wrapping_sub(self.numbering.credit) <= Self::WINDOW {
            self.numbering.credit = credit;
        }
    }

    /// Sends the frame the host could not read again, and asks it to go on reading.
    fn recover_failed_read(&mut self) {
        let credit = self.numbering.credit;
        match self
            .to_host
            .replay(|frame| sdpcm::set_credit(frame, credit))
        {
            Ok(count) => log!("host: could not read a frame, sent {count} again"),
            Err(_) => halt_always!(0xD003),
        }
        // The host looks for frames when it gets this.
        tell_host(sdiodev::HMB_DATA_NAK_HANDLED);
    }

    /// Sends an event frame that `fill` writes.
    pub fn send_event(
        &mut self,
        fill: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Result<(), SendError> {
        self.send(Channel::Event, fill)
    }

    /// Sends the frames that wait. Returns whether there were any.
    fn send_collected(&mut self) -> bool {
        let sent = self.to_host.send_collected(&mut self.numbering);
        if sent {
            self.tell_about_frames();
        }
        sent
    }

    /// Hands a received Ethernet frame to the host. The last free buffers are not for these.
    /// It may wait for others until the host is done with what it got before.
    pub fn send_data(&mut self, header: &EthernetHeader, payload: &[u8]) -> Result<(), SendError> {
        if self.to_host.room() <= Self::RESERVED {
            return Err(SendError::Full);
        }
        let interface = DataHeader::for_interface(0);
        let is_full = self.to_host.collect(|out| {
            let (sdpcm_header, out) = out.split_at_mut(SDPCM_HDR_LEN);
            let parts = [interface.as_bytes(), header.as_bytes(), payload];
            let len = parts.iter().try_fold(0, |at, part| {
                let end = at + part.len();
                out.get_mut(at..end)?.copy_from_slice(part);
                Some(end)
            })?;
            sdpcm::write_header(sdpcm_header, 0, Channel::Data, 0, len).ok()
        })?;
        if is_full {
            self.send_collected();
        }
        Ok(())
    }

    fn send(
        &mut self,
        channel: Channel,
        fill: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Result<(), SendError> {
        self.to_host.send(&mut self.numbering, |out| {
            let (header, payload) = out.split_at_mut(SDPCM_HDR_LEN);
            let len = fill(payload)?;
            sdpcm::write_header(header, 0, channel, 0, len).ok()
        })?;
        self.tell_about_frames();
        Ok(())
    }

    /// Tells the host that there is something to read, with our latest credit in it.
    fn tell_about_frames(&mut self) {
        self.announced = self.numbering.credit;
        SDIODEV
            .reg(sdiodev::TOHOSTMAILBOX)
            .write(sdiodev::ToHostMailbox::FRAME_IND::SET);
    }
}
