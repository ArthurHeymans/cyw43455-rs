//! The link to `brcmfmac` over SDIO function 2.

use crate::dma64::{
    DmaError, RING_LEN, Response, RingMemory, RxOutcome, SdioDma, SendError, stop_sdio_queues,
};
use crate::mmio::{SDIODEV, dmb};
use crate::sdio::{CORECONTROL_F2_READY, RX_STATUS_OFFSET, SDIO_BASE};
use crate::{console, halt_always, log};
use cyw43455_fw::bcdc::{self, Command, CommandError, DataHeader};
use cyw43455_fw::dot11::EthernetHeader;
use cyw43455_fw::sdpcm::{self, Channel, SDPCM_HDR_LEN};
use cyw43455_regs::sdiodev;
use zerocopy::IntoBytes;

/// Leaves a message in the mailbox. The host picks it up from its interrupt handler.
pub fn tell_host(message: u32) {
    // It may refer to memory we just wrote.
    dmb();
    SDIODEV.write32(SDIO_BASE + sdiodev::TOHOSTMAILBOXDATA_OFFSET, message);
    SDIODEV.write32(
        SDIO_BASE + sdiodev::TOHOSTMAILBOX_OFFSET,
        sdiodev::HMB_HOST_INT,
    );
}

/// Whether the host has the frame channel (SDIO function 2) open.
fn is_open() -> bool {
    let status = SDIODEV.read32(SDIO_BASE + sdiodev::CORESTATUS_OFFSET);
    status & sdiodev::CORESTATUS_F2_ENABLED != 0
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
    let control = SDIODEV.read32(SDIO_BASE + sdiodev::CORECONTROL_OFFSET);
    SDIODEV.write32(
        SDIO_BASE + sdiodev::CORECONTROL_OFFSET,
        control & !CORECONTROL_F2_READY,
    );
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
const SEND_BUFFERS: usize = 48;

#[unsafe(link_section = ".buffers")]
static SEND_MEMORY: RingMemory<SEND_BUFFERS> = RingMemory::new();
#[unsafe(link_section = ".buffers")]
static RECEIVE_MEMORY: RingMemory<RING_LEN> = RingMemory::new();

pub struct HostLink {
    dma: SdioDma<SEND_BUFFERS>,
    /// Sequence number of the next frame we send.
    sequence: u8,
    /// Sequence number the host uses next.
    expected: u8,
    /// First sequence number the host may not use yet.
    credit: u8,
    /// The same, as we last told the host.
    announced: u8,
    /// Whether the host has opened the frame channel.
    opened: bool,
}

impl HostLink {
    /// Frames the host may have on the way. Fewer than the receive ring has buffers.
    const WINDOW: u8 = 16;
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
        let write = |offset, value| SDIODEV.write32(SDIO_BASE + offset, value);
        write(sdiodev::INTMASK_OFFSET, 0);
        write(
            sdiodev::INTSTATUS_OFFSET,
            sdiodev::I_DEVICE_DMA_ACK | sdiodev::I_SMB_NAK | sdiodev::I_F2_CHANGED,
        );
        // Before anything that can fail, so that the host can read why.
        console::publish();
        let dma = unsafe { SdioDma::init(RX_STATUS_OFFSET, &SEND_MEMORY, &RECEIVE_MEMORY) }?;
        let control = SDIODEV.read32(SDIO_BASE + sdiodev::CORECONTROL_OFFSET);
        write(sdiodev::CORECONTROL_OFFSET, control | CORECONTROL_F2_READY);
        tell_host(
            sdiodev::HMB_DATA_DEVICE_READY
                | sdiodev::HMB_DATA_FIRMWARE_READY
                | sdiodev::SDPCM_VERSION << sdiodev::HMB_DATA_VERSION_SHIFT,
        );
        Ok(Self {
            dma,
            sequence: 0,
            expected: 0,
            credit: Self::WINDOW,
            announced: Self::WINDOW,
            opened: false,
        })
    }

    /// Whether the host has closed the frame channel, which it does before it stops us.
    pub fn has_left(&mut self) -> bool {
        // The interrupt status also tells if it opened and closed since we last looked.
        let status = SDIODEV.read32(SDIO_BASE + sdiodev::INTSTATUS_OFFSET);
        let open = is_open();
        self.opened |= open || status & sdiodev::I_F2_CHANGED != 0;
        self.opened && !open
    }

    /// Handles at most one frame from the host, and lets it send as many as there is `room` for.
    pub fn poll(&mut self, handler: &mut impl Handler, room: usize) {
        let status = SDIODEV.read32(SDIO_BASE + sdiodev::INTSTATUS_OFFSET);
        SDIODEV.write32(
            SDIO_BASE + sdiodev::INTSTATUS_OFFSET,
            status & (sdiodev::I_DEVICE_DMA_ACK | sdiodev::I_SMB_NAK),
        );
        if status & sdiodev::I_SMB_NAK != 0 {
            self.recover_failed_read();
        }

        self.update_credit(room);
        let (sequence, credit) = (self.sequence, self.credit);
        let mut expected = self.expected;
        let outcome = self.dma.receive(|raw, out| {
            let decoded = match handler.gets_bundles() {
                true => sdpcm::decode_bundled(raw),
                false => sdpcm::decode(raw).map(|frame| (frame, raw.len())),
            };
            let Ok((frame, used)) = decoded else {
                return (Response::Malformed, 0);
            };
            let next = frame.seq.wrapping_add(1);
            if frame.channel != Channel::Control {
                let response = match DataHeader::strip(frame.payload) {
                    Some(ethernet) if frame.channel == Channel::Data => {
                        match handler.transmit(ethernet) {
                            Ok(()) => Response::Done,
                            Err(NoRoom) => return (Response::Later, 0),
                        }
                    }
                    // The frames after it are fine.
                    _ => Response::Done,
                };
                expected = next;
                return (response, used);
            }
            expected = next;
            let (header, payload) = out.split_at_mut(SDPCM_HDR_LEN);
            let response = bcdc::reply(frame.payload, payload, |command, out| {
                handler.command(command, out)
            })
            .ok()
            .and_then(|len| {
                sdpcm::write_header(header, sequence, Channel::Control, credit, len).ok()
            })
            .map_or(Response::Malformed, Response::Reply);
            (response, used)
        });
        self.expected = expected;
        match outcome {
            RxOutcome::Sent => self.announce(),
            RxOutcome::Empty | RxOutcome::Handled => {}
            RxOutcome::RxError => log!("host: dropped a bad frame"),
            RxOutcome::Stalled => halt_always!(0xD002),
        }
        // Every frame we send carries the credit. Without any, send an empty one.
        let news = self.credit.wrapping_sub(self.announced);
        let left = self.announced.wrapping_sub(self.expected);
        if news >= Self::WINDOW / 2 || news > 0 && left <= Self::WINDOW_FOR_COMMANDS {
            // If the queue is full, the frames in it are read first anyway.
            let _ = self.send(Channel::Event, |_| Some(0));
        }
    }

    /// Credit once given stays valid, so it only grows.
    fn update_credit(&mut self, room: usize) {
        let room = u8::try_from(room).unwrap_or(u8::MAX);
        let window = room.clamp(Self::WINDOW_FOR_COMMANDS, Self::WINDOW);
        let credit = self.expected.wrapping_add(window);
        if credit.wrapping_sub(self.credit) <= Self::WINDOW {
            self.credit = credit;
        }
    }

    /// Sends the frame the host could not read again, and asks it to go on reading.
    fn recover_failed_read(&mut self) {
        let credit = self.credit;
        match self.dma.replay(|frame| sdpcm::set_credit(frame, credit)) {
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

    /// Hands a received Ethernet frame to the host. The last free buffers are not for these.
    pub fn send_data(&mut self, header: &EthernetHeader, payload: &[u8]) -> Result<(), SendError> {
        if self.dma.tx_room() <= Self::RESERVED {
            return Err(SendError::Full);
        }
        let interface = DataHeader::for_interface(0);
        self.send(Channel::Data, |out| {
            let parts = [interface.as_bytes(), header.as_bytes(), payload];
            parts.iter().try_fold(0, |at, part| {
                let end = at + part.len();
                out.get_mut(at..end)?.copy_from_slice(part);
                Some(end)
            })
        })
    }

    fn send(
        &mut self,
        channel: Channel,
        fill: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Result<(), SendError> {
        let (sequence, credit) = (self.sequence, self.credit);
        self.dma.send(|out| {
            let (header, payload) = out.split_at_mut(SDPCM_HDR_LEN);
            let len = fill(payload)?;
            sdpcm::write_header(header, sequence, channel, credit, len).ok()
        })?;
        self.announce();
        Ok(())
    }

    /// Counts a queued frame and tells the host about it.
    fn announce(&mut self) {
        self.sequence = self.sequence.wrapping_add(1);
        self.announced = self.credit;
        SDIODEV.write32(
            SDIO_BASE + sdiodev::TOHOSTMAILBOX_OFFSET,
            sdiodev::HMB_FRAME_IND,
        );
    }
}
