//! The link to `brcmfmac` over SDIO function 2.

use crate::dma64::{DmaError, RxOutcome, SdioDma, SendError};
use crate::mmio::{SDIODEV, dmb};
use crate::sdio::{CORECONTROL_F2_READY, RX_STATUS_OFFSET, SDIO_BASE};
use crate::{console, halt_always, log};
use cyw43455_fw::bcdc::{self, Command, CommandError};
use cyw43455_fw::sdpcm::{self, Channel, SDPCM_HDR_LEN};
use cyw43455_regs::sdiodev;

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
    unsafe { SdioDma::stop() };
    loop {
        core::hint::spin_loop();
    }
}

pub struct HostLink {
    dma: SdioDma,
    /// Sequence number of the next frame we send.
    sequence: u8,
    /// First sequence number the host may not use yet.
    credit: u8,
    /// Whether the host has opened the frame channel.
    opened: bool,
}

impl HostLink {
    /// Frames the host may have on the way. Fewer than the receive ring has buffers.
    const WINDOW: u8 = 8;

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
        let dma = unsafe { SdioDma::init(RX_STATUS_OFFSET) }?;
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
            credit: Self::WINDOW,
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

    /// Handles at most one frame from the host. Commands go to `handler`.
    pub fn poll(&mut self, handler: impl FnOnce(&Command, &mut [u8]) -> Result<(), CommandError>) {
        let status = SDIODEV.read32(SDIO_BASE + sdiodev::INTSTATUS_OFFSET);
        SDIODEV.write32(
            SDIO_BASE + sdiodev::INTSTATUS_OFFSET,
            status & (sdiodev::I_DEVICE_DMA_ACK | sdiodev::I_SMB_NAK),
        );
        if status & sdiodev::I_SMB_NAK != 0 {
            self.recover_failed_read();
        }

        let sequence = self.sequence;
        let mut credit = self.credit;
        let outcome = self.dma.process_rx_with_tx(|raw, out| {
            let frame = sdpcm::decode_rx(raw).ok()?;
            credit = frame.seq.wrapping_add(1 + Self::WINDOW);
            let (header, payload) = out.split_at_mut(SDPCM_HDR_LEN);
            let (channel, len) = match frame.channel {
                Channel::Control => (
                    Channel::Control,
                    bcdc::reply(frame.payload, payload, handler).ok()?,
                ),
                // Nowhere to send data yet. An empty frame still returns the credit.
                _ => (Channel::Event, 0),
            };
            sdpcm::write_header(header, sequence, channel, credit, len).ok()
        });
        self.credit = credit;
        match outcome {
            RxOutcome::Sent => self.announce(),
            RxOutcome::Empty => {}
            RxOutcome::RxError | RxOutcome::Dropped => log!("host: dropped a bad frame"),
            RxOutcome::Stalled => halt_always!(0xD002),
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
        let (sequence, credit) = (self.sequence, self.credit);
        let sent = self.dma.send(|out| {
            let (header, payload) = out.split_at_mut(SDPCM_HDR_LEN);
            let len = fill(payload)?;
            sdpcm::write_header(header, sequence, Channel::Event, credit, len).ok()
        });
        if sent.is_ok() {
            self.announce();
        }
        sent
    }

    /// Counts a queued frame and tells the host about it.
    fn announce(&mut self) {
        self.sequence = self.sequence.wrapping_add(1);
        SDIODEV.write32(
            SDIO_BASE + sdiodev::TOHOSTMAILBOX_OFFSET,
            sdiodev::HMB_FRAME_IND,
        );
    }
}
