//! SDIO Device Core (`0x18004000`, `rev 21`) F2 echo service.

use crate::dma64::{
    Arrival, DmaError, FromHost, Headers, RING_LEN, RingMemory, Taken, ToHost, start_sdio_queues,
};
use crate::mmio::SDIODEV;
use core::arch::asm;
use cyw43455_fw::sdpcm::{self, Channel};
use cyw43455_regs::sdiodev;
use tock_registers::{Read, Write};

/// Measured on live stock 7.45.265 (`rcv0.ctrl = 0x00080811` -> `RO = 8`).
pub const RX_STATUS_OFFSET: usize = 8;

#[unsafe(link_section = ".buffers")]
static SEND_MEMORY: RingMemory<RING_LEN> = RingMemory::new();
#[unsafe(link_section = ".buffers")]
static RECEIVE_MEMORY: RingMemory<RING_LEN> = RingMemory::new();

/// The echo writes its headers itself, and sends no bundles.
struct Finished;

impl Headers for Finished {
    fn frame(&mut self, _: &mut [u8]) {}
    fn list(&mut self, _: &mut [u8], _: &[u16]) -> usize {
        0
    }
    fn bundle(&mut self, _: &mut [u8], _: usize) {}
}

pub struct F2Echo {
    to_host: ToHost<RING_LEN>,
    from_host: FromHost,
    tx_seq: u8,
    last_dma_err: bool,
    pub rx_frames: u32,
    pub tx_frames: u32,
    pub rx_errors: u32,
    pub rx_dropped: u32,
    pub dma_errors: u32,
    pub last_len: u32,
    pub last_seq: u32,
}

impl F2Echo {
    /// # Safety
    /// Must be called only once; takes exclusive ownership of SDIO F2 DMA64 rings.
    pub unsafe fn init() -> Result<Self, DmaError> {
        SDIODEV.reg(sdiodev::INTMASK).set(0);
        // Clear only device-owned DMA bits; preserve host mailbox bits (0xF0).
        SDIODEV
            .w1c_reg(sdiodev::INTSTATUS)
            .clear(sdiodev::I_DEVICE_DMA_ACK);
        let (to_host, from_host) =
            unsafe { start_sdio_queues(RX_STATUS_OFFSET, &SEND_MEMORY, &RECEIVE_MEMORY)? };
        SDIODEV
            .reg(sdiodev::CORECONTROL)
            .modify(sdiodev::CoreControl::F2_READY::SET);
        Ok(Self {
            to_host,
            from_host,
            tx_seq: 0,
            last_dma_err: false,
            rx_frames: 0,
            tx_frames: 0,
            rx_errors: 0,
            rx_dropped: 0,
            dma_errors: 0,
            last_len: 0,
            last_seq: 0,
        })
    }

    pub fn regs(&self) -> (u32, u32, u32, u32, u32, u32) {
        let cs = SDIODEV.reg(sdiodev::CORESTATUS).get();
        let is = SDIODEV.w1c_reg(sdiodev::INTSTATUS).get();
        let ((rs0, rs1), (ts0, ts1)) = (self.from_host.statuses(), self.to_host.statuses());
        (cs, is, rs0, rs1, ts0, ts1)
    }

    pub fn poll(&mut self) {
        let is = SDIODEV.w1c_reg(sdiodev::INTSTATUS).get();
        let has_err =
            (is & sdiodev::I_ERRORS) != 0 || self.to_host.has_error() || self.from_host.has_error();
        if has_err && !self.last_dma_err {
            self.dma_errors = self.dma_errors.wrapping_add(1);
        }
        self.last_dma_err = has_err;
        // Acknowledge ONLY device-owned DMA bits; never clear host mailbox bits (I_HMB_SW_MASK).
        let ack = is & sdiodev::I_DEVICE_DMA_ACK;
        if ack != 0 {
            SDIODEV.w1c_reg(sdiodev::INTSTATUS).clear(ack);
        }

        let tx_seq = self.tx_seq;
        let mut trigger_fault = false;
        let mut last_len = self.last_len;
        let mut last_seq = self.last_seq;

        let to_host = &mut self.to_host;
        let mut sent = false;
        let arrival = self.from_host.receive(|raw, _| {
            last_len = raw.len() as u32;
            let Ok(frame) = sdpcm::decode(raw) else {
                return Taken::Malformed;
            };
            if frame.channel == Channel::Test && frame.payload == b"FAULT" {
                trigger_fault = true;
                return Taken::Bytes(raw.len());
            }
            let credit = frame.seq.wrapping_add(8);
            let echo = to_host.send(&mut Finished, |out| {
                sdpcm::encode(out, tx_seq, frame.channel, credit, frame.payload).ok()
            });
            if echo.is_err() {
                return Taken::Nothing;
            }
            last_seq = frame.seq as u32;
            sent = true;
            Taken::Bytes(raw.len())
        });

        self.last_len = last_len;
        self.last_seq = last_seq;

        if trigger_fault {
            // Deliberate undefined instruction to verify real 0x199C00 exception vector path.
            unsafe { asm!("udf #0", options(noreturn)) };
        }

        match arrival {
            Arrival::None => {}
            Arrival::Handled if !sent => {}
            Arrival::Handled => {
                self.rx_frames = self.rx_frames.wrapping_add(1);
                self.tx_seq = self.tx_seq.wrapping_add(1);
                self.tx_frames = self.tx_frames.wrapping_add(1);
                SDIODEV
                    .reg(sdiodev::TOHOSTMAILBOX)
                    .write(sdiodev::ToHostMailbox::FRAME_IND::SET);
            }
            Arrival::Bad => {
                self.rx_errors = self.rx_errors.wrapping_add(1);
            }
            Arrival::Stalled => {
                crate::halt_always!(0xD002);
            }
        }
    }
}
