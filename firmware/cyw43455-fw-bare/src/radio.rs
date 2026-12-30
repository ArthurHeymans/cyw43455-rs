//! The radio with its receive queue, either off or listening on a channel.

use crate::d11::{D11Core, RxEnabled, Suspended};
use crate::d11_queue::{MAC_HDR_OFFSET, RxQueue};
use crate::phy::{self, PhyError};
use cyw43455_fw::scan::Channel;

pub struct Radio<State> {
    core: D11Core<State>,
    rx: RxQueue,
}

/// An intact 802.11 frame, without its check sequence.
pub struct Received<'a> {
    pub frame: &'a [u8],
    pub rssi: i16,
}

impl<'a> Received<'a> {
    /// `None` if the check sequence was wrong or the frame is too short.
    fn from_buffer(buf: &'a [u8]) -> Option<Self> {
        const RSSI: usize = 9;
        const RX_STATUS_1: usize = 16;
        const FCS_ERROR: u8 = 1;
        const FCS_LEN: usize = 4;

        let frame = buf.get(MAC_HDR_OFFSET..buf.len().checked_sub(FCS_LEN)?)?;
        (buf[RX_STATUS_1] & FCS_ERROR == 0).then_some(Self {
            frame,
            rssi: i16::from(buf[RSSI] as i8),
        })
    }
}

impl Radio<Suspended> {
    pub fn start(mut core: D11Core<Suspended>) -> Result<Self, PhyError> {
        phy::init(&mut core)?;
        let rx = unsafe { RxQueue::start() }.map_err(|_| PhyError::DmaError)?;
        Ok(Self { core, rx })
    }

    /// Tunes to `channel` and starts receiving.
    pub fn listen(mut self, channel: Channel) -> Result<Radio<RxEnabled>, PhyError> {
        phy::tune(&mut self.core.phy(), channel)?;
        self.core
            .write_shm16_checked(phy::SHM_CURRENT_CHANNEL, channel.chanspec());
        // What is left in the queue is from the last channel.
        self.rx.drain(|_| {});
        Ok(Radio {
            core: self.core.enable_rx(),
            rx: self.rx,
        })
    }
}

impl Radio<RxEnabled> {
    pub fn receive(&mut self, mut f: impl FnMut(Received<'_>)) {
        self.rx.drain(|buf| {
            if let Some(received) = Received::from_buffer(buf) {
                f(received);
            }
        });
    }

    pub fn stop(self) -> Result<Radio<Suspended>, PhyError> {
        Ok(Radio {
            core: self
                .core
                .disable_rx()
                .map_err(|_| PhyError::MacSuspendTimeout)?,
            rx: self.rx,
        })
    }
}
