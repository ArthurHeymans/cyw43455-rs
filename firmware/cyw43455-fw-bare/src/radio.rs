//! The radio with its frame queues, tuned to a channel.

use crate::d11::{D11Core, D11Error, RxEnabled, Suspended};
use crate::d11_queue::{Received, RxQueue, TxQueue, TxQueueError};
use crate::phy::{self, PhyError};
use cyw43455_fw::dot11::MacAddr;
use cyw43455_fw::keys::Slot;
use cyw43455_fw::rate::Series;
use cyw43455_fw::scan::Channel;
use cyw43455_fw::tx::{TxFrame, TxStatus};

/// Whose frames to receive.
#[derive(Clone, Copy)]
pub struct Addresses {
    /// Ours. Frames for it get acknowledged.
    pub station: MacAddr,
    /// The access point whose frames to everyone we want.
    pub access_point: Option<MacAddr>,
}

pub struct Radio {
    core: D11Core<RxEnabled>,
    rx: RxQueue,
    tx: TxQueue,
    channel: Channel,
}

impl Radio {
    /// Sets up the radio and listens on `channel`.
    pub fn start(
        mut core: D11Core<Suspended>,
        channel: Channel,
        addresses: Addresses,
    ) -> Result<Self, PhyError> {
        phy::init(&mut core)?;
        let rx = unsafe { RxQueue::start() }.map_err(|_| PhyError::DmaError)?;
        let tx = unsafe { TxQueue::start() }.map_err(|_| PhyError::DmaError)?;
        let core = Self::listen(core, channel, addresses)?;
        Ok(Self {
            core,
            rx,
            tx,
            channel,
        })
    }

    fn listen(
        mut core: D11Core<Suspended>,
        channel: Channel,
        addresses: Addresses,
    ) -> Result<D11Core<RxEnabled>, PhyError> {
        phy::tune(&mut core.phy(), channel)?;
        core.write_shm16_checked(phy::SHM_CURRENT_CHANNEL, channel.chanspec());
        core.set_station_address(addresses.station);
        core.set_access_point(addresses.access_point);
        core.set_access_timing(true);
        Ok(core.enable_rx())
    }

    /// Moves to another channel. What was received before is dropped.
    pub fn tune(mut self, channel: Channel, addresses: Addresses) -> Result<Self, PhyError> {
        let core = self
            .core
            .disable_rx()
            .map_err(|_| PhyError::MacSuspendTimeout)?;
        self.rx.drain(|_| {});
        Ok(Self {
            core: Self::listen(core, channel, addresses)?,
            channel,
            ..self
        })
    }

    /// Loads a key into the hardware, or removes it.
    pub fn set_key(&mut self, slot: Slot, peer: MacAddr, key: Option<&[u8; 16]>) {
        self.core.set_key(slot, peer, key);
    }

    /// Changes whose frames to receive, on the channel we are on.
    pub fn set_access_point(&mut self, bssid: Option<MacAddr>) {
        self.core.set_access_point(bssid);
    }

    pub fn channel(&self) -> Channel {
        self.channel
    }

    /// Passes the next received frame to `f` if it is intact. Returns whether there was one.
    pub fn receive(&mut self, f: impl FnOnce(Received<'_>)) -> bool {
        self.rx.take(|buf| {
            if let Some(received) = Received::from_buffer(buf) {
                f(received);
            }
        })
    }

    /// The frames to send.
    pub fn queue(&mut self) -> &mut TxQueue {
        &mut self.tx
    }

    /// Queues a frame as it is.
    pub fn send(&mut self, frame: &TxFrame) -> Result<(), TxQueueError> {
        self.tx.send(frame, false)
    }

    /// The next frame that is done, and its rates if it carried data.
    pub fn take_tx_status(&mut self) -> Result<Option<(TxStatus, Option<Series>)>, D11Error> {
        let status = self.core.take_tx_status()?;
        Ok(status.map(|status| (status, self.tx.complete(status.frame_id))))
    }
}
