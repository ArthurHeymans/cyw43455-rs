//! Runs the scans the host asks for: listens on each channel in turn and reports every access
//! point it hears once.

use crate::boot::read_pmccntr;
use crate::d11::{CYCLES_PER_US, RxEnabled, Suspended};
use crate::dma64::SendError;
use crate::host::HostLink;
use crate::log;
use crate::phy::PhyError;
use crate::radio::Radio;
use cyw43455_fw::bcdc::CommandError;
use cyw43455_fw::control::Control;
use cyw43455_fw::event::{EventCode, EventStatus, write_event};
use cyw43455_fw::scan::{self, Beacon, Channel, ChannelSet, ScanCommand, ScanRequest};
use cyw43455_fw::tx::MacAddr;

pub enum Scanner {
    Idle(Radio<Suspended>),
    Listening(Radio<RxEnabled>, Scan),
    /// Done, but the host does not know yet.
    Ending(Radio<Suspended>, u16, EventStatus),
    /// The radio stopped responding, or never came up. Holds a scan the host still waits for.
    Broken(Option<u16>),
}

pub struct Scan {
    sync_id: u16,
    channel: Channel,
    remaining: ChannelSet,
    dwell_cycles: u32,
    /// Cycle counter when we started to listen on this channel.
    since: u32,
}

/// Access points already reported in this scan. Kept outside [`Scanner`], which moves often.
pub struct Reported {
    /// The flag tells whether we knew the name.
    known: [(MacAddr, bool); Self::MAX],
    count: usize,
}

impl Default for Reported {
    fn default() -> Self {
        Self {
            known: [([0; 6], false); Self::MAX],
            count: 0,
        }
    }
}

impl Reported {
    const MAX: usize = 64;

    /// A hidden access point is new again once we hear its name.
    fn contains(&self, beacon: &Beacon) -> bool {
        self.known[..self.count]
            .iter()
            .any(|&(bssid, named)| bssid == beacon.bssid && (named || !beacon.is_named()))
    }

    /// When full, further access points may be reported again. The host copes with that.
    fn insert(&mut self, beacon: &Beacon) {
        if let Some(slot) = self.known.get_mut(self.count) {
            *slot = (beacon.bssid, beacon.is_named());
            self.count += 1;
        }
    }
}

impl Scanner {
    /// Whether a command can be carried out now. Ask before telling the host that it was.
    pub fn accepts(&self, command: ScanCommand) -> Result<(), CommandError> {
        match (self, command) {
            // Without a scan there is nothing to abort, which is fine too.
            (_, ScanCommand::Abort) | (Self::Idle(_), ScanCommand::Start(_)) => Ok(()),
            (Self::Broken(_), ScanCommand::Start(_)) => Err(CommandError::Failed),
            (Self::Listening(..) | Self::Ending(..), ScanCommand::Start(_)) => {
                Err(CommandError::Busy)
            }
        }
    }

    /// Starts or aborts a scan. Does nothing if [`Self::accepts`] would refuse.
    pub fn command(self, command: ScanCommand, reported: &mut Reported) -> Self {
        match (self, command) {
            (Self::Idle(radio), ScanCommand::Start(request)) => {
                reported.count = 0;
                Self::begin(radio, request).unwrap_or_else(|e| Self::broken(e, request.sync_id))
            }
            (Self::Listening(radio, scan), ScanCommand::Abort) => radio.stop().map_or_else(
                |e| Self::broken(e, scan.sync_id),
                |radio| Self::Ending(radio, scan.sync_id, EventStatus::Aborted),
            ),
            (state, _) => state,
        }
    }

    fn begin(radio: Radio<Suspended>, mut request: ScanRequest) -> Result<Self, PhyError> {
        let Some(channel) = request.channels.pop() else {
            return Ok(Self::Ending(radio, request.sync_id, EventStatus::Success));
        };
        Ok(Self::Listening(
            radio.listen(channel)?,
            Scan {
                sync_id: request.sync_id,
                channel,
                remaining: request.channels,
                dwell_cycles: request.dwell_ms * 1000 * CYCLES_PER_US,
                since: read_pmccntr(),
            },
        ))
    }

    fn broken(error: PhyError, sync_id: u16) -> Self {
        log!("radio: {error:?}");
        Self::Broken(Some(sync_id))
    }

    /// Does what is due now.
    pub fn poll(self, host: &mut HostLink, control: &Control, reported: &mut Reported) -> Self {
        match self {
            Self::Listening(mut radio, scan) => {
                radio.receive(|received| {
                    if let Some(beacon) = Beacon::parse(received.frame) {
                        scan.report(&beacon, received.rssi, host, control, reported);
                    }
                });
                if read_pmccntr().wrapping_sub(scan.since) < scan.dwell_cycles {
                    return Self::Listening(radio, scan);
                }
                let sync_id = scan.sync_id;
                Self::next_channel(radio, scan, reported)
                    .unwrap_or_else(|e| Self::broken(e, sync_id))
            }
            Self::Ending(radio, sync_id, status) => {
                if send_end(host, control, sync_id, status) {
                    Self::Idle(radio)
                } else {
                    Self::Ending(radio, sync_id, status)
                }
            }
            Self::Broken(Some(sync_id)) => {
                let sent = send_end(host, control, sync_id, EventStatus::Failed);
                Self::Broken((!sent).then_some(sync_id))
            }
            state => state,
        }
    }

    fn next_channel(
        radio: Radio<RxEnabled>,
        mut scan: Scan,
        reported: &Reported,
    ) -> Result<Self, PhyError> {
        let radio = radio.stop()?;
        let Some(channel) = scan.remaining.pop() else {
            log!("scan {:#06x}: {} found", scan.sync_id, reported.count);
            return Ok(Self::Ending(radio, scan.sync_id, EventStatus::Success));
        };
        let radio = radio.listen(channel)?;
        scan.channel = channel;
        scan.since = read_pmccntr();
        Ok(Self::Listening(radio, scan))
    }
}

/// Tells the host that a scan is over. Returns whether the event was queued.
fn send_end(host: &mut HostLink, control: &Control, sync_id: u16, status: EventStatus) -> bool {
    host.send_event(|out| {
        write_event(
            out,
            control.station(),
            EventCode::EscanResult,
            status,
            |data| scan::write_end(data, sync_id),
        )
    })
    .is_ok()
}

impl Scan {
    fn report(
        &self,
        beacon: &Beacon,
        rssi: i16,
        host: &mut HostLink,
        control: &Control,
        reported: &mut Reported,
    ) {
        // Strong neighbours are heard on other channels too. Wait until we get to theirs.
        if !beacon.is_on(self.channel)
            || reported.contains(beacon)
            || !control.wants(EventCode::EscanResult)
        {
            return;
        }
        let sent = host.send_event(|out| {
            write_event(
                out,
                control.station(),
                EventCode::EscanResult,
                EventStatus::Partial,
                |data| scan::write_result(data, self.sync_id, beacon, self.channel, rssi),
            )
        });
        match sent {
            Ok(()) => reported.insert(beacon),
            // The next beacon gets another chance.
            Err(SendError::Full) => {}
            // A probe response of the same access point may be shorter.
            Err(SendError::BadLength) => {
                log!("scan: beacon of {:02x?} is too long", beacon.bssid);
            }
        }
    }
}
