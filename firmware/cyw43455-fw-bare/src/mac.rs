//! The wireless side: scans, the link to an access point, and the frames in between.

use crate::boot::read_pmccntr;
use crate::d11::{CYCLES_PER_US, delay_us};
use crate::d11_queue::{Received, TxQueueError};
use crate::dma64::{RING_LEN, SendError};
use crate::host::HostLink;
use crate::log;
use crate::radio::{Addresses, Radio};
use cyw43455_fw::bcdc::CommandError;
use cyw43455_fw::control::{Control, Request};
use cyw43455_fw::dot11::{
    self, Beacon, EthernetHeader, Header, Kind, MacAddr, Management, Outgoing, flags,
};
use cyw43455_fw::event::{Event, EventCode, EventStatus, write_event};
use cyw43455_fw::keys::{Envelope, KeyCommand, Port, Seal};
use cyw43455_fw::rate::RateControl;
use cyw43455_fw::scan::{self, Channel, ChannelSet, ScanCommand, ScanRequest};
use cyw43455_fw::station::{AccessPoint, Action, Actions, JoinError, Millis, Report, Station};
use cyw43455_fw::tx::{TxFrame, TxOutcome};
use heapless::{Deque, Vec};

/// Counts milliseconds. Must be read at least every 26 s.
pub struct Clock {
    cycles: u32,
    now: Millis,
}

impl Clock {
    const CYCLES_PER_MS: u32 = 1000 * CYCLES_PER_US;

    pub fn start() -> Self {
        Self {
            cycles: read_pmccntr(),
            now: 0,
        }
    }

    pub fn now(&mut self) -> Millis {
        let passed = read_pmccntr().wrapping_sub(self.cycles) / Self::CYCLES_PER_MS;
        self.cycles = self.cycles.wrapping_add(passed * Self::CYCLES_PER_MS);
        self.now = self.now.wrapping_add(passed);
        self.now
    }
}

/// A scan the host waits for.
struct Scan {
    sync_id: u16,
    remaining: ChannelSet,
    dwell_ms: Millis,
    /// When we got to the current channel.
    since: Millis,
    /// Between two channels, a linked station goes back to its access point.
    at_home: bool,
    /// Access points already reported, and whether we knew their name. When full, further ones
    /// may be reported again. The host copes with that.
    known: Vec<(MacAddr, bool), 64>,
}

impl Scan {
    /// How long to stay with the access point between two channels.
    const HOME_MS: Millis = 40;

    /// A hidden access point is new again once we hear its name.
    fn is_known(&self, beacon: &Beacon) -> bool {
        self.known
            .iter()
            .any(|&(bssid, named)| bssid == beacon.bssid && (named || !beacon.is_named()))
    }

    fn report(
        &mut self,
        beacon: &Beacon,
        channel: Channel,
        rssi: i16,
        host: &mut HostLink,
        station: MacAddr,
    ) {
        // Strong neighbours are heard on other channels too. Wait until we get to theirs.
        if !beacon.is_on(channel) || self.is_known(beacon) {
            return;
        }
        let event = Event {
            code: EventCode::EscanResult,
            status: EventStatus::Partial,
            reason: 0,
            link_up: false,
            address: beacon.bssid,
        };
        let sent = host.send_event(|out| {
            write_event(out, station, event, |data| {
                scan::write_result(data, self.sync_id, beacon, channel, rssi)
            })
        });
        match sent {
            Ok(()) => {
                let _ = self.known.push((beacon.bssid, beacon.is_named()));
            }
            // The next beacon gets another chance.
            Err(SendError::Full) => {}
            // A probe response of the same access point may be shorter.
            Err(SendError::BadLength) => {
                log!("scan: beacon of {:02x?} is too long", beacon.bssid);
            }
        }
    }
}

/// Something to tell the host once there is room.
#[derive(Clone, Copy)]
enum Notice {
    ScanEnd(u16, EventStatus),
    Station(Report),
}

/// The link to an access point.
struct Link {
    ap: AccessPoint,
    port: Port,
    rate: RateControl,
    /// Last frame received in each QoS stream and without QoS, to drop repetitions.
    seen: [Option<u16>; 17],
}

impl Link {
    fn new(ap: AccessPoint, secured: bool) -> Self {
        Self {
            ap,
            port: Port::new(secured),
            rate: RateControl::new(ap.rates),
            seen: [None; 17],
        }
    }

    /// Turns a received data frame into an Ethernet frame. `None` if it is not for the host.
    fn receive<'a>(
        &mut self,
        header: &Header,
        body: &'a mut [u8],
        seal: Seal,
        station: MacAddr,
    ) -> Option<(EthernetHeader, &'a [u8])> {
        let is_for_us = header.receiver == station || dot11::is_group(header.receiver);
        // The access point sends our own broadcasts back.
        if !is_for_us || header.transmitter != self.ap.bssid || header.third == station {
            return None;
        }
        let stream = match header.kind == Kind::QosData as u8 {
            true => usize::from(body.first()? & 0xF),
            false => 16,
        };
        let sequence = Some(header.sequence.get());
        if header.flags & flags::RETRY != 0 && self.seen[stream] == sequence {
            return None;
        }
        let frame = self.port.open(header, body, seal)?;
        self.seen[stream] = sequence;
        Some(frame)
    }

    /// Sends an Ethernet frame to the access point.
    fn send(
        &mut self,
        ethernet: &[u8],
        station: MacAddr,
        radio: &mut Radio,
    ) -> Option<Result<(), TxQueueError>> {
        let Outgoing {
            mut header,
            encapsulation,
            payload,
        } = Outgoing::from_ethernet(ethernet, station, self.ap.bssid)?;
        let [.., high, low] = encapsulation;
        let kind = [high, low];
        // The start of a link is worth the slowest rate.
        let rate = match kind == dot11::EAPOL {
            true => self.ap.rates.basic,
            false => self.rate.rate(),
        };
        let envelope = self.port.envelope(kind)?;
        let sealed = matches!(envelope, Envelope::Sealed(_));
        let ccmp = match &envelope {
            Envelope::Sealed(header) => &header[..],
            Envelope::Plain => &[],
        };
        if sealed {
            header.flags |= flags::PROTECTED;
        }
        let frame = TxFrame {
            header,
            body: &[ccmp, &encapsulation, payload],
            rate,
            fallback: match kind == dot11::EAPOL {
                true => [rate; 2],
                false => self.rate.fallback(),
            },
            channel: self.ap.channel,
            sealed,
        };
        Some(radio.queue().send(&frame, true))
    }
}

pub struct Mac {
    /// `None` once it stopped responding, or if it never came up.
    radio: Option<Radio>,
    station: Station,
    link: Option<Link>,
    scan: Option<Scan>,
    notices: Deque<Notice, 8>,
    /// When a frame was last done, or there was none to send.
    progress: Millis,
    now: Millis,
}

impl Mac {
    pub fn new(radio: Option<Radio>, station: MacAddr) -> Self {
        Self {
            radio,
            station: Station::new(station),
            scan: None,
            link: None,
            notices: Deque::new(),
            progress: 0,
            now: 0,
        }
    }

    pub fn station(&self) -> &Station {
        &self.station
    }

    /// Carries out what a command asked for.
    pub fn execute(&mut self, request: Request) -> Result<(), CommandError> {
        match request {
            Request::Scan(ScanCommand::Start(scan)) => self.start_scan(scan),
            Request::Scan(ScanCommand::Abort) => {
                self.end_scan(EventStatus::Aborted);
                Ok(())
            }
            Request::SetAddress(address) => {
                if self.station.access_point().is_some() || self.station.is_joining() {
                    return Err(CommandError::Busy);
                }
                self.station.set_address(address);
                // The radio learns it when it next tunes.
                self.tune(self.station.channel());
                Ok(())
            }
            Request::SetSecurity(element) => {
                self.station.security = element;
                Ok(())
            }
            Request::ChangeKey(key) => {
                log!("station: {key:?}");
                match &mut self.link {
                    Some(link) => {
                        link.port.apply(&key);
                        self.load_key(&key);
                    }
                    // The host also cleans up after a link that is gone.
                    None if matches!(key, KeyCommand::Remove(_)) => {}
                    None => return Err(CommandError::NotAssociated),
                }
                Ok(())
            }
            Request::Join(join) => {
                if self.radio.is_none() {
                    return Err(CommandError::Failed);
                }
                self.end_scan(EventStatus::Aborted);
                self.link = None;
                let actions = self.station.join(join, self.now);
                self.perform(actions);
                Ok(())
            }
            Request::Leave => {
                // To say goodbye on the right channel.
                self.end_scan(EventStatus::Aborted);
                let actions = self.station.leave();
                self.perform(actions);
                Ok(())
            }
        }
    }

    fn tune(&mut self, channel: Channel) {
        let addresses = Addresses {
            station: self.station.address(),
            access_point: self.station.access_point().map(|ap| ap.bssid),
        };
        let Some(radio) = self.radio.take() else {
            return;
        };
        match radio.tune(channel, addresses) {
            Ok(radio) => self.radio = Some(radio),
            Err(error) => log!("radio: {error:?}"),
        }
    }

    /// Waits for the queued frames, but not for long.
    fn finish_sending(&mut self) {
        /// Enough for a full queue at a reasonable rate.
        const LIMIT_US: u32 = 30_000;
        const STEP_US: u32 = 100;
        for _ in 0..LIMIT_US / STEP_US {
            self.take_tx_statuses();
            let busy = |radio: &mut Radio| !radio.queue().is_idle();
            if !self.radio.as_mut().is_some_and(busy) {
                return;
            }
            delay_us(STEP_US);
        }
    }

    /// Leaves the access point's channel. New frames wait in the queue until we are back.
    fn go_away(&mut self, channel: Channel) {
        // From the second channel on, the queue only has frames that wait.
        if !self
            .radio
            .as_mut()
            .is_some_and(|radio| radio.queue().is_held())
        {
            self.finish_sending();
        }
        if let Some(radio) = &mut self.radio {
            radio.queue().hold();
        }
        self.tune(channel);
    }

    fn go_home(&mut self) {
        self.tune(self.station.channel());
        if let Some(radio) = &mut self.radio {
            radio.queue().release();
        }
        self.station.heard(self.now);
        self.progress = self.now;
    }

    fn perform(&mut self, actions: Actions) {
        if actions.is_empty() {
            return;
        }
        let ap = self.station.access_point().map(|ap| ap.bssid);
        if let Some(radio) = &mut self.radio {
            radio.set_access_point(ap);
        }
        for action in actions {
            match action {
                Action::Listen(channel) => {
                    self.finish_sending();
                    self.tune(channel);
                }
                Action::Send(frame) => {
                    let Some(radio) = &mut self.radio else {
                        continue;
                    };
                    let sent = radio.send(&TxFrame {
                        header: frame.header,
                        body: &[&frame.body],
                        rate: frame.rate,
                        fallback: [frame.rate; 2],
                        channel: frame.channel,
                        sealed: false,
                    });
                    log!("station: send {:#04x}: {sent:?}", frame.header.kind);
                }
                Action::Report(report) => {
                    log!("station: {report:02x?}");
                    match (report, self.station.link()) {
                        (Report::LinkUp(_), Some(&ap)) => {
                            self.link = Some(Link::new(ap, self.station.is_secured()));
                        }
                        (Report::Joined(_), _) => {}
                        _ => self.link = None,
                    }
                    self.notify(Notice::Station(report));
                }
            }
        }
    }

    fn load_key(&mut self, command: &KeyCommand) {
        let (slot, key) = match command {
            KeyCommand::Install { slot, key, .. } => (*slot, Some(key)),
            KeyCommand::Remove(slot) => (*slot, None),
        };
        if let (Some(link), Some(radio)) = (&self.link, &mut self.radio) {
            radio.set_key(slot, link.ap.bssid, key);
        }
    }

    fn notify(&mut self, notice: Notice) {
        if self.notices.push_back(notice).is_err() {
            log!("mac: the host does not read its events");
        }
    }

    fn start_scan(&mut self, request: ScanRequest) -> Result<(), CommandError> {
        if self.radio.is_none() {
            return Err(CommandError::Failed);
        }
        if self.scan.is_some() || self.station.is_joining() {
            return Err(CommandError::Busy);
        }
        self.scan = Some(Scan {
            sync_id: request.sync_id,
            remaining: request.channels,
            dwell_ms: request.dwell_ms,
            since: self.now,
            at_home: false,
            known: Vec::new(),
        });
        self.scan_next_channel();
        Ok(())
    }

    fn scan_next_channel(&mut self) {
        let Some(scan) = &mut self.scan else { return };
        scan.at_home = false;
        scan.since = self.now;
        match scan.remaining.pop() {
            Some(channel) => self.go_away(channel),
            None => {
                log!("scan {:#06x}: {} found", scan.sync_id, scan.known.len());
                self.end_scan(EventStatus::Success);
            }
        }
    }

    fn end_scan(&mut self, status: EventStatus) {
        if let Some(scan) = self.scan.take() {
            self.notify(Notice::ScanEnd(scan.sync_id, status));
            if !scan.at_home {
                self.go_home();
            }
        }
    }

    fn poll_scan(&mut self) {
        let linked = self.link.is_some();
        let Some(scan) = &mut self.scan else { return };
        let stay = if scan.at_home {
            Scan::HOME_MS
        } else {
            scan.dwell_ms
        };
        if self.now.wrapping_sub(scan.since) < stay {
            return;
        }
        if linked && !scan.at_home {
            scan.at_home = true;
            scan.since = self.now;
            self.go_home();
        } else {
            self.scan_next_channel();
        }
    }

    /// Whether the radio is on a foreign channel.
    fn is_away(&self) -> bool {
        self.scan.as_ref().is_some_and(|scan| !scan.at_home)
    }

    /// How many frames [`Self::transmit`] can take. Without a link it drops them.
    pub fn room(&mut self) -> usize {
        match (&self.link, &mut self.radio) {
            (Some(_), Some(radio)) => radio.queue().room(),
            _ => usize::MAX,
        }
    }

    /// Sends an Ethernet frame of the host to the access point.
    pub fn transmit(&mut self, ethernet: &[u8]) {
        let (Some(radio), Some(link)) = (&mut self.radio, &mut self.link) else {
            return;
        };
        match link.send(ethernet, self.station.address(), radio) {
            // The host may always send a little more than there is room for: see `HostLink`.
            None | Some(Ok(()) | Err(TxQueueError::Full)) => {}
            Some(Err(error)) => log!("mac: dropped a frame: {error:?}"),
        }
    }

    /// Does what is due now.
    pub fn poll(&mut self, now: Millis, host: &mut HostLink, control: &Control) {
        self.now = now;
        self.send_notices(host, control);
        self.receive(host, control);
        self.take_tx_statuses();
        if !self.is_away() {
            let actions = self.station.poll(now);
            self.perform(actions);
        }
        self.poll_scan();
        self.check_sending();
        if self.radio.is_none() {
            self.end_scan(EventStatus::Failed);
            let actions = self.station.radio_lost();
            self.perform(actions);
        }
    }

    /// Handles received frames, but only a few with data: decrypting them takes long, and the
    /// host must get its turn.
    fn receive(&mut self, host: &mut HostLink, control: &Control) {
        const DATA_FRAMES: u32 = 2;
        let mut data_frames = 0;
        for _ in 0..RING_LEN {
            // The host must learn about a link before it gets frames from there.
            self.send_notices(host, control);
            if !self.notices.is_empty() {
                return;
            }
            let Some(radio) = &mut self.radio else { return };
            let channel = radio.channel();
            let (station, link, scan) = (&mut self.station, &mut self.link, &mut self.scan);
            let now = self.now;
            let mut actions = Actions::new();
            let had_frame = radio.receive(|Received { frame, rssi, seal }| {
                let Some((header, body)) = dot11::split(frame) else {
                    return;
                };
                if matches!(Kind::try_from(header.kind), Ok(Kind::Data | Kind::QosData)) {
                    let frame = link
                        .as_mut()
                        .and_then(|link| link.receive(&header, body, seal, station.address()));
                    if let Some((ethernet, payload)) = frame {
                        data_frames += 1;
                        station.heard(now);
                        // Dropped if the host is too slow, like any network card does.
                        let _ = host.send_data(&ethernet, payload);
                    }
                    return;
                }
                let Some(management) = Management::parse(&header, body) else {
                    return;
                };
                if let (Some(scan), Management::Beacon(beacon)) = (scan.as_mut(), management) {
                    scan.report(&beacon, channel, rssi, host, station.address());
                }
                actions = station.receive(&header, management, rssi, now);
            });
            self.perform(actions);
            if !had_frame || data_frames == DATA_FRAMES {
                return;
            }
        }
    }

    fn take_tx_statuses(&mut self) {
        for _ in 0..RING_LEN {
            let Some(radio) = &mut self.radio else { return };
            match radio.take_tx_status() {
                Ok(Some((status, rate))) => {
                    self.progress = self.now;
                    if let (Some(link), Some(rate), TxOutcome::Acked | TxOutcome::NotAcked) =
                        (&mut self.link, rate, status.outcome)
                    {
                        let acked = status.outcome == TxOutcome::Acked;
                        link.rate.report(rate, acked, status.attempts);
                    }
                }
                Ok(None) => return,
                Err(error) => {
                    log!("radio: {error:?}");
                    self.radio = None;
                }
            }
        }
    }

    /// Gives the radio up if it does not send what is queued.
    fn check_sending(&mut self) {
        const PATIENCE_MS: Millis = 1000;
        let waiting = !self.is_away()
            && self
                .radio
                .as_mut()
                .is_some_and(|radio| !radio.queue().is_idle());
        if !waiting {
            self.progress = self.now;
        } else if self.now.wrapping_sub(self.progress) > PATIENCE_MS {
            log!("radio: frames do not get out");
            self.radio = None;
        }
    }

    fn send_notices(&mut self, host: &mut HostLink, control: &Control) {
        while let Some(&notice) = self.notices.front() {
            if self.send_notice(notice, host, control) == Err(SendError::Full) {
                return;
            }
            self.notices.pop_front();
        }
    }

    fn send_notice(
        &self,
        notice: Notice,
        host: &mut HostLink,
        control: &Control,
    ) -> Result<(), SendError> {
        let station = self.station.address();
        let event = |code, status, reason, address| Event {
            code,
            status,
            reason,
            link_up: false,
            address,
        };
        let mut send = |event: Event, fill: &dyn Fn(&mut [u8]) -> Option<usize>| {
            if !control.wants(event.code) {
                return Ok(());
            }
            host.send_event(|out| write_event(out, station, event, |data| fill(data)))
        };
        let nothing = |_: &mut [u8]| Some(0);
        match notice {
            Notice::ScanEnd(sync_id, status) => {
                send(event(EventCode::EscanResult, status, 0, station), &|data| {
                    scan::write_end(data, sync_id)
                })
            }
            Notice::Station(Report::LinkUp(ap)) => send(
                Event {
                    link_up: true,
                    ..event(EventCode::Link, EventStatus::Success, 0, ap)
                },
                &nothing,
            ),
            Notice::Station(Report::Joined(ap)) => send(
                event(EventCode::SetSsid, EventStatus::Success, 0, ap),
                &nothing,
            ),
            Notice::Station(Report::JoinFailed(error)) => {
                let status = match error {
                    JoinError::NotFound => EventStatus::NoNetworks,
                    JoinError::Refused => EventStatus::Failed,
                };
                send(event(EventCode::SetSsid, status, 0, station), &nothing)
            }
            Notice::Station(Report::Dismissed(ap, kind, reason)) => {
                let code = match kind {
                    Kind::Disassociation => EventCode::DisassociatedByPeer,
                    _ => EventCode::DeauthenticatedByPeer,
                };
                let reason = u32::from(reason.0);
                send(event(code, EventStatus::Success, reason, ap), &nothing)
            }
            Notice::Station(Report::LinkDown(ap)) => {
                /// What stock says after the access point ended the link.
                const DISASSOCIATED: u32 = 2;
                send(
                    event(EventCode::Link, EventStatus::Success, DISASSOCIATED, ap),
                    &nothing,
                )
            }
        }
    }
}
