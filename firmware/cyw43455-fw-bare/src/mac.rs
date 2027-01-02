//! The wireless side: scans, the link to an access point, and the frames in between.

use crate::boot::read_pmccntr;
use crate::d11::{CYCLES_PER_US, delay_us};
use crate::d11_queue::{Received, TxQueueError};
use crate::dma64::SendError;
use crate::host::{HostLink, NoRoom};
use crate::log;
use crate::radio::{Addresses, Radio};
use crate::reorder::Sessions;
use cyw43455_fw::aggregation::{SEQUENCES, WINDOW};
use cyw43455_fw::bcdc::CommandError;
use cyw43455_fw::control::{Control, Request};
use cyw43455_fw::dot11::{
    self, Beacon, BlockAck, BlockAckRequest, Header, Kind, MacAddr, Management, Outgoing, Role,
    flags,
};
use cyw43455_fw::event::{Event, EventCode, EventStatus, write_event};
use cyw43455_fw::keys::{Envelope, KeyCommand, Port, Seal, Slot};
use cyw43455_fw::power_save::{PowerSave, Schedule, Step};
use cyw43455_fw::rate::RateControl;
use cyw43455_fw::scan::{self, Channel, ChannelSet, ScanCommand, ScanRequest};
use cyw43455_fw::spectrum::Spectrum;
use cyw43455_fw::station::{
    ANSWER_MS, AccessPoint, Action, Actions, JoinError, Millis, Report, Ssid, Station, Unnamed,
};
use cyw43455_fw::tx::{FrameId, Qos, TxFrame, TxOutcome};
use heapless::{Deque, Vec};

/// Counts milliseconds. Must be read at least every 26 s.
///
/// The cycle counter stops while the CPU is halted, see [`Self::skip`].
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

    /// Adds time that the cycle counter missed.
    pub fn skip(&mut self, us: u64) {
        const US_PER_MS: u64 = 1000;
        self.now = self.now.wrapping_add((us / US_PER_MS) as Millis);
        let rest = (us % US_PER_MS) as u32 * CYCLES_PER_US;
        self.cycles = self.cycles.wrapping_sub(rest);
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
    /// Networks that may be hidden.
    ssids: Vec<Ssid, 10>,
    /// Hidden networks here, and how many of the names we already asked each of them for.
    unnamed: Vec<(Unnamed, usize), 4>,
    /// When we last did that.
    asked: Option<Millis>,
    dwell_ms: Millis,
    /// When we got to the current channel, once the radio is there.
    since: Option<Millis>,
    /// Between two channels, a linked station goes back to its access point.
    at_home: bool,
    /// Whether we heard its beacon since then.
    heard_home: bool,
    /// Access points already reported, and whether we knew their name. When full, further ones
    /// may be reported again. The host copes with that.
    known: Vec<(MacAddr, bool), 64>,
}

impl Scan {
    /// How long to stay with the access point between two channels, at least.
    const HOME_MS: Millis = 40;
    /// How long to wait there for a beacon, which may announce a move. They usually come every
    /// 102 ms. The host gives up on the scan after 10 s.
    const BEACON_MS: Millis = 110;

    const fn go_home(&mut self) {
        self.at_home = true;
        self.heard_home = false;
        self.since = None;
    }

    /// Whether there is time left to ask someone here and wait for the answer.
    fn may_ask(&self, now: Millis) -> bool {
        let is_early = |since| now.wrapping_sub(since) < self.dwell_ms;
        !self.at_home && self.since.is_some_and(is_early)
    }

    /// Whether it is time for the next channel.
    fn is_over(&mut self, now: Millis) -> bool {
        let waits = |asked| now.wrapping_sub(asked) < ANSWER_MS;
        let stay = match (self.at_home, self.heard_home) {
            (false, _) if self.asked.is_some_and(waits) => self.dwell_ms + ANSWER_MS,
            (false, _) => self.dwell_ms,
            (true, true) => Self::HOME_MS,
            (true, false) => Self::BEACON_MS,
        };
        now.wrapping_sub(*self.since.get_or_insert(now)) >= stay
    }

    fn is_known_by_name(&self, bssid: MacAddr) -> bool {
        self.known.contains(&(bssid, true))
    }

    /// Notes a hidden network that we can ask for its name.
    fn note_unnamed(&mut self, beacon: &Beacon, channel: Channel) {
        let is_noted = |(noted, _): &(Unnamed, usize)| noted.bssid == beacon.bssid;
        if self.at_home
            || self.ssids.is_empty()
            || self.is_known_by_name(beacon.bssid)
            || self.unnamed.iter().any(is_noted)
        {
            return;
        }
        if let Some(unnamed) = Unnamed::from_beacon(beacon, channel) {
            // If there are more, we may hear them again.
            let _ = self.unnamed.push((unnamed, 0));
        }
    }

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

/// Most frames to handle before the host gets its turn.
const FRAMES_PER_POLL: usize = 16;

/// Something to tell the host once there is room.
#[derive(Clone, Copy)]
enum Notice {
    ScanEnd(u16, EventStatus),
    Station(Report),
}

/// Whether we may send aggregates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sending {
    /// Not asked yet, or no use.
    Single,
    /// Asked the access point this often, last at this time.
    Asked(u8, Millis),
    Agreed,
    Refused,
}

/// The link to an access point.
struct Link {
    ap: AccessPoint,
    port: Port,
    rate: RateControl,
    /// Last frame received in each QoS stream and without QoS, to drop repetitions.
    seen: [Option<u16>; 17],
    /// Aggregates to the access point.
    sending: Sending,
    /// Number of the next QoS data frame.
    sequence: u16,
    power: PowerSave,
}

/// The QoS stream for everything we send: best effort.
const STREAM: u8 = 0;

/// What it takes to hand received data to the host.
struct Delivery<'a> {
    station: MacAddr,
    host: &'a mut HostLink,
    sessions: &'a mut Sessions,
    now: Millis,
}

/// Hands a data frame to the host, if it may pass.
fn deliver(port: &mut Port, frame: &mut [u8], seal: Seal, station: MacAddr, host: &mut HostLink) {
    let Some((header, body)) = dot11::split(frame) else {
        return;
    };
    if let Some((ethernet, payload)) = port.open(&header, body, seal)
        // The access point sends our own broadcasts back.
        && ethernet.source != station
    {
        // Dropped if the host is too slow, like any network card does.
        let _ = host.send_data(&ethernet, payload);
    }
}

impl Link {
    fn new(ap: AccessPoint, secured: bool, role: Role, sent: u64, now: Millis) -> Self {
        Self {
            ap,
            port: Port::new(secured, role, sent),
            rate: RateControl::new(ap.rates),
            seen: [None; 17],
            sending: Sending::Single,
            sequence: 0,
            power: PowerSave::new(now),
        }
    }

    /// Handles a received data frame. Returns whether it came from the access point.
    fn receive(&mut self, header: &Header, frame: &mut [u8], seal: Seal, to: Delivery) -> bool {
        let is_group = dot11::is_group(header.receiver);
        if header.transmitter != self.ap.bssid || (header.receiver != to.station && !is_group) {
            return false;
        }
        let stream = frame
            .get(size_of::<Header>()..)
            .and_then(|body| dot11::qos_stream(header, body));
        let sequence = header.sequence.get();
        let port = &mut self.port;
        let is_trusted =
            dot11::split(frame).is_some_and(|(header, body)| port.trusts(&header, body, seal));
        if !is_trusted {
            // Part of the key exchange, if anything.
            deliver(port, frame, seal, to.station, to.host);
            return true;
        }
        if let Some(stream) = stream.filter(|_| !is_group)
            && to
                .sessions
                .receive(stream, sequence >> 4, frame, seal, to.now, |frame, seal| {
                    deliver(port, frame, seal, to.station, to.host);
                })
        {
            return true;
        }
        // Nobody acknowledges frames to everyone, so they are not repeated.
        let is_new = is_group || {
            let last = self.seen[stream.map_or(16, usize::from)].replace(sequence);
            header.flags & flags::RETRY == 0 || last != Some(sequence)
        };
        if is_new {
            deliver(port, frame, seal, to.station, to.host);
        }
        true
    }

    /// Handles the access point's wish to forget about frames it gave up.
    ///
    /// Nothing protects this request, nor those that start and end a session: that would take
    /// protected management frames. A forged one costs us frames, but lets none in.
    fn skip(&mut self, request: &BlockAckRequest, to: Delivery) {
        let port = &mut self.port;
        to.sessions
            .skip(request.stream, request.start, to.now, |frame, seal| {
                deliver(port, frame, seal, to.station, to.host);
            });
    }

    /// Handles a frame about aggregates. Returns the answer to send.
    fn negotiate(
        &mut self,
        frame: BlockAck,
        sessions: &mut Sessions,
        now: Millis,
    ) -> Option<BlockAck> {
        match frame {
            BlockAck::Request {
                token,
                stream,
                window,
                start,
            } => {
                const REFUSED: u16 = 37;
                /// What stock agrees to.
                const RECEIVE_WINDOW: u16 = 32;
                let wanted = match window {
                    0 => RECEIVE_WINDOW,
                    window => window.min(RECEIVE_WINDOW),
                };
                let agreed = self
                    .ap
                    .rates
                    .has_aggregates()
                    .then(|| sessions.start(stream, token, start, wanted, now))
                    .flatten();
                Some(BlockAck::Response {
                    token,
                    status: if agreed.is_some() { 0 } else { REFUSED },
                    stream,
                    window: agreed.unwrap_or(wanted),
                })
            }
            // The token of a request counts how often we asked.
            BlockAck::Response {
                token,
                status,
                stream: STREAM,
                window,
            } if matches!(self.sending, Sending::Asked(tries, _) if tries == token) => {
                self.sending = match status == 0 && window >= WINDOW {
                    true => Sending::Agreed,
                    false => Sending::Refused,
                };
                log!("station: aggregates {:?}, window {window}", self.sending);
                None
            }
            BlockAck::End {
                stream,
                from_sender: true,
            } => {
                if let Some(last) = sessions.end(stream, now) {
                    // It may come again on its own.
                    self.seen[usize::from(stream)] = Some(last << 4);
                }
                None
            }
            BlockAck::End {
                stream: STREAM,
                from_sender: false,
            } => {
                // It may agree again later.
                self.sending = Sending::Asked(0, now);
                None
            }
            _ => None,
        }
    }

    /// Asks to send aggregates, if it is time to.
    fn ask_to_aggregate(&mut self, now: Millis) -> Option<BlockAck> {
        const PATIENCE_MS: Millis = 1000;
        const TRIES: u8 = 3;
        let tries = match self.sending {
            Sending::Single if self.ap.rates.has_aggregates() && self.port.is_open() => 0,
            Sending::Asked(tries, since) if now.wrapping_sub(since) >= PATIENCE_MS => tries,
            _ => return None,
        };
        if tries == TRIES {
            self.sending = Sending::Refused;
            return None;
        }
        self.sending = Sending::Asked(tries + 1, now);
        Some(BlockAck::Request {
            token: tries + 1,
            stream: STREAM,
            window: WINDOW,
            start: self.sequence,
        })
    }

    /// Sends an Ethernet frame to the access point.
    fn send(
        &mut self,
        ethernet: &[u8],
        station: MacAddr,
        radio: &mut Radio,
    ) -> Option<Result<FrameId, TxQueueError>> {
        let Outgoing {
            mut header,
            fourth,
            encapsulation,
            payload,
        } = Outgoing::from_ethernet(ethernet, self.port.role, station, self.ap.bssid)?;
        let [.., high, low] = encapsulation;
        let kind = [high, low];
        let is_urgent = kind == dot11::EAPOL;
        let envelope = self.port.envelope(kind)?;
        let sealed = matches!(envelope, Envelope::Sealed(_));
        let ccmp = match &envelope {
            Envelope::Sealed(header) => &header[..],
            Envelope::Plain => &[],
        };
        if sealed {
            header.flags |= flags::PROTECTED;
        }
        let qos = (self.ap.qos && !is_urgent).then(|| {
            let sequence = self.sequence;
            self.sequence = (sequence + 1) % SEQUENCES;
            Qos {
                stream: STREAM,
                sequence,
                aggregate: self.sending == Sending::Agreed,
            }
        });
        let frame = TxFrame {
            header,
            fourth,
            body: &[ccmp, &encapsulation, payload],
            // The start of a link is worth the slowest rate.
            rates: match is_urgent {
                true => [self.ap.rates.basic; 3],
                false => self.rate.series(),
            },
            spectrum: self.ap.spectrum,
            sealed,
            qos,
        };
        Some(match is_urgent {
            true => radio.send_urgent(&frame),
            false => radio.send_data(&frame),
        })
    }
}

pub struct Mac {
    /// `None` once it stopped responding, or if it never came up.
    radio: Option<Radio>,
    station: Station,
    role: Role,
    link: Option<Link>,
    /// Number of the last encrypted frame on an earlier link.
    last_sent: u64,
    /// Aggregates from the access point.
    sessions: Sessions,
    scan: Option<Scan>,
    notices: Deque<Notice, 8>,
    /// What the host wants: whether to sleep, and after how long without traffic.
    saves_power: bool,
    idle_time: Millis,
    /// Since when frames of the host wait because we may not send, if so.
    quiet: Option<Millis>,
    /// When a frame was last done, or there was none to send.
    progress: Millis,
    now: Millis,
}

impl Mac {
    /// Until the host says something else. From stock.
    const IDLE_TIME_MS: Millis = 200;

    pub fn new(radio: Option<Radio>, station: MacAddr, sessions: Sessions) -> Self {
        Self {
            radio,
            station: Station::new(station),
            role: Role::default(),
            scan: None,
            link: None,
            last_sent: 0,
            sessions,
            notices: Deque::new(),
            saves_power: false,
            idle_time: Self::IDLE_TIME_MS,
            quiet: None,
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
                self.tune(self.station.spectrum());
                Ok(())
            }
            Request::SetSecurity(element) => {
                self.station.security = element;
                Ok(())
            }
            Request::SetRole(role) => {
                self.role = role;
                if let Some(link) = &mut self.link {
                    link.port.role = role;
                }
                self.greet_as_bridge();
                Ok(())
            }
            Request::SetPowerSave(on) => {
                self.saves_power = on;
                Ok(())
            }
            Request::SetIdleTime(ms) => {
                self.idle_time = ms;
                Ok(())
            }
            Request::ChangeKey(key) => {
                log!("station: {key:?}");
                match self.link {
                    Some(_) => self.change_key(&key),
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
                self.end_link();
                self.end_scan(EventStatus::Aborted);
                let actions = self.station.join(join, self.now);
                self.perform(actions);
                Ok(())
            }
            Request::Leave => {
                self.end_link();
                // To say goodbye on the right channel.
                self.end_scan(EventStatus::Aborted);
                let actions = self.station.leave();
                self.perform(actions);
                Ok(())
            }
        }
    }

    fn tune(&mut self, spectrum: Spectrum) {
        let addresses = Addresses {
            station: self.station.address(),
            access_point: self.station.access_point().map(|ap| ap.bssid),
        };
        let Some(radio) = self.radio.take() else {
            return;
        };
        match radio.tune(spectrum, addresses, self.station.may_send()) {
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
            let busy = |radio: &mut Radio| !radio.is_idle();
            if !self.radio.as_mut().is_some_and(busy) {
                return;
            }
            delay_us(STEP_US);
        }
    }

    /// Leaves the access point's channel. New frames wait in the queue until we are back.
    fn go_away(&mut self, channel: Channel) {
        // From the second channel on, the queue only has frames that wait.
        if !self.radio.as_mut().is_some_and(|radio| radio.is_held()) {
            self.finish_sending();
        }
        if let Some(radio) = &mut self.radio {
            radio.hold();
        }
        self.tune(Spectrum::narrow(channel));
    }

    fn go_home(&mut self) {
        self.tune(self.station.spectrum());
        if let Some(radio) = &mut self.radio {
            if self.station.is_moving() {
                // They are for the channel that the access point leaves.
                radio.cancel_held();
            }
            radio.release();
        }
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
                Action::Listen(spectrum) => {
                    self.finish_sending();
                    self.tune(spectrum);
                    if let Some(link) = &mut self.link {
                        link.power.moved(self.now);
                    }
                    if let (Some(link), Some(ap)) = (&mut self.link, self.station.link())
                        && link.ap != *ap
                    {
                        // It moved.
                        link.ap = *ap;
                        self.greet_as_bridge();
                    }
                }
                Action::Send(frame) => {
                    let Some(radio) = &mut self.radio else {
                        continue;
                    };
                    let sent = radio.send_urgent(&TxFrame {
                        header: frame.header,
                        fourth: None,
                        body: &[&frame.body],
                        rates: [frame.rate; 3],
                        spectrum: radio.spectrum(),
                        sealed: false,
                        qos: None,
                    });
                    log!("station: send {:#04x}: {sent:?}", frame.header.kind);
                }
                Action::Report(report) => {
                    log!("station: {report:02x?}");
                    match (report, self.station.link()) {
                        (Report::LinkUp(_), Some(&ap)) => {
                            let secured = self.station.is_secured();
                            self.link =
                                Some(Link::new(ap, secured, self.role, self.last_sent, self.now));
                            self.greet_as_bridge();
                        }
                        (Report::Joined(_), _) => {}
                        _ => self.end_link(),
                    }
                    self.notify(Notice::Station(report));
                }
            }
        }
    }

    fn change_key(&mut self, command: &KeyCommand) {
        if matches!(command, KeyCommand::Install { .. }) {
            // What is in the queue needs the old key, such as our answer in the key exchange.
            if let Some(scan) = &mut self.scan
                && !scan.at_home
            {
                scan.go_home();
                self.go_home();
            }
            self.finish_sending();
        }
        let (Some(link), Some(radio)) = (&mut self.link, &mut self.radio) else {
            return;
        };
        let bssid = link.ap.bssid;
        match command {
            KeyCommand::Install { slot, key, .. } => {
                if !radio.set_key(*slot, bssid, key) {
                    return;
                }
            }
            KeyCommand::Remove(slot) => radio.remove_key(*slot, bssid),
        }
        let replaces = link.port.apply(command);
        if replaces {
            let is_pairwise = matches!(
                command,
                KeyCommand::Install {
                    slot: Slot::Pairwise,
                    ..
                }
            );
            // Only frames with that key wait for others.
            if is_pairwise {
                self.sessions.forget(self.now);
            }
            // Stops the receiver and drops what came in with the old key.
            self.tune(self.station.spectrum());
        }
    }

    /// Stops passing data. What waits for our return to the access point is not sent any more.
    fn end_link(&mut self) {
        self.sessions.clear();
        if let Some(link) = self.link.take() {
            self.last_sent = link.port.last_sent();
            // Or repeated frames of this link would pass as part of the next one.
            if let Some(radio) = &mut self.radio {
                for slot in Slot::ALL {
                    radio.remove_key(slot, link.ap.bssid);
                }
            }
        }
        if let Some(radio) = &mut self.radio {
            radio.cancel_held();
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
        if self.scan.is_some() || self.station.is_joining() || self.station.is_moving() {
            return Err(CommandError::Busy);
        }
        self.scan = Some(Scan {
            sync_id: request.sync_id,
            remaining: request.channels,
            ssids: request.ssids,
            unnamed: Vec::new(),
            asked: None,
            dwell_ms: request.dwell_ms,
            since: None,
            at_home: false,
            heard_home: false,
            known: Vec::new(),
        });
        self.scan_next_channel();
        Ok(())
    }

    fn scan_next_channel(&mut self) {
        let Some(scan) = &mut self.scan else { return };
        scan.at_home = false;
        scan.since = None;
        scan.unnamed.clear();
        match scan.remaining.pop() {
            Some(channel) => self.go_away(channel),
            None => {
                log!("scan {:#06x}: {} found", scan.sync_id, scan.known.len());
                self.end_scan(EventStatus::Success);
            }
        }
    }

    /// Asks hidden networks whether they are among those the host looks for.
    fn ask_for_names(&mut self) {
        let (Some(scan), Some(radio)) = (&mut self.scan, &mut self.radio) else {
            return;
        };
        // Later, there is no time for an answer.
        if !scan.may_ask(self.now) || !self.station.may_send() {
            return;
        }
        let station = self.station.address();
        for (unnamed, asked) in &mut scan.unnamed {
            while let Some(ssid) = scan.ssids.get(*asked) {
                let question = unnamed.question(station, ssid);
                let sent = radio.send_away(&TxFrame {
                    header: question.header,
                    fourth: None,
                    body: &[&question.body],
                    rates: [question.rate; 3],
                    spectrum: radio.spectrum(),
                    sealed: false,
                    qos: None,
                });
                if sent.is_err() {
                    // The queue is full. We go on in the next round.
                    return;
                }
                *asked += 1;
                scan.asked = Some(self.now);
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
        if !scan.is_over(self.now) {
            return;
        }
        if linked && !scan.at_home {
            scan.go_home();
            self.go_home();
        } else {
            self.scan_next_channel();
        }
    }

    /// Whether the radio is on a foreign channel.
    fn is_away(&self) -> bool {
        self.scan.as_ref().is_some_and(|scan| !scan.at_home)
    }

    /// Whether there is nothing to do until a beacon is due, if there is a link, or the host wants
    /// something.
    pub fn is_quiet(&self) -> bool {
        self.notices.is_empty()
            && !self.sessions.is_waiting()
            && self.radio.as_ref().is_some_and(Radio::is_quiet)
    }

    /// Clears what ends a halt of the CPU.
    pub fn acknowledge(&mut self) {
        if let Some(radio) = &mut self.radio {
            radio.acknowledge();
        }
    }

    /// How many frames [`Self::transmit`] can take. Without a link it drops them.
    pub fn room(&mut self) -> usize {
        match (&self.link, &mut self.radio) {
            (Some(_), _) if !self.station.may_send() => 0,
            (Some(_), Some(radio)) => radio.room(),
            _ => usize::MAX,
        }
    }

    /// Sends an Ethernet frame of the host to the access point. `Err` if there is no room now.
    pub fn transmit(&mut self, ethernet: &[u8]) -> Result<(), NoRoom> {
        let (Some(radio), Some(link)) = (&mut self.radio, &mut self.link) else {
            return Ok(());
        };
        if !self.station.may_send() {
            let since = *self.quiet.get_or_insert(self.now);
            /// The host waits 2.5 s for an answer to a command, which may be behind this frame.
            const PATIENCE_MS: Millis = 1000;
            return match self.now.wrapping_sub(since) < PATIENCE_MS {
                true => Err(NoRoom),
                false => Ok(()),
            };
        }
        if radio.room() == 0 {
            return Err(NoRoom);
        }
        link.power.sent(self.now);
        if let Some(Err(error)) = link.send(ethernet, self.station.address(), radio) {
            log!("mac: dropped a frame: {error:?}");
        }
        Ok(())
    }

    /// Call this at the start of each round. Much time may have passed since the last one.
    pub fn set_time(&mut self, now: Millis) {
        self.now = now;
        if self.radio.as_ref().is_some_and(Radio::is_idle) {
            self.progress = now;
        }
    }

    /// Does what is due now.
    pub fn poll(&mut self, host: &mut HostLink, control: &Control) {
        if let Some(radio) = &mut self.radio {
            radio.keep_receiver_going();
        }
        self.send_notices(host, control);
        self.receive(host, control);
        self.take_tx_statuses();
        if self.station.may_send() {
            self.quiet = None;
        }
        if self.station.is_moving() {
            // The host only expects `Aborted` if it asked for that.
            self.end_scan(EventStatus::Failed);
        }
        if !self.is_away() {
            let actions = self.station.poll(self.now);
            self.perform(actions);
            self.poll_link(host);
            self.poll_power();
        }
        self.ask_for_names();
        self.poll_scan();
        self.check_sending();
        if self.radio.is_none() {
            self.end_scan(EventStatus::Failed);
            let actions = self.station.radio_lost();
            self.perform(actions);
        }
    }

    /// Tells the access point if we are a bridge, so that it sends us frames for others.
    fn greet_as_bridge(&mut self) {
        let (Role::Bridge, Some(link), Some(radio)) = (self.role, &self.link, &mut self.radio)
        else {
            return;
        };
        if !self.station.may_send() {
            return;
        }
        let station = self.station.address();
        let sent = radio.send_urgent(&TxFrame {
            header: Header::bridge_greeting(station, link.ap.bssid),
            fourth: Some(station),
            body: &[],
            rates: [link.ap.rates.basic; 3],
            spectrum: link.ap.spectrum,
            sealed: false,
            qos: None,
        });
        log!("station: greet as a bridge: {sent:?}");
    }

    /// Sleeps if there is nothing to do, and tells the access point.
    fn poll_power(&mut self) {
        let Some(radio) = &mut self.radio else { return };
        let Some(link) = &mut self.link else {
            if self.scan.is_none() && !self.station.is_joining() {
                radio.sleep_until_needed();
            }
            return;
        };
        match (link.power.is_awake(), radio.is_awake()) {
            (true, false) if !radio.wake() => {
                self.radio = None;
                return;
            }
            // Such as a scan or a new key.
            (false, true) => link.power.woke_up(self.now),
            _ => {}
        }
        if !self.station.may_send() {
            // The access point learns later that we are awake.
            link.power.woke_up(self.now);
            if !radio.wake() {
                self.radio = None;
            }
            return;
        }
        // The other stations behind a bridge do not expect to wait.
        let allowed = self.saves_power
            && self.scan.is_none()
            && !self.station.is_moving()
            && self.role == Role::Station
            && link.port.is_open()
            && dot11::STATION_IDS.contains(&link.ap.id);
        let Some(step) = link.power.poll(allowed, self.idle_time, self.now) else {
            return;
        };
        let frame = TxFrame {
            header: Header::empty(self.station.address(), link.ap.bssid),
            fourth: None,
            body: &[],
            rates: [link.ap.rates.basic; 3],
            spectrum: link.ap.spectrum,
            sealed: false,
            qos: None,
        };
        match step {
            // Frames in the queue would say something else.
            Step::Announce if !radio.is_idle() => {}
            Step::Announce => {
                if let Ok(id) = radio.announce_sleep(&frame) {
                    link.power.announced(id, self.now);
                }
            }
            // If the queue is full, one of those frames says it.
            Step::Return => {
                let _ = radio.send_urgent(&frame);
            }
        }
    }

    /// Sends a frame about aggregates to the access point.
    fn send_block_ack(&mut self, frame: BlockAck) {
        if !self.station.may_send() {
            return;
        }
        let (Some(link), Some(radio)) = (&self.link, &mut self.radio) else {
            return;
        };
        let station = self.station.address();
        let sent = radio.send_urgent(&TxFrame {
            header: Header::management(Kind::Action, station, link.ap.bssid),
            fourth: None,
            body: &[&frame.body()],
            rates: [link.ap.rates.basic; 3],
            spectrum: link.ap.spectrum,
            sealed: false,
            qos: None,
        });
        log!("station: send {frame:?}: {sent:?}");
    }

    /// Asks to send aggregates, and gives up on frames that do not come.
    fn poll_link(&mut self, host: &mut HostLink) {
        let station = self.station.address();
        let Some(link) = &mut self.link else { return };
        self.sessions.poll(self.now, |frame, seal| {
            deliver(&mut link.port, frame, seal, station, host);
        });
        if self.station.may_send()
            && let Some(request) = link.ask_to_aggregate(self.now)
        {
            self.send_block_ack(request);
        }
    }

    /// Handles received frames, but only a few with data: the host must get its turn.
    fn receive(&mut self, host: &mut HostLink, control: &Control) {
        const DATA_FRAMES: u32 = 4;
        let mut data_frames = 0;
        for _ in 0..FRAMES_PER_POLL {
            // The host must learn about a link before it gets frames from there.
            self.send_notices(host, control);
            if !self.notices.is_empty() {
                return;
            }
            let Some(radio) = &mut self.radio else { return };
            let channel = radio.channel();
            let (station, link, scan) = (&mut self.station, &mut self.link, &mut self.scan);
            let now = self.now;
            let sessions = &mut self.sessions;
            let mut actions = Actions::new();
            let mut answer = None;
            let had_frame = radio.receive(|Received { frame, rssi, seal }| {
                let address = station.address();
                if let Some(request) = BlockAckRequest::parse(frame) {
                    if let Some(link) = link.as_mut()
                        && request.transmitter == link.ap.bssid
                        && request.receiver == address
                    {
                        let to = Delivery {
                            station: address,
                            host,
                            sessions,
                            now,
                        };
                        link.skip(&request, to);
                    }
                    return;
                }
                let Some((header, body)) = dot11::split(frame) else {
                    return;
                };
                if matches!(Kind::try_from(header.kind), Ok(Kind::Data | Kind::QosData)) {
                    let to = Delivery {
                        station: address,
                        host,
                        sessions,
                        now,
                    };
                    if let Some(link) = link.as_mut()
                        && link.receive(&header, frame, seal, to)
                    {
                        // The microcode wakes up for frames to everyone.
                        if !dot11::is_group(header.receiver) {
                            link.power.woke_up(now);
                        }
                        data_frames += 1;
                        station.heard(now);
                    }
                    return;
                }
                let Some(management) = Management::parse(&header, body) else {
                    return;
                };
                if let Management::BlockAck(frame) = management {
                    answer = link
                        .as_mut()
                        .filter(|link| header.transmitter == link.ap.bssid)
                        .filter(|link| channel == link.ap.spectrum.primary())
                        .filter(|_| header.receiver == address && station.may_send())
                        .and_then(|link| link.negotiate(frame, sessions, now));
                    return;
                }
                if let (Some(link), Management::Beacon(beacon)) = (link.as_mut(), management)
                    && header.transmitter == link.ap.bssid
                    && channel == link.ap.spectrum.primary()
                    && let Some(traffic) = beacon.traffic()
                {
                    let period = traffic.group_period;
                    let schedule = Schedule::new(beacon.interval, period, beacon.timestamp, now);
                    let waiting = traffic.is_waiting_for(link.ap.id);
                    link.power.beacon(schedule, waiting, now);
                    if let Some(scan) = scan.as_mut().filter(|scan| scan.at_home) {
                        scan.heard_home = true;
                    }
                }
                if let (Some(scan), Management::Beacon(beacon)) = (scan.as_mut(), management) {
                    scan.note_unnamed(&beacon, channel);
                    scan.report(&beacon, channel, rssi, host, station.address());
                }
                // In a scan, we may hear the access point on a channel it is not on.
                if station.link().is_none() || channel == station.spectrum().primary() {
                    actions = station.receive(&header, management, rssi, now);
                }
            });
            self.perform(actions);
            if let Some(answer) = answer {
                self.send_block_ack(answer);
            }
            if !had_frame || data_frames == DATA_FRAMES {
                return;
            }
        }
    }

    fn take_tx_statuses(&mut self) {
        for _ in 0..FRAMES_PER_POLL {
            let Some(radio) = &mut self.radio else { return };
            match radio.take_tx_status() {
                Ok(Some((status, frame))) => {
                    self.progress = self.now;
                    let (Some(link), Some(frame)) = (&mut self.link, frame) else {
                        continue;
                    };
                    if frame.is_away {
                        // It says nothing about our access point.
                        continue;
                    }
                    if let (Some(series), TxOutcome::Acked | TxOutcome::NotAcked) =
                        (frame.series, status.outcome)
                    {
                        let attempts = status.attempts(series);
                        link.rate.report(series, attempts, self.now);
                    }
                    let heard = status.outcome == TxOutcome::Acked;
                    if let Some(schedule) = link.power.completed(frame.id, heard, self.now) {
                        radio.sleep(schedule, self.now);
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
        let waiting = !self.is_away() && self.radio.as_mut().is_some_and(|radio| !radio.is_idle());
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
