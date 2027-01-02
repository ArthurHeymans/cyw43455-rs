//! Joining a network and keeping the link: which frames to send and what to tell the host.
//!
//! This only decides. The caller owns the radio, passes in what it hears and the time, and
//! carries out the returned [`Action`]s.

use crate::dot11::{
    Beacon, ChannelSwitch, Header, Kind, MacAddr, Management, Reason, center_of_80_mhz, element,
    find_element, is_group,
};
use crate::rate::{Rate, Rates};
use crate::scan::{Channel, ChannelSet};
use crate::spectrum::{Spectrum, Width};
use heapless::Vec;
use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

/// A network name.
pub type Ssid = Vec<u8, 32>;

/// Milliseconds since some point. Wraps.
pub type Millis = u32;

/// How long a link lives without a sign of the access point.
pub const LINK_TIMEOUT_MS: Millis = 5000;
/// How often to ask a silent access point for a sign.
const ASK_INTERVAL_MS: Millis = 100;
/// How many beacons we may sleep through. The access point keeps frames for that long.
pub const LISTEN_INTERVAL: u16 = 10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinRequest {
    pub ssid: Ssid,
    /// Only this access point.
    pub bssid: Option<MacAddr>,
    pub channels: ChannelSet,
}

/// `brcmf_ext_join_params_le`. Channels follow.
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct JoinParams {
    ssid_len: U32,
    ssid: [u8; 32],
    /// How to scan for the network. We find it by listening.
    scan: [u8; 20],
    bssid: MacAddr,
    pad: [u8; 2],
    channel_count: U32,
}

impl JoinRequest {
    /// Parses the argument of the `join` variable.
    pub fn parse(argument: &[u8]) -> Option<Self> {
        let (params, rest) = JoinParams::ref_from_prefix(argument).ok()?;
        let count = usize::try_from(params.channel_count.get()).ok()?;
        let avail = count.min(rest.len() / size_of::<U16>());
        let (listed, _) = <[U16]>::ref_from_prefix_with_elems(rest, avail).ok()?;
        let mut channels = ChannelSet::default();
        listed
            .iter()
            .filter_map(|chanspec| Channel::from_chanspec(chanspec.get()))
            .for_each(|channel| channels.insert(channel));
        let ssid = params
            .ssid
            .get(..usize::try_from(params.ssid_len.get()).ok()?)?;
        Some(Self {
            ssid: Vec::from_slice(ssid).ok()?,
            bssid: Some(params.bssid).filter(|bssid| !is_group(*bssid)),
            channels: if count == 0 {
                ChannelSet::all()
            } else {
                channels
            },
        })
    }
}

/// The access point we join or are linked to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessPoint {
    pub bssid: MacAddr,
    /// What the link uses, or while we join, what we ask for.
    pub spectrum: Spectrum,
    pub rates: Rates,
    /// Whether to send QoS data. 802.11n needs it.
    pub qos: bool,
    /// Our number there, once linked.
    pub id: u16,
    capability: u16,
}

/// A management frame to send where the radio is tuned to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagementFrame {
    pub header: Header,
    pub body: Vec<u8, 256>,
    pub rate: Rate,
}

/// How long the answer to a question may take.
pub const ANSWER_MS: Millis = 20;

/// An access point that does not tell the name of its network. It answers who knows the name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unnamed {
    pub bssid: MacAddr,
    rate: Rate,
    /// The elements with its rates.
    rates: Vec<u8, 68>,
}

impl Unnamed {
    /// `None` if `beacon` tells the name, or comes from another channel. We only ask who we
    /// hear, so we may send there.
    pub fn from_beacon(beacon: &Beacon, channel: Channel) -> Option<Self> {
        let is_hidden = !beacon.is_answer && !beacon.is_named() && !is_group(beacon.bssid);
        (is_hidden && beacon.is_on(channel) && beacon.channel_switch().is_none()).then_some(())?;
        Some(Self {
            bssid: beacon.bssid,
            rate: Rates::from_elements(beacon.elements, channel.band())?.basic,
            rates: rate_elements(beacon.elements),
        })
    }

    /// Asks whether the network is `ssid`.
    pub fn question(&self, station: MacAddr, ssid: &Ssid) -> ManagementFrame {
        ManagementFrame {
            header: Header::management(Kind::ProbeRequest, station, self.bssid),
            body: network_elements(ssid, &self.rates),
            rate: self.rate,
        }
    }
}

/// The elements with rates among `elements`.
fn rate_elements(elements: &[u8]) -> Vec<u8, 68> {
    let mut rates = Vec::new();
    for id in [element::RATES, element::EXTENDED_RATES] {
        if let Some(data) = find_element(elements, id).filter(|data| data.len() <= 32) {
            // Fits: two elements of up to 34 bytes.
            let _ = rates.extend_from_slice(&[id, data.len() as u8]);
            let _ = rates.extend_from_slice(data);
        }
    }
    rates
}

/// The name of a network and its rates, as elements.
fn network_elements(ssid: &Ssid, rates: &[u8]) -> Vec<u8, 256> {
    [element::SSID, ssid.len() as u8]
        .iter()
        .chain(ssid)
        .chain(rates)
        .copied()
        // Fits: 34 and up to 68 bytes.
        .take(256)
        .collect()
}

/// What we can do with 802.11n: receive aggregates of up to 64 KB with frames 4 us apart, one
/// stream, 20 MHz, short guard intervals, LDPC coding.
const HT_CAPABILITIES: [u8; 28] = {
    const LDPC: u8 = 1 << 0;
    const SHORT_GUARD_20_MHZ: u8 = 1 << 5;
    const AGGREGATE_LEN_64_KB: u8 = 3;
    const SPACING_4_US: u8 = 5 << 2;
    let mut element = [0; 28];
    element[0] = element::HT_CAPABILITIES;
    element[1] = 26;
    element[2] = LDPC | SHORT_GUARD_20_MHZ;
    element[4] = AGGREGATE_LEN_64_KB | SPACING_4_US;
    // The eight schemes of one stream.
    element[5] = 0xFF;
    element
};

/// The same for a block of 40 MHz, which 802.11ac needs.
const HT_CAPABILITIES_WIDE: [u8; 28] = {
    const WIDTH_40_MHZ: u8 = 1 << 1;
    const SHORT_GUARD_40_MHZ: u8 = 1 << 6;
    let mut element = HT_CAPABILITIES;
    element[2] |= WIDTH_40_MHZ | SHORT_GUARD_40_MHZ;
    element
};

/// What we can do with 802.11ac: frames of up to 3895 bytes, aggregates of up to 1 MB, one stream
/// with all ten schemes, 80 MHz, short guard intervals, LDPC coding.
const VHT_CAPABILITIES: [u8; 14] = {
    const LDPC: u8 = 1 << 4;
    const SHORT_GUARD_80_MHZ: u8 = 1 << 5;
    const AGGREGATE_LEN_LOW: u8 = 1 << 7;
    const AGGREGATE_LEN_HIGH: u8 = 0b11;
    /// Two bits for each number of streams: ten schemes with one, no more streams.
    const SCHEMES: [u8; 2] = [0xFE, 0xFF];
    let mut element = [0; 14];
    element[0] = element::VHT_CAPABILITIES;
    element[1] = 12;
    element[2] = LDPC | SHORT_GUARD_80_MHZ;
    element[4] = AGGREGATE_LEN_LOW;
    element[5] = AGGREGATE_LEN_HIGH;
    [element[6], element[7]] = SCHEMES;
    [element[10], element[11]] = SCHEMES;
    element
};

/// Says that we know QoS, without power saving.
const QOS_INFORMATION: [u8; 9] = [element::VENDOR, 7, 0x00, 0x50, 0xF2, 2, 0, 1, 0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinError {
    NotFound,
    /// The access point refused or did not answer.
    Refused,
}

/// What the host needs to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Report {
    /// Associated. The host may send frames.
    LinkUp(MacAddr),
    /// The join is complete.
    Joined(MacAddr),
    JoinFailed(JoinError),
    /// The access point ended the link, with a frame of this kind.
    Dismissed(MacAddr, Kind, Reason),
    /// We lost or left the access point.
    LinkDown(MacAddr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "short-lived, and there is no heap"
)]
pub enum Action {
    /// Tune the radio.
    Listen(Spectrum),
    Send(ManagementFrame),
    Report(Report),
}

pub type Actions = Vec<Action, 3>;

fn actions<const N: usize>(list: [Action; N]) -> Actions {
    const { assert!(N <= 3) };
    list.into_iter().collect()
}

/// An unanswered request.
#[derive(Clone, Copy, Debug)]
struct Attempt {
    since: Millis,
    left: u8,
}

impl Attempt {
    const TIMEOUT_MS: Millis = 200;

    const fn first(now: Millis) -> Self {
        Self {
            since: now,
            left: 3,
        }
    }

    fn timed_out(self, now: Millis) -> bool {
        now.wrapping_sub(self.since) >= Self::TIMEOUT_MS
    }

    fn again(self, now: Millis) -> Option<Self> {
        Some(Self {
            since: now,
            left: self.left.checked_sub(1)?,
        })
    }
}

#[derive(Debug)]
enum State {
    Idle,
    Finding {
        request: JoinRequest,
        channel: Channel,
        remaining: ChannelSet,
        since: Millis,
        /// When we last asked a hidden network.
        asked: Option<Millis>,
    },
    Authenticating(AccessPoint, Attempt),
    Associating(AccessPoint, Attempt),
    /// With the time we last heard the access point.
    Linked(AccessPoint, Millis, Option<Move>),
}

/// How far we are with following the access point to another channel.
#[derive(Clone, Copy, Debug)]
enum Move {
    /// It announced that.
    Announced {
        to: Channel,
        due: Millis,
        silent: bool,
        interval: Interval,
    },
    /// We are there since that time, but have not heard the access point yet. Before that, we
    /// may at most [ask](Station::ask) for it.
    Arriving(Channel, Millis, Interval),
}

/// The time between two beacons, in units of 1024 us. Not zero.
#[derive(Clone, Copy, Debug)]
struct Interval(u16);

impl Interval {
    /// What nearly all access points use, for one that does not say.
    const USUAL: Self = Self(100);

    fn of(beacon: &Beacon) -> Self {
        match beacon.interval {
            0 => Self::USUAL,
            units => Self(units),
        }
    }

    /// The time for so many halves of it.
    fn halves(self, count: Millis) -> Millis {
        // 512 / 1000. Fits for the largest interval and every count in a beacon.
        (Millis::from(self.0) * count * 64).div_ceil(125)
    }
}

/// What we know about the network we joined last.
#[derive(Debug, Default)]
pub struct Details {
    pub ssid: Ssid,
    pub interval: u16,
    pub capability: u16,
    pub rssi: i16,
    pub beacon_elements: Vec<u8, 768>,
    pub request_elements: Vec<u8, 256>,
    pub response_elements: Vec<u8, 512>,
}

pub struct Station {
    address: MacAddr,
    state: State,
    details: Details,
    /// When we last asked the access point for a sign.
    asked: Millis,
    /// Whether the access point may still announce the move that brought us here.
    just_moved: bool,
    /// The security element for the association request, from the host.
    pub security: Vec<u8, 64>,
}

/// The block of 80 MHz around `channel` and the rates for it, if an access point with these
/// elements uses it and has what we need.
fn wide(channel: Channel, rates: Rates, elements: &[u8]) -> Option<(Spectrum, Rates)> {
    Spectrum::wide(channel)
        .filter(|wide| center_of_80_mhz(elements) == Some(wide.center()))
        .zip(rates.with_vht80(elements))
}

impl Station {
    /// Longer than the usual 102 ms between beacons.
    const FIND_DWELL_MS: Millis = 250;

    pub fn new(address: MacAddr) -> Self {
        Self {
            address,
            state: State::Idle,
            details: Details::default(),
            asked: 0,
            just_moved: false,
            security: Vec::new(),
        }
    }

    pub fn address(&self) -> MacAddr {
        self.address
    }

    /// Takes effect for the next join.
    pub fn set_address(&mut self, address: MacAddr) {
        self.address = address;
    }

    /// Whether frames must be encrypted once linked.
    pub fn is_secured(&self) -> bool {
        !self.security.is_empty()
    }

    /// The access point, once linked.
    pub fn link(&self) -> Option<&AccessPoint> {
        match &self.state {
            State::Linked(ap, ..) => Some(ap),
            _ => None,
        }
    }

    /// The access point we talk to, linked or not yet.
    pub fn access_point(&self) -> Option<&AccessPoint> {
        match &self.state {
            State::Authenticating(ap, _) | State::Associating(ap, _) | State::Linked(ap, ..) => {
                Some(ap)
            }
            State::Idle | State::Finding { .. } => None,
        }
    }

    /// What to tune to now.
    pub fn spectrum(&self) -> Spectrum {
        match &self.state {
            State::Finding { channel, .. } => Spectrum::narrow(*channel),
            State::Linked(_, _, Some(Move::Arriving(to, ..))) => Spectrum::narrow(*to),
            State::Linked(ap, ..) => ap.spectrum,
            _ => Spectrum::narrow(
                self.access_point()
                    .map_or(Channel::FIRST, |ap| ap.spectrum.primary()),
            ),
        }
    }

    pub fn details(&self) -> Option<&Details> {
        self.link().map(|_| &self.details)
    }

    pub fn is_joining(&self) -> bool {
        !matches!(self.state, State::Idle | State::Linked(..))
    }

    /// Starts to look for a network. Ends a link silently: the host asked for another one.
    pub fn join(&mut self, request: JoinRequest, now: Millis) -> Actions {
        let mut remaining = request.channels;
        let Some(channel) = remaining.pop() else {
            return self.fail(JoinError::NotFound);
        };
        self.state = State::Finding {
            request,
            channel,
            remaining,
            since: now,
            asked: None,
        };
        actions([Action::Listen(Spectrum::narrow(channel))])
    }

    /// Whether the access point moves to another channel, and we follow.
    pub const fn is_moving(&self) -> bool {
        matches!(self.state, State::Linked(_, _, Some(_)))
    }

    /// Whether a linked station may send now.
    pub const fn may_send(&self) -> bool {
        !matches!(
            self.state,
            State::Linked(
                _,
                _,
                Some(Move::Arriving(..) | Move::Announced { silent: true, .. })
            )
        )
    }

    /// Ends the link or the attempt to get one.
    pub fn leave(&mut self) -> Actions {
        if !self.may_send() {
            return self.lose_link();
        }
        match core::mem::replace(&mut self.state, State::Idle) {
            State::Idle | State::Finding { .. } => Actions::new(),
            State::Authenticating(ap, _) | State::Associating(ap, _) | State::Linked(ap, ..) => {
                actions([
                    self.dismissal(&ap, Reason::LEAVING),
                    Action::Report(Report::LinkDown(ap.bssid)),
                ])
            }
        }
    }

    /// The radio is gone, and with it whatever we were doing.
    pub fn radio_lost(&mut self) -> Actions {
        match core::mem::replace(&mut self.state, State::Idle) {
            State::Idle => Actions::new(),
            State::Linked(ap, ..) => actions([Action::Report(Report::LinkDown(ap.bssid))]),
            _ => self.fail(JoinError::Refused),
        }
    }

    /// Ends the link without a word to the access point.
    fn lose_link(&mut self) -> Actions {
        match core::mem::replace(&mut self.state, State::Idle) {
            State::Linked(ap, ..) => actions([Action::Report(Report::LinkDown(ap.bssid))]),
            _ => Actions::new(),
        }
    }

    /// Whether `beacon` offers what the host asked for: encryption, or none.
    fn has_wanted_security(&self, beacon: &Beacon) -> bool {
        const PRIVACY: u16 = 1 << 4;
        let offers = find_element(beacon.elements, element::SECURITY).is_some();
        let is_private = beacon.capability & PRIVACY != 0;
        offers == self.is_secured() && is_private == self.is_secured()
    }

    fn fail(&mut self, error: JoinError) -> Actions {
        self.state = State::Idle;
        actions([Action::Report(Report::JoinFailed(error))])
    }

    fn request(&self, ap: &AccessPoint, kind: Kind, body: Vec<u8, 256>) -> Action {
        Action::Send(ManagementFrame {
            header: Header::management(kind, self.address, ap.bssid),
            body,
            rate: ap.rates.basic,
        })
    }

    fn dismissal(&self, ap: &AccessPoint, reason: Reason) -> Action {
        let body = reason.0.to_le_bytes().into_iter().collect();
        self.request(ap, Kind::Deauthentication, body)
    }

    fn authentication(&self, ap: &AccessPoint) -> Action {
        /// Open system, first message, no status.
        const BODY: [u8; 6] = [0, 0, 1, 0, 0, 0];
        self.request(ap, Kind::Authentication, BODY.into_iter().collect())
    }

    fn association(&self, ap: &AccessPoint) -> Action {
        const NETWORK: u16 = 1 << 0;
        const PRIVACY: u16 = 1 << 4;
        const SHORT_SLOT: u16 = 1 << 10;
        let capability = NETWORK | SHORT_SLOT | ap.capability & PRIVACY;
        let body = [capability, LISTEN_INTERVAL]
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .chain(self.details.request_elements.iter().copied())
            // Fits: `begin` leaves room for the two fields.
            .take(256)
            .collect();
        self.request(ap, Kind::AssociationRequest, body)
    }

    /// Asks the access point for a sign, now and then. On most channels, we only listen.
    fn ask(&mut self, now: Millis) -> Actions {
        let Some(ap) = self.link().copied() else {
            return Actions::new();
        };
        if !self.spectrum().primary().allows_questions()
            || now.wrapping_sub(self.asked) < ASK_INTERVAL_MS
        {
            return Actions::new();
        }
        self.asked = now;
        actions([self.request(&ap, Kind::ProbeRequest, self.network_elements())])
    }

    /// Notes what the access point says about itself, and asks to authenticate.
    fn begin(&mut self, beacon: &Beacon, ap: AccessPoint, rssi: i16, now: Millis) -> Actions {
        let State::Finding { request, .. } = &self.state else {
            return Actions::new();
        };
        let ssid = request.ssid.clone();
        self.details = Details {
            ssid,
            interval: beacon.interval,
            capability: beacon.capability,
            rssi,
            beacon_elements: beacon.elements_up_to(768).iter().copied().collect(),
            request_elements: Vec::new(),
            response_elements: Vec::new(),
        };
        self.details.request_elements = self.request_elements(&ap);
        self.state = State::Authenticating(ap, Attempt::first(now));
        actions([self.authentication(&ap)])
    }

    /// The name and the rates of the network.
    fn network_elements(&self) -> Vec<u8, 256> {
        let rates = rate_elements(&self.details.beacon_elements);
        network_elements(&self.details.ssid, &rates)
    }

    /// What we ask `ap` for.
    fn request_elements(&self, ap: &AccessPoint) -> Vec<u8, 256> {
        let mut elements = self.network_elements();
        let _ = elements.extend_from_slice(&self.security);
        if ap.rates.has_aggregates() {
            let _ = match ap.spectrum.width() {
                Width::Mhz20 => elements.extend_from_slice(&HT_CAPABILITIES),
                Width::Mhz80 => elements
                    .extend_from_slice(&HT_CAPABILITIES_WIDE)
                    .and_then(|()| elements.extend_from_slice(&VHT_CAPABILITIES)),
            };
        }
        if ap.qos {
            let _ = elements.extend_from_slice(&QOS_INFORMATION);
        }
        elements
    }

    /// Handles a management frame.
    pub fn receive(
        &mut self,
        header: &Header,
        frame: Management,
        rssi: i16,
        now: Millis,
    ) -> Actions {
        if let State::Finding {
            request,
            channel,
            asked,
            ..
        } = &mut self.state
        {
            let Management::Beacon(beacon) = frame else {
                return Actions::new();
            };
            let channel = *channel;
            let is_wanted = request.bssid.is_none_or(|bssid| bssid == beacon.bssid);
            if let Some(unnamed) = Unnamed::from_beacon(&beacon, channel).filter(|_| is_wanted) {
                *asked = Some(now);
                return actions([Action::Send(unnamed.question(self.address, &request.ssid))]);
            }
            let is_wanted = is_wanted
                && beacon.is_on(channel)
                && beacon.channel_switch().is_none()
                && beacon.ssid() == request.ssid.as_slice();
            let is_wanted = is_wanted && self.has_wanted_security(&beacon);
            let rates = Rates::from_elements(beacon.elements, channel.band());
            let Some(rates) = rates.filter(|_| is_wanted) else {
                return Actions::new();
            };
            let qos = beacon.has_qos();
            let rates = if qos { rates } else { rates.without_fast() };
            let (spectrum, rates) =
                wide(channel, rates, beacon.elements).unwrap_or((Spectrum::narrow(channel), rates));
            let ap = AccessPoint {
                bssid: beacon.bssid,
                spectrum,
                rates,
                qos,
                id: 0,
                capability: beacon.capability,
            };
            return self.begin(&beacon, ap, rssi, now);
        }

        let ap = match &self.state {
            State::Authenticating(ap, _) | State::Associating(ap, _) | State::Linked(ap, ..) => *ap,
            State::Idle | State::Finding { .. } => return Actions::new(),
        };
        let is_for_us = header.receiver == self.address || is_group(header.receiver);
        if !is_for_us || header.transmitter != ap.bssid || header.third != ap.bssid {
            return Actions::new();
        }
        match (&mut self.state, frame) {
            (State::Linked(..), Management::Beacon(beacon)) => {
                self.receive_beacon(&beacon, rssi, now)
            }
            (_, Management::Beacon(beacon)) if beacon.channel_switch().is_some() => {
                self.fail(JoinError::NotFound)
            }
            (State::Linked(..), Management::Dismissal(kind, reason)) => {
                self.state = State::Idle;
                actions([
                    Action::Report(Report::Dismissed(ap.bssid, kind, reason)),
                    Action::Report(Report::LinkDown(ap.bssid)),
                ])
            }
            (State::Authenticating(..) | State::Associating(..), Management::Dismissal(..)) => {
                self.fail(JoinError::Refused)
            }
            (
                State::Authenticating(..),
                Management::Authentication {
                    transaction: 2,
                    status,
                },
            ) => {
                if status != 0 {
                    return self.fail(JoinError::Refused);
                }
                self.state = State::Associating(ap, Attempt::first(now));
                actions([self.association(&ap)])
            }
            (
                State::Associating(..),
                Management::Association {
                    status,
                    id,
                    elements,
                },
            ) => {
                if status != 0 {
                    return self.fail(JoinError::Refused);
                }
                self.details.response_elements = Vec::from_slice(elements).unwrap_or_default();
                // The answer may give us less than the beacon promised. Then we ask again, or the
                // access point would think that we can do more than we do.
                let channel = ap.spectrum.primary();
                let narrow = AccessPoint {
                    spectrum: Spectrum::narrow(channel),
                    rates: ap.rates.without_vht(),
                    ..ap
                };
                if ap.spectrum.width() == Width::Mhz80
                    && wide(channel, narrow.rates, elements).is_none()
                {
                    self.details.request_elements = self.request_elements(&narrow);
                    self.state = State::Associating(narrow, Attempt::first(now));
                    return actions([self.association(&narrow)]);
                }
                self.state = State::Linked(AccessPoint { id, ..ap }, now, None);
                let reports = [Report::LinkUp(ap.bssid), Report::Joined(ap.bssid)];
                match ap.spectrum.width() {
                    Width::Mhz20 => actions(reports.map(Action::Report)),
                    Width::Mhz80 => {
                        let [up, joined] = reports.map(Action::Report);
                        actions([Action::Listen(ap.spectrum), up, joined])
                    }
                }
            }
            _ => Actions::new(),
        }
    }

    /// Handles a beacon of the access point we are linked to.
    fn receive_beacon(&mut self, beacon: &Beacon, rssi: i16, now: Millis) -> Actions {
        let State::Linked(ap, heard, movement) = &mut self.state else {
            return Actions::new();
        };
        let expected = match *movement {
            Some(Move::Arriving(to, ..)) => to,
            _ => ap.spectrum.primary(),
        };
        if !beacon.is_on(expected) {
            return Actions::new();
        }
        let switch = beacon.channel_switch();
        let mut arrived = None;
        if let Some(Move::Arriving(to, since, interval)) = *movement {
            // If only the width changes, an answer does not show whether that has happened.
            let is_over = now.wrapping_sub(since) >= interval.halves(2);
            if beacon.is_answer && to == ap.spectrum.primary() && !is_over {
                return Actions::new();
            }
            // An answer names the new channel already before the move.
            let is_early = |switch: ChannelSwitch| {
                switch.to == Some(to) && (beacon.is_answer || switch.count > 1)
            };
            if switch.is_some_and(is_early) {
                return Actions::new();
            }
            let spectrum = match ap.spectrum.width() {
                Width::Mhz20 => Some(Spectrum::narrow(to)),
                // The access point thinks that we can do as much as before.
                Width::Mhz80 => Spectrum::wide(to)
                    .filter(|wide| center_of_80_mhz(beacon.elements) == Some(wide.center())),
            };
            let Some(spectrum) = spectrum else {
                // An answer may leave out the width.
                return match beacon.is_answer {
                    true => Actions::new(),
                    false => self.lose_link(),
                };
            };
            ap.spectrum = spectrum;
            self.details.interval = beacon.interval;
            self.details.capability = beacon.capability;
            self.details.beacon_elements = beacon.elements_up_to(768).iter().copied().collect();
            arrived = Some(Action::Listen(spectrum));
            self.just_moved = true;
        } else if beacon.is_answer && (movement.is_some() || switch.is_none()) {
            // It may be older than the last beacon, and say nothing about a move.
            *heard = now;
            return Actions::new();
        }

        let here = ap.spectrum.primary();
        // An answer may leave out what the beacons still say.
        self.just_moved &= switch.is_some() || beacon.is_answer;
        let is_old = |switch: &ChannelSwitch| {
            switch.to == Some(here) && switch.count <= 1 && self.just_moved
        };
        let switch = switch.filter(|switch| !is_old(switch));
        let is_narrower = ap.spectrum.width() == Width::Mhz80
            && center_of_80_mhz(beacon.elements) != Some(ap.spectrum.center());
        *movement = match switch {
            None if is_narrower => return self.lose_link(),
            None => None,
            Some(ChannelSwitch { to, silent, count }) => {
                let can_follow = |to: &Channel| {
                    to.band() == here.band()
                        && (ap.spectrum.width() == Width::Mhz20 || Spectrum::wide(*to).is_some())
                };
                let Some(to) = to.filter(can_follow) else {
                    return self.lose_link();
                };
                // After the last beacon here, or if we miss that, half an interval later.
                let interval = Interval::of(beacon);
                let due = match Millis::from(count) {
                    0 | 1 => now,
                    count => now.wrapping_add(interval.halves(2 * count - 1)),
                };
                Some(Move::Announced {
                    to,
                    due,
                    silent,
                    interval,
                })
            }
        };
        *heard = now;
        self.details.rssi = rssi;
        arrived.into_iter().collect()
    }

    /// Notes that the access point is there. Call it for data frames.
    pub fn heard(&mut self, now: Millis) {
        if let State::Linked(_, heard, _) = &mut self.state {
            *heard = now;
        }
    }

    /// Does what is due at `now`.
    pub fn poll(&mut self, now: Millis) -> Actions {
        match &mut self.state {
            State::Finding {
                channel,
                remaining,
                since,
                asked,
                ..
            } if now.wrapping_sub(*since) >= Self::FIND_DWELL_MS
                && asked.is_none_or(|asked| now.wrapping_sub(asked) >= ANSWER_MS) =>
            {
                let Some(next) = remaining.pop() else {
                    return self.fail(JoinError::NotFound);
                };
                *channel = next;
                *since = now;
                actions([Action::Listen(Spectrum::narrow(next))])
            }
            State::Authenticating(ap, attempt) if attempt.timed_out(now) => {
                let ap = *ap;
                let Some(next) = attempt.again(now) else {
                    return self.fail(JoinError::Refused);
                };
                *attempt = next;
                actions([self.authentication(&ap)])
            }
            State::Associating(ap, attempt) if attempt.timed_out(now) => {
                let ap = *ap;
                let Some(next) = attempt.again(now) else {
                    return self.fail(JoinError::Refused);
                };
                *attempt = next;
                actions([self.association(&ap)])
            }
            State::Linked(_, _, movement)
                if let Some(Move::Announced {
                    to, due, interval, ..
                }) = *movement
                    && now.wrapping_sub(due) < Millis::MAX / 2 =>
            {
                *movement = Some(Move::Arriving(to, now, interval));
                actions([Action::Listen(Spectrum::narrow(to))])
            }
            State::Linked(_, _, Some(Move::Arriving(_, since, interval))) => {
                // The access point itself may move up to an interval after its last beacon.
                let there = interval.halves(2);
                match now.wrapping_sub(*since) {
                    LINK_TIMEOUT_MS.. => self.lose_link(),
                    waited if waited >= there => self.ask(now),
                    _ => Actions::new(),
                }
            }
            State::Linked(_, heard, Some(Move::Announced { silent: true, .. }))
                if now.wrapping_sub(*heard) >= LINK_TIMEOUT_MS =>
            {
                self.lose_link()
            }
            State::Linked(ap, heard, _) if now.wrapping_sub(*heard) >= LINK_TIMEOUT_MS => {
                let ap = *ap;
                self.state = State::Idle;
                actions([
                    self.dismissal(&ap, Reason::INACTIVITY),
                    Action::Report(Report::LinkDown(ap.bssid)),
                ])
            }
            State::Linked(_, heard, None) if now.wrapping_sub(*heard) >= LINK_TIMEOUT_MS / 2 => {
                self.ask(now)
            }
            _ => Actions::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::dot11::split;
    use crate::scan::Band;

    /// A join on a Pi 5: the argument of the `join` variable as `brcmfmac` sent it to stock
    /// 7.45.265, and what the access point sent to us, without the check sequence. Names and
    /// addresses are replaced, and elements that identify the device are left out.
    const JOIN: &[u8] = include_bytes!("../tests/data/join_argument.bin");
    const BEACON: &[u8] = include_bytes!("../tests/data/join_beacon.bin");
    const AUTHENTICATION: &[u8] = include_bytes!("../tests/data/join_authentication.bin");
    const ASSOCIATION: &[u8] = include_bytes!("../tests/data/join_association.bin");
    const AP: MacAddr = [2, 0, 0, 0, 0, 1];
    const STATION: MacAddr = [2, 0, 0, 0, 0, 2];
    /// Offset of the status in the two answers.
    const AUTHENTICATION_STATUS: usize = 28;
    /// The security element `wpa_supplicant` made for this access point.
    const SECURITY: &[u8] = &[
        0x30, 20, 1, 0, 0, 0x0F, 0xAC, 4, 1, 0, 0, 0x0F, 0xAC, 4, 1, 0, 0, 0x0F, 0xAC, 2, 0, 0,
    ];

    fn hear(station: &mut Station, frame: &[u8], now: Millis) -> Actions {
        let mut frame = Vec::<u8, 512>::from_slice(frame).unwrap();
        let (header, body) = split(&mut frame).unwrap();
        station.receive(&header, Management::parse(&header, body).unwrap(), -40, now)
    }

    /// `frame` with some bytes replaced.
    fn changed(frame: &[u8], at: usize, bytes: &[u8]) -> Vec<u8, 512> {
        let mut frame = Vec::from_slice(frame).unwrap();
        frame[at..at + bytes.len()].copy_from_slice(bytes);
        frame
    }

    fn sent(actions: &Actions) -> &ManagementFrame {
        match actions.as_slice() {
            [Action::Send(frame), ..] => frame,
            other => panic!("nothing sent: {other:?}"),
        }
    }

    fn joining() -> Station {
        let mut station = Station::new(STATION);
        station.security = Vec::from_slice(SECURITY).unwrap();
        let actions = station.join(JoinRequest::parse(JOIN).unwrap(), 0);
        assert_eq!(actions, [Action::Listen(Spectrum::narrow(Channel::FIRST))]);
        station
    }

    fn linked() -> Station {
        let mut station = joining();
        for frame in [BEACON, AUTHENTICATION, ASSOCIATION] {
            hear(&mut station, frame, 0);
        }
        assert!(station.link().is_some());
        station
    }

    fn failed(error: JoinError) -> [Action; 1] {
        [Action::Report(Report::JoinFailed(error))]
    }

    #[test]
    fn joins_the_recorded_network() {
        let mut station = joining();
        let actions = hear(&mut station, BEACON, 10);
        assert_eq!(sent(&actions).header.kind, Kind::Authentication as u8);
        // This access point only allows OFDM.
        assert_eq!(sent(&actions).rate, Rate::Ofdm6);

        let actions = hear(&mut station, AUTHENTICATION, 20);
        let request = sent(&actions);
        assert_eq!(request.header.kind, Kind::AssociationRequest as u8);
        // Privacy, like the access point. Then the interval, the name, the rates, the security.
        assert_eq!(request.body[..4], [0x11, 0x04, 10, 0]);
        assert_eq!(request.body[4..18], *b"\x00\x0Ctest network");
        assert_eq!(request.body[18..20], [element::RATES, 8]);
        assert_eq!(request.body[28..50], *SECURITY);
        // The access point has 802.11n and QoS.
        assert_eq!(
            request.body[50..],
            [&HT_CAPABILITIES[..], &QOS_INFORMATION].concat()
        );

        let actions = hear(&mut station, ASSOCIATION, 30);
        assert_eq!(
            actions,
            [Report::LinkUp(AP), Report::Joined(AP)].map(Action::Report)
        );
        assert_eq!(
            station.details().unwrap().response_elements,
            ASSOCIATION[30..]
        );
    }

    #[test]
    fn only_widens_to_what_the_access_point_confirms() {
        /// 802.11ac capabilities and operation from the answer of an access point on channel 52.
        const RECORDED: &[u8] = &[
            191, 12, 0xB2, 0x79, 0x89, 0x33, 0xFA, 0xFF, 0, 0, 0xFA, 0xFF, 0, 0x20, 192, 5, 1, 58,
            0, 0xFC, 0xFF,
        ];
        let rates = Rates::from_elements(&BEACON[36..], Band::Ghz5).unwrap();
        let widened = |channel, elements| {
            wide(Channel::new(channel).unwrap(), rates, elements).map(|(wide, _)| wide.chanspec())
        };
        assert_eq!(widened(52, RECORDED), Some(0xE03A));
        // Another block, only one of the two elements, or a part of the second one.
        assert_eq!(widened(36, RECORDED), None);
        assert_eq!(widened(52, &RECORDED[14..]), None);
        assert_eq!(widened(52, &RECORDED[..14]), None);
        assert_eq!(widened(52, &changed(RECORDED, 16, &[0])), None);

        // An access point that confirms gets one request, one that does not gets a second one.
        for (confirms, requests) in [(true, 1), (false, 2)] {
            let mut station = joining();
            hear(&mut station, BEACON, 0);
            let State::Authenticating(ap, attempt) = station.state else {
                panic!("not authenticating");
            };
            let (spectrum, rates) = wide(Channel::new(52).unwrap(), ap.rates, RECORDED).unwrap();
            let ap = AccessPoint {
                spectrum,
                rates,
                ..ap
            };
            station.state = State::Authenticating(ap, attempt);
            hear(&mut station, AUTHENTICATION, 0);
            let mut answer = Vec::<u8, 512>::from_slice(ASSOCIATION).unwrap();
            if confirms {
                answer.extend_from_slice(RECORDED).unwrap();
            }
            let sent = (1..=2).find(|_| {
                hear(&mut station, &answer, 0);
                station.link().is_some()
            });
            assert_eq!(sent, Some(requests));
            let width = if confirms { Width::Mhz80 } else { Width::Mhz20 };
            assert_eq!(station.spectrum().width(), width);
        }
    }

    /// The recorded beacon with the announcement of a move.
    fn leaving(silent: bool, channel: u8, count: u8) -> Vec<u8, 512> {
        let mut beacon = Vec::from_slice(BEACON).unwrap();
        let element = [element::CHANNEL_SWITCH, 3, silent.into(), channel, count];
        beacon.extend_from_slice(&element).unwrap();
        beacon
    }

    /// The recorded beacon as it would come from another channel.
    fn beacon_on(channel: u8) -> Vec<u8, 512> {
        let parameter = BEACON.windows(2).position(|w| w == [3, 1]).unwrap() + 2;
        let mut beacon = changed(BEACON, parameter, &[channel]);
        let operation = BEACON
            .windows(2)
            .position(|w| w == [element::HT_OPERATION, 22]);
        if let Some(operation) = operation {
            beacon[operation + 2] = channel;
        }
        beacon
    }

    #[test]
    fn does_not_join_an_access_point_that_leaves() {
        assert_eq!(hear(&mut joining(), &leaving(true, 6, 5), 10), []);
        let mut station = joining();
        hear(&mut station, BEACON, 10);
        assert_eq!(
            hear(&mut station, &leaving(true, 6, 5), 20),
            failed(JoinError::NotFound)
        );
    }

    #[test]
    fn follows_the_access_point() {
        let channel = Channel::new(6).unwrap();
        for silent in [false, true] {
            let mut station = linked();
            assert_eq!(hear(&mut station, &leaving(silent, 6, 3), 1000), []);
            assert_eq!(station.may_send(), !silent);
            assert_eq!(station.poll(1100), []);
            // The last beacon here.
            hear(&mut station, &leaving(silent, 6, 1), 1200);
            let actions = station.poll(1200);
            assert_eq!(actions[0], Action::Listen(Spectrum::narrow(channel)));
            assert!(!station.may_send());
            assert_eq!(station.spectrum(), Spectrum::narrow(channel));
            // We hear neighbouring channels too.
            assert_eq!(hear(&mut station, BEACON, 1250), []);
            // Some access points go on to announce where they are.
            let mut still = beacon_on(6);
            still
                .extend_from_slice(&[element::CHANNEL_SWITCH, 3, 1, 6, 0])
                .unwrap();
            assert_eq!(
                hear(&mut station, &still, 1300),
                [Action::Listen(Spectrum::narrow(channel))]
            );
            assert!(station.may_send() && !station.is_moving());
            assert_eq!(station.link().unwrap().spectrum.primary(), channel);
            assert_eq!(hear(&mut station, &still, 1400), []);
            assert!(!station.is_moving());
            // Once it has stopped, the same is a new announcement.
            hear(&mut station, &beacon_on(6), 1500);
            hear(&mut station, &still, 1600);
            assert!(!station.may_send());
        }
    }

    #[test]
    fn leaves_also_without_the_last_beacons() {
        let mut station = linked();
        hear(&mut station, &leaving(true, 6, 3), 1000);
        assert_eq!(station.poll(1255), []);
        // Once the access point must be there too, we ask for it now and then.
        let polls = [
            (1256, false),
            (1358, false),
            (1359, true),
            (1458, false),
            (1459, true),
            (6255, true),
        ];
        for (now, asks) in polls {
            let actions = station.poll(now);
            let is_question = |action: &Action| {
                matches!(action, Action::Send(frame)
                if frame.header.kind == Kind::ProbeRequest as u8
                    && frame.header.receiver == AP
                    && frame.body[..14] == *b"\x00\x0Ctest network")
            };
            assert_eq!(actions.iter().any(is_question), asks);
        }
        // Nobody there. We may not say goodbye.
        assert_eq!(station.poll(6256), [Action::Report(Report::LinkDown(AP))]);
    }

    #[test]
    fn an_answer_does_not_cancel_a_move() {
        let answer = changed(BEACON, 0, &[Kind::ProbeResponse as u8]);
        for unrelated in [&answer, &beacon_on(2)] {
            let mut station = linked();
            hear(&mut station, &leaving(true, 6, 3), 1000);
            assert_eq!(hear(&mut station, unrelated, 1100), []);
            assert!(!station.may_send());
            assert!(!station.poll(1256).is_empty());
            // But it is enough to arrive.
            let there = changed(&beacon_on(6), 0, &[Kind::ProbeResponse as u8]);
            assert_eq!(hear(&mut station, &there, 1300).len(), 1);
            assert!(station.may_send());
        }
    }

    #[test]
    fn is_silent_while_only_the_width_changes() {
        let mut station = linked();
        for (count, now) in [(3, 1000), (2, 1102), (1, 1204)] {
            hear(&mut station, &leaving(true, 1, count), now);
            assert!(!station.may_send());
        }
        assert!(!station.poll(1204).is_empty());
        hear(&mut station, BEACON, 1300);
        assert!(station.may_send() && station.link().is_some());
    }

    #[test]
    fn is_silent_however_late_it_hears_of_it() {
        // Only the last beacon.
        let mut station = linked();
        hear(&mut station, &leaving(true, 1, 1), 1000);
        assert!(!station.may_send());
        station.poll(1000);
        // An answer from before the change, and one from after it.
        let answer = changed(BEACON, 0, &[Kind::ProbeResponse as u8]);
        hear(&mut station, &answer, 1010);
        assert!(!station.may_send());
        hear(&mut station, &answer, 1103);
        assert!(station.may_send());

        // Only an answer.
        let mut station = linked();
        let answer = changed(&leaving(true, 6, 2), 0, &[Kind::ProbeResponse as u8]);
        hear(&mut station, &answer, 3000);
        assert!(!station.may_send());
    }

    #[test]
    fn counts_in_the_interval_of_the_announcement() {
        /// Offset of the interval in a beacon.
        const INTERVAL: usize = 32;
        for (units, due, there) in [(200, 308, 205), (0, 154, 103), (u16::MAX, 100_662, 67_108)] {
            let mut station = linked();
            let beacon = changed(&leaving(false, 6, 2), INTERVAL, &units.to_le_bytes());
            hear(&mut station, &beacon, 0);
            let Some(Move::Announced {
                due: at, interval, ..
            }) = (match station.state {
                State::Linked(_, _, movement) => movement,
                _ => None,
            })
            else {
                panic!("no move");
            };
            assert_eq!((at, interval.halves(2)), (due, there));
        }
        assert!(Interval(u16::MAX).halves(2 * 255 - 1) > 17_000_000);
    }

    #[test]
    fn an_answer_from_before_the_move_is_no_arrival() {
        let mut station = linked();
        hear(&mut station, &leaving(false, 6, 1), 1000);
        station.poll(1000);
        // As recorded: it names the new channel, and still announces the move.
        let mut early = changed(&beacon_on(6), 0, &[Kind::ProbeResponse as u8]);
        early
            .extend_from_slice(&[element::CHANNEL_SWITCH, 3, 0, 6, 1])
            .unwrap();
        assert_eq!(hear(&mut station, &early, 1050), []);
        assert!(!station.may_send());
        hear(&mut station, &beacon_on(6), 1200);
        assert!(station.may_send());
    }

    #[test]
    fn only_asks_where_that_is_allowed() {
        for (number, asks) in [
            (36, true),
            (52, false),
            (144, false),
            (149, false),
            (13, false),
        ] {
            let to = Channel::new(number).unwrap();
            let mut station = linked();
            let State::Linked(_, _, movement) = &mut station.state else {
                panic!("not linked");
            };
            *movement = Some(Move::Announced {
                to,
                due: 1000,
                silent: false,
                interval: Interval::USUAL,
            });
            let listen = Action::Listen(Spectrum::narrow(to));
            assert_eq!(
                station.poll(1000).as_slice(),
                core::slice::from_ref(&listen)
            );
            assert_eq!(!station.poll(5000).is_empty(), asks);
            // The access point needs a while.
            assert_eq!(hear(&mut station, &beacon_on(number), 5500), [listen]);
            assert!(station.may_send());
            // It answered, but sends no beacons.
            assert_eq!(station.poll(7999), []);
            assert_eq!(!station.poll(8000).is_empty(), asks);
        }
    }

    #[test]
    fn follows_twice_in_a_row() {
        let mut station = linked();
        hear(&mut station, &leaving(true, 6, 0), Millis::MAX);
        // Time wraps.
        assert!(!station.poll(0).is_empty());
        let mut moves_on = beacon_on(6);
        moves_on
            .extend_from_slice(&[element::CHANNEL_SWITCH, 3, 1, 11, 1])
            .unwrap();
        assert_eq!(hear(&mut station, &moves_on, 100).len(), 1);
        assert!(!station.may_send());
        let channel = Channel::new(11).unwrap();
        assert_eq!(
            station.poll(100)[0],
            Action::Listen(Spectrum::narrow(channel))
        );
        hear(&mut station, &beacon_on(11), 200);
        assert!(station.may_send());
    }

    #[test]
    fn says_nothing_when_it_must_be_silent() {
        let silenced = || {
            let mut station = linked();
            hear(&mut station, &leaving(true, 6, 200), 1000);
            station
        };
        let lost = [Action::Report(Report::LinkDown(AP))];
        assert_eq!(silenced().poll(6000), lost);
        assert_eq!(silenced().leave(), lost);
    }

    #[test]
    fn stays_if_the_access_point_does() {
        let mut station = linked();
        hear(&mut station, &leaving(true, 6, 3), 1000);
        hear(&mut station, BEACON, 1100);
        assert!(station.may_send());
        assert_eq!(station.poll(1300), []);
    }

    #[test]
    fn does_not_follow_everywhere() {
        // Another band, and a channel that does not exist.
        for channel in [36, 200] {
            let mut station = linked();
            assert_eq!(
                hear(&mut station, &leaving(true, channel, 5), 10),
                [Action::Report(Report::LinkDown(AP))]
            );
        }
        // Channel 5 at 6 GHz, which the short element cannot say.
        let mut to_6_ghz = leaving(false, 5, 5);
        to_6_ghz
            .extend_from_slice(&[element::EXTENDED_CHANNEL_SWITCH, 4, 0, 131, 5, 5])
            .unwrap();
        assert_eq!(
            hear(&mut linked(), &to_6_ghz, 10),
            [Action::Report(Report::LinkDown(AP))]
        );
    }

    #[test]
    fn asks_a_hidden_network_for_its_name() {
        /// The element with the name, in a beacon.
        const NAME: core::ops::Range<usize> = 36..50;
        let blanked = changed(BEACON, NAME.start + 2, &[0; 12]);
        let empty = [
            &BEACON[..NAME.start],
            &[element::SSID, 0],
            &BEACON[NAME.end..],
        ]
        .concat();
        for hidden in [&blanked[..], &empty] {
            let mut station = joining();
            let actions = hear(&mut station, hidden, 10);
            let question = sent(&actions);
            assert_eq!(question.header.kind, Kind::ProbeRequest as u8);
            assert_eq!(question.header.receiver, AP);
            // The name, and the rates of the access point.
            assert_eq!(question.body, BEACON[NAME.start..NAME.end + 10]);
            // It answers with the name, and we go on as with any other.
            let answer = changed(BEACON, 0, &[Kind::ProbeResponse as u8]);
            let actions = hear(&mut station, &answer, 12);
            assert_eq!(sent(&actions).header.kind, Kind::Authentication as u8);
            hear(&mut station, AUTHENTICATION, 14);
            hear(&mut station, ASSOCIATION, 16);
            assert_eq!(hear(&mut station, hidden, 110), []);
            assert_eq!(station.details().unwrap().ssid, b"test network");
        }

        // We wait for the answer, but not for long.
        let mut station = joining();
        hear(&mut station, &blanked, 249);
        assert_eq!(station.poll(268), []);
        assert_eq!(station.poll(269), failed(JoinError::NotFound));

        // Nobody whom the host does not want, and no access point of another channel.
        let other = changed(&blanked, 16, &[2, 0, 0, 0, 0, 9]);
        assert_eq!(hear(&mut joining(), &other, 10), []);
        let channel = BEACON.windows(2).position(|w| w == [3, 1]).unwrap() + 2;
        assert_eq!(
            hear(&mut joining(), &changed(&blanked, channel, &[2]), 10),
            []
        );
    }

    #[test]
    fn only_joins_what_the_host_asked_for() {
        const BSSID: usize = 16;
        const CAPABILITY: usize = 34;
        const OTHER: &[u8] = &[2, 0, 0, 0, 0, 9];
        let channel = BEACON.windows(2).position(|w| w == [3, 1]).unwrap() + 2;
        let mut station = joining();
        assert_eq!(hear(&mut station, &changed(BEACON, BSSID, OTHER), 5), []);
        assert_eq!(hear(&mut station, &changed(BEACON, channel, &[2]), 5), []);
        // The same network without encryption.
        assert_eq!(
            hear(&mut station, &changed(BEACON, CAPABILITY, &[0x01]), 5),
            []
        );
        let mut open = joining();
        open.security.clear();
        assert_eq!(hear(&mut open, BEACON, 5), []);
    }

    #[test]
    fn gives_up_when_refused_or_ignored() {
        let mut station = joining();
        assert_eq!(station.poll(100), []);
        assert_eq!(station.poll(1000), failed(JoinError::NotFound));

        let mut station = joining();
        hear(&mut station, BEACON, 0);
        for now in [200, 400, 600] {
            let actions = station.poll(now);
            assert_eq!(sent(&actions).header.kind, Kind::Authentication as u8);
        }
        assert_eq!(station.poll(800), failed(JoinError::Refused));
        assert!(!station.is_joining());

        let mut station = joining();
        hear(&mut station, BEACON, 0);
        let refusal = changed(AUTHENTICATION, AUTHENTICATION_STATUS, &[1]);
        assert_eq!(hear(&mut station, &refusal, 0), failed(JoinError::Refused));

        assert_eq!(joining().radio_lost(), failed(JoinError::Refused));
    }

    #[test]
    fn notices_the_end_of_a_link() {
        let mut station = linked();
        // The start of the same access point's answer, as a deauthentication with reason 15.
        let kind = Kind::Deauthentication as u8;
        let dismissal = changed(&changed(&AUTHENTICATION[..26], 0, &[kind]), 24, &[15, 0]);
        assert_eq!(
            hear(&mut station, &dismissal, 40),
            [
                Report::Dismissed(AP, Kind::Deauthentication, Reason(15)),
                Report::LinkDown(AP)
            ]
            .map(Action::Report)
        );

        let mut station = linked();
        assert_eq!(hear(&mut station, BEACON, 4000), []);
        assert_eq!(station.poll(6499), []);
        let actions = station.poll(8000);
        assert_eq!(sent(&actions).header.kind, Kind::ProbeRequest as u8);
        let actions = station.poll(9000);
        assert_eq!(sent(&actions).header.kind, Kind::Deauthentication as u8);
        assert!(station.link().is_none());
    }
}
