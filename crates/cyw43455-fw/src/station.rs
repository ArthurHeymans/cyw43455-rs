//! Joining a network and keeping the link: which frames to send and what to tell the host.
//!
//! This only decides. The caller owns the radio, passes in what it hears and the time, and
//! carries out the returned [`Action`]s.

use crate::dot11::{
    Beacon, Header, Kind, MacAddr, Management, Reason, center_of_80_mhz, element, find_element,
    is_group,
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
    },
    Authenticating(AccessPoint, Attempt),
    Associating(AccessPoint, Attempt),
    /// With the time we last heard the access point.
    Linked(AccessPoint, Millis),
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
            State::Linked(ap, _) => Some(ap),
            _ => None,
        }
    }

    /// The access point we talk to, linked or not yet.
    pub fn access_point(&self) -> Option<&AccessPoint> {
        match &self.state {
            State::Authenticating(ap, _) | State::Associating(ap, _) | State::Linked(ap, _) => {
                Some(ap)
            }
            State::Idle | State::Finding { .. } => None,
        }
    }

    /// What to tune to now.
    pub fn spectrum(&self) -> Spectrum {
        match &self.state {
            State::Finding { channel, .. } => Spectrum::narrow(*channel),
            State::Linked(ap, _) => ap.spectrum,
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
        };
        actions([Action::Listen(Spectrum::narrow(channel))])
    }

    /// Ends the link or the attempt to get one.
    pub fn leave(&mut self) -> Actions {
        match core::mem::replace(&mut self.state, State::Idle) {
            State::Idle | State::Finding { .. } => Actions::new(),
            State::Authenticating(ap, _) | State::Associating(ap, _) | State::Linked(ap, _) => {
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
            State::Linked(ap, _) => actions([Action::Report(Report::LinkDown(ap.bssid))]),
            _ => self.fail(JoinError::Refused),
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

    /// What we ask `ap` for.
    fn request_elements(&self, ap: &AccessPoint) -> Vec<u8, 256> {
        let mut elements = Vec::<u8, 256>::new();
        let mut add = |id: u8, data: &[u8]| {
            // An element of ours is at most 34 bytes long, and the security element 64.
            let _ = elements.extend_from_slice(&[id, data.len() as u8]);
            let _ = elements.extend_from_slice(data);
        };
        add(element::SSID, &self.details.ssid);
        for id in [element::RATES, element::EXTENDED_RATES] {
            if let Some(rates) =
                find_element(&self.details.beacon_elements, id).filter(|r| r.len() <= 32)
            {
                add(id, rates);
            }
        }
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
            request, channel, ..
        } = &self.state
        {
            let Management::Beacon(beacon) = frame else {
                return Actions::new();
            };
            let is_wanted = request.bssid.is_none_or(|bssid| bssid == beacon.bssid)
                && beacon.is_on(*channel)
                && !beacon.is_leaving_channel()
                && beacon.ssid() == request.ssid.as_slice()
                && self.has_wanted_security(&beacon);
            let rates = Rates::from_elements(beacon.elements, channel.band());
            let Some(rates) = rates.filter(|_| is_wanted) else {
                return Actions::new();
            };
            let qos = beacon.has_qos();
            let rates = if qos { rates } else { rates.without_fast() };
            let (spectrum, rates) = wide(*channel, rates, beacon.elements)
                .unwrap_or((Spectrum::narrow(*channel), rates));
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
            State::Authenticating(ap, _) | State::Associating(ap, _) | State::Linked(ap, _) => *ap,
            State::Idle | State::Finding { .. } => return Actions::new(),
        };
        let is_for_us = header.receiver == self.address || is_group(header.receiver);
        if !is_for_us || header.transmitter != ap.bssid || header.third != ap.bssid {
            return Actions::new();
        }
        match (&mut self.state, frame) {
            // We must not send here any longer, and may not send on the new channel before we
            // hear the access point there. The host looks for it. The same if the network got
            // narrower.
            (State::Linked(..), Management::Beacon(beacon))
                if beacon.is_leaving_channel()
                    || ap.spectrum.width() == Width::Mhz80
                        && center_of_80_mhz(beacon.elements) != Some(ap.spectrum.center()) =>
            {
                self.state = State::Idle;
                actions([Action::Report(Report::LinkDown(ap.bssid))])
            }
            (_, Management::Beacon(beacon)) if beacon.is_leaving_channel() => {
                self.fail(JoinError::NotFound)
            }
            (State::Linked(_, heard), Management::Beacon(_)) => {
                *heard = now;
                self.details.rssi = rssi;
                Actions::new()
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
                self.state = State::Linked(AccessPoint { id, ..ap }, now);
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

    /// Notes that the access point is there. Call it for data frames.
    pub fn heard(&mut self, now: Millis) {
        if let State::Linked(_, heard) = &mut self.state {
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
                ..
            } if now.wrapping_sub(*since) >= Self::FIND_DWELL_MS => {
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
            State::Linked(ap, heard) if now.wrapping_sub(*heard) >= LINK_TIMEOUT_MS => {
                let ap = *ap;
                self.state = State::Idle;
                actions([
                    self.dismissal(&ap, Reason::INACTIVITY),
                    Action::Report(Report::LinkDown(ap.bssid)),
                ])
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

    #[test]
    fn stays_away_from_a_channel_that_the_access_point_leaves() {
        /// Stop sending, channel 100, in five beacons.
        const ANNOUNCEMENT: [u8; 5] = [element::CHANNEL_SWITCH, 3, 1, 100, 5];
        let mut leaving = Vec::<u8, 512>::from_slice(BEACON).unwrap();
        leaving.extend_from_slice(&ANNOUNCEMENT).unwrap();
        let mut station = linked();
        assert_eq!(
            hear(&mut station, &leaving, 10),
            [Action::Report(Report::LinkDown(AP))]
        );
        assert!(station.link().is_none());
        assert_eq!(hear(&mut joining(), &leaving, 10), []);
        let mut station = joining();
        hear(&mut station, BEACON, 10);
        assert_eq!(
            hear(&mut station, &leaving, 20),
            failed(JoinError::NotFound)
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
        assert_eq!(station.poll(8000), []);
        let actions = station.poll(9000);
        assert_eq!(sent(&actions).header.kind, Kind::Deauthentication as u8);
        assert!(station.link().is_none());
    }
}
