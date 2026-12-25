//! Location services messages between the LMF and the UE (#3098): the
//! supplementary services messages of TS 24.571 §5.3.1, coded as TS 24.080 says.
//!
//! A message is REGISTER, FACILITY or RELEASE COMPLETE (TS 24.080 §2.2) and carries
//! components (invoke, return result, return error, reject; §3.6.1) in its Facility IE,
//! or in its ExtendedFacility IE when they are longer than 255 octets. The parameters
//! are BER coded with implicit tags (§4.4.2).

/// The protocol discriminator of call independent supplementary services (§3.2).
const PD_SUPPLEMENTARY_SERVICES: u8 = 0x0b;
const FACILITY_IEI: u8 = 0x1c;
const EXTENDED_FACILITY_IEI: u8 = 0xf1;
/// "The length of the component": what a Facility IE can hold (TS 24.571 §5.3.1).
const MAX_FACILITY: usize = 255;

/// Operation codes (TS 24.080 §4.5).
pub mod operation {
    pub const MS_CANCEL_DEFERRED_LOCATION: i64 = 105;
    pub const EVENT_REPORT: i64 = 107;
    pub const PERIODIC_TRIGGERED_INVOKE: i64 = 108;
}

/// Error codes (TS 24.080 §4.3.2, values of TS 29.002 MAP-Errors).
pub mod error_code {
    pub const FACILITY_NOT_SUPPORTED: i64 = 21;
    pub const DATA_MISSING: i64 = 35;
    pub const UNEXPECTED_DATA_VALUE: i64 = 36;
}

/// Problem codes (TS 24.080 §3.6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    General(u8),
    Invoke(u8),
    ReturnResult(u8),
    ReturnError(u8),
}

pub const UNRECOGNIZED_OPERATION: Problem = Problem::Invoke(1);
pub const MISTYPED_PARAMETER: Problem = Problem::Invoke(2);

/// The message type (TS 24.080 Table 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Register,
    Facility,
    ReleaseComplete,
}

/// The transaction of a message (TS 24.007 §11.2.3.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transaction {
    /// The TI value, 0 to 6.
    pub value: u8,
    /// The TI flag: whether the message is sent to the side that began the transaction.
    pub to_originator: bool,
}

impl Transaction {
    /// The transaction for an answer to a message of this one.
    pub fn answer(self) -> Self {
        Self {
            to_originator: !self.to_originator,
            ..self
        }
    }
}

/// A component (TS 24.080 Tables 3.3 to 3.6). `parameter` is a complete BER value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Component {
    Invoke {
        id: i64,
        operation: i64,
        parameter: Vec<u8>,
    },
    ReturnResult {
        id: i64,
        /// The operation and its result, when the result has parameters.
        result: Option<(i64, Vec<u8>)>,
    },
    ReturnError {
        id: i64,
        error: i64,
    },
    Reject {
        /// `None` when the invoke ID could not be read.
        id: Option<i64>,
        problem: Problem,
    },
}

/// A location services message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub kind: MessageType,
    pub transaction: Transaction,
    pub component: Option<Component>,
}

impl Message {
    /// The octets of the message. `None` when the component is too long for a Facility
    /// IE and `extended_facility` is false, because the receiver does not support the
    /// ExtendedFacility IE (TS 24.571 §5.3.1).
    pub fn encode(&self, extended_facility: bool) -> Option<Vec<u8>> {
        let flag = u8::from(self.transaction.to_originator) << 7;
        let mut out = vec![
            flag | (self.transaction.value & 7) << 4 | PD_SUPPLEMENTARY_SERVICES,
            match self.kind {
                MessageType::ReleaseComplete => 0x2a,
                MessageType::Facility => 0x3a,
                MessageType::Register => 0x3b,
            },
        ];
        let component = self.component.as_ref().map(encode_component);
        let fits = component.as_ref().is_none_or(|c| c.len() <= MAX_FACILITY);
        if !fits && !extended_facility {
            return None;
        }
        // In a FACILITY message the IE is mandatory and has no identifier.
        if self.kind != MessageType::Facility && (component.is_some() || !fits) {
            out.push(FACILITY_IEI);
        }
        match component {
            // §2.5.2: "The Facility IE shall be empty and ignored".
            Some(c) if !fits => {
                out.extend([0, EXTENDED_FACILITY_IEI]);
                out.extend(u16::try_from(c.len()).ok()?.to_be_bytes());
                out.extend(c);
            }
            Some(c) => {
                out.push(c.len() as u8);
                out.extend(c);
            }
            None if self.kind == MessageType::Facility => out.push(0),
            None => {}
        }
        Some(out)
    }

    /// The transaction of a REGISTER from the peer, whatever follows the header.
    pub fn register_transaction(octets: &[u8]) -> Option<Transaction> {
        match octets {
            [first, kind, ..]
                if first & 0x8f == PD_SUPPLEMENTARY_SERVICES && kind & 0x3f == 0x3b =>
            {
                Some(Transaction {
                    value: (first >> 4) & 7,
                    to_originator: false,
                })
            }
            _ => None,
        }
    }

    /// Read a message. `Err` says what is wrong with it.
    pub fn decode(octets: &[u8]) -> Result<Self, &'static str> {
        let [first, kind, ies @ ..] = octets else {
            return Err("shorter than a header");
        };
        if first & 0x0f != PD_SUPPLEMENTARY_SERVICES {
            return Err("not a supplementary services message");
        }
        // Bits 7 and 8 were a sequence number once and are ignored (§3.4).
        let kind = match kind & 0x3f {
            0x2a => MessageType::ReleaseComplete,
            0x3a => MessageType::Facility,
            0x3b => MessageType::Register,
            _ => return Err("an unknown message type"),
        };
        let transaction = Transaction {
            value: (first >> 4) & 7,
            to_originator: first & 0x80 != 0,
        };
        let facility = find_facility(kind, ies)?;
        let component = match facility {
            // "One or more components may be included": the LCS operations have one.
            Some(f) if !f.is_empty() => Some(decode_component(f)?),
            _ => None,
        };
        Ok(Self {
            kind,
            transaction,
            component,
        })
    }
}

/// The components in the IEs of a message: of the ExtendedFacility IE when it is there.
fn find_facility(kind: MessageType, mut ies: &[u8]) -> Result<Option<&[u8]>, &'static str> {
    const SHORT: &str = "an information element is cut off";
    let mut facility = None;
    if kind == MessageType::Facility {
        let (len, rest) = ies.split_first().ok_or(SHORT)?;
        let (value, rest) = rest.split_at_checked(usize::from(*len)).ok_or(SHORT)?;
        facility = Some(value);
        ies = rest;
    }
    while let Some((iei, rest)) = ies.split_first() {
        if *iei == EXTENDED_FACILITY_IEI {
            let ([a, b], rest) = rest.split_first_chunk::<2>().ok_or(SHORT)?;
            let len = usize::from(u16::from_be_bytes([*a, *b]));
            let (value, _) = rest.split_at_checked(len).ok_or(SHORT)?;
            return Ok(Some(value));
        }
        if iei & 0x80 != 0 {
            // A type 1 or type 2 IE of one octet (TS 24.007 §11.2.4).
            ies = rest;
            continue;
        }
        let (len, rest) = rest.split_first().ok_or(SHORT)?;
        let (value, rest) = rest.split_at_checked(usize::from(*len)).ok_or(SHORT)?;
        if *iei == FACILITY_IEI && facility.is_none() {
            facility = Some(value);
        }
        ies = rest;
    }
    Ok(facility)
}

// ---------------------------------------------------------------------------
// BER (ITU-T X.690): tags of one octet, which are all that the operations here use.
// ---------------------------------------------------------------------------

const INTEGER: u8 = 0x02;
const NULL: u8 = 0x05;
const SEQUENCE: u8 = 0x30;

/// The tag of a primitive value with the context tag `n`.
const fn ctx(n: u8) -> u8 {
    0x80 | n
}

/// The tag of a constructed value with the context tag `n`.
const fn ctx_constructed(n: u8) -> u8 {
    0xa0 | n
}

fn put(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let octets = len.to_be_bytes();
        let used = octets.iter().skip_while(|o| **o == 0).count();
        out.push(0x80 | used as u8);
        out.extend(&octets[octets.len() - used..]);
    }
    out.extend(value);
}

/// An integer or enumeration in the fewest octets.
fn put_int(out: &mut Vec<u8>, tag: u8, value: i64) {
    let octets = value.to_be_bytes();
    let mut start = 0;
    while start < 7
        && ((octets[start] == 0 && octets[start + 1] < 0x80)
            || (octets[start] == 0xff && octets[start + 1] >= 0x80))
    {
        start += 1;
    }
    put(out, tag, &octets[start..]);
}

/// A BIT STRING with the bits `set`, as long as the last of them needs.
fn put_bits(out: &mut Vec<u8>, tag: u8, set: &[u8]) {
    let last = set.iter().copied().max().unwrap_or(0);
    let mut value = vec![0u8; 2 + usize::from(last / 8)];
    value[0] = 7 - last % 8;
    for bit in set {
        value[1 + usize::from(bit / 8)] |= 0x80 >> (bit % 8);
    }
    put(out, tag, &value);
}

fn int(value: &[u8]) -> Result<i64, &'static str> {
    if value.is_empty() || value.len() > 8 {
        return Err("an integer of a wrong length");
    }
    let sign = if value[0] & 0x80 != 0 { -1 } else { 0 };
    Ok(value.iter().fold(sign, |n: i64, o| n << 8 | i64::from(*o)))
}

/// How deep values of indefinite length may be nested.
const MAX_DEPTH: u8 = 16;

/// The next value of `input`: its tag, its content and what follows it.
fn next(input: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    next_within(input, MAX_DEPTH)
}

fn next_within(input: &[u8], depth: u8) -> Result<(u8, &[u8], &[u8]), &'static str> {
    const SHORT: &str = "a value is cut off";
    let [tag, first, rest @ ..] = input else {
        return Err(SHORT);
    };
    if tag & 0x1f == 0x1f {
        return Err("a tag of more than one octet");
    }
    let (len, rest) = match *first {
        len if len < 0x80 => (usize::from(len), rest),
        0x80 => {
            // Indefinite: up to the end-of-contents octets (X.690 §8.1.3.6).
            let depth = depth.checked_sub(1).ok_or("values nested too deep")?;
            if tag & 0x20 == 0 {
                return Err("a primitive value of indefinite length");
            }
            let mut left = rest;
            loop {
                if let Some(after) = left.strip_prefix(&[0, 0]) {
                    let content = &rest[..rest.len() - left.len()];
                    return Ok((*tag, content, after));
                }
                left = next_within(left, depth)?.2;
            }
        }
        long => {
            let count = usize::from(long & 0x7f);
            let (octets, rest) = rest.split_at_checked(count).ok_or(SHORT)?;
            if count > 4 {
                return Err("a length of too many octets");
            }
            let len = octets.iter().fold(0, |n, o| n << 8 | usize::from(*o));
            (len, rest)
        }
    };
    let (value, rest) = rest.split_at_checked(len).ok_or(SHORT)?;
    Ok((*tag, value, rest))
}

/// The members of a SEQUENCE.
fn members(parameter: &[u8]) -> Result<Vec<(u8, &[u8])>, &'static str> {
    let (tag, mut content, _) = next(parameter)?;
    if tag != SEQUENCE {
        return Err("not a sequence");
    }
    let mut found = Vec::new();
    while !content.is_empty() {
        let (tag, value, rest) = next(content)?;
        found.push((tag, value));
        content = rest;
    }
    Ok(found)
}

// ---------------------------------------------------------------------------
// Components.
// ---------------------------------------------------------------------------

fn encode_component(component: &Component) -> Vec<u8> {
    let mut content = Vec::new();
    let tag = match component {
        Component::Invoke {
            id,
            operation,
            parameter,
        } => {
            put_int(&mut content, INTEGER, *id);
            put_int(&mut content, INTEGER, *operation);
            content.extend(parameter);
            1
        }
        Component::ReturnResult { id, result } => {
            put_int(&mut content, INTEGER, *id);
            if let Some((operation, parameter)) = result {
                let mut sequence = Vec::new();
                put_int(&mut sequence, INTEGER, *operation);
                sequence.extend(parameter);
                put(&mut content, SEQUENCE, &sequence);
            }
            2
        }
        Component::ReturnError { id, error } => {
            put_int(&mut content, INTEGER, *id);
            put_int(&mut content, INTEGER, *error);
            3
        }
        Component::Reject { id, problem } => {
            match id {
                Some(id) => put_int(&mut content, INTEGER, *id),
                None => put(&mut content, NULL, &[]),
            }
            let (tag, code) = match problem {
                Problem::General(c) => (0, c),
                Problem::Invoke(c) => (1, c),
                Problem::ReturnResult(c) => (2, c),
                Problem::ReturnError(c) => (3, c),
            };
            put(&mut content, ctx(tag), &[*code]);
            4
        }
    };
    let mut out = Vec::new();
    put(&mut out, ctx_constructed(tag), &content);
    out
}

fn decode_component(facility: &[u8]) -> Result<Component, &'static str> {
    let integer = |input| match next(input)? {
        (INTEGER, value, rest) => Ok((int(value)?, rest)),
        _ => Err("an integer is missing in the component"),
    };
    let (tag, content, _) = next(facility)?;
    const INVOKE: u8 = ctx_constructed(1);
    const RETURN_RESULT: u8 = ctx_constructed(2);
    const RETURN_ERROR: u8 = ctx_constructed(3);
    const REJECT: u8 = ctx_constructed(4);
    if tag == REJECT {
        let (tag, value, rest) = next(content)?;
        let id = match tag {
            INTEGER => Some(int(value)?),
            NULL => None,
            _ => return Err("a reject without an invoke ID"),
        };
        let (tag, value, _) = next(rest)?;
        let code = *value.first().ok_or("a problem without a code")?;
        let problem = match tag {
            0x80 => Problem::General(code),
            0x81 => Problem::Invoke(code),
            0x82 => Problem::ReturnResult(code),
            0x83 => Problem::ReturnError(code),
            _ => return Err("an unknown kind of problem"),
        };
        return Ok(Component::Reject { id, problem });
    }
    let (id, rest) = integer(content)?;
    match tag {
        INVOKE => {
            // A linked ID may come before the operation code.
            let rest = match next(rest)? {
                (0x80, _, after) => after,
                _ => rest,
            };
            let (operation, parameter) = integer(rest)?;
            Ok(Component::Invoke {
                id,
                operation,
                parameter: parameter.to_vec(),
            })
        }
        RETURN_RESULT => {
            let result = if rest.is_empty() {
                None
            } else {
                let (_, sequence, _) = next(rest)?;
                let (operation, parameter) = integer(sequence)?;
                Some((operation, parameter.to_vec()))
            };
            Ok(Component::ReturnResult { id, result })
        }
        RETURN_ERROR => Ok(Component::ReturnError {
            id,
            error: integer(rest)?.0,
        }),
        _ => Err("an unknown kind of component"),
    }
}

// ---------------------------------------------------------------------------
// LCS-PeriodicTriggeredInvokeArg (TS 24.080 §4.4.2).
// ---------------------------------------------------------------------------

/// An `Area` with its `AreaType`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Area {
    pub area_type: AreaType,
    /// `AreaIdentification`: the PLMN and the tracking area code or cell identity.
    pub identification: Vec<u8>,
    /// `AreaIdentificationExt`: the 4 last bits of an NCGI, in bits 8 to 5.
    pub extension: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AreaType {
    TrackingArea = 0,
    Ecgi = 1,
    TrackingArea5gs = 2,
    Ncgi = 3,
}

/// What the UE watches for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    EnteringArea(Vec<Area>),
    LeavingArea(Vec<Area>),
    InsideArea(Vec<Area>),
    /// The straight line distance in metres.
    Motion(u32),
}

/// The members that `AreaEventReporting` and `MotionEventReporting` share, in seconds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reporting {
    pub one_time: bool,
    pub minimum_interval: Option<u32>,
    pub maximum_interval: Option<u32>,
    pub sampling_interval: Option<u32>,
    pub duration: Option<u32>,
    /// Whether a location is needed for each report.
    pub location: bool,
}

/// `LCS-PeriodicTriggeredInvokeArg` for an area or motion event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggeredInvoke {
    pub trigger: Trigger,
    pub reporting: Reporting,
    /// `referenceNumberExt`: the LDR reference of the H-GMLC.
    pub reference: Vec<u8>,
    /// `h-gmlc-callBackUri`.
    pub hgmlc_uri: String,
    /// `deferredRoutingIdentifier`: what the UE puts in the Additional information of its
    /// reports, so that the AMF finds this LMF and the session.
    pub routing_identifier: Vec<u8>,
    /// `ReportingAccessTypes`, as bit numbers.
    pub access_types: Vec<u8>,
    /// `eventReportAllowedArea`, and whether to report outside of it instead of inside.
    pub allowed_area: Vec<Area>,
    pub report_outside: Option<bool>,
}

impl TriggeredInvoke {
    /// The BER coding of the argument.
    ///
    /// `referenceNumber` and `h-gmlc-address` are mandatory in the ASN.1 but serve a UE
    /// that goes on in EPS (TS 24.571 §5.2.1.3.2 NOTE 2), which this LMF does not offer:
    /// they are 0 and the address in the callback URI, or 0.0.0.0 when it has a name.
    /// `scheduledLocTime` is left out: "only applicable for periodic location reporting".
    pub fn encode(&self) -> Vec<u8> {
        let mut arg = Vec::new();
        put(&mut arg, ctx(0), &[0]);
        put(&mut arg, ctx(1), &gsn_address(&self.hgmlc_uri));

        // The two types have the same members, in motion one place earlier.
        let mut event = Vec::new();
        let (tag, first) = match &self.trigger {
            Trigger::Motion(distance) => {
                put_int(&mut event, ctx(0), i64::from(*distance));
                (6, 1)
            }
            Trigger::EnteringArea(areas) => (put_area_event(&mut event, 1, areas), 2),
            Trigger::LeavingArea(areas) => (put_area_event(&mut event, 2, areas), 2),
            Trigger::InsideArea(areas) => (put_area_event(&mut event, 3, areas), 2),
        };
        let r = &self.reporting;
        put_int(&mut event, ctx(first), i64::from(!r.one_time));
        // "not applicable when OccurenceInfo is present with the value of oneTimeEvent"
        let interval = |i: Option<u32>| i.filter(|_| !r.one_time);
        for (n, value) in [
            interval(r.minimum_interval),
            interval(r.maximum_interval),
            r.sampling_interval,
            r.duration,
        ]
        .into_iter()
        .enumerate()
        {
            if let Some(value) = value {
                put_int(&mut event, ctx(first + 1 + n as u8), i64::from(value));
            }
        }
        if r.location {
            put_bits(&mut event, ctx(first + 5), &[0]);
        }
        put(&mut arg, ctx_constructed(tag), &event);

        put(&mut arg, ctx(7), &self.reference);
        put(&mut arg, ctx(8), self.hgmlc_uri.as_bytes());
        put(&mut arg, ctx(10), &self.routing_identifier);
        if !self.access_types.is_empty() {
            put_bits(&mut arg, ctx(11), &self.access_types);
        }
        if !self.allowed_area.is_empty() {
            put(
                &mut arg,
                ctx_constructed(15),
                &area_list(&self.allowed_area),
            );
        }
        if let Some(outside) = self.report_outside {
            put_int(&mut arg, ctx(16), i64::from(outside));
        }
        let mut out = Vec::new();
        put(&mut out, SEQUENCE, &arg);
        out
    }
}

/// The start of an `AreaEventReporting`; returns its tag in the argument.
fn put_area_event(out: &mut Vec<u8>, event_type_bit: u8, areas: &[Area]) -> u8 {
    put_bits(out, ctx(0), &[event_type_bit]);
    put(out, ctx_constructed(1), &area_list(areas));
    5
}

fn area_list(areas: &[Area]) -> Vec<u8> {
    let mut out = Vec::new();
    for area in areas {
        let mut a = Vec::new();
        put_int(&mut a, ctx(0), area.area_type as i64);
        put(&mut a, ctx(1), &area.identification);
        if let Some(extension) = area.extension {
            put(&mut a, ctx(2), &[extension]);
        }
        put(&mut out, SEQUENCE, &a);
    }
    out
}

/// `GSN-Address` (TS 23.003 §5.1): the address type and length, then the address.
fn gsn_address(uri: &str) -> Vec<u8> {
    let host = uri.split_once("://").map_or(uri, |(_, rest)| rest);
    let host = host.split('/').next().unwrap_or_default();
    let ip = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default().parse().ok(),
        None => host.split(':').next().unwrap_or_default().parse().ok(),
    };
    match ip {
        Some(std::net::IpAddr::V6(ip)) => [&[0x50][..], &ip.octets()].concat(),
        Some(std::net::IpAddr::V4(ip)) => [&[0x04][..], &ip.octets()].concat(),
        None => vec![0x04, 0, 0, 0, 0],
    }
}

// ---------------------------------------------------------------------------
// What the UE sends.
// ---------------------------------------------------------------------------

/// `EventType` (TS 24.080 §4.4.2), the values that the LMF asks for or knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventType {
    EnteringArea,
    LeavingArea,
    InsideArea,
    Motion,
    MaximumIntervalExpiration,
    Cancellation,
    /// One that no event of this LMF can lead to.
    Other(i64),
}

/// `TerminationCause`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminationCause {
    Subscriber,
    Ue,
    Normal,
    Network,
}

/// `LCS-EventReportArg`, the members that the LMF uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventReport {
    pub event: EventType,
    pub reference: Vec<u8>,
    pub hgmlc_uri: String,
    pub termination: Option<TerminationCause>,
}

/// Why an argument cannot be used: the error of the answer (TS 24.080 §4.3.2).
pub type ArgumentError = i64;

/// Read an `LCS-EventReportArg`. `Err(None)`: it is not one.
pub fn decode_event_report(parameter: &[u8]) -> Result<EventReport, Option<ArgumentError>> {
    let members = members(parameter).map_err(|_| None)?;
    let (reference, hgmlc_uri) = session_of(&members, 1)?;
    let event = member(&members, 0).ok_or(Some(error_code::DATA_MISSING))?;
    let event = match int(event).map_err(|_| None)? {
        1 => EventType::EnteringArea,
        2 => EventType::LeavingArea,
        3 => EventType::InsideArea,
        4 => EventType::Motion,
        5 => EventType::MaximumIntervalExpiration,
        6 => EventType::Cancellation,
        other => EventType::Other(other),
    };
    let termination = match member(&members, 7) {
        None => None,
        Some(value) => Some(match int(value).map_err(|_| None)? {
            0 => TerminationCause::Subscriber,
            1 => TerminationCause::Ue,
            2 => TerminationCause::Normal,
            3 => TerminationCause::Network,
            _ => return Err(Some(error_code::UNEXPECTED_DATA_VALUE)),
        }),
    };
    Ok(EventReport {
        event,
        reference,
        hgmlc_uri,
        termination,
    })
}

/// Read an `LCS-CancelDeferredLocationArg`: the reference and the H-GMLC's URI.
pub fn decode_cancel(parameter: &[u8]) -> Result<(Vec<u8>, String), Option<ArgumentError>> {
    session_of(&members(parameter).map_err(|_| None)?, 0)
}

fn member<'a>(members: &[(u8, &'a [u8])], n: u8) -> Option<&'a [u8]> {
    members
        .iter()
        .find(|(tag, _)| *tag == ctx(n))
        .map(|(_, value)| *value)
}

/// `referenceNumberExt`, tagged `n`, and `h-gmlc-callBackUri`, tagged 2 in both arguments.
fn session_of(members: &[(u8, &[u8])], n: u8) -> Result<(Vec<u8>, String), Option<ArgumentError>> {
    let missing = Some(error_code::DATA_MISSING);
    let reference = member(members, n).ok_or(missing)?.to_vec();
    let uri = member(members, 2).ok_or(missing)?.to_vec();
    Ok((reference, String::from_utf8(uri).map_err(|_| None)?))
}

/// `LCS-EventReportRes`: with `normalTermination` when the reporting ends with this report.
pub fn event_report_result(ends: bool) -> Vec<u8> {
    let mut content = Vec::new();
    if ends {
        put_int(&mut content, ctx(1), 2);
    }
    let mut out = Vec::new();
    put(&mut out, SEQUENCE, &content);
    out
}

#[cfg(test)]
#[path = "lcs_ss_tests.rs"]
mod tests;
