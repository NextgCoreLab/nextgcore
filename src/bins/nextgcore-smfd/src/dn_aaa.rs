//! What a DN-AAA server asks of a session that is up (#3682, TS 29.561 §11.2.3, RFC 5176).
//!
//! It names the session by the Acct-Session-Id of its Access-Request. A Disconnect-Request ends
//! the whole PDU session: this SMF gives the server no ID of a single QoS flow. A CoA-Request
//! changes its Session-AMBR (§11.2.4).
//!
//! An identity and a value of an attribute are never logged.

use crate::dn_authorization::Authorization;
use crate::event_exposure::same_dnn;
use crate::secondary_auth::{self, Trusted};
use crate::{context, policy};
use nextgcore_radius as radius;
use nextgcore_radius::{ErrorCause, Kind, Request};
use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::net::UdpSocket;

/// RFC 5176 §6.
pub(crate) const PORT: u16 = 3799;

/// The Acct-Session-Id of a PDU session (TS 29.561 §11.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionId {
    smf: Ipv4Addr,
    pub(crate) charging_id: u32,
}

/// The address in a [`SessionId`]: that of the CP F-SEID.
static OWN_ADDRESS: OnceLock<Ipv4Addr> = OnceLock::new();

pub(crate) fn set_own_address(address: Ipv4Addr) {
    let _ = OWN_ADDRESS.set(address);
}

impl SessionId {
    pub(crate) fn new() -> Self {
        Self {
            smf: *OWN_ADDRESS.get().unwrap_or(&Ipv4Addr::LOCALHOST),
            charging_id: crate::charging_session::next_id(),
        }
    }
}

/// In hexadecimal, the address first.
impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:08X}{:08X}", self.smf.to_bits(), self.charging_id)
    }
}

/// How a server has authenticated a session.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Authenticated {
    pub(crate) id: SessionId,
    pub(crate) server: IpAddr,
    /// That of the Access-Accept, else of the Access-Request.
    pub(crate) user_name: Vec<u8>,
    #[serde(default)]
    pub(crate) authorization: Authorization,
}

impl Authenticated {
    fn has_id(&self, request: &Request) -> bool {
        let id = self.id.to_string();
        let mut ids = request.values(radius::ACCT_SESSION_ID);
        ids.any(|value| value.eq_ignore_ascii_case(id.as_bytes()))
    }
}

/// Without the identity.
impl fmt::Debug for Authenticated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Authenticated({} by {})", self.id, self.server)
    }
}

/// What a request can name of a session.
pub(crate) struct Named<'a> {
    pub(crate) by: &'a Authenticated,
    pub(crate) dnn: &'a str,
    pub(crate) slice: (u8, Option<&'a str>),
    pub(crate) gpsi: Option<&'a str>,
    pub(crate) ipv4: Option<Ipv4Addr>,
    pub(crate) ipv6: Option<Ipv6Addr>,
}

const USER_NAME: u8 = 1;
const NAS_IP_ADDRESS: u8 = 4;
const SERVICE_TYPE: u8 = 6;
const FRAMED_IP_ADDRESS: u8 = 8;
const CLASS: u8 = 25;
const ACCT_TERMINATE_CAUSE: u8 = 49;
const FRAMED_IPV6_PREFIX: u8 = 97;

/// What can be in a request here, but for what a CoA-Request changes. All others are refused,
/// those of 3GPP too, as each attribute is mandatory (RFC 5176 §2.3). The Class and the Acct-Terminate-Cause are for the
/// accounting, which there is not.
const SUPPORTED: [u8; 10] = [
    USER_NAME,
    NAS_IP_ADDRESS,
    FRAMED_IP_ADDRESS,
    CLASS,
    radius::CALLED_STATION_ID,
    radius::CALLING_STATION_ID,
    radius::NAS_IDENTIFIER,
    radius::ACCT_SESSION_ID,
    ACCT_TERMINATE_CAUSE,
    FRAMED_IPV6_PREFIX,
];

impl Named<'_> {
    /// Whether `request` is for this session: it has its ID, comes from the server that
    /// authenticated it, and all else that it names is of the session. A server learns nothing
    /// of the sessions of another one.
    pub(crate) fn is_meant(&self, request: &Request, trusted: &[Trusted]) -> bool {
        let own = |t: &Trusted| {
            t.server == self.by.server && secondary_auth::is_of(t.entry, self.dnn, self.slice)
        };
        let number = self.gpsi.and_then(|g| g.strip_prefix("msisdn-"));
        let agrees = |a: &radius::Attribute| {
            let value = a.value.as_slice();
            match a.kind {
                USER_NAME => value == self.by.user_name,
                radius::CALLED_STATION_ID => {
                    std::str::from_utf8(value).is_ok_and(|dnn| same_dnn(dnn, self.dnn))
                }
                radius::CALLING_STATION_ID => number.is_some_and(|n| n.as_bytes() == value),
                FRAMED_IP_ADDRESS => self.ipv4.is_some_and(|ip| ip.octets() == value),
                // RFC 3162 §2.3: a reserved octet, the length and the prefix.
                FRAMED_IPV6_PREFIX => self.ipv6.is_some_and(|ip| {
                    value.get(1) == Some(&64) && value.get(2..10) == Some(&ip.octets()[..8])
                }),
                _ => true,
            }
        };
        self.by.has_id(request) && trusted.iter().any(own) && request.attributes.iter().all(agrees)
    }

    /// Whether what `request` says of the SMF is right.
    pub(crate) fn is_at(&self, request: &Request) -> bool {
        let mut names = request.values(radius::NAS_IDENTIFIER);
        let mut addresses = request.values(NAS_IP_ADDRESS);
        names.all(|n| n == secondary_auth::NAS_IDENTIFIER.as_bytes())
            && addresses.all(|a| a == self.by.id.smf.octets())
    }
}

/// Ends or changes the session that `request` names, `trusted` being the servers that it can be from.
pub(crate) fn decide(request: &Request, trusted: &[Trusted]) -> Result<(), ErrorCause> {
    let unknown = |a: &&radius::Attribute| !SUPPORTED.contains(&a.kind);
    let other: Vec<_> = request.attributes.iter().filter(unknown).collect();
    // Read before the session is looked for, so that this answer says nothing of it.
    let is_change = request.kind == Kind::ChangeOfAuthorization;
    if is_change {
        // "Authorize Only" is for a server that is asked again, which is not done here.
        if other.iter().any(|a| a.kind == SERVICE_TYPE) {
            return Err(ErrorCause::UnsupportedService);
        }
        Authorization::default().changed(&other)?;
    } else if !other.is_empty() {
        return Err(ErrorCause::UnsupportedAttribute);
    }
    match request.values(radius::ACCT_SESSION_ID).count() {
        0 => return Err(ErrorCause::MissingAttribute),
        1 => {}
        _ => return Err(ErrorCause::InvalidRequest),
    }
    // First the ones on their way: one that ends its way meanwhile has its binding by then.
    if !is_change {
        if let Some(done) = secondary_auth::revoke_waiting(request, trusted) {
            return done;
        }
    }
    let (reference, binding) = bound(request, trusted).ok_or(ErrorCause::SessionContextNotFound)?;
    if !named(&binding).is_some_and(|n| n.is_at(request)) {
        return Err(ErrorCause::NasIdentificationMismatch);
    }
    if is_change {
        return change(&reference, &other);
    }
    end(&reference, &binding);
    Ok(())
}

/// The session gets what `attributes` authorize, after this. Not one that is going, or whose UE
/// does not have it yet.
fn change(sm_context_ref: &str, attributes: &[&radius::Attribute]) -> Result<(), ErrorCause> {
    let gone = ErrorCause::SessionContextNotFound;
    if secondary_auth::waits(sm_context_ref)
        || crate::session_modification::release_running(sm_context_ref).is_some()
    {
        return Err(gone);
    }
    {
        let ctx = context::smf_self();
        let ctx = ctx.read().map_err(|_| gone)?;
        {
            let mut bindings = ctx.policy_bindings.write().map_err(|_| gone)?;
            let binding = bindings.get_mut(sm_context_ref);
            let by = binding.and_then(|b| b.dn_aaa.as_mut()).ok_or(gone)?;
            by.authorization = by.authorization.changed(attributes)?;
        }
        ctx.persist();
    }
    log::info!("ref={sm_context_ref}: the DN-AAA server changes the Session-AMBR");
    tokio::spawn(follow(sm_context_ref.to_string()));
    Ok(())
}

/// Before a change that the PCF or the UPF did not take is tried again.
#[cfg(not(test))]
const AGAIN: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(60),
    Duration::from_secs(240),
];
#[cfg(test)]
const AGAIN: [Duration; 4] = [Duration::from_millis(50); 4];

/// Give the session what its server authorizes now.
async fn follow(sm_context_ref: String) {
    for pause in AGAIN.map(Some).into_iter().chain([None]) {
        if crate::follow_authorization(&sm_context_ref).await {
            return;
        }
        if let Some(pause) = pause {
            tokio::time::sleep(pause).await;
        }
    }
    log::error!(
        "ref={sm_context_ref}: the Session-AMBR of the DN-AAA server is not in force: the \
         session keeps the one it has"
    );
}

/// After a restart: a change that was on its way goes on.
pub(crate) fn resume() {
    let ctx = context::smf_self();
    let Ok(ctx) = ctx.read() else {
        return;
    };
    let Ok(bindings) = ctx.policy_bindings.read() else {
        return;
    };
    let is_authorized = |b: &context::PolicyBinding| {
        let by = b.dn_aaa.as_ref();
        by.is_some_and(|by| by.authorization.has_ambr())
    };
    for (reference, _) in bindings.iter().filter(|(_, b)| is_authorized(b)) {
        tokio::spawn(follow(reference.clone()));
    }
}

/// Release the session, with the cause of a UE that is not authenticated (any more).
pub(crate) fn end(sm_context_ref: &str, binding: &context::PolicyBinding) {
    let cause = policy::gsm_cause::USER_AUTHENTICATION_OR_AUTHORIZATION_FAILED;
    crate::start_network_release(
        sm_context_ref,
        binding,
        cause,
        "the DN-AAA server revokes the authorization",
    );
}

fn named(binding: &context::PolicyBinding) -> Option<Named<'_>> {
    let ipv4 = Ipv4Addr::from(binding.ue_ip);
    Some(Named {
        by: binding.dn_aaa.as_ref()?,
        dnn: &binding.dnn,
        slice: (binding.sst, binding.sd.as_deref()),
        gpsi: binding.gpsi.as_deref(),
        ipv4: (!ipv4.is_unspecified()).then_some(ipv4),
        ipv6: binding.ue_ipv6,
    })
}

/// The session with the ID in `request`, if the request is for it.
fn bound(request: &Request, trusted: &[Trusted]) -> Option<(String, context::PolicyBinding)> {
    let (reference, binding) = {
        let ctx = context::smf_self();
        let ctx = ctx.read().ok()?;
        let bindings = ctx.policy_bindings.read().ok()?;
        let has_id =
            |b: &context::PolicyBinding| b.dn_aaa.as_ref().is_some_and(|by| by.has_id(request));
        let (reference, binding) = bindings.iter().find(|(_, b)| has_id(b))?;
        (reference.clone(), binding.clone())
    };
    // This reads the context again.
    let is_meant = named(&binding).is_some_and(|n| n.is_meant(request, trusted));
    is_meant.then_some((reference, binding))
}

/// What became of a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Ack,
    Nak,
    /// The same packet again: it gets the answer of the first one, and nothing is done.
    Repeated,
    UnknownSource,
    NotProven,
    /// Without an Event-Timestamp, or too far from the time here.
    Stale,
    TooMany,
}

impl Outcome {
    const ALL: [Self; 7] = [
        Self::Ack,
        Self::Nak,
        Self::Repeated,
        Self::UnknownSource,
        Self::NotProven,
        Self::Stale,
        Self::TooMany,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Ack => "ack",
            Self::Nak => "nak",
            Self::Repeated => "repeated",
            Self::UnknownSource => "unknown_source",
            Self::NotProven => "not_proven",
            Self::Stale => "stale",
            Self::TooMany => "too_many",
        }
    }
}

static OUTCOMES: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];

pub fn render(out: &mut String) {
    const NAME: &str = "smf_dn_aaa_requests_total";
    nextgcore_metrics::nf::write_header(
        out,
        NAME,
        "counter",
        "Requests of DN-AAA servers for a session that is up (TS 29.561 11.2.3), by result",
    );
    for outcome in Outcome::ALL {
        let count = OUTCOMES[outcome as usize].load(Ordering::Relaxed);
        let _ = writeln!(out, "{NAME}{{result=\"{}\"}} {count}", outcome.name());
    }
}

/// How far the Event-Timestamp can be from the time here, in seconds, and how long a packet is
/// known again (RFC 5176 §6.3).
pub(crate) const WINDOW: u64 = 300;
/// So many packets are known again. More within [`WINDOW`] are dropped, and the server sends
/// them again.
const MOST: usize = 16_384;

/// The answers that went out, by server and packet, with the time of the request.
#[derive(Default)]
pub(crate) struct Answered(HashMap<(IpAddr, (u8, [u8; 16])), (u64, Vec<u8>)>);

impl Answered {
    /// The answer to `datagram`, which came from `source` at `now`. The packets that get none
    /// look the same from outside.
    pub(crate) async fn take(
        &mut self,
        datagram: &[u8],
        source: IpAddr,
        now: u64,
    ) -> (Outcome, Option<Vec<u8>>) {
        let mut trusted = secondary_auth::trusted(source);
        if trusted.is_empty() {
            return (Outcome::UnknownSource, None);
        }
        let mut proven = None;
        // The same address can be in two entries, with two secrets.
        trusted.retain(|t| {
            let request = Request::decode(datagram, &t.secret);
            let is_proven = request.is_some();
            proven = proven.take().or(request);
            is_proven
        });
        let Some(request) = proven else {
            return (Outcome::NotProven, None);
        };
        let Some(sent) = request.sent.map(u64::from) else {
            return (Outcome::Stale, None);
        };
        if sent.abs_diff(now) > WINDOW {
            return (Outcome::Stale, None);
        }
        // One of these would be stale by now.
        self.0.retain(|_, (sent, _)| *sent + WINDOW >= now);
        let key = (source, request.key());
        if let Some((_, answer)) = self.0.get(&key) {
            return (Outcome::Repeated, Some(answer.clone()));
        }
        if self.0.len() >= MOST {
            return (Outcome::TooMany, None);
        }
        let secret = &trusted[0].secret;
        let (outcome, answer) = match decide(&request, &trusted) {
            Ok(()) => {
                // A restart goes on with a release that is on disk.
                let _ = crate::state_writer::written().await;
                (Outcome::Ack, request.ack(secret))
            }
            Err(cause) => {
                log::info!("DN-AAA server {source}: a request is refused: {cause:?}");
                (Outcome::Nak, request.nak(cause, secret))
            }
        };
        self.0.insert(key, (sent, answer.clone()));
        (outcome, Some(answer))
    }
}

/// Bind `address` for the requests of the servers.
pub(crate) async fn bind(address: SocketAddr) -> std::io::Result<UdpSocket> {
    UdpSocket::bind(address).await
}

/// Answer the requests that come to `socket`, one after the other.
pub(crate) async fn serve(socket: UdpSocket) {
    let mut answered = Answered::default();
    let mut buffer = vec![0; radius::MAX_PACKET];
    loop {
        let (length, from) = match socket.recv_from(&mut buffer).await {
            Ok(received) => received,
            Err(e) => {
                log::debug!("DN-AAA requests: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let source = from.ip().to_canonical();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let now = now.unwrap_or_default().as_secs();
        let (outcome, answer) = answered.take(&buffer[..length], source, now).await;
        OUTCOMES[outcome as usize].fetch_add(1, Ordering::Relaxed);
        match outcome {
            Outcome::NotProven | Outcome::Stale | Outcome::TooMany => {
                secondary_auth::warn_of_dropped(source, outcome.name());
            }
            _ => log::debug!("DN-AAA request from {source}: {}", outcome.name()),
        }
        if let Some(answer) = answer {
            if let Err(e) = socket.send_to(&answer, from).await {
                log::debug!("DN-AAA server {source}: no answer sent: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_binding_keeps_who_authenticated_it_3682() {
        let id = SessionId {
            smf: Ipv4Addr::new(10, 0, 0, 7),
            charging_id: 0x1234,
        };
        assert_eq!(id.to_string(), "0A00000700001234");
        let by = Authenticated {
            id,
            server: Ipv4Addr::LOCALHOST.into(),
            user_name: b"nemo-3682".to_vec(),
            authorization: Authorization::default(),
        };
        let shown = format!("{by:?}");
        assert_eq!(shown, "Authenticated(0A00000700001234 by 127.0.0.1)");
        let mut binding = context::PolicyBinding::snapshot_default();
        binding.dn_aaa = Some(by.clone());
        let mut stored = serde_json::to_value(&binding).unwrap();
        let read = |v: &serde_json::Value| {
            serde_json::from_value::<context::PolicyBinding>(v.clone()).unwrap()
        };
        assert_eq!(read(&stored).dn_aaa, Some(by));
        // One of an older SMF.
        stored.as_object_mut().unwrap().remove("dn_aaa");
        assert_eq!(read(&stored).dn_aaa, None);
    }

    #[tokio::test]
    async fn so_many_packets_are_known_again_and_no_more_3682() {
        let _state = context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _set = crate::tests::secondary_auth::Set::revoking();
        let packet = crate::tests::dn_aaa::request(40, 1, Some(1_000), &[]);
        let mut answered = Answered::default();
        for n in 0..MOST {
            let mut key = [0; 16];
            key[..8].copy_from_slice(&n.to_be_bytes());
            let source = Ipv4Addr::LOCALHOST.into();
            answered.0.insert((source, (0, key)), (1_000, Vec::new()));
        }
        let source = Ipv4Addr::LOCALHOST.into();
        let (outcome, answer) = answered.take(&packet, source, 1_000 + WINDOW).await;
        assert_eq!((outcome, answer), (Outcome::TooMany, None));
        // The old ones make room.
        let packet = crate::tests::dn_aaa::request(40, 1, Some(1_001), &[]);
        let (outcome, _) = answered.take(&packet, source, 1_001 + WINDOW).await;
        assert_eq!((outcome, answered.0.len()), (Outcome::Nak, 1));
    }
}
