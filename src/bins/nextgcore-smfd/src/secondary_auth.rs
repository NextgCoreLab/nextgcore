//! Secondary authentication of a PDU session by a DN-AAA server (#2670, TS 23.501 §5.6.6, TS
//! 23.502 §4.3.2.3, TS 33.501 §11.1.2).
//!
//! For a data network that `smf.secondary_authentication` names, the establishment waits after
//! the subscription check. The AMF gets a 201 with the `smContextRef` and without N1 and N2, as
//! it can pass on the UE's EAP messages only when it has the reference. The UE's accept or
//! reject comes later, in an N1N2MessageTransfer. This SMF carries EAP between the UE and the
//! server and does not look into the methods.
//!
//! An identity and an EAP packet are never logged.

use crate::address_pools::{rank, Slice, SnssaiYaml};
use crate::dn_aaa::{Authenticated, Named, SessionId};
use crate::dn_authorization::{self, Authorization};
use crate::event_exposure::same_dnn;
use crate::gsm_build::message_type as mt;
use crate::{context, gsm_ies, policy, Release};
use nextgcore_radius::{
    Answer, Attribute, Client, Error, ErrorCause, Request, Secret, Server, Timing,
};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{timeout_at, Instant};

/// When the sessions of a data network are authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum When {
    Always,
    /// When the subscription has `secondaryAuth` true (TS 29.503 `DnnConfiguration`).
    Subscribed,
}

/// One entry of `smf.secondary_authentication`.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecondaryAuthYaml {
    dnn: String,
    s_nssai: Option<SnssaiYaml>,
    when: When,
    servers: Vec<ServerYaml>,
    timeout_ms: Option<u64>,
    attempts: Option<u32>,
    /// #3682: whether its servers may end a session.
    #[serde(default)]
    dynamic_authorization: bool,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerYaml {
    address: IpAddr,
    #[serde(default = "radius_port")]
    port: u16,
    secret_file: PathBuf,
}

fn radius_port() -> u16 {
    1812
}

/// A checked entry.
#[derive(Debug, Clone)]
pub struct Entry {
    dnn: Option<String>,
    slice: Option<Slice>,
    when: When,
    client: Arc<Client>,
    /// The servers that may end a session of the entry.
    may_revoke: Vec<Server>,
}

/// The name that this SMF has at the servers (RFC 2865 §5.32).
pub(crate) const NAS_IDENTIFIER: &str = "nextgcore-smfd";

/// Check `smf.secondary_authentication`, and read the secrets.
pub fn parse(yaml: Vec<SecondaryAuthYaml>) -> Result<Vec<Entry>, String> {
    let mut entries: Vec<Entry> = Vec::new();
    for (n, entry) in (1..).zip(yaml) {
        let wrong = |why: String| format!("entry {n}: {why}");
        let slice = entry.s_nssai.as_ref().map(SnssaiYaml::check).transpose();
        let slice = slice.map_err(wrong)?;
        if entry.dnn.trim().is_empty() {
            return Err(wrong("the DNN is empty".to_string()));
        }
        let same =
            |e: &Entry| e.slice == slice && e.dnn.as_ref().is_some_and(|d| same_dnn(d, &entry.dnn));
        if entries.iter().any(same) {
            let why = "an entry before is for the same DNN and slice";
            return Err(wrong(why.to_string()));
        }
        if entry.servers.is_empty() {
            return Err(wrong("there is no server".to_string()));
        }
        let default = Timing::default();
        let first = entry.timeout_ms.map(Duration::from_millis);
        let first = first.unwrap_or(default.first);
        if !(Duration::from_millis(100)..=Duration::from_secs(10)).contains(&first) {
            return Err(wrong("timeout_ms must be 100 to 10000".to_string()));
        }
        let attempts = entry.attempts.unwrap_or(default.attempts);
        if !(1..=5).contains(&attempts) {
            return Err(wrong("attempts must be 1 to 5".to_string()));
        }
        let mut servers = Vec::new();
        for (m, server) in (1..).zip(entry.servers) {
            let secret = Secret::read(&server.secret_file);
            servers.push(Server {
                address: (server.address, server.port).into(),
                secret: secret.map_err(|e| wrong(format!("secret_file of server {m}: {e}")))?,
            });
        }
        let timing = Timing {
            first,
            attempts,
            ..default
        };
        let may_revoke = match entry.dynamic_authorization {
            true => servers.clone(),
            false => Vec::new(),
        };
        let client = Client::new(servers, NAS_IDENTIFIER.to_string(), timing);
        entries.push(Entry {
            dnn: Some(entry.dnn),
            slice,
            when: entry.when,
            client: Arc::new(client),
            may_revoke,
        });
    }
    Ok(entries)
}

/// Whether an entry applies only by a subscription.
pub fn follows_subscription(entries: &[Entry]) -> bool {
    entries.iter().any(|e| e.when == When::Subscribed)
}

/// Whether a server of `entries` may end a session.
pub fn has_revocation(entries: &[Entry]) -> bool {
    entries.iter().any(|e| !e.may_revoke.is_empty())
}

/// A server that may end the sessions of an entry, by the number of the entry.
pub(crate) struct Trusted {
    pub(crate) entry: usize,
    pub(crate) server: IpAddr,
    pub(crate) secret: Secret,
}

/// The servers at `address` that may end a session.
pub(crate) fn trusted(address: IpAddr) -> Vec<Trusted> {
    let of = |(entry, e): (usize, Entry)| {
        let here = move |s: &Server| s.address.ip() == address;
        let servers = e.may_revoke.into_iter().filter(here);
        servers.map(move |s| Trusted {
            entry,
            server: address,
            secret: s.secret,
        })
    };
    entries().into_iter().enumerate().flat_map(of).collect()
}

/// Whether the sessions to `dnn` on `slice` are those of the entry with this number.
pub(crate) fn is_of(entry: usize, dnn: &str, slice: (u8, Option<&str>)) -> bool {
    closest(&entries(), dnn, slice).is_some_and(|(n, _)| n == entry)
}

fn entries() -> Vec<Entry> {
    let ctx = context::smf_self();
    let entries = ctx.read().map(|ctx| ctx.secondary_auth.clone());
    entries.unwrap_or_default()
}

/// What a session needs, `subscribed` being `secondaryAuth` of its subscription.
#[derive(Debug)]
enum Need {
    Nothing,
    By(Arc<Client>),
    /// The subscription asks for it, and no server is set for the data network.
    NoServer,
}

/// The entry that names a session most closely, with its number.
fn closest<'a>(
    entries: &'a [Entry],
    dnn: &str,
    slice: (u8, Option<&str>),
) -> Option<(usize, &'a Entry)> {
    let ranked = entries.iter().enumerate().filter_map(|(n, e)| {
        let rank = rank(&e.dnn, &e.slice, dnn, Some(slice))?;
        Some((rank, (n, e)))
    });
    ranked.max_by_key(|(rank, _)| *rank).map(|(_, found)| found)
}

fn need(entries: &[Entry], dnn: &str, slice: (u8, Option<&str>), subscribed: bool) -> Need {
    match closest(entries, dnn, slice) {
        Some((_, e)) if subscribed || e.when == When::Always => Need::By(Arc::clone(&e.client)),
        None if subscribed => Need::NoServer,
        _ => Need::Nothing,
    }
}

/// Why a data network has a warning in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Warning {
    /// Its subscriptions ask for what is not set here.
    NoServer,
    /// A PDN connection to it goes on, and nobody knows whether it needs the authentication.
    Unknown,
    /// A request of a DN-AAA server is dropped.
    Dropped,
}

/// Whether to log `what` for `dnn`: once in ten minutes.
fn may_warn(what: Warning, dnn: &str) -> bool {
    const WARN_AGAIN: Duration = Duration::from_secs(600);
    /// A UE can ask for any name.
    const MOST: usize = 64;
    static TOLD: Mutex<Option<HashMap<(Warning, String), Instant>>> = Mutex::new(None);
    let mut told = locked(&TOLD);
    let told = told.get_or_insert_default();
    told.retain(|_, at| at.elapsed() < WARN_AGAIN);
    let key = (what, dnn.to_ascii_lowercase());
    let may = told.len() < MOST && !told.contains_key(&key);
    if may {
        told.insert(key, Instant::now());
    }
    may
}

/// A request that came from the address of the DN-AAA server `source` is dropped.
pub(crate) fn warn_of_dropped(source: IpAddr, why: &str) {
    if may_warn(Warning::Dropped, &format!("{source} {why}")) {
        log::warn!(
            "DN-AAA server {source}: a request is dropped ({why}); are the shared secret, the \
             Message-Authenticator and the clock right?"
        );
    }
}

fn note_no_server(dnn: &str) {
    if may_warn(Warning::NoServer, dnn) {
        log::warn!(
            "DNN {dnn}: the subscription asks for a secondary authentication \
             (secondaryAuth), and smf.secondary_authentication has no entry for it: such \
             sessions are refused"
        );
    }
}

/// Whether a PDN connection to `apn` is refused: a PDU session to it could need the
/// authentication, and there is none in EPS. Its S-NSSAI is not known here, so one that needs
/// it is enough. One for emergency services never is, and does not wait for the UDM.
pub(crate) async fn refuses_pdn_connection(imsi: &str, apn: &str) -> bool {
    if crate::emergency_dnns::has(apn) {
        return false;
    }
    let entries = entries();
    let of_apn = |e: &&Entry| e.dnn.as_ref().is_some_and(|d| same_dnn(d, apn));
    let mut of_apn = entries.iter().filter(of_apn).peekable();
    let named = of_apn.peek().is_some();
    if of_apn.any(|e| e.when == When::Always) {
        return true;
    }
    match crate::udm::secondary_auth_subscribed(&format!("imsi-{imsi}"), apn).await {
        Ok(true) => {
            if !named {
                note_no_server(apn);
            }
            true
        }
        Ok(false) => false,
        Err(()) if named => true,
        // As without the feature: only an entry says that the data network has one.
        Err(()) => {
            if may_warn(Warning::Unknown, apn) {
                log::warn!(
                    "DNN {apn}: PDN connections are let through without the subscription, which \
                     cannot be read; whether it asks for a secondary authentication is not \
                     known. An entry in smf.secondary_authentication refuses them"
                );
            }
            false
        }
    }
}

/// How an authentication ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Accepted,
    Rejected,
    NoServer,
    NoUeAnswer,
    TooLong,
    /// Not begun: no server is set, or the identity of the UE cannot be used.
    NotPossible,
    /// The UE, the AMF or a new request ended it.
    Ended,
}

impl Outcome {
    const ALL: [Self; 7] = [
        Self::Accepted,
        Self::Rejected,
        Self::NoServer,
        Self::NoUeAnswer,
        Self::TooLong,
        Self::NotPossible,
        Self::Ended,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::NoServer => "no_server",
            Self::NoUeAnswer => "no_ue_answer",
            Self::TooLong => "too_long",
            Self::NotPossible => "not_possible",
            Self::Ended => "ended",
        }
    }
}

static OUTCOMES: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];

pub fn render(out: &mut String) {
    const NAME: &str = "smf_secondary_authentication_total";
    nextgcore_metrics::nf::write_header(
        out,
        NAME,
        "counter",
        "Secondary authentications of PDU sessions by a DN-AAA server (TS 23.502 4.3.2.3), by result",
    );
    for outcome in Outcome::ALL {
        let count = OUTCOMES[outcome as usize].load(Ordering::Relaxed);
        let _ = writeln!(out, "{NAME}{{result=\"{}\"}} {count}", outcome.name());
    }
}

/// An EAP Success or Failure, whole.
pub(crate) type EapResult = [u8; 4];

const EAP_REQUEST: u8 = 1;
const EAP_RESPONSE: u8 = 2;
const EAP_SUCCESS: u8 = 3;
const EAP_FAILURE: u8 = 4;
const EAP_IDENTITY: u8 = 1;
/// TS 24.501 §9.11.2.2.
const MAX_EAP: usize = 1500;

/// `eap` when it is the result `code` (RFC 3748 §4.2). Another packet is not for the accept or
/// the reject.
fn eap_result(eap: &[u8], code: u8) -> Option<EapResult> {
    let eap = EapResult::try_from(eap).ok()?;
    (eap[0] == code && eap[2..] == [0, 4]).then_some(eap)
}

/// The EAP message IE (TS 24.501 §9.11.2.2) of an accept or a reject.
pub(crate) fn eap_ie(eap: EapResult) -> [u8; 7] {
    let [code, identifier, high, low] = eap;
    [0x78, 0, 4, code, identifier, high, low]
}

/// An EAP Identity packet (RFC 3748 §5.1).
fn eap_identity(code: u8, identifier: u8, identity: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(identity.len() + 5).ok()?.to_be_bytes();
    let head = [code, identifier, length[0], length[1], EAP_IDENTITY];
    Some([&head, identity].concat())
}

/// Whether `identity` can be a network access identifier (RFC 7542 §2.2), as the SM PDU DN
/// request container has it (TS 24.501 §9.11.4.15).
fn is_nai(identity: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(identity) else {
        return false;
    };
    let mut parts = text.split('@');
    let user = parts.next().unwrap_or_default();
    let realm = parts.next();
    parts.next().is_none()
        && !text.chars().any(|c| c.is_control() || c.is_whitespace())
        && realm.map_or(!user.is_empty(), |realm| !realm.is_empty())
        && nextgcore_radius::fits_as_user_name(identity)
}

/// A PDU SESSION AUTHENTICATION COMMAND (TS 24.501 §8.3.4). `None` when `eap` does not fit.
fn command(psi: u8, eap: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(eap.len()).ok()?;
    (4..=MAX_EAP).contains(&eap.len()).then_some(())?;
    let head = [
        0x2E,
        psi,
        crate::PTI_UNASSIGNED,
        mt::PDU_SESSION_AUTHENTICATION_COMMAND,
    ];
    Some([&head[..], &length.to_be_bytes(), eap].concat())
}

/// The EAP message of a PDU SESSION AUTHENTICATION COMPLETE (TS 24.501 §8.3.5).
fn eap_of_complete(n1: &[u8]) -> Option<&[u8]> {
    let (length, rest) = n1.get(4..)?.split_first_chunk::<2>()?;
    let ie = rest.get(..usize::from(u16::from_be_bytes(*length)))?;
    // What is after the length of the packet itself is padding (RFC 3748 §4.1).
    let eap = ie.get(..usize::from(u16::from_be_bytes([*ie.get(2)?, *ie.get(3)?])))?;
    (4..=MAX_EAP).contains(&eap.len()).then_some(eap)
}

/// The times of an exchange.
#[derive(Debug, Clone, Copy)]
struct Times {
    /// TS 24.501 Table 10.3.2.
    t3590: Duration,
    /// [`WHOLE`].
    whole: Duration,
    /// Before a command that the AMF could not place is sent again.
    again: Duration,
}

/// For the whole exchange, with the waits for the servers. The AMF of this repository waits 90
/// s for the accept, and the PCF and the UPF are still to be asked.
const WHOLE: Duration = Duration::from_secs(75);
/// How often a command is sent (TS 24.501 §6.3.1.2.3 a)).
const COMMANDS: u32 = 5;
/// How many EAP requests of the server the UE gets.
const ROUNDS: u32 = 50;

#[cfg(test)]
static TIMES_FOR_TEST: Mutex<Option<Times>> = Mutex::new(None);

fn times() -> Times {
    #[cfg(test)]
    if let Some(times) = *locked(&TIMES_FOR_TEST) {
        return times;
    }
    Times {
        t3590: Duration::from_secs(15),
        whole: WHOLE,
        again: Duration::from_millis(200),
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Why an establishment that waits is given up.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stop {
    /// The AMF went away before it had the reference.
    Abandoned,
    /// The AMF released the SM context.
    Released,
    /// The UE asked for the release, and has its answer.
    ReleasedByUe,
    /// Another create for the session, with its `smContextStatusUri`.
    Replaced(Option<String>),
}

/// The AMF of a session that has no binding yet.
#[derive(Debug, Clone, Default)]
struct Amf {
    status_uri: Option<String>,
    owner: Option<String>,
    /// It is not the one that sent the create, or has another URI.
    changed: bool,
}

#[derive(Debug, Default)]
struct State {
    amf: Amf,
    stop: Option<Stop>,
    /// The UE's accept or reject is on its way. From here on the SM context is as any other.
    closed: bool,
    /// The DN-AAA server has ended the session before the UE had its accept.
    revoked: bool,
    /// The accept is sent, and [`Self::revoked`] read.
    settled: bool,
    /// Nothing more comes from the establishment.
    over: bool,
}

/// What the UE sends during the exchange.
enum FromUe {
    Eap(Vec<u8>),
    /// A 5GSM STATUS.
    Trouble,
}

/// An establishment whose create is answered and whose UE is not.
struct Waiting {
    reference: String,
    supi: String,
    psi: u8,
    s_nssai: serde_json::Value,
    dnn: String,
    gpsi: Option<String>,
    slice: (u8, Option<String>),
    id: SessionId,
    /// Once the server has accepted the UE.
    authenticated: OnceLock<Authenticated>,
    request: Vec<u8>,
    from_ue: mpsc::Sender<FromUe>,
    state: watch::Sender<State>,
}

static WAITING: Mutex<Option<HashMap<String, Arc<Waiting>>>> = Mutex::new(None);

fn waiting(sm_context_ref: &str) -> Option<Arc<Waiting>> {
    locked(&WAITING).as_ref()?.get(sm_context_ref).cloned()
}

/// What makes two creates the same request of the UE: its 5GSM message, with the PTI, and what
/// it sent beside it.
fn request_of(n1: &[u8], req_body: &serde_json::Value) -> Vec<u8> {
    let beside = ["sNssai", "dnn", "requestType"].map(|name| &req_body[name]);
    [n1, serde_json::json!(beside).to_string().as_bytes()].concat()
}

impl Waiting {
    /// Give the establishment up. `false` when it is too late for that.
    fn stop(&self, why: Stop) -> bool {
        let mut open = false;
        self.state.send_modify(|state| {
            open = !state.closed;
            if open && state.stop.is_none() {
                state.stop = Some(why);
            }
        });
        open
    }

    async fn stopped(&self) {
        let mut state = self.state.subscribe();
        // `self` has the sender.
        let _ = state.wait_for(|s| s.stop.is_some()).await;
    }

    /// The answer to the create: with the reference and without N1 and N2.
    fn created(&self) -> SbiResponse {
        let body = serde_json::json!({
            "smContextRef": self.reference,
            "pduSessionId": self.psi,
        });
        SbiResponse::with_status(201)
            .with_body(
                body.to_string(),
                nextgcore_sbi::constants::content_type::APPLICATION_JSON,
            )
            .with_header("Location", crate::sm_context_resource_uri(&self.reference))
    }

    /// Namf_Communication_N1N2MessageTransfer (TS 29.518 §5.2.2.3.1), with `n2` a PDU Session
    /// Resource Setup Request Transfer. The status of the answer, `None` without one.
    async fn transfer(&self, n1: &[u8], n2: Option<&[u8]>) -> Option<u16> {
        use nextgcore_sbi::constants::content_type;
        use nextgcore_sbi::message::SbiPart;
        let status_uri = self.state.borrow().amf.status_uri.clone();
        let target = status_uri.as_deref().and_then(policy::split_host_port);
        let Some((host, port)) = target else {
            log::warn!(
                "ref={}: no usable smContextStatusUri, so the UE gets no 5GSM message",
                self.reference
            );
            return None;
        };
        let mut body = serde_json::json!({
            "n1MessageContainer": {
                "n1MessageClass": "SM",
                "n1MessageContent": { "contentId": "n1SmMsg" }
            },
            "pduSessionId": self.psi,
        });
        if n2.is_some() {
            body["n2InfoContainer"] = serde_json::json!({
                "n2InformationClass": "SM",
                "smInfo": {
                    "pduSessionId": self.psi,
                    "sNssai": self.s_nssai,
                    "n2InfoContent": {
                        "ngapIeType": "PDU_RES_SETUP_REQ",
                        "ngapData": { "contentId": "n2SmInfo" }
                    }
                }
            });
        }
        let path = format!("/namf-comm/v1/ue-contexts/{}/n1-n2-messages", self.supi);
        let part =
            |id, kind, data| SbiPart::with_content(id, kind, bytes::Bytes::copy_from_slice(data));
        let mut request = SbiRequest::post(&path)
            .with_body(body.to_string(), content_type::APPLICATION_JSON)
            .with_part(part("n1SmMsg", content_type::APPLICATION_5GNAS, n1));
        if let Some(n2) = n2 {
            request = request.with_part(part("n2SmInfo", content_type::APPLICATION_NGAP, n2));
        }
        let config = nextgcore_sbi::security::sbi_peer_client_config(&host, port)
            .with_connect_timeout(Duration::from_secs(2))
            .with_request_timeout(Duration::from_secs(3));
        let sent = crate::send_n1n2_honouring_paging_conflict(
            config,
            request,
            self.reference.clone(),
            crate::PagingRetries::Spawned,
        );
        match sent.await {
            Ok(response) => {
                log::debug!(
                    "ref={}: N1N2MessageTransfer ({} octets): status {}",
                    self.reference,
                    n1.len(),
                    response.status
                );
                Some(response.status)
            }
            Err(e) => {
                log::warn!("ref={}: N1N2MessageTransfer failed: {e}", self.reference);
                None
            }
        }
    }

    /// The UE's response to the EAP request `eap`, under T3590.
    async fn ask(
        &self,
        eap: &[u8],
        times: Times,
        from_ue: &mut mpsc::Receiver<FromUe>,
    ) -> Result<Vec<u8>, Outcome> {
        let command = command(self.psi, eap).ok_or(Outcome::Rejected)?;
        for _ in 0..COMMANDS {
            let until = Instant::now() + times.t3590;
            // The AMF can get it before it has worked on the answer to its create.
            while self.transfer(&command, None).await == Some(404) && Instant::now() < until {
                tokio::time::sleep(times.again).await;
            }
            while let Ok(message) = timeout_at(until, from_ue.recv()).await {
                match message {
                    // One that is late, or sent twice, has another identifier.
                    Some(FromUe::Eap(response)) => {
                        if response[..2] == [EAP_RESPONSE, eap[1]] {
                            return Ok(response);
                        }
                    }
                    Some(FromUe::Trouble) | None => return Err(Outcome::NoUeAnswer),
                }
            }
        }
        Err(Outcome::NoUeAnswer)
    }

    /// The whole exchange. The EAP Success of the server, if it sent one, or how it failed,
    /// with the EAP Failure.
    async fn exchange(
        &self,
        client: &Arc<Client>,
        identity: Option<Vec<u8>>,
        attributes: Vec<Attribute>,
        mut from_ue: mpsc::Receiver<FromUe>,
    ) -> Result<Option<EapResult>, (Outcome, Option<EapResult>)> {
        let fails = |outcome| (outcome, None);
        let times = times();
        // Not the one that the server begins with: that is its own choice.
        const FIRST: u8 = 0;
        let asked = [EAP_REQUEST, FIRST, 0, 5, EAP_IDENTITY];
        let mut response = match &identity {
            Some(identity) => eap_identity(EAP_RESPONSE, FIRST, identity),
            None => Some(self.ask(&asked, times, &mut from_ue).await.map_err(fails)?),
        }
        .ok_or(fails(Outcome::NotPossible))?;
        let identity = match response.get(4..) {
            Some([EAP_IDENTITY, identity @ ..])
                if nextgcore_radius::fits_as_user_name(identity) =>
            {
                identity.to_vec()
            }
            _ => return Err(fails(Outcome::NotPossible)),
        };
        let conversation = client.conversation(identity.clone(), attributes);
        let mut conversation = conversation.begins_with(dn_authorization::supported_features());
        for _ in 0..ROUNDS {
            let request = match conversation.send(&response).await {
                Ok(Answer::Accept { eap, attributes }) => {
                    let authorization = Authorization::of_accept(&attributes).map_err(|e| {
                        log::warn!(
                            "ref={}: the DN-AAA server authorizes with a value of the \
                             attribute {} that cannot be used, so there is no session",
                            self.reference,
                            e.0
                        );
                        fails(Outcome::Rejected)
                    })?;
                    let named = dn_authorization::user_name(&attributes);
                    if let Some(server) = conversation.server() {
                        let _ = self.authenticated.set(Authenticated {
                            id: self.id,
                            server: server.ip().to_canonical(),
                            user_name: named.map_or(identity, <[u8]>::to_vec),
                            authorization,
                        });
                    }
                    context::interleave("dn_aaa_accepted");
                    return Ok(eap_result(&eap, EAP_SUCCESS));
                }
                Ok(Answer::Reject { eap }) => {
                    return Err((Outcome::Rejected, eap_result(&eap, EAP_FAILURE)))
                }
                Ok(Answer::Challenge { eap, .. }) => eap,
                Err(Error::NoAnswer) => return Err(fails(Outcome::NoServer)),
                Err(e) => {
                    log::warn!("ref={}: the DN-AAA server: {e}", self.reference);
                    return Err(fails(Outcome::Rejected));
                }
            };
            response = self
                .ask(&request, times, &mut from_ue)
                .await
                .map_err(fails)?;
        }
        Err(fails(Outcome::TooLong))
    }

    /// A UE's 5GSM message.
    fn take_n1(&self, n1: &[u8]) -> SbiResponse {
        use policy::gsm_cause as gsm;
        let Some(header) = policy::parse_n1_sm_header(n1) else {
            return crate::eps_to_5gs::sm_context_error(
                403,
                "N1_SM_ERROR",
                "n1SmMsg is not a 5GSM message",
            );
        };
        let status = |cause| crate::gsm_status_answer(&header, cause);
        let done = || SbiResponse::with_status(204);
        if header.pti == crate::PTI_RESERVED {
            return done();
        }
        // More than a UE sends by itself: what does not fit is dropped.
        let pass_on = |message| {
            let _ = self.from_ue.try_send(message);
            done()
        };
        match header.message_type {
            mt::PDU_SESSION_AUTHENTICATION_COMPLETE => {
                if header.pti != crate::PTI_UNASSIGNED {
                    return status(gsm::PTI_MISMATCH);
                }
                match eap_of_complete(n1) {
                    Some(eap) => pass_on(FromUe::Eap(eap.to_vec())),
                    None => status(gsm::INVALID_MANDATORY_INFORMATION),
                }
            }
            mt::GSM_STATUS => pass_on(FromUe::Trouble),
            // §6.3.1.2.3 b).
            mt::PDU_SESSION_RELEASE_REQUEST => {
                if header.pti == crate::PTI_UNASSIGNED {
                    return status(gsm::INVALID_PTI_VALUE);
                }
                self.stop(Stop::ReleasedByUe);
                let command =
                    policy::build_release_command(self.psi, header.pti, gsm::REGULAR_DEACTIVATION);
                crate::sbi_response_with_n1(200, serde_json::json!({}), &command)
            }
            _ => status(gsm::MESSAGE_TYPE_NOT_COMPATIBLE_WITH_STATE),
        }
    }
}

/// What the AMF asks of the SM context `sm_context_ref` while its establishment waits. `None`
/// when it does not wait.
pub(crate) fn update(
    sm_context_ref: &str,
    request: &SbiRequest,
    body: &serde_json::Value,
) -> Option<SbiResponse> {
    let waiting = waiting(sm_context_ref)?;
    let mut open = false;
    waiting.state.send_modify(|state| {
        open = !state.closed;
        if let (true, Some(serving), Some(status_uri)) = (
            open,
            body["servingNfId"].as_str(),
            body["smContextStatusUri"].as_str(),
        ) {
            state.amf = Amf {
                status_uri: Some(status_uri.to_string()),
                // The router has checked that the caller is the AMF that it names.
                owner: state.amf.owner.is_some().then(|| serving.to_string()),
                changed: true,
            };
        }
    });
    if !open {
        return None;
    }
    if body["release"].as_bool() == Some(true) {
        waiting.stop(Stop::Released);
        return Some(SbiResponse::with_status(204));
    }
    if let Some(n1) = crate::resolve_binary_ref(request, &body["n1SmMsg"]) {
        return Some(waiting.take_n1(&n1));
    }
    if !body["n2SmInfoType"].is_null() || !body["hoState"].is_null() {
        return Some(crate::eps_to_5gs::sm_context_error(
            403,
            "N2_SM_ERROR",
            "the PDU session has no user plane yet, its UE is being authenticated",
        ));
    }
    Some(match body["upCnxState"].is_null() {
        true => SbiResponse::with_status(204),
        // There is no user plane to activate.
        false => SbiResponse::with_status(200).with_body(
            serde_json::json!({ "upCnxState": "DEACTIVATED" }).to_string(),
            nextgcore_sbi::constants::content_type::APPLICATION_JSON,
        ),
    })
}

/// The AMF releases `sm_context_ref`. `false` when its establishment does not wait, and it is
/// released as any other.
pub(crate) fn release(sm_context_ref: &str) -> bool {
    waiting(sm_context_ref).is_some_and(|waiting| waiting.stop(Stop::Released))
}

/// Ends the session that `request` of a DN-AAA server names, if its UE still waits for the
/// accept: it gets that first, and then the release. `None` when there is no such one.
pub(crate) fn revoke_waiting(
    request: &Request,
    trusted: &[Trusted],
) -> Option<Result<(), ErrorCause>> {
    let all: Vec<Arc<Waiting>> = {
        let all = locked(&WAITING);
        all.iter().flat_map(HashMap::values).cloned().collect()
    };
    all.iter().find_map(|waiting| {
        let named = Named {
            by: waiting.authenticated.get()?,
            dnn: &waiting.dnn,
            slice: (waiting.slice.0, waiting.slice.1.as_deref()),
            gpsi: waiting.gpsi.as_deref(),
            // The server cannot know them yet.
            ipv4: None,
            ipv6: None,
        };
        if !named.is_meant(request, trusted) {
            return None;
        }
        if !named.is_at(request) {
            return Some(Err(ErrorCause::NasIdentificationMismatch));
        }
        let mut open = false;
        waiting.state.send_modify(|state| {
            open = !state.settled && !state.over;
            state.revoked |= open;
        });
        open.then_some(Ok(()))
    })
}

/// Whether the UE of `sm_context_ref` still waits for its accept.
pub(crate) fn waits(sm_context_ref: &str) -> bool {
    waiting(sm_context_ref).is_some_and(|waiting| {
        let state = waiting.state.borrow();
        !state.settled && !state.over
    })
}

/// The AMF that sent the create of `sm_context_ref`.
pub(crate) fn owner(sm_context_ref: &str) -> Option<String> {
    let waiting = waiting(sm_context_ref)?;
    let owner = waiting.state.borrow().amf.owner.clone();
    owner
}

/// Records `owner`, which sent the create.
pub(crate) fn set_owner(sm_context_ref: &str, owner: &str) {
    if let Some(waiting) = waiting(sm_context_ref) {
        waiting.state.send_modify(|state| {
            state.amf.owner = Some(owner.to_string());
        });
    }
}

/// What a create for (`supi`, `psi`) finds.
pub(crate) enum Earlier {
    Nothing,
    /// The same request waits: this is its answer, and nothing begins anew.
    Same(Box<SbiResponse>),
    /// One that did not end in time.
    Stuck,
}

/// Before a create for (`supi`, `psi`): ends an establishment that waits, unless the request is
/// the same, which a UE sends again when T3580 expires (TS 24.501 §6.4.1.6). At most `limit`.
pub(crate) async fn before_create(
    (supi, psi): (&str, u8),
    n1: &[u8],
    req_body: &serde_json::Value,
    limit: Duration,
) -> Earlier {
    let found = {
        let all = locked(&WAITING);
        let of_session = |w: &&Arc<Waiting>| w.supi == supi && w.psi == psi;
        let found = all.iter().flat_map(HashMap::values).find(of_session);
        found.cloned()
    };
    let Some(waiting) = found else {
        return Earlier::Nothing;
    };
    let status_uri = req_body["smContextStatusUri"].as_str().map(str::to_string);
    if waiting.request == request_of(n1, req_body) {
        let mut open = false;
        waiting.state.send_modify(|state| {
            open = !state.closed && state.stop.is_none();
            if open && state.amf.status_uri != status_uri {
                state.amf.status_uri = status_uri.clone();
                state.amf.changed = true;
            }
        });
        if open {
            log::info!(
                "ref={}: the UE asks again, and its authentication goes on",
                waiting.reference
            );
            return Earlier::Same(Box::new(waiting.created()));
        }
    }
    waiting.stop(Stop::Replaced(status_uri));
    let mut state = waiting.state.subscribe();
    let ended = tokio::time::timeout(limit, state.wait_for(|s| s.over)).await;
    match ended.is_ok() {
        true => Earlier::Nothing,
        false => Earlier::Stuck,
    }
}

/// The answer that a create gets before its establishment has ended. The request that waits
/// for it tells with `taken` that it has it.
pub(crate) struct EarlyAnswer {
    pub(crate) response: SbiResponse,
    pub(crate) taken: oneshot::Sender<()>,
}

/// An establishment's way to answer the create early and its UE later.
pub(crate) struct Later {
    early: Option<oneshot::Sender<EarlyAnswer>>,
    place: Option<Place>,
}

/// An establishment in [`WAITING`], until it is dropped.
struct Place(Arc<Waiting>);

impl Drop for Place {
    fn drop(&mut self) {
        if let Some(all) = &mut *locked(&WAITING) {
            all.remove(&self.0.reference);
        }
        self.0.state.send_modify(|state| {
            state.closed = true;
            state.over = true;
        });
    }
}

/// The session of a create that has passed the subscription check.
pub(crate) struct Candidate<'a> {
    pub(crate) sm_context_ref: &'a str,
    pub(crate) supi: &'a str,
    pub(crate) gpsi: Option<&'a str>,
    pub(crate) psi: u8,
    pub(crate) dnn: &'a str,
    pub(crate) slice: (u8, Option<&'a str>),
    /// `secondaryAuth` of the subscription.
    pub(crate) subscribed: bool,
    pub(crate) n1: &'a [u8],
    pub(crate) req_body: &'a serde_json::Value,
}

impl Later {
    pub(crate) fn new(early: oneshot::Sender<EarlyAnswer>) -> Self {
        Self {
            early: Some(early),
            place: None,
        }
    }

    /// How the UE was authenticated, if it was.
    pub(crate) fn authenticated(&self) -> Option<Authenticated> {
        self.place.as_ref()?.0.authenticated.get().cloned()
    }

    /// Authenticates the UE of `candidate` when its data network wants that. `Ok` has the EAP
    /// Success for the accept, `Err` the EAP Failure for the reject, each if there is one.
    pub(crate) async fn authenticate(
        &mut self,
        candidate: &Candidate<'_>,
    ) -> Result<Option<EapResult>, Option<EapResult>> {
        let Candidate { dnn, slice, .. } = *candidate;
        let ended = match need(&entries(), dnn, slice, candidate.subscribed) {
            Need::Nothing => return Ok(None),
            Need::NoServer => {
                note_no_server(dnn);
                Err((Outcome::NotPossible, None))
            }
            Need::By(client) => self.run(candidate, &client).await,
        };
        let (outcome, eap) = match ended {
            Ok(eap) => (Outcome::Accepted, Ok(eap)),
            Err((outcome, eap)) => (outcome, Err(eap)),
        };
        OUTCOMES[outcome as usize].fetch_add(1, Ordering::Relaxed);
        log::info!(
            "ref={}: secondary authentication for DNN {dnn}: {}",
            candidate.sm_context_ref,
            outcome.name()
        );
        eap
    }

    async fn run(
        &mut self,
        candidate: &Candidate<'_>,
        client: &Arc<Client>,
    ) -> Result<Option<EapResult>, (Outcome, Option<EapResult>)> {
        let container = gsm_ies::establishment_request(candidate.n1).value_of(0x39);
        let identity = match container {
            Ok(None) => None,
            Ok(Some(identity)) if is_nai(identity) => Some(identity.to_vec()),
            // §6.4.1.7 b).
            _ => return Err((Outcome::NotPossible, None)),
        };
        let mut attributes = vec![Attribute {
            kind: nextgcore_radius::CALLED_STATION_ID,
            value: candidate.dnn.as_bytes().to_vec(),
        }];
        let number = candidate.gpsi.and_then(|g| g.strip_prefix("msisdn-"));
        attributes.extend(number.map(|number| Attribute {
            kind: nextgcore_radius::CALLING_STATION_ID,
            value: number.as_bytes().to_vec(),
        }));
        let id = SessionId::new();
        attributes.push(Attribute {
            kind: nextgcore_radius::ACCT_SESSION_ID,
            value: id.to_string().into_bytes(),
        });
        let (from_ue, from_ue_here) = mpsc::channel(8);
        let status_uri = candidate.req_body["smContextStatusUri"].as_str();
        let waiting = Arc::new(Waiting {
            reference: candidate.sm_context_ref.to_string(),
            supi: candidate.supi.to_string(),
            psi: candidate.psi,
            s_nssai: candidate.req_body["sNssai"].clone(),
            dnn: candidate.dnn.to_string(),
            gpsi: candidate.gpsi.map(str::to_string),
            slice: (candidate.slice.0, candidate.slice.1.map(str::to_string)),
            id,
            authenticated: OnceLock::new(),
            request: request_of(candidate.n1, candidate.req_body),
            from_ue,
            state: watch::Sender::new(State {
                amf: Amf {
                    status_uri: status_uri.map(str::to_string),
                    ..Amf::default()
                },
                ..State::default()
            }),
        });
        locked(&WAITING)
            .get_or_insert_default()
            .insert(waiting.reference.clone(), Arc::clone(&waiting));
        self.place = Some(Place(Arc::clone(&waiting)));

        let _ = crate::state_writer::written().await;
        let (taken, is_taken) = oneshot::channel();
        let response = waiting.created();
        if let Some(early) = self.early.take() {
            let _ = early.send(EarlyAnswer { response, taken });
        }
        if is_taken.await.is_err() {
            waiting.stop(Stop::Abandoned);
            return Err((Outcome::Ended, None));
        }
        let exchange = waiting.exchange(client, identity, attributes, from_ue_here);
        tokio::select! {
            biased;
            () = waiting.stopped() => Err((Outcome::Ended, None)),
            ended = tokio::time::timeout(times().whole, exchange) => {
                ended.unwrap_or(Err((Outcome::TooLong, None)))
            }
        }
    }

    /// The establishment has ended with `response`. It is returned when the create still waits
    /// for it; else the UE and the AMF are told in other ways (TS 23.502 §4.3.2.2.1 step 11).
    pub(crate) async fn finish(self, response: SbiResponse) -> Option<SbiResponse> {
        let Some(place) = self.place else {
            return Some(response);
        };
        let waiting = &place.0;
        let reference = &waiting.reference;
        let established = response.status == 201;
        let (mut stop, mut status_uri) = (None, None);
        waiting.state.send_modify(|state| {
            if established && state.stop.is_none() {
                bind(reference, &state.amf);
            }
            state.closed = true;
            stop = state.stop.clone();
            status_uri = state.amf.status_uri.clone();
        });
        crate::session_metrics::observe_establishment(&response);
        if let Some(stop) = stop {
            if established {
                let why = match &stop {
                    Stop::Replaced(uri) => Release::Replaced(uri.as_deref()),
                    Stop::ReleasedByUe => Release::ByNetwork,
                    Stop::Released | Stop::Abandoned => Release::ByAmf,
                };
                crate::release_context(reference, why).await;
                return None;
            }
            let cause = match &stop {
                Stop::ReleasedByUe => None,
                Stop::Replaced(uri) if *uri != status_uri => {
                    Some("REL_DUE_TO_DUPLICATE_SESSION_ID")
                }
                _ => return None,
            };
            released(status_uri.as_deref(), cause).await;
            return None;
        }
        let part = |id: &str| {
            let mut parts = response.http.parts.iter();
            parts.find(|p| p.content_id.as_deref() == Some(id))
        };
        let n1 = part("n1SmMsg").map(|p| p.data.as_ref());
        if established {
            let n2 = part("n2SmInfo").map(|p| p.data.as_ref());
            context::interleave("dn_aaa_closed");
            let sent = waiting.transfer(n1.unwrap_or_default(), n2).await;
            let mut revoked = false;
            waiting.state.send_modify(|state| {
                state.settled = true;
                revoked = state.revoked;
            });
            context::interleave("dn_aaa_settled");
            // After a 409 it is sent again.
            if !matches!(sent, Some(200..=299 | 409)) {
                log::warn!(
                    "ref={reference}: the AMF did not take the accept (status {sent:?}); \
                     releasing the session"
                );
                crate::release_context(reference, Release::ByNetwork).await;
            } else if let Some(binding) = revoked
                .then(|| crate::lookup_policy_binding(reference))
                .flatten()
            {
                crate::dn_aaa::end(reference, &binding);
            }
            return None;
        }
        if let Some(n1) = n1 {
            waiting.transfer(n1, None).await;
        }
        released(status_uri.as_deref(), None).await;
        None
    }
}

async fn released(status_uri: Option<&str>, cause: Option<&str>) {
    crate::send_sm_context_status_notification(status_uri, "RELEASED", cause).await;
}

/// Give the new session its AMF.
fn bind(sm_context_ref: &str, amf: &Amf) {
    let handle = context::smf_self();
    let Ok(ctx) = handle.read() else {
        return;
    };
    if let Ok(mut bindings) = ctx.policy_bindings.write() {
        if let Some(binding) = bindings.get_mut(sm_context_ref) {
            binding.serving_amf = amf.owner.clone();
            if amf.changed {
                binding.sm_context_status_uri = amf.status_uri.clone();
            }
        }
    }
    if amf.changed {
        ctx.sess_modify_by_sm_context_ref(sm_context_ref, |sess| {
            sess.sm_context_status_uri = amf.status_uri.clone();
        });
    }
    ctx.persist();
}

/// Shorter times until it drops: T3590, and the whole exchange.
#[cfg(test)]
pub(crate) struct TimesForTest;

#[cfg(test)]
impl TimesForTest {
    pub(crate) fn new(t3590: Duration, whole: Duration) -> Self {
        *locked(&TIMES_FOR_TEST) = Some(Times {
            t3590,
            whole,
            again: Duration::from_millis(10),
        });
        Self
    }
}

#[cfg(test)]
impl Drop for TimesForTest {
    fn drop(&mut self) {
        *locked(&TIMES_FOR_TEST) = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret_file(name: &str, content: &str) -> PathBuf {
        let name = format!("smf-2670-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    fn parsed(yaml: &str) -> Result<Vec<Entry>, String> {
        let yaml = serde_yaml::from_str(yaml).map_err(|e| e.to_string())?;
        parse(yaml)
    }

    #[test]
    fn what_cannot_be_used_stops_the_start_2670() {
        let good = secret_file("good", "s3cret-2670\n");
        let empty = secret_file("empty", "\n");
        let server = |file: &std::path::Path| {
            format!(
                "servers: [{{address: 127.0.0.1, secret_file: '{}'}}]",
                file.display()
            )
        };
        let (ok, bad) = (server(&good), server(&empty));
        let missing = server(std::path::Path::new("/nowhere/2670"));
        let one = parsed(&format!("[{{dnn: a, when: always, {ok}}}]")).unwrap();
        let shown = format!("{one:?}");
        assert!(shown.contains("127.0.0.1:1812"), "{shown}");
        assert!(!shown.contains("s3cret"), "{shown}");
        for (yaml, why) in [
            (format!("[{{when: always, {ok}}}]"), "dnn"),
            (format!("[{{dnn: a, {ok}}}]"), "when"),
            (format!("[{{dnn: a, when: never, {ok}}}]"), "never"),
            (
                format!("[{{dnn: a, when: always, secret: x, {ok}}}]"),
                "unknown field",
            ),
            (
                format!("[{{dnn: ' ', when: always, {ok}}}]"),
                "entry 1: the DNN is empty",
            ),
            (
                format!("[{{dnn: a, when: always, s_nssai: {{sst: 1, sd: '1'}}, {ok}}}]"),
                "six hex",
            ),
            (
                "[{dnn: a, when: always, servers: []}]".to_string(),
                "no server",
            ),
            (
                format!("[{{dnn: a, when: always, timeout_ms: 99, {ok}}}]"),
                "timeout_ms",
            ),
            (
                format!("[{{dnn: a, when: always, timeout_ms: 10001, {ok}}}]"),
                "timeout_ms",
            ),
            (
                format!("[{{dnn: a, when: always, attempts: 0, {ok}}}]"),
                "attempts",
            ),
            (
                format!("[{{dnn: a, when: always, attempts: 6, {ok}}}]"),
                "attempts",
            ),
            (
                format!("[{{dnn: a, when: always, {ok}}}, {{dnn: A, when: subscribed, {ok}}}]"),
                "entry 2: an entry before",
            ),
            (
                format!("[{{dnn: a, when: always, {bad}}}]"),
                "server 1: the file is empty",
            ),
            (
                format!("[{{dnn: a, when: always, {missing}}}]"),
                "server 1: the file cannot be read",
            ),
        ] {
            let error = parsed(&yaml).expect_err(&yaml);
            assert!(error.contains(why), "{yaml}: {error}");
        }
        for file in [good, empty] {
            std::fs::remove_file(file).unwrap();
        }
    }

    #[test]
    fn the_closest_entry_and_the_subscription_decide_2670() {
        let file = secret_file("need", "x");
        let server = format!(
            "servers: [{{address: '::1', secret_file: '{}'}}]",
            file.display()
        );
        let entries = parsed(&format!(
            "[{{dnn: a, when: always, {server}}},
              {{dnn: a, s_nssai: {{sst: 2}}, when: subscribed, {server}}}]"
        ));
        std::fs::remove_file(file).unwrap();
        let entries = entries.unwrap();
        assert!(follows_subscription(&entries) && !follows_subscription(&entries[..1]));
        let what = |dnn, sst, subscribed| match need(&entries, dnn, (sst, None), subscribed) {
            Need::Nothing => "nothing",
            Need::By(_) => "by a server",
            Need::NoServer => "no server",
        };
        for (dnn, sst, subscribed, expected) in [
            ("a", 1, false, "by a server"),
            ("A", 1, true, "by a server"),
            ("a", 2, false, "nothing"),
            ("a", 2, true, "by a server"),
            ("b", 1, false, "nothing"),
            ("b", 1, true, "no server"),
        ] {
            assert_eq!(
                what(dnn, sst, subscribed),
                expected,
                "{dnn} {sst} {subscribed}"
            );
        }
    }

    #[test]
    fn a_warning_comes_once_for_a_dnn_2670() {
        assert!(may_warn(Warning::NoServer, "once-2670"));
        assert!(!may_warn(Warning::NoServer, "Once-2670"));
        assert!(may_warn(Warning::Unknown, "once-2670"));
        for n in 0..100 {
            may_warn(Warning::NoServer, &format!("many-{n}"));
        }
        assert!(
            !may_warn(Warning::NoServer, "another-2670"),
            "no more than 64"
        );
    }

    #[test]
    fn an_identity_is_a_nai_2670() {
        for good in [
            "nemo",
            "nemo@example.org",
            "@example.org",
            "n\u{e9}mo@example.org",
        ] {
            assert!(is_nai(good.as_bytes()), "{good}");
        }
        let long = "n".repeat(254);
        for bad in ["", "nemo@", "a@b@c", "ne mo", "nemo\0", long.as_str()] {
            assert!(!is_nai(bad.as_bytes()), "{bad:?}");
        }
        assert!(!is_nai(&[0x6E, 0xFF]));
    }

    #[test]
    fn eap_messages_are_read_and_written_2670() {
        assert_eq!(
            command(5, &[1, 7, 0, 5, 1]),
            Some(vec![0x2E, 5, 0, 0xC5, 0, 5, 1, 7, 0, 5, 1])
        );
        assert_eq!(command(5, &[1, 7, 0]), None);
        assert!(command(5, &[0; 1500]).is_some());
        assert_eq!(command(5, &[0; 1501]), None);

        let complete = |ie: &[u8]| [&[0x2E, 5, 0, 0xC6], ie].concat();
        let read = |ie: &[u8]| eap_of_complete(&complete(ie)).map(<[u8]>::to_vec);
        assert_eq!(read(&[0, 5, 2, 7, 0, 5, 1]), Some(vec![2, 7, 0, 5, 1]));
        // Another IE after it, and padding in it.
        assert_eq!(
            read(&[0, 5, 2, 7, 0, 5, 1, 0x7B, 0, 0]),
            Some(vec![2, 7, 0, 5, 1])
        );
        assert_eq!(read(&[0, 6, 2, 7, 0, 5, 1, 9]), Some(vec![2, 7, 0, 5, 1]));
        for bad in [
            &[][..],
            &[0],
            &[0, 5, 2, 7, 0, 5],
            &[0, 4, 2, 7, 0, 5],
            &[0, 4, 2, 7, 0, 3],
        ] {
            assert_eq!(read(bad), None, "{bad:02x?}");
        }

        assert_eq!(eap_result(&[3, 7, 0, 4], EAP_SUCCESS), Some([3, 7, 0, 4]));
        for bad in [&[4, 7, 0, 4][..], &[3, 7, 0, 5], &[3, 7, 0, 4, 0], &[]] {
            assert_eq!(eap_result(bad, EAP_SUCCESS), None, "{bad:02x?}");
        }
    }
}
