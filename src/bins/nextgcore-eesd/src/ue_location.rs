//! `eees-uelocation` (TS 29.558 §5.3, §8.2) over the monitoring events of the NEF (#3044).
//!
//! An EAS gets the location of a UE that it serves here ([`crate::served`]), and of no other.
//! The location comes from the `LOCATION_REPORTING` event of the T8 API (TS 29.122 §5.3) of
//! the NEF at `ees.ue_location.nef_uri`, which this EES asks as an AF:
//!
//! - `fetch`: with a report limit of one. The first report is the current location. When a
//!   subscription here already has the location of the UE, that one is the answer.
//! - a subscription: with one at the NEF, renewed every [`RENEW_AFTER`] seconds. So a NEF that
//!   lost it is noticed, and one that outlives this EES ends soon.
//!
//! The choice of an EAS for a UE uses the location too ([`for_choice`]), and so do the
//! notifications of a discovery subscription ([`locate`]).
//!
//! What the EES may see of whom, and the user consent, is the NEF's to decide (`nef.af_policy`):
//! the EES does not call the 5GC NFs directly here (TS 29.558 §5.3.2.2.3).
//!
//! The NEF notifies at a path with a random token, one for each request at the NEF. Neither a
//! token nor the ID of a UE is logged.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;

use nextgcore_sbi::callback_auth::OAuth2CallbackExemption;
use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding;
use nextgcore_sbi::server::{send_bad_request, send_error, send_forbidden, send_not_found};
use nextgcore_sbi::sweep::{self, SweepLimits, Verdict};
use nextgcore_sbi::types::{NfType, UriScheme};
use serde_json::{json, Value};
use tokio::sync::{oneshot, Mutex as AsyncMutex, Semaphore};
use tokio::time::Instant;

use crate::context::{ees_self, EesContext};
use crate::served::Actor;
use crate::types::{cause, epoch_to_rfc3339, is_expired, now_epoch, parse_rfc3339_to_epoch};
use crate::{edge_ue_id, not_implemented, notifier, parse_json_body, relocation};

/// The config key, under the `ees:` block.
pub const CONFIG_KEY: &str = "ue_location";
/// The first segment of the path at which the NEF notifies.
pub const ROUTE_ROOT: &str = "ees-ue-location-notify";
const SUBSCRIPTIONS: &str = "/eees-uelocation/v1/subscriptions";
/// What a token for the NEF needs (its own choice: TS 29.522 §7.2 defines none).
const NEF_SCOPE: &str = "nnef-eventexposure";
/// How long a subscription at the NEF lasts, and when it is replaced, in seconds.
const NEF_LIFETIME: i64 = 600;
const RENEW_AFTER: i64 = 300;
/// How long an EAS waits for a location.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the choice of an EAS waits for one. It goes on without.
const CHOICE_TIMEOUT: Duration = Duration::from_secs(2);
/// The lookups for notifications at one time, and how old a location for one may be.
const MAX_LOOKUPS: usize = 8;
const LOCATION_AGE: Duration = Duration::from_secs(30);
/// How long a notification waits for a location, with the time until a lookup is free.
pub const LOCATE_LIMIT: Duration = Duration::from_secs(30);
/// The time before the second and last try.
const SECOND_TRY_AFTER: Duration = match cfg!(test) {
    true => Duration::from_millis(10),
    false => Duration::from_secs(1),
};
const MAX_SUBSCRIPTIONS: usize = 4096;
/// The requests of one pass to the NEF. After one that it does not answer no more are started.
const LIMITS: SweepLimits = SweepLimits {
    per_peer: 8,
    global: 8,
    budget: Duration::from_secs(10),
};

/// `ees.ue_location`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    nef_uri: String,
    /// The `{scsAsId}` of this EES at the NEF.
    scs_as_id: String,
}

impl Config {
    /// `None` without the block. Anything malformed fails start-up.
    pub fn from_root(root: &serde_yaml::Value) -> Result<Option<Self>, String> {
        let block = match root.get("ees").and_then(|ees| ees.get(CONFIG_KEY)) {
            None | Some(serde_yaml::Value::Null) => return Ok(None),
            Some(serde_yaml::Value::Mapping(block)) => block,
            Some(_) => return Err(format!("ees.{CONFIG_KEY} must be a map")),
        };
        let (mut nef_uri, mut scs_as_id) = (None, "ees".to_string());
        for (name, value) in block {
            let name = name.as_str().unwrap_or("?");
            let value = value.as_str().unwrap_or("");
            let plain = |c: char| c.is_ascii_alphanumeric() || "-._~".contains(c);
            match name {
                "nef_uri" if relocation::parse_api_root(value).is_some() => {
                    nef_uri = Some(value.to_string())
                }
                "scs_as_id" if !value.is_empty() && value.chars().all(plain) => {
                    scs_as_id = value.to_string()
                }
                "nef_uri" | "scs_as_id" => {
                    return Err(format!("ees.{CONFIG_KEY}.{name} cannot be used"))
                }
                _ => return Err(format!("ees.{CONFIG_KEY}.{name} is not known")),
            }
        }
        let nef_uri = nef_uri.ok_or(format!("ees.{CONFIG_KEY}.nef_uri is missing"))?;
        Ok(Some(Self { nef_uri, scs_as_id }))
    }
}

/// The NEF, and where it reaches this EES.
struct Service {
    config: Config,
    callback_base: String,
}

static CONFIG: RwLock<Option<Config>> = RwLock::new(None);
static SERVICE: RwLock<Option<Arc<Service>>> = RwLock::new(None);

/// Publish the configuration. Called once at start-up.
pub fn set_config(config: Option<Config>) {
    *CONFIG.write().unwrap_or_else(|e| e.into_inner()) = config;
}

fn config() -> Option<Config> {
    CONFIG.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Whether the API has a NEF, and so the route for its notifications.
pub fn is_configured() -> bool {
    config().is_some()
}

/// Serve the API if it is configured. `host` and `port` are the advertised ones.
pub fn start(tls: bool, host: &str, port: u16) {
    let Some(config) = config() else {
        return;
    };
    let scheme = if tls { "https" } else { "http" };
    let host = match host.contains(':') && !host.starts_with('[') {
        true => format!("[{host}]"),
        false => host.to_string(),
    };
    let service = Service {
        config,
        callback_base: format!("{scheme}://{host}:{port}/{ROUTE_ROOT}"),
    };
    *SERVICE.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(service));
}

fn service() -> Option<Arc<Service>> {
    SERVICE.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The route of the NEF's notifications, admitted without a bearer on a token given out here.
pub fn callback_exemption() -> OAuth2CallbackExemption {
    OAuth2CallbackExemption::new("POST", format!("/{ROUTE_ROOT}/{{token}}"), |cb| {
        state().watches.contains_key(cb.token)
    })
}

/// A subscription of an EAS.
#[derive(Clone)]
struct Subscription {
    /// The `LocationSubscription` as the EAS reads it.
    body: Value,
    eas_id: String,
    /// The GPSI of the UE, where the body can have its edgeUeId.
    gpsi: String,
    owner: Option<String>,
    destination: String,
    reports_left: Option<u64>,
    /// The end by `eventReq.monDur`; `expTime` is in the body.
    monitored_until: Option<i64>,
}

impl Subscription {
    fn is_over(&self, now: i64) -> bool {
        is_expired(self.body["expTime"].as_str(), now)
            || self.monitored_until.is_some_and(|end| end <= now)
    }

    fn accuracy(&self) -> Option<&str> {
        self.body["locGran"].as_str()
    }

    /// Whether the EAS still serves the UE.
    fn is_served(&self) -> bool {
        let ctx = ees_self();
        let owner = Actor::owner(self.owner.clone());
        let served = ctx
            .read()
            .is_ok_and(|c| c.is_s_eas_of(&owner, &self.eas_id, None, &[&self.gpsi]));
        served
    }
}

/// Who waits for the reports of a request at the NEF.
enum For {
    /// A `fetch`; taken by the first report.
    Fetch(Option<oneshot::Sender<Value>>),
    Subscription(String),
}

/// A request at the NEF.
struct Watch {
    of: For,
    /// Later requests for a subscription have higher numbers, and the highest one counts.
    number: u64,
    gpsi: String,
    accuracy: Option<String>,
    /// Its path at the NEF, once that has answered.
    at_nef: Option<String>,
    /// The last `LocationInfo` reported.
    last: Option<Value>,
    /// Whether `last` may be given out: the NEF reported it, and has not ended or refused the
    /// monitoring since. Otherwise it only tells whether the next report is a new place.
    current: bool,
    renew_at: i64,
    ends_at: i64,
}

impl Watch {
    /// Whether it is for the subscription `id`.
    fn is_for(&self, id: &str) -> bool {
        matches!(&self.of, For::Subscription(of) if of == id)
    }
}

#[derive(Default)]
struct State {
    subscriptions: HashMap<String, Subscription>,
    /// By token.
    watches: HashMap<String, Watch>,
    /// The highest [`Watch::number`] given.
    numbers: u64,
    /// What [`locate`] found, by the GPSI and whether the cell was asked for.
    located: HashMap<(String, bool), Arc<AsyncMutex<Option<Located>>>>,
}

/// The end of a lookup.
struct Located {
    /// `None`: the NEF gave none.
    location: Option<Value>,
    at: Instant,
}

impl Located {
    fn is_fresh(&self) -> bool {
        self.location.is_some() && self.at.elapsed() < LOCATION_AGE
    }
}

static LOOKUPS: Semaphore = Semaphore::const_new(MAX_LOOKUPS);

impl State {
    /// Forget the requests at the NEF for the subscription `id` with a number below `below`;
    /// their paths. [`Service::watch`] deletes one that the NEF has not answered yet.
    fn drop_watches(&mut self, id: &str, below: u64) -> Vec<String> {
        let dropped = self
            .watches
            .extract_if(|_, w| w.is_for(id) && w.number < below);
        dropped.filter_map(|(_, w)| w.at_nef).collect()
    }

    fn remove(&mut self, id: &str) -> Vec<String> {
        self.subscriptions.remove(id);
        self.drop_watches(id, u64::MAX)
    }
}

static STATE: std::sync::LazyLock<Mutex<State>> = std::sync::LazyLock::new(Mutex::default);

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

// ---- The NEF ---------------------------------------------------------------

/// Why the NEF gave no location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NefFailure {
    /// It does not allow this EES to ask, or not for this UE.
    Refused,
    UnknownUe,
    /// It answered with another error, or reported nothing in time.
    Unavailable,
    /// It did not answer.
    Unreachable,
}

impl NefFailure {
    fn response(self) -> SbiResponse {
        match self {
            Self::Refused => send_forbidden("The network does not give this location", None),
            Self::UnknownUe => {
                send_not_found("The network does not know the UE", Some("UE_NOT_FOUND"))
            }
            Self::Unavailable | Self::Unreachable => send_error(
                503,
                "Service Unavailable",
                "The network gave no location of the UE",
                None,
            ),
        }
    }
}

/// The GPSI as the T8 API names a UE.
fn t8_target(gpsi: &str) -> Option<(&'static str, &str)> {
    let known = [("msisdn-", "msisdn"), ("extid-", "externalId")];
    known.iter().find_map(|(prefix, member)| {
        let id = gpsi.strip_prefix(prefix).filter(|id| !id.is_empty())?;
        Some((*member, id))
    })
}

impl Service {
    /// The client, the path prefix, and the `Authorization` for the NEF.
    async fn nef(&self) -> Result<(SbiClient, String, Option<String>), String> {
        let (scheme, host, port, prefix) =
            relocation::parse_api_root(&self.config.nef_uri).ok_or("nef_uri cannot be read")?;
        let config = relocation::pull_client_config(scheme, &host, port)
            .with_connect_timeout(Duration::from_secs(2))
            .with_request_timeout(FETCH_TIMEOUT);
        // As for a peer EES: no token over cleartext.
        let token = match crate::nrf_af::oauth2_client() {
            Some(oauth2) if scheme == UriScheme::Https => {
                let token = oauth2.get_token(NfType::Nef, NEF_SCOPE).await;
                Some(format!("Bearer {}", token.map_err(|e| e.to_string())?))
            }
            _ => None,
        };
        Ok((SbiClient::new(config), prefix, token))
    }

    async fn send(&self, request: SbiRequest) -> Result<SbiResponse, String> {
        let (client, prefix, token) = self.nef().await?;
        let mut request = request;
        request.header.uri = format!("{prefix}{}", request.header.uri);
        if let Some(token) = token {
            request = request.with_header("Authorization", token);
        }
        client
            .send_request(request)
            .await
            .map_err(|e| e.to_string())
    }

    /// Ask the NEF for the location that `watch` is for; its token. The watch is known before
    /// the NEF is asked: the first report can come before the answer. When the watch was
    /// dropped before the answer, the request is deleted at the NEF, and there is no token.
    async fn watch(self: &Arc<Self>, watch: Watch) -> Result<Option<String>, NefFailure> {
        let (member, id) = t8_target(&watch.gpsi).ok_or(NefFailure::UnknownUe)?;
        let token = owner_binding::unguessable_id();
        let mut body = json!({
            member: id,
            "monitoringType": "LOCATION_REPORTING",
            "notificationDestination": format!("{}/{token}", self.callback_base),
            "monitorExpireTime": epoch_to_rfc3339(watch.ends_at),
            "supportedFeatures": "4",
        });
        if let Some(accuracy) = &watch.accuracy {
            body["accuracy"] = json!(accuracy);
        }
        if matches!(watch.of, For::Fetch(_)) {
            body["maximumNumberOfReports"] = json!(1);
        }
        let path = format!(
            "/3gpp-monitoring-event/v1/{}/subscriptions",
            self.config.scs_as_id
        );
        let request = SbiRequest::post(path).with_body(body.to_string(), "application/json");
        {
            let mut held = state();
            if held.watches.len() >= 2 * MAX_SUBSCRIPTIONS {
                log::warn!("UE location: too many requests at the NEF");
                return Err(NefFailure::Unavailable);
            }
            held.watches.insert(token.clone(), watch);
        }
        let failure = match self.send(request).await {
            Ok(answer) if answer.status == 201 => {
                let at_nef = answer.http.get_header("location").map(|l| path_of(l));
                if let Some(watch) = state().watches.get_mut(&token) {
                    watch.at_nef = at_nef;
                    return Ok(Some(token));
                }
                self.unwatch_later(at_nef.into_iter().collect());
                return Ok(None);
            }
            Ok(answer) => {
                log::warn!("UE location: the NEF answered {}", answer.status);
                match answer.status {
                    403 => NefFailure::Refused,
                    404 => NefFailure::UnknownUe,
                    _ => NefFailure::Unavailable,
                }
            }
            Err(e) => {
                log::warn!("UE location: the NEF cannot be asked: {e}");
                NefFailure::Unreachable
            }
        };
        state().watches.remove(&token);
        Err(failure)
    }

    /// Delete `paths` at the NEF. One that fails ends there by itself.
    async fn unwatch(self: &Arc<Self>, paths: Vec<String>) {
        let service = self.clone();
        let paths = paths.into_iter().map(|path| ((), path));
        let delete = move |(), path, ()| {
            let service = service.clone();
            async move {
                match service.send(SbiRequest::delete(path)).await {
                    Ok(answer) if answer.is_success() || answer.status == 404 => {}
                    Ok(answer) => log::debug!("UE location: DELETE at the NEF: {}", answer.status),
                    Err(e) => {
                        log::debug!("UE location: DELETE at the NEF: {e}");
                        return (Verdict::PeerDown, ());
                    }
                }
                (Verdict::Answered, ())
            }
        };
        sweep::sweep(LIMITS, paths, || (), delete).await;
    }

    fn unwatch_later(self: &Arc<Self>, paths: Vec<String>) {
        if !paths.is_empty() {
            let service = self.clone();
            tokio::spawn(async move { service.unwatch(paths).await });
        }
    }
}

/// The path of a `Location`, which goes to the configured NEF whatever host it names.
fn path_of(location: &str) -> String {
    let path = match location.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
        None => location,
    };
    // An apiRoot prefix is added again when the request is sent.
    let own = path.find("/3gpp-monitoring-event/").unwrap_or(0);
    path[own..].to_string()
}

// ---- Notifications of the NEF ----------------------------------------------

/// `POST /ees-ue-location-notify/{token}`: a `MonitoringNotification` (TS 29.122
/// Table 5.3.2.3.2-1). After the bearer gate, which a current token passes.
pub fn on_notify(token: &str, request: &SbiRequest) -> SbiResponse {
    if request.header.method != "POST" {
        return nextgcore_sbi::server::send_method_not_allowed(&request.header.method, "{token}");
    }
    if !state().watches.contains_key(token) {
        return send_not_found("Resource not found", None);
    }
    let body = match parse_json_body(request) {
        Ok(body) => body,
        Err(refused) => return *refused,
    };
    let reports = body["monitoringEventReports"].as_array();
    let locations: Vec<&Value> = reports
        .into_iter()
        .flatten()
        .filter(|r| r["monitoringType"] == "LOCATION_REPORTING")
        .filter_map(|r| r.get("locationInfo").filter(|l| l.is_object()))
        .collect();
    for location in locations {
        on_location(token, location);
    }
    // The NEF ended it: make a new one at the next sweep.
    if body["cancelInd"] == true {
        if let Some(watch) = state().watches.get_mut(token) {
            watch.renew_at = 0;
            watch.at_nef = None;
            // The reason may be that the EES may not know the location any more.
            watch.current = false;
        }
    }
    SbiResponse::with_status(204)
}

/// The same place, whatever the age of the information.
fn same_place(a: &Value, b: &Value) -> bool {
    let place = |l: &Value| {
        let mut l = l.clone();
        if let Some(l) = l.as_object_mut() {
            l.remove("ageOfLocationInfo");
        }
        l
    };
    place(a) == place(b)
}

fn on_location(token: &str, location: &Value) {
    let mut held = state();
    let Some(watch) = held.watches.get_mut(token) else {
        return;
    };
    let before = watch.last.replace(location.clone());
    watch.current = true;
    let id = match &mut watch.of {
        For::Fetch(waiting) => {
            if let Some(waiting) = waiting.take() {
                let _ = waiting.send(location.clone());
            }
            return;
        }
        For::Subscription(id) => id.clone(),
    };
    // A renewed request reports the location again.
    if before.is_some_and(|before| same_place(&before, location)) {
        return;
    }
    let Some(subscription) = held.subscriptions.get(&id).cloned() else {
        return;
    };
    drop(held);
    // The sweep removes it.
    if subscription.is_over(now_epoch()) || !subscription.is_served() {
        return;
    }
    let mut ended = Vec::new();
    {
        let mut held = state();
        let Some(live) = held.subscriptions.get_mut(&id) else {
            return;
        };
        match &mut live.reports_left {
            Some(0) => return,
            Some(left) => *left -= 1,
            None => {}
        }
        if live.reports_left == Some(0) {
            ended = held.remove(&id);
        }
    }
    let event = json!({"ueId": subscription.body["ueId"], "locInf": location});
    notifier::enqueue(
        subscription.destination,
        json!({"subId": id, "locEvs": [event]}),
        "LocationNotification",
    );
    if let Some(service) = service() {
        service.unwatch_later(ended);
    }
}

// ---- The API ---------------------------------------------------------------

/// The GPSI of `given`, a GPSI or the edgeUeId that this EES gave the EAS `eas_id` for it.
fn gpsi_of(ctx: &EesContext, eas_id: &str, given: &str) -> String {
    let key = edge_ue_id::key();
    let known = ctx.live_eec().into_iter().filter_map(|r| r.ue_id);
    let named = |gpsi: &String| key.as_ref().is_some_and(|k| k.id(gpsi, eas_id) == given);
    let mut known = known.filter(named);
    known.next().unwrap_or_else(|| given.to_string())
}

/// The GPSI of `given` if the caller has registered an EAS (`eas_id`, or any) that serves it.
fn served_ue(actor: &Actor, eas_id: Option<&str>, given: &str) -> Option<String> {
    let ctx = ees_self();
    let ctx = ctx.read().ok()?;
    let own = ctx.own_eas(actor, eas_id);
    own.iter().find_map(|(eas_id, _)| {
        let gpsi = gpsi_of(&ctx, eas_id, given);
        ctx.is_s_eas_of(actor, eas_id, None, &[&gpsi])
            .then_some(gpsi)
    })
}

fn not_served() -> SbiResponse {
    log::warn!("UE location refused: no registration of the requester covers it");
    send_forbidden(
        "The requester has no EAS at this EES that serves the UE",
        None,
    )
}

fn unavailable() -> SbiResponse {
    not_implemented(
        "UE locations are not implemented without a NEF: ees.ue_location names none whose \
         monitoring events (TS 29.122 LOCATION_REPORTING) this EES can use",
    )
}

fn text<'a>(body: &'a Value, name: &str) -> Result<Option<&'a str>, Box<SbiResponse>> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s)),
        Some(_) => Err(Box::new(send_bad_request(
            &format!("{name} must be a string"),
            Some(cause::OPTIONAL_IE_INCORRECT),
        ))),
    }
}

fn mandatory<'a>(body: &'a Value, name: &str) -> Result<&'a str, Box<SbiResponse>> {
    text(body, name)?.ok_or_else(|| {
        Box::new(send_bad_request(
            &format!("Missing {name}"),
            Some(cause::MANDATORY_IE_MISSING),
        ))
    })
}

/// The UE as the NEF can name it.
fn nameable(gpsi: String) -> Result<String, Box<SbiResponse>> {
    match t8_target(&gpsi) {
        Some(_) => Ok(gpsi),
        None => Err(Box::new(send_bad_request(
            "ueId is no msisdn- or extid- GPSI",
            Some(cause::MANDATORY_IE_INCORRECT),
        ))),
    }
}

/// `POST /eees-uelocation/v1/fetch` (§5.3.2.2).
pub async fn fetch(request: &SbiRequest) -> SbiResponse {
    let Some(service) = service() else {
        return unavailable();
    };
    fetch_with(&service, request)
        .await
        .unwrap_or_else(|refused| *refused)
}

async fn fetch_with(
    service: &Arc<Service>,
    request: &SbiRequest,
) -> Result<SbiResponse, Box<SbiResponse>> {
    let body = parse_json_body(request)?;
    let given = mandatory(&body, "ueId")?;
    let accuracy = text(&body, "gran")?.map(str::to_string);
    let gpsi = served_ue(&Actor::of(request), None, given).ok_or_else(|| Box::new(not_served()))?;
    let gpsi = nameable(gpsi)?;
    let location = match known(&gpsi, &accuracy) {
        Some(location) => location,
        None => one_report(service, gpsi, accuracy)
            .await
            .map_err(|e| Box::new(e.response()))?,
    };
    let mut answer = json!({"ueLocation": location});
    if body.get("suppFeat").is_some() {
        answer["suppFeat"] = json!("0");
    }
    Ok(with_body(200, &answer))
}

/// The location of the UE that a subscription here has now, with this accuracy.
fn known(gpsi: &str, accuracy: &Option<String>) -> Option<Value> {
    state().watches.values().find_map(|w| {
        let current = matches!(w.of, For::Subscription(_)) && w.current && w.ends_at > now_epoch();
        (current && w.gpsi == gpsi && w.accuracy == *accuracy).then(|| w.last.clone())?
    })
}

/// The `LocationInfo` of the UE `given`, for the choice of an EAS that `requester` asks for:
/// the EEC of the UE, or an EAS that serves it. With the cell when `cell`, if the NEF allows
/// it. `None` for anybody else, without a NEF, and when no location comes in time: it is
/// optional there (TS 24.558 §5.3.2.2.2 d) 1)).
pub async fn for_choice(
    request: &SbiRequest,
    requester: &str,
    given: &str,
    cell: bool,
) -> Option<Value> {
    let service = service()?;
    let actor = Actor::of(request);
    let ctx = ees_self();
    let is_eec = ctx
        .read()
        .is_ok_and(|c| c.is_eec_of(&actor, requester, &[given]));
    let gpsi = match is_eec {
        true => given.to_string(),
        false => served_ue(&actor, Some(requester), given)?,
    };
    t8_target(&gpsi)?;
    let accuracy = cell.then(|| "CGI_ECGI".to_string());
    if let Some(location) = known(&gpsi, &accuracy) {
        return Some(location);
    }
    let asked = one_report(&service, gpsi, accuracy);
    match tokio::time::timeout(CHOICE_TIMEOUT, asked).await {
        Ok(Ok(location)) => Some(location),
        Ok(Err(e)) => {
            log::warn!("UE location: an EAS is chosen without it: {e:?}");
            None
        }
        Err(_) => {
            log::warn!("UE location: an EAS is chosen without it: no report in time");
            None
        }
    }
}

/// Whether [`locate`] can ask for the UE at all: there is a NEF, and it can be named there.
pub fn can_locate(gpsi: &str) -> bool {
    service().is_some() && t8_target(gpsi).is_some()
}

/// The `LocationInfo` of a UE for the notifications to its EEC, with the cell when `cell`:
/// one that is known here, or else from the NEF, which is asked once for all that wait for
/// the same UE. `None` if it gives none, after a second try, or not in [`LOCATE_LIMIT`].
pub async fn locate(gpsi: &str, cell: bool) -> Option<Value> {
    let service = service()?;
    let accuracy = cell.then(|| "CGI_ECGI".to_string());
    if let Some(location) = known(gpsi, &accuracy) {
        return Some(location);
    }
    let since = Instant::now();
    let located = {
        let mut held = state();
        // One that is in use is locked, or somebody waits for it.
        held.located.retain(|_, l| {
            Arc::strong_count(l) > 1
                || l.try_lock()
                    .is_ok_and(|l| l.as_ref().is_some_and(Located::is_fresh))
        });
        let key = (gpsi.to_string(), cell);
        held.located.entry(key).or_default().clone()
    };
    let lookup = async {
        let mut located = located.lock().await;
        // Also a failure that came while this one waited.
        if let Some(l) = located.as_ref().filter(|l| l.is_fresh() || l.at >= since) {
            return l.location.clone();
        }
        let location = ask_twice(&service, gpsi, &accuracy).await;
        *located = Some(Located {
            location: location.clone(),
            at: Instant::now(),
        });
        location
    };
    tokio::time::timeout(LOCATE_LIMIT, lookup).await.ok()?
}

async fn ask_twice(service: &Arc<Service>, gpsi: &str, accuracy: &Option<String>) -> Option<Value> {
    for wait in [Duration::ZERO, SECOND_TRY_AFTER] {
        tokio::time::sleep(wait).await;
        let _free = LOOKUPS.acquire().await.ok()?;
        let report = one_report(service, gpsi.to_string(), accuracy.clone());
        match tokio::time::timeout(CHOICE_TIMEOUT, report).await {
            Ok(Ok(location)) => return Some(location),
            // It would say the same again.
            Ok(Err(NefFailure::Refused | NefFailure::UnknownUe)) => return None,
            Ok(Err(NefFailure::Unavailable | NefFailure::Unreachable)) | Err(_) => {}
        }
    }
    None
}

async fn one_report(
    service: &Arc<Service>,
    gpsi: String,
    accuracy: Option<String>,
) -> Result<Value, NefFailure> {
    let (report, reported) = oneshot::channel();
    let now = now_epoch();
    let watch = Watch {
        of: For::Fetch(Some(report)),
        number: 0,
        gpsi,
        accuracy,
        at_nef: None,
        last: None,
        current: false,
        renew_at: i64::MAX,
        ends_at: now + 60,
    };
    let asked = async {
        let token = service.watch(watch).await?;
        // The sender goes with the watch, which the sweep removes at its end.
        let location = reported.await.map_err(|_| NefFailure::Unavailable)?;
        if let Some(token) = token {
            state().watches.remove(&token);
        }
        Ok(location)
    };
    tokio::time::timeout(FETCH_TIMEOUT, asked)
        .await
        .unwrap_or(Err(NefFailure::Unavailable))
}

/// Read a `LocationSubscription` of the caller.
fn read_subscription(
    request: &SbiRequest,
    mut body: Value,
    owner: Option<String>,
) -> Result<Subscription, Box<SbiResponse>> {
    let incorrect =
        |detail: &str| Box::new(send_bad_request(detail, Some(cause::OPTIONAL_IE_INCORRECT)));
    let eas_id = mandatory(&body, "easId")?.to_string();
    if ["intGrpId", "extGrpId"].iter().any(|g| !body[*g].is_null()) {
        return Err(Box::new(not_implemented(
            "Locations of a group of UEs are not served: subscribe for each UE (ueId)",
        )));
    }
    let given = mandatory(&body, "ueId")?.to_string();
    let destination = mandatory(&body, "notificationDestination")?.to_string();
    if notifier::parse_callback_uri(&destination).is_none() {
        return Err(Box::new(send_bad_request(
            "notificationDestination is no HTTP URI",
            Some(cause::MANDATORY_IE_INCORRECT),
        )));
    }
    text(&body, "locGran")?;
    if !crate::context::has_valid_exp_time(text(&body, "expTime")?) {
        return Err(incorrect("expTime is not a date-time"));
    }
    let requirements = &body["eventReq"];
    let mut reports_left = match &requirements["maxReportNbr"] {
        Value::Null => None,
        n => Some(
            n.as_u64()
                .filter(|n| *n > 0)
                .ok_or_else(|| incorrect("eventReq.maxReportNbr is not a positive integer"))?,
        ),
    };
    match requirements["notifMethod"].as_str() {
        None | Some("ON_EVENT_DETECTION") => {}
        Some("ONE_TIME") => reports_left = Some(1),
        Some(_) => {
            return Err(Box::new(not_implemented(
                "eventReq.notifMethod: only ON_EVENT_DETECTION and ONE_TIME are served",
            )))
        }
    }
    let monitored_until = match &requirements["monDur"] {
        Value::Null => None,
        end => Some(
            end.as_str()
                .and_then(parse_rfc3339_to_epoch)
                .ok_or_else(|| incorrect("eventReq.monDur is not a date-time"))?,
        ),
    };
    let gpsi = served_ue(&Actor::of(request), Some(&eas_id), &given)
        .ok_or_else(|| Box::new(not_served()))?;
    // What this EES does not do is not in the representation of the resource.
    if let Some(body) = body.as_object_mut() {
        for member in [
            "locQos",
            "requestTestNotification",
            "revocationNotifUri",
            "websockNotifConfig",
        ] {
            body.remove(member);
        }
        if body.contains_key("suppFeat") {
            body.insert("suppFeat".into(), json!("0"));
        }
    }
    Ok(Subscription {
        body,
        eas_id,
        gpsi: nameable(gpsi)?,
        owner,
        destination,
        reports_left,
        monitored_until,
    })
}

fn with_body(status: u16, body: &Value) -> SbiResponse {
    SbiResponse::with_status(status)
        .with_json_body(body)
        .unwrap_or_else(|_| SbiResponse::with_status(status))
}

/// Ask the NEF for the subscription `id`, and drop what was asked for it before. Of two at the
/// same time the later one is kept, whichever the NEF answers first: it has the accuracy that
/// the EAS asked for last.
async fn watch_for(service: &Arc<Service>, id: &str) -> Result<(), NefFailure> {
    let now = now_epoch();
    let watch = {
        let mut held = state();
        held.numbers += 1;
        let number = held.numbers;
        let Some(subscription) = held.subscriptions.get(id) else {
            return Ok(());
        };
        let accuracy = subscription.accuracy().map(str::to_string);
        let before = held.watches.values().filter(|w| w.is_for(id));
        Watch {
            of: For::Subscription(id.to_string()),
            number,
            gpsi: subscription.gpsi.clone(),
            // Another accuracy gives another description of the same place.
            last: before
                .max_by_key(|w| w.number)
                .filter(|w| w.accuracy == accuracy)
                .and_then(|w| w.last.clone()),
            accuracy,
            at_nef: None,
            current: false,
            renew_at: now + RENEW_AFTER,
            ends_at: now + NEF_LIFETIME,
        }
    };
    let (number, accuracy) = (watch.number, watch.accuracy.clone());
    let asked = service.watch(watch).await;
    let mut held = state();
    if let Err(NefFailure::Refused | NefFailure::UnknownUe) = asked {
        for watch in held.watches.values_mut().filter(|w| w.is_for(id)) {
            watch.current = false;
        }
    }
    let Some(token) = asked? else {
        return Ok(());
    };
    let dropped = if held.subscriptions.contains_key(id) {
        // What the NEF still stands for goes on to be the location.
        let current = held
            .watches
            .values()
            .any(|w| w.is_for(id) && w.number < number && w.accuracy == accuracy && w.current);
        if let Some(watch) = held.watches.get_mut(&token) {
            watch.current |= current;
        }
        held.drop_watches(id, number)
    } else {
        held.remove(id)
    };
    drop(held);
    service.unwatch_later(dropped);
    Ok(())
}

/// `POST /eees-uelocation/v1/subscriptions` (§5.3.2.3).
pub async fn subscribe(request: &SbiRequest) -> SbiResponse {
    let owner = match owner_binding::owner_for_new_resource(request, "UE location Subscribe") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let Some(service) = service() else {
        return unavailable();
    };
    let read = parse_json_body(request).and_then(|body| read_subscription(request, body, owner));
    let subscription = match read {
        Ok(subscription) => subscription,
        Err(refused) => return *refused,
    };
    let body = subscription.body.clone();
    let id = owner_binding::unguessable_id();
    {
        let mut held = state();
        if held.subscriptions.len() >= MAX_SUBSCRIPTIONS {
            return send_error(
                507,
                "Insufficient Storage",
                "Too many UE location subscriptions",
                Some(cause::INSUFFICIENT_RESOURCES),
            );
        }
        held.subscriptions.insert(id.clone(), subscription);
    }
    // Finished also when the EAS goes away: nothing is left at the NEF that nobody knows.
    let made = {
        let id = id.clone();
        tokio::spawn(async move {
            let made = watch_for(&service, &id).await;
            if made.is_err() {
                let dropped = state().remove(&id);
                service.unwatch_later(dropped);
            }
            made
        })
    };
    match made.await.unwrap_or(Err(NefFailure::Unavailable)) {
        Ok(()) => {
            log::info!("UE location subscription created: {id}");
            with_body(201, &body).with_header("Location", format!("{SUBSCRIPTIONS}/{id}"))
        }
        Err(e) => e.response(),
    }
}

/// `/eees-uelocation/v1/subscriptions/{subscriptionId}` (§5.3.2.5, §5.3.2.6).
pub async fn subscription(method: &str, id: &str, request: &SbiRequest) -> SbiResponse {
    let live = state().subscriptions.get(id).cloned();
    let Some(live) = live.filter(|s| !s.is_over(now_epoch())) else {
        return send_not_found(
            &format!("UE location subscription {id} not found"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        );
    };
    let owner = live.owner.as_deref();
    if let Some(refused) = owner_binding::refuse_non_owner(owner, request, "UE location") {
        return refused;
    }
    let Some(service) = service() else {
        return unavailable();
    };
    match method {
        "GET" => with_body(200, &live.body),
        "DELETE" => {
            let dropped = state().remove(id);
            service.unwatch_later(dropped);
            SbiResponse::with_status(204)
        }
        "PUT" | "PATCH" => replace(&service, id, live, method == "PATCH", request)
            .await
            .unwrap_or_else(|refused| *refused),
        _ => {
            nextgcore_sbi::server::send_method_not_allowed(method, "subscriptions/{subscriptionId}")
        }
    }
}

async fn replace(
    service: &Arc<Service>,
    id: &str,
    live: Subscription,
    patch: bool,
    request: &SbiRequest,
) -> Result<SbiResponse, Box<SbiResponse>> {
    let given = parse_json_body(request)?;
    let body = if patch {
        // The members of LocationSubscriptionPatch (Table 8.2.5.2.3-1).
        let members = ["eventReq", "expTime", "notificationDestination", "locGran"];
        let mut changes = json!({});
        for member in members {
            if let Some(value) = given.get(member) {
                changes[member] = value.clone();
            }
        }
        let mut body = live.body.clone();
        crate::types::apply_merge_patch(&mut body, &changes);
        body
    } else {
        given
    };
    let limits_kept = body["eventReq"] == live.body["eventReq"];
    let mut new = read_subscription(request, body, live.owner.clone())?;
    if new.eas_id != live.eas_id || new.gpsi != live.gpsi {
        return Err(Box::new(send_forbidden(
            "easId and the UE of a subscription cannot be changed",
            Some(cause::MODIFICATION_NOT_ALLOWED),
        )));
    }
    let ask_again = new.accuracy() != live.accuracy();
    let body = new.body.clone();
    {
        let mut held = state();
        let Some(stored) = held.subscriptions.get_mut(id) else {
            return Err(Box::new(send_not_found(
                "The UE location subscription has ended",
                Some(cause::SUBSCRIPTION_NOT_FOUND),
            )));
        };
        if limits_kept {
            new.reports_left = stored.reports_left;
        }
        *stored = new;
    }
    if ask_again {
        if let Err(e) = watch_for(service, id).await {
            if let Some(stored) = state().subscriptions.get_mut(id) {
                *stored = live;
            }
            return Err(Box::new(e.response()));
        }
    }
    Ok(with_body(200, &body))
}

/// Remove what has ended or is not the EAS's any more, and renew the rest at the NEF.
pub async fn sweep() {
    let Some(service) = service() else {
        return;
    };
    let now = now_epoch();
    let all: Vec<(String, Subscription)> = {
        let held = state();
        let all = held.subscriptions.iter();
        all.map(|(id, s)| (id.clone(), s.clone())).collect()
    };
    let mut dropped = Vec::new();
    for (id, subscription) in all {
        if subscription.is_over(now) || !subscription.is_served() {
            log::info!("UE location subscription ended: {id}");
            dropped.extend(state().remove(&id));
        }
    }
    service.unwatch(dropped).await;
    let due: Vec<((), String)> = {
        let mut held = state();
        held.watches
            .retain(|_, w| matches!(w.of, For::Subscription(_)) || w.ends_at > now);
        // One without a request that is good for longer: due for renewal, or lost.
        let watches = held.watches.values().filter(|w| w.renew_at > now);
        let good: HashSet<&String> = watches
            .filter_map(|w| match &w.of {
                For::Subscription(id) => Some(id),
                For::Fetch(_) => None,
            })
            .collect();
        let ids = held.subscriptions.keys();
        ids.filter(|id| !good.contains(id))
            .map(|id| ((), id.clone()))
            .collect()
    };
    let renew = move |(), id: String, ()| {
        let service = service.clone();
        async move {
            let Err(e) = watch_for(&service, &id).await else {
                return (Verdict::Answered, ());
            };
            log::warn!("UE location subscription {id} is not renewed at the NEF: {e:?}");
            match e {
                NefFailure::Unreachable => (Verdict::PeerDown, ()),
                _ => (Verdict::Answered, ()),
            }
        }
    };
    sweep::sweep(LIMITS, due, || (), renew).await;
}

/// Give the NEF its subscriptions back at shutdown.
pub async fn release(timeout: Duration) {
    let Some(service) = service() else {
        return;
    };
    let held = std::mem::take(&mut *state());
    let paths = held.watches.into_values().filter_map(|w| w.at_nef);
    let _ = tokio::time::timeout(timeout, service.unwatch(paths.collect())).await;
}

/// Tests: nothing served and nothing held.
#[cfg(test)]
pub(crate) fn clear_for_test() {
    set_config(None);
    *SERVICE.write().unwrap_or_else(|e| e.into_inner()) = None;
    *state() = State::default();
}

/// Tests: every request at the NEF is due for renewal, or is lost.
#[cfg(test)]
pub(crate) fn age_for_test(lost: bool) {
    let mut held = state();
    held.watches.values_mut().for_each(|w| w.renew_at = 0);
    held.watches.retain(|_, _| !lost);
}

/// Tests: the notifications in [`locate`].
#[cfg(test)]
pub(crate) fn waiting_for_test() -> usize {
    let held = state();
    let users = held.located.values().map(|l| Arc::strong_count(l) - 1);
    users.sum()
}

/// Tests: every location for notifications is too old.
#[cfg(test)]
pub(crate) fn forget_located_for_test() {
    state().located.clear();
}

/// Tests: no lookup is free.
#[cfg(test)]
pub(crate) async fn take_lookups_for_test() -> tokio::sync::SemaphorePermit<'static> {
    LOOKUPS.acquire_many(MAX_LOOKUPS as u32).await.unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_location_is_used_for_thirty_seconds_3709() {
        let located = |location, at| Located { location, at };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async {
            let known = located(Some(json!({})), Instant::now());
            let failed = located(None, Instant::now());
            assert!(known.is_fresh() && !failed.is_fresh());
            tokio::time::advance(Duration::from_secs(29)).await;
            assert!(known.is_fresh());
            tokio::time::advance(Duration::from_secs(1)).await;
            assert!(!known.is_fresh());
        });
    }
}
