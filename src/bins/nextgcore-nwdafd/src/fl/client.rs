//! The FL client's producer side: `Nnwdaf_MLModelTraining` (TS 29.520 §4.6,
//! §5.5) as served by an "NWDAF containing MTLF as FL client" (TS 23.288
//! §6.2C.2.2 steps 2-5).
//!
//! An FL server subscribes here with the global model (`mLModelInfos[].mlFile`),
//! this NWDAF trains it on its local data and notifies the server with the
//! local model and its sample count. Each later round is a PUT or PATCH with
//! the aggregated model and the next `roundInd`; the run ends with a DELETE or
//! `POST …/unsubscribe-info`.
//!
//! - **Local data** come from a [`Trainer`]. This build installs none: an
//!   `hfl` build without the demo's data source has no training data, so a
//!   Subscribe is answered 500 `UNAVAILABLE_ML_MODEL_TRAINING_FOR_ALLEVENTS`
//!   (TS 29.520 §4.6.2.2.2, `29520-k00.txt:7343-7346`) with the reason in
//!   `detail`, and the NF profile does not advertise the service
//!   ([`crate::fl::live_advert`], issue #109). Training on an NWDAF's live
//!   series is a product capability, left to a release decision.
//! - **`mlFile`** is out of 3GPP scope. Here it is JSON
//!   `{"weights":[…],"num_samples":n}` ([`MlFile`]): the sample count travels
//!   in it because Stage 3 has no field for it (non-normative).
//! - **Ownership:** a subscription is bound at create to the verified caller
//!   ([`owner_binding`], #1865): an unknown id is 404, then any other caller
//!   is 403 and nothing changes.
//! - **Bounds:** at most [`MAX_TRAINING_SUBSCRIPTIONS`] subscriptions (then 403
//!   `OVERLOAD`, Table 5.5.7.3-1), one round in flight per subscription (a new
//!   round before it finishes is 403 `ML_TRAINING_NOT_COMPLETE`), an `mlFile` of
//!   at most [`MAX_ML_FILE_BYTES`], `maxResTime` clamped to
//!   1..=[`MAX_RES_TIME_S`], a Notify time-boxed to [`NOTIFY_BUDGET`] and tried
//!   at most [`NOTIFY_TRIES`] times.
//! - **The `notifUri` is never logged** in any form, nor any transport error
//!   text that might quote it: the server puts a callback token in it. The
//!   subscription's `Debug` is written by hand for the same reason.
//!
//! Everything here is in memory: a restart drops every subscription, and the
//! server's next PUT gets 404 (TS 23.288 §6.2C.2.3, it drops the client).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use nextgcore_sbi::callback::{CallbackUri, CallbackUriRefused};
use nextgcore_sbi::owner_binding;
use nextgcore_sbi::server::{send_bad_request, send_error, send_forbidden, send_not_found};
use nextgcore_sbi::{SbiRequest, SbiResponse};
use serde_json::{json, Map, Value};

use super::{Capability, FlConfig, Plan, DEMO_KEY};
use crate::context::AnalyticsId;

/// The most training subscriptions this client holds at once.
pub const MAX_TRAINING_SUBSCRIPTIONS: usize = 8;
/// The largest `mlFile` accepted, in bytes.
pub const MAX_ML_FILE_BYTES: usize = 64 * 1024;
/// The largest `mLTrainRepInfo.maxResTime` honoured, in seconds (the server's
/// own `max_response_time_s` range); a larger one is clamped to it.
pub const MAX_RES_TIME_S: u64 = 300;
/// How long one Notify may take.
pub const NOTIFY_BUDGET: Duration = Duration::from_secs(5);
/// How often a Notify is tried before it is given up.
pub const NOTIFY_TRIES: usize = 3;
/// The pause before the 2nd and the 3rd try.
pub const NOTIFY_BACKOFF: [Duration; 2] = [Duration::from_millis(500), Duration::from_secs(1)];
/// The longest `notifCorreId` / `mlCorreId` accepted.
pub const MAX_CORRE_ID_LEN: usize = 256;
/// The most `mLEventSubscs` items accepted.
pub const MAX_EVENTS: usize = 8;
/// The highest `roundInd` accepted.
pub const MAX_ROUND: u64 = 1_000_000;

/// The Nnwdaf_MLModelTraining features this NWDAF supports (TS 29.520 Table
/// 5.5.8-1), as a TS 29.571 `SupportedFeatures` string: feature 1
/// `UnsubscribeWithInfo` only.
pub const SUPPORTED_FEATURES: &str = "1";

/// TS 29.520 Table 5.5.7.3-1.
pub const UNAVAILABLE_FOR_ALL_EVENTS: &str = "UNAVAILABLE_ML_MODEL_TRAINING_FOR_ALLEVENTS";
/// TS 29.520 Table 5.5.7.3-1.
pub const REQS_NOT_MET: &str = "ML_MODEL_TRAINING_REQS_NOT_MET";
/// TS 29.520 Table 5.5.7.3-1.
pub const TRAINING_NOT_COMPLETE: &str = "ML_TRAINING_NOT_COMPLETE";
/// TS 29.520 Table 5.5.7.3-1.
pub const OVERLOAD: &str = "OVERLOAD";
/// TS 29.520 `FailureCodeTrain`, for an event not trained here.
pub const UNAVAILABLE_ML_MODEL_TRAIN: &str = "UNAVAILABLE_ML_MODEL_TRAIN";

/// What a Subscribe gets when no [`Trainer`] is installed.
pub const NO_TRAINER_DETAIL: &str = "no local training data source (nwdaf.fl client with no \
     trainer; it needs nwdaf.hfl_data and a build with feature demo-d445e-nwdaf-hfl)";

/// One event's local training result.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalUpdate {
    pub weights: Vec<f64>,
    pub num_samples: u64,
    pub loss: f64,
}

/// The local data and the training step of an FL client (TS 23.288 §6.2C.2.2
/// step 3). Blocking: it runs on the blocking pool.
pub trait Trainer: Send + Sync {
    /// The number of weights of `event`'s model.
    fn dimension(&self, event: AnalyticsId) -> usize;
    /// How long one round of `event` is expected to take.
    fn estimate(&self, event: AnalyticsId) -> Duration;
    /// Train `global` for `round` on the local data.
    fn train(&self, event: AnalyticsId, global: &[f64], round: u32) -> Result<LocalUpdate, String>;
    /// Whether a late `round` is left unannounced: no Delay Event is sent (a
    /// fault a demo injects). Never by default.
    fn silent(&self, _round: u32) -> bool {
        false
    }
    /// The server ended the training (`FL_FINISHED`) and gave the final model.
    fn finished(&self, _event: AnalyticsId, _weights: &[f64]) {}
}

/// An `mlFile` (non-normative): `{"weights":[…],"num_samples":n}`.
#[derive(Debug, Clone, PartialEq)]
pub struct MlFile {
    pub weights: Vec<f64>,
    pub num_samples: u64,
}

impl MlFile {
    /// Parse `text` as an `mlFile` of `dimension` finite weights.
    /// `num_samples` is optional on input (a global model has none).
    pub fn parse(text: &str, dimension: usize) -> Result<MlFile, String> {
        if text.len() > MAX_ML_FILE_BYTES {
            return Err(format!(
                "mlFile is {} bytes, more than {MAX_ML_FILE_BYTES}",
                text.len()
            ));
        }
        let v: Value =
            serde_json::from_str(text).map_err(|e| format!("mlFile is not JSON: {e}"))?;
        let weights = v
            .get("weights")
            .and_then(Value::as_array)
            .ok_or("mlFile has no weights array")?;
        if weights.len() != dimension {
            return Err(format!(
                "mlFile has {} weights, this model has {dimension}",
                weights.len()
            ));
        }
        let weights = weights
            .iter()
            .map(|w| w.as_f64().filter(|w| w.is_finite()))
            .collect::<Option<Vec<f64>>>()
            .ok_or("mlFile weights must be finite numbers")?;
        let num_samples = match v.get("num_samples") {
            None => 0,
            Some(n) => n.as_u64().ok_or("mlFile num_samples must be an integer")?,
        };
        Ok(MlFile {
            weights,
            num_samples,
        })
    }

    /// The `mlFile` string.
    pub fn render(&self) -> String {
        json!({ "weights": self.weights, "num_samples": self.num_samples }).to_string()
    }
}

/// One training subscription. `Debug` prints neither the `notifUri` nor the
/// representation that holds it, nor the weights.
struct TrainingSub {
    owner: Option<String>,
    notif_uri: String,
    notif_corre_id: String,
    ml_corre_id: Option<String>,
    events: Vec<AnalyticsId>,
    globals: Vec<Vec<f64>>,
    round: u32,
    response_time: Duration,
    generation: u64,
    in_flight: Option<tokio::task::AbortHandle>,
    repr: Value,
}

impl fmt::Debug for TrainingSub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrainingSub")
            .field("owner", &self.owner)
            .field("events", &self.events)
            .field("round", &self.round)
            .field("response_time", &self.response_time)
            .field("generation", &self.generation)
            .field("in_flight", &self.in_flight.is_some())
            .finish_non_exhaustive()
    }
}

/// The FL client: its config, its trainer and its subscriptions.
pub struct Client {
    cfg: FlConfig,
    trainer: Option<Arc<dyn Trainer>>,
    cap: usize,
    notify_budget: Duration,
    subs: Mutex<BTreeMap<String, TrainingSub>>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("capability", &self.cfg.capability)
            .field("trainer", &self.trainer.is_some())
            .field("cap", &self.cap)
            .field("subscriptions", &*lock(&self.subs))
            .finish()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Client {
    /// A client for `cfg` with `trainer` (none: every Subscribe is refused).
    pub fn new(cfg: FlConfig, trainer: Option<Arc<dyn Trainer>>) -> Arc<Client> {
        Arc::new(Client {
            cfg,
            trainer,
            cap: MAX_TRAINING_SUBSCRIPTIONS,
            notify_budget: NOTIFY_BUDGET,
            subs: Mutex::new(BTreeMap::new()),
        })
    }

    /// The same, with another cap and Notify time box (tests).
    #[cfg(test)]
    pub fn with_limits(
        cfg: FlConfig,
        trainer: Option<Arc<dyn Trainer>>,
        cap: usize,
        notify_budget: Duration,
    ) -> Arc<Client> {
        Arc::new(Client {
            cfg,
            trainer,
            cap,
            notify_budget,
            subs: Mutex::new(BTreeMap::new()),
        })
    }

    /// Whether a [`Trainer`] is installed.
    pub fn has_trainer(&self) -> bool {
        self.trainer.is_some()
    }

    /// The number of live subscriptions.
    #[cfg(test)]
    pub fn subscriptions(&self) -> usize {
        lock(&self.subs).len()
    }

    /// The round of subscription `id`, and whether its training is in flight.
    #[cfg(test)]
    pub fn round_of(&self, id: &str) -> Option<(u32, bool)> {
        lock(&self.subs)
            .get(id)
            .map(|s| (s.round, s.in_flight.is_some()))
    }
}

/// The client a start-up `plan` runs: one only for a configured FL client.
/// None for no plan, an ignored block, or a server ([`super::server`]).
pub fn client_for(plan: &Plan, trainer: Option<Arc<dyn Trainer>>) -> Option<Arc<Client>> {
    match plan {
        Plan::Configured(cfg) if cfg.capability == Capability::Client => {
            Some(Client::new(cfg.clone(), trainer))
        }
        _ => None,
    }
}

static CLIENT: OnceLock<Arc<Client>> = OnceLock::new();

/// Install the client `plan` runs (start-up) with `trainer`, and log whether it
/// is served.
pub fn start(plan: &Plan, trainer: Option<Arc<dyn Trainer>>) {
    let Some(c) = client_for(plan, trainer) else {
        return;
    };
    if !c.has_trainer() {
        nextgcore_demo::demo_log!(
            warn,
            DEMO_KEY,
            "fl client not advertised: {NO_TRAINER_DETAIL}; a Subscribe gets 500 {UNAVAILABLE_FOR_ALL_EVENTS}"
        );
    }
    let _ = CLIENT.set(c);
}

/// The installed client, if this NWDAF is a configured FL client.
pub fn client() -> Option<&'static Arc<Client>> {
    CLIENT.get()
}

/// Whether the installed client can train (what the NF profile may advertise).
pub fn trainer_installed() -> bool {
    client().is_some_and(|c| c.has_trainer())
}

// ── Log lines (functions, so a test can read them) ──

/// The INFO line of a created subscription.
pub fn subscribed_line(id: &str, events: &[AnalyticsId], round: u32, max_res: Duration) -> String {
    let events: Vec<&str> = events.iter().map(|e| e.as_str()).collect();
    format!(
        "hfl training subscribed sub={id} event={} round={round} max_res_s={}",
        events.join(","),
        max_res.as_secs()
    )
}

/// The line of a refused request.
pub fn refused_line(op: &str, reason: &str) -> String {
    format!("hfl training refused: {op}: {reason}")
}

/// The WARN line of a Notify given up.
pub fn notify_failed_line(id: &str, round: u32, what: &str, outcome: &str) -> String {
    format!("hfl notify failed sub={id} round={round} kind={what} outcome={outcome}")
}

/// The INFO line of a finished local round.
pub fn trained_line(id: &str, round: u32, samples: u64, loss: f64) -> String {
    format!("hfl local trained sub={id} round={round} samples={samples} loss={loss}")
}

/// The INFO line of a Delay Event sent.
pub fn delay_line(id: &str, round: u32, cause: &str, exp: Option<Duration>) -> String {
    match exp {
        Some(e) => format!(
            "hfl delay sub={id} round={round} cause={cause} exp_s={}",
            secs_ceil(e)
        ),
        None => format!("hfl delay sub={id} round={round} cause={cause}"),
    }
}

/// The INFO line of an ended subscription.
pub fn ended_line(id: &str, cause: &str) -> String {
    format!("hfl training ended sub={id} cause={cause}")
}

fn secs_ceil(d: Duration) -> u64 {
    d.as_secs() + u64::from(d.subsec_nanos() > 0)
}

// ── Routing ──

/// Route `/nnwdaf-mlmodeltraining/v1/<rest>` to `client` (TS 29.520 §5.5.3).
/// `required` is the owner rule of the SBI profile (`true` = production: an
/// anonymous create is refused, see [`owner_binding`]).
pub fn route_with(
    client: Option<&Arc<Client>>,
    method: &str,
    rest: &[&str],
    request: &SbiRequest,
    required: bool,
) -> SbiResponse {
    let Some(c) = client else {
        return send_not_found("Nnwdaf_MLModelTraining is not served", None);
    };
    let not_allowed = |allowed: &[&str]| {
        nextgcore_sbi::server::send_method_not_allowed_with_allow(method, &rest.join("/"), allowed)
    };
    match rest {
        ["subscriptions"] => match method {
            "POST" => create(c, request, required),
            _ => not_allowed(&["POST"]),
        },
        ["subscriptions", id] => match method {
            "PUT" => update(c, id, request, required, true),
            "PATCH" => update(c, id, request, required, false),
            "DELETE" => end(c, id, request, required, false),
            _ => not_allowed(&["PUT", "PATCH", "DELETE"]),
        },
        ["subscriptions", id, "unsubscribe-info"] => match method {
            "POST" => end(c, id, request, required, true),
            _ => not_allowed(&["POST"]),
        },
        _ => send_not_found("no such Nnwdaf_MLModelTraining resource", None),
    }
}

/// A refusal to answer with, boxed (`clippy::result_large_err`).
type Refusal = Box<SbiResponse>;

fn mandatory_missing(attr: &str) -> Refusal {
    invalid_param(
        attr,
        &format!("{attr} is mandatory"),
        "MANDATORY_IE_MISSING",
    )
}

fn mandatory_incorrect(attr: &str, why: &str) -> Refusal {
    invalid_param(attr, why, "MANDATORY_IE_INCORRECT")
}

fn invalid_param(attr: &str, why: &str, cause: &str) -> Refusal {
    let mut problem = nextgcore_sbi::message::ProblemDetails::with_status(400)
        .with_title("Bad Request")
        .with_detail(why)
        .with_cause(cause);
    problem.invalid_params = Some(vec![nextgcore_sbi::message::InvalidParam {
        param: attr.to_string(),
        reason: Some(why.to_string()),
    }]);
    Box::new(SbiResponse::with_status(400).with_problem(&problem))
}

fn json_body(request: &SbiRequest) -> Result<Value, Refusal> {
    let text = request.http.content.as_deref().unwrap_or("");
    serde_json::from_str::<Value>(text)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| {
            Box::new(send_bad_request(
                "the body is not a JSON object",
                Some("INVALID_MSG_FORMAT"),
            ))
        })
}

fn ok_json(status: u16, body: &Value) -> SbiResponse {
    SbiResponse::with_status(status)
        .with_json_body(body)
        .unwrap_or_else(|_| SbiResponse::with_status(status))
}

/// `notifUri`: an absolute http(s) URI with a host, of visible ASCII only (an
/// unparseable one would fail in the HTTP client with an error quoting it).
/// The value is never echoed.
fn notif_uri(v: Option<&Value>) -> Result<String, Refusal> {
    let s = v.ok_or_else(|| mandatory_missing("notifUri"))?;
    let s = s.as_str().unwrap_or_default();
    match CallbackUri::new(s) {
        Ok(_) if s.bytes().all(|b| b.is_ascii_graphic()) => Ok(s.to_string()),
        Err(CallbackUriRefused::NotHttps) => Err(mandatory_incorrect(
            "notifUri",
            "notifUri is not an https URI",
        )),
        _ => Err(mandatory_incorrect(
            "notifUri",
            "notifUri is not an absolute http(s) URI",
        )),
    }
}

fn corre_id(v: Option<&Value>, attr: &str) -> Result<Option<String>, Refusal> {
    match v {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= MAX_CORRE_ID_LEN)
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| {
                mandatory_incorrect(
                    attr,
                    &format!("{attr} must be a string of 1..={MAX_CORRE_ID_LEN} characters"),
                )
            }),
    }
}

fn round_ind(v: Option<&Value>) -> Result<Option<u32>, Refusal> {
    match v {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .filter(|r| (1..=MAX_ROUND).contains(r))
            .map(|r| Some(r as u32))
            .ok_or_else(|| {
                mandatory_incorrect("roundInd", &format!("roundInd must be 1..={MAX_ROUND}"))
            }),
    }
}

/// `mLTrainRepInfo.maxResTime`, clamped to 1..=[`MAX_RES_TIME_S`].
fn max_res(v: Option<&Value>) -> Result<Option<Duration>, Refusal> {
    let Some(info) = v else {
        return Ok(None);
    };
    match info.get("maxResTime") {
        None => Ok(None),
        Some(t) => t
            .as_u64()
            .map(|s| Some(Duration::from_secs(s.clamp(1, MAX_RES_TIME_S))))
            .ok_or_else(|| {
                mandatory_incorrect(
                    "mLTrainRepInfo.maxResTime",
                    "maxResTime must be a DurationSec",
                )
            }),
    }
}

fn flag(v: Option<&Value>, attr: &str) -> Result<bool, Refusal> {
    match v {
        None => Ok(false),
        Some(b) => b
            .as_bool()
            .ok_or_else(|| mandatory_incorrect(attr, &format!("{attr} must be a boolean"))),
    }
}

/// The TS 29.500 §6.6.2 negotiation against [`SUPPORTED_FEATURES`].
fn negotiate(v: Option<&Value>) -> Result<Option<String>, Refusal> {
    let Some(v) = v else {
        return Ok(None);
    };
    let bad = || mandatory_incorrect("suppFeats", "suppFeats is not a SupportedFeatures string");
    let s = v.as_str().ok_or_else(bad)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let ours = u32::from_str_radix(SUPPORTED_FEATURES, 16).unwrap_or(0);
    let theirs = s.chars().last().and_then(|c| c.to_digit(16)).unwrap_or(0);
    Ok(Some(format!("{:x}", ours & theirs)))
}

/// The events of `mLEventSubscs`: those this client trains, and the others.
fn events(v: Option<&Value>, cfg: &FlConfig) -> Result<(Vec<AnalyticsId>, Vec<String>), Refusal> {
    let list = v.ok_or_else(|| mandatory_missing("mLEventSubscs"))?;
    let list = list
        .as_array()
        .filter(|l| (1..=MAX_EVENTS).contains(&l.len()))
        .ok_or_else(|| {
            mandatory_incorrect(
                "mLEventSubscs",
                &format!("mLEventSubscs must be an array of 1..={MAX_EVENTS} items"),
            )
        })?;
    let mut accepted = Vec::new();
    let mut failed = Vec::new();
    for (i, item) in list.iter().enumerate() {
        let at = |attr: &str| format!("mLEventSubscs[{i}].{attr}");
        let event = item
            .get("mLEvent")
            .ok_or_else(|| mandatory_missing(&at("mLEvent")))?
            .as_str()
            .ok_or_else(|| mandatory_incorrect(&at("mLEvent"), "mLEvent must be a string"))?;
        // `modelInterInfo` is a string (TS 29.520 Table 5.4.6.2.3-1), its value
        // vendor-specific and not checked here.
        for (attr, is_type, what) in [
            (
                "mLEventFilter",
                Value::is_object as fn(&Value) -> bool,
                "an object",
            ),
            ("modelInterInfo", Value::is_string, "a string"),
        ] {
            let v = item.get(attr).ok_or_else(|| mandatory_missing(&at(attr)))?;
            if !is_type(v) {
                return Err(mandatory_incorrect(
                    &at(attr),
                    &format!("{attr} must be {what}"),
                ));
            }
        }
        match AnalyticsId::from_str(event).filter(|id| cfg.analytics_ids.contains(id)) {
            Some(id) if !accepted.contains(&id) => accepted.push(id),
            Some(_) => {}
            None if !failed.iter().any(|f| f == event) => failed.push(event.to_string()),
            None => {}
        }
    }
    Ok((accepted, failed))
}

/// The global model of each of `events` in `mLModelInfos` (`None`: absent).
fn models(
    v: Option<&Value>,
    events: &[AnalyticsId],
    trainer: &dyn Trainer,
) -> Result<Option<Vec<Vec<f64>>>, Refusal> {
    let Some(list) = v else {
        return Ok(None);
    };
    let list = list.as_array().filter(|l| !l.is_empty()).ok_or_else(|| {
        mandatory_incorrect("mLModelInfos", "mLModelInfos must be a non-empty array")
    })?;
    let mut out = Vec::new();
    for event in events {
        let item = list
            .iter()
            .find(|m| m.get("event").and_then(Value::as_str) == Some(event.as_str()));
        let dim = trainer.dimension(*event);
        let weights = match item {
            None => vec![0.0; dim],
            Some(item) => match item.get("mlFile") {
                Some(f) => {
                    let text = f.as_str().ok_or_else(|| {
                        mandatory_incorrect("mLModelInfos.mlFile", "mlFile must be a string")
                    })?;
                    MlFile::parse(text, dim)
                        .map_err(|why| mandatory_incorrect("mLModelInfos.mlFile", &why))?
                        .weights
                }
                None => {
                    return Err(Box::new(send_error(
                        403,
                        "Forbidden",
                        &format!(
                            "the {} model is given only by address; this NWDAF trains an \
                             inline mlFile",
                            event.as_str()
                        ),
                        Some(REQS_NOT_MET),
                    )))
                }
            },
        };
        out.push(weights);
    }
    Ok(Some(out))
}

fn fail_event_reports(failed: &[String]) -> Value {
    Value::Array(
        failed
            .iter()
            .map(|e| json!({ "mLTrainEvent": e, "failureCodeTrain": UNAVAILABLE_ML_MODEL_TRAIN }))
            .collect(),
    )
}

/// A Subscribe's attributes, checked (all but the models).
struct Create {
    notif_uri: String,
    notif_corre_id: String,
    ml_corre_id: Option<String>,
    accepted: Vec<AnalyticsId>,
    failed: Vec<String>,
    round: Option<u32>,
    max_res: Option<Duration>,
    pre: bool,
    skip: bool,
    feats: Option<String>,
}

fn parse_create(body: &Value, cfg: &FlConfig) -> Result<Create, Refusal> {
    let notif_uri = notif_uri(body.get("notifUri"))?;
    let notif_corre_id = corre_id(body.get("notifCorreId"), "notifCorreId")?
        .ok_or_else(|| mandatory_missing("notifCorreId"))?;
    let ml_corre_id = corre_id(body.get("mlCorreId"), "mlCorreId")?;
    let (accepted, failed) = events(body.get("mLEventSubscs"), cfg)?;
    Ok(Create {
        notif_uri,
        notif_corre_id,
        ml_corre_id,
        accepted,
        failed,
        round: round_ind(body.get("roundInd"))?,
        max_res: max_res(body.get("mLTrainRepInfo"))?,
        pre: flag(body.get("mLPreFlag"), "mLPreFlag")?,
        skip: flag(body.get("skipFlInd"), "skipFlInd")?,
        feats: negotiate(body.get("suppFeats"))?,
    })
}

/// A PUT's or PATCH's attributes, checked against the subscription's events.
struct Update {
    notif: Option<String>,
    models: Option<Vec<Vec<f64>>>,
    round: Option<u32>,
    max_res: Option<Duration>,
    skip: bool,
}

fn parse_update(
    body: &Value,
    put: bool,
    cfg: &FlConfig,
    events_now: &[AnalyticsId],
    trainer: &dyn Trainer,
) -> Result<Update, Refusal> {
    let notif = match (put, body.get("notifUri")) {
        (false, None) => None,
        (_, v) => Some(notif_uri(v)?),
    };
    if put {
        corre_id(body.get("notifCorreId"), "notifCorreId")?
            .ok_or_else(|| mandatory_missing("notifCorreId"))?;
        let (accepted, _) = events(body.get("mLEventSubscs"), cfg)?;
        if accepted != events_now {
            return Err(mandatory_incorrect(
                "mLEventSubscs",
                "the trained events of a subscription cannot change",
            ));
        }
    }
    Ok(Update {
        notif,
        models: models(body.get("mLModelInfos"), events_now, trainer)?,
        round: round_ind(body.get("roundInd"))?,
        max_res: max_res(body.get("mLTrainRepInfo"))?,
        skip: flag(body.get("skipFlInd"), "skipFlInd")?,
    })
}

/// `POST /subscriptions` (TS 29.520 §4.6.2.2.2).
fn create(c: &Arc<Client>, request: &SbiRequest, required: bool) -> SbiResponse {
    const OP: &str = "MLModelTraining Subscribe";
    let owner = match owner_binding::owner_for_new_resource_with(request, OP, required) {
        Ok(owner) => owner,
        Err(refused) => {
            log::warn!("{}", refused_line(OP, "no verified identity"));
            return *refused;
        }
    };
    let body = match json_body(request) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let Create {
        notif_uri,
        notif_corre_id,
        ml_corre_id,
        accepted,
        failed,
        round,
        max_res,
        pre,
        skip,
        feats,
    } = match parse_create(&body, &c.cfg) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if accepted.is_empty() {
        return send_error(
            500,
            "Internal Server Error",
            "this NWDAF trains none of the subscribed events",
            Some(UNAVAILABLE_FOR_ALL_EVENTS),
        );
    }
    let Some(trainer) = c.trainer.clone() else {
        log::warn!("{}", refused_line(OP, NO_TRAINER_DETAIL));
        return send_error(
            500,
            "Internal Server Error",
            NO_TRAINER_DETAIL,
            Some(UNAVAILABLE_FOR_ALL_EVENTS),
        );
    };
    let globals = match models(body.get("mLModelInfos"), &accepted, trainer.as_ref()) {
        Ok(Some(g)) => g,
        Ok(None) => accepted
            .iter()
            .map(|e| vec![0.0; trainer.dimension(*e)])
            .collect(),
        Err(r) => return *r,
    };
    let max_res = max_res.unwrap_or(Duration::from_secs(u64::from(
        c.cfg.max_response_time_s.max(1),
    )));
    let mut repr = body.clone();
    if let Some(f) = &feats {
        repr["suppFeats"] = json!(f);
    }
    if !failed.is_empty() {
        repr["failEventReports"] = fail_event_reports(&failed);
    }
    let round = if pre { 0 } else { round.unwrap_or(1) };
    let id = owner_binding::unguessable_id();
    let mut subs = lock(&c.subs);
    if subs.len() >= c.cap {
        log::warn!("{}", refused_line(OP, "at the subscription cap"));
        return send_forbidden(
            &format!(
                "this NWDAF holds its maximum of {} training subscriptions",
                c.cap
            ),
            Some(OVERLOAD),
        );
    }
    let mut sub = TrainingSub {
        owner,
        notif_uri,
        notif_corre_id,
        ml_corre_id,
        events: accepted,
        globals,
        round,
        response_time: max_res,
        generation: 0,
        in_flight: None,
        repr: repr.clone(),
    };
    nextgcore_demo::demo_log!(
        info,
        DEMO_KEY,
        "{}",
        subscribed_line(&id, &sub.events, sub.round, sub.response_time)
    );
    if !pre && !skip {
        start_round(c, &id, &mut sub);
    }
    subs.insert(id.clone(), sub);
    drop(subs);
    let location = format!("/nnwdaf-mlmodeltraining/v1/subscriptions/{id}");
    ok_json(201, &repr).with_header("Location", location)
}

/// A PUT (`put`) or PATCH on `/subscriptions/{id}` (TS 29.520 §4.6.2.2.3-4).
///
/// - `roundInd` N+1 starts round N+1 from the given global model; while round N
///   is still training it is 403 `ML_TRAINING_NOT_COMPLETE`.
/// - `roundInd` N (or none) may only change `maxResTime` (step 4a), `notifUri`,
///   or skip the round (`skipFlInd`, which stops its training and sends nothing).
/// - Anything else is 400.
fn update(
    c: &Arc<Client>,
    id: &str,
    request: &SbiRequest,
    required: bool,
    put: bool,
) -> SbiResponse {
    let op = if put {
        "MLModelTraining Subscribe (PUT)"
    } else {
        "MLModelTraining Subscribe (PATCH)"
    };
    let mut subs = lock(&c.subs);
    let Some(sub) = subs.get_mut(id) else {
        return send_not_found("no such training subscription", None);
    };
    if let Some(refused) =
        owner_binding::refuse_non_owner_with(sub.owner.as_deref(), request, op, required)
    {
        log::warn!("{}", refused_line(op, "not the owner"));
        return refused;
    }
    let body = match json_body(request) {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let Some(trainer) = c.trainer.clone() else {
        return send_not_found("no such training subscription", None);
    };
    let Update {
        notif,
        models,
        round,
        max_res,
        skip,
    } = match parse_update(&body, put, &c.cfg, &sub.events, trainer.as_ref()) {
        Ok(u) => u,
        Err(r) => return *r,
    };
    let current = sub.round;
    let new_round = round.unwrap_or(current);
    if new_round == current.saturating_add(1) {
        if sub.in_flight.is_some() {
            log::warn!(
                "{}",
                refused_line(op, "the previous round is still training")
            );
            return send_forbidden(
                &format!("round {current} is still training"),
                Some(TRAINING_NOT_COMPLETE),
            );
        }
        sub.round = new_round;
        if let Some(m) = models {
            sub.globals = m;
        }
        if let Some(u) = notif {
            sub.notif_uri = u;
        }
        if let Some(t) = max_res {
            sub.response_time = t;
        }
        nextgcore_demo::demo_log!(
            info,
            DEMO_KEY,
            "hfl training update sub={id} round={new_round}"
        );
        if !skip {
            start_round(c, id, sub);
        }
    } else if new_round == current {
        if models.as_ref().is_some_and(|m| *m != sub.globals) {
            return *mandatory_incorrect(
                "roundInd",
                &format!(
                    "a new global model needs roundInd {}",
                    current.saturating_add(1)
                ),
            );
        }
        if !skip && max_res.is_none() && notif.is_none() {
            return *mandatory_incorrect(
                "roundInd",
                &format!(
                    "roundInd {current} is the current round; it may only change maxResTime, \
                     notifUri or skip the round"
                ),
            );
        }
        if let Some(u) = notif {
            sub.notif_uri = u;
        }
        if let Some(t) = max_res {
            sub.response_time = t;
        }
        if skip {
            if let Some(task) = sub.in_flight.take() {
                task.abort();
            }
            sub.generation += 1;
            nextgcore_demo::demo_log!(
                info,
                DEMO_KEY,
                "hfl training skipped sub={id} round={current}"
            );
        }
    } else {
        return *mandatory_incorrect(
            "roundInd",
            &format!("roundInd {new_round} is neither the current round {current} nor the next"),
        );
    }
    if put {
        let mut repr = body;
        for key in ["suppFeats", "failEventReports"] {
            if let Some(v) = sub.repr.get(key) {
                repr[key] = v.clone();
            }
        }
        sub.repr = repr;
    } else {
        merge_patch(&mut sub.repr, &body);
    }
    ok_json(200, &sub.repr)
}

/// RFC 7396 at the top level (the patchable attributes are replaced whole).
fn merge_patch(target: &mut Value, patch: &Value) {
    let (Some(t), Some(p)) = (target.as_object_mut(), patch.as_object()) else {
        return;
    };
    for (k, v) in p {
        if v.is_null() {
            t.remove(k);
        } else {
            t.insert(k.clone(), v.clone());
        }
    }
}

/// DELETE `/subscriptions/{id}` (`with_info` false) or POST
/// `/subscriptions/{id}/unsubscribe-info` (TS 29.520 §4.6.2.3): 204, the round
/// in flight stopped, nothing sent after.
fn end(
    c: &Arc<Client>,
    id: &str,
    request: &SbiRequest,
    required: bool,
    with_info: bool,
) -> SbiResponse {
    let op = if with_info {
        "MLModelTraining Unsubscribe (unsubscribe-info)"
    } else {
        "MLModelTraining Unsubscribe"
    };
    let mut subs = lock(&c.subs);
    let Some(sub) = subs.get(id) else {
        return send_not_found("no such training subscription", None);
    };
    if let Some(refused) =
        owner_binding::refuse_non_owner_with(sub.owner.as_deref(), request, op, required)
    {
        log::warn!("{}", refused_line(op, "not the owner"));
        return refused;
    }
    let mut finals = Vec::new();
    let cause = if with_info {
        let body = match json_body(request) {
            Ok(b) => b,
            Err(r) => return *r,
        };
        if body.get("termCause").and_then(Value::as_str) == Some("FL_FINISHED") {
            finals = final_models(c, &sub.events, &body);
        }
        match body.get("termCause") {
            None => return *mandatory_missing("termCause"),
            Some(v) => match v.as_str().filter(|s| !s.is_empty() && s.len() <= 64) {
                Some(s) => s.to_string(),
                None => return *mandatory_incorrect("termCause", "termCause must be a string"),
            },
        }
    } else {
        "DELETE".to_string()
    };
    if let Some(mut sub) = subs.remove(id) {
        if let Some(task) = sub.in_flight.take() {
            task.abort();
        }
    }
    drop(subs);
    nextgcore_demo::demo_log!(info, DEMO_KEY, "{}", ended_line(id, &cause));
    if let Some(trainer) = c.trainer.clone().filter(|_| !finals.is_empty()) {
        // Off this worker, and a panic in it is not the server's concern.
        tokio::task::spawn_blocking(move || {
            for (event, weights) in &finals {
                trainer.finished(*event, weights);
            }
        });
    }
    SbiResponse::with_status(204)
}

/// The final global models an `unsubscribe-info` carries for the subscription's
/// `events` (TS 29.520 §4.6.2.3.3). They are optional and the training is over,
/// so an unusable one is left out, not refused.
fn final_models(c: &Client, events: &[AnalyticsId], body: &Value) -> Vec<(AnalyticsId, Vec<f64>)> {
    let Some(trainer) = &c.trainer else {
        return Vec::new();
    };
    let infos = body.get("mLModelInfos").and_then(Value::as_array);
    infos
        .into_iter()
        .flatten()
        .filter_map(|info| {
            let name = info.get("event")?.as_str()?;
            let event = *events.iter().find(|e| e.as_str() == name)?;
            let file = info.get("mlFile")?.as_str()?;
            let file = MlFile::parse(file, trainer.dimension(event)).ok()?;
            Some((event, file.weights))
        })
        .take(events.len())
        .collect()
}

// ── A round ──

struct RoundJob {
    id: String,
    generation: u64,
    round: u32,
    events: Vec<AnalyticsId>,
    globals: Vec<Vec<f64>>,
    response_time: Duration,
    notif_corre_id: String,
    ml_corre_id: Option<String>,
}

/// Start the current round of `sub` (under the subscriptions lock).
fn start_round(c: &Arc<Client>, id: &str, sub: &mut TrainingSub) {
    if let Some(task) = sub.in_flight.take() {
        task.abort();
    }
    sub.generation += 1;
    let job = RoundJob {
        id: id.to_string(),
        generation: sub.generation,
        round: sub.round,
        events: sub.events.clone(),
        globals: sub.globals.clone(),
        response_time: sub.response_time,
        notif_corre_id: sub.notif_corre_id.clone(),
        ml_corre_id: sub.ml_corre_id.clone(),
    };
    let task = tokio::spawn(run_round(c.clone(), job));
    sub.in_flight = Some(task.abort_handle());
}

/// The causes of a Delay Event (TS 29.520 `DelayCause`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelayCause {
    NeedMoreTime,
    TrainFailure,
}

impl DelayCause {
    pub fn as_str(self) -> &'static str {
        match self {
            DelayCause::NeedMoreTime => "NEED_MORE_TIME",
            DelayCause::TrainFailure => "ML_MODEL_TRAIN_FAILURE",
        }
    }
}

fn notif_head(job: &RoundJob) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("notifCorreId".into(), json!(job.notif_corre_id));
    if let Some(ml) = &job.ml_corre_id {
        m.insert("mlCorreId".into(), json!(ml));
    }
    m.insert("roundInd".into(), json!(job.round));
    m
}

/// The Delay Event Notification (TS 23.288 §6.2C.2.2 step 4).
fn delay_body(job: &RoundJob, cause: DelayCause, exp: Option<Duration>) -> Value {
    let mut m = notif_head(job);
    let mut d = json!({ "delayEventInd": true, "delayCause": cause.as_str() });
    if let Some(e) = exp {
        d["expCompTime"] = json!(secs_ceil(e));
    }
    m.insert("delayEventNotif".into(), d);
    Value::Object(m)
}

/// The local model Notify (TS 23.288 §6.2C.2.2 step 4): one `MLEventNotif` per
/// event with its `mlFile`, and the sample-weighted mean loss.
fn model_body(job: &RoundJob, updates: &[LocalUpdate]) -> Value {
    let mut m = notif_head(job);
    let infos: Vec<Value> = job
        .events
        .iter()
        .zip(updates)
        .map(|(e, u)| {
            let file = MlFile {
                weights: u.weights.clone(),
                num_samples: u.num_samples,
            };
            json!({ "event": e.as_str(), "mlFile": file.render() })
        })
        .collect();
    m.insert("mLModelInfos".into(), Value::Array(infos));
    m.insert(
        "statusReport".into(),
        json!({ "mlModelLoss": weighted_loss(updates) }),
    );
    Value::Object(m)
}

/// The loss of `updates`, weighted by their sample counts (0 when none has
/// samples).
pub fn weighted_loss(updates: &[LocalUpdate]) -> f64 {
    let n: u64 = updates.iter().map(|u| u.num_samples).sum();
    if n == 0 {
        return 0.0;
    }
    updates
        .iter()
        .map(|u| u.loss * u.num_samples as f64)
        .sum::<f64>()
        / n as f64
}

/// Check what the trainer returned: one finite model of the right dimension
/// per event, a finite loss, and the sample count capped at `sample_cap`.
fn checked(
    updates: Vec<LocalUpdate>,
    events: &[AnalyticsId],
    trainer: &dyn Trainer,
    sample_cap: u64,
) -> Result<Vec<LocalUpdate>, String> {
    if updates.len() != events.len() {
        return Err(format!(
            "the trainer returned {} models for {} events",
            updates.len(),
            events.len()
        ));
    }
    updates
        .into_iter()
        .zip(events)
        .map(|(mut u, e)| {
            if u.weights.len() != trainer.dimension(*e) {
                return Err(format!("the {} model has the wrong dimension", e.as_str()));
            }
            if !u.weights.iter().all(|w| w.is_finite()) || !u.loss.is_finite() {
                return Err(format!("the {} model is not finite", e.as_str()));
            }
            u.num_samples = u.num_samples.min(sample_cap);
            Ok(u)
        })
        .collect()
}

async fn run_round(c: Arc<Client>, job: RoundJob) {
    let Some(trainer) = c.trainer.clone() else {
        return;
    };
    let silent = trainer.silent(job.round);
    let estimate = job
        .events
        .iter()
        .map(|e| trainer.estimate(*e))
        .max()
        .unwrap_or_default();
    let (t, events, globals, round) = (
        trainer.clone(),
        job.events.clone(),
        job.globals.clone(),
        job.round,
    );
    let mut training = tokio::task::spawn_blocking(move || {
        events
            .iter()
            .zip(&globals)
            .map(|(e, g)| t.train(*e, g, round))
            .collect::<Result<Vec<_>, String>>()
    });
    let outcome = if silent {
        (&mut training).await
    } else if estimate > job.response_time {
        c.send_delay(&job, DelayCause::NeedMoreTime, Some(estimate))
            .await;
        (&mut training).await
    } else {
        tokio::select! {
            r = &mut training => r,
            _ = tokio::time::sleep(job.response_time * 3 / 4) => {
                c.send_delay(&job, DelayCause::NeedMoreTime, Some(estimate.max(job.response_time)))
                    .await;
                (&mut training).await
            }
        }
    };
    let result = match outcome {
        Ok(Ok(updates)) => checked(updates, &job.events, trainer.as_ref(), c.cfg.sample_cap),
        Ok(Err(why)) => Err(why),
        Err(e) if e.is_panic() => Err("the trainer panicked".to_string()),
        Err(_) => return,
    };
    // The round is over before its Notify goes out: the server may answer the
    // Notify with the next round's PUT at once.
    if !c.finish(&job) {
        return;
    }
    match result {
        Ok(updates) => {
            let samples: u64 = updates.iter().map(|u| u.num_samples).sum();
            nextgcore_demo::demo_log!(
                info,
                DEMO_KEY,
                "{}",
                trained_line(&job.id, job.round, samples, weighted_loss(&updates))
            );
            let _ = c.send(&job, model_body(&job, &updates), "model").await;
        }
        Err(why) => {
            nextgcore_demo::demo_log!(
                warn,
                DEMO_KEY,
                "hfl local training failed sub={} round={}: {why}",
                job.id,
                job.round
            );
            c.send_delay(&job, DelayCause::TrainFailure, None).await;
        }
    }
}

impl Client {
    /// Mark `job`'s round done; false if the subscription moved on or is gone.
    fn finish(&self, job: &RoundJob) -> bool {
        let mut subs = lock(&self.subs);
        match subs.get_mut(&job.id) {
            Some(s) if s.generation == job.generation => {
                s.in_flight = None;
                true
            }
            _ => false,
        }
    }

    /// Where `job`'s Notify goes, if its subscription is still at `job`'s
    /// generation.
    fn target(&self, job: &RoundJob) -> Option<CallbackUri> {
        let subs = lock(&self.subs);
        let s = subs
            .get(&job.id)
            .filter(|s| s.generation == job.generation)?;
        CallbackUri::new(&s.notif_uri).ok()
    }

    async fn send_delay(&self, job: &RoundJob, cause: DelayCause, exp: Option<Duration>) {
        nextgcore_demo::demo_log!(
            info,
            DEMO_KEY,
            "{}",
            delay_line(&job.id, job.round, cause.as_str(), exp)
        );
        let _ = self.send(job, delay_body(job, cause, exp), "delay").await;
    }

    /// POST `body` to the subscription's `notifUri`: at most [`NOTIFY_TRIES`]
    /// tries, each time-boxed, retried only on no answer or a 5xx. Checked
    /// before each try, so nothing is sent for a removed or moved-on
    /// subscription. `Err` is the outcome logged, which never quotes the URI
    /// or a transport error.
    async fn send(&self, job: &RoundJob, body: Value, what: &str) -> Result<(), String> {
        let mut outcome = String::new();
        for attempt in 0..NOTIFY_TRIES {
            if attempt > 0 {
                tokio::time::sleep(NOTIFY_BACKOFF[attempt - 1]).await;
            }
            let Some(to) = self.target(job) else {
                return Err("the subscription moved on or is gone".to_string());
            };
            let client = crate::notification_dispatcher::callback_client(&to);
            let post = client.notify_json(
                nextgcore_sbi::callback::Callback::NNWDAF_ML_MODEL_TRAINING,
                to.path(),
                &body,
            );
            let budget = self.notify_budget;
            match tokio::time::timeout(budget, post).await {
                Ok(Ok(r)) if (200..300).contains(&r.status) => return Ok(()),
                Ok(Ok(r)) => {
                    outcome = format!("status {}", r.status);
                    // The server no longer holds the subscription (TS 29.500
                    // §6.2.3); its OAuth2 gate answers an unknown callback 401.
                    if r.status == 401
                        || crate::notification_dispatcher::notify_says_subscription_gone(&r)
                    {
                        lock(&self.subs).remove(&job.id);
                        outcome.push_str(", subscription removed");
                    }
                    if r.status < 500 {
                        break;
                    }
                }
                Ok(Err(_)) => outcome = "transport error".to_string(),
                Err(_) => outcome = format!("no answer within {budget:?}"),
            }
        }
        nextgcore_demo::demo_log!(
            warn,
            DEMO_KEY,
            "{}",
            notify_failed_line(&job.id, job.round, what, &outcome)
        );
        Err(outcome)
    }
}

#[cfg(test)]
mod tests;
