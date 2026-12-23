//! The FL server's engine: an "NWDAF containing MTLF as FL server" (TS 23.288
//! §6.2C.2.2). It consumes the clients' `Nnwdaf_MLModelTraining` and answers its
//! own consumers through `Nnwdaf_MLModelProvision`.
//!
//! One run per FL event:
//!
//! 1. A consumer's MLModelProvision Subscribe starts it (step 0). Later
//!    subscriptions join it.
//! 2. The clients are found at the NRF (step 1, §6.2C.2.1) and subscribed to
//!    with the initial model and the maximum response time (step 2).
//! 3. Each round collects the local models (step 4), gives a late client more
//!    time or skips it (step 4a), aggregates what arrived (step 5) and sends
//!    the global model out for the next round (step 7).
//! 4. At the target accuracy or `rounds_max` (NOTE 4) the clients are
//!    unsubscribed, then the model is published and provisioned (step 9).
//!
//! - **The provision hold.** Until a run has published, this NWDAF's own local
//!   model is not sent for an FL event ([`Server::gate`]): a consumer would take
//!   it for the FL result. After a run without a result nothing is sent either.
//! - **Who may report.** Every client has its own callback token and
//!   `notifCorreId`. A Notify counts for the client whose token it came on,
//!   never for one the body names.
//! - **The model** comes from a [`GlobalModel`]. This build installs none, so
//!   the server is neither run nor advertised ([`start`], issue #109).
//! - **No token, `notifUri` or transport error text is logged**, and `Debug` is
//!   written by hand.
//!
//! LOCK ORDER: the context `RwLock` first, then [`Server`]'s state `Mutex`,
//! never the reverse. The context calls [`Server::on_subscribed`] and
//! [`Server::consumers_changed`] while it is read-locked.
//!
//! A run lives in memory. After a restart, a restored subscription that was
//! never notified starts a new one ([`Server::resume`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::Duration;

use nextgcore_sbi::owner_binding;
use nextgcore_sbi::server::{send_bad_request, send_forbidden, send_not_found};
use nextgcore_sbi::{SbiRequest, SbiResponse};
use serde_json::{json, Value};
use tokio::sync::Notify;
use tokio::time::Instant;

use super::client::{MlFile, MAX_ML_FILE_BYTES, MAX_RES_TIME_S, TRAINING_NOT_COMPLETE};
use super::{Capability, FlConfig, OnTimeout, Plan, DEMO_KEY};
use crate::context::{AnalyticsId, MlProvSubscription, NwdafContext};
use crate::federation::{aggregate_weighted, AggregationError, WeightedUpdate};
use crate::ml_service::InferenceModel;

/// The path segment before a client's callback token.
pub const CALLBACK_SEGMENT: &str = "fl-train";
/// The most clients one run takes (the first ones in instance ID order).
pub const MAX_CLIENTS: usize = 16;
/// How many rounds in a row may bring no valid update before the run ends.
pub const MAX_EMPTY_ROUNDS: u32 = 3;
/// The `provision held` line is repeated once per this many dispatcher ticks.
pub const HELD_LOG_EVERY: u32 = 10;
/// The service the clients serve.
const SERVICE: &str = "nnwdaf-mlmodeltraining";
/// `modelInterInfo` (TS 29.520 Table 5.4.6.2.3-1): a vendor-specific string.
const MODEL_INTER_INFO: &str = "nextgcore-linear-json";

/// The time boxes and retry counts of a run.
#[derive(Debug, Clone)]
pub struct Limits {
    /// How long one request to a client may take.
    pub call_budget: Duration,
    /// How often a Subscribe, an update or an Unsubscribe is tried.
    pub tries: u32,
    /// The pause before the 2nd try; it doubles.
    pub backoff: Duration,
    pub discovery_tries: u32,
    /// The pause after the 1st discovery; it doubles up to 30 s.
    pub discovery_backoff: Duration,
    /// Added to a client's maximum response time for the Notify to travel.
    pub grace: Duration,
    /// `on_timeout: wait`: how much longer a silent client is waited for.
    pub wait_cap: Duration,
    /// How long [`Server::shutdown`] waits for the clients to be unsubscribed.
    pub shutdown: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            call_budget: Duration::from_secs(5),
            tries: 3,
            backoff: Duration::from_millis(500),
            discovery_tries: 10,
            discovery_backoff: Duration::from_secs(1),
            grace: Duration::from_secs(1),
            wait_cap: Duration::from_secs(300),
            shutdown: Duration::from_secs(6),
        }
    }
}

/// The global model of an FL event: where it starts, how good it is, and what
/// this NWDAF predicts with once it is trained. Blocking: `accuracy` runs on the
/// blocking pool.
pub trait GlobalModel: Send + Sync {
    /// The model of round 1. Its length is the model's dimension.
    fn initial(&self, event: AnalyticsId) -> Vec<f64>;
    /// The accuracy of `weights`, in percent (non-normative).
    fn accuracy(&self, event: AnalyticsId, weights: &[f64]) -> Result<f64, String>;
    /// `weights` as a predictor. It needs a linear form to be provisioned.
    fn predictor(
        &self,
        event: AnalyticsId,
        weights: &[f64],
    ) -> Result<Box<dyn InferenceModel>, String>;
}

/// A TS 29.520 `FLServerTermCause`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TermCause {
    Finished,
    Unselected,
    Other,
}

impl TermCause {
    fn as_str(self) -> &'static str {
        match self {
            TermCause::Finished => "FL_FINISHED",
            TermCause::Unselected => "FL_CLI_UNSELECTED",
            TermCause::Other => "OTHER",
        }
    }
}

/// Where an FL event is. Absent: no run since start-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Running,
    /// A run published its model.
    Done,
    /// The last run ended with no model.
    Failed,
}

/// Why a run stopped without a model.
#[derive(Debug, Clone, PartialEq, Eq)]
enum End {
    /// No consumer is subscribed any more (step 6b/6c).
    NoConsumer,
    /// This NWDAF is shutting down.
    Stopping,
    Failed(String),
}

/// What a client reported for the round being collected.
#[derive(Debug, Clone, PartialEq)]
enum Report {
    Waiting,
    Update(WeightedUpdate),
    /// A Delay Event not acted on yet.
    Delay {
        failed: bool,
        expected: Option<Duration>,
    },
    /// Nothing more is taken from this client in this round.
    Out,
}

struct Member {
    host: String,
    port: u16,
    token: String,
    corre_id: String,
    /// Its subscription, once the 201 arrived.
    sub_id: Option<String>,
    /// UnsubscribeWithInfo was negotiated.
    with_info: bool,
    report: Report,
    /// It asked to leave (`termTrainReq`, §6.2C.2.3 step 1b).
    leaving: bool,
}

struct Run {
    wake: Arc<Notify>,
    ml_corre_id: String,
    metric: String,
    round: u32,
    /// Whether updates of `round` are still taken.
    open: bool,
    dimension: usize,
    members: BTreeMap<String, Member>,
}

#[derive(Default)]
struct State {
    phases: HashMap<AnalyticsId, Phase>,
    runs: HashMap<AnalyticsId, Run>,
    /// Held subscriptions, and for how many ticks.
    held: BTreeMap<String, u32>,
    stopping: bool,
}

/// The FL server.
pub struct Server {
    cfg: FlConfig,
    /// Mode `local-only`: no run starts, and the hold stays.
    local_only: bool,
    model: Arc<dyn GlobalModel>,
    ctx: Weak<RwLock<NwdafContext>>,
    nrf_uri: String,
    own_id: String,
    limits: Limits,
    state: Mutex<State>,
    /// Held while ML-provision notifications go out, so that the dispatcher's
    /// tick and the end of a run never notify the same subscription twice.
    dispatch: tokio::sync::Mutex<()>,
    #[cfg(test)]
    journal: Mutex<Vec<String>>,
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = lock(&self.state);
        let runs: Vec<String> = st
            .runs
            .iter()
            .map(|(e, r)| {
                let clients: Vec<&str> = r.members.keys().map(String::as_str).collect();
                format!("{} round={} clients={clients:?}", e.as_str(), r.round)
            })
            .collect();
        f.debug_struct("Server")
            .field("local_only", &self.local_only)
            .field("phases", &st.phases)
            .field("runs", &runs)
            .field("held", &st.held.len())
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Constant-time token comparison.
fn token_matches(expected: &str, got: &str) -> bool {
    let (e, g) = (expected.as_bytes(), got.as_bytes());
    e.len() == g.len() && e.iter().zip(g).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl State {
    /// The event and client whose callback token is `token`.
    fn member_of(&self, token: &str) -> Option<(AnalyticsId, String)> {
        let mut found = None;
        for (event, run) in &self.runs {
            for (id, m) in &run.members {
                if token_matches(&m.token, token) {
                    found = Some((*event, id.clone()));
                }
            }
        }
        found
    }

    fn member(&mut self, event: AnalyticsId, id: &str) -> Option<&mut Member> {
        self.runs.get_mut(&event)?.members.get_mut(id)
    }
}

/// Which FL events have no published result yet ([`Server::gate`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate(BTreeMap<&'static str, &'static str>);

impl Gate {
    /// Why `sub` is held, if it is.
    fn holds(&self, sub: &MlProvSubscription) -> Option<&'static str> {
        sub.ml_events
            .iter()
            .find_map(|e| self.0.get(e.as_str()).copied())
    }
}

/// The parts of a [`Server`] that come from start-up.
pub struct Setup {
    pub cfg: FlConfig,
    /// The demo's mode (`federated` or `local-only`).
    pub mode: String,
    pub model: Arc<dyn GlobalModel>,
    pub nrf_uri: String,
    pub own_id: String,
    pub limits: Limits,
}

impl Server {
    pub fn new(setup: Setup, ctx: &Arc<RwLock<NwdafContext>>) -> Arc<Server> {
        Arc::new(Server {
            cfg: setup.cfg,
            local_only: setup.mode == "local-only",
            model: setup.model,
            ctx: Arc::downgrade(ctx),
            nrf_uri: setup.nrf_uri,
            own_id: setup.own_id,
            limits: setup.limits,
            state: Mutex::new(State::default()),
            dispatch: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            journal: Mutex::new(Vec::new()),
        })
    }

    /// Every log line of the engine goes through here.
    fn say(&self, level: log::Level, line: &str) {
        #[cfg(test)]
        lock(&self.journal).push(line.to_string());
        match level {
            log::Level::Error => nextgcore_demo::demo_log!(error, DEMO_KEY, "{line}"),
            log::Level::Warn => nextgcore_demo::demo_log!(warn, DEMO_KEY, "{line}"),
            _ => nextgcore_demo::demo_log!(info, DEMO_KEY, "{line}"),
        }
    }

    fn info(&self, line: &str) {
        self.say(log::Level::Info, line);
    }

    fn warn(&self, line: &str) {
        self.say(log::Level::Warn, line);
    }

    // ── Consumers ──

    /// A consumer created or replaced an ML-provision subscription: start the
    /// run of each FL event it names, unless one runs or has finished.
    pub fn on_subscribed(self: &Arc<Self>, sub: &MlProvSubscription) {
        let id = &sub.subscription_id;
        for event in &self.cfg.analytics_ids {
            if !sub.ml_events.contains(event) {
                continue;
            }
            let name = event.as_str();
            if self.local_only {
                self.info(&format!("hfl no run sub={id} event={name} mode=local-only"));
                continue;
            }
            let wake = Arc::new(Notify::new());
            {
                let mut st = lock(&self.state);
                if st.stopping {
                    return;
                }
                match st.phases.get(event) {
                    Some(Phase::Running) => {
                        drop(st);
                        self.info(&format!("hfl run joined sub={id} event={name}"));
                        continue;
                    }
                    Some(Phase::Done) => continue,
                    Some(Phase::Failed) | None => {}
                }
                st.phases.insert(*event, Phase::Running);
                st.runs.insert(
                    *event,
                    Run {
                        wake: wake.clone(),
                        ml_corre_id: owner_binding::unguessable_id(),
                        metric: sub.model_metric.clone().unwrap_or("ACCURACY".to_string()),
                        round: 0,
                        open: false,
                        dimension: 0,
                        members: BTreeMap::new(),
                    },
                );
            }
            self.info(&format!(
                "hfl run start sub={id} event={name} target_accuracy={} suppFeats={}",
                self.cfg
                    .target_accuracy
                    .map_or("none".to_string(), |t| t.to_string()),
                sub.supp_feats.as_deref().unwrap_or("none")
            ));
            tokio::spawn(self.clone().supervise(*event, wake));
        }
    }

    /// A consumer's subscription changed or went: each run checks whether it
    /// still has a consumer.
    pub fn consumers_changed(&self) {
        for run in lock(&self.state).runs.values() {
            run.wake.notify_one();
        }
    }

    /// Start-up: a restored subscription that was never notified gets its run.
    pub fn resume(self: &Arc<Self>) {
        let Some(ctx) = self.ctx.upgrade() else {
            return;
        };
        let waiting = ctx
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .ml_prov_subscriptions_matching(|s| !s.notified);
        for sub in &waiting {
            self.on_subscribed(sub);
        }
    }

    /// End every run (`termCause` OTHER) and wait, time-boxed, until the
    /// clients were told. No run starts after this.
    pub async fn shutdown(&self) {
        lock(&self.state).stopping = true;
        self.consumers_changed();
        let end = Instant::now() + self.limits.shutdown;
        while !lock(&self.state).runs.is_empty() && Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn consumers(&self, event: AnalyticsId) -> Vec<MlProvSubscription> {
        self.ctx.upgrade().map_or_else(Vec::new, |ctx| {
            ctx.read()
                .unwrap_or_else(|p| p.into_inner())
                .ml_prov_subscriptions_matching(|s| s.ml_events.contains(&event))
        })
    }

    // ── The provision hold ──

    /// The FL events whose subscriptions are held. Read it before the active
    /// model: a run publishes its model first and lifts the hold after.
    pub fn gate(&self) -> Gate {
        let st = lock(&self.state);
        let why = |e: &AnalyticsId| match st.phases.get(e) {
            Some(Phase::Done) => None,
            Some(Phase::Running) => Some("fl run in progress"),
            Some(Phase::Failed) => Some(""),
            None if self.local_only => Some("mode local-only, no fl run"),
            None => Some("no fl run since start-up"),
        };
        Gate(
            self.cfg
                .analytics_ids
                .iter()
                .filter_map(|e| why(e).map(|w| (e.as_str(), w)))
                .collect(),
        )
    }

    /// Wait for the other sender of ML-provision notifications, if any.
    pub async fn dispatching(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.dispatch.lock().await
    }

    /// `pending` without the subscriptions `gate` holds. A hold is logged when
    /// it begins and then once per [`HELD_LOG_EVERY`] ticks; after a run without
    /// a model it is silent, since the release was logged.
    pub fn without_held(
        &self,
        gate: &Gate,
        pending: Vec<MlProvSubscription>,
    ) -> Vec<MlProvSubscription> {
        let mut lines = Vec::new();
        let mut out = Vec::new();
        {
            let mut st = lock(&self.state);
            let mut held = BTreeMap::new();
            for sub in pending {
                let Some(why) = gate.holds(&sub) else {
                    out.push(sub);
                    continue;
                };
                if why.is_empty() {
                    continue;
                }
                let id = sub.subscription_id;
                let ticks = st.held.get(&id).copied().unwrap_or(0);
                if ticks % HELD_LOG_EVERY == 0 {
                    lines.push(format!("MLModelProvision: provision held sub={id} ({why})"));
                }
                held.insert(id, ticks.wrapping_add(1));
            }
            st.held = held;
        }
        for line in lines {
            self.info(&line);
        }
        out
    }

    // ── The run ──

    /// Drive the run of `event` to its end, whatever that is, a panic included.
    async fn supervise(self: Arc<Self>, event: AnalyticsId, wake: Arc<Notify>) {
        let name = event.as_str();
        let run = tokio::spawn({
            let s = self.clone();
            async move { s.run(event, &wake).await }
        });
        let result = match run.await {
            Ok(r) => r,
            Err(_) => Err(End::Failed("the run panicked".to_string())),
        };
        if let Err(end) = &result {
            let why = match end {
                End::NoConsumer => "no consumer is subscribed",
                End::Stopping => "shutting down",
                End::Failed(why) => why,
            };
            self.warn(&format!(
                "hfl run ended event={name} termCause=OTHER: {why}"
            ));
            self.unsubscribe_all(event, TermCause::Other, None).await;
        }
        let again = {
            let mut st = lock(&self.state);
            st.runs.remove(&event);
            match &result {
                Ok(()) => st.phases.insert(event, Phase::Done),
                Err(End::Failed(_)) => st.phases.insert(event, Phase::Failed),
                Err(_) => st.phases.remove(&event),
            };
            result == Err(End::NoConsumer)
        };
        match result {
            Ok(()) => {
                let Some(ctx) = self.ctx.upgrade() else {
                    return;
                };
                crate::notification_dispatcher::dispatch_ml_prov_notifications(ctx.clone()).await;
                if let Ok(guard) = ctx.read() {
                    guard.flush_state_if_dirty();
                };
            }
            Err(End::Failed(_)) => {
                for sub in self.consumers(event) {
                    self.warn(&format!(
                        "MLModelProvision: hold released sub={} (fl run ended termCause=OTHER, \
                         no new model)",
                        sub.subscription_id
                    ));
                }
            }
            Err(_) => {}
        }
        if again {
            // One that subscribed while the run was ending joined nothing.
            for sub in self.consumers(event) {
                self.on_subscribed(&sub);
            }
        }
    }

    async fn run(self: &Arc<Self>, event: AnalyticsId, wake: &Notify) -> Result<(), End> {
        let global = self.model.initial(event);
        let file = global_file(&global);
        if global.is_empty() || !global.iter().all(|w| w.is_finite()) {
            return Err(End::Failed(
                "the initial model is empty or not finite".into(),
            ));
        }
        if file.len() > MAX_ML_FILE_BYTES {
            return Err(End::Failed("the initial model is too large".into()));
        }
        let targets = self.discover(event, wake).await?;
        self.subscribe_all(event, targets, &global).await;
        self.enough_clients(event)?;
        let global = self.rounds(event, wake, global).await?;
        self.unsubscribe_all(event, TermCause::Finished, Some(&global))
            .await;
        self.publish(event, &global).map_err(End::Failed)
    }

    /// `Err` once the run has no reason to go on.
    fn check(&self, event: AnalyticsId) -> Result<(), End> {
        if lock(&self.state).stopping || self.ctx.strong_count() == 0 {
            return Err(End::Stopping);
        }
        if self.consumers(event).is_empty() {
            return Err(End::NoConsumer);
        }
        Ok(())
    }

    /// Sleep for `d`, or until the run has no reason to go on.
    async fn pause(&self, event: AnalyticsId, wake: &Notify, d: Duration) -> Result<(), End> {
        let end = Instant::now() + d;
        loop {
            self.check(event)?;
            tokio::select! {
                _ = tokio::time::sleep_until(end) => return self.check(event),
                _ = wake.notified() => {}
            }
        }
    }

    fn enough_clients(&self, event: AnalyticsId) -> Result<(), End> {
        let have = self.client_ids(event).len();
        let need = self.cfg.min_clients as usize;
        if have < need {
            return Err(End::Failed(format!("{have} clients left, {need} needed")));
        }
        Ok(())
    }

    fn client_ids(&self, event: AnalyticsId) -> Vec<String> {
        lock(&self.state)
            .runs
            .get(&event)
            .map(|r| r.members.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Steps 4-6 of §6.2C.2.1: the FL clients for `event`, once there are
    /// `min_clients` of them.
    async fn discover(
        &self,
        event: AnalyticsId,
        wake: &Notify,
    ) -> Result<Vec<(String, String, u16)>, End> {
        let want = json!([{
            "mlAnalyticsIds": [event.as_str()],
            "flCapabilityType": Capability::Client.fl_capability_type(),
        }]);
        let query = format!(
            "service-names={SERVICE}&ml-analytics-info-list={}",
            nextgcore_sbi::uri_encode::encode_query_value(&want.to_string())
        );
        let mut backoff = self.limits.discovery_backoff;
        for attempt in 1..=self.limits.discovery_tries {
            self.check(event)?;
            match crate::nrf_discovery::search_nwdafs(&self.nrf_uri, &query, "FL client").await {
                Ok(result) => {
                    let found = clients_in(&result, event, &self.own_id);
                    let ids: Vec<&str> = found.iter().map(|(id, _, _)| id.as_str()).collect();
                    self.info(&format!(
                        "hfl discovery flCapabilityType=FL_CLIENT found={} [{}]",
                        ids.len(),
                        ids.join(",")
                    ));
                    if found.len() >= self.cfg.min_clients as usize {
                        return Ok(found);
                    }
                }
                Err(e) => self.warn(&format!("hfl discovery failed: {e}")),
            }
            if attempt < self.limits.discovery_tries {
                self.pause(event, wake, backoff).await?;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
        Err(End::Failed(format!(
            "fewer than {} FL clients at the NRF",
            self.cfg.min_clients
        )))
    }

    /// Step 2: subscribe to every client for round 1. One that refuses or does
    /// not answer is not part of the run.
    async fn subscribe_all(
        self: &Arc<Self>,
        event: AnalyticsId,
        targets: Vec<(String, String, u16)>,
        global: &[f64],
    ) {
        let ids: Vec<String> = targets.iter().map(|(id, _, _)| id.clone()).collect();
        {
            let mut st = lock(&self.state);
            let Some(run) = st.runs.get_mut(&event) else {
                return;
            };
            run.round = 1;
            run.open = true;
            run.dimension = global.len();
            for (id, host, port) in targets {
                run.members.insert(
                    id,
                    Member {
                        host,
                        port,
                        token: owner_binding::unguessable_id(),
                        corre_id: owner_binding::unguessable_id(),
                        sub_id: None,
                        with_info: false,
                        report: Report::Waiting,
                        leaving: false,
                    },
                );
            }
        }
        let file = global_file(global);
        let results = fan_out(ids, |id| {
            let (s, file) = (self.clone(), file.clone());
            async move { s.subscribe(event, &id, &file).await }
        })
        .await;
        for (id, ok) in results {
            if ok != Some(true) {
                self.forget(event, &id);
            }
        }
    }

    async fn subscribe(&self, event: AnalyticsId, id: &str, file: &str) -> bool {
        let mut backoff = self.limits.backoff;
        for attempt in 1..=self.limits.tries {
            // A fresh token per try: a subscription whose 201 was lost must not
            // report on the token of the one that is used.
            let body = {
                let mut st = lock(&self.state);
                let Some(m) = st.member(event, id) else {
                    return false;
                };
                m.token = owner_binding::unguessable_id();
                m.corre_id = owner_binding::unguessable_id();
                drop(st);
                self.subscription_body(event, id, file)
            };
            let Some(body) = body else {
                return false;
            };
            self.info(&format!(
                "hfl training subscribe client={id} round=1 maxResTime={}",
                self.cfg.max_response_time_s
            ));
            let r = self
                .call(event, id, "POST", "subscriptions", Some(&body))
                .await;
            let status = r.as_ref().map(|r| r.status);
            if let Some(r) = r.filter(|r| r.status == 201) {
                let created = json_of(&r);
                let sub_id = r
                    .http
                    .get_header("Location")
                    .and_then(|l| resource_id(l))
                    .map(str::to_string);
                let refused = created
                    .get("failEventReports")
                    .and_then(Value::as_array)
                    .is_some_and(|l| {
                        l.iter().any(|f| {
                            f.get("mLTrainEvent").and_then(Value::as_str) == Some(event.as_str())
                        })
                    });
                if let Some(m) = lock(&self.state).member(event, id) {
                    m.with_info = created
                        .get("suppFeats")
                        .and_then(Value::as_str)
                        .is_some_and(|f| crate::ml_service::supp_feats_has(f, 1));
                    m.sub_id.clone_from(&sub_id);
                }
                if sub_id.is_some() && !refused {
                    return true;
                }
                self.warn(&format!(
                    "hfl training subscribe client={id} status=201 but no usable subscription"
                ));
                if refused {
                    self.unsubscribe(event, id, TermCause::Unselected, None, 1)
                        .await;
                }
                return false;
            }
            self.warn(&format!(
                "hfl training subscribe client={id} status={}",
                status_text(status)
            ));
            if !retriable(status) {
                return false;
            }
            if attempt < self.limits.tries {
                tokio::time::sleep(backoff).await;
                backoff *= 2;
            }
        }
        false
    }

    /// The `NwdafMLModelTrainSubsc` for `id`'s current round (TS 29.520
    /// §4.6.2.2.2), also a PUT's full representation.
    fn subscription_body(&self, event: AnalyticsId, id: &str, file: &str) -> Option<Value> {
        let base = self
            .ctx
            .upgrade()?
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .sbi_base_uri();
        let st = lock(&self.state);
        let run = st.runs.get(&event)?;
        let m = run.members.get(id)?;
        Some(json!({
            "mLEventSubscs": [{
                "mLEvent": event.as_str(),
                "mLEventFilter": {},
                "modelInterInfo": MODEL_INTER_INFO,
                "mlEvRepCon": { "modelMetric": run.metric },
            }],
            "notifUri": format!(
                "{}/nnwdaf-callback/v1/{CALLBACK_SEGMENT}/{}",
                base.trim_end_matches('/'),
                m.token
            ),
            "notifCorreId": m.corre_id,
            "mlCorreId": run.ml_corre_id,
            "mLModelInfos": [{ "event": event.as_str(), "mlFile": file }],
            "mLTrainRepInfo": { "maxResTime": self.cfg.max_response_time_s },
            "roundInd": run.round,
            "suppFeats": super::client::SUPPORTED_FEATURES,
        }))
    }

    /// Steps 4-8, from round 1 to the end condition. The last global model.
    async fn rounds(
        self: &Arc<Self>,
        event: AnalyticsId,
        wake: &Notify,
        mut global: Vec<f64>,
    ) -> Result<Vec<f64>, End> {
        let mut started = Instant::now();
        let mut trained = false;
        let mut empty = 0;
        for round in 1..=self.cfg.rounds_max {
            let timed_out = self.collect(event, wake, round).await?;
            let mut line = match self.aggregate(event) {
                Some((g, weights)) => {
                    global = g;
                    trained = true;
                    empty = 0;
                    let weights: Vec<String> = weights.iter().map(u64::to_string).collect();
                    format!(
                        "hfl round={round} clients={} aggregated weights={}",
                        weights.len(),
                        weights.join(",")
                    )
                }
                None => {
                    empty += 1;
                    format!("hfl round={round} clients=0 carried over")
                }
            };
            let accuracy = self.accuracy(event, &global).await;
            line.push_str(&format!(
                " acc={} dur_ms={}",
                accuracy.map_or("none".to_string(), |a| format!("{a:.4}")),
                started.elapsed().as_millis()
            ));
            if !timed_out.is_empty() {
                line.push_str(&format!(" timed_out={}", timed_out.join(",")));
            }
            self.info(&line);

            if trained {
                if let (Some(a), Some(t)) = (accuracy, self.cfg.target_accuracy) {
                    if a >= t {
                        self.info(&format!(
                            "hfl stop reason=target-accuracy round={round} acc={a:.4}>={t}"
                        ));
                        return Ok(global);
                    }
                }
            }
            if empty >= MAX_EMPTY_ROUNDS {
                return Err(End::Failed(format!(
                    "no valid update in {empty} rounds in a row"
                )));
            }
            if round == self.cfg.rounds_max {
                break;
            }
            self.drop_leaving(event).await;
            self.enough_clients(event)?;
            let pacing = Duration::from_millis(u64::from(self.cfg.round_interval_ms));
            self.pause(event, wake, pacing).await?;
            started = Instant::now();
            self.next_round(event, round + 1, &global).await;
            self.enough_clients(event)?;
        }
        if !trained {
            return Err(End::Failed("no round had a valid update".into()));
        }
        self.info(&format!(
            "hfl stop reason=iteration-cap round={}",
            self.cfg.rounds_max
        ));
        Ok(global)
    }

    /// Step 4, 4a and the waiting part of step 5: until every client has
    /// reported or is out of the round. The clients that ran out of time.
    async fn collect(
        self: &Arc<Self>,
        event: AnalyticsId,
        wake: &Notify,
        round: u32,
    ) -> Result<Vec<String>, End> {
        let response = Duration::from_secs(u64::from(self.cfg.max_response_time_s));
        let start = Instant::now();
        let first = start + response + self.limits.grace;
        let mut deadlines: BTreeMap<String, Instant> = BTreeMap::new();
        let mut extended = BTreeSet::new();
        let mut waited = BTreeSet::new();
        let mut timed_out = Vec::new();
        loop {
            self.check(event)?;
            let mut late = Vec::new();
            let mut more_time = Vec::new();
            let mut skip = Vec::new();
            let mut next: Option<Instant> = None;
            let now = Instant::now();
            {
                let mut st = lock(&self.state);
                let Some(run) = st.runs.get_mut(&event) else {
                    return Err(End::Failed("the run is gone".into()));
                };
                for (id, m) in &mut run.members {
                    if let Report::Delay { failed, expected } = m.report {
                        let new = expected.unwrap_or(response).max(response);
                        if failed {
                            m.report = Report::Out;
                        } else if new.as_secs() <= MAX_RES_TIME_S && extended.insert(id.clone()) {
                            m.report = Report::Waiting;
                            deadlines.insert(id.clone(), now + new + self.limits.grace);
                            more_time.push((id.clone(), new));
                        } else {
                            m.report = Report::Out;
                            skip.push(id.clone());
                        }
                    }
                    if m.report != Report::Waiting {
                        continue;
                    }
                    if m.leaving {
                        m.report = Report::Out;
                        continue;
                    }
                    let mut deadline = *deadlines.entry(id.clone()).or_insert(first);
                    if deadline <= now {
                        if self.cfg.on_timeout == OnTimeout::Wait && waited.insert(id.clone()) {
                            deadline = now + self.limits.wait_cap;
                            deadlines.insert(id.clone(), deadline);
                        } else {
                            m.report = Report::Out;
                            late.push(id.clone());
                            continue;
                        }
                    }
                    next = Some(next.map_or(deadline, |n| n.min(deadline)));
                }
            }
            // Step 4a: once per client and round, then the round is skipped. The
            // requests go out together: silent clients must not add up.
            let mut acts: BTreeMap<String, Option<Value>> = BTreeMap::new();
            for (id, new) in more_time {
                self.info(&format!(
                    "hfl delay client={id} round={round} new_max_res_s={}",
                    new.as_secs()
                ));
                let patch = json!({
                    "roundInd": round,
                    "mLTrainRepInfo": { "maxResTime": new.as_secs() },
                });
                acts.insert(id, Some(patch));
            }
            for id in &late {
                self.warn(&format!("hfl timeout client={id} round={round}"));
            }
            for id in skip.iter().chain(&late) {
                // `wait` gave up on this one; else it is skipped, which also
                // frees it for the next round.
                if waited.contains(id) {
                    acts.insert(id.clone(), None);
                } else {
                    self.info(&format!("hfl skip client={id} round={round}"));
                    let patch = json!({ "roundInd": round, "skipFlInd": true });
                    acts.insert(id.clone(), Some(patch));
                }
            }
            fan_out(acts.keys().cloned().collect(), |id| {
                let (s, patch) = (self.clone(), acts.get(&id).cloned().flatten());
                async move {
                    match patch {
                        Some(p) => s.patch(event, &id, &p).await,
                        None => s.drop_client(event, &id).await,
                    }
                }
            })
            .await;
            timed_out.extend(late);
            let Some(next) = next else {
                return Ok(timed_out);
            };
            tokio::select! {
                _ = tokio::time::sleep_until(next) => {}
                _ = wake.notified() => {}
            }
        }
    }

    /// Step 5: close the round and aggregate its updates. The new global model
    /// and the clients' weights in ID order; `None` when no update is usable.
    fn aggregate(&self, event: AnalyticsId) -> Option<(Vec<f64>, Vec<u64>)> {
        let mut updates: BTreeMap<String, WeightedUpdate> = BTreeMap::new();
        if let Some(run) = lock(&self.state).runs.get_mut(&event) {
            run.open = false;
            for (id, m) in &mut run.members {
                if let Report::Update(u) = std::mem::replace(&mut m.report, Report::Out) {
                    updates.insert(id.clone(), u);
                }
            }
        }
        loop {
            match aggregate_weighted(&updates, self.cfg.sample_cap) {
                Ok(global) => {
                    let cap = self.cfg.sample_cap;
                    let weights = updates.values().map(|u| u.num_samples.min(cap)).collect();
                    return Some((global, weights));
                }
                Err(AggregationError::NoUpdates) => return None,
                Err(e) => {
                    self.warn(&format!("hfl update_refused reason=\"{e}\""));
                    // A named client is left out; without one no retry helps.
                    match e {
                        AggregationError::EmptyModel { client }
                        | AggregationError::DimensionMismatch { client, .. }
                        | AggregationError::NonFinite { client, .. }
                        | AggregationError::ZeroSamples { client } => updates.remove(&client)?,
                        _ => return None,
                    };
                }
            }
        }
    }

    async fn accuracy(&self, event: AnalyticsId, global: &[f64]) -> Option<f64> {
        let (model, weights) = (self.model.clone(), global.to_vec());
        let scored = tokio::task::spawn_blocking(move || model.accuracy(event, &weights)).await;
        match scored {
            Ok(Ok(a)) if a.is_finite() => Some(a),
            Ok(Ok(_)) => None,
            Ok(Err(e)) => {
                self.warn(&format!("hfl accuracy failed: {e}"));
                None
            }
            Err(_) => {
                self.warn("hfl accuracy failed: the evaluation panicked");
                None
            }
        }
    }

    /// Step 7: the global model to every client, for `round`. One that does not
    /// take it leaves the run (§6.2C.2.3).
    async fn next_round(self: &Arc<Self>, event: AnalyticsId, round: u32, global: &[f64]) {
        let ids = {
            let mut st = lock(&self.state);
            let Some(run) = st.runs.get_mut(&event) else {
                return;
            };
            run.round = round;
            run.open = true;
            for m in run.members.values_mut() {
                m.report = Report::Waiting;
            }
            run.members.keys().cloned().collect::<Vec<_>>()
        };
        let file = global_file(global);
        let results = fan_out(ids, |id| {
            let (s, file) = (self.clone(), file.clone());
            async move { s.update(event, &id, round, &file).await }
        })
        .await;
        let mut refused = Vec::new();
        for (id, status) in results {
            match status.flatten() {
                Some(200 | 204) => {}
                Some(404) => {
                    self.warn(&format!("hfl client gone client={id} round={round}"));
                    self.forget(event, &id);
                }
                _ => refused.push(id),
            }
        }
        self.drop_clients(event, refused).await;
    }

    /// PUT the subscription with `round` and its model; the last status.
    async fn update(&self, event: AnalyticsId, id: &str, round: u32, file: &str) -> Option<u16> {
        let body = self.subscription_body(event, id, file)?;
        let path = self.path_of(event, id)?;
        let mut backoff = self.limits.backoff;
        let mut status = None;
        for attempt in 1..=self.limits.tries {
            self.info(&format!("hfl training update client={id} round={round}"));
            let r = self.call(event, id, "PUT", &path, Some(&body)).await;
            status = r.as_ref().map(|r| r.status);
            // The client may still be finishing the round it was told to skip.
            let busy = r.as_ref().is_some_and(|r| {
                r.status == 403
                    && json_of(r).get("cause").and_then(Value::as_str)
                        == Some(TRAINING_NOT_COMPLETE)
            });
            if matches!(status, Some(200 | 204)) {
                break;
            }
            self.warn(&format!(
                "hfl training update client={id} round={round} status={}",
                status_text(status)
            ));
            if !(busy || retriable(status)) {
                break;
            }
            if attempt < self.limits.tries {
                tokio::time::sleep(backoff).await;
                backoff *= 2;
            }
        }
        status
    }

    /// Change the current round of a client (step 4a). A client that no longer
    /// has the subscription leaves the run.
    async fn patch(&self, event: AnalyticsId, id: &str, patch: &Value) {
        let Some(path) = self.path_of(event, id) else {
            return;
        };
        let r = self.call(event, id, "PATCH", &path, Some(patch)).await;
        match r.map(|r| r.status) {
            Some(200 | 204) => {}
            status => {
                self.warn(&format!(
                    "hfl training modify client={id} status={}",
                    status_text(status)
                ));
                if status == Some(404) {
                    self.forget(event, id);
                }
            }
        }
    }

    // ── Leaving the run ──

    /// Remove a client; its callback token stops working at once.
    fn forget(&self, event: AnalyticsId, id: &str) {
        if let Some(run) = lock(&self.state).runs.get_mut(&event) {
            run.members.remove(id);
        }
    }

    async fn drop_client(&self, event: AnalyticsId, id: &str) {
        self.unsubscribe(event, id, TermCause::Unselected, None, 1)
            .await;
        self.forget(event, id);
    }

    async fn drop_clients(self: &Arc<Self>, event: AnalyticsId, ids: Vec<String>) {
        fan_out(ids, |id| {
            let s = self.clone();
            async move { s.drop_client(event, &id).await }
        })
        .await;
    }

    async fn drop_leaving(self: &Arc<Self>, event: AnalyticsId) {
        let leaving: Vec<String> = lock(&self.state)
            .runs
            .get(&event)
            .map(|r| {
                let gone = r.members.iter().filter(|(_, m)| m.leaving);
                gone.map(|(id, _)| id.clone()).collect()
            })
            .unwrap_or_default();
        self.drop_clients(event, leaving).await;
    }

    /// End every client's subscription, then forget the clients.
    async fn unsubscribe_all(
        self: &Arc<Self>,
        event: AnalyticsId,
        cause: TermCause,
        last: Option<&[f64]>,
    ) {
        let ids = self.client_ids(event);
        let file = last.map(global_file);
        fan_out(ids.clone(), |id| {
            let (s, file) = (self.clone(), file.clone());
            async move {
                let tries = s.limits.tries;
                s.unsubscribe(event, &id, cause, file.as_deref(), tries)
                    .await;
            }
        })
        .await;
        for id in ids {
            self.forget(event, &id);
        }
    }

    /// Nnwdaf_MLModelTraining_Unsubscribe: with the cause where the client
    /// supports it (TS 29.520 §4.6.2.3.3), else a DELETE (§4.6.2.3.2).
    async fn unsubscribe(
        &self,
        event: AnalyticsId,
        id: &str,
        cause: TermCause,
        file: Option<&str>,
        tries: u32,
    ) {
        let Some(path) = self.path_of(event, id) else {
            return;
        };
        let with_info = lock(&self.state)
            .member(event, id)
            .is_some_and(|m| m.with_info);
        let mut backoff = self.limits.backoff;
        for attempt in 1..=tries {
            let r = if with_info {
                let mut body = json!({ "termCause": cause.as_str() });
                if let Some(f) = file {
                    body["mLModelInfos"] = json!([{ "event": event.as_str(), "mlFile": f }]);
                }
                let path = format!("{path}/unsubscribe-info");
                self.call(event, id, "POST", &path, Some(&body)).await
            } else {
                self.call(event, id, "DELETE", &path, None).await
            };
            let status = r.map(|r| r.status);
            let line = format!(
                "hfl unsubscribe client={id} termCause={} status={}",
                cause.as_str(),
                status_text(status)
            );
            match status {
                Some(204 | 200) => return self.info(&line),
                _ => self.warn(&line),
            }
            if !retriable(status) {
                return;
            }
            if attempt < tries {
                tokio::time::sleep(backoff).await;
                backoff *= 2;
            }
        }
    }

    /// Step 9, first half: make `weights` this NWDAF's predictor and publish it.
    /// It is checked before it replaces the predictor in use.
    fn publish(&self, event: AnalyticsId, weights: &[f64]) -> Result<(), String> {
        let model = self.model.predictor(event, weights)?;
        let (coefficients, intercept) = model
            .linear_form()
            .filter(|(c, i)| !c.is_empty() && i.is_finite() && c.iter().all(|x| x.is_finite()))
            .ok_or("the trained model has no exportable form")?;
        let bytes = crate::onnx_export::encode_linear_regressor(&coefficients, intercept);
        crate::onnx_model::OnnxLinearRegressor::from_bytes(&bytes, "fl")
            .map_err(|e| format!("the trained model cannot be exported: {e}"))?;
        let ctx = self.ctx.upgrade().ok_or("shutting down")?;
        let guard = ctx.read().unwrap_or_else(|p| p.into_inner());
        guard.lock_engine().set_predictor(model);
        guard
            .current_model_version()
            .map(|_| ())
            .ok_or("the trained model could not be published".to_string())
    }

    // ── Requests to a client ──

    fn path_of(&self, event: AnalyticsId, id: &str) -> Option<String> {
        let mut st = lock(&self.state);
        let sub = st.member(event, id)?.sub_id.as_ref()?;
        Some(format!("subscriptions/{sub}"))
    }

    /// One request, time-boxed. `None`: no answer. The transport error is not
    /// logged: it may quote what was sent.
    async fn call(
        &self,
        event: AnalyticsId,
        id: &str,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Option<SbiResponse> {
        let (host, port) = {
            let mut st = lock(&self.state);
            let m = st.member(event, id)?;
            (m.host.clone(), m.port)
        };
        let client = crate::notification_dispatcher::notify_client(&host, port)
            .with_client_identity(nextgcore_sbi::types::NfType::Nwdaf, &self.own_id);
        let client = match crate::oauth2_client() {
            Some(o) => client.with_oauth2(o, nextgcore_sbi::types::NfType::Nwdaf),
            None => client,
        };
        let uri = format!("/{SERVICE}/v1/{path}");
        let mut request = match method {
            "POST" => SbiRequest::post(&uri),
            "PUT" => SbiRequest::put(&uri),
            "PATCH" => SbiRequest::patch(&uri),
            _ => SbiRequest::delete(&uri),
        };
        if let Some(b) = body {
            request = request.with_json_body(b).ok()?;
        }
        tokio::time::timeout(self.limits.call_budget, client.send_request(request))
            .await
            .ok()?
            .ok()
    }

    // ── Nnwdaf_MLModelTraining_Notify ──

    fn refuse(
        &self,
        id: &str,
        round: Option<u64>,
        reason: &str,
        answer: SbiResponse,
    ) -> SbiResponse {
        let round = round.map_or("none".to_string(), |r| r.to_string());
        self.warn(&format!(
            "hfl update_refused client={id} round={round} reason=\"{reason}\""
        ));
        answer
    }

    /// Take a Notify that came on `token` (TS 29.520 §4.6.2.4.2).
    fn notified(&self, token: &str, request: &SbiRequest) -> SbiResponse {
        let unknown = || send_not_found("no such callback", None);
        let Some((event, id)) = lock(&self.state).member_of(token) else {
            return unknown();
        };
        // A notification needs no identity of its own; one it does carry must
        // be the client's.
        match owner_binding::verified_consumer_id_with(request, false) {
            Ok(None) => {}
            Ok(Some(who)) if owner_binding::same_nf_instance_id(&who, &id) => {}
            _ => {
                let no = send_forbidden("the notification is not from this FL client", None);
                return self.refuse(&id, None, "sent by another NF", no);
            }
        }
        let text = request.http.content.as_deref().unwrap_or("");
        let Some(body) = serde_json::from_str::<Value>(text)
            .ok()
            .filter(Value::is_object)
        else {
            self.out_of_round(event, &id, None);
            let no = send_bad_request("the body is not a JSON object", Some("INVALID_MSG_FORMAT"));
            return self.refuse(&id, None, "not a JSON object", no);
        };
        let round = body.get("roundInd").and_then(Value::as_u64);
        let bad = |why: &str| send_bad_request(why, Some("MANDATORY_IE_INCORRECT"));
        let Some(corre_id) = body.get("notifCorreId").and_then(Value::as_str) else {
            let no = send_bad_request("notifCorreId is mandatory", Some("MANDATORY_IE_MISSING"));
            return self.refuse(&id, round, "no notifCorreId", no);
        };
        let delay = body
            .get("delayEventNotif")
            .filter(|d| d.get("delayEventInd").and_then(Value::as_bool) == Some(true));
        let leaving = body.get("termTrainReq").is_some_and(|v| !v.is_null());
        let has_model = body.get("mLModelInfos").is_some();
        if delay.is_none() && !leaving && !has_model {
            let why = "neither a model, a delay event nor a termination request";
            return self.refuse(&id, round, why, bad(why));
        }

        let (dimension, wake) = {
            let mut st = lock(&self.state);
            let Some(run) = st.runs.get_mut(&event) else {
                return unknown();
            };
            let ml_ok = body
                .get("mlCorreId")
                .is_none_or(|c| c.as_str() == Some(run.ml_corre_id.as_str()));
            let (current, open) = (run.round, run.open);
            let (dimension, wake) = (run.dimension, run.wake.clone());
            let Some(m) = run.members.get_mut(&id).filter(|m| m.token == token) else {
                return unknown();
            };
            if !ml_ok || !token_matches(&m.corre_id, corre_id) {
                drop(st);
                let no = send_not_found("no such notification correlation", None);
                return self.refuse(&id, round, "unknown correlation", no);
            }
            if leaving && !m.leaving {
                m.leaving = true;
                wake.notify_one();
            }
            if delay.is_none() && !has_model {
                drop(st);
                self.info(&format!("hfl leave client={id}"));
                return SbiResponse::with_status(204);
            }
            let on_time = round == Some(u64::from(current)) && open;
            match &m.report {
                // The answer to an update already taken was lost.
                Report::Update(_) if on_time => return SbiResponse::with_status(204),
                Report::Waiting | Report::Delay { .. } if on_time => {}
                _ => {
                    drop(st);
                    let why = format!("round {current} is not waiting for this");
                    let no = send_bad_request(&why, Some("OPTIONAL_IE_INCORRECT"));
                    return self.refuse(&id, round, &why, no);
                }
            }
            (dimension, wake)
        };
        let answer = if let (Some(d), false) = (delay, has_model) {
            let failed =
                d.get("delayCause").and_then(Value::as_str) == Some("ML_MODEL_TRAIN_FAILURE");
            let expected = d
                .get("expCompTime")
                .and_then(Value::as_u64)
                .map(Duration::from_secs);
            self.info(&format!(
                "hfl delay_notify client={id} round={} failed={failed} exp_s={}",
                round.unwrap_or(0),
                expected.map_or("none".to_string(), |e| e.as_secs().to_string())
            ));
            self.report(event, &id, round, Report::Delay { failed, expected });
            SbiResponse::with_status(204)
        } else {
            match update_of(&body, event, dimension) {
                Ok(update) => {
                    let samples = update.num_samples;
                    if !self.report(event, &id, round, Report::Update(update)) {
                        let no =
                            send_bad_request("the round is over", Some("OPTIONAL_IE_INCORRECT"));
                        return self.refuse(&id, round, "the round is over", no);
                    }
                    self.info(&format!(
                        "hfl notify client={id} round={} samples={samples}",
                        round.unwrap_or(0)
                    ));
                    SbiResponse::with_status(204)
                }
                Err(why) => {
                    // The client does not repeat a refused Notify, so the round
                    // need not wait for one.
                    self.out_of_round(event, &id, round);
                    self.refuse(&id, round, &why, bad(&why))
                }
            }
        };
        wake.notify_one();
        answer
    }

    /// Record `report` for a client if `round` still waits for one.
    fn report(&self, event: AnalyticsId, id: &str, round: Option<u64>, report: Report) -> bool {
        let mut st = lock(&self.state);
        let Some(run) = st.runs.get_mut(&event) else {
            return false;
        };
        if !run.open || round.is_some_and(|r| r != u64::from(run.round)) {
            return false;
        }
        match run.members.get_mut(id) {
            Some(m) if matches!(m.report, Report::Waiting | Report::Delay { .. }) => {
                m.report = report;
                run.wake.notify_one();
                true
            }
            _ => false,
        }
    }

    fn out_of_round(&self, event: AnalyticsId, id: &str, round: Option<u64>) {
        self.report(event, id, round, Report::Out);
    }
}

// ── Helpers ──

/// Run `f` for every id at once; the results in id order, `None` for one that
/// panicked.
async fn fan_out<T, F, Fut>(ids: Vec<String>, f: F) -> Vec<(String, Option<T>)>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut tasks = tokio::task::JoinSet::new();
    let mut results: BTreeMap<String, Option<T>> = BTreeMap::new();
    for id in ids {
        let task = f(id.clone());
        results.insert(id.clone(), None);
        tasks.spawn(async move { (id, task.await) });
    }
    while let Some(done) = tasks.join_next().await {
        if let Ok((id, t)) = done {
            results.insert(id, Some(t));
        }
    }
    results.into_iter().collect()
}

fn global_file(weights: &[f64]) -> String {
    json!({ "weights": weights }).to_string()
}

fn json_of(r: &SbiResponse) -> Value {
    r.http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or(Value::Null)
}

fn status_text(status: Option<u16>) -> String {
    status.map_or("none".to_string(), |s| s.to_string())
}

/// No answer, or a server error: the same request may succeed later.
fn retriable(status: Option<u16>) -> bool {
    status.is_none_or(|s| s >= 500 || s == 429)
}

/// The subscription id in a `Location`: its last segment. Only that is used, so
/// a client cannot send this NWDAF's requests to another host or path.
fn resource_id(location: &str) -> Option<&str> {
    let id = location.split(['?', '#']).next()?.rsplit('/').next()?;
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.~".contains(&b);
    ((1..=128).contains(&id.len()) && id.bytes().all(plain) && !id.starts_with('.')).then_some(id)
}

/// The FL clients for `event` in a `SearchResult`, in id order, at most
/// [`MAX_CLIENTS`]. The capability is checked again here: an NRF ignores a
/// query parameter it does not support.
fn clients_in(result: &Value, event: AnalyticsId, own_id: &str) -> Vec<(String, String, u16)> {
    let mut found: BTreeMap<String, (String, u16)> = BTreeMap::new();
    let list = result.get("nfInstances").and_then(Value::as_array);
    for inst in list.into_iter().flatten() {
        let id = inst
            .get("nfInstanceId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
        if !(1..=64).contains(&id.len())
            || !id.bytes().all(plain)
            || owner_binding::same_nf_instance_id(id, own_id)
            || inst.get("nfType").and_then(Value::as_str) != Some("NWDAF")
            || !is_fl_client(inst, event)
        {
            continue;
        }
        if let Some(at) = crate::nrf_discovery::service_endpoint(inst, SERVICE) {
            found.insert(id.to_ascii_lowercase(), at);
        }
    }
    found
        .into_iter()
        .take(MAX_CLIENTS)
        .map(|(id, (host, port))| (id, host, port))
        .collect()
}

fn is_fl_client(inst: &Value, event: AnalyticsId) -> bool {
    let list = inst
        .get("nwdafInfo")
        .and_then(|i| i.get("mlAnalyticsList"))
        .and_then(Value::as_array);
    list.into_iter().flatten().any(|item| {
        let ids = item.get("mlAnalyticsIds").and_then(Value::as_array);
        matches!(
            item.get("flCapabilityType").and_then(Value::as_str),
            Some("FL_CLIENT" | "FL_SERVER_AND_CLIENT")
        ) && ids
            .into_iter()
            .flatten()
            .any(|i| i.as_str() == Some(event.as_str()))
    })
}

/// The local model a Notify carries for `event`, checked. `Err` says why not,
/// without quoting the body.
fn update_of(body: &Value, event: AnalyticsId, dimension: usize) -> Result<WeightedUpdate, String> {
    let infos = body.get("mLModelInfos").and_then(Value::as_array);
    let info = infos
        .into_iter()
        .flatten()
        .find(|i| i.get("event").and_then(Value::as_str) == Some(event.as_str()))
        .ok_or("mLModelInfos has no model of the event")?;
    let file = info
        .get("mlFile")
        .and_then(Value::as_str)
        .ok_or("the model has no inline mlFile")?;
    let file = MlFile::parse(file, dimension)?;
    if file.num_samples == 0 {
        return Err("num_samples is 0".to_string());
    }
    Ok(WeightedUpdate {
        model: file.weights,
        num_samples: file.num_samples,
    })
}

/// Whether `token` is held for a client of a live run: the check the handler and
/// the server's OAuth2 callback exemption (#1421) both apply.
pub fn holds_callback_token(server: Option<&Arc<Server>>, token: &str) -> bool {
    server.is_some_and(|s| lock(&s.state).member_of(token).is_some())
}

/// `POST /nnwdaf-callback/v1/fl-train/{token}`.
pub fn handle_notify(
    server: Option<&Arc<Server>>,
    token: &str,
    request: &SbiRequest,
) -> SbiResponse {
    match server {
        Some(s) => s.notified(token, request),
        None => send_not_found("no such callback", None),
    }
}

/// What start-up logs for an FL server without a [`GlobalModel`].
pub const NO_MODEL_DETAIL: &str = "no global model in this build (nwdaf.fl server; the demo's is \
     feature demo-d445e-nwdaf-hfl)";

/// Start-up: install the server a `plan` runs into `ctx`. Only a configured
/// server with a `model`; without one this NWDAF provisions as if it had no
/// `nwdaf.fl`, and says so.
pub fn start(
    plan: &Plan,
    mode: Option<&str>,
    model: Option<Arc<dyn GlobalModel>>,
    ctx: &Arc<RwLock<NwdafContext>>,
    nrf_uri: &str,
    own_id: &str,
) -> Option<Arc<Server>> {
    let (Plan::Configured(cfg), Some(mode)) = (plan, mode) else {
        return None;
    };
    if cfg.capability != Capability::Server {
        return None;
    }
    let Some(model) = model else {
        nextgcore_demo::demo_log!(warn, DEMO_KEY, "fl server not run: {NO_MODEL_DETAIL}");
        return None;
    };
    let setup = Setup {
        cfg: cfg.clone(),
        mode: mode.to_string(),
        model,
        nrf_uri: nrf_uri.to_string(),
        own_id: own_id.to_string(),
        limits: Limits::default(),
    };
    let server = Server::new(setup, ctx);
    ctx.read()
        .unwrap_or_else(|p| p.into_inner())
        .install_fl_server(server.clone());
    Some(server)
}

/// The process's FL server, if one runs.
pub fn server() -> Option<Arc<Server>> {
    crate::nwdaf_self()
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .fl_server()
}

#[cfg(test)]
pub(crate) mod tests;
