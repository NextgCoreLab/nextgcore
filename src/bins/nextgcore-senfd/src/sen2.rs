//! SEN2 `/sen2/v0`: the gNB Sensing Entity to SenF interface, a non-normative
//! stand-in for the SEN2 reference point TS 23.137 §4.3.2 leaves to RAN WG3
//! (see the crate doc). The wire schema is `docs/sen2-v0.md`; this module serves
//! it (C3c of the nextgsim#469 plan).
//!
//! - `POST /sen2/v0/setup` (§3) creates or replaces the SenE's session.
//! - `POST /sen2/v0/reports` (§4) carries its detections, or a poll.
//! - Every `200` carries the directive (§5): `ACTIVE` while some Nsenf
//!   subscription's sensing time window is open ([`Wanted`]) **and** SenE
//!   selection keeps this SenE ([`crate::selection`], TS 23.137 §5.2.2),
//!   `IDLE` otherwise. With no window open every SenE is `IDLE`, as before
//!   selection. Each change is sent once as an `ACTIVATE` or `DEACTIVATE`
//!   command, in the answer to the SenE's next request; `state` and
//!   `reportPeriodMs` are authoritative, so a lost answer costs nothing.
//! - Selection runs once a tick ([`Sen2::select`]): every SenE until a track
//!   is confirmed, then the SenEs the tracked objects need, each change logged
//!   as `SENF selection active=<old>-><new> obj=<o> reason=<r>` (a state is a
//!   set or `searching`). The demo's
//!   `static-selection` mode keeps every SenE.
//! - A request is checked in the §4.4 order ([`crate::sen2_check`] for the
//!   stateless steps) and a refused one changes no session state: no `seq` is
//!   consumed and the session's idle timer does not restart. It does spend a
//!   rate token once its `seneId` is known (step 4 counts requests).
//! - An accepted report in an `ACTIVE` session reaches [`Sen2::accept`], which
//!   hands it to the reorder buffer and the tracker ([`crate::tracking`]).
//!   Detections that arrive while the session is `IDLE` are dropped and
//!   counted, and `tracks` are always ignored (§4.3).
//!
//! **Lock order.** `Sen2.state` → `Nsenf.subs` → `Tracking.inner` → the
//! published active set: the directive asks Nsenf ([`Wanted`]) while the SEN2
//! state is locked, selection reads the tracker's objects there, and a report
//! reaches the tracker only after the SEN2 lock is released.

use crate::capture::Capture;
use crate::lock_order;
use crate::notify::Warned;
use crate::nsenf::Clock;
use crate::refusals::Refusals;
use crate::selection::{ActiveSet, Mode, Reason, Selection, Target};
use crate::sen2_check::{self, Refusal};
use crate::tracker::SenE;
use crate::tracking::{self, Tracking};
use nextgcore_sbi::message::{InvalidParam, ProblemDetails, SbiRequest, SbiResponse};
use nextgcore_sbi::server::send_method_not_allowed;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub const SETUP: &str = "/sen2/v0/setup";
pub const REPORTS: &str = "/sen2/v0/reports";
/// §7: sessions held at most.
pub const MAX_SESSIONS: usize = 32;
/// §3.3: a session expires after `max(this, 3 × reportPeriodMs)` ms without
/// an accepted request.
pub const MIN_IDLE_EXPIRY_MS: i64 = 10_000;
/// The `reportPeriodMs` of an `ACTIVE` SenE (ten reports a second).
pub const ACTIVE_PERIOD_MS: u64 = 100;
/// The `reportPeriodMs` of an `IDLE` SenE's polls (§5.2: "a long period").
pub const IDLE_PERIOD_MS: u64 = 1_000;
/// §7: a token bucket of this many requests per SenE, refilled at this many
/// per second, shared by setup and reports.
pub const RATE_PER_S: f64 = 20.0;
/// Rate buckets held at most. A bucket is created for any well-formed
/// `seneId`, so this bounds the map; a full bucket is the same as none and is
/// dropped to make room. Beyond it a new `seneId` is refused as over the rate.
const MAX_BUCKETS: usize = 4 * MAX_SESSIONS;
/// The accepted `seq`s a session remembers for `DUPLICATE_SEQ`, the newest
/// kept. At 20 reports/s this is 51 s, ten times the clock-skew limit, so a
/// replayed report older than the window fails `CLOCK_SKEW` first unless the
/// SenE re-stamps it.
const SEQ_WINDOW: usize = 1024;

/// The refusal causes SEN2 answers with, rendered at 0 until used.
pub const CAUSES: [&str; 10] = [
    "INVALID_MSG_FORMAT",
    "VALUE_OUT_OF_RANGE",
    "TOO_MANY_DETECTIONS",
    "DUPLICATE_DETECTION_ID",
    "CLOCK_SKEW",
    "DUPLICATE_SEQ",
    "SENE_NOT_ALLOWED",
    "SETUP_REQUIRED",
    "REPORT_RATE_EXCEEDED",
    "INSUFFICIENT_RESOURCES",
];

/// Whether the SenF wants sensing data at a time (ms since the epoch).
pub type Wanted = Arc<dyn Fn(i64) -> bool + Send + Sync>;

/// §3.3: the idle expiry for a session reporting every `period_ms`.
pub fn idle_expiry_ms(period_ms: u64) -> i64 {
    MIN_IDLE_EXPIRY_MS.max(i64::try_from(period_ms.saturating_mul(3)).unwrap_or(i64::MAX))
}

/// The keys of `senf.sen2`.
const CONFIG_KEYS: [&str; 2] = ["sene_ids", "capture_path"];

/// `senf.sen2`, checked: a mapping of [`CONFIG_KEYS`] only, so a misspelt key
/// fails start-up.
fn config(root: &serde_yaml::Value) -> Result<Option<&serde_yaml::Mapping>, String> {
    let Some(sen2) = root.get("senf").and_then(|s| s.get("sen2")) else {
        return Ok(None);
    };
    let sen2 = sen2.as_mapping().ok_or("senf.sen2 must be a mapping")?;
    if let Some(k) = sen2
        .keys()
        .find(|k| !k.as_str().is_some_and(|k| CONFIG_KEYS.contains(&k)))
    {
        return Err(format!("senf.sen2: unknown key {k:?}"));
    }
    Ok(Some(sen2))
}

/// `senf.sen2.capture_path`, the demo's SEN2 capture ([`crate::capture`]).
pub fn capture_path_from_root(
    root: &serde_yaml::Value,
) -> Result<Option<std::path::PathBuf>, String> {
    match config(root)?.and_then(|c| c.get("capture_path")) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| Some(s.into()))
            .ok_or_else(|| "senf.sen2.capture_path must be a non-empty path".into()),
    }
}

/// The `senf.sen2.sene_ids` allow-list: `None` (every SenE may set up) when it
/// is absent. An entry that is not a valid `seneId`, or an unknown key under
/// `senf.sen2`, fails start-up.
pub fn allow_list_from_root(root: &serde_yaml::Value) -> Result<Option<HashSet<String>>, String> {
    let Some(sen2) = config(root)? else {
        return Ok(None);
    };
    let Some(list) = sen2.get("sene_ids") else {
        return Ok(None);
    };
    let list = list
        .as_sequence()
        .ok_or("senf.sen2.sene_ids must be a list")?;
    let mut ids = HashSet::with_capacity(list.len());
    for (i, v) in list.iter().enumerate() {
        match v.as_str() {
            Some(s) if sen2_check::is_sene_id(s) => {
                ids.insert(s.to_string());
            }
            _ => {
                return Err(format!(
                    "senf.sen2.sene_ids[{i}]: not a seneId (1-64 of [A-Za-z0-9._-])"
                ))
            }
        }
    }
    Ok(Some(ids))
}

struct Session {
    /// The SenE as its setup described it: the tracker's view of it.
    sene: SenE,
    /// The last accepted request.
    last_ms: i64,
    /// The state the SenE was last told.
    active: bool,
    /// The newest accepted `seq`s, at most [`SEQ_WINDOW`].
    accepted: BTreeSet<u64>,
}

impl Session {
    fn period_ms(&self) -> u64 {
        if self.active {
            ACTIVE_PERIOD_MS
        } else {
            IDLE_PERIOD_MS
        }
    }

    fn expired(&self, now_ms: i64) -> bool {
        now_ms.saturating_sub(self.last_ms) >= idle_expiry_ms(self.period_ms())
    }
}

struct Bucket {
    tokens: f64,
    at_ms: i64,
}

impl Bucket {
    fn refill(&mut self, now_ms: i64) {
        // A clock that steps back refills nothing; the bucket waits for it.
        if now_ms > self.at_ms {
            let elapsed_s = (now_ms - self.at_ms) as f64 / 1000.0;
            self.tokens = (self.tokens + elapsed_s * RATE_PER_S).min(RATE_PER_S);
            self.at_ms = now_ms;
        }
    }
}

#[derive(Default)]
struct State {
    sessions: HashMap<String, Session>,
    buckets: HashMap<String, Bucket>,
    selection: Selection,
}

pub struct Sen2 {
    clock: Clock,
    wanted: Wanted,
    allowed: Option<HashSet<String>>,
    state: Mutex<State>,
    refusals: Refusals,
    setups: AtomicU64,
    expired: AtomicU64,
    reports_active: AtomicU64,
    reports_idle: AtomicU64,
    detections: AtomicU64,
    idle_dropped: AtomicU64,
    tracks_ignored: AtomicU64,
    replaced: Mutex<Warned>,
    tracking: Arc<Tracking>,
    /// The demo's SEN2 capture, when `main` opened one.
    capture: Option<Arc<Capture>>,
    /// The active set as last decided, for readers outside the SEN2 lock.
    active_set: Arc<ActiveSet>,
    /// Selection changes, by [`Reason`] (in [`Reason::ALL`] order).
    transitions: [AtomicU64; 5],
}

impl Sen2 {
    pub fn new(
        clock: Clock,
        wanted: Wanted,
        allowed: Option<HashSet<String>>,
        tracking: Arc<Tracking>,
    ) -> Self {
        Self {
            clock,
            wanted,
            allowed,
            state: Mutex::default(),
            refusals: Refusals::new("SEN2", &CAUSES),
            setups: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            reports_active: AtomicU64::new(0),
            reports_idle: AtomicU64::new(0),
            detections: AtomicU64::new(0),
            idle_dropped: AtomicU64::new(0),
            tracks_ignored: AtomicU64::new(0),
            replaced: Mutex::default(),
            tracking,
            capture: None,
            active_set: Arc::default(),
            transitions: Default::default(),
        }
    }

    /// Select SenEs in `mode` (`main`: [`Mode::Static`] for the demo's
    /// `static-selection`, [`Mode::Dynamic`] otherwise).
    pub fn with_selection_mode(mut self, mode: Mode) -> Self {
        self.state
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .selection = Selection::new(mode, Vec::new());
        self
    }

    /// The published active set (validation's phase, nextgsim#469 C5b2c).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn active_set(&self) -> Arc<ActiveSet> {
        self.active_set.clone()
    }

    /// SenE selection (TS 23.137 §5.2.2, [`crate::selection`]), once a tick:
    /// the live sessions' SenEs and the tracker's confirmed objects decide
    /// which SenEs are told `ACTIVE` at their next request.
    pub fn select(&self) {
        let now = (self.clock)();
        let t_ms = tracking::clock_ms(now);
        let mut st = self.state();
        let senes: Vec<SenE> = st
            .sessions
            .values()
            .filter(|s| !s.expired(now))
            .map(|s| s.sene.clone())
            .collect();
        let mut changes = st.selection.set_senes(senes);
        // Sen2.state → Tracking.inner, in the order.
        let targets: Vec<Target> = self
            .tracking
            .objects(t_ms)
            .into_iter()
            .map(|o| Target {
                object_id: o.object_id,
                position_enu_m: o.position_enu_m,
                velocity_enu_mps: o.velocity_enu_mps,
            })
            .collect();
        changes.extend(st.selection.update(t_ms, &targets));
        // Sen2.state → the published set (a leaf), so sets publish in the
        // order they were decided.
        self.active_set.set(st.selection.state());
        drop(st);
        for c in &changes {
            if let Some(i) = Reason::ALL.iter().position(|r| *r == c.reason) {
                self.transitions[i].fetch_add(1, Ordering::Relaxed);
            }
            log::info!("SENF selection {}", c.line());
        }
    }

    /// Write every accepted request and its answer to `capture`.
    pub fn with_capture(mut self, capture: Option<Arc<Capture>>) -> Self {
        self.capture = capture;
        self
    }

    /// Capture an accepted request; called with the SEN2 lock released.
    fn capture(&self, now_ms: i64, endpoint: &str, request: &Value, response: &Value) {
        if let Some(c) = &self.capture {
            c.record(now_ms, endpoint, request, response);
        }
    }

    /// Lock order: first. [`Self::directive`] calls [`Wanted`] (Nsenf's
    /// subscriptions lock) while this is held; the tracker is reached only
    /// after it is released (module doc).
    fn state(&self) -> lock_order::Ordered<'_, State> {
        lock_order::lock(&self.state, lock_order::Rank::Sen2State)
    }

    /// Answer `req` if it is a SEN2 request; `None` for any other path.
    pub fn handle(&self, req: &SbiRequest) -> Option<SbiResponse> {
        let path = req.header.uri.split('?').next().unwrap_or_default();
        let method = req.header.method.as_str();
        let (route, name): (fn(&Self, &SbiRequest) -> Result<Value, Refusal>, _) = match path {
            SETUP => (Self::setup, "setup"),
            REPORTS => (Self::report, "reports"),
            _ => return None,
        };
        if method != "POST" {
            return Some(send_method_not_allowed(method, name));
        }
        Some(match route(self, req) {
            Ok(directive) => SbiResponse::with_status(200)
                .with_json_body(&directive)
                .unwrap_or_else(|_| SbiResponse::with_status(500)),
            Err(r) => self.refuse(r),
        })
    }

    fn refuse(&self, r: Refusal) -> SbiResponse {
        self.refusals.count(r.cause, &r.detail);
        let title = match r.status {
            400 => "Bad Request",
            403 => "Forbidden",
            409 => "Conflict",
            429 => "Too Many Requests",
            _ => "Internal Server Error",
        };
        let mut problem = ProblemDetails::with_status(i32::from(r.status))
            .with_title(title)
            .with_detail(&r.detail)
            .with_cause(r.cause);
        if let Some((param, reason)) = r.param {
            problem.invalid_params = Some(vec![InvalidParam {
                param,
                reason: Some(reason.to_string()),
            }]);
        }
        let resp = SbiResponse::with_status(r.status).with_problem(&problem);
        if r.status == 429 {
            resp.with_header("Retry-After", "1")
        } else {
            resp
        }
    }

    fn body(req: &SbiRequest) -> Result<Value, Refusal> {
        req.http
            .content
            .as_deref()
            .and_then(|b| serde_json::from_str::<Value>(b).ok())
            .ok_or_else(|| Refusal::new(400, "INVALID_MSG_FORMAT", "the body is not JSON"))
    }

    /// Drop the sessions that have expired at `now_ms` (§3.3).
    fn expire(&self, st: &mut State, now_ms: i64) {
        st.sessions.retain(|id, s| {
            let keep = !s.expired(now_ms);
            if !keep {
                self.expired.fetch_add(1, Ordering::Relaxed);
                log::info!(
                    "SEN2 session of seneId {id} expired: no request for {} ms",
                    idle_expiry_ms(s.period_ms())
                );
            }
            keep
        });
    }

    /// Step 4: take a token from `sene_id`'s bucket.
    fn rate(&self, st: &mut State, sene_id: &str, now_ms: i64) -> Result<(), Refusal> {
        if !st.buckets.contains_key(sene_id) && st.buckets.len() >= MAX_BUCKETS {
            st.buckets.retain(|_, b| {
                b.refill(now_ms);
                b.tokens < RATE_PER_S
            });
        }
        let over = || {
            Refusal::new(
                429,
                "REPORT_RATE_EXCEEDED",
                format!("more than {RATE_PER_S} SEN2 requests per second from seneId {sene_id}"),
            )
        };
        if !st.buckets.contains_key(sene_id) && st.buckets.len() >= MAX_BUCKETS {
            return Err(over());
        }
        let b = st.buckets.entry(sene_id.to_string()).or_insert(Bucket {
            tokens: RATE_PER_S,
            at_ms: now_ms,
        });
        b.refill(now_ms);
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            Err(over())
        }
    }

    /// The directive for `s` at `now_ms` (§5.1), sending a command when the
    /// SenF's decision differs from what the SenE was last told.
    fn directive(&self, s: &mut Session, now_ms: i64, selected: bool) -> Value {
        let want = (self.wanted)(now_ms) && selected;
        let mut commands = Vec::new();
        if want != s.active {
            s.active = want;
            commands.push(if want {
                json!({ "type": "ACTIVATE", "reportPeriodMs": ACTIVE_PERIOD_MS })
            } else {
                json!({ "type": "DEACTIVATE" })
            });
        }
        json!({
            "state": if s.active { "ACTIVE" } else { "IDLE" },
            "reportPeriodMs": s.period_ms(),
            "commands": commands,
        })
    }

    /// §3: create or replace the SenE's session.
    fn setup(&self, req: &SbiRequest) -> Result<Value, Refusal> {
        let now = (self.clock)();
        let body = Self::body(req)?;
        let msg = sen2_check::parse_setup(&body)?;
        let id = msg.sene_id;
        let mut st = self.state();
        self.expire(&mut st, now);
        self.rate(&mut st, id, now)?;
        if self.allowed.as_ref().is_some_and(|a| !a.contains(id)) {
            return Err(Refusal::new(
                403,
                "SENE_NOT_ALLOWED",
                format!("seneId {id} may not set up"),
            ));
        }
        msg.check_ranges()?;
        match st.sessions.get(id) {
            None if st.sessions.len() >= MAX_SESSIONS => {
                return Err(Refusal::new(
                    500,
                    "INSUFFICIENT_RESOURCES",
                    format!("{MAX_SESSIONS} SEN2 sessions already exist"),
                ));
            }
            None => log::info!(
                "SEN2 session set up: seneId {id}, nci {}, position {:?} m, range {} m",
                msg.nci,
                msg.position_enu_m,
                msg.sensing_range_m
            ),
            Some(old) => {
                // Two gNBs configured with one seneId replace each other's
                // session at every request.
                let recent = now.saturating_sub(old.last_ms)
                    < i64::try_from(old.period_ms()).unwrap_or(i64::MAX);
                let warn = recent
                    .then(|| {
                        self.replaced
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .due(Instant::now())
                    })
                    .flatten();
                if let Some(n) = warn {
                    log::warn!(
                        "SEN2 setup replaced the session of seneId {id} within one report \
                         period ({n} time(s) since the last warning): two SenEs with one seneId?"
                    );
                } else {
                    log::debug!("SEN2 setup replaced the session of seneId {id}");
                }
            }
        }
        self.setups.fetch_add(1, Ordering::Relaxed);
        let mut session = Session {
            sene: SenE {
                id: id.to_string(),
                position_enu_m: msg.position_enu_m,
                sensing_range_m: msg.sensing_range_m,
            },
            last_ms: now,
            active: false,
            accepted: BTreeSet::new(),
        };
        let selected = st.selection.selects(id);
        let directive = self.directive(&mut session, now, selected);
        st.sessions.insert(id.to_string(), session);
        drop(st);
        self.capture(now, "setup", &body, &directive);
        Ok(directive)
    }

    /// §4: a report, or a poll.
    fn report(&self, req: &SbiRequest) -> Result<Value, Refusal> {
        let now = (self.clock)();
        let body = Self::body(req)?;
        let msg = sen2_check::parse_report(&body)?;
        let id = msg.sene_id;
        let mut st = self.state();
        self.expire(&mut st, now);
        self.rate(&mut st, id, now)?;
        let selected = st.selection.selects(id);
        let s = st.sessions.get_mut(id).ok_or_else(|| {
            Refusal::new(
                409,
                "SETUP_REQUIRED",
                format!("no SEN2 session for seneId {id}"),
            )
        })?;
        msg.check(s.sene.sensing_range_m, now)?;
        if s.accepted.contains(&msg.seq) {
            return Err(Refusal::at(
                400,
                "DUPLICATE_SEQ",
                ("/seq".into(), "duplicate"),
                format!("seq {} was already accepted in this session", msg.seq),
            ));
        }
        s.accepted.insert(msg.seq);
        if s.accepted.len() > SEQ_WINDOW {
            s.accepted.pop_first();
        }
        s.last_ms = now;
        let was_active = s.active;
        let directive = self.directive(s, now, selected);
        let active = (was_active && s.active).then(|| s.sene.clone());
        drop(st);
        let n = msg.detections.len() as u64;
        if let Some(sene) = active {
            self.reports_active.fetch_add(1, Ordering::Relaxed);
            self.accept(&msg, sene);
        } else {
            self.reports_idle.fetch_add(1, Ordering::Relaxed);
            self.idle_dropped.fetch_add(n, Ordering::Relaxed);
        }
        self.tracks_ignored
            .fetch_add(msg.tracks.len() as u64, Ordering::Relaxed);
        self.capture(now, "reports", &body, &directive);
        Ok(directive)
    }

    /// An accepted report of an `ACTIVE` SenE: the tracker's input, through
    /// the reorder buffer, which stamps its arrival on the shared clock. Never an IDLE poll: the
    /// tracker counts an empty report as a miss for every track the SenE
    /// covers. Called with the SEN2 lock released.
    fn accept(&self, report: &sen2_check::Report<'_>, sene: SenE) {
        let detections = report.tracker_detections();
        self.detections
            .fetch_add(detections.len() as u64, Ordering::Relaxed);
        self.tracking.push(crate::tracker::Report {
            sene,
            seq: report.seq,
            t_ms: report.t_ms,
            detections,
        });
    }

    /// The sessions live at `now_ms`.
    fn live(&self, now_ms: i64) -> usize {
        self.state()
            .sessions
            .values()
            .filter(|s| !s.expired(now_ms))
            .count()
    }

    pub fn render_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        let live = self.live((self.clock)());
        let _ = writeln!(
            out,
            "# HELP senf_sen2_sessions SEN2 sessions held (SenEs set up and not expired).\n\
             # TYPE senf_sen2_sessions gauge\n\
             senf_sen2_sessions {live}"
        );
        let counters: [(&str, &str, &AtomicU64); 4] = [
            (
                "senf_sen2_setups_total",
                "SEN2 setups accepted, new sessions and replacements.",
                &self.setups,
            ),
            (
                "senf_sen2_sessions_expired_total",
                "SEN2 sessions ended by the idle expiry.",
                &self.expired,
            ),
            (
                "senf_sen2_idle_dropped_total",
                "Detections in reports accepted while the SenE was IDLE, dropped.",
                &self.idle_dropped,
            ),
            (
                "senf_sen2_tracks_ignored_total",
                "SenE-local tracks received and ignored (sen2/v0 section 4.3).",
                &self.tracks_ignored,
            ),
        ];
        for (name, help, v) in counters {
            let _ = writeln!(
                out,
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {}",
                v.load(Ordering::Relaxed)
            );
        }
        let _ = writeln!(
            out,
            "# HELP senf_sen2_reports_total SEN2 reports accepted, by the SenE's state.\n\
             # TYPE senf_sen2_reports_total counter\n\
             senf_sen2_reports_total{{state=\"active\"}} {}\n\
             senf_sen2_reports_total{{state=\"idle\"}} {}",
            self.reports_active.load(Ordering::Relaxed),
            self.reports_idle.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP senf_sen2_detections_total Detections of ACTIVE SenEs handed to the tracker.\n\
             # TYPE senf_sen2_detections_total counter\n\
             senf_sen2_detections_total {}",
            self.detections.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP senf_selection_transitions_total SenE selection changes, by reason.\n\
             # TYPE senf_selection_transitions_total counter"
        );
        for (r, v) in Reason::ALL.iter().zip(&self.transitions) {
            let _ = writeln!(
                out,
                "senf_selection_transitions_total{{reason=\"{}\"}} {}",
                r.as_str(),
                v.load(Ordering::Relaxed)
            );
        }
        self.refusals.render(
            out,
            "senf_sen2_rejected_total",
            "SEN2 requests refused, by cause.",
        );
        if let Some(c) = &self.capture {
            c.render_metrics(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicI64};

    /// 2026-12-18T12:00:00Z, the fixtures' clock.
    const NOW_MS: i64 = crate::subscription::tests::NOW_S * 1000;

    /// A SEN2 with a settable clock and decision.
    struct Rig {
        sen2: Sen2,
        now: Arc<AtomicI64>,
        want: Arc<AtomicBool>,
        tracking: Arc<Tracking>,
    }

    fn rig_with(allowed: Option<HashSet<String>>) -> Rig {
        rig_mode(allowed, Mode::Dynamic)
    }

    fn rig_mode(allowed: Option<HashSet<String>>, mode: Mode) -> Rig {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let want = Arc::new(AtomicBool::new(false));
        let (n, w) = (now.clone(), want.clone());
        // One clock for SEN2 and the tracker pipeline, as in main.
        let clock: Clock = Arc::new(move || n.load(Ordering::SeqCst));
        let tracking = Arc::new(Tracking::new(
            crate::tracker::TrackerConfig::default(),
            clock.clone(),
        ));
        let sen2 = Sen2::new(
            clock,
            Arc::new(move |_| w.load(Ordering::SeqCst)),
            allowed,
            tracking.clone(),
        )
        .with_selection_mode(mode);
        Rig {
            sen2,
            now,
            want,
            tracking,
        }
    }

    fn rig() -> Rig {
        rig_with(None)
    }

    impl Rig {
        fn post(&self, path: &str, body: &str) -> SbiResponse {
            let req = SbiRequest::post(path).with_body(body.to_string(), "application/json");
            self.sen2.handle(&req).expect("a SEN2 path")
        }

        fn setup(&self, v: &Value) -> SbiResponse {
            self.post(SETUP, &v.to_string())
        }

        fn report(&self, v: &Value) -> SbiResponse {
            self.post(REPORTS, &v.to_string())
        }

        fn advance(&self, ms: i64) {
            self.now.fetch_add(ms, Ordering::SeqCst);
        }

        fn metrics(&self) -> String {
            let mut m = String::new();
            self.sen2.render_metrics(&mut m);
            m
        }
    }

    fn fixture(rel: &str) -> Value {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/sen2-v0")
            .join(rel);
        let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    }

    fn json(r: &SbiResponse) -> Value {
        serde_json::from_str(r.http.content.as_deref().unwrap_or("null")).unwrap()
    }

    fn ok(r: &SbiResponse) -> Value {
        assert_eq!(r.status, 200, "{:?}", r.http.content);
        json(r)
    }

    /// (status, cause, the first invalidParams param).
    fn refusal(r: &SbiResponse) -> (u16, String, Option<String>) {
        let p = json(r);
        (
            r.status,
            p["cause"].as_str().unwrap_or_default().to_string(),
            p["invalidParams"][0]["param"].as_str().map(String::from),
        )
    }

    /// A report for the fixture SenE at `seq`, stamped now, with `n`
    /// detections.
    fn report(seq: u64, n: usize) -> Value {
        let mut v = fixture("report.json");
        v["seq"] = json!(seq);
        v["tMs"] = json!(NOW_MS);
        let d = v["detections"][1].clone();
        v["detections"] = Value::Array(
            (0..n)
                .map(|i| {
                    let mut d = d.clone();
                    d["detectionId"] = json!(i);
                    d
                })
                .collect(),
        );
        v
    }

    fn set_up(r: &Rig) {
        ok(&r.setup(&fixture("setup-request.json")));
    }

    /// Every invalid fixture is refused with its manifest's status, cause and
    /// JSON pointer, sent after an accepted setup with the SenF clock at the
    /// fixtures' time; the refusal is counted and consumes no `seq`.
    #[test]
    fn every_invalid_fixture_gets_the_refusal_its_manifest_gives() {
        let manifest = fixture("invalid/manifest.json");
        let cases = manifest["cases"].as_object().unwrap();
        assert!(cases.len() >= 25);
        for (name, want) in cases {
            let r = rig();
            set_up(&r);
            let p = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/sen2-v0/invalid")
                .join(name);
            let body = std::fs::read_to_string(p).unwrap();
            let resp = r.post(want["endpoint"].as_str().unwrap(), &body);
            let got = refusal(&resp);
            let expected = (
                u16::try_from(want["status"].as_u64().unwrap()).unwrap(),
                want["cause"].as_str().unwrap().to_string(),
                want["param"].as_str().map(String::from),
            );
            assert_eq!(got, expected, "{name}");
            assert_eq!(
                resp.http.get_header("Content-Type").map(String::as_str),
                Some("application/problem+json"),
                "{name}"
            );
            let counted = format!("senf_sen2_rejected_total{{cause=\"{}\"}} 1", expected.1);
            assert!(r.metrics().contains(&counted), "{name}: {}", r.metrics());
            // No state changed: the fixtures' seq (and seq 0) is still new.
            if name.starts_with("report-") {
                ok(&r.report(&report(0, 1)));
            }
        }
    }

    /// The valid fixtures are accepted in order, with the fixture directives:
    /// IDLE after the setup, and the ACTIVATE once the SenF wants data.
    #[test]
    fn the_valid_fixtures_are_accepted_with_the_fixture_directives() {
        let r = rig();
        let d = ok(&r.setup(&fixture("setup-request.json")));
        assert_eq!(d, fixture("setup-response-idle.json"));
        assert_eq!(
            ok(&r.report(&fixture("report.json"))),
            d,
            "IDLE, no command"
        );
        r.want.store(true, Ordering::SeqCst);
        let d = ok(&r.report(&fixture("report-poll.json")));
        assert_eq!(d, fixture("directive-activate.json"));
        let steady = ok(&r.report(&fixture("report-with-tracks.json")));
        assert_eq!(steady["state"], "ACTIVE");
        assert_eq!(steady["commands"], json!([]), "a command is sent once");
        ok(&r.report(&fixture("report-after-gap.json")));
        let m = r.metrics();
        assert!(
            m.contains("senf_sen2_reports_total{state=\"active\"} 2"),
            "{m}"
        );
        assert!(
            m.contains("senf_sen2_reports_total{state=\"idle\"} 2"),
            "{m}"
        );
        let active_dets = fixture("report-with-tracks.json")["detections"]
            .as_array()
            .unwrap()
            .len()
            + fixture("report-after-gap.json")["detections"]
                .as_array()
                .unwrap()
                .len();
        let idle_dets = fixture("report.json")["detections"]
            .as_array()
            .unwrap()
            .len();
        assert!(
            m.contains(&format!("senf_sen2_detections_total {active_dets}")),
            "{m}"
        );
        assert!(
            m.contains(&format!("senf_sen2_idle_dropped_total {idle_dets}")),
            "{m}"
        );
        let tracks = fixture("report-with-tracks.json")["tracks"]
            .as_array()
            .unwrap()
            .len();
        assert!(tracks > 0);
        assert!(
            m.contains(&format!("senf_sen2_tracks_ignored_total {tracks}")),
            "{m}"
        );
        assert!(m.contains("senf_sen2_sessions 1"), "{m}");
        assert!(m.contains("senf_sen2_setups_total 1"), "{m}");
        assert!(
            m.contains("senf_sen2_rejected_total{cause=\"CLOCK_SKEW\"} 0"),
            "{m}"
        );
    }

    /// §5.1: the decision changes are sent once each, and the setup of a SenE
    /// the SenF wants active carries the ACTIVATE (a restarted gNB resumes at
    /// once).
    #[test]
    fn each_decision_is_sent_once_and_a_setup_resumes_an_active_sene() {
        let r = rig();
        r.want.store(true, Ordering::SeqCst);
        let d = ok(&r.setup(&fixture("setup-request.json")));
        assert_eq!(d, fixture("setup-response-restart-active.json"));
        assert_eq!(ok(&r.report(&report(0, 0)))["commands"], json!([]));
        r.want.store(false, Ordering::SeqCst);
        assert_eq!(
            ok(&r.report(&report(1, 2))),
            fixture("directive-deactivate.json")
        );
        let d = ok(&r.report(&report(2, 0)));
        assert_eq!(
            (d["state"].as_str(), d["commands"].clone()),
            (Some("IDLE"), json!([]))
        );
        let m = r.metrics();
        assert!(
            m.contains("senf_sen2_idle_dropped_total 2"),
            "the DEACTIVATE turn's detections: {m}"
        );
        assert!(m.contains("senf_sen2_detections_total 0"), "{m}");
    }

    /// §4.1: only a repeat is refused; a gap, and a lower `seq` that is new,
    /// are valid. A setup restarts the session's `seq`.
    #[test]
    fn only_a_repeated_seq_is_refused_until_the_next_setup() {
        let r = rig();
        set_up(&r);
        ok(&r.report(&report(5, 1)));
        let dup = r.report(&report(5, 1));
        assert_eq!(
            refusal(&dup),
            (400, "DUPLICATE_SEQ".into(), Some("/seq".into()))
        );
        ok(&r.report(&report(9, 1)));
        ok(&r.report(&report(7, 1)));
        // A refusal at step 9 does not consume its seq.
        let mut skewed = report(8, 1);
        skewed["tMs"] = json!(NOW_MS + 5_001);
        assert_eq!(refusal(&r.report(&skewed)).1, "CLOCK_SKEW");
        let mut edge = report(8, 1);
        edge["tMs"] = json!(NOW_MS - 5_000);
        ok(&r.report(&edge));
        set_up(&r);
        ok(&r.report(&report(5, 1)));
    }

    /// The session remembers the newest [`SEQ_WINDOW`] seqs.
    #[test]
    fn the_seq_window_keeps_the_newest_seqs() {
        let r = rig();
        set_up(&r);
        for seq in 0..=SEQ_WINDOW as u64 {
            // Stay under the rate.
            r.advance(50);
            let mut v = report(seq, 0);
            v["tMs"] = json!(r.now.load(Ordering::SeqCst));
            ok(&r.report(&v));
        }
        r.advance(50);
        let mut v = report(SEQ_WINDOW as u64, 0);
        v["tMs"] = json!(r.now.load(Ordering::SeqCst));
        assert_eq!(
            refusal(&r.report(&v)).1,
            "DUPLICATE_SEQ",
            "the newest is kept"
        );
        r.advance(50);
        let mut v = report(0, 0);
        v["tMs"] = json!(r.now.load(Ordering::SeqCst));
        ok(&r.report(&v));
    }

    /// §3.3: a session expires `max(10 s, 3 × reportPeriodMs)` after its last
    /// accepted request; the next report gets `409 SETUP_REQUIRED`, as does
    /// a report with no setup at all. A refused report does not keep the
    /// session alive.
    #[test]
    fn a_session_expires_after_its_idle_time_and_then_needs_a_setup() {
        assert_eq!(idle_expiry_ms(ACTIVE_PERIOD_MS), 10_000);
        assert_eq!(idle_expiry_ms(IDLE_PERIOD_MS), 10_000);
        assert_eq!(idle_expiry_ms(5_000), 15_000);
        assert_eq!(idle_expiry_ms(u64::MAX), i64::MAX);

        let r = rig();
        let none = r.report(&report(0, 0));
        assert_eq!(refusal(&none), (409, "SETUP_REQUIRED".into(), None));
        assert_eq!(json(&none)["detail"], "no SEN2 session for seneId gnb-west");
        set_up(&r);
        r.advance(9_999);
        let mut v = report(0, 0);
        v["tMs"] = json!(NOW_MS + 9_999);
        ok(&r.report(&v));
        r.advance(9_999);
        let mut bad = report(1, 0);
        bad["tMs"] = json!(0);
        assert_eq!(refusal(&r.report(&bad)).1, "CLOCK_SKEW");
        r.advance(1);
        assert!(r.metrics().contains("senf_sen2_sessions 0"));
        let mut v = report(1, 0);
        v["tMs"] = json!(NOW_MS + 9_999 * 2 + 1);
        assert_eq!(refusal(&r.report(&v)).0, 409);
        assert!(r.metrics().contains("senf_sen2_sessions_expired_total 1"));
    }

    /// §7: 32 sessions; the 33rd `seneId` gets `500 INSUFFICIENT_RESOURCES`,
    /// a held one may still set up again, and an expired one makes room.
    #[test]
    fn the_33rd_session_is_refused_until_one_expires() {
        let r = rig();
        let setup_of = |i: usize| {
            let mut v = fixture("setup-request.json");
            v["seneId"] = json!(format!("gnb-{i}"));
            v
        };
        for i in 0..MAX_SESSIONS {
            ok(&r.setup(&setup_of(i)));
        }
        let full = r.setup(&setup_of(MAX_SESSIONS));
        assert_eq!(refusal(&full), (500, "INSUFFICIENT_RESOURCES".into(), None));
        assert_eq!(json(&full)["title"], "Internal Server Error");
        ok(&r.setup(&setup_of(0)));
        r.advance(5_000);
        for i in 1..MAX_SESSIONS {
            let mut v = report(0, 0);
            v["seneId"] = json!(format!("gnb-{i}"));
            v["tMs"] = json!(NOW_MS + 5_000);
            ok(&r.report(&v));
        }
        r.advance(5_000);
        // gnb-0 (set up again at the start) has now expired.
        ok(&r.setup(&setup_of(MAX_SESSIONS)));
        assert!(r
            .metrics()
            .contains(&format!("senf_sen2_sessions {MAX_SESSIONS}")));
    }

    /// §3.3: `403 SENE_NOT_ALLOWED` for a `seneId` off the allow-list, after
    /// the format and rate steps and before the value ranges.
    #[test]
    fn a_sene_off_the_allow_list_is_refused() {
        let r = rig_with(Some(HashSet::from(["gnb-west".to_string()])));
        set_up(&r);
        let mut v = fixture("setup-request.json");
        v["seneId"] = json!("gnb-north");
        v["sensingRangeM"] = json!(0);
        let resp = r.setup(&v);
        assert_eq!(refusal(&resp), (403, "SENE_NOT_ALLOWED".into(), None));
        let want = fixture("error-403-sene-not-allowed.json");
        assert_eq!(json(&resp)["detail"], want["detail"]);
        assert_eq!(json(&resp)["title"], want["title"]);
        v["seneId"] = json!("gnb north");
        assert_eq!(
            refusal(&r.setup(&v)).1,
            "INVALID_MSG_FORMAT",
            "format first"
        );
    }

    /// The allow-list from `senf.sen2.sene_ids`.
    #[test]
    fn the_allow_list_is_read_from_the_config_root() {
        let root = |y: &str| serde_yaml::from_str::<serde_yaml::Value>(y).unwrap();
        assert_eq!(allow_list_from_root(&serde_yaml::Value::Null), Ok(None));
        assert_eq!(allow_list_from_root(&root("senf: {}")), Ok(None));
        assert_eq!(allow_list_from_root(&root("senf:\n  sen2: {}")), Ok(None));
        assert_eq!(
            allow_list_from_root(&root("senf:\n  sen2:\n    sene_ids: [gnb-west, gnb.2]")),
            Ok(Some(HashSet::from(["gnb-west".into(), "gnb.2".into()])))
        );
        assert_eq!(
            allow_list_from_root(&root("senf:\n  sen2:\n    sene_ids: []")),
            Ok(Some(HashSet::new())),
            "an empty list allows no SenE"
        );
        for bad in [
            "senf:\n  sen2:\n    sene_ids: [\"gnb west\"]",
            "senf:\n  sen2:\n    sene_ids: [7]",
            "senf:\n  sen2:\n    sene_ids: gnb-west",
            "senf:\n  sen2:\n    sene_id: [gnb-west]",
            "senf:\n  sen2:\n    capture: /x",
            "senf:\n  sen2: [gnb-west]",
        ] {
            assert!(allow_list_from_root(&root(bad)).is_err(), "{bad}");
        }
    }

    /// §7: 20 requests at once per SenE, setup and reports together, then
    /// `429 REPORT_RATE_EXCEEDED` with `Retry-After: 1`, ahead of the session
    /// step; a token returns every 50 ms. A body refused at step 3 spends no
    /// token, and one SenE's rate is not another's.
    #[test]
    fn twenty_requests_a_second_per_sene_then_429() {
        let r = rig();
        set_up(&r);
        for seq in 0..19 {
            ok(&r.report(&report(seq, 0)));
        }
        let mut junk = report(100, 0);
        junk["supi"] = json!("imsi-001010000000001");
        assert_eq!(refusal(&r.report(&junk)).1, "INVALID_MSG_FORMAT");
        let over = r.report(&report(19, 0));
        assert_eq!(refusal(&over), (429, "REPORT_RATE_EXCEEDED".into(), None));
        assert_eq!(
            over.http.get_header("Retry-After").map(String::as_str),
            Some("1")
        );
        let want = fixture("error-429-report-rate-exceeded.json");
        assert_eq!(json(&over)["detail"], want["detail"]);
        let mut other = fixture("setup-request.json");
        other["seneId"] = json!("gnb-east");
        ok(&r.setup(&other));
        r.advance(49);
        assert_eq!(refusal(&r.report(&report(19, 0))).0, 429);
        r.advance(1);
        ok(&r.report(&report(19, 0)));
        assert_eq!(refusal(&r.report(&report(20, 0))).0, 429);
        // Over the rate comes before the session step.
        let mut nobody = report(0, 0);
        nobody["seneId"] = json!("gnb-none");
        for _ in 0..20 {
            assert_eq!(refusal(&r.report(&nobody)).0, 409);
        }
        assert_eq!(refusal(&r.report(&nobody)).0, 429);
        // A clock that steps back refills nothing.
        r.advance(-10_000);
        assert_eq!(refusal(&r.report(&report(21, 0))).0, 429);
    }

    /// The rate buckets are bounded: full ones make room for a new `seneId`;
    /// with every bucket in use, a new `seneId` is refused as over the rate.
    #[test]
    fn the_rate_buckets_are_bounded() {
        let r = rig();
        let poll = |i: usize| {
            let mut v = report(0, 0);
            v["seneId"] = json!(format!("x-{i}"));
            v
        };
        for i in 0..MAX_BUCKETS {
            assert_eq!(refusal(&r.report(&poll(i))).0, 409, "{i}");
        }
        assert_eq!(refusal(&r.report(&poll(MAX_BUCKETS))).0, 429, "all in use");
        r.advance(1_000);
        for i in MAX_BUCKETS..2 * MAX_BUCKETS {
            assert_eq!(refusal(&r.report(&poll(i))).0, 409, "{i}: room made");
        }
        assert_eq!(r.sen2.state().buckets.len(), MAX_BUCKETS);
    }

    /// The error bodies carry the fixtures' status, cause, title and
    /// invalidParams for each refusal the server produces here (`detail` is
    /// human text, §6).
    #[test]
    fn the_error_bodies_match_the_error_fixtures() {
        let r = rig();
        set_up(&r);
        ok(&r.report(&report(42, 1)));
        let cases = [
            ("error-400-duplicate-seq.json", r.report(&report(42, 1))),
            (
                "error-400-too-many-detections.json",
                r.report(&report(43, 65)),
            ),
            ("error-400-clock-skew.json", {
                let mut v = report(44, 0);
                v["tMs"] = json!(NOW_MS - 5_001);
                r.report(&v)
            }),
            ("error-400-duplicate-detection-id.json", {
                let mut v = report(45, 2);
                v["detections"][1]["detectionId"] = json!(0);
                r.report(&v)
            }),
            ("error-400-value-out-of-range.json", {
                let mut v = report(46, 2);
                v["detections"][1]["azDeg"] = json!(180);
                r.report(&v)
            }),
            ("error-400-invalid-msg-format.json", {
                let mut v = report(47, 0);
                v["supi"] = json!("imsi-001010000000001");
                r.report(&v)
            }),
            ("error-409-setup-required.json", {
                r.sen2.state().sessions.clear();
                r.report(&report(48, 0))
            }),
        ];
        for (name, resp) in cases {
            let (got, want) = (json(&resp), fixture(name));
            for k in ["title", "status", "cause"] {
                assert_eq!(got[k], want[k], "{name}: {k}");
            }
            assert_eq!(
                got["invalidParams"], want["invalidParams"],
                "{name}: invalidParams"
            );
        }
    }

    /// `senf.sen2.capture_path`, next to the allow-list.
    #[test]
    fn the_capture_path_is_read_from_the_config_root() {
        let root = |y: &str| serde_yaml::from_str::<serde_yaml::Value>(y).unwrap();
        assert_eq!(capture_path_from_root(&serde_yaml::Value::Null), Ok(None));
        assert_eq!(
            capture_path_from_root(&root(
                "senf:\n  sen2:\n    sene_ids: [a]\n    capture_path: /var/log/sen2.jsonl"
            )),
            Ok(Some("/var/log/sen2.jsonl".into()))
        );
        for bad in [
            "senf:\n  sen2:\n    capture_path: \"\"",
            "senf:\n  sen2:\n    capture_path: [a]",
        ] {
            assert!(capture_path_from_root(&root(bad)).is_err(), "{bad}");
        }
    }

    /// The capture holds exactly the accepted requests with their answers:
    /// a refused one (here with a UE identity in an unknown member) is never
    /// written.
    #[test]
    fn the_capture_holds_only_accepted_requests() {
        let d = std::env::temp_dir().join(format!("senfd-sen2-capture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("sen2.jsonl");
        let mut r = rig();
        let c = Arc::new(Capture::open(&p, crate::capture::MAX_FILE_BYTES).unwrap());
        r.sen2 = r.sen2.with_capture(Some(c));
        let setup = fixture("setup-request.json");
        let answer = ok(&r.setup(&setup));
        let mut leaky = report(0, 1);
        leaky["supi"] = json!("imsi-001010000000001");
        assert_eq!(refusal(&r.report(&leaky)).1, "INVALID_MSG_FORMAT");
        let poll = fixture("report-poll.json");
        let answer2 = ok(&r.report(&poll));
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("imsi"), "{text}");
        let got: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            got,
            [
                json!({"arrivalMs": NOW_MS, "endpoint": "setup", "request": setup, "response": answer}),
                json!({"arrivalMs": NOW_MS, "endpoint": "reports", "request": poll, "response": answer2}),
            ]
        );
        assert!(r.metrics().contains("senf_sen2_captured_total 2"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The metric families of the tracker pipeline, from `/metrics`.
    fn tracker_metric(r: &Rig, name: &str) -> u64 {
        let mut m = String::new();
        r.tracking.render_metrics(&mut m);
        m.lines()
            .find_map(|l| l.strip_prefix(&format!("{name} ")))
            .unwrap_or_else(|| panic!("{name} in {m}"))
            .parse()
            .unwrap()
    }

    /// One report a period from an ACTIVE SenE seeing a still target at
    /// (63.21 m, 47.9°, 12.4°) from it: after the reorder window the tracker
    /// confirms it on the third hit (3 of 4) as Object Id 1, which Nsenf can
    /// read. The SenE handed to the tracker is the setup's.
    #[test]
    fn active_reports_reach_the_tracker_and_confirm_an_object() {
        let r = rig();
        r.want.store(true, Ordering::SeqCst);
        assert_eq!(
            ok(&r.setup(&fixture("setup-request.json")))["state"],
            "ACTIVE"
        );
        let target = fixture("report.json")["detections"][0].clone();
        let mut confirmed = Vec::new();
        for seq in 0..4u64 {
            let now = NOW_MS + seq as i64 * ACTIVE_PERIOD_MS as i64;
            r.now.store(now, Ordering::SeqCst);
            let mut v = report(seq, 0);
            v["tMs"] = json!(now);
            v["detections"] = json!([target]);
            ok(&r.report(&v));
            let held = r.tracking.tick();
            assert!(held.is_empty(), "held for the reorder window");
            r.now.store(now + 200, Ordering::SeqCst);
            for p in r.tracking.tick() {
                confirmed.extend(p.outcome.confirmed);
            }
            if seq < 2 {
                assert!(confirmed.is_empty(), "seq {seq}: not yet 3 hits");
            }
        }
        assert_eq!(confirmed, [1]);
        assert_eq!(tracker_metric(&r, "senf_tracker_reports_total"), 4);
        assert_eq!(tracker_metric(&r, "senf_tracker_tracks_confirmed_total"), 1);
        assert_eq!(tracker_metric(&r, "senf_tracker_tracks"), 1);
        let t = crate::tracking::clock_ms(r.now.load(Ordering::SeqCst));
        let objects = r.tracking.objects(t);
        assert_eq!(objects.len(), 1);
        // The target is at range 63.21 m from the SenE at (-60, 0, 10): the
        // object is within a metre of that range from it.
        let p = objects[0].position_enu_m;
        let d = ((p[0] + 60.0).powi(2) + p[1].powi(2) + (p[2] - 10.0).powi(2)).sqrt();
        assert!((d - 63.21).abs() < 1.0, "{p:?} at {d} m");
        assert!(r.metrics().contains("senf_sen2_detections_total 4"));
    }

    /// The tracker sees no IDLE poll and no IDLE detection (an empty report
    /// would count as a miss), nor the report that receives the ACTIVATE.
    #[test]
    fn idle_reports_never_reach_the_tracker() {
        let r = rig();
        set_up(&r);
        ok(&r.report(&report(0, 2)));
        ok(&r.report(&report(1, 0)));
        r.want.store(true, Ordering::SeqCst);
        assert_eq!(ok(&r.report(&report(2, 2)))["state"], "ACTIVE");
        ok(&r.report(&report(3, 0)));
        r.now.store(NOW_MS + 1_000, Ordering::SeqCst);
        let _ = r.tracking.tick();
        assert_eq!(
            tracker_metric(&r, "senf_tracker_reports_total"),
            1,
            "only seq 3, the first report of an ACTIVE SenE (an empty one is a scan)"
        );
        assert_eq!(tracker_metric(&r, "senf_sen2_late_dropped_total"), 0);
    }

    /// §4.4: a report accepted at least 200 ms after its `tMs`, or after its
    /// slot was released, is answered 200 and counted as late. Arrival and
    /// release read the one clock SEN2 reads.
    #[test]
    fn a_late_report_is_answered_and_counted() {
        let r = rig();
        r.want.store(true, Ordering::SeqCst);
        set_up(&r);
        let mut old = report(0, 1);
        old["tMs"] = json!(NOW_MS - 200);
        assert_eq!(ok(&r.report(&old))["state"], "ACTIVE");
        assert_eq!(tracker_metric(&r, "senf_sen2_late_dropped_total"), 1);
        let mut fresh = report(1, 1);
        fresh["tMs"] = json!(NOW_MS - 199);
        ok(&r.report(&fresh));
        assert_eq!(tracker_metric(&r, "senf_sen2_late_dropped_total"), 1);
        r.now.store(NOW_MS + 1, Ordering::SeqCst);
        let _ = r.tracking.tick();
        assert_eq!(tracker_metric(&r, "senf_tracker_reports_total"), 1);
        // Not too old on arrival (199 ms), but its slot went out at the tick.
        r.now.store(NOW_MS, Ordering::SeqCst);
        let mut behind = report(2, 1);
        behind["tMs"] = json!(NOW_MS - 199);
        ok(&r.report(&behind));
        assert_eq!(
            tracker_metric(&r, "senf_sen2_late_dropped_total"),
            2,
            "its slot was released"
        );
    }

    /// The lock order, checked in this (debug) build: a SEN2 request made while
    /// the tracker's lock is held panics instead of risking the deadlock.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "lock order: Sen2State taken while holding")]
    fn sen2_under_the_tracker_lock_panics() {
        let r = rig();
        let _held = r.tracking.inner();
        let _ = r.setup(&fixture("setup-request.json"));
    }

    /// The same for Nsenf calling back into SEN2 from `sensing_wanted`, which
    /// SEN2 calls under its own lock: a real deadlock in a release build.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "lock order: Sen2State taken while holding")]
    fn sen2_reentered_from_the_decision_panics() {
        let me: Arc<std::sync::OnceLock<Arc<Sen2>>> = Arc::default();
        let back = me.clone();
        let tracking = Arc::new(Tracking::new(
            crate::tracker::TrackerConfig::default(),
            Arc::new(|| NOW_MS),
        ));
        let sen2 = Arc::new(Sen2::new(
            Arc::new(|| NOW_MS),
            Arc::new(move |_| back.get().is_some_and(|s| s.live(NOW_MS) > 0)),
            None,
            tracking,
        ));
        let _ = me.set(sen2.clone());
        let req = SbiRequest::post(SETUP).with_body(
            fixture("setup-request.json").to_string(),
            "application/json",
        );
        let _ = sen2.handle(&req);
    }

    /// Only POST is served; another path under `/sen2` is not SEN2's.
    #[test]
    fn only_post_on_the_two_routes() {
        let r = rig();
        for path in [SETUP, REPORTS] {
            let get = r.sen2.handle(&SbiRequest::get(path)).expect("SEN2's");
            assert_eq!(get.status, 405, "{path}");
        }
        let q = r.post(&format!("{SETUP}?x=1"), "{}");
        assert_eq!(
            refusal(&q).1,
            "INVALID_MSG_FORMAT",
            "the query is not part of the path"
        );
        for path in [
            "/sen2/v0",
            "/sen2/v0/",
            "/sen2/v1/setup",
            "/sen2/v0/reports/1",
        ] {
            assert!(r.sen2.handle(&SbiRequest::post(path)).is_none(), "{path}");
        }
    }

    /// Set up `id` at (`e`, 0, 10) with the fixture's range (90 m).
    fn set_up_at(r: &Rig, id: &str, e: f64) -> Value {
        let mut v = fixture("setup-request.json");
        v["seneId"] = json!(id);
        v["positionEnuM"]["e"] = json!(e);
        ok(&r.setup(&v))
    }

    /// A poll from `id` at `seq`, stamped now.
    fn poll(r: &Rig, id: &str, seq: u64) -> Value {
        let mut v = report(seq, 0);
        v["seneId"] = json!(id);
        v["tMs"] = json!(r.now.load(Ordering::SeqCst));
        ok(&r.report(&v))
    }

    /// `gnb-west` (ACTIVE) sees the fixture's still target four times; the
    /// tracker confirms it as Object Id 1, about 63 m from `gnb-west`.
    fn confirm_from_west(r: &Rig) {
        let target = fixture("report.json")["detections"][0].clone();
        let start = r.now.load(Ordering::SeqCst);
        for seq in 0..4u64 {
            let now = start + seq as i64 * ACTIVE_PERIOD_MS as i64;
            r.now.store(now, Ordering::SeqCst);
            let mut v = report(seq, 0);
            v["tMs"] = json!(now);
            v["detections"] = json!([target]);
            ok(&r.report(&v));
            r.tracking.tick();
            r.now.store(now + 200, Ordering::SeqCst);
            r.tracking.tick();
        }
        let t = crate::tracking::clock_ms(r.now.load(Ordering::SeqCst));
        assert_eq!(r.tracking.objects(t).len(), 1, "confirmed");
    }

    fn transitions(r: &Rig, reason: &str) -> u64 {
        let m = r.metrics();
        let key = format!("senf_selection_transitions_total{{reason=\"{reason}\"}} ");
        m.lines()
            .find_map(|l| l.strip_prefix(key.as_str()))
            .unwrap_or_else(|| panic!("{key}: {m}"))
            .parse()
            .unwrap()
    }

    /// nextgsim#469 C5b2a: every SenE is ACTIVE while senfd searches; once
    /// the tracker confirms an object, only the SenEs it needs stay ACTIVE and
    /// the others get one `DEACTIVATE`. The change is counted and published.
    #[test]
    fn a_confirmed_track_keeps_only_the_senes_it_needs_469() {
        let r = rig();
        r.want.store(true, Ordering::SeqCst);
        for reason in Reason::ALL {
            assert_eq!(transitions(&r, reason.as_str()), 0, "{reason:?}");
        }
        assert_eq!(set_up_at(&r, "gnb-west", -60.0)["state"], "ACTIVE");
        assert_eq!(set_up_at(&r, "gnb-far", 400.0)["state"], "ACTIVE");
        r.sen2.select();
        assert_eq!(r.sen2.active_set().get(), crate::selection::SEARCHING);
        assert_eq!(transitions(&r, "track-confirmed"), 0, "no object yet");
        confirm_from_west(&r);
        r.sen2.select();
        assert_eq!(r.sen2.active_set().get(), "{gnb-west}");
        assert_eq!(transitions(&r, "track-confirmed"), 1);
        assert_eq!(poll(&r, "gnb-far", 0), fixture("directive-deactivate.json"));
        assert_eq!(poll(&r, "gnb-far", 1)["state"], "IDLE");
        let west = poll(&r, "gnb-west", 10);
        assert_eq!(
            (&west["state"], &west["commands"]),
            (&json!("ACTIVE"), &json!([]))
        );
        // Nothing changed: the next tick decides nothing.
        r.sen2.select();
        assert_eq!(transitions(&r, "track-confirmed"), 1);
        // No window open: every SenE IDLE, the selected one too.
        r.want.store(false, Ordering::SeqCst);
        assert_eq!(
            poll(&r, "gnb-west", 11),
            fixture("directive-deactivate.json")
        );
    }

    /// A SenE that sets up while a track is confirmed is IDLE until selection
    /// takes it: at once for one the object needs, never for a far one.
    #[test]
    fn a_sene_set_up_while_tracking_waits_for_selection_469() {
        let r = rig();
        r.want.store(true, Ordering::SeqCst);
        set_up(&r);
        confirm_from_west(&r);
        r.sen2.select();
        assert_eq!(
            set_up_at(&r, "gnb-near", -40.0),
            fixture("setup-response-idle.json")
        );
        assert_eq!(set_up_at(&r, "gnb-far", 400.0)["state"], "IDLE");
        r.sen2.select();
        assert_eq!(r.sen2.active_set().get(), "{gnb-west,gnb-near}");
        assert_eq!(transitions(&r, "predicted-entry"), 1);
        assert_eq!(poll(&r, "gnb-near", 0), fixture("directive-activate.json"));
        assert_eq!(poll(&r, "gnb-far", 0)["state"], "IDLE");
    }

    /// The only active SenE's session expiring is `sene-lost` and restarts
    /// the search: the SenE left is told `ACTIVATE`.
    #[test]
    fn the_last_active_sene_expiring_restarts_the_search_469() {
        let r = rig();
        r.want.store(true, Ordering::SeqCst);
        set_up(&r);
        set_up_at(&r, "gnb-far", 400.0);
        confirm_from_west(&r);
        r.sen2.select();
        assert_eq!(poll(&r, "gnb-far", 0)["state"], "IDLE");
        // gnb-far polls; gnb-west goes silent past its idle expiry.
        r.advance(9_000);
        poll(&r, "gnb-far", 1);
        r.advance(1_500);
        r.sen2.select();
        assert_eq!(transitions(&r, "sene-lost"), 1);
        assert_eq!(r.sen2.active_set().get(), "{gnb-far}");
        assert_eq!(poll(&r, "gnb-far", 2), fixture("directive-activate.json"));
    }

    /// The demo's `static-selection`: a confirmed track deselects nothing.
    #[test]
    fn static_selection_keeps_every_sene_active_469() {
        let r = rig_mode(None, Mode::Static);
        r.want.store(true, Ordering::SeqCst);
        set_up(&r);
        set_up_at(&r, "gnb-far", 400.0);
        confirm_from_west(&r);
        r.sen2.select();
        assert_eq!(r.sen2.active_set().get(), "{gnb-west,gnb-far}");
        let far = poll(&r, "gnb-far", 0);
        assert_eq!(
            (&far["state"], &far["commands"]),
            (&json!("ACTIVE"), &json!([]))
        );
        for reason in Reason::ALL {
            assert_eq!(transitions(&r, reason.as_str()), 0, "{reason:?}");
        }
    }

    /// Selection reads the tracker under the SEN2 lock, in the order: a
    /// caller holding the tracker's lock cannot select.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "lock order: Sen2State taken while holding")]
    fn select_under_the_tracker_lock_panics_469() {
        let r = rig();
        let _held = r.tracking.inner();
        r.sen2.select();
    }
}
