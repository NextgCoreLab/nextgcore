//! Nsenf_SensingService (TS 23.137 §7.3.2): the subscription resource.
//!
//! | Operation (§7.3.2) | Request |
//! |---|---|
//! | Subscribe (§7.3.2.2) | `POST /nsenf-sensing/v1/subscriptions` → 201, `Location` |
//! | Subscribe, modifying (§7.3.2.2; §6.2.2) | `PUT /nsenf-sensing/v1/subscriptions/{id}` → 200 |
//! | Unsubscribe (§7.3.2.3) | `DELETE /nsenf-sensing/v1/subscriptions/{id}` → 204 |
//! | Sensing assistance (non-normative, demo d442a only; [`crate::assistance`]) | `POST /nsenf-sensing/v1/subscriptions/{id}/assistance` → 204 |
//!
//! **Non-normative resource layout.** No Stage 3 defines Nsenf; the URIs follow
//! the TS 29.501 subscription pattern. The `{id}` is the TS's "Subscription
//! Correlation ID": 64 random bits, as 16 hex digits.
//!
//! Each Subscribe or Modify is validated ([`crate::subscription`]) and
//! authorised ([`crate::authz`]). A subscription belongs to the AF that made it:
//! its `afId`, and the verified token subject that made the request (none in a
//! deployment without tokens). Only the same subject may modify or delete it,
//! and a modification may not change the `afId`. senfd holds at most
//! [`MAX_SUBSCRIPTIONS`].
//!
//! **Assistance** (nextgsim#469 C5a2). While demo `d442a-senf-tracking` is
//! active ([`Nsenf::with_assistance`]), the owner may post ground truth to a
//! subscription. It is held on the subscription, so it goes with it, and
//! survives a Modify (the truth does not change with the request). Otherwise
//! the path is unknown: `None`, and senfd's generic 404.
//!
//! **Notify (§7.3.2.4)**, through [`crate::notify`]; [`Nsenf::tick`] runs every
//! [`TICK`]:
//! - `PERIODIC`: a report every `periodMs` from the window start, at most
//!   `maxReports` of them. A late tick skips the missed periods rather than send
//!   a burst. `objects` holds the confirmed objects in the target area
//!   ([`crate::report`]) once [`Nsenf::with_sensing`] gave senfd its tracker and
//!   the frame's origin; without them, or with no object in the area, it is
//!   empty, which is a valid result (TS 23.137 l.330).
//! - `ONE_TIME`: one report at `reportTime`, or at the window start.
//! - `EVENT_TRIGGERED` (nextgsim#469 C5b2b): one Notify per area event, while
//!   the window is open. Each event condition watches its area
//!   ([`crate::area_events`]: horizontal, with a 1.5 m hysteresis band each
//!   way) over every confirmed object of the tick's tracker read, not only
//!   those in the target area: the condition's area is authorised in its own
//!   right. The Notify is
//!   `{notificationCorrelationId, reportId, event: {type, objectId, eventTime}}`:
//!   `type` the condition's (`OBJECT_ENTERING_AREA` or
//!   `OBJECT_LEAVING_AREA`), `objectId` the decimal Object Id an S-P report
//!   uses, `eventTime` the tick's time; `reportId` is the same counter as a
//!   report's. senfd logs each as `SENF event=<ENTERING|LEAVING> obj=<id>
//!   area=<name>`, the name the condition's `areaName` (non-normative,
//!   [`crate::subscription::EventCondition`]) or else its index in
//!   `eventConditions`. Without [`Nsenf::with_sensing`] the subscription is
//!   accepted and reports no events, as an S-P report then carries no
//!   objects. A Modify keeps the watch state of each area it keeps (so an
//!   object already inside is not reported again) and starts the others
//!   afresh; the watches go with the subscription.
//! - At the end of the sensing time window senfd removes the subscription and
//!   sends a termination Notify with `terminationCause`
//!   [`TERMINATION_CAUSE`] (non-normative). This also runs at each Subscribe, so
//!   an ended subscription never counts against the bound. Authorisation
//!   requires the window to lie inside the AF's allowed period and that data is
//!   static, so the allowed period cannot lapse first.
//! - A Modify restarts the schedule (and the `maxReports` count) from the new
//!   request; `reportId` keeps counting. An Unsubscribe discards the
//!   subscription's waiting notifications.
//!
//! **The per-Notify hook** (C4b2; C5b2c's validation, demo d442a, is the
//! user): [`NotifyHook::on_report`]
//! runs once for each S-P report as it is built, with exactly the objects it
//! carries, [`NotifyHook::on_end`] once when a subscription ends (its
//! window, or an Unsubscribe), and [`NotifyHook::on_truth`] after each accepted
//! assistance POST. All run while `Nsenf.subs` is held: a hook
//! must not take `Sen2.state` or `Nsenf.subs` ([`crate::lock_order`]), does no
//! I/O beyond logging, and never blocks.
//!
//! **The tracker read.** A tick that has a tracker reads it once, with
//! [`Tracking::report`], *before* it takes `Nsenf.subs`; the two locks never
//! nest on this path, and `report` panics in a debug build if they do. The
//! snapshot is taken every tick (50 ms) whether or not a report is due: a few
//! tracks propagated twice, far cheaper than a second pass over the
//! subscriptions to find out.

use crate::area::Polygon;
use crate::area_events::{AreaEnu, AreaWatch, Crossing};
use crate::assistance::{self, TruthStore};
use crate::authz::{Authorizer, Denied};
use crate::geo::{polygon_enu, GeoOrigin};
use crate::lock_order;
use crate::notify::{Notification, Notifier};
use crate::refusals::Refusals;
use crate::report;
use crate::subscription::{self, EventKind, ReportingMode, Subscription};
use crate::tracker::SenE;
pub use crate::tracking::ReportedObject;
use crate::tracking::{self, Tracking};
use nextgcore_sbi::message::{InvalidParam, ProblemDetails, SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_error, send_method_not_allowed};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The subscriptions collection.
pub const COLLECTION: &str = "/nsenf-sensing/v1/subscriptions";
/// The most subscriptions senfd holds (nextgsim#469 plan §7.10).
pub const MAX_SUBSCRIPTIONS: usize = 16;
/// How often [`Nsenf::tick`] runs: the jitter of a report's send time.
pub const TICK: Duration = Duration::from_millis(50);
/// The termination cause at the end of the sensing time window (non-normative;
/// §7.3.2.4 asks for "a failure/termination cause" without naming any).
pub const TERMINATION_CAUSE: &str = "SENSING_TIME_WINDOW_ENDED";
/// Every cause a request can be refused with, for the rejection counter's
/// stable series.
const CAUSES: [&str; 12] = [
    "INVALID_MSG_FORMAT",
    "MANDATORY_IE_MISSING",
    "MANDATORY_IE_INCORRECT",
    "OPTIONAL_IE_INCORRECT",
    "AF_NOT_ALLOWED",
    "NOTIFICATION_TARGET_NOT_ALLOWED",
    "SENSING_TYPE_NOT_ALLOWED",
    "AREA_NOT_ALLOWED",
    "TIME_NOT_ALLOWED",
    "NOT_SUBSCRIPTION_OWNER",
    "MODIFICATION_NOT_ALLOWED",
    "INSUFFICIENT_RESOURCES",
];

/// A held subscription. Not `Clone`: its truth store (up to 10 000 samples)
/// is never copied, only read in place.
#[derive(Debug)]
pub struct Stored {
    pub sub: Subscription,
    /// The verified token subject of the request that created it.
    pub subject: Option<String>,
    /// The body as the AF sent it, returned on Subscribe and Modify.
    pub body: Value,
    /// When the next report is due (epoch ms); `None` when none is scheduled.
    pub next_report_ms: Option<i64>,
    /// The `reportId` of the next report: 0, 1, ... for the subscription's life.
    pub next_report_id: u64,
    /// Reports scheduled since the Subscribe or the last Modify (`maxReports`).
    pub reports: u64,
    /// The AF's ground truth (assistance), for validation only.
    pub truth: TruthStore,
    /// The target area in the tracking frame, set at Subscribe and Modify
    /// when senfd has an origin ([`Nsenf::with_sensing`]).
    pub target_enu: Option<Polygon>,
    /// An S-E subscription's watches, one per event condition, in order;
    /// none for any other mode or without an origin.
    pub watches: Vec<Watch>,
    /// Every requested area (the target area and each event condition's) in
    /// the tracking frame, for SenE selection; `None` when one is not known.
    pub areas: Option<Vec<AreaEnu>>,
}

/// One S-E event condition's watch over the tracked objects.
#[derive(Debug, Clone)]
pub struct Watch {
    /// The crossing the condition asks for.
    pub kind: Crossing,
    /// The condition's area as the AF sent it: a Modify that keeps it keeps
    /// the watch's state.
    pub area: Polygon,
    /// What the log line calls it: the `areaName`, or the condition's index.
    pub label: String,
    watch: AreaWatch,
}

impl Stored {
    fn new(sub: Subscription, subject: Option<String>, body: Value, now_ms: i64) -> Self {
        Self {
            next_report_ms: first_report_ms(&sub, now_ms),
            sub,
            subject,
            body,
            next_report_id: 0,
            reports: 0,
            truth: TruthStore::default(),
            target_enu: None,
            watches: Vec::new(),
            areas: None,
        }
    }

    /// Whether the sensing time window is open at `now_ms`.
    fn open(&self, now_ms: i64) -> bool {
        let (start, end) = self.sub.window_s;
        start.saturating_mul(1000) <= now_ms && now_ms < end.saturating_mul(1000)
    }

    /// An S-E Notify: `crossing` of `object` at `t_ms`.
    fn event(&self, crossing: Crossing, object: u64, t_ms: u64) -> Notification {
        Notification {
            notification_uri: self.sub.notification_target_address.clone(),
            body: json!({
                "notificationCorrelationId": self.sub.notification_correlation_id,
                "reportId": self.next_report_id,
                "event": {
                    "type": crossing.wire(),
                    "objectId": object.to_string(),
                    "eventTime": report::rfc3339_ms(t_ms),
                },
            }),
            what: "event",
        }
    }

    /// Run the watches over `at`, the objects tracked now, queueing a Notify
    /// for each crossing a condition asks for. Only while the window is open.
    fn events(
        &mut self,
        id: &str,
        at: &[(u64, [f64; 2])],
        t_ms: u64,
        now_ms: i64,
        out: &mut Outbox,
    ) {
        if self.watches.is_empty() || self.sub.window_s.0.saturating_mul(1000) > now_ms {
            return;
        }
        let mut fired = Vec::new();
        for w in &mut self.watches {
            for (object, crossing) in w.watch.update(at) {
                if crossing == w.kind {
                    fired.push((crossing, object, w.label.clone()));
                }
            }
        }
        for (crossing, object, label) in fired {
            log::info!("{}", event_line(crossing, object, &label));
            out.push((id.to_string(), self.event(crossing, object, t_ms)));
            self.next_report_id += 1;
        }
    }

    fn report(&self, objects: Vec<Value>) -> Notification {
        Notification {
            notification_uri: self.sub.notification_target_address.clone(),
            body: json!({
                "notificationCorrelationId": self.sub.notification_correlation_id,
                "reportId": self.next_report_id,
                "objects": objects,
            }),
            what: "report",
        }
    }

    /// The objects of `all` this subscription reports: none without a target
    /// area in the tracking frame.
    fn in_scope(
        &self,
        origin: GeoOrigin,
        geoid_height_m: f64,
        all: &[ReportedObject],
    ) -> Vec<ReportedObject> {
        let Some(target) = &self.target_enu else {
            return Vec::new();
        };
        all.iter()
            .filter(|o| {
                report::in_scope(
                    origin,
                    target,
                    self.sub.altitude,
                    geoid_height_m,
                    &o.estimate,
                )
            })
            .copied()
            .collect()
    }

    fn termination(&self) -> Notification {
        Notification {
            notification_uri: self.sub.notification_target_address.clone(),
            body: json!({
                "notificationCorrelationId": self.sub.notification_correlation_id,
                "terminationCause": TERMINATION_CAUSE,
            }),
            what: "termination",
        }
    }

    /// Move the schedule past a report that was due at `due`.
    fn advance(&mut self, due: i64, now_ms: i64) {
        self.next_report_id += 1;
        self.reports += 1;
        self.next_report_ms = match self.sub.mode {
            ReportingMode::Periodic {
                period_ms,
                max_reports,
            } if max_reports.is_none_or(|m| self.reports < m) => {
                let period = i64::try_from(period_ms).unwrap_or(i64::MAX).max(1);
                // The next slot on the grid after now: no burst after a late tick.
                let missed = now_ms.saturating_sub(due) / period;
                Some(due.saturating_add(period.saturating_mul(missed + 1)))
            }
            _ => None,
        };
    }
}

/// The log line of an S-E event: `SENF event=<ENTERING|LEAVING> obj=<id>
/// area=<label>`, the label a validated `areaName` or an index.
fn event_line(crossing: Crossing, object: u64, label: &str) -> String {
    format!("SENF event={} obj={object} area={label}", crossing.word())
}

/// When a subscription's first report is due: the window start (or now, if
/// later); `reportTime` for a one-time report; none for an event-triggered one.
fn first_report_ms(sub: &Subscription, now_ms: i64) -> Option<i64> {
    let start = sub.window_s.0.saturating_mul(1000).max(now_ms);
    match sub.mode {
        ReportingMode::Periodic { .. }
        | ReportingMode::OneTime {
            report_time_s: None,
        } => Some(start),
        ReportingMode::OneTime {
            report_time_s: Some(t),
        } => Some(t.saturating_mul(1000).max(now_ms)),
        ReportingMode::EventTriggered { .. } => None,
    }
}

/// The clock, in epoch milliseconds; a test sets its own.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
    })
}

/// Notifications to queue, while the subscription lock is held (lock order:
/// subscriptions, then the notifier's queues).
type Outbox = Vec<(String, Notification)>;

/// Called by [`Nsenf`] at each S-P report and at each subscription's end (C5's
/// validation is the user).
///
/// **It runs while `Nsenf.subs` is held**, so every subscription request and
/// the 50 ms tick wait for it. An implementation:
/// - must not take `Sen2.state` or `Nsenf.subs` (a debug build panics, see
///   [`crate::lock_order`]); reading the tracker's objects is allowed;
/// - does no I/O beyond logging: no sockets, files, or channel sends that can
///   wait;
/// - never blocks or awaits, and stays cheap: a map lookup and a few lines of
///   arithmetic per object, not a search over history.
pub trait NotifyHook: Send + Sync {
    /// One S-P report of subscription `sub_id`, as it is built: `report_id` is
    /// its `reportId`, `t_ms` the time its objects are at, and `objects`
    /// exactly what it carries (possibly none).
    fn on_report(
        &self,
        sub_id: &str,
        stored: &Stored,
        report_id: u64,
        t_ms: u64,
        objects: &[ReportedObject],
    );
    /// Subscription `sub_id` ended: its window is over, or it was deleted.
    /// `stored` is the subscription as it ended, its truth included (C5b2c
    /// settles its last epochs against it).
    fn on_end(&self, sub_id: &str, stored: &Stored);
    /// Subscription `sub_id` accepted assistance truth at `now_ms` (C5b2c
    /// settles the epochs it now covers, without waiting for the next report).
    /// It runs under `Nsenf.subs` (rank `NsenfSubs`). It must not call
    /// `Tracking::report` (a debug build panics there) or read tracks with
    /// `objects`: a hook that needs tracks takes a snapshot before the lock,
    /// as the tick does. It may reach the Tracking lock (the next rank) only
    /// through the validation's epoch sink, `Tracking::record_epoch`, so an
    /// assistance POST can wait for one tracker step. The default does
    /// nothing.
    fn on_truth(&self, _sub_id: &str, _stored: &Stored, _now_ms: u64) {}
}

/// Where S-P reports' objects come from: the tracker, and the origin of its
/// frame.
struct Sensing {
    tracking: Arc<Tracking>,
    origin: GeoOrigin,
    /// The geoid's height above the ellipsoid there, metres, when configured.
    geoid_height_m: Option<f64>,
}

/// The Nsenf service state.
pub struct Nsenf {
    authz: Authorizer,
    clock: Clock,
    subs: Mutex<HashMap<String, Stored>>,
    refusals: Refusals,
    notifier: Arc<Notifier>,
    terminated: AtomicU64,
    /// Whether the assistance route is served (demo d442a active).
    assistance: bool,
    assistance_samples: AtomicU64,
    assistance_pruned: AtomicU64,
    sensing: Option<Sensing>,
    hook: Option<Arc<dyn NotifyHook>>,
}

/// A refusal: status, cause, detail, and the offending member if any.
struct Refusal {
    status: u16,
    cause: &'static str,
    detail: String,
    param: Option<(String, String)>,
}

impl Refusal {
    fn new(status: u16, cause: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            cause,
            detail: detail.into(),
            param: None,
        }
    }
}

impl From<subscription::Invalid> for Refusal {
    fn from(e: subscription::Invalid) -> Self {
        Self {
            status: 400,
            cause: e.cause,
            detail: format!("{} {}", display_pointer(&e.pointer), e.reason),
            param: Some((e.pointer, e.reason)),
        }
    }
}

impl From<Denied> for Refusal {
    fn from(d: Denied) -> Self {
        Self::new(403, d.cause(), "the AF is not authorised for this request")
    }
}

fn display_pointer(p: &str) -> &str {
    if p.is_empty() {
        "the body"
    } else {
        p
    }
}

fn title(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    }
}

impl Nsenf {
    pub fn new(authz: Authorizer, clock: Clock, notifier: Arc<Notifier>) -> Self {
        Self {
            authz,
            clock,
            subs: Mutex::new(HashMap::new()),
            refusals: Refusals::new("Nsenf", &CAUSES),
            notifier,
            terminated: AtomicU64::new(0),
            assistance: false,
            assistance_samples: AtomicU64::new(0),
            assistance_pruned: AtomicU64::new(0),
            sensing: None,
            hook: None,
        }
    }

    /// Report the tracker's objects (C4b2): `origin` places the tracking frame,
    /// so target areas and locations can be converted. Without it reports
    /// carry no objects.
    pub fn with_sensing(mut self, tracking: Arc<Tracking>, origin: GeoOrigin) -> Self {
        self.sensing = Some(Sensing {
            tracking,
            origin,
            geoid_height_m: None,
        });
        self
    }

    /// The geoid's height above the WGS-84 ellipsoid in the sensing area
    /// (`senf.tracking.origin.geoid_height`). Without it an `altitudeRange`,
    /// which is above sea level, is refused. After [`Self::with_sensing`].
    pub fn with_geoid_height(mut self, height_m: Option<f64>) -> Self {
        if let Some(s) = &mut self.sensing {
            s.geoid_height_m = height_m;
        }
        self
    }

    /// Every area of `sub` in the tracking frame; `None` without an origin or
    /// when one has no extent there.
    fn areas(&self, sub: &Subscription) -> Option<Vec<AreaEnu>> {
        let origin = self.sensing.as_ref()?.origin;
        sub.areas()
            .map(|a| AreaEnu::new(polygon_enu(&origin, a)).ok())
            .collect()
    }

    /// Call `hook` at each S-P report and each subscription's end.
    #[cfg_attr(not(any(test, feature = "demo-d442a-senf-tracking")), allow(dead_code))] // the validation hook
    pub fn with_notify_hook(mut self, hook: Arc<dyn NotifyHook>) -> Self {
        self.hook = Some(hook);
        self
    }

    /// `sub`'s watches, if it is an S-E and senfd has an origin. A condition
    /// whose area is one of `old`'s keeps that watch's state.
    fn watches(&self, id: &str, sub: &Subscription, old: &[Watch]) -> Vec<Watch> {
        let (Some(sensing), ReportingMode::EventTriggered { conditions }) =
            (&self.sensing, &sub.mode)
        else {
            return Vec::new();
        };
        let mut watches = Vec::with_capacity(conditions.len());
        for (i, c) in conditions.iter().enumerate() {
            let watch = match old.iter().find(|w| w.area == c.area) {
                Some(w) => w.watch.clone(),
                None => match AreaEnu::new(polygon_enu(&sensing.origin, &c.area)) {
                    Ok(a) => AreaWatch::new(a),
                    Err(e) => {
                        // area.rs refuses a degenerate polygon, so only one too
                        // small for the frame's precision gets here.
                        log::warn!(
                            "Nsenf subscription {id}: event condition {i} has no extent in the \
                             tracking frame ({e:?}); it reports no events"
                        );
                        continue;
                    }
                },
            };
            watches.push(Watch {
                kind: match c.kind {
                    EventKind::ObjectEnteringArea => Crossing::Entering,
                    EventKind::ObjectLeavingArea => Crossing::Leaving,
                },
                area: c.area.clone(),
                label: c.name.clone().unwrap_or_else(|| i.to_string()),
                watch,
            });
        }
        watches
    }

    /// `sub`'s target area in the tracking frame, if senfd has an origin.
    fn target_enu(&self, sub: &Subscription) -> Option<Polygon> {
        self.sensing
            .as_ref()
            .map(|s| report::target_enu(&s.origin, sub))
    }

    /// Serve the assistance route; `main` turns it on only while demo
    /// `d442a-senf-tracking` is active.
    pub fn with_assistance(mut self, on: bool) -> Self {
        self.assistance = on;
        self
    }

    /// Send what is due: reports, and terminations of ended windows. Must run
    /// inside a Tokio runtime; senfd calls it every [`TICK`].
    pub fn tick(&self) {
        let now = (self.clock)();
        let t_ms = tracking::clock_ms(now);
        // The tracker first, with no lock held, then the subscriptions: the
        // two never nest here (module doc, "The tracker read").
        let all = self.sensing.as_ref().map(|s| s.tracking.report(t_ms));
        // The S-E watches' view of it: each object's horizontal position.
        let at: Vec<(u64, [f64; 2])> = all
            .iter()
            .flatten()
            .map(|o| {
                let [e, n, _] = o.estimate.position_enu_m;
                (o.estimate.object_id, [e, n])
            })
            .collect();
        let mut out = Outbox::new();
        let mut subs = self.subs();
        self.expire(&mut subs, now, &mut out);
        for (id, s) in subs.iter_mut() {
            s.events(id, &at, t_ms, now, &mut out);
            let Some(due) = s.next_report_ms.filter(|due| *due <= now) else {
                continue;
            };
            let objects = match (&self.sensing, &all) {
                (Some(sensing), Some(all)) => {
                    // Without a geoid height no altitudeRange was accepted.
                    s.in_scope(sensing.origin, sensing.geoid_height_m.unwrap_or(0.0), all)
                }
                _ => Vec::new(),
            };
            if let Some(hook) = &self.hook {
                hook.on_report(id, s, s.next_report_id, t_ms, &objects);
            }
            let json = match &self.sensing {
                Some(sensing) => objects
                    .iter()
                    .map(|o| report::object_json(sensing.origin, o))
                    .collect(),
                None => Vec::new(),
            };
            out.push((id.clone(), s.report(json)));
            s.advance(due, now);
        }
        // Queued under the lock, so an Unsubscribe that takes it next discards
        // these reports and none reaches the AF after its 204.
        self.send(out);
    }

    /// Remove the subscriptions whose window has ended, queueing a termination
    /// Notify for each.
    fn expire(&self, subs: &mut HashMap<String, Stored>, now_ms: i64, out: &mut Outbox) {
        subs.retain(|id, s| {
            let live = s.sub.window_s.1.saturating_mul(1000) > now_ms;
            if !live {
                log::info!(
                    "Nsenf subscription {id} ended: its sensing time window is over \
                     (termination Notify {TERMINATION_CAUSE} queued)"
                );
                self.terminated.fetch_add(1, Ordering::Relaxed);
                out.push((id.clone(), s.termination()));
                if let Some(hook) = &self.hook {
                    hook.on_end(id, s);
                }
            }
            live
        });
    }

    fn send(&self, out: Outbox) {
        for (id, n) in out {
            self.notifier.enqueue(&id, n);
        }
    }

    /// Lock order: after `Sen2.state` (SEN2 asks [`Self::sensing_wanted`]
    /// while holding it), before `Tracking.inner`. Never call into SEN2 while
    /// this is held.
    fn subs(&self) -> lock_order::Ordered<'_, HashMap<String, Stored>> {
        lock_order::lock(&self.subs, lock_order::Rank::NsenfSubs)
    }

    /// The number of subscriptions held.
    pub fn len(&self) -> usize {
        self.subs().len()
    }

    /// Whether the SenF wants sensing data at `now_ms`: some subscription's
    /// sensing time window is open. SEN2 turns its SenEs ACTIVE on it.
    pub fn sensing_wanted(&self, now_ms: i64) -> bool {
        self.subs().values().any(|s| s.open(now_ms))
    }

    /// Those of `senes` that cover part of an area requested by a subscription
    /// whose sensing time window is open at `now_ms` (TS 23.137 §5.2.2): the
    /// area lies within the sensing range, measured on the ground. `None` when
    /// that cannot be told: no window is open, or senfd has no origin.
    pub fn covering(&self, now_ms: i64, senes: &[SenE]) -> Option<BTreeSet<String>> {
        let subs = self.subs();
        let mut areas = Vec::new();
        for s in subs.values().filter(|s| s.open(now_ms)) {
            areas.extend(s.areas.as_ref()?);
        }
        if areas.is_empty() {
            return None;
        }
        let covers = |s: &&SenE| {
            let [e, n, _] = s.position_enu_m;
            areas
                .iter()
                .any(|a| a.signed_distance([e, n]) >= -s.sensing_range_m)
        };
        Some(senes.iter().filter(covers).map(|s| s.id.clone()).collect())
    }

    /// Answer `req` if it is an Nsenf request; `None` for any other path.
    pub fn handle(&self, req: &SbiRequest) -> Option<SbiResponse> {
        let path = req.header.uri.split('?').next().unwrap_or_default();
        let method = req.header.method.as_str();
        let rest = path.strip_prefix(COLLECTION)?;
        let resp = if rest.is_empty() {
            match method {
                "POST" => self.subscribe(req),
                _ => send_method_not_allowed(method, "subscriptions"),
            }
        } else {
            let rest = rest.strip_prefix('/')?;
            let (id, sub_resource) = match rest.split_once('/') {
                Some((id, r)) => (id, Some(r)),
                None => (rest, None),
            };
            if id.is_empty() {
                return None;
            }
            match sub_resource {
                None => match method {
                    "PUT" => self.modify(id, req),
                    "DELETE" => self.unsubscribe(id, req),
                    _ => send_method_not_allowed(method, "subscriptions/{subscriptionId}"),
                },
                Some("assistance") if self.assistance => match method {
                    "POST" => self.assist(id, req),
                    _ => {
                        send_method_not_allowed(method, "subscriptions/{subscriptionId}/assistance")
                    }
                },
                Some(_) => return None,
            }
        };
        Some(resp)
    }

    fn refuse(&self, r: Refusal) -> SbiResponse {
        self.refusals.count(r.cause, &r.detail);
        let mut problem = ProblemDetails::with_status(i32::from(r.status))
            .with_title(title(r.status))
            .with_detail(r.detail)
            .with_cause(r.cause);
        if let Some((param, reason)) = r.param {
            problem.invalid_params = Some(vec![InvalidParam {
                param,
                reason: Some(reason),
            }]);
        }
        SbiResponse::with_status(r.status).with_problem(&problem)
    }

    fn body(req: &SbiRequest) -> Result<Value, Refusal> {
        req.http
            .content
            .as_deref()
            .and_then(|b| serde_json::from_str::<Value>(b).ok())
            .ok_or_else(|| Refusal::new(400, "INVALID_MSG_FORMAT", "the body is not JSON"))
    }

    /// Validate a Subscribe or Modify body.
    fn validate(&self, req: &SbiRequest) -> Result<(Subscription, Value), Refusal> {
        let body = Self::body(req)?;
        let sub = subscription::parse(&body, (self.clock)().div_euclid(1000))?;
        let geoid_unknown = self
            .sensing
            .as_ref()
            .is_some_and(|s| s.geoid_height_m.is_none());
        if sub.altitude.is_some() && geoid_unknown {
            return Err(Refusal {
                status: 400,
                cause: "OPTIONAL_IE_INCORRECT",
                detail: "altitudeRange is above sea level, and this SenF has no geoid height \
                         for the area (senf.tracking.origin.geoid_height)"
                    .into(),
                param: Some(("/altitudeRange".into(), "not supported here".into())),
            });
        }
        Ok((sub, body))
    }

    fn authorize(&self, sub: &Subscription, req: &SbiRequest) -> Result<(), Refusal> {
        Ok(self.authz.authorize(sub, req.oauth2_subject.as_deref())?)
    }

    /// The owner check for Modify, Unsubscribe and assistance: the request's
    /// verified token subject must be the one that created the subscription.
    fn owned(&self, subject: Option<&str>, req: &SbiRequest) -> Result<(), Refusal> {
        if subject == req.oauth2_subject.as_deref() {
            Ok(())
        } else {
            Err(Refusal::new(
                403,
                "NOT_SUBSCRIPTION_OWNER",
                "the subscription belongs to another consumer",
            ))
        }
    }

    fn subscribe(&self, req: &SbiRequest) -> SbiResponse {
        let (sub, body) = match self
            .validate(req)
            .and_then(|(sub, body)| self.authorize(&sub, req).map(|()| (sub, body)))
        {
            Ok(v) => v,
            Err(r) => return self.refuse(r),
        };
        let now = (self.clock)();
        let mut out = Outbox::new();
        let id = {
            let mut subs = self.subs();
            self.expire(&mut subs, now, &mut out);
            self.send(out);
            if subs.len() >= MAX_SUBSCRIPTIONS {
                drop(subs);
                return self.refuse(Refusal::new(
                    500,
                    "INSUFFICIENT_RESOURCES",
                    format!("senfd holds the maximum of {MAX_SUBSCRIPTIONS} subscriptions"),
                ));
            }
            let id = loop {
                let id = format!("{:016x}", rand::random::<u64>());
                if !subs.contains_key(&id) {
                    break id;
                }
            };
            log::info!(
                "Nsenf subscription {id} created: afId={} type={} mode={}",
                sub.af_id,
                sub.sensing_type.as_str(),
                sub.mode.label()
            );
            let mut stored = Stored::new(sub, req.oauth2_subject.clone(), body.clone(), now);
            stored.target_enu = self.target_enu(&stored.sub);
            stored.areas = self.areas(&stored.sub);
            stored.watches = self.watches(&id, &stored.sub, &[]);
            subs.insert(id.clone(), stored);
            id
        };
        SbiResponse::with_status(201)
            .with_header("Location", format!("{COLLECTION}/{id}"))
            .with_json_body(&body)
            .unwrap_or_else(|_| SbiResponse::with_status(201))
    }

    fn not_found(&self) -> SbiResponse {
        // Not a refusal of a well-formed request: no counter, as for any 404.
        send_error(
            404,
            "Not Found",
            "no such subscription",
            Some("SUBSCRIPTION_NOT_FOUND"),
        )
    }

    fn modify(&self, id: &str, req: &SbiRequest) -> SbiResponse {
        // Only what the checks need: the truth store is never copied.
        let Some((af_id, subject)) = self
            .subs()
            .get(id)
            .map(|s| (s.sub.af_id.clone(), s.subject.clone()))
        else {
            return self.not_found();
        };
        if let Err(r) = self.owned(subject.as_deref(), req) {
            return self.refuse(r);
        }
        let (sub, body) = match self.validate(req) {
            Ok(v) => v,
            Err(r) => return self.refuse(r),
        };
        // The afId names the owner, so it is checked before authorising the
        // modified request: a change is refused even toward an authorised AF.
        if sub.af_id != af_id {
            return self.refuse(Refusal {
                status: 403,
                cause: "MODIFICATION_NOT_ALLOWED",
                detail: "afId cannot change".into(),
                param: Some(("/afId".into(), "differs from the subscription's".into())),
            });
        }
        if let Err(r) = self.authorize(&sub, req) {
            return self.refuse(r);
        }
        {
            let mut subs = self.subs();
            let Some(slot) = subs.get_mut(id) else {
                drop(subs);
                return self.not_found(); // unsubscribed meanwhile
            };
            log::info!(
                "Nsenf subscription {id} modified: type={} mode={}",
                sub.sensing_type.as_str(),
                sub.mode.label()
            );
            slot.next_report_ms = first_report_ms(&sub, (self.clock)());
            slot.reports = 0;
            slot.target_enu = self.target_enu(&sub);
            slot.areas = self.areas(&sub);
            slot.watches = self.watches(id, &sub, &slot.watches);
            slot.sub = sub;
            slot.body = body.clone();
        }
        SbiResponse::with_status(200)
            .with_json_body(&body)
            .unwrap_or_else(|_| SbiResponse::with_status(200))
    }

    fn unsubscribe(&self, id: &str, req: &SbiRequest) -> SbiResponse {
        let mut subs = self.subs();
        let Some(stored) = subs.get(id) else {
            drop(subs);
            return self.not_found();
        };
        if let Err(r) = self.owned(stored.subject.as_deref(), req) {
            drop(subs);
            return self.refuse(r);
        }
        let gone = subs.remove(id);
        // Under the lock: no tick can queue a report for it after this.
        self.notifier.forget(id);
        if let (Some(hook), Some(gone)) = (&self.hook, &gone) {
            hook.on_end(id, gone);
        }
        drop(subs);
        log::info!("Nsenf subscription {id} deleted");
        SbiResponse::with_status(204)
    }

    /// Sensing assistance: the owner posts ground truth to the subscription's
    /// store ([`crate::assistance`]). The owner is checked before the body, as
    /// for Modify, so another consumer learns nothing about it.
    fn assist(&self, id: &str, req: &SbiRequest) -> SbiResponse {
        let Some(subject) = self.subs().get(id).map(|s| s.subject.clone()) else {
            return self.not_found();
        };
        if let Err(r) = self.owned(subject.as_deref(), req) {
            return self.refuse(r);
        }
        let now = (self.clock)();
        let batch =
            match Self::body(req).and_then(|b| assistance::parse(&b, now).map_err(Refusal::from)) {
                Ok(b) => b,
                Err(r) => return self.refuse(r),
            };
        let added = {
            let mut subs = self.subs();
            let Some(slot) = subs.get_mut(id) else {
                drop(subs);
                return self.not_found(); // unsubscribed meanwhile
            };
            let first = slot.truth.is_empty();
            let added = slot.truth.insert(&batch, now).map_err(|full| {
                Refusal::new(
                    500,
                    "INSUFFICIENT_RESOURCES",
                    format!(
                        "the subscription's truth would hold {} samples, over {}",
                        full.would_hold,
                        assistance::MAX_SAMPLES
                    ),
                )
            });
            if first && added.is_ok() {
                log::info!("Nsenf subscription {id}: sensing assistance (ground truth) received");
            }
            if let (Ok(_), Some(hook)) = (&added, &self.hook) {
                hook.on_truth(id, slot, u64::try_from(now).unwrap_or(0));
            }
            added
        };
        match added {
            Ok(a) => {
                let posted = u64::try_from(a.added + a.replaced).unwrap_or(u64::MAX);
                let pruned = u64::try_from(a.pruned).unwrap_or(u64::MAX);
                self.assistance_samples.fetch_add(posted, Ordering::Relaxed);
                self.assistance_pruned.fetch_add(pruned, Ordering::Relaxed);
                log::debug!(
                    "Nsenf subscription {id}: assistance +{} new, {} replaced, {} pruned",
                    a.added,
                    a.replaced,
                    a.pruned
                );
                SbiResponse::with_status(204)
            }
            Err(r) => self.refuse(r),
        }
    }

    /// The Nsenf metric families.
    pub fn render_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        let _ = writeln!(
            out,
            "# HELP senf_nsenf_subscriptions Nsenf subscriptions senfd holds.\n\
             # TYPE senf_nsenf_subscriptions gauge\n\
             senf_nsenf_subscriptions {}",
            self.len()
        );
        self.refusals.render(
            out,
            "senf_nsenf_rejected_total",
            "Nsenf requests refused, by cause.",
        );
        let _ = writeln!(
            out,
            "# HELP senf_nsenf_terminated_total Nsenf subscriptions ended by senfd, \
             with a termination Notify.\n\
             # TYPE senf_nsenf_terminated_total counter\n\
             senf_nsenf_terminated_total {}",
            self.terminated.load(Ordering::Relaxed)
        );
        if self.assistance {
            let held: usize = self.subs().values().map(|s| s.truth.len()).sum();
            let _ = writeln!(
                out,
                "# HELP senf_assistance_samples Ground-truth samples senfd holds for validation.\n\
                 # TYPE senf_assistance_samples gauge\n\
                 senf_assistance_samples {held}\n\
                 # HELP senf_assistance_samples_total Ground-truth samples accepted, new or replacing.\n\
                 # TYPE senf_assistance_samples_total counter\n\
                 senf_assistance_samples_total {}\n\
                 # HELP senf_assistance_pruned_total Ground-truth samples dropped as older than the window.\n\
                 # TYPE senf_assistance_pruned_total counter\n\
                 senf_assistance_pruned_total {}",
                self.assistance_samples.load(Ordering::Relaxed),
                self.assistance_pruned.load(Ordering::Relaxed)
            );
        }
        self.notifier.render_metrics(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::tests::authorizer;
    use crate::notify::tests::{black_hole, recording, until};
    use crate::notify::Transport;
    use crate::subscription::tests::{s_e, s_p, square, NOW_S};
    use serde_json::json;
    use std::sync::atomic::AtomicI64;

    const NOW_MS: i64 = NOW_S * 1000;

    /// What the AF received: (URI, body).
    type Inbox = Arc<Mutex<Vec<(String, Value)>>>;

    fn nsenf_with(now: Arc<AtomicI64>, transport: Transport) -> Nsenf {
        Nsenf::new(
            authorizer(),
            Arc::new(move || now.load(Ordering::SeqCst)),
            Notifier::with_timeout(transport, Duration::from_millis(20)),
        )
    }

    fn nsenf_at(now: Arc<AtomicI64>) -> (Nsenf, Inbox) {
        let (t, got) = recording(204);
        (nsenf_with(now, t), got)
    }

    fn nsenf() -> Nsenf {
        nsenf_at(Arc::new(AtomicI64::new(NOW_MS))).0
    }

    fn metric(n: &Nsenf, name: &str) -> String {
        let mut m = String::new();
        n.render_metrics(&mut m);
        m.lines()
            .find_map(|l| l.strip_prefix(&format!("{name} ")).map(str::to_string))
            .unwrap_or_else(|| panic!("{name} missing: {m}"))
    }

    /// Wait for `count` deliveries, then return them all.
    async fn delivered(got: &Inbox, count: usize) -> Vec<(String, Value)> {
        until(2000, || got.lock().unwrap().len() >= count).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        got.lock().unwrap().clone()
    }

    fn req(method: &str, path: &str, body: Option<&Value>, subject: Option<&str>) -> SbiRequest {
        let mut r = match method {
            "POST" => SbiRequest::post(path),
            "PUT" => SbiRequest::put(path),
            "DELETE" => SbiRequest::delete(path),
            _ => SbiRequest::get(path),
        };
        if let Some(b) = body {
            r = r.with_body(b.to_string(), "application/json");
        }
        r.oauth2_subject = subject.map(str::to_string);
        r
    }

    fn call(
        n: &Nsenf,
        method: &str,
        path: &str,
        body: Option<&Value>,
        sub: Option<&str>,
    ) -> SbiResponse {
        n.handle(&req(method, path, body, sub))
            .expect("an Nsenf path")
    }

    fn problem(r: &SbiResponse) -> Value {
        serde_json::from_str(r.http.content.as_deref().unwrap_or("null")).unwrap()
    }

    fn create(n: &Nsenf, body: &Value, subject: Option<&str>) -> String {
        let r = call(n, "POST", COLLECTION, Some(body), subject);
        assert_eq!(r.status, 201, "{:?}", r.http.content);
        r.http.get_header("Location").expect("Location").clone()
    }

    #[test]
    fn subscribe_answers_201_with_a_random_64_bit_id_and_echoes_the_body() {
        let n = nsenf();
        let r = call(&n, "POST", COLLECTION, Some(&s_p()), None);
        assert_eq!(r.status, 201);
        let loc = r.http.get_header("Location").unwrap();
        let id = loc
            .strip_prefix("/nsenf-sensing/v1/subscriptions/")
            .unwrap();
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(problem(&r), s_p(), "the body is echoed");
        let other = create(&n, &s_e(), None);
        assert_ne!(&other, loc, "ids differ");
        assert_eq!(n.len(), 2);
    }

    #[test]
    fn refusals_carry_status_cause_and_pointer_and_hold_nothing() {
        let n = nsenf();
        let r = n
            .handle(&SbiRequest::post(COLLECTION).with_body("{", "application/json"))
            .unwrap();
        assert_eq!(
            (r.status, problem(&r)["cause"].clone()),
            (400, json!("INVALID_MSG_FORMAT"))
        );
        let mut v = s_p();
        v.as_object_mut().unwrap().remove("sensingType");
        let r = call(&n, "POST", COLLECTION, Some(&v), None);
        assert_eq!(r.status, 400);
        assert_eq!(problem(&r)["cause"], "MANDATORY_IE_MISSING");
        assert_eq!(problem(&r)["invalidParams"][0]["param"], "/sensingType");
        let mut v = s_p();
        v["targetSensingArea"] = square(10.04, 50.04, 0.02);
        let r = call(&n, "POST", COLLECTION, Some(&v), None);
        assert_eq!(
            (r.status, problem(&r)["cause"].clone()),
            (403, json!("AREA_NOT_ALLOWED"))
        );
        assert_eq!(n.len(), 0);
        let mut m = String::new();
        n.render_metrics(&mut m);
        assert!(
            m.contains("senf_nsenf_rejected_total{cause=\"AREA_NOT_ALLOWED\"} 1"),
            "{m}"
        );
        assert!(m.contains("senf_nsenf_rejected_total{cause=\"MANDATORY_IE_MISSING\"} 1"));
        assert!(m.contains("senf_nsenf_rejected_total{cause=\"INVALID_MSG_FORMAT\"} 1"));
        assert!(
            m.contains("senf_nsenf_rejected_total{cause=\"TIME_NOT_ALLOWED\"} 0"),
            "stable series"
        );
        assert!(m.contains("senf_nsenf_subscriptions 0"));
    }

    #[test]
    fn at_most_16_subscriptions_then_500_insufficient_resources() {
        let n = nsenf();
        for _ in 0..MAX_SUBSCRIPTIONS {
            create(&n, &s_p(), None);
        }
        let r = call(&n, "POST", COLLECTION, Some(&s_p()), None);
        assert_eq!(
            (r.status, problem(&r)["cause"].clone()),
            (500, json!("INSUFFICIENT_RESOURCES"))
        );
        assert_eq!(n.len(), MAX_SUBSCRIPTIONS);
    }

    #[tokio::test]
    async fn an_ended_window_frees_its_slot_at_the_next_subscribe_with_a_termination() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let (n, got) = nsenf_at(now.clone());
        for _ in 0..MAX_SUBSCRIPTIONS {
            create(&n, &s_p(), None);
        }
        // The S-P window ends at NOW_S + 3600.
        now.store((NOW_S + 3600) * 1000, Ordering::SeqCst);
        let mut v = s_p();
        v["sensingTimeWindow"] =
            json!({"start": "2026-12-18T13:00:00Z", "end": "2026-12-18T14:00:00Z"});
        create(&n, &v, None);
        assert_eq!(n.len(), 1, "the 16 ended subscriptions are gone");
        let got = delivered(&got, MAX_SUBSCRIPTIONS).await;
        assert_eq!(got.len(), MAX_SUBSCRIPTIONS);
        for (uri, body) in got {
            assert_eq!(uri, "https://af.local:8080/sensing/notify");
            assert_eq!(
                body,
                json!({"notificationCorrelationId": "s-p-1", "terminationCause": TERMINATION_CAUSE})
            );
        }
        assert_eq!(metric(&n, "senf_nsenf_terminated_total"), "16");
    }

    #[tokio::test]
    async fn periodic_reports_start_at_the_window_and_keep_to_the_period_grid() {
        // Subscribed 5 s before its window starts.
        let now = Arc::new(AtomicI64::new(NOW_MS - 5000));
        let (n, got) = nsenf_at(now.clone());
        create(&n, &s_p(), None);
        let at = |ms: i64| {
            now.store(ms, Ordering::SeqCst);
            n.tick();
        };
        at(NOW_MS - 1); // before the window: nothing
        at(NOW_MS); // report 0
        at(NOW_MS + 999); // not yet
        at(NOW_MS + 1000); // report 1
        at(NOW_MS + 6500); // a late tick: one report (2), not five
        at(NOW_MS + 6999); // the grid continues at +7000
        at(NOW_MS + 7000); // report 3
        let got = delivered(&got, 4).await;
        let ids: Vec<u64> = got
            .iter()
            .map(|(_, b)| b["reportId"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, [0, 1, 2, 3]);
        assert_eq!(
            got[0].1,
            json!({"notificationCorrelationId": "s-p-1", "reportId": 0, "objects": []}),
            "the correlation id is echoed; no objects without the tracker"
        );
        assert_eq!(got[0].0, "https://af.local:8080/sensing/notify");
    }

    #[tokio::test]
    async fn max_reports_ends_periodic_reporting_and_one_time_reports_once() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let (n, got) = nsenf_at(now.clone());
        let mut p = s_p();
        p["reportingMode"] = json!({"type": "PERIODIC", "periodMs": 1000, "maxReports": 2});
        create(&n, &p, None);
        let mut o = s_p();
        o["notificationCorrelationId"] = json!("one-time");
        o["reportingMode"] = json!({"type": "ONE_TIME", "reportTime": "2026-12-18T12:00:03Z"});
        create(&n, &o, None);
        for s in 0..10 {
            now.store(NOW_MS + s * 1000, Ordering::SeqCst);
            n.tick();
        }
        let got = delivered(&got, 3).await;
        let by = |c: &str| {
            got.iter()
                .filter(|(_, b)| b["notificationCorrelationId"] == c)
                .count()
        };
        assert_eq!((by("s-p-1"), by("one-time")), (2, 1));
        assert_eq!(n.len(), 2, "both live until their window ends");
    }

    /// Without an origin (no [`Nsenf::with_sensing`]) an S-E is accepted and
    /// reports no events, as an S-P then reports no objects (C4b's rule).
    #[tokio::test]
    async fn without_an_origin_event_triggered_sends_only_its_termination_469() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let (n, got) = nsenf_at(now.clone());
        let loc = create(&n, &s_e(), None);
        assert!(n.subs()[&id_of(&loc)].watches.is_empty());
        n.tick();
        now.store(NOW_MS + 3_599_999, Ordering::SeqCst);
        n.tick();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(got.lock().unwrap().is_empty(), "no area events");
        now.store(NOW_MS + 3_600_000, Ordering::SeqCst);
        n.tick();
        n.tick(); // a second tick finds nothing left to end
        let got = delivered(&got, 1).await;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1["notificationCorrelationId"], "s-e-1");
        assert_eq!(got[0].1["terminationCause"], TERMINATION_CAUSE);
        assert_eq!(n.len(), 0);
    }

    #[tokio::test]
    async fn the_window_end_terminates_instead_of_a_report_due_at_the_same_time() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let (n, got) = nsenf_at(now.clone());
        create(&n, &s_p(), None);
        // Never ticked during the window: the end wins over the overdue report.
        now.store(NOW_MS + 3_600_000, Ordering::SeqCst);
        n.tick();
        let got = delivered(&got, 1).await;
        assert_eq!(got.len(), 1);
        assert!(got[0].1.get("reportId").is_none(), "{:?}", got[0].1);
    }

    #[tokio::test]
    async fn modify_restarts_the_schedule_and_report_ids_keep_counting() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let (n, got) = nsenf_at(now.clone());
        let loc = create(&n, &s_p(), None);
        n.tick(); // report 0
        now.store(NOW_MS + 300, Ordering::SeqCst);
        let mut v = s_p();
        v["reportingMode"] = json!({"type": "PERIODIC", "periodMs": 500});
        assert_eq!(call(&n, "PUT", &loc, Some(&v), None).status, 200);
        n.tick(); // due at once: report 1
        now.store(NOW_MS + 799, Ordering::SeqCst);
        n.tick();
        now.store(NOW_MS + 800, Ordering::SeqCst);
        n.tick(); // report 2, on the new 500 ms grid
        let got = delivered(&got, 3).await;
        let ids: Vec<u64> = got
            .iter()
            .map(|(_, b)| b["reportId"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, [0, 1, 2]);
    }

    #[tokio::test]
    async fn unsubscribe_discards_waiting_reports_and_none_follow_the_204() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let (t, calls) = black_hole();
        let n = Nsenf::new(
            authorizer(),
            {
                let now = now.clone();
                Arc::new(move || now.load(Ordering::SeqCst))
            },
            Notifier::with_timeout(t, Duration::from_secs(60)),
        );
        let loc = create(&n, &s_p(), None);
        for s in 0..10 {
            now.store(NOW_MS + s * 1000, Ordering::SeqCst);
            n.tick();
        }
        until(2000, || calls.load(Ordering::SeqCst) == 1).await;
        assert_eq!(n.notifier.queued(), 9, "one in flight, nine waiting");
        assert_eq!(call(&n, "DELETE", &loc, None, None).status, 204);
        assert_eq!(n.notifier.queued(), 0);
        now.store(NOW_MS + 20_000, Ordering::SeqCst);
        n.tick();
        assert_eq!(n.notifier.queued(), 0, "nothing queued after the 204");
        assert_eq!(
            metric(&n, "senf_nsenf_terminated_total"),
            "0",
            "deleted, not ended"
        );
    }

    #[tokio::test]
    async fn a_black_hole_af_keeps_its_subscription_and_bounded_memory() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let (t, _) = black_hole();
        let n = nsenf_with(now.clone(), t); // 20 ms Notify timeout
        let mut v = s_p();
        v["reportingMode"] = json!({"type": "PERIODIC", "periodMs": 100});
        create(&n, &v, None);
        for s in 0..500 {
            now.store(NOW_MS + s * 100, Ordering::SeqCst);
            n.tick();
            assert!(n.notifier.queued() <= crate::notify::QUEUE_PER_SUBSCRIPTION);
        }
        until(2000, || metric(&n, "senf_notify_failed_total") != "0").await;
        assert_eq!(n.len(), 1, "the subscription is kept");
        assert_eq!(metric(&n, "senf_notify_sent_total"), "0");
        assert!(
            metric(&n, "senf_notify_dropped_total")
                .parse::<u64>()
                .unwrap()
                > 400
        );
    }

    #[test]
    fn modify_replaces_the_subscription_and_cannot_change_the_af() {
        let n = nsenf();
        let loc = create(&n, &s_p(), None);
        let mut v = s_p();
        v["reportingMode"] = json!({"type": "PERIODIC", "periodMs": 500});
        let r = call(&n, "PUT", &loc, Some(&v), None);
        assert_eq!(r.status, 200);
        assert_eq!(problem(&r), v);
        let id = loc.rsplit('/').next().unwrap();
        assert_eq!(n.subs().get(id).unwrap().body, v);
        // A modification is authorised again.
        let mut bad = s_p();
        bad["targetSensingArea"] = square(11.0, 50.0, 0.01);
        let r = call(&n, "PUT", &loc, Some(&bad), None);
        assert_eq!(
            (r.status, problem(&r)["cause"].clone()),
            (403, json!("AREA_NOT_ALLOWED"))
        );
        // The afId is the owner's: changing it is refused even for a listed AF.
        let mut other = s_p();
        other["afId"] = json!("af-detect-only");
        other["sensingType"] = json!("OBJECT_DETECTION");
        other["notificationTargetAddress"] = json!("https://af.local/n");
        let r = call(&n, "PUT", &loc, Some(&other), None);
        assert_eq!(
            (r.status, problem(&r)["cause"].clone()),
            (403, json!("MODIFICATION_NOT_ALLOWED"))
        );
        assert_eq!(problem(&r)["invalidParams"][0]["param"], "/afId");
        assert_eq!(n.subs().get(id).unwrap().body, v, "unchanged");
    }

    #[test]
    fn only_the_creating_subject_may_modify_or_delete() {
        let n = nsenf();
        let loc = create(&n, &s_p(), Some("af-instance-a"));
        for (method, body) in [("PUT", Some(s_p())), ("DELETE", None)] {
            for who in [Some("af-instance-b"), None] {
                let r = call(&n, method, &loc, body.as_ref(), who);
                assert_eq!(
                    (r.status, problem(&r)["cause"].clone()),
                    (403, json!("NOT_SUBSCRIPTION_OWNER")),
                    "{method} by {who:?}"
                );
            }
        }
        assert_eq!(n.len(), 1);
        assert_eq!(
            call(&n, "DELETE", &loc, None, Some("af-instance-a")).status,
            204
        );
        assert_eq!(n.len(), 0);
        // And a tokenless subscription is not the token holder's either.
        let loc = create(&n, &s_p(), None);
        assert_eq!(
            call(&n, "DELETE", &loc, None, Some("af-instance-a")).status,
            403
        );
        assert_eq!(call(&n, "DELETE", &loc, None, None).status, 204);
    }

    #[test]
    fn unknown_ids_are_404_and_other_methods_405_and_other_paths_not_ours() {
        let n = nsenf();
        let gone = format!("{COLLECTION}/0123456789abcdef");
        for (m, body) in [("PUT", Some(s_p())), ("DELETE", None)] {
            let r = call(&n, m, &gone, body.as_ref(), None);
            assert_eq!(
                (r.status, problem(&r)["cause"].clone()),
                (404, json!("SUBSCRIPTION_NOT_FOUND")),
                "{m}"
            );
        }
        assert_eq!(call(&n, "GET", COLLECTION, None, None).status, 405);
        assert_eq!(call(&n, "DELETE", COLLECTION, None, None).status, 405);
        assert_eq!(call(&n, "GET", &gone, None, None).status, 405);
        assert_eq!(call(&n, "POST", &gone, Some(&s_p()), None).status, 405);
        for other in [
            "/nsenf-sensing/v1/subscriptionsX",
            "/nsenf-sensing/v1/subscriptions/",
            "/nsenf-sensing/v1/subscriptions/a/b",
            "/nsenf-sensing/v1/other",
            "/sen2/v0/setup",
        ] {
            assert!(
                n.handle(&req("POST", other, Some(&s_p()), None)).is_none(),
                "{other}"
            );
        }
        // A query string does not change the route.
        let r = call(&n, "POST", &format!("{COLLECTION}?x=1"), Some(&s_p()), None);
        assert_eq!(r.status, 201);
    }

    #[test]
    fn the_rejection_summary_is_rate_limited_per_cause() {
        let n = nsenf();
        let mut v = s_p();
        v["afId"] = json!("nobody");
        for _ in 0..5 {
            call(&n, "POST", COLLECTION, Some(&v), None);
        }
        assert_eq!(
            n.refusals.get("AF_NOT_ALLOWED"),
            (5, 4, true),
            "one INFO summary, four suppressed to DEBUG"
        );
    }

    // ---- Sensing assistance (nextgsim#469 C5a2) ----

    fn assisted_at(now: Arc<AtomicI64>) -> Nsenf {
        nsenf_at(now).0.with_assistance(true)
    }

    fn truth(samples: &[(i64, f64)]) -> Value {
        json!({"truth": samples.iter().map(|(t, e)| json!({
            "tMs": t, "positionEnuM": {"e": e, "n": -30, "u": 40}
        })).collect::<Vec<_>>()})
    }

    fn held(n: &Nsenf, loc: &str) -> Option<usize> {
        let id = loc.rsplit('/').next().unwrap();
        n.subs().get(id).map(|s| s.truth.len())
    }

    fn assist(n: &Nsenf, loc: &str, body: &Value, subject: Option<&str>) -> SbiResponse {
        call(n, "POST", &format!("{loc}/assistance"), Some(body), subject)
    }

    #[test]
    fn without_the_demo_the_assistance_path_is_unknown_469() {
        let n = nsenf();
        let loc = create(&n, &s_p(), Some("af-1"));
        for method in ["POST", "GET", "PUT"] {
            let r = req(
                method,
                &format!("{loc}/assistance"),
                Some(&truth(&[(NOW_MS, 1.0)])),
                Some("af-1"),
            );
            assert!(
                n.handle(&r).is_none(),
                "{method}: senfd's generic 404 answers"
            );
        }
        assert_eq!(held(&n, &loc), Some(0));
        let mut m = String::new();
        n.render_metrics(&mut m);
        assert!(
            !m.contains("senf_assistance"),
            "no assistance metric without the demo"
        );
    }

    #[test]
    fn the_owner_posts_truth_and_gets_204_469() {
        let n = assisted_at(Arc::new(AtomicI64::new(NOW_MS)));
        let loc = create(&n, &s_p(), Some("af-1"));
        let r = assist(
            &n,
            &loc,
            &truth(&[(NOW_MS, 35.0), (NOW_MS - 1000, 34.0)]),
            Some("af-1"),
        );
        assert_eq!(r.status, 204, "{:?}", r.http.content);
        assert_eq!(held(&n, &loc), Some(2));
        // The same tMs again replaces; one far older than 120 s is pruned.
        let r = assist(
            &n,
            &loc,
            &truth(&[(NOW_MS, 36.0), (NOW_MS - 200_000, 0.0)]),
            Some("af-1"),
        );
        assert_eq!(r.status, 204);
        assert_eq!(held(&n, &loc), Some(2));
        let id = loc.rsplit('/').next().unwrap();
        assert_eq!(
            n.subs()[id].truth.truth_at(NOW_MS as u64),
            Some([36.0, -30.0, 40.0])
        );
        assert_eq!(metric(&n, "senf_assistance_samples"), "2");
        assert_eq!(metric(&n, "senf_assistance_samples_total"), "3");
        assert_eq!(metric(&n, "senf_assistance_pruned_total"), "1");
    }

    #[test]
    fn only_the_owner_may_post_and_the_check_comes_before_the_body_469() {
        let n = assisted_at(Arc::new(AtomicI64::new(NOW_MS)));
        let loc = create(&n, &s_p(), Some("af-1"));
        let good = truth(&[(NOW_MS, 1.0)]);
        let bad = json!({"truth": []});
        for (subject, body) in [(Some("af-2"), &good), (None, &good), (Some("af-2"), &bad)] {
            let r = assist(&n, &loc, body, subject);
            assert_eq!(r.status, 403, "{subject:?}");
            assert_eq!(problem(&r)["cause"], "NOT_SUBSCRIPTION_OWNER");
        }
        assert_eq!(held(&n, &loc), Some(0));
        assert_eq!(
            metric(
                &n,
                "senf_nsenf_rejected_total{cause=\"NOT_SUBSCRIPTION_OWNER\"}"
            ),
            "3"
        );
    }

    #[test]
    fn an_unknown_id_is_404_another_method_405_and_other_paths_unknown_469() {
        let n = assisted_at(Arc::new(AtomicI64::new(NOW_MS)));
        let loc = create(&n, &s_p(), Some("af-1"));
        let r = assist(
            &n,
            &format!("{COLLECTION}/0123456789abcdef"),
            &truth(&[(NOW_MS, 1.0)]),
            Some("af-1"),
        );
        assert_eq!(r.status, 404);
        assert_eq!(problem(&r)["cause"], "SUBSCRIPTION_NOT_FOUND");
        let r = call(&n, "GET", &format!("{loc}/assistance"), None, Some("af-1"));
        assert_eq!(r.status, 405);
        for path in [
            format!("{loc}/assistance/x"),
            format!("{loc}/other"),
            format!("{COLLECTION}//assistance"),
        ] {
            assert!(
                n.handle(&req("POST", &path, None, Some("af-1"))).is_none(),
                "{path}"
            );
        }
    }

    #[test]
    fn a_bad_body_is_400_with_its_pointer_and_holds_nothing_469() {
        let n = assisted_at(Arc::new(AtomicI64::new(NOW_MS)));
        let loc = create(&n, &s_p(), Some("af-1"));
        let mut not_json = req("POST", &format!("{loc}/assistance"), None, Some("af-1"));
        not_json = not_json.with_body("{".to_string(), "application/json");
        let r = n.handle(&not_json).unwrap();
        assert_eq!(
            (r.status, problem(&r)["cause"].clone()),
            (400, json!("INVALID_MSG_FORMAT"))
        );
        // A non-finite coordinate cannot reach the store: JSON has none, and
        // an out-of-range literal is not JSON to serde_json.
        let huge =
            format!(r#"{{"truth":[{{"tMs":{NOW_MS},"positionEnuM":{{"e":1e999,"n":0,"u":0}}}}]}}"#);
        let r = n
            .handle(
                &req("POST", &format!("{loc}/assistance"), None, Some("af-1"))
                    .with_body(huge, "application/json"),
            )
            .unwrap();
        assert_eq!(
            (r.status, problem(&r)["cause"].clone()),
            (400, json!("INVALID_MSG_FORMAT"))
        );
        let ahead = truth(&[(NOW_MS, 1.0), (NOW_MS + 5_001, 2.0)]);
        let r = assist(&n, &loc, &ahead, Some("af-1"));
        assert_eq!(r.status, 400);
        let p = problem(&r);
        assert_eq!(p["cause"], "MANDATORY_IE_INCORRECT");
        assert_eq!(p["invalidParams"][0]["param"], "/truth/1/tMs");
        assert_eq!(
            held(&n, &loc),
            Some(0),
            "a refused batch adds nothing, not even its good samples"
        );
    }

    #[test]
    fn a_post_over_10000_samples_is_500_insufficient_resources_and_changes_nothing_469() {
        let n = assisted_at(Arc::new(AtomicI64::new(NOW_MS)));
        let loc = create(&n, &s_p(), Some("af-1"));
        for k in 0..10 {
            let batch: Vec<(i64, f64)> =
                (0..1000).map(|i| (NOW_MS - (k * 1000 + i), 0.0)).collect();
            assert_eq!(assist(&n, &loc, &truth(&batch), Some("af-1")).status, 204);
        }
        assert_eq!(held(&n, &loc), Some(assistance::MAX_SAMPLES));
        let r = assist(
            &n,
            &loc,
            &truth(&[(NOW_MS - 3, 9.0), (NOW_MS + 1, 9.0)]),
            Some("af-1"),
        );
        assert_eq!(r.status, 500);
        assert_eq!(problem(&r)["cause"], "INSUFFICIENT_RESOURCES");
        assert_eq!(held(&n, &loc), Some(assistance::MAX_SAMPLES));
        let id = loc.rsplit('/').next().unwrap();
        assert_eq!(
            n.subs()[id].truth.truth_at((NOW_MS - 3) as u64),
            Some([0.0, -30.0, 40.0])
        );
        assert_eq!(
            metric(
                &n,
                "senf_nsenf_rejected_total{cause=\"INSUFFICIENT_RESOURCES\"}"
            ),
            "1"
        );
    }

    #[test]
    fn truth_survives_a_modify_and_goes_with_an_unsubscribe_469() {
        let n = assisted_at(Arc::new(AtomicI64::new(NOW_MS)));
        let loc = create(&n, &s_p(), Some("af-1"));
        assert_eq!(
            assist(&n, &loc, &truth(&[(NOW_MS, 1.0)]), Some("af-1")).status,
            204
        );
        let mut changed = s_p();
        changed["reportingMode"]["periodMs"] = json!(2000);
        assert_eq!(
            call(&n, "PUT", &loc, Some(&changed), Some("af-1")).status,
            200
        );
        assert_eq!(
            held(&n, &loc),
            Some(1),
            "the truth does not change with the request"
        );
        assert_eq!(call(&n, "DELETE", &loc, None, Some("af-1")).status, 204);
        assert_eq!(
            assist(&n, &loc, &truth(&[(NOW_MS, 1.0)]), Some("af-1")).status,
            404
        );
        assert_eq!(metric(&n, "senf_assistance_samples"), "0");
    }

    #[tokio::test]
    async fn truth_goes_with_the_subscription_at_the_end_of_its_window_469() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let n = assisted_at(now.clone());
        let loc = create(&n, &s_p(), Some("af-1"));
        assert_eq!(
            assist(&n, &loc, &truth(&[(NOW_MS, 1.0)]), Some("af-1")).status,
            204
        );
        // The S-P window is 12:00-13:00; one ms past its end the tick ends it.
        now.store(NOW_MS + 3_600_000, Ordering::SeqCst);
        n.tick();
        assert_eq!(held(&n, &loc), None);
        assert_eq!(
            assist(&n, &loc, &truth(&[(NOW_MS, 1.0)]), Some("af-1")).status,
            404
        );
    }

    /// The origin at the centre of `s_p`'s target square.
    const ORIGIN: GeoOrigin = GeoOrigin {
        lat_deg: 50.005,
        lon_deg: 10.005,
        height_m: 0.0,
    };

    /// What a hook saw: each report's (subscription, correlation id, reportId,
    /// time, Object Ids), and each end.
    #[derive(Default)]
    struct Seen {
        reports: Mutex<Vec<(String, String, u64, u64, Vec<u64>)>>,
        ends: Mutex<Vec<String>>,
        truths: Mutex<Vec<(String, usize)>>,
        /// The ranks held when `on_truth` ran (debug builds).
        #[cfg_attr(not(debug_assertions), allow(dead_code))]
        truth_held: Mutex<Vec<u8>>,
        /// `on_truth` calls what Tracking::report checks: it must panic.
        report_in_on_truth: bool,
    }

    impl NotifyHook for Seen {
        fn on_report(
            &self,
            sub_id: &str,
            stored: &Stored,
            report_id: u64,
            t_ms: u64,
            objects: &[ReportedObject],
        ) {
            self.reports.lock().unwrap().push((
                sub_id.to_string(),
                stored.sub.notification_correlation_id.clone(),
                report_id,
                t_ms,
                objects.iter().map(|o| o.estimate.object_id).collect(),
            ));
        }
        fn on_end(&self, sub_id: &str, _: &Stored) {
            self.ends.lock().unwrap().push(sub_id.to_string());
        }
        fn on_truth(&self, sub_id: &str, stored: &Stored, _: u64) {
            #[cfg(debug_assertions)]
            self.truth_held
                .lock()
                .unwrap()
                .push(crate::lock_order::held());
            if self.report_in_on_truth {
                crate::lock_order::assert_none_held("Tracking::report");
            }
            self.truths
                .lock()
                .unwrap()
                .push((sub_id.to_string(), stored.truth.len()));
        }
    }

    fn id_of(loc: &str) -> String {
        loc.rsplit('/').next().unwrap().to_string()
    }

    /// An Nsenf with sensing and a hook, on `now`, tracking a still object
    /// inside `s_p`'s area (30 m up, near the origin; not straight above the
    /// SenE, which sees no azimuth there) and one 2 km east, outside.
    fn sensing_at(now: &Arc<AtomicI64>) -> (Nsenf, Inbox, Arc<Seen>, Arc<Tracking>) {
        let inside = |_t: f64| [20.0, 10.0, 30.0];
        let outside = |_t: f64| [2_000.0, 0.0, 30.0];
        let t = crate::tracking::tests::tracked(now, NOW_MS, &[&inside, &outside]);
        let seen = Arc::new(Seen::default());
        let (n, got) = nsenf_at(now.clone());
        let n = n
            .with_sensing(t.clone(), ORIGIN)
            .with_geoid_height(Some(0.0))
            .with_notify_hook(seen.clone());
        (n, got, seen, t)
    }

    #[tokio::test]
    async fn a_report_carries_the_objects_in_its_target_area_and_the_hook_sees_the_same() {
        let now = Arc::new(AtomicI64::new(0));
        let (n, got, seen, t) = sensing_at(&now);
        let all = t.report(crate::tracking::clock_ms(NOW_MS));
        assert_eq!(all.len(), 2);
        let inside_id = all
            .iter()
            .find(|o| o.estimate.position_enu_m[0].abs() < 50.0)
            .unwrap()
            .estimate
            .object_id;
        let loc = create(&n, &s_p(), None);
        n.tick();
        let got = delivered(&got, 1).await;
        let body = &got[0].1;
        assert_eq!(body["reportId"], 0);
        let objects = body["objects"].as_array().unwrap();
        assert_eq!(objects.len(), 1, "only the object in the area: {body}");
        assert_eq!(objects[0]["objectId"], json!(inside_id.to_string()));
        assert_eq!(
            objects[0]["location"]["shape"],
            "POINT_ALTITUDE_UNCERTAINTY"
        );
        let lat = objects[0]["location"]["point"]["lat"].as_f64().unwrap();
        assert!((lat - 50.005).abs() < 1e-4, "{lat}");
        assert!((objects[0]["location"]["altitude"].as_f64().unwrap() - 30.0).abs() < 1.0);
        assert!(objects[0]["predictedLocation"].is_object());
        assert!(objects[0]["detectionTime"].is_string());
        // The location's time is the tick's, the `t_ms` the hook is given.
        assert_eq!(
            objects[0]["timestampOfLocationEstimate"],
            json!(report::rfc3339_ms(crate::tracking::clock_ms(NOW_MS)))
        );
        let reports = seen.reports.lock().unwrap().clone();
        assert_eq!(
            reports,
            [(
                id_of(&loc),
                "s-p-1".to_string(),
                0,
                crate::tracking::clock_ms(NOW_MS),
                vec![inside_id]
            )],
            "the hook sees exactly the reported objects"
        );
    }

    #[tokio::test]
    async fn without_sensing_a_report_is_empty_and_the_hook_still_runs() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let seen = Arc::new(Seen::default());
        let (n, got) = nsenf_at(now.clone());
        let n = n.with_notify_hook(seen.clone());
        let loc = create(&n, &s_p(), None);
        n.tick();
        let got = delivered(&got, 1).await;
        assert_eq!(got[0].1["objects"], json!([]));
        let reports = seen.reports.lock().unwrap().clone();
        assert_eq!(reports.len(), 1);
        assert_eq!(
            (reports[0].0.as_str(), reports[0].4.len()),
            (id_of(&loc).as_str(), 0)
        );
    }

    #[tokio::test]
    async fn a_modify_moves_the_target_area_and_the_altitude_range_filters() {
        let now = Arc::new(AtomicI64::new(0));
        let (n, got, seen, _t) = sensing_at(&now);
        // First an area that misses both objects (its corner is 0.001° west
        // and south of the origin, and it extends west and south).
        let mut v = s_p();
        v["targetSensingArea"] = square(10.0, 50.0, 0.004);
        let loc = create(&n, &v, None);
        n.tick();
        // Then the story's area, but only from 40 m up: the object is at 30 m.
        let mut v = s_p();
        v["altitudeRange"] = json!({"min": 40.0, "max": 100.0});
        assert_eq!(call(&n, "PUT", &loc, Some(&v), None).status, 200);
        n.tick();
        // Then without the altitude range.
        assert_eq!(call(&n, "PUT", &loc, Some(&s_p()), None).status, 200);
        n.tick();
        let got = delivered(&got, 3).await;
        let counts: Vec<usize> = got
            .iter()
            .map(|(_, b)| b["objects"].as_array().unwrap().len())
            .collect();
        assert_eq!(counts, [0, 0, 1]);
        let ids: Vec<u64> = seen.reports.lock().unwrap().iter().map(|r| r.2).collect();
        assert_eq!(ids, [0, 1, 2], "reportId keeps counting across a Modify");
    }

    #[tokio::test]
    async fn the_hook_hears_each_end_once() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let seen = Arc::new(Seen::default());
        let (n, _got) = nsenf_at(now.clone());
        let n = n.with_notify_hook(seen.clone());
        let deleted = create(&n, &s_p(), None);
        let ended = create(&n, &s_p(), None);
        assert_eq!(call(&n, "DELETE", &deleted, None, None).status, 204);
        assert_eq!(seen.ends.lock().unwrap().clone(), [id_of(&deleted)]);
        // The S-P window ends at 13:00.
        now.store(NOW_MS + 3_600_000, Ordering::SeqCst);
        n.tick();
        n.tick();
        assert_eq!(
            seen.ends.lock().unwrap().clone(),
            [id_of(&deleted), id_of(&ended)]
        );
        // A refused delete is no end.
        assert_eq!(call(&n, "DELETE", &deleted, None, None).status, 404);
        assert_eq!(seen.ends.lock().unwrap().len(), 2);
    }

    /// The tick's two locks never nest (C4b2): `Tracking::report`
    /// under the subscriptions panics in a debug build ...
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "lock order: Tracking::report called while holding 0b00010")]
    fn the_tracker_report_under_the_subscriptions_panics() {
        let now = Arc::new(AtomicI64::new(0));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _g = rt.enter();
        let (n, _got, _seen, t) = sensing_at(&now);
        let _subs = n.subs();
        t.report(0);
    }

    /// ... and so does the flipped order: the subscriptions taken while the
    /// tracker is held (a tick without a tracker, so that `report`'s own check
    /// does not fire first).
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "lock order: NsenfSubs taken while holding 0b00100")]
    fn the_subscriptions_under_the_tracker_panic() {
        let now = Arc::new(AtomicI64::new(0));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _g = rt.enter();
        let (_n, _got, _seen, t) = sensing_at(&now);
        let (n, _got) = nsenf_at(now.clone());
        let _pipeline = t.inner();
        n.tick();
    }

    #[test]
    fn the_hook_runs_with_the_subscriptions_held_and_the_tracker_free() {
        // In a debug build lock_order panics on a wrong order: the hook takes
        // the tracker's lock (ranked after the subscriptions) and must get it.
        struct Reads(Arc<Tracking>, AtomicU64);
        impl NotifyHook for Reads {
            fn on_report(&self, _: &str, _: &Stored, _: u64, t: u64, _: &[ReportedObject]) {
                self.0.objects(t);
                self.1.fetch_add(1, Ordering::SeqCst);
            }
            fn on_end(&self, _: &str, _: &Stored) {}
        }
        let now = Arc::new(AtomicI64::new(0));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _g = rt.enter();
        let (n, _got, _seen, t) = sensing_at(&now);
        let reads = Arc::new(Reads(t, AtomicU64::new(0)));
        let n = n.with_notify_hook(reads.clone());
        create(&n, &s_p(), None);
        n.tick();
        assert_eq!(reads.1.load(Ordering::SeqCst), 1);
    }

    /// The S-E Notifies in `got`: (reportId, type, objectId, eventTime).
    fn events_in(got: &[(String, Value)]) -> Vec<(u64, String, String, String)> {
        got.iter()
            .filter(|(_, b)| b.get("event").is_some())
            .map(|(_, b)| {
                assert_eq!(b["notificationCorrelationId"], "s-e-1", "{b}");
                let e = &b["event"];
                assert_eq!(
                    e.as_object().unwrap().len(),
                    3,
                    "exactly three members: {b}"
                );
                (
                    b["reportId"].as_u64().unwrap(),
                    e["type"].as_str().unwrap().to_string(),
                    e["objectId"].as_str().unwrap().to_string(),
                    e["eventTime"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    }

    fn at(ms: i64) -> String {
        report::rfc3339_ms(crate::tracking::clock_ms(ms))
    }

    /// An Nsenf with sensing on `now`, tracking an object moving east at
    /// 20 m/s that is 11.6 m inside the no-fly area's east edge at `NOW_MS`
    /// (30 m up), and a still one 2 km east, outside it. `s_e`'s no-fly area
    /// is centred on [`ORIGIN`]: about ±71.6 m east, ±111 m north.
    fn crossing_at(now: &Arc<AtomicI64>) -> (Nsenf, Inbox, u64) {
        let t0 = NOW_MS as f64 / 1000.0;
        let mover = move |t: f64| [60.0 + 20.0 * (t - t0), 10.0, 30.0];
        let still = |_t: f64| [2_000.0, 0.0, 30.0];
        let t = crate::tracking::tests::tracked(now, NOW_MS, &[&mover, &still]);
        let mover_id = t
            .report(crate::tracking::clock_ms(NOW_MS))
            .iter()
            .find(|o| o.estimate.position_enu_m[0] < 100.0)
            .unwrap()
            .estimate
            .object_id;
        let (n, got) = nsenf_at(now.clone());
        (n.with_sensing(t, ORIGIN), got, mover_id)
    }

    #[tokio::test]
    async fn an_object_crossing_the_area_gets_one_entering_and_one_leaving_469() {
        let now = Arc::new(AtomicI64::new(0));
        let (n, got, mover) = crossing_at(&now);
        create(&n, &s_e(), None);
        n.tick(); // inside: ENTERING (first seen inside)
        now.store(NOW_MS + 50, Ordering::SeqCst);
        n.tick(); // still inside: nothing
        now.store(NOW_MS + 3_000, Ordering::SeqCst);
        n.tick(); // about 48 m past the edge: LEAVING
        now.store(NOW_MS + 3_050, Ordering::SeqCst);
        n.tick(); // still outside: nothing
        let got = delivered(&got, 2).await;
        let mover = mover.to_string();
        assert_eq!(
            events_in(&got),
            [
                (0, "OBJECT_ENTERING_AREA".into(), mover.clone(), at(NOW_MS)),
                (1, "OBJECT_LEAVING_AREA".into(), mover, at(NOW_MS + 3_000)),
            ],
            "the still object outside never fires: {got:?}"
        );
        assert_eq!(got.len(), 2, "{got:?}");
    }

    /// Every SenE stops reporting while an object is inside the area, 11.6 m from
    /// its east edge at 1 m/s: senfd loses it after 5 s, and does not carry it
    /// over the edge on its last velocity to report a LEAVING nobody sensed.
    #[tokio::test]
    async fn an_object_nobody_senses_any_more_never_leaves_the_area() {
        let now = Arc::new(AtomicI64::new(0));
        let t0 = NOW_MS as f64 / 1000.0;
        let mover = move |t: f64| [60.0 + (t - t0), 10.0, 30.0];
        let t = crate::tracking::tests::tracked(&now, NOW_MS, &[&mover]);
        let (n, got) = nsenf_at(now.clone());
        let n = n.with_sensing(t.clone(), ORIGIN);
        create(&n, &s_e(), None);
        for ms in (0..30_000).step_by(50) {
            now.store(NOW_MS + ms, Ordering::SeqCst);
            t.tick();
            n.tick();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        let got = got.lock().unwrap().clone();
        let kinds: Vec<String> = events_in(&got).into_iter().map(|e| e.1).collect();
        assert_eq!(kinds, ["OBJECT_ENTERING_AREA"], "{got:?}");
    }

    #[tokio::test]
    async fn a_condition_reports_only_its_own_kind_469() {
        let now = Arc::new(AtomicI64::new(0));
        let (n, got, mover) = crossing_at(&now);
        let mut v = s_e();
        v["reportingMode"]["eventConditions"]
            .as_array_mut()
            .unwrap()
            .remove(0); // LEAVING only
        create(&n, &v, None);
        n.tick();
        now.store(NOW_MS + 3_000, Ordering::SeqCst);
        n.tick();
        let got = delivered(&got, 1).await;
        assert_eq!(
            events_in(&got),
            [(
                0,
                "OBJECT_LEAVING_AREA".into(),
                mover.to_string(),
                at(NOW_MS + 3_000)
            )]
        );
    }

    #[tokio::test]
    async fn events_wait_for_the_window_to_open_469() {
        let now = Arc::new(AtomicI64::new(0));
        let (n, got, _seen, t) = sensing_at(&now);
        let inside = t
            .report(crate::tracking::clock_ms(NOW_MS))
            .iter()
            .find(|o| o.estimate.position_enu_m[0].abs() < 50.0)
            .unwrap()
            .estimate
            .object_id;
        let mut v = s_e();
        v["sensingTimeWindow"]["start"] = json!("2026-12-18T12:00:01Z");
        create(&n, &v, None);
        n.tick();
        now.store(NOW_MS + 999, Ordering::SeqCst);
        n.tick();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(got.lock().unwrap().is_empty(), "the window is not open yet");
        now.store(NOW_MS + 1_000, Ordering::SeqCst);
        n.tick();
        let got = delivered(&got, 1).await;
        assert_eq!(
            events_in(&got),
            [(
                0,
                "OBJECT_ENTERING_AREA".into(),
                inside.to_string(),
                at(NOW_MS + 1_000)
            )]
        );
    }

    #[tokio::test]
    async fn a_modify_keeps_the_watch_of_an_area_it_keeps_and_restarts_a_new_one_469() {
        let now = Arc::new(AtomicI64::new(0));
        let (n, got, _seen, _t) = sensing_at(&now);
        let loc = create(&n, &s_e(), None);
        n.tick(); // the still object inside: ENTERING
                  // The same areas: the object is already known to be inside.
        let mut v = s_e();
        v["reportingMode"]["eventConditions"][0]["areaName"] = json!("renamed");
        assert_eq!(call(&n, "PUT", &loc, Some(&v), None).status, 200);
        n.tick();
        // A smaller area, still holding the object: a fresh watch, ENTERING.
        let mut v = s_e();
        v["reportingMode"]["eventConditions"][0]["area"] = square(10.0045, 50.0045, 0.001);
        assert_eq!(call(&n, "PUT", &loc, Some(&v), None).status, 200);
        n.tick();
        let got = delivered(&got, 2).await;
        let kinds: Vec<(u64, String)> = events_in(&got)
            .into_iter()
            .map(|(id, kind, _, _)| (id, kind))
            .collect();
        assert_eq!(
            kinds,
            [
                (0, "OBJECT_ENTERING_AREA".into()),
                (1, "OBJECT_ENTERING_AREA".into())
            ]
        );
        assert_eq!(got.len(), 2, "{got:?}");
    }

    #[test]
    fn each_condition_has_a_watch_named_by_its_area_name_or_index_469() {
        let now = Arc::new(AtomicI64::new(0));
        let (n, _got, _seen, _t) = sensing_at(&now);
        let mut v = s_e();
        v["reportingMode"]["eventConditions"][1]
            .as_object_mut()
            .unwrap()
            .remove("areaName");
        let loc = create(&n, &v, None);
        let watches: Vec<(Crossing, String)> = n.subs()[&id_of(&loc)]
            .watches
            .iter()
            .map(|w| (w.kind, w.label.clone()))
            .collect();
        assert_eq!(
            watches,
            [
                (Crossing::Entering, "no-fly".to_string()),
                (Crossing::Leaving, "1".to_string())
            ]
        );
        // An S-P has none.
        let loc = create(&n, &s_p(), None);
        assert!(n.subs()[&id_of(&loc)].watches.is_empty());
    }

    #[test]
    fn the_event_line_names_the_crossing_the_object_and_the_area_469() {
        assert_eq!(
            event_line(Crossing::Entering, 7, "no-fly"),
            "SENF event=ENTERING obj=7 area=no-fly"
        );
        assert_eq!(
            event_line(Crossing::Leaving, 12, "0"),
            "SENF event=LEAVING obj=12 area=0"
        );
    }

    /// The truth firewall (plan §7.15): the same reports with and without
    /// validation and posted truth leave the tracks byte-identical.
    #[tokio::test]
    async fn validation_and_truth_leave_the_tracks_unchanged_469() {
        let run = |validate: bool| -> (String, usize) {
            let now = Arc::new(AtomicI64::new(0));
            let inside = |_t: f64| [20.0, 10.0, 30.0];
            let outside = |_t: f64| [2_000.0, 0.0, 30.0];
            let t = crate::tracking::tests::tracked(&now, NOW_MS, &[&inside, &outside]);
            let (n, _got) = nsenf_at(now.clone());
            let mut n = n.with_sensing(t.clone(), ORIGIN).with_assistance(true);
            let lines: Arc<Mutex<Vec<String>>> = Arc::default();
            if validate {
                let sink: crate::validating::Sink = {
                    let lines = lines.clone();
                    Arc::new(move |_, l| lines.lock().unwrap().push(l.to_string()))
                };
                n = n.with_notify_hook(Arc::new(crate::validating::ValidationHook::with_sink(
                    ORIGIN,
                    Arc::default(),
                    log::Level::Info,
                    sink,
                )));
            }
            let loc = create(&n, &s_p(), None);
            if validate {
                let body = truth(&[(NOW_MS, 20.0), (NOW_MS + 1000, 20.0)]);
                assert_eq!(assist(&n, &loc, &body, None).status, 204);
            }
            for k in 0..20 {
                now.store(NOW_MS + 300 * k, Ordering::SeqCst);
                n.tick();
            }
            assert_eq!(call(&n, "DELETE", &loc, None, None).status, 204);
            let tracks = format!("{:?}", t.report(crate::tracking::clock_ms(NOW_MS + 6_000)));
            let n_lines = lines.lock().unwrap().len();
            (tracks, n_lines)
        };
        let (plain, none) = run(false);
        let (validated, lines) = run(true);
        assert_eq!(none, 0);
        assert!(lines > 0, "the validation ran");
        assert_eq!(plain, validated);
    }

    /// Each accepted assistance POST tells the hook, with the truth already
    /// in; a refused one does not.
    #[test]
    fn an_accepted_assistance_post_reaches_the_hook_469() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let seen = Arc::new(Seen::default());
        let n = assisted_at(now.clone()).with_notify_hook(seen.clone());
        let loc = create(&n, &s_p(), Some("af-1"));
        let body = truth(&[(NOW_MS - 1000, 1.0), (NOW_MS, 2.0)]);
        assert_eq!(assist(&n, &loc, &body, Some("af-1")).status, 204);
        assert_eq!(
            assist(&n, &loc, &json!({"truth": 1}), Some("af-1")).status,
            400
        );
        assert_eq!(assist(&n, &loc, &body, Some("af-2")).status, 403);
        assert_eq!(seen.truths.lock().unwrap().clone(), [(id_of(&loc), 2)]);
    }

    /// on_truth runs under `Nsenf.subs` and nothing else: a hook
    /// may read its own state and the posted truth, never tracks. A track read
    /// would need a snapshot taken before the lock, as the tick does.
    #[cfg(debug_assertions)]
    #[test]
    fn on_truth_runs_holding_only_the_subscriptions_469() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let seen = Arc::new(Seen::default());
        let n = assisted_at(now.clone()).with_notify_hook(seen.clone());
        let loc = create(&n, &s_p(), Some("af-1"));
        let body = truth(&[(NOW_MS, 2.0)]);
        assert_eq!(assist(&n, &loc, &body, Some("af-1")).status, 204);
        let nsenf_subs = 1 << crate::lock_order::Rank::NsenfSubs as u8;
        assert_eq!(seen.truth_held.lock().unwrap().clone(), [nsenf_subs]);
    }

    /// So a Tracking::report call added to on_truth fails in tests.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "lock order: Tracking::report called while holding 0b00010")]
    fn tracking_report_under_on_truth_panics_469() {
        let now = Arc::new(AtomicI64::new(NOW_MS));
        let seen = Arc::new(Seen {
            report_in_on_truth: true,
            ..Seen::default()
        });
        let n = assisted_at(now.clone()).with_notify_hook(seen);
        let loc = create(&n, &s_p(), Some("af-1"));
        assist(&n, &loc, &truth(&[(NOW_MS, 2.0)]), Some("af-1"));
    }

    /// The production wiring, not a stub: a real ValidationHook whose epoch
    /// sink is `Tracking::record_epoch` on a real Tracking with verdicts, as
    /// in main.rs. The assistance POST that covers a report's epoch reaches
    /// record_epoch holding only `Nsenf.subs`, and the epoch lands in the
    /// object's rolling verdict.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn an_assistance_post_records_the_epoch_through_the_real_sink_469() {
        let now = Arc::new(AtomicI64::new(0));
        let inside = |_t: f64| [20.0, 10.0, 30.0];
        let t = crate::tracking::tests::tracked_with_verdicts(&now, NOW_MS, &[&inside]);
        let id = t.report(crate::tracking::clock_ms(NOW_MS))[0]
            .estimate
            .object_id;
        let sunk = Arc::new(AtomicU64::new(0));
        let sink: crate::validating::EpochSink = {
            let (t, sunk) = (t.clone(), sunk.clone());
            Arc::new(move |object, t_ms, epoch| {
                assert_eq!(
                    crate::lock_order::held(),
                    1 << crate::lock_order::Rank::NsenfSubs as u8
                );
                t.record_epoch(object, t_ms, epoch);
                sunk.fetch_add(1, Ordering::SeqCst);
            })
        };
        let hook = Arc::new(
            crate::validating::ValidationHook::new(
                ORIGIN,
                Arc::new(crate::selection::ActiveSet::default()),
                log::Level::Debug,
            )
            .with_epoch_sink(sink),
        );
        let (n, got) = nsenf_at(now.clone());
        let n = n
            .with_assistance(true)
            .with_sensing(t.clone(), ORIGIN)
            .with_notify_hook(hook);
        let loc = create(&n, &s_p(), Some("af-1"));
        // Truth before the report, so the hook keeps its epoch; it does not
        // cover it yet (it needs a sample at the report's time or later).
        let early = truth(&[(NOW_MS - 1000, 20.0)]);
        assert_eq!(assist(&n, &loc, &early, Some("af-1")).status, 204);
        n.tick();
        delivered(&got, 1).await;
        assert_eq!(sunk.load(Ordering::SeqCst), 0, "not covered yet");
        assert_eq!(t.verdict(id, crate::tracking::clock_ms(NOW_MS)).1, 0);
        let covering = truth(&[(NOW_MS + 200, 20.0)]);
        assert_eq!(assist(&n, &loc, &covering, Some("af-1")).status, 204);
        assert_eq!(sunk.load(Ordering::SeqCst), 1, "one object, one epoch");
        assert_eq!(
            t.verdict(id, crate::tracking::clock_ms(NOW_MS + 200)).1,
            1,
            "the epoch is in the rolling verdict"
        );
    }

    /// #3101: an `altitudeRange` is above sea level. Without a geoid height
    /// senfd cannot apply it, so Subscribe and Modify refuse it and a request
    /// without one is served; with one it is accepted.
    #[tokio::test]
    async fn an_altitude_range_without_a_geoid_height_is_refused_3101() {
        let now = Arc::new(AtomicI64::new(0));
        let (n, _got, _seen, _t) = sensing_at(&now);
        let mut v = s_p();
        v["altitudeRange"] = json!({"min": 0.0, "max": 120.0});
        let loc = create(&n, &v, None);
        let n = n.with_geoid_height(None);
        for (method, uri) in [("POST", COLLECTION), ("PUT", loc.as_str())] {
            let r = call(&n, method, uri, Some(&v), None);
            assert_eq!(r.status, 400, "{method}");
            let p = problem(&r);
            assert_eq!(p["cause"], "OPTIONAL_IE_INCORRECT", "{method}");
            assert_eq!(p["invalidParams"][0]["param"], "/altitudeRange");
        }
        assert_eq!(n.len(), 1);
        create(&n, &s_p(), None);
    }

    /// #3100: which SenEs cover a requested area: the target area and an S-E
    /// condition's, of subscriptions whose window is open, up to the sensing
    /// range from the edge.
    #[tokio::test]
    async fn the_covering_senes_follow_the_open_subscriptions_3100() {
        let sene = |id: &str, e: f64, range: f64| SenE {
            id: id.into(),
            position_enu_m: [e, 0.0, 10.0],
            sensing_range_m: range,
        };
        // The target area reaches about 358 m east of the origin.
        let senes = [
            sene("in", 0.0, 90.0),
            sene("edge", 440.0, 90.0),
            sene("short", 460.0, 90.0),
            sene("long", 460.0, 200.0),
        ];
        let now = Arc::new(AtomicI64::new(0));
        let (n, _got, _seen, _t) = sensing_at(&now);
        let at = now.load(Ordering::SeqCst);
        let ids = |c: Option<BTreeSet<String>>| c.map(|c| c.into_iter().collect::<Vec<_>>());
        assert_eq!(n.covering(at, &senes), None, "nothing is requested");
        let mut later = s_p();
        later["sensingTimeWindow"] =
            json!({"start": "2026-12-18T12:30:00Z", "end": "2026-12-18T13:00:00Z"});
        create(&n, &later, None);
        assert_eq!(n.covering(at, &senes), None, "its window is not open");
        let loc = create(&n, &s_p(), None);
        let all = vec!["edge".to_string(), "in".into(), "long".into()];
        assert_eq!(ids(n.covering(at, &senes)), Some(all));
        // A Modify moves the area: 0.004 degrees from the south-west corner.
        let mut v = s_p();
        v["targetSensingArea"] = square(10.0, 50.0, 0.001);
        assert_eq!(call(&n, "PUT", &loc, Some(&v), None).status, 200);
        assert_eq!(ids(n.covering(at, &senes)), Some(vec![]));
        // Without an origin no area is known.
        let (blind, _) = nsenf_at(now.clone());
        create(&blind, &s_p(), None);
        assert_eq!(blind.covering(at, &senes), None);
    }
}
