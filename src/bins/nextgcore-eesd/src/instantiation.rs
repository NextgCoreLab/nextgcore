//! nextgsim#472 (demo d443b-eas-lifecycle), Act 1: EAS instantiation
//! triggered by a discovery miss (P2a, mode `lifecycle`) or by a discovery
//! subscription (P2b, mode `lifecycle-sub`).
//!
//! TS 24.558 §5.3.2.2.2 e) 1) (`24558-k00.txt:1623-1633`): with EdgeApp_2
//! supported and `easIntTrigSup` true, the EES may trigger the ECSP to
//! instantiate an EAS matching the discovery filter. This EES's "ECSP" is a
//! spool directory: a trigger writes one file there, and a stand-in outside
//! eesd starts the EAS, which then registers like any other.
//!
//! - **When.** Mode `lifecycle`, a discovery request whose filter finds
//!   nothing, `suppFeat` negotiated with EdgeApp_2 (bit `0x8`, offered by
//!   discovery only while this demo is active), `easIntTrigSup: true`, and an
//!   `acChars[].acProf` naming an `ees.eas_instantiation.instantiable` entry:
//!   its `acId` in the entry's `ac_ids` and the entry's `eas_id` among its
//!   `eass[].easId`.
//! - **What.** One trigger per entry at a time: the spool file
//!   `<32-hex nonce>.trigger` (0600, never overwritten) holding
//!   `seq=<n> easId=<id> reqComp=<digits|?> ts=<unix>`, and the line
//!   `EES-INST trigger easId="<id>" reason=discovery-miss seq=<n>`. The nonce is
//!   in the file name only, never logged. The request then waits up to
//!   `wait_ms` for the EAS to register; a miss meanwhile joins the wait.
//! - **Answer.** The waiter re-runs the filter after the wake or the timeout:
//!   a match is 200 with `easInstInfos` INSTANTIATED; otherwise 200 with
//!   `easInstInfos` INSTANTIABLE and no `discoveredEas`.
//! - **Otherwise** (the flag absent or false, no EdgeApp_2, mode `control`, no
//!   instantiable entry named): the plain 204 of a miss, as with the demo off.
//!
//! **The subscription trigger** (P2b; TS 24.558 §5.3.2.3.2 d) 1),
//! `24558-k00.txt:1727-1732`; TS 23.558 `23558-k20.txt:16763-16774`):
//!
//! - **When.** Mode `lifecycle-sub`, a discovery subscription *create* with
//!   EdgeApp_2 negotiated (offered on subscriptions only in this mode, while
//!   discovery requests stay at `0x1`), `easIntTrigSup: true`, its filter
//!   naming an instantiable entry as above, and no registered EAS matching the
//!   filter. PUT and PATCH never trigger: the update procedure has no such step.
//! - **What.** The subscription becomes *pending* on the entry. It joins a
//!   trigger in progress (`EES-INST join ...`), else writes the spool file as
//!   above with `reason=subscription`. The 201 is the usual one.
//! - **End.** The first enabled notification of that EAS to the subscription
//!   carries `easInstInfos{<easId>: INSTANTIATED}` and ends it `ready`;
//!   otherwise it ends `timeout` after `wait_ms`, or `cancelled` on DELETE. A
//!   registration of the EAS that the filter refuses is logged with the check
//!   that failed (`EES-INST filter-miss ...`).
//!
//! **Lock order.** A slot's mutex is the innermost lock. The notification
//! build calls [`on_filter_miss`] and [`inst_infos_for`] under the
//! `disc_subscriptions` read lock, so that order is `disc_subscriptions`, then
//! the slot. Nothing here takes an `EesContext` lock while holding a slot: the
//! `lookup` closures run between slot sections, never inside one.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::types::{
    DiscoveredEas, EasDiscoveryFilter, EasDiscoveryResp, EasInstantiationInfo, EasProfile,
    INSTANTIABLE, INSTANTIATED,
};

/// The demo's key under `demo:`.
pub const DEMO_KEY: &str = "d443b-eas-lifecycle";
/// `lifecycle` (Act 1 by discovery request), `lifecycle-sub` (by discovery
/// subscription) and `control` (the baseline: discovery as with the demo off).
pub const MODES: &[&str] = &["lifecycle", "lifecycle-sub", "control"];

/// What this binary registers under the `demo-d443b-eas-lifecycle` feature.
/// Act 1 is discovery only, so it needs no other demo.
pub const DEMO_SPEC: nextgcore_demo::DemoSpec = nextgcore_demo::DemoSpec {
    key: DEMO_KEY,
    modes: MODES,
    requires: &[],
};

/// Waiters held at once per instantiable EAS; one more is answered at once.
/// Pending subscriptions per instantiable EAS are capped at the same number.
pub const WAITER_CAP: usize = 32;
/// `ees.eas_instantiation.instantiable` entries at most.
const MAX_ENTRIES: usize = 8;
const DEFAULT_WAIT_MS: u64 = 15_000;
const WAIT_MS_RANGE: std::ops::RangeInclusive<u64> = 1_000..=60_000;
const DEFAULT_SPOOL_DIR: &str = "/run/d443b/spool";

/// The demo's mode, once started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Lifecycle,
    LifecycleSub,
    Control,
}

impl Mode {
    /// The mode named `s`.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "lifecycle" => Ok(Self::Lifecycle),
            "lifecycle-sub" => Ok(Self::LifecycleSub),
            "control" => Ok(Self::Control),
            other => Err(format!("demo {DEMO_KEY}: unknown mode {other:?}")),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Lifecycle => "lifecycle",
            Self::LifecycleSub => "lifecycle-sub",
            Self::Control => "control",
        }
    }

    /// Whether this mode writes trigger files (and so needs the spool).
    pub fn triggers(self) -> bool {
        self != Self::Control
    }
}

/// One `instantiable` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instantiable {
    pub eas_id: String,
    pub ac_ids: Vec<String>,
}

/// `ees.eas_instantiation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub instantiable: Vec<Instantiable>,
    pub wait: Duration,
    pub spool_dir: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    instantiable: Vec<RawEntry>,
    #[serde(default)]
    wait_ms: Option<u64>,
    #[serde(default)]
    spool_dir: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    eas_id: String,
    ac_ids: Vec<String>,
}

/// An easId the spool file and the stand-in's regexes accept.
fn is_plain_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `ees.eas_instantiation`, validated whenever the feature is built (so a
/// typo, or a key this build does not know, fails start-up even with the demo
/// off). `None` when the block is absent.
pub fn config_from_root(root: &serde_yaml::Value) -> Result<Option<Config>, String> {
    let Some(block) = root.get("ees").and_then(|e| e.get("eas_instantiation")) else {
        return Ok(None);
    };
    if block.is_null() {
        return Ok(None);
    }
    let raw: RawConfig =
        serde_yaml::from_value(block.clone()).map_err(|e| format!("ees.eas_instantiation: {e}"))?;
    if raw.instantiable.is_empty() || raw.instantiable.len() > MAX_ENTRIES {
        return Err(format!(
            "ees.eas_instantiation.instantiable must have 1 to {MAX_ENTRIES} entries"
        ));
    }
    let mut instantiable = Vec::new();
    for e in raw.instantiable {
        if !is_plain_id(&e.eas_id) {
            return Err(format!(
                "ees.eas_instantiation.instantiable: eas_id {:?} must be 1-64 characters of \
                 [A-Za-z0-9._-]",
                e.eas_id
            ));
        }
        if instantiable
            .iter()
            .any(|i: &Instantiable| i.eas_id == e.eas_id)
        {
            return Err(format!(
                "ees.eas_instantiation.instantiable: eas_id {:?} is listed twice",
                e.eas_id
            ));
        }
        if e.ac_ids.is_empty() || e.ac_ids.iter().any(|a| a.trim().is_empty()) {
            return Err(format!(
                "ees.eas_instantiation.instantiable: {:?} needs a non-empty ac_ids list of \
                 non-empty ACIDs",
                e.eas_id
            ));
        }
        instantiable.push(Instantiable {
            eas_id: e.eas_id,
            ac_ids: e.ac_ids,
        });
    }
    let wait_ms = raw.wait_ms.unwrap_or(DEFAULT_WAIT_MS);
    if !WAIT_MS_RANGE.contains(&wait_ms) {
        return Err(format!(
            "ees.eas_instantiation.wait_ms must be {} to {}",
            WAIT_MS_RANGE.start(),
            WAIT_MS_RANGE.end()
        ));
    }
    let spool_dir = PathBuf::from(raw.spool_dir.unwrap_or_else(|| DEFAULT_SPOOL_DIR.into()));
    if !spool_dir.is_absolute() {
        return Err("ees.eas_instantiation.spool_dir must be an absolute path".into());
    }
    Ok(Some(Config {
        instantiable,
        wait: Duration::from_millis(wait_ms),
        spool_dir,
    }))
}

/// Create `dir` (0700) if it is missing, then check it is a real directory
/// with no group or other access that this process can write, by creating
/// and removing a probe file. Called at start with the demo active, so a bad
/// spool fails start-up instead of the first trigger.
pub fn prepare_spool(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if std::fs::symlink_metadata(dir).is_err() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("spool_dir {}: cannot create it ({e})", dir.display()))?;
    }
    let meta =
        std::fs::symlink_metadata(dir).map_err(|e| format!("spool_dir {}: {e}", dir.display()))?;
    if !meta.file_type().is_dir() {
        return Err(format!(
            "spool_dir {} must be a directory, not a link or a file",
            dir.display()
        ));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "spool_dir {} must have no group or other access (0700)",
            dir.display()
        ));
    }
    let probe = dir.join(".eesd-probe");
    let _ = std::fs::remove_file(&probe);
    write_new(&probe, b"")
        .map_err(|e| format!("spool_dir {} is not writable ({e})", dir.display()))?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// Write `content` to a new file at `path`, 0600, refusing an existing one.
fn write_new(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(content)?;
    f.sync_all()
}

/// A 32-hex nonce from the OS RNG.
fn mint_nonce() -> Result<String, String> {
    use rand::TryRngCore as _;
    let mut b = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut b)
        .map_err(|e| format!("OS RNG: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// `reqComp` as the spool file carries it: 1-6 ASCII digits, else `?`.
pub fn spool_req_comp(req_comp: Option<&str>) -> &str {
    match req_comp {
        Some(v) if (1..=6).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()) => v,
        _ => "?",
    }
}

/// The spool file's one line.
pub fn spool_line(seq: u64, eas_id: &str, req_comp: Option<&str>, ts: u64) -> String {
    format!(
        "seq={seq} easId={eas_id} reqComp={} ts={ts}\n",
        spool_req_comp(req_comp)
    )
}

/// Per-process trigger counter, the `seq` of the trigger, ready and outcome
/// lines and of the spool file.
static TRIGGER_SEQ: AtomicU64 = AtomicU64::new(1);

/// A trigger waiting for its EAS.
#[derive(Debug, Clone, Copy)]
struct InProgress {
    seq: u64,
    /// After this a miss may trigger again.
    until: Instant,
}

/// A subscription waiting for its EAS (P2b).
#[derive(Debug, Clone, Copy)]
struct PendingSub {
    seq: u64,
    started: Instant,
}

#[derive(Debug, Default)]
struct SlotState {
    in_progress: Option<InProgress>,
    waiters: usize,
    /// By `subscriptionId`.
    pending_subs: BTreeMap<String, PendingSub>,
}

/// One instantiable EAS's trigger state.
#[derive(Debug)]
struct Slot {
    entry: Instantiable,
    state: Mutex<SlotState>,
    wake: tokio::sync::Notify,
}

/// The demo, installed with it active.
#[derive(Debug)]
pub struct Plan {
    pub mode: Mode,
    pub config: Config,
    slots: Vec<Slot>,
}

impl Plan {
    pub fn new(mode: Mode, config: Config) -> Self {
        let slots = config
            .instantiable
            .iter()
            .map(|e| Slot {
                entry: e.clone(),
                state: Mutex::new(SlotState::default()),
                wake: tokio::sync::Notify::new(),
            })
            .collect();
        Self {
            mode,
            config,
            slots,
        }
    }
}

static PLAN: RwLock<Option<Arc<Plan>>> = RwLock::new(None);

/// Serialises the tests that install a [`PLAN`].
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn lock_for_test() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn plan() -> Option<Arc<Plan>> {
    PLAN.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Install the demo: `Some` with it active, `None` off.
pub fn install(plan: Option<Plan>) {
    if let Some(p) = &plan {
        let ids: Vec<&str> = p.slots.iter().map(|s| s.entry.eas_id.as_str()).collect();
        nextgcore_demo::demo_log!(
            info,
            DEMO_KEY,
            "EES-INST armed mode={} instantiable={ids:?} wait_ms={} spool_dir={}",
            p.mode.label(),
            p.config.wait.as_millis(),
            p.config.spool_dir.display()
        );
    }
    *PLAN.write().unwrap_or_else(|e| e.into_inner()) = plan.map(Arc::new);
}

/// The `suppFeat` bits discovery offers: [`crate::types::EES_SUPPORTED_FEATURES`],
/// plus EdgeApp_2 while this demo is active in mode `lifecycle`.
pub fn discovery_supported_features() -> u64 {
    supported_features_in(Mode::Lifecycle)
}

/// The `suppFeat` bits a discovery subscription create or PUT offers: as
/// [`discovery_supported_features`], with EdgeApp_2 in mode `lifecycle-sub`.
pub fn subscription_supported_features() -> u64 {
    supported_features_in(Mode::LifecycleSub)
}

fn supported_features_in(mode: Mode) -> u64 {
    let base = crate::types::EES_SUPPORTED_FEATURES;
    match plan() {
        Some(p) if p.mode == mode => base | crate::types::EAS_DISCOVERY_EDGE_APP_2,
        _ => base,
    }
}

/// An outcome of a miss the demo looked at, the `outcome` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The EAS registered and the filter then matched it.
    Ready,
    /// Woken, but the filter still found nothing.
    NoMatch,
    /// `wait_ms` passed with no match.
    Timeout,
    /// [`WAITER_CAP`] waiters already held.
    Busy,
    /// The spool file could not be written: nothing was triggered.
    SpoolError,
    /// `easIntTrigSup` absent or false.
    NotTriggered,
    /// EdgeApp_2 not negotiated.
    NoSuppFeat,
    /// Mode `control`.
    Control,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::NoMatch => "no-match",
            Self::Timeout => "timeout",
            Self::Busy => "busy",
            Self::SpoolError => "spool-error",
            Self::NotTriggered => "not-triggered",
            Self::NoSuppFeat => "no-suppfeat",
            Self::Control => "control",
        }
    }
}

/// Instantiation answers by outcome.
pub static INSTANTIATION: nextgcore_metrics::nf::CounterFamily =
    nextgcore_metrics::nf::CounterFamily::new(
        "eees_d443b_instantiation_total",
        "Discovery misses for an instantiable EAS by what the EES did: ready, no-match, \
         timeout, busy and spool-error after a trigger; not-triggered, no-suppfeat and control \
         when it did not trigger (nextgsim#472 demo)",
        &["outcome"],
    );

/// How a discovery subscription the demo looked at ended, the `outcome`
/// label of [`SUBSCRIPTION`]. One count per subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubOutcome {
    /// Notified of the EAS with `easInstInfos` INSTANTIATED.
    Ready,
    /// `wait_ms` passed with no such notification.
    Timeout,
    /// Deleted while pending.
    Cancelled,
    /// A registered EAS already matched the filter: nothing to trigger.
    Available,
    /// [`WAITER_CAP`] subscriptions already pending on the EAS.
    Busy,
    /// The spool file could not be written: nothing was triggered.
    SpoolError,
    /// `easIntTrigSup` absent or false.
    NotTriggered,
    /// EdgeApp_2 not negotiated (or the mode is `lifecycle`).
    NoSuppFeat,
    /// Mode `control`.
    Control,
}

impl SubOutcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Available => "available",
            Self::Busy => "busy",
            Self::SpoolError => "spool-error",
            Self::NotTriggered => "not-triggered",
            Self::NoSuppFeat => "no-suppfeat",
            Self::Control => "control",
        }
    }
}

/// Subscription outcomes.
pub static SUBSCRIPTION: nextgcore_metrics::nf::CounterFamily =
    nextgcore_metrics::nf::CounterFamily::new(
        "eees_d443b_subscription_total",
        "Discovery subscriptions naming an instantiable EAS by how they ended: ready, timeout \
         and cancelled after a trigger or join; available, busy, spool-error, not-triggered, \
         no-suppfeat and control when nothing was awaited (nextgsim#472 demo)",
        &["outcome"],
    );

/// The demo's own `/metrics` families.
pub fn render_metrics() -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    INSTANTIATION.render(&mut out);
    nextgcore_metrics::nf::write_header(
        &mut out,
        "eees_d443b_pending",
        "gauge",
        "Discovery requests waiting for a triggered EAS instantiation (nextgsim#472 demo)",
    );
    let pending: usize = plan().map_or(0, |p| {
        p.slots
            .iter()
            .map(|s| s.state.lock().unwrap_or_else(|e| e.into_inner()).waiters)
            .sum()
    });
    let _ = writeln!(out, "eees_d443b_pending {pending}");
    SUBSCRIPTION.render(&mut out);
    nextgcore_metrics::nf::write_header(
        &mut out,
        "eees_d443b_pending_subscriptions",
        "gauge",
        "Discovery subscriptions waiting for a triggered EAS instantiation (nextgsim#472 demo)",
    );
    let pending: usize = plan().map_or(0, |p| {
        p.slots.iter().map(|s| lock(s).pending_subs.len()).sum()
    });
    let _ = writeln!(out, "eees_d443b_pending_subscriptions {pending}");
    out
}

fn lock(slot: &Slot) -> std::sync::MutexGuard<'_, SlotState> {
    slot.state.lock().unwrap_or_else(|e| e.into_inner())
}

fn slot_of<'a>(plan: &'a Plan, eas_id: &str) -> Option<&'a Slot> {
    plan.slots.iter().find(|s| s.entry.eas_id == eas_id)
}

/// The entry `filter` names, with the `reqComp` its `acProf` asks of it:
/// some `acChars[].acProf` whose `acId` is in the entry's `ac_ids` and whose
/// `eass[]` names the entry's `eas_id`. The first entry in config order.
fn named_entry<'a>(
    slots: &'a [Slot],
    filter: Option<&EasDiscoveryFilter>,
) -> Option<(&'a Slot, Option<String>)> {
    let filter = filter?;
    slots.iter().find_map(|slot| {
        filter.ac_chars.iter().find_map(|c| {
            let prof = &c.ac_prof;
            if !slot.entry.ac_ids.contains(&prof.ac_id) {
                return None;
            }
            prof.eass
                .as_deref()?
                .iter()
                .find(|d| d.eas_id == slot.entry.eas_id)
                .map(|d| {
                    (
                        slot,
                        d.minimum_req_svc_kpis
                            .as_ref()
                            .and_then(|k| k.req_comp.clone()),
                    )
                })
        })
    })
}

/// Whether the negotiated `suppFeat` has EdgeApp_2.
fn has_edge_app_2(negotiated: Option<&str>) -> bool {
    negotiated
        .and_then(|s| u64::from_str_radix(s, 16).ok())
        .is_some_and(|b| b & crate::types::EAS_DISCOVERY_EDGE_APP_2 != 0)
}

/// Decrements the slot's waiter count however the wait ends (the handler's
/// future may be dropped with its connection).
struct WaiterGuard<'a>(&'a Slot);

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        st.waiters = st.waiters.saturating_sub(1);
    }
}

/// The answer to a discovery miss: `None` for the plain 204 (the demo off, or
/// nothing it should act on), else the 200 to send. `lookup` re-runs the
/// request's filter against the registered EASes.
pub async fn on_discovery_miss(
    filter: Option<&EasDiscoveryFilter>,
    negotiated: Option<&str>,
    eas_int_trig_sup: Option<bool>,
    lookup: impl Fn() -> Vec<DiscoveredEas>,
) -> Option<EasDiscoveryResp> {
    let plan = plan()?;
    let (slot, req_comp) = named_entry(&plan.slots, filter)?;
    let not = |o: Outcome| {
        INSTANTIATION.inc(&[o.label()]);
        None
    };
    if plan.mode == Mode::Control {
        return not(Outcome::Control);
    }
    if plan.mode != Mode::Lifecycle || !has_edge_app_2(negotiated) {
        return not(Outcome::NoSuppFeat);
    }
    if eas_int_trig_sup != Some(true) {
        return not(Outcome::NotTriggered);
    }
    let eas_id = slot.entry.eas_id.as_str();
    let answer = |o: Outcome, seq: u64, found: Vec<DiscoveredEas>, waited: Duration| {
        INSTANTIATION.inc(&[o.label()]);
        nextgcore_demo::demo_log!(
            info,
            DEMO_KEY,
            "{}",
            outcome_line(o, eas_id, seq, waited.as_millis())
        );
        Some(answer_body(eas_id, found, negotiated))
    };

    // Join or start the trigger, and register as a waiter, under the slot
    // lock. The wake future is created first: tokio delivers `notify_waiters`
    // to every `Notified` created before the call, polled or not, so a
    // registration from here on cannot be missed.
    let started = Instant::now();
    let wake = slot.wake.notified();
    let seq = {
        let mut st = slot.state.lock().unwrap_or_else(|e| e.into_inner());
        let live = st.in_progress.filter(|p| started < p.until);
        let seq = match live {
            Some(p) => {
                if st.waiters >= WAITER_CAP {
                    drop(st);
                    return answer(Outcome::Busy, p.seq, Vec::new(), Duration::ZERO);
                }
                p.seq
            }
            None => {
                let seq = TRIGGER_SEQ.fetch_add(1, Ordering::Relaxed);
                if let Err(why) = trigger(
                    &plan.config.spool_dir,
                    seq,
                    eas_id,
                    req_comp.as_deref(),
                    REASON_MISS,
                ) {
                    drop(st);
                    nextgcore_demo::demo_log!(
                        warn,
                        DEMO_KEY,
                        "EES-INST spool-error easId={eas_id:?} seq={seq} ({why})"
                    );
                    return answer(Outcome::SpoolError, seq, Vec::new(), Duration::ZERO);
                }
                st.in_progress = Some(InProgress {
                    seq,
                    until: started + plan.config.wait * 2,
                });
                seq
            }
        };
        st.waiters += 1;
        seq
    };
    let _guard = WaiterGuard(slot);

    // A registration between the miss and the lock above.
    let found = lookup();
    if !found.is_empty() {
        return answer(Outcome::Ready, seq, found, started.elapsed());
    }
    let woken = tokio::time::timeout(plan.config.wait, wake).await.is_ok();
    let found = lookup();
    let outcome = match (found.is_empty(), woken) {
        (false, _) => Outcome::Ready,
        (true, true) => Outcome::NoMatch,
        (true, false) => Outcome::Timeout,
    };
    answer(outcome, seq, found, started.elapsed())
}

/// The `reason` of a trigger by a discovery miss.
pub const REASON_MISS: &str = "discovery-miss";
/// The `reason` of a trigger by a discovery subscription.
pub const REASON_SUBSCRIPTION: &str = "subscription";

/// Write the spool file and log the trigger.
fn trigger(
    spool_dir: &Path,
    seq: u64,
    eas_id: &str,
    req_comp: Option<&str>,
    reason: &str,
) -> Result<(), String> {
    let nonce = mint_nonce()?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    write_new(
        &spool_dir.join(format!("{nonce}.trigger")),
        spool_line(seq, eas_id, req_comp, ts).as_bytes(),
    )
    .map_err(|e| format!("{:?}", e.kind()))?;
    nextgcore_demo::demo_log!(info, DEMO_KEY, "{}", trigger_line(eas_id, seq, reason));
    Ok(())
}

/// `EES-INST trigger easId="<id>" reason=<discovery-miss|subscription> seq=<n>`.
pub fn trigger_line(eas_id: &str, seq: u64, reason: &str) -> String {
    format!("EES-INST trigger easId={eas_id:?} reason={reason} seq={seq}")
}

/// `EES-INST outcome=<o> easId="<id>" seq=<n> waited_ms=<w>`.
pub fn outcome_line(o: Outcome, eas_id: &str, seq: u64, waited_ms: u128) -> String {
    format!(
        "EES-INST outcome={} easId={eas_id:?} seq={seq} waited_ms={waited_ms}",
        o.label()
    )
}

/// The 200 body: `found` with `easInstInfos` INSTANTIATED, or, with nothing
/// found, `easInstInfos` INSTANTIABLE alone.
pub fn answer_body(
    eas_id: &str,
    found: Vec<DiscoveredEas>,
    negotiated: Option<&str>,
) -> EasDiscoveryResp {
    let status = if found.is_empty() {
        INSTANTIABLE
    } else {
        INSTANTIATED
    };
    EasDiscoveryResp {
        discovered_eas: found,
        eas_inst_infos: Some(BTreeMap::from([(
            eas_id.to_string(),
            EasInstantiationInfo {
                eas_id: eas_id.to_string(),
                status: status.to_string(),
            },
        )])),
        supp_feat: negotiated.map(str::to_string),
    }
}

/// `eas_id` registered: wake the waiters of its trigger, if one is in
/// progress, and end it.
pub fn on_registered(eas_id: &str) {
    let Some(plan) = plan() else {
        return;
    };
    let Some(slot) = plan.slots.iter().find(|s| s.entry.eas_id == eas_id) else {
        return;
    };
    let ended = slot
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .in_progress
        .take();
    if let Some(p) = ended {
        nextgcore_demo::demo_log!(
            info,
            DEMO_KEY,
            "EES-INST ready easId={eas_id:?} seq={}",
            p.seq
        );
        slot.wake.notify_waiters();
    }
}

// ---- P2b: the subscription trigger -----------------------------------------

/// What [`on_subscription_created`] did with a subscription it looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubStart {
    /// Ended at once, counted.
    Ended(SubOutcome),
    /// Wrote the spool file for trigger `seq`; pending.
    Triggered(u64),
    /// Joined trigger `seq` already in progress; pending.
    Joined(u64),
    /// A registration's notification took the pending entry between the
    /// lookup and the trigger (counted `ready` there): nothing written.
    Raced,
}

/// A discovery subscription was created as `sub_id`: trigger or join the
/// instantiation of the EAS its filter names, or count why not (see the
/// module docs). `available` says whether a registered EAS already matches
/// the filter; it is called with no slot held, since it reads the
/// `EesContext`. `None`: the filter names no instantiable entry, or the demo
/// is off.
///
/// The pending entry is inserted before `available` runs and checked again
/// before the trigger, so a registration in between ends it `ready` and
/// nothing is written.
pub fn on_subscription_created(
    sub_id: &str,
    filter: Option<&EasDiscoveryFilter>,
    negotiated: Option<&str>,
    eas_int_trig_sup: Option<bool>,
    available: impl FnOnce() -> bool,
) -> Option<SubStart> {
    let plan = plan()?;
    let (slot, req_comp) = named_entry(&plan.slots, filter)?;
    let eas_id = slot.entry.eas_id.as_str();
    let not = |o: SubOutcome| {
        SUBSCRIPTION.inc(&[o.label()]);
        Some(SubStart::Ended(o))
    };
    if plan.mode == Mode::Control {
        return not(SubOutcome::Control);
    }
    if plan.mode != Mode::LifecycleSub || !has_edge_app_2(negotiated) {
        return not(SubOutcome::NoSuppFeat);
    }
    if eas_int_trig_sup != Some(true) {
        return not(SubOutcome::NotTriggered);
    }
    let started = Instant::now();
    let pending = PendingSub { seq: 0, started };
    {
        let mut st = lock(slot);
        if st.pending_subs.len() >= WAITER_CAP {
            drop(st);
            end_sub(SubOutcome::Busy, eas_id, sub_id, pending);
            return Some(SubStart::Ended(SubOutcome::Busy));
        }
        st.pending_subs.insert(sub_id.to_string(), pending);
    }

    if available() {
        let taken = lock(slot).pending_subs.remove(sub_id);
        return Some(match taken {
            Some(p) => {
                end_sub(SubOutcome::Available, eas_id, sub_id, p);
                SubStart::Ended(SubOutcome::Available)
            }
            None => SubStart::Raced,
        });
    }

    let mut st = lock(slot);
    if !st.pending_subs.contains_key(sub_id) {
        return Some(SubStart::Raced);
    }
    let now = Instant::now();
    let (start, seq) = match st.in_progress.filter(|p| now < p.until) {
        Some(p) => {
            nextgcore_demo::demo_log!(
                info,
                DEMO_KEY,
                "EES-INST join easId={eas_id:?} seq={} subId={sub_id}",
                p.seq
            );
            (SubStart::Joined(p.seq), p.seq)
        }
        None => {
            let seq = TRIGGER_SEQ.fetch_add(1, Ordering::Relaxed);
            if let Err(why) = trigger(
                &plan.config.spool_dir,
                seq,
                eas_id,
                req_comp.as_deref(),
                REASON_SUBSCRIPTION,
            ) {
                let p = st.pending_subs.remove(sub_id).unwrap_or(pending);
                drop(st);
                nextgcore_demo::demo_log!(
                    warn,
                    DEMO_KEY,
                    "EES-INST spool-error easId={eas_id:?} seq={seq} subId={sub_id} ({why})"
                );
                end_sub(
                    SubOutcome::SpoolError,
                    eas_id,
                    sub_id,
                    PendingSub { seq, ..p },
                );
                return Some(SubStart::Ended(SubOutcome::SpoolError));
            }
            st.in_progress = Some(InProgress {
                seq,
                until: now + plan.config.wait * 2,
            });
            (SubStart::Triggered(seq), seq)
        }
    };
    if let Some(p) = st.pending_subs.get_mut(sub_id) {
        p.seq = seq;
    }
    drop(st);
    spawn_timeout(
        Arc::clone(&plan),
        eas_id.to_string(),
        sub_id.to_string(),
        seq,
    );
    Some(start)
}

/// End `sub_id`'s wait for trigger `seq` as `timeout` after `wait_ms`, unless
/// it ended first. Needs a tokio runtime (every handler has one).
fn spawn_timeout(plan: Arc<Plan>, eas_id: String, sub_id: String, seq: u64) {
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    rt.spawn(async move {
        tokio::time::sleep(plan.config.wait).await;
        let Some(slot) = slot_of(&plan, &eas_id) else {
            return;
        };
        let ended = {
            let mut st = lock(slot);
            match st.pending_subs.get(&sub_id) {
                Some(p) if p.seq == seq => st.pending_subs.remove(&sub_id),
                _ => None,
            }
        };
        if let Some(p) = ended {
            end_sub(SubOutcome::Timeout, &eas_id, &sub_id, p);
        }
    });
}

/// Count `o` and log its line.
fn end_sub(o: SubOutcome, eas_id: &str, sub_id: &str, p: PendingSub) {
    SUBSCRIPTION.inc(&[o.label()]);
    nextgcore_demo::demo_log!(
        info,
        DEMO_KEY,
        "{}",
        sub_outcome_line(o, eas_id, p.seq, sub_id, p.started.elapsed().as_millis())
    );
}

/// `EES-INST outcome=<o> easId="<id>" seq=<n> subId=<S> waited_ms=<w>`;
/// `seq=0` when no trigger was joined or written.
pub fn sub_outcome_line(
    o: SubOutcome,
    eas_id: &str,
    seq: u64,
    sub_id: &str,
    waited_ms: u128,
) -> String {
    format!(
        "EES-INST outcome={} easId={eas_id:?} seq={seq} subId={sub_id} waited_ms={waited_ms}",
        o.label()
    )
}

/// The notification build is about to notify `sub_id` of `eas_id`:
/// if the subscription is pending on it, end it `ready` and return the
/// `easInstInfos` to send. Called under the `disc_subscriptions` read lock.
pub fn inst_infos_for(
    sub_id: &str,
    eas_id: &str,
) -> Option<BTreeMap<String, EasInstantiationInfo>> {
    let plan = plan()?;
    let slot = slot_of(&plan, eas_id)?;
    let p = lock(slot).pending_subs.remove(sub_id)?;
    end_sub(SubOutcome::Ready, eas_id, sub_id, p);
    Some(BTreeMap::from([(
        eas_id.to_string(),
        EasInstantiationInfo {
            eas_id: eas_id.to_string(),
            status: INSTANTIATED.to_string(),
        },
    )]))
}

/// `eas` registered and `sub_id`'s filter refused it: if the subscription is
/// pending on it, log which check failed (it will end `timeout`). Called
/// under the `disc_subscriptions` read lock.
pub fn on_filter_miss(sub_id: &str, eas: &EasProfile, filter: Option<&EasDiscoveryFilter>) {
    let Some(plan) = plan() else {
        return;
    };
    let Some(slot) = slot_of(&plan, &eas.eas_id) else {
        return;
    };
    let Some(p) = lock(slot).pending_subs.get(sub_id).copied() else {
        return;
    };
    nextgcore_demo::demo_log!(
        info,
        DEMO_KEY,
        "{}",
        filter_miss_line(&eas.eas_id, p.seq, sub_id, filter_miss_reason(filter, eas))
    );
}

/// `EES-INST filter-miss easId="<id>" seq=<n> subId=<S> failed=<check>`.
pub fn filter_miss_line(eas_id: &str, seq: u64, sub_id: &str, failed: &str) -> String {
    format!("EES-INST filter-miss easId={eas_id:?} seq={seq} subId={sub_id} failed={failed}")
}

/// Which check of `filter` refused `eas`: in the `acChars[].acProf` naming
/// it, `acId` (not among the EAS's `acIds`) or the KPI it falls short of
/// (`respTime`, `avail`, `reqRate`); `filter` for any other part.
pub fn filter_miss_reason(filter: Option<&EasDiscoveryFilter>, eas: &EasProfile) -> &'static str {
    let Some(filter) = filter else {
        return "filter";
    };
    for c in &filter.ac_chars {
        let prof = &c.ac_prof;
        let Some(d) = prof
            .eass
            .as_deref()
            .and_then(|e| e.iter().find(|d| d.eas_id == eas.eas_id))
        else {
            continue;
        };
        if let Some(ids) = eas.ac_ids.as_ref().filter(|i| !i.is_empty()) {
            if !ids.contains(&prof.ac_id) {
                return "acId";
            }
        }
        if let Some(kpi) = crate::context::kpi_shortfall(eas, d.minimum_req_svc_kpis.as_ref()) {
            return kpi;
        }
    }
    "filter"
}

/// `sub_id` was deleted: end its wait `cancelled`, if it had one.
pub fn forget_subscription(sub_id: &str) {
    let Some(plan) = plan() else {
        return;
    };
    for slot in &plan.slots {
        let taken = lock(slot).pending_subs.remove(sub_id);
        if let Some(p) = taken {
            end_sub(SubOutcome::Cancelled, &slot.entry.eas_id, sub_id, p);
        }
    }
}

#[cfg(test)]
#[path = "instantiation_tests.rs"]
mod tests;
