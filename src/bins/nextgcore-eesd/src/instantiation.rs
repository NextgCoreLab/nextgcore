//! nextgsim#472 (demo d443b-eas-lifecycle), Act 1, first slice (P2a): EAS
//! instantiation triggered by a discovery miss.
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
//! - Mode `lifecycle-sub` (the subscription trigger) is P2b and is refused at
//!   start-up.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::types::{
    DiscoveredEas, EasDiscoveryFilter, EasDiscoveryResp, EasInstantiationInfo, INSTANTIABLE,
    INSTANTIATED,
};

/// The demo's key under `demo:`.
pub const DEMO_KEY: &str = "d443b-eas-lifecycle";
/// `lifecycle` (Act 1 by discovery request), `lifecycle-sub` (by
/// subscription, P2b: refused at start-up in this build) and `control` (the
/// baseline: discovery as with the demo off).
pub const MODES: &[&str] = &["lifecycle", "lifecycle-sub", "control"];

/// What this binary registers under the `demo-d443b-eas-lifecycle` feature.
/// Act 1 is discovery only, so it needs no other demo.
pub const DEMO_SPEC: nextgcore_demo::DemoSpec = nextgcore_demo::DemoSpec {
    key: DEMO_KEY,
    modes: MODES,
    requires: &[],
};

/// The start-up refusal of mode `lifecycle-sub`.
pub const LIFECYCLE_SUB_REFUSAL: &str = "demo d443b-eas-lifecycle: mode lifecycle-sub needs the \
     subscription trigger (nextgsim#472 P2b), not in this build";

/// Waiters held at once per instantiable EAS; one more is answered at once.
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
    Control,
}

impl Mode {
    /// The mode named `s`; `lifecycle-sub` is refused with
    /// [`LIFECYCLE_SUB_REFUSAL`].
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "lifecycle" => Ok(Self::Lifecycle),
            "control" => Ok(Self::Control),
            "lifecycle-sub" => Err(LIFECYCLE_SUB_REFUSAL.to_string()),
            other => Err(format!("demo {DEMO_KEY}: unknown mode {other:?}")),
        }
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

#[derive(Debug, Default)]
struct SlotState {
    in_progress: Option<InProgress>,
    waiters: usize,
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
            match p.mode {
                Mode::Lifecycle => "lifecycle",
                Mode::Control => "control",
            },
            p.config.wait.as_millis(),
            p.config.spool_dir.display()
        );
    }
    *PLAN.write().unwrap_or_else(|e| e.into_inner()) = plan.map(Arc::new);
}

/// The `suppFeat` bits discovery offers: [`crate::types::EES_SUPPORTED_FEATURES`],
/// plus EdgeApp_2 while this demo is active in mode `lifecycle`.
pub fn discovery_supported_features() -> u64 {
    let base = crate::types::EES_SUPPORTED_FEATURES;
    match plan() {
        Some(p) if p.mode == Mode::Lifecycle => base | crate::types::EAS_DISCOVERY_EDGE_APP_2,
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
    out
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
    if !has_edge_app_2(negotiated) {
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
                if let Err(why) = trigger(&plan.config.spool_dir, seq, eas_id, req_comp.as_deref())
                {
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

/// Write the spool file and log the trigger.
fn trigger(spool_dir: &Path, seq: u64, eas_id: &str, req_comp: Option<&str>) -> Result<(), String> {
    let nonce = mint_nonce()?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    write_new(
        &spool_dir.join(format!("{nonce}.trigger")),
        spool_line(seq, eas_id, req_comp, ts).as_bytes(),
    )
    .map_err(|e| format!("{:?}", e.kind()))?;
    nextgcore_demo::demo_log!(info, DEMO_KEY, "{}", trigger_line(eas_id, seq));
    Ok(())
}

/// `EES-INST trigger easId="<id>" reason=discovery-miss seq=<n>`.
pub fn trigger_line(eas_id: &str, seq: u64) -> String {
    format!("EES-INST trigger easId={eas_id:?} reason=discovery-miss seq={seq}")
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

#[cfg(test)]
#[path = "instantiation_tests.rs"]
mod tests;
