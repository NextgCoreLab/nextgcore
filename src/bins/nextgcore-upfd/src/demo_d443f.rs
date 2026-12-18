//! nextgsim#476 (demo `d443f-compute-upf`), the UPF side: the Load Control
//! Information this UPF puts on its heartbeats can follow the compute load of
//! the EAS co-located with it, so the SMF's least-loaded UPF selection
//! (`compute-aware-upf`) follows it too.
//!
//! # What it adds
//! With the `demo-d443f-compute-upf` cargo feature built **and** the `demo:`
//! block on, the Load Metric of the heartbeat's Load Control Information (LCI)
//! comes from the demo's mode:
//!
//! - `colocated-eas`: `max(occupancy %, EAS busy %)`. Occupancy is the N4
//!   session count against `--max-sessions` / `UPF_MAX_SESSIONS` (a ceiling is required: without
//!   one the metric would be a raw count and could not be compared with a
//!   percentage). EAS busy is `100 - avl_comp * 100 / capacity`, from the file
//!   the co-located EAS writes (`upf.d443f.eas_load_file`, one line
//!   `avl_comp=<n> capacity=<n> ts=<unix seconds>`).
//! - `sessions`: occupancy only, the baseline.
//!
//! The LCI carries a **dedicated** Load Control Sequence Number that changes
//! only when the metric changes (TS 29.244 §6.2.3.3.2.1: "shall increment ...
//! whenever modifying some information in the Load Control Information IE ...
//! shall not be incremented otherwise"). It is the generation time in unix
//! seconds, or the previous number plus one when that is higher, so it also
//! grows across a restart. A `compute-aware-upf` build without the demo reuses
//! the heartbeat's PFCP sequence number, which the clause's NOTE rules out: that
//! existing deviation is left as it is, so a build with the demo off sends the
//! heartbeat it sent before, byte for byte (see the tests).
//!
//! # The load file
//! A refresher task reads it every [`REFRESH_EVERY`], off the heartbeat path:
//! opened with `O_NOFOLLOW | O_NONBLOCK` (no symlink, and a FIFO cannot block
//! the open), checked by `fstat` to be a regular file, and read up to
//! [`MAX_FILE_BYTES`]. The heartbeat uses the cached reading. A reading that
//! cannot be used ([`Why`]: missing, malformed, out of range, older than
//! `stale_after_s`, from the future, ...) falls back to occupancy: a WARN per
//! cause at most once a minute, and `upf_d443f_lci_fallback_total{why}`.
//!
//! # Non-normative
//! TS 29.244 leaves "the computation of the Load Metric ... to implementation"
//! (§6.2.3.3.2.2) and mentions "the load in the node"; counting the co-located
//! EAS as part of the node is this demo's reading. The LCI on the heartbeat is a
//! nextgcore extension (`compute-aware-upf`).
//!
//! # Off
//! A default build has no such module. A build with the feature and the demo
//! off changes nothing: no task, no log line, no metric series.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_yaml::Value;

/// The demo key (nextgsim#458 convention).
pub const DEMO_KEY: &str = "d443f-compute-upf";
/// The modes, shared with smfd, eesd and nr-she-eas.
pub const MODES: &[&str] = &["colocated-eas", "sessions"];

/// What upfd registers under the `demo-d443f-compute-upf` feature.
pub const DEMO_SPEC: nextgcore_demo::DemoSpec = nextgcore_demo::DemoSpec {
    key: DEMO_KEY,
    modes: MODES,
    requires: &[],
};

/// `upf.d443f.stale_after_s` when not set.
pub const DEFAULT_STALE_AFTER_S: u64 = 30;
/// The largest `stale_after_s` accepted.
pub const MAX_STALE_AFTER_S: u64 = 3600;
/// How often the refresher reads the load file.
pub const REFRESH_EVERY: Duration = Duration::from_secs(2);
/// The largest load file accepted.
pub const MAX_FILE_BYTES: usize = 256;
/// How far ahead of this UPF's clock a `ts` may be (clock skew).
pub const FUTURE_SKEW_S: u64 = 5;
/// The least time between two WARN lines for one fallback cause.
pub const WARN_EVERY: Duration = Duration::from_secs(60);

/// The demo's mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The metric is `max(occupancy %, EAS busy %)`.
    ColocatedEas,
    /// The metric is the occupancy, the baseline.
    Sessions,
}

impl Mode {
    /// The mode named `name`, one of [`MODES`].
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "colocated-eas" => Some(Self::ColocatedEas),
            "sessions" => Some(Self::Sessions),
            _ => None,
        }
    }

    /// The mode's name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ColocatedEas => "colocated-eas",
            Self::Sessions => "sessions",
        }
    }
}

/// The feature's config block, `upf.d443f`. Validated whenever the feature is
/// built; used only when the demo is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// `eas_load_file`: the co-located EAS's load file, an absolute path.
    pub eas_load_file: Option<PathBuf>,
    /// `stale_after_s`: a reading whose `ts` is older than this is not used.
    pub stale_after_s: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            eas_load_file: None,
            stale_after_s: DEFAULT_STALE_AFTER_S,
        }
    }
}

/// `upf.d443f` of the config root. Absent (or a root that is not a mapping):
/// the defaults. Any other shape, an unknown key or a bad value is an error.
pub fn settings_from_root(root: &Value) -> Result<Settings, String> {
    let mut settings = Settings::default();
    let block = match root.get("upf").and_then(|upf| upf.get("d443f")) {
        None | Some(Value::Null) => return Ok(settings),
        Some(Value::Mapping(block)) => block,
        Some(other) => return Err(format!("upf.d443f must be a mapping, not {other:?}")),
    };
    for (key, value) in block {
        match key.as_str() {
            Some("eas_load_file") => {
                let path = value
                    .as_str()
                    .filter(|p| Path::new(p).is_absolute())
                    .ok_or_else(|| {
                        format!("upf.d443f.eas_load_file must be an absolute path, not {value:?}")
                    })?;
                settings.eas_load_file = Some(PathBuf::from(path));
            }
            Some("stale_after_s") => {
                settings.stale_after_s = value
                    .as_u64()
                    .filter(|s| (1..=MAX_STALE_AFTER_S).contains(s))
                    .ok_or_else(|| {
                        format!(
                            "upf.d443f.stale_after_s must be a whole number of seconds in \
                             1..={MAX_STALE_AFTER_S}, not {value:?}"
                        )
                    })?;
            }
            _ => {
                return Err(format!(
                    "upf.d443f: unknown key {key:?} (known: eas_load_file, stale_after_s)"
                ))
            }
        }
    }
    Ok(settings)
}

/// Why a reading of the load file is not used. The label is the `why` of
/// `upf_d443f_lci_fallback_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Why {
    /// No such file.
    Missing,
    /// It could not be opened, examined or read.
    Unreadable,
    /// It is a symbolic link (`O_NOFOLLOW`).
    Symlink,
    /// It is not a regular file: a directory, a FIFO, a device, a socket.
    NotRegular,
    /// It holds more than [`MAX_FILE_BYTES`].
    TooLarge,
    /// It is empty.
    Empty,
    /// It is not `avl_comp=<n> capacity=<n> ts=<n>`.
    Malformed,
    /// A value is negative.
    Negative,
    /// `capacity` is 0.
    ZeroCapacity,
    /// `avl_comp` is above `capacity`.
    AvlAboveCapacity,
    /// `ts` is older than `stale_after_s`.
    Stale,
    /// `ts` is more than [`FUTURE_SKEW_S`] ahead of this UPF's clock.
    Future,
}

impl Why {
    /// Every cause, in label order of the metric.
    pub const ALL: [Why; 12] = [
        Why::Missing,
        Why::Unreadable,
        Why::Symlink,
        Why::NotRegular,
        Why::TooLarge,
        Why::Empty,
        Why::Malformed,
        Why::Negative,
        Why::ZeroCapacity,
        Why::AvlAboveCapacity,
        Why::Stale,
        Why::Future,
    ];

    /// The metric label.
    pub fn label(self) -> &'static str {
        match self {
            Why::Missing => "missing",
            Why::Unreadable => "unreadable",
            Why::Symlink => "symlink",
            Why::NotRegular => "not-regular",
            Why::TooLarge => "too-large",
            Why::Empty => "empty",
            Why::Malformed => "malformed",
            Why::Negative => "negative",
            Why::ZeroCapacity => "zero-capacity",
            Why::AvlAboveCapacity => "avl-above-capacity",
            Why::Stale => "stale",
            Why::Future => "future",
        }
    }
}

/// A reading that cannot be used: the cause and what was seen.
pub type Unusable = (Why, String);

/// One reading of the EAS load file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EasLoad {
    /// Available compute, `avl_comp`.
    pub avl_comp: u64,
    /// Compute capacity, `capacity`: above 0, at least `avl_comp`.
    pub capacity: u64,
    /// When the EAS wrote it, unix seconds.
    pub ts: u64,
}

impl EasLoad {
    /// The busy share, `100 - avl_comp * 100 / capacity`, in percent.
    pub fn busy_pct(self) -> u8 {
        let available = self.avl_comp.saturating_mul(100) / self.capacity.max(1);
        100u64.saturating_sub(available).min(100) as u8
    }

    /// The reading, if `ts` is neither older than `stale_after_s` nor more than
    /// [`FUTURE_SKEW_S`] ahead of `now` (unix seconds).
    pub fn current(self, now: u64, stale_after_s: u64) -> Result<Self, Unusable> {
        if self.ts > now.saturating_add(FUTURE_SKEW_S) {
            return Err((
                Why::Future,
                format!("ts={} is {} s ahead", self.ts, self.ts - now),
            ));
        }
        let age = now.saturating_sub(self.ts);
        if age > stale_after_s {
            return Err((
                Why::Stale,
                format!(
                    "ts={} is {age} s old (stale_after_s={stale_after_s})",
                    self.ts
                ),
            ));
        }
        Ok(self)
    }
}

/// Parse the load file's content: `avl_comp=<n> capacity=<n> ts=<n>`, in any
/// order, separated by white space, each key once.
pub fn parse_load(bytes: &[u8]) -> Result<EasLoad, Unusable> {
    let text = std::str::from_utf8(bytes).map_err(|_| (Why::Malformed, "not UTF-8".into()))?;
    let text = text.trim();
    if text.is_empty() {
        return Err((Why::Empty, "empty".into()));
    }
    let malformed = || (Why::Malformed, format!("{text:?}"));
    let (mut avl, mut cap, mut ts) = (None, None, None);
    for token in text.split_whitespace() {
        let (key, value) = token.split_once('=').ok_or_else(malformed)?;
        let slot = match key {
            "avl_comp" => &mut avl,
            "capacity" => &mut cap,
            "ts" => &mut ts,
            _ => return Err(malformed()),
        };
        if slot.is_some() {
            return Err(malformed());
        }
        let number: i128 = value.parse().map_err(|_| malformed())?;
        if number < 0 {
            return Err((Why::Negative, token.to_string()));
        }
        *slot = Some(u64::try_from(number).map_err(|_| malformed())?);
    }
    let (Some(avl_comp), Some(capacity), Some(ts)) = (avl, cap, ts) else {
        return Err(malformed());
    };
    if capacity == 0 {
        return Err((Why::ZeroCapacity, "capacity=0".into()));
    }
    if avl_comp > capacity {
        return Err((
            Why::AvlAboveCapacity,
            format!("avl_comp={avl_comp} > capacity={capacity}"),
        ));
    }
    Ok(EasLoad {
        avl_comp,
        capacity,
        ts,
    })
}

/// Read the load file at `path`: `O_NOFOLLOW | O_NONBLOCK`, a regular file by
/// `fstat`, at most [`MAX_FILE_BYTES`]. Never blocks on a FIFO.
pub fn read_load_file(path: &Path) -> Result<EasLoad, Unusable> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            _ if e.kind() == std::io::ErrorKind::NotFound => (Why::Missing, e.to_string()),
            Some(libc::ELOOP) => (Why::Symlink, e.to_string()),
            _ => (Why::Unreadable, e.to_string()),
        })?;
    let meta = file
        .metadata()
        .map_err(|e| (Why::Unreadable, e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err((Why::NotRegular, format!("{:?}", meta.file_type())));
    }
    let mut bytes = Vec::with_capacity(MAX_FILE_BYTES + 1);
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| (Why::Unreadable, e.to_string()))?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err((Why::TooLarge, format!("more than {MAX_FILE_BYTES} bytes")));
    }
    parse_load(&bytes)
}

/// The last LCI this UPF sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Lci {
    seq: u32,
    metric: u8,
}

/// The fallbacks of one cause.
#[derive(Debug, Default)]
struct Fallback {
    count: u64,
    warnings: u64,
    last_warn: Option<Instant>,
}

/// The demo's state while it is on.
#[derive(Debug)]
struct Active {
    mode: Mode,
    max_sessions: usize,
    settings: Settings,
    /// The refresher's latest reading.
    cache: Mutex<Result<EasLoad, Unusable>>,
    lci: Mutex<Option<Lci>>,
    fallbacks: Mutex<BTreeMap<Why, Fallback>>,
}

impl Active {
    fn new(mode: Mode, max_sessions: usize, settings: Settings) -> Self {
        Self {
            mode,
            max_sessions,
            settings,
            cache: Mutex::new(Err((Why::Missing, "not read yet".into()))),
            lci: Mutex::new(None),
            fallbacks: Mutex::new(BTreeMap::new()),
        }
    }

    fn note_fallback(&self, why: Why, detail: &str) {
        let mut fallbacks = self.fallbacks.lock().unwrap_or_else(|e| e.into_inner());
        let entry = fallbacks.entry(why).or_default();
        entry.count += 1;
        if entry.last_warn.is_none_or(|at| at.elapsed() >= WARN_EVERY) {
            entry.last_warn = Some(Instant::now());
            entry.warnings += 1;
            nextgcore_demo::demo_log!(
                warn,
                DEMO_KEY,
                "EAS load from {} unusable ({}: {detail}): the LCI falls back to session \
                 occupancy",
                self.load_file_display(),
                why.label()
            );
        }
    }

    fn load_file_display(&self) -> String {
        self.settings
            .eas_load_file
            .as_deref()
            .map_or_else(|| "-".into(), |p| p.display().to_string())
    }

    /// `occupancy O% of N`, or `sessions O (no ceiling)` without one.
    fn occupancy_text(&self, occupancy: u8) -> String {
        if self.max_sessions > 0 {
            format!("occupancy {occupancy}% of {}", self.max_sessions)
        } else {
            format!("sessions {occupancy} (no --max-sessions ceiling)")
        }
    }
}

/// The demo's state: `Some` only while it is on.
static ACTIVE: RwLock<Option<Arc<Active>>> = RwLock::new(None);

fn active() -> Option<Arc<Active>> {
    ACTIVE.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Startup: validate `upf.d443f` (always, when built) and, when the demo is on
/// in `mode`, install it. `colocated-eas` needs `eas_load_file` and a
/// `--max-sessions` / `UPF_MAX_SESSIONS` ceiling (`max_sessions` > 0). An error must fail
/// startup.
pub fn configure(
    mode: Option<&str>,
    root: &Value,
    max_sessions: usize,
) -> Result<Option<Mode>, String> {
    let settings = settings_from_root(root)?;
    let Some(name) = mode else {
        return Ok(None);
    };
    let mode = Mode::parse(name).ok_or_else(|| format!("{DEMO_KEY}: unknown mode {name:?}"))?;
    if mode == Mode::ColocatedEas {
        if settings.eas_load_file.is_none() {
            return Err(format!(
                "{DEMO_KEY} mode=colocated-eas needs upf.d443f.eas_load_file, the co-located \
                 EAS's load file"
            ));
        }
        if max_sessions == 0 {
            return Err(format!(
                "{DEMO_KEY} mode=colocated-eas needs a --max-sessions / UPF_MAX_SESSIONS ceiling \
                 above 0: without one \
                 the occupancy is a raw session count, which cannot be compared with the \
                 EAS's busy percentage"
            ));
        }
    }
    let active = Active::new(mode, max_sessions, settings);
    match mode {
        Mode::ColocatedEas => nextgcore_demo::demo_log!(
            warn,
            DEMO_KEY,
            "mode=colocated-eas: the heartbeat LCI metric is max(occupancy of {max_sessions}, \
             busy of the EAS in {}), with its own LCI sequence number (non-normative: TS \
             29.244 §6.2.3.3.2.2 leaves the Load Metric to implementation)",
            active.load_file_display()
        ),
        Mode::Sessions => nextgcore_demo::demo_log!(
            warn,
            DEMO_KEY,
            "mode=sessions: the heartbeat LCI metric is the session occupancy, with its own \
             LCI sequence number"
        ),
    }
    *ACTIVE.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(active));
    Ok(Some(mode))
}

/// Read the load file now and cache the reading. A no-op unless the demo is
/// on in `colocated-eas`. Blocking: the refresher runs it off the runtime.
pub fn refresh_now() {
    let Some(active) = active() else { return };
    let Some(path) = active
        .settings
        .eas_load_file
        .as_deref()
        .filter(|_| active.mode == Mode::ColocatedEas)
    else {
        return;
    };
    let reading = read_load_file(path);
    *active.cache.lock().unwrap_or_else(|e| e.into_inner()) = reading;
}

/// Start the refresher when the demo is on in `colocated-eas`: one read now,
/// then one every [`REFRESH_EVERY`] off the runtime's threads, until
/// `shutdown`.
pub fn spawn_refresher(shutdown: Arc<AtomicBool>) {
    if !active().is_some_and(|a| a.mode == Mode::ColocatedEas) {
        return;
    }
    refresh_now();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(REFRESH_EVERY);
        tick.tick().await;
        while !shutdown.load(Ordering::Relaxed) {
            tick.tick().await;
            if tokio::task::spawn_blocking(refresh_now).await.is_err() {
                log::error!(
                    "{} the load file refresher panicked",
                    nextgcore_demo::prefix(DEMO_KEY)
                );
            }
        }
    });
}

/// The LCI of a heartbeat sent now, with `occupancy` from `get_load()`: the
/// dedicated sequence number and the metric. `None` when the demo is off (the
/// heartbeat carries what it carried before).
pub fn heartbeat_lci(occupancy: u8) -> Option<(u32, u8)> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    heartbeat_lci_at(occupancy, now)
}

/// [`heartbeat_lci`] at `now`, unix seconds.
pub fn heartbeat_lci_at(occupancy: u8, now: u64) -> Option<(u32, u8)> {
    let active = active()?;
    let occupancy_text = active.occupancy_text(occupancy);
    let (metric, why) = match active.mode {
        Mode::Sessions => (occupancy, occupancy_text),
        Mode::ColocatedEas => {
            let reading = active
                .cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .and_then(|load| load.current(now, active.settings.stale_after_s));
            match reading {
                Ok(load) => {
                    let busy = load.busy_pct();
                    (
                        occupancy.max(busy),
                        format!("eas busy {busy}%, {occupancy_text}"),
                    )
                }
                Err((cause, detail)) => {
                    active.note_fallback(cause, &detail);
                    (
                        occupancy,
                        format!("eas load unusable: {}; {occupancy_text}", cause.label()),
                    )
                }
            }
        }
    };
    let metric = metric.min(100);
    let mut last = active.lci.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(prev) = *last {
        if prev.metric == metric {
            return Some((prev.seq, metric));
        }
    }
    // §6.2.3.3.2.1: incremented when the information changes, and only then;
    // the generation time where it is higher, so it grows across a restart. A
    // roll-over resets it to the time, which the receiver is prepared for.
    let now32 = u32::try_from(now).unwrap_or(u32::MAX);
    let seq = match *last {
        Some(prev) => prev
            .seq
            .checked_add(1)
            .map_or(now32, |next| next.max(now32)),
        None => now32,
    };
    *last = Some(Lci { seq, metric });
    nextgcore_demo::demo_log!(info, DEMO_KEY, "LCI metric={metric} lci_seq={seq} ({why})");
    Some((seq, metric))
}

/// Append the demo's metric families to the `/metrics` body: nothing when the
/// demo is off.
pub fn render_metrics(out: &mut String) {
    let Some(active) = active() else { return };
    out.push_str(
        "# HELP upf_d443f_lci_metric Load Metric of the last Load Control Information sent \
         (demo d443f-compute-upf)\n# TYPE upf_d443f_lci_metric gauge\n",
    );
    if let Some(lci) = *active.lci.lock().unwrap_or_else(|e| e.into_inner()) {
        out.push_str(&format!("upf_d443f_lci_metric {}\n", lci.metric));
    }
    out.push_str(
        "# HELP upf_d443f_lci_fallback_total Heartbeats whose LCI fell back to session \
         occupancy, by cause (demo d443f-compute-upf)\n\
         # TYPE upf_d443f_lci_fallback_total counter\n",
    );
    let fallbacks = active.fallbacks.lock().unwrap_or_else(|e| e.into_inner());
    for why in Why::ALL {
        let count = fallbacks.get(&why).map_or(0, |f| f.count);
        out.push_str(&format!(
            "upf_d443f_lci_fallback_total{{why=\"{}\"}} {count}\n",
            why.label()
        ));
    }
}

/// Serialises the tests that install the demo state, including the ones in
/// `pfcp_path` that send heartbeats.
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Test only: the demo state put back to off when it drops.
#[cfg(test)]
#[must_use = "it turns the demo off when it drops"]
pub(crate) struct Installed;

#[cfg(test)]
impl Installed {
    /// Install `mode` with these settings, as [`configure`] would, without the
    /// banner. Hold [`TEST_LOCK`].
    pub(crate) fn new(mode: Mode, max_sessions: usize, settings: Settings) -> Self {
        *ACTIVE.write().unwrap() = Some(Arc::new(Active::new(mode, max_sessions, settings)));
        Self
    }
}

#[cfg(test)]
impl Drop for Installed {
    fn drop(&mut self) {
        *ACTIVE.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

#[cfg(test)]
mod tests;
