//! nextgsim#476 (demo `d443f-compute-upf`), the SMF side: makes the
//! compute-aware UPF selection (`compute-aware-upf`, issue #20) visible.
//!
//! # What it adds
//! With the `demo-d443f-compute-upf` cargo feature built **and** the `demo:` block
//! on (either mode), the SMF:
//! - logs, at INFO, every change of the load a UPF reports in the Load Control
//!   Information of its heartbeat:
//!   `[demo:d443f-compute-upf] LCI peer=<name> metric=<v> seq=<s>`. `metric` is
//!   the value the selection uses (clamped to 100); `seq` is the Load Control
//!   Sequence Number as received, so the demo check can pair the line with the
//!   UPF's own line by equal seq. A report that leaves the stored load as it was
//!   logs nothing; the first report after the load was cleared (association
//!   lost) logs again;
//! - logs, at INFO, every UPF selection for a new session, with the candidates
//!   exactly as [`crate::pfcp_path::select_least_loaded`] saw them:
//!   `[demo:d443f-compute-upf] select_upf pool=<n> candidates=[<name> load=<v|none> assoc=<bool>, ...] chosen=<name> mode=<mode> reason=<why>`.
//!   `reason` is `least-loaded`, `tie-break` (another associated candidate has
//!   the same rank; the lowest index wins), `only-associated`, or
//!   `none-associated` (the default peer, as `select_upf` falls back to). A pool of
//!   at most one ends in `(single UPF: default peer)` instead;
//! - exports `smf_d443f_upf_load{peer}` (the stored load of each UPF that has
//!   reported one) and `smf_d443f_select_total{chosen}`.
//!
//! The selection is unchanged: the line is built from the same candidate snapshot
//! the choice is made from. `<name>` is the UPF's configured hostname
//! (`UPF_PFCP_ADDR=upf-b,upf-a`), or its address when it was configured as one.
//! Both modes behave the same here: the mode selects what the UPF reports.
//!
//! # Off
//! A default build has no such module. A build with the feature but the demo off
//! logs no line and renders neither family (see the tests).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;

use crate::pfcp_path::PfcpClient;

/// The demo key (nextgsim#458 convention).
pub const DEMO_KEY: &str = "d443f-compute-upf";
/// The modes, shared with upfd, eesd and nr-she-eas.
pub const MODES: &[&str] = &["colocated-eas", "sessions"];

/// What this binary registers under the `demo-d443f-compute-upf` feature.
pub const DEMO_SPEC: nextgcore_demo::DemoSpec = nextgcore_demo::DemoSpec {
    key: DEMO_KEY,
    modes: MODES,
    requires: &[],
};

/// The active mode: 0 when the demo is off, `i + 1` for `MODES[i]`. Set once at
/// startup; tests set it under [`TEST_LOCK`].
static MODE: AtomicU8 = AtomicU8::new(0);

/// The stored load of each UPF that has reported one, by name: the gauge.
static LOADS: Mutex<BTreeMap<String, u8>> = Mutex::new(BTreeMap::new());
/// Selections by the chosen UPF's name: the counter.
static SELECTIONS: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());

/// Serialises the tests that set [`MODE`]. Taken after `PROCESS_STATE_TEST_LOCK`
/// and `pfcp_path::N4_TEST_LOCK`.
#[cfg(test)]
pub(crate) static TEST_LOCK: crate::context::TestLock = crate::context::TestLock::new();

/// Every line logged, for the tests (which filter by their own peer names).
#[cfg(test)]
pub(crate) static LOGGED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Install the startup decision: `mode` is the demo's active mode, if any.
pub fn install(mode: Option<&str>) {
    set_mode(mode);
    if let Some(mode) = self::mode() {
        nextgcore_demo::demo_log!(
            warn,
            DEMO_KEY,
            "mode={mode}: logging UPF load changes (LCI peer=) and every UPF selection \
             (select_upf pool=); the selection itself is unchanged"
        );
    }
}

fn set_mode(mode: Option<&str>) {
    let v = mode
        .and_then(|m| MODES.iter().position(|k| *k == m))
        .map_or(0, |i| i as u8 + 1);
    MODE.store(v, Ordering::SeqCst);
}

/// The active mode, `None` when the demo is off.
pub fn mode() -> Option<&'static str> {
    match MODE.load(Ordering::SeqCst) {
        0 => None,
        v => MODES.get(usize::from(v) - 1).copied(),
    }
}

/// Whether the demo is on.
pub fn active() -> bool {
    mode().is_some()
}

/// Test only: set the mode without the banner. Hold [`TEST_LOCK`].
#[cfg(test)]
pub(crate) fn set_mode_for_test(mode: Option<&str>) {
    set_mode(mode);
}

/// #2270 pattern: puts [`MODE`] back as it was when made, when it drops, passing
/// or panicking. It borrows [`TEST_LOCK`]'s guard, so it restores while that
/// lock is held.
#[cfg(test)]
#[must_use = "it restores when it drops"]
pub(crate) struct ModeRestore<'held>(u8, &'held crate::context::TestLockGuard);

#[cfg(test)]
impl<'held> ModeRestore<'held> {
    pub(crate) fn new(held: &'held crate::context::TestLockGuard) -> Self {
        assert!(
            held.is_of(&TEST_LOCK),
            "ModeRestore: pass demo_d443f::TEST_LOCK's guard"
        );
        Self(MODE.load(Ordering::SeqCst), held)
    }
}

#[cfg(test)]
impl Drop for ModeRestore<'_> {
    fn drop(&mut self) {
        MODE.store(self.0, Ordering::SeqCst);
    }
}

/// The name a UPF goes by in the demo's lines and labels: its configured
/// hostname, else its address. Bounded by the configured pool.
pub fn peer_name(client: &PfcpClient) -> String {
    client
        .peer_hostname()
        .map(str::to_string)
        .unwrap_or_else(|| client.peer().to_string())
}

/// The `LCI` line for a report the SMF accepted, or `None` when the stored load
/// did not change (`previous` is the load stored before the report).
pub fn lci_line(peer: &str, previous: Option<u8>, metric: u8, seq: u32) -> Option<String> {
    (previous != Some(metric)).then(|| format!("LCI peer={peer} metric={metric} seq={seq}"))
}

/// A heartbeat's Load Control Information was accepted: `metric` (clamped) is now
/// the stored load of `client`, replacing `previous`; `seq` is as received.
pub fn on_lci_accepted(client: &PfcpClient, previous: Option<u8>, metric: u8, seq: u32) {
    if !active() {
        return;
    }
    let name = peer_name(client);
    if let Some(line) = lci_line(&name, previous, metric, seq) {
        emit(line);
    }
    if let Ok(mut loads) = LOADS.lock() {
        loads.insert(name, metric);
    }
}

/// `client`'s stored load was cleared (the association went): its gauge goes
/// too, since the selection now ranks it as unknown.
pub fn on_load_cleared(client: &PfcpClient) {
    if !active() {
        return;
    }
    if let Ok(mut loads) = LOADS.lock() {
        loads.remove(&peer_name(client));
    }
}

/// Why `select_least_loaded` picked `idx` from `candidates`.
pub fn selection_reason(candidates: &[(bool, Option<u8>)], idx: usize) -> &'static str {
    let associated = candidates.iter().filter(|(a, _)| *a).count();
    if associated == 1 {
        return "only-associated";
    }
    let rank = crate::pfcp_path::load_rank(candidates[idx].1);
    let tied = candidates
        .iter()
        .enumerate()
        .any(|(j, (a, load))| j != idx && *a && crate::pfcp_path::load_rank(*load) == rank);
    if tied {
        "tie-break"
    } else {
        "least-loaded"
    }
}

fn candidates_text(names: &[String], candidates: &[(bool, Option<u8>)]) -> String {
    let mut out = String::new();
    for (i, (name, (associated, load))) in names.iter().zip(candidates).enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{name} load=");
        match load {
            Some(v) => {
                let _ = write!(out, "{v}");
            }
            None => out.push_str("none"),
        }
        let _ = write!(out, " assoc={associated}");
    }
    out
}

/// The `select_upf` line for a pool of two or more. `picked` is what
/// `select_least_loaded(candidates)` returned; `default` names the peer
/// `select_upf` falls back to when it is `None`. Returns the line and the chosen
/// name.
pub fn selection_line(
    names: &[String],
    candidates: &[(bool, Option<u8>)],
    picked: Option<usize>,
    default: Option<&str>,
    mode: &str,
) -> (String, String) {
    let (chosen, reason) = match picked {
        Some(idx) => (
            names[idx].clone(),
            selection_reason(candidates, idx).to_string(),
        ),
        None => (
            default.unwrap_or("none").to_string(),
            "none-associated (no associated UPF: default peer)".to_string(),
        ),
    };
    let line = format!(
        "select_upf pool={} candidates=[{}] chosen={chosen} mode={mode} reason={reason}",
        names.len(),
        candidates_text(names, candidates),
    );
    (line, chosen)
}

/// The `select_upf` line for a pool of at most one: the default peer, whatever
/// its state. Returns the line and the chosen name.
pub fn single_line(
    names: &[String],
    candidates: &[(bool, Option<u8>)],
    default: Option<&str>,
    mode: &str,
) -> (String, String) {
    let chosen = default.unwrap_or("none").to_string();
    let line = format!(
        "select_upf pool={} candidates=[{}] chosen={chosen} mode={mode} (single UPF: default peer)",
        names.len(),
        candidates_text(names, candidates),
    );
    (line, chosen)
}

/// `select_upf` chose among `pool` (two or more) from the snapshot `candidates`;
/// with `picked` `None` it falls back to the default peer.
pub fn on_selection(
    pool: &[std::sync::Arc<PfcpClient>],
    candidates: &[(bool, Option<u8>)],
    picked: Option<usize>,
) {
    let Some(mode) = mode() else {
        return;
    };
    let names: Vec<String> = pool.iter().map(|c| peer_name(c)).collect();
    let default = picked
        .is_none()
        .then(crate::pfcp_path::global_client)
        .flatten()
        .map(|c| peer_name(&c));
    let (line, chosen) = selection_line(&names, candidates, picked, default.as_deref(), mode);
    emit(line);
    count(chosen);
}

/// `select_upf` returned the default peer for a pool of at most one. Reads the
/// pool's association state only when the demo is on.
pub async fn on_single(pool: &[std::sync::Arc<PfcpClient>], default: Option<&PfcpClient>) {
    let Some(mode) = mode() else {
        return;
    };
    let names: Vec<String> = pool.iter().map(|c| peer_name(c)).collect();
    let candidates = crate::pfcp_path::upf_candidates(pool).await;
    let default = default.map(peer_name);
    let (line, chosen) = single_line(&names, &candidates, default.as_deref(), mode);
    emit(line);
    count(chosen);
}

fn emit(line: String) {
    nextgcore_demo::demo_log!(info, DEMO_KEY, "{line}");
    #[cfg(test)]
    if let Ok(mut logged) = LOGGED.lock() {
        logged.push(line);
    }
}

fn count(chosen: String) {
    if let Ok(mut n) = SELECTIONS.lock() {
        *n.entry(chosen).or_default() += 1;
    }
}

/// The stored load gauge of `peer`, if it has one.
pub fn load_of(peer: &str) -> Option<u8> {
    LOADS.lock().ok().and_then(|l| l.get(peer).copied())
}

/// How many selections chose `peer`.
pub fn selections_of(peer: &str) -> u64 {
    SELECTIONS
        .lock()
        .ok()
        .and_then(|n| n.get(peer).copied())
        .unwrap_or(0)
}

/// Append the demo's families to `/metrics`. Writes nothing, not even a header,
/// with the demo off, so the scrape is the one a build without the feature serves.
pub fn render(out: &mut String) {
    if !active() {
        return;
    }
    use nextgcore_metrics::nf::{labels, write_header};
    write_header(
        out,
        "smf_d443f_upf_load",
        "gauge",
        "Load (0-100) each UPF last reported in the Load Control Information of its heartbeat, as UPF selection uses it (demo d443f-compute-upf)",
    );
    if let Ok(loads) = LOADS.lock() {
        for (peer, load) in loads.iter() {
            let _ = writeln!(
                out,
                "smf_d443f_upf_load{} {load}",
                labels(&[("peer", peer)])
            );
        }
    }
    write_header(
        out,
        "smf_d443f_select_total",
        "counter",
        "UPF selections for a new session, by the UPF chosen (demo d443f-compute-upf)",
    );
    if let Ok(n) = SELECTIONS.lock() {
        for (chosen, v) in n.iter() {
            let _ = writeln!(
                out,
                "smf_d443f_select_total{} {v}",
                labels(&[("chosen", chosen)])
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pfcp_path::select_least_loaded;

    fn names(n: usize) -> Vec<String> {
        ["upf-b", "upf-a", "upf-c"][..n]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    /// The line names exactly what `select_least_loaded` picks: a tie goes to the
    /// lowest index, an unknown load ranks worst, an un-associated peer is never
    /// chosen, and with none associated the default peer is named.
    #[test]
    fn the_select_line_names_what_select_least_loaded_picked_476() {
        let cases: &[(&[(bool, Option<u8>)], &str)] = &[
            (
                &[(true, Some(10)), (true, Some(90))],
                "select_upf pool=2 candidates=[upf-b load=10 assoc=true, upf-a load=90 assoc=true] chosen=upf-b mode=colocated-eas reason=least-loaded",
            ),
            (
                &[(true, Some(10)), (true, Some(0))],
                "select_upf pool=2 candidates=[upf-b load=10 assoc=true, upf-a load=0 assoc=true] chosen=upf-a mode=colocated-eas reason=least-loaded",
            ),
            (
                &[(true, Some(40)), (true, Some(40))],
                "select_upf pool=2 candidates=[upf-b load=40 assoc=true, upf-a load=40 assoc=true] chosen=upf-b mode=colocated-eas reason=tie-break",
            ),
            (
                &[(true, None), (true, Some(100))],
                "select_upf pool=2 candidates=[upf-b load=none assoc=true, upf-a load=100 assoc=true] chosen=upf-a mode=colocated-eas reason=least-loaded",
            ),
            (
                &[(true, None), (true, None)],
                "select_upf pool=2 candidates=[upf-b load=none assoc=true, upf-a load=none assoc=true] chosen=upf-b mode=colocated-eas reason=tie-break",
            ),
            (
                &[(false, Some(0)), (true, Some(90))],
                "select_upf pool=2 candidates=[upf-b load=0 assoc=false, upf-a load=90 assoc=true] chosen=upf-a mode=colocated-eas reason=only-associated",
            ),
            (
                &[(true, Some(30)), (false, Some(5)), (true, Some(20))],
                "select_upf pool=3 candidates=[upf-b load=30 assoc=true, upf-a load=5 assoc=false, upf-c load=20 assoc=true] chosen=upf-c mode=colocated-eas reason=least-loaded",
            ),
            (
                &[(false, Some(0)), (false, None)],
                "select_upf pool=2 candidates=[upf-b load=0 assoc=false, upf-a load=none assoc=false] chosen=upf-b mode=colocated-eas reason=none-associated (no associated UPF: default peer)",
            ),
        ];
        for (candidates, want) in cases {
            let names = names(candidates.len());
            let picked = select_least_loaded(candidates);
            let (line, chosen) =
                selection_line(&names, candidates, picked, Some("upf-b"), "colocated-eas");
            assert_eq!(line, *want);
            assert_eq!(
                chosen,
                picked.map_or("upf-b".to_string(), |i| names[i].clone()),
                "{candidates:?}"
            );
        }
    }

    /// The mode is the configured one, and a pool of one says so.
    #[test]
    fn a_pool_of_one_logs_the_default_peer_476() {
        let (line, chosen) = single_line(
            &["upf-a".to_string()],
            &[(true, Some(90))],
            Some("upf-a"),
            "sessions",
        );
        assert_eq!(
            line,
            "select_upf pool=1 candidates=[upf-a load=90 assoc=true] chosen=upf-a mode=sessions (single UPF: default peer)"
        );
        assert_eq!(chosen, "upf-a");
        let (line, chosen) = single_line(&[], &[], None, "sessions");
        assert_eq!(
            line,
            "select_upf pool=0 candidates=[] chosen=none mode=sessions (single UPF: default peer)"
        );
        assert_eq!(chosen, "none");
    }

    /// Change-only, with the seq as received.
    #[test]
    fn an_lci_line_is_logged_only_when_the_load_changes_476() {
        assert_eq!(
            lci_line("upf-a", None, 0, 1).as_deref(),
            Some("LCI peer=upf-a metric=0 seq=1")
        );
        assert_eq!(lci_line("upf-a", Some(0), 0, 2), None);
        assert_eq!(
            lci_line("upf-a", Some(0), 90, 7).as_deref(),
            Some("LCI peer=upf-a metric=90 seq=7")
        );
    }

    /// Unknown modes are not this module's to refuse (the registry does), and
    /// every registered mode round-trips.
    #[tokio::test]
    async fn the_modes_round_trip_476() {
        let held = TEST_LOCK.lock().await;
        let _restore = ModeRestore::new(&held);
        for m in MODES {
            set_mode_for_test(Some(m));
            assert_eq!(mode(), Some(*m));
        }
        set_mode_for_test(None);
        assert_eq!(mode(), None);
        assert!(!active());
    }
}
