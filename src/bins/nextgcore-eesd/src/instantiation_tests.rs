//! nextgsim#472 P2a: the d443b Act 1 trigger. Every test that installs a plan
//! holds [`lock_for_test`] and leaves the plan uninstalled.

use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize};

/// Uninstalls the plan when a test ends, however it ends.
struct Installed(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

impl Drop for Installed {
    fn drop(&mut self) {
        install(None);
    }
}

fn with_plan(mode: Mode, spool_dir: &Path, wait: Duration) -> Installed {
    let guard = lock_for_test();
    install(Some(Plan::new(
        mode,
        Config {
            instantiable: vec![Instantiable {
                eas_id: "eas-ar".into(),
                ac_ids: vec!["ac-ar".into()],
            }],
            wait,
            spool_dir: spool_dir.to_path_buf(),
        },
    )));
    Installed(guard)
}

/// A fresh 0700 spool directory under the system temp dir.
fn spool() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "eesd-d443b-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    prepare_spool(&dir).expect("spool");
    dir
}

fn spool_files(dir: &Path) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read_to_string(e.path()).unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

fn filter(ac_id: &str, eas_id: &str, req_comp: Option<&str>) -> EasDiscoveryFilter {
    let kpis = req_comp.map_or(
        serde_json::Value::Null,
        |r| serde_json::json!({ "reqComp": r }),
    );
    let mut eas = serde_json::json!({ "easId": eas_id });
    if !kpis.is_null() {
        eas["minimumReqSvcKPIs"] = kpis;
    }
    serde_json::from_value(serde_json::json!({
        "acChars": [{ "acProf": { "acId": ac_id, "eass": [eas] } }]
    }))
    .unwrap()
}

fn profile(eas_id: &str) -> DiscoveredEas {
    DiscoveredEas::of(
        serde_json::from_value(serde_json::json!({
            "easId": eas_id, "endPt": { "fqdn": format!("{eas_id}.example.com") }
        }))
        .unwrap(),
    )
}

fn status_of(resp: &EasDiscoveryResp) -> &str {
    resp.eas_inst_infos.as_ref().unwrap()["eas-ar"]
        .status
        .as_str()
}

fn count(o: Outcome) -> u64 {
    INSTANTIATION.get(&[o.label()])
}

const SHORT: Duration = Duration::from_millis(150);

/// `n` concurrent misses for `f`, as tasks.
fn spawn_misses<L>(
    n: usize,
    f: &EasDiscoveryFilter,
    lookup: L,
) -> Vec<tokio::task::JoinHandle<Option<EasDiscoveryResp>>>
where
    L: Fn() -> Vec<DiscoveredEas> + Clone + Send + 'static,
{
    (0..n)
        .map(|_| {
            let (f, lookup) = (f.clone(), lookup.clone());
            tokio::spawn(
                async move { on_discovery_miss(Some(&f), Some("8"), Some(true), lookup).await },
            )
        })
        .collect()
}

async fn join(
    handles: Vec<tokio::task::JoinHandle<Option<EasDiscoveryResp>>>,
) -> Vec<Option<EasDiscoveryResp>> {
    let mut out = Vec::new();
    for h in handles {
        out.push(h.await.expect("task"));
    }
    out
}

#[test]
fn config_parses_and_refuses_what_it_does_not_know() {
    let root = |yaml: &str| -> serde_yaml::Value { serde_yaml::from_str(yaml).unwrap() };
    let ok = config_from_root(&root(
        "ees:\n  eas_instantiation:\n    instantiable: [{eas_id: eas-ar, ac_ids: [ac-ar]}]\n",
    ))
    .unwrap()
    .unwrap();
    assert_eq!(ok.wait, Duration::from_millis(15_000));
    assert_eq!(ok.spool_dir, PathBuf::from("/run/d443b/spool"));
    assert_eq!(config_from_root(&root("ees: {}\n")).unwrap(), None);

    let err = |yaml: &str| config_from_root(&root(yaml)).unwrap_err();
    // The plan's dropped keys, by name.
    let e =
        err("ees:\n  eas_instantiation:\n    instantiable: [{eas_id: a, ac_ids: [x], edn: e}]\n");
    assert!(e.contains("unknown field `edn`"), "{e}");
    let e = err("ees:\n  eas_instantiation:\n    sizing: advertised\n    instantiable: [{eas_id: a, ac_ids: [x]}]\n");
    assert!(e.contains("unknown field `sizing`"), "{e}");
    for (yaml, want) in [
        ("instantiable: []", "1 to 8"),
        (
            "instantiable: [{eas_id: a, ac_ids: []}]",
            "non-empty ac_ids",
        ),
        (
            "instantiable: [{eas_id: a, ac_ids: ['']}]",
            "non-empty ac_ids",
        ),
        (
            "instantiable: [{eas_id: 'a b', ac_ids: [x]}]",
            "[A-Za-z0-9._-]",
        ),
        (
            "instantiable: [{eas_id: a, ac_ids: [x]}, {eas_id: a, ac_ids: [y]}]",
            "listed twice",
        ),
        (
            "instantiable: [{eas_id: a, ac_ids: [x]}]\n    wait_ms: 999",
            "1000 to 60000",
        ),
        (
            "instantiable: [{eas_id: a, ac_ids: [x]}]\n    wait_ms: 60001",
            "1000 to 60000",
        ),
        (
            "instantiable: [{eas_id: a, ac_ids: [x]}]\n    spool_dir: rel/dir",
            "absolute",
        ),
    ] {
        let e = err(&format!("ees:\n  eas_instantiation:\n    {yaml}\n"));
        assert!(e.contains(want), "{yaml}: {e}");
    }
    let nine: Vec<String> = (0..9)
        .map(|i| format!("{{eas_id: e{i}, ac_ids: [x]}}"))
        .collect();
    let e = err(&format!(
        "ees:\n  eas_instantiation:\n    instantiable: [{}]\n",
        nine.join(", ")
    ));
    assert!(e.contains("1 to 8"), "{e}");
}

#[test]
fn lifecycle_sub_is_refused_naming_p2b() {
    assert_eq!(Mode::parse("lifecycle"), Ok(Mode::Lifecycle));
    assert_eq!(Mode::parse("control"), Ok(Mode::Control));
    let e = Mode::parse("lifecycle-sub").unwrap_err();
    assert_eq!(e, LIFECYCLE_SUB_REFUSAL);
    assert!(e.contains("P2b"), "{e}");
}

/// The team lead's test: discovery offers 0x1|0x8 with the demo active in
/// mode lifecycle, and 0x1 otherwise; the other APIs' negotiation never moves.
#[test]
fn discovery_negotiates_edge_app_2_only_with_the_demo_in_lifecycle() {
    use crate::types::{negotiate_supp_feat, negotiate_supp_feat_with};
    let neg = |r: &str| negotiate_supp_feat_with(Some(r), discovery_supported_features());
    let dir = spool();
    {
        let _p = with_plan(Mode::Lifecycle, &dir, SHORT);
        assert_eq!(discovery_supported_features(), 0x9);
        assert_eq!(neg("8").as_deref(), Some("8"));
        assert_eq!(neg("9").as_deref(), Some("9"));
        assert_eq!(neg("f").as_deref(), Some("9"));
        assert_eq!(negotiate_supp_feat(Some("8")).as_deref(), Some("0"));
    }
    {
        let _p = with_plan(Mode::Control, &dir, SHORT);
        assert_eq!(discovery_supported_features(), 0x1);
        assert_eq!(neg("8").as_deref(), Some("0"));
    }
    let _g = lock_for_test();
    assert_eq!(discovery_supported_features(), 0x1);
    assert_eq!(neg("8").as_deref(), Some("0"));
    assert_eq!(neg("9").as_deref(), Some("1"));
}

/// Exactly one row of flag x EdgeApp_2 x mode x named entry triggers; every
/// other row is the plain 204 (`None`), counted by why.
#[tokio::test]
async fn trigger_truth_table() {
    for mode in [Mode::Lifecycle, Mode::Control] {
        for supp in ["8", "1"] {
            for flag in [None, Some(false), Some(true)] {
                for named in [true, false] {
                    let dir = spool();
                    let _p = with_plan(mode, &dir, SHORT);
                    let f = if named {
                        filter("ac-ar", "eas-ar", Some("100"))
                    } else {
                        filter("ac-ar", "eas-other", Some("100"))
                    };
                    let why = if !named {
                        None
                    } else if mode == Mode::Control {
                        Some(Outcome::Control)
                    } else if supp != "8" {
                        Some(Outcome::NoSuppFeat)
                    } else if flag != Some(true) {
                        Some(Outcome::NotTriggered)
                    } else {
                        None
                    };
                    let before = why.map(count);
                    let got = on_discovery_miss(Some(&f), Some(supp), flag, Vec::new).await;
                    let row = format!("{mode:?} supp={supp} flag={flag:?} named={named}");
                    let triggers =
                        mode == Mode::Lifecycle && supp == "8" && flag == Some(true) && named;
                    assert_eq!(got.is_some(), triggers, "{row}");
                    assert_eq!(spool_files(&dir).len(), usize::from(triggers), "{row}");
                    if let (Some(o), Some(b)) = (why, before) {
                        assert_eq!(count(o), b + 1, "{row}");
                    }
                    if triggers {
                        assert_eq!(status_of(&got.unwrap()), INSTANTIABLE, "{row}");
                    }
                }
            }
        }
    }
    // An acId outside the entry's ac_ids names nothing either.
    let dir = spool();
    let _p = with_plan(Mode::Lifecycle, &dir, SHORT);
    let f = filter("ac-other", "eas-ar", None);
    assert!(on_discovery_miss(Some(&f), Some("8"), Some(true), Vec::new)
        .await
        .is_none());
    assert!(spool_files(&dir).is_empty());
}

/// 8 concurrent misses: one spool file, and all eight answered INSTANTIATED
/// once the EAS registers.
#[tokio::test]
async fn concurrent_misses_trigger_once_and_all_wake() {
    let dir = spool();
    let _p = with_plan(Mode::Lifecycle, &dir, Duration::from_secs(5));
    let registered = Arc::new(AtomicBool::new(false));
    let f = filter("ac-ar", "eas-ar", Some("100"));
    let lookup = {
        let r = registered.clone();
        move || {
            if r.load(Ordering::SeqCst) {
                vec![profile("eas-ar")]
            } else {
                Vec::new()
            }
        }
    };
    let ready_before = count(Outcome::Ready);
    let started = Instant::now();
    let waits = spawn_misses(8, &f, lookup);
    tokio::time::sleep(Duration::from_millis(50)).await;
    registered.store(true, Ordering::SeqCst);
    on_registered("eas-ar");
    let answers = join(waits).await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "woken, not timed out"
    );
    assert_eq!(answers.len(), 8);
    for a in &answers {
        let a = a.as_ref().unwrap();
        assert_eq!(status_of(a), INSTANTIATED);
        assert_eq!(a.discovered_eas.len(), 1);
        assert_eq!(a.discovered_eas[0].eas.eas_id, "eas-ar");
    }
    assert_eq!(count(Outcome::Ready), ready_before + 8);
    assert_eq!(spool_files(&dir).len(), 1);
}

#[tokio::test]
async fn woken_without_a_match_is_no_match_and_unwoken_is_timeout() {
    let dir = spool();
    let _p = with_plan(Mode::Lifecycle, &dir, Duration::from_secs(5));
    let f = filter("ac-ar", "eas-ar", None);
    let wake = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        on_registered("eas-ar");
    };
    let started = Instant::now();
    let (got, ()) = tokio::join!(
        on_discovery_miss(Some(&f), Some("8"), Some(true), Vec::new),
        wake
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    let got = got.unwrap();
    assert_eq!(status_of(&got), INSTANTIABLE);
    assert!(got.discovered_eas.is_empty());
    drop(_p);

    let dir = spool();
    let _p = with_plan(Mode::Lifecycle, &dir, SHORT);
    let timeouts = count(Outcome::Timeout);
    let started = Instant::now();
    let got = on_discovery_miss(Some(&f), Some("8"), Some(true), Vec::new)
        .await
        .unwrap();
    assert!(started.elapsed() >= SHORT);
    assert_eq!(status_of(&got), INSTANTIABLE);
    assert_eq!(count(Outcome::Timeout), timeouts + 1);
}

/// An EAS that registered between the miss and the wait is found at once.
#[tokio::test]
async fn a_registration_before_the_wait_is_found_at_once() {
    let dir = spool();
    let _p = with_plan(Mode::Lifecycle, &dir, Duration::from_secs(5));
    let f = filter("ac-ar", "eas-ar", None);
    let started = Instant::now();
    let got = on_discovery_miss(Some(&f), Some("8"), Some(true), || vec![profile("eas-ar")])
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(status_of(&got), INSTANTIATED);
}

/// A registration after the slot lock is let go but before the wait is first
/// polled still wakes it: the wake is armed under the lock. Here the lookup
/// itself fires the registration, on its first call, and does not see it.
#[tokio::test]
async fn a_registration_between_the_lock_and_the_wait_is_not_lost() {
    let dir = spool();
    let _p = with_plan(Mode::Lifecycle, &dir, Duration::from_secs(5));
    let f = filter("ac-ar", "eas-ar", None);
    let calls = AtomicUsize::new(0);
    let lookup = || {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            on_registered("eas-ar");
        }
        Vec::new()
    };
    let no_match = count(Outcome::NoMatch);
    let started = Instant::now();
    let got = on_discovery_miss(Some(&f), Some("8"), Some(true), lookup)
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the wake was lost: waited {:?}",
        started.elapsed()
    );
    assert_eq!(status_of(&got), INSTANTIABLE);
    assert_eq!(count(Outcome::NoMatch), no_match + 1);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// A miss within `2 x wait_ms` of the trigger joins it; after that it
/// triggers again with a new seq.
#[tokio::test]
async fn a_re_miss_joins_until_the_cooldown_then_re_triggers() {
    let dir = spool();
    let _p = with_plan(Mode::Lifecycle, &dir, SHORT);
    let f = filter("ac-ar", "eas-ar", None);
    on_discovery_miss(Some(&f), Some("8"), Some(true), Vec::new).await;
    on_discovery_miss(Some(&f), Some("8"), Some(true), Vec::new).await;
    let files = spool_files(&dir);
    assert_eq!(files.len(), 1, "the second miss joined");
    tokio::time::sleep(SHORT * 2).await;
    on_discovery_miss(Some(&f), Some("8"), Some(true), Vec::new).await;
    let files = spool_files(&dir);
    assert_eq!(files.len(), 2, "re-triggered after the cooldown");
    let seq = |c: &str| c.split_whitespace().next().unwrap().to_string();
    assert_ne!(seq(&files[0].1), seq(&files[1].1));
}

#[tokio::test]
async fn the_waiter_cap_answers_the_next_one_at_once() {
    let dir = spool();
    let _p = with_plan(Mode::Lifecycle, &dir, Duration::from_secs(5));
    let f = filter("ac-ar", "eas-ar", None);
    let busy = count(Outcome::Busy);
    let held = spawn_misses(WAITER_CAP, &f, Vec::new);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(render_metrics().contains(&format!("eees_d443b_pending {WAITER_CAP}\n")));
    let started = Instant::now();
    let got = on_discovery_miss(Some(&f), Some("8"), Some(true), Vec::new)
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(status_of(&got), INSTANTIABLE);
    assert_eq!(count(Outcome::Busy), busy + 1);
    on_registered("eas-ar");
    let answers = join(held).await;
    assert_eq!(answers.len(), WAITER_CAP);
    assert_eq!(spool_files(&dir).len(), 1);
    assert!(render_metrics().contains("eees_d443b_pending 0\n"));
}

#[tokio::test]
async fn a_spool_that_cannot_be_written_answers_at_once_and_triggers_nothing() {
    let dir = spool();
    std::fs::remove_dir(&dir).unwrap();
    let _p = with_plan(Mode::Lifecycle, &dir, Duration::from_secs(5));
    let f = filter("ac-ar", "eas-ar", None);
    let errors = count(Outcome::SpoolError);
    let started = Instant::now();
    let got = on_discovery_miss(Some(&f), Some("8"), Some(true), Vec::new)
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(status_of(&got), INSTANTIABLE);
    assert_eq!(count(Outcome::SpoolError), errors + 1);
}

/// The spool file: a 32-hex name, 0600, exactly one line, the easId from
/// config, and `reqComp` digits or `?`.
#[tokio::test]
async fn the_spool_file_is_exact() {
    use std::os::unix::fs::PermissionsExt;
    for (req_comp, want) in [
        (Some("100"), "100"),
        (Some("1e9"), "?"),
        (Some("100;rm"), "?"),
        (Some("1234567"), "?"),
        (None, "?"),
    ] {
        let dir = spool();
        let _p = with_plan(Mode::Lifecycle, &dir, SHORT);
        let f = filter("ac-ar", "eas-ar", req_comp);
        on_discovery_miss(Some(&f), Some("8"), Some(true), Vec::new).await;
        let files = spool_files(&dir);
        assert_eq!(files.len(), 1);
        let (name, content) = &files[0];
        let stem = name.strip_suffix(".trigger").unwrap();
        assert_eq!(stem.len(), 32);
        assert!(stem
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        let mode = std::fs::metadata(dir.join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let fields: Vec<&str> = content.trim_end_matches('\n').split(' ').collect();
        assert_eq!(content.matches('\n').count(), 1);
        assert_eq!(fields.len(), 4, "{content}");
        assert!(fields[0]
            .strip_prefix("seq=")
            .unwrap()
            .parse::<u64>()
            .is_ok());
        assert_eq!(fields[1], "easId=eas-ar");
        assert_eq!(fields[2], format!("reqComp={want}"));
        assert!(fields[3]
            .strip_prefix("ts=")
            .unwrap()
            .parse::<u64>()
            .is_ok());
    }
}

#[test]
fn write_new_never_overwrites() {
    let dir = spool();
    let p = dir.join("x.trigger");
    write_new(&p, b"one").unwrap();
    assert!(write_new(&p, b"two").is_err());
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "one");
}

#[test]
fn the_lines_carry_seq_and_never_a_nonce() {
    assert_eq!(
        trigger_line("eas-ar", 7),
        r#"EES-INST trigger easId="eas-ar" reason=discovery-miss seq=7"#
    );
    assert_eq!(
        outcome_line(Outcome::Timeout, "eas-ar", 7, 15001),
        r#"EES-INST outcome=timeout easId="eas-ar" seq=7 waited_ms=15001"#
    );
    assert_eq!(
        spool_line(7, "eas-ar", Some("100"), 1),
        "seq=7 easId=eas-ar reqComp=100 ts=1\n"
    );
}

/// The not-ready body: `easInstInfos` alone, no `discoveredEas` key (Q9).
#[test]
fn the_answer_bodies_are_exact() {
    let body = serde_json::to_string(&answer_body("eas-ar", Vec::new(), Some("8"))).unwrap();
    assert_eq!(
        body,
        r#"{"easInstInfos":{"eas-ar":{"easId":"eas-ar","status":"INSTANTIABLE"}},"suppFeat":"8"}"#
    );
    let body =
        serde_json::to_string(&answer_body("eas-ar", vec![profile("eas-ar")], None)).unwrap();
    assert!(
        body.starts_with(r#"{"discoveredEas":[{"eas":{"easId":"eas-ar""#),
        "{body}"
    );
    assert!(
        body.ends_with(r#""easInstInfos":{"eas-ar":{"easId":"eas-ar","status":"INSTANTIATED"}}}"#),
        "{body}"
    );
}

#[test]
fn prepare_spool_creates_0700_and_refuses_a_loose_one() {
    use std::os::unix::fs::PermissionsExt;
    let base = spool();
    let fresh = base.join("a/b");
    prepare_spool(&fresh).unwrap();
    let mode = std::fs::metadata(&fresh).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    assert!(
        std::fs::read_dir(&fresh).unwrap().next().is_none(),
        "no probe left"
    );

    let loose = base.join("loose");
    std::fs::create_dir(&loose).unwrap();
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(prepare_spool(&loose).unwrap_err().contains("0700"));

    let file = base.join("file");
    std::fs::write(&file, b"").unwrap();
    assert!(prepare_spool(&file)
        .unwrap_err()
        .contains("must be a directory"));

    let link = base.join("link");
    std::os::unix::fs::symlink(&fresh, &link).unwrap();
    assert!(prepare_spool(&link)
        .unwrap_err()
        .contains("must be a directory"));
}
