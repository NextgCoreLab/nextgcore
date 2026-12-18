//! nextgsim#476 P2: the d443f-compute-upf LCI source of upfd.

use super::*;

/// A scratch directory under the system temp dir, removed when it drops.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "upfd-d443f-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn file(&self, name: &str, content: &str) -> PathBuf {
        let p = self.path(name);
        std::fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lock() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn colocated(path: &Path, max_sessions: usize) -> Installed {
    Installed::new(
        Mode::ColocatedEas,
        max_sessions,
        Settings {
            eas_load_file: Some(path.to_path_buf()),
            stale_after_s: DEFAULT_STALE_AFTER_S,
        },
    )
}

fn fallback_counts() -> BTreeMap<Why, (u64, u64)> {
    let active = active().expect("on");
    let fallbacks = active.fallbacks.lock().unwrap();
    fallbacks
        .iter()
        .map(|(why, f)| (*why, (f.count, f.warnings)))
        .collect()
}

const NOW: u64 = 1_800_000_000;

fn load_line(avl: u64, cap: u64, ts: u64) -> String {
    format!("avl_comp={avl} capacity={cap} ts={ts}\n")
}

/// busy = 100 - avl_comp * 100 / capacity, in percent.
#[test]
fn the_busy_share_of_the_eas_476() {
    for (avl, cap, busy) in [
        (5, 50, 90),
        (50, 50, 0),
        (0, 50, 100),
        (1, 3, 67),
        (25, 50, 50),
    ] {
        let load = parse_load(load_line(avl, cap, NOW).as_bytes()).unwrap();
        assert_eq!(load.busy_pct(), busy, "avl {avl} of {cap}");
    }
    let load = parse_load(b"ts=1 capacity=50 avl_comp=5").unwrap();
    assert_eq!(
        load,
        EasLoad {
            avl_comp: 5,
            capacity: 50,
            ts: 1
        },
        "any order"
    );
}

/// colocated-eas: metric = max(occupancy %, busy %), with --max-sessions 10
/// (one session is 10 %). sessions: the occupancy alone.
#[test]
fn the_metric_is_the_larger_of_occupancy_and_eas_busy_476() {
    let _l = lock();
    let dir = Scratch::new("max");
    let file = dir.file("eas-load", &load_line(5, 50, NOW));
    {
        let _on = colocated(&file, 10);
        refresh_now();
        assert_eq!(
            heartbeat_lci_at(0, NOW).map(|l| l.1),
            Some(90),
            "busy 90 > 0"
        );
        std::fs::write(&file, load_line(50, 50, NOW)).unwrap();
        refresh_now();
        assert_eq!(
            heartbeat_lci_at(10, NOW).map(|l| l.1),
            Some(10),
            "occupancy 10 > busy 0"
        );
        std::fs::write(&file, load_line(40, 50, NOW)).unwrap();
        refresh_now();
        assert_eq!(
            heartbeat_lci_at(10, NOW).map(|l| l.1),
            Some(20),
            "busy 20 > 10"
        );
        assert!(fallback_counts().is_empty(), "no fallback");
    }
    {
        let _on = Installed::new(Mode::Sessions, 10, Settings::default());
        refresh_now();
        assert_eq!(
            heartbeat_lci_at(30, NOW).map(|l| l.1),
            Some(30),
            "sessions: occupancy only, whatever the EAS"
        );
    }
}

/// The demo off: no LCI from it, so the heartbeat keeps the PFCP sequence
/// number and `get_load()` (see `pfcp_path`'s byte test), and no metrics.
#[test]
fn off_the_demo_changes_nothing_476() {
    let _l = lock();
    assert_eq!(heartbeat_lci_at(42, NOW), None);
    let mut out = String::new();
    render_metrics(&mut out);
    assert!(out.is_empty(), "{out}");
}

/// TS 29.244 §6.2.3.3.2.1: the dedicated sequence number changes when the
/// metric changes, and only then. It is the time, or one more than the last
/// when that is higher.
#[test]
fn the_lci_sequence_changes_only_with_the_metric_476() {
    let _l = lock();
    let _on = Installed::new(Mode::Sessions, 10, Settings::default());
    let first = heartbeat_lci_at(10, NOW).unwrap();
    assert_eq!(first, (NOW as u32, 10));
    assert_eq!(
        heartbeat_lci_at(10, NOW + 10),
        Some(first),
        "unchanged: same seq"
    );
    assert_eq!(
        heartbeat_lci_at(10, NOW + 20),
        Some(first),
        "unchanged: same seq"
    );
    let second = heartbeat_lci_at(20, NOW + 30).unwrap();
    assert_eq!(second, ((NOW + 30) as u32, 20), "changed: the time");
    let third = heartbeat_lci_at(10, NOW + 30).unwrap();
    assert_eq!(third, ((NOW + 31) as u32, 10), "same second: one more");
    let fourth = heartbeat_lci_at(20, NOW).unwrap();
    assert_eq!(
        fourth.0,
        (NOW + 32) as u32,
        "a clock step back still increments"
    );
}

/// The configuration: `colocated-eas` needs the load file and a ceiling;
/// `sessions` needs neither. `upf.d443f` is checked whenever the feature is
/// built, demo on or off.
#[test]
fn the_configuration_476() {
    let _l = lock();
    let root = |text: &str| serde_yaml::from_str::<Value>(text).unwrap();
    let with_file = root("upf:\n  d443f:\n    eas_load_file: /run/d443f/eas-load\n");

    let e = configure(Some("colocated-eas"), &with_file, 0).unwrap_err();
    assert!(e.contains("--max-sessions"), "{e}");
    let e = configure(Some("colocated-eas"), &root("upf: {}\n"), 10).unwrap_err();
    assert!(e.contains("eas_load_file"), "{e}");
    assert!(
        active().is_none(),
        "a refused configuration installs nothing"
    );

    assert_eq!(configure(None, &with_file, 0), Ok(None), "off");
    assert!(active().is_none());

    assert_eq!(
        configure(Some("colocated-eas"), &with_file, 10),
        Ok(Some(Mode::ColocatedEas))
    );
    drop(Installed); // back to off
    assert_eq!(
        configure(Some("sessions"), &root("upf: {}\n"), 0),
        Ok(Some(Mode::Sessions))
    );
    drop(Installed);

    for bad in [
        "upf:\n  d443f:\n    eas_load_file: relative/path\n",
        "upf:\n  d443f:\n    eas_load_file: 7\n",
        "upf:\n  d443f:\n    stale_after_s: 0\n",
        "upf:\n  d443f:\n    stale_after_s: 3601\n",
        "upf:\n  d443f:\n    stale_after_s: soon\n",
        "upf:\n  d443f:\n    stale_after: 30\n",
        "upf:\n  d443f: [a]\n",
    ] {
        assert!(configure(None, &root(bad), 10).is_err(), "{bad}");
    }
    assert_eq!(
        settings_from_root(&root(
            "upf:\n  d443f:\n    eas_load_file: /a/b\n    stale_after_s: 9\n"
        )),
        Ok(Settings {
            eas_load_file: Some("/a/b".into()),
            stale_after_s: 9
        })
    );
    assert_eq!(settings_from_root(&Value::Null), Ok(Settings::default()));
}

/// §7 item 4: every cause a reading cannot be used for. Each falls back to the
/// occupancy, counts in `upf_d443f_lci_fallback_total{why}`, and WARNs once
/// (rate-limited) however many heartbeats fall back.
#[test]
fn every_unusable_reading_falls_back_to_occupancy_476() {
    let _l = lock();
    let dir = Scratch::new("fallback");
    let good = dir.file("good", &load_line(5, 50, NOW));
    let link = dir.path("link");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    let fifo = dir.path("fifo");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "mkfifo");
    let subdir = dir.path("subdir");
    std::fs::create_dir(&subdir).unwrap();

    let cases: Vec<(&str, PathBuf, Why)> = vec![
        ("missing", dir.path("nothing"), Why::Missing),
        ("symlink", link, Why::Symlink),
        ("FIFO", fifo, Why::NotRegular),
        ("directory", subdir, Why::NotRegular),
        (
            "over 256 bytes",
            dir.file(
                "big",
                &format!("{}{}", load_line(5, 50, NOW), " ".repeat(300)),
            ),
            Why::TooLarge,
        ),
        ("empty", dir.file("empty", ""), Why::Empty),
        ("blank", dir.file("blank", " \n\t\n"), Why::Empty),
        (
            "non-numeric",
            dir.file("nn", &format!("avl_comp=five capacity=50 ts={NOW}")),
            Why::Malformed,
        ),
        (
            "unknown key",
            dir.file("uk", &format!("avl=5 capacity=50 ts={NOW}")),
            Why::Malformed,
        ),
        (
            "missing key",
            dir.file("mk", "avl_comp=5 capacity=50"),
            Why::Malformed,
        ),
        (
            "repeated key",
            dir.file("rk", &format!("avl_comp=5 avl_comp=5 capacity=50 ts={NOW}")),
            Why::Malformed,
        ),
        ("not key=value", dir.file("kv", "busy 90"), Why::Malformed),
        (
            "negative",
            dir.file("neg", &format!("avl_comp=-1 capacity=50 ts={NOW}")),
            Why::Negative,
        ),
        (
            "capacity 0",
            dir.file("zero", &load_line(0, 0, NOW)),
            Why::ZeroCapacity,
        ),
        (
            "avl above capacity",
            dir.file("above", &load_line(60, 50, NOW)),
            Why::AvlAboveCapacity,
        ),
        (
            "stale ts",
            dir.file("stale", &load_line(5, 50, NOW - DEFAULT_STALE_AFTER_S - 1)),
            Why::Stale,
        ),
        (
            "future ts",
            dir.file("future", &load_line(5, 50, NOW + FUTURE_SKEW_S + 1)),
            Why::Future,
        ),
    ];
    for (what, path, why) in cases {
        let _on = colocated(&path, 10);
        refresh_now();
        for occupancy in [10, 10, 10] {
            assert_eq!(
                heartbeat_lci_at(occupancy, NOW).map(|l| l.1),
                Some(occupancy),
                "{what}: occupancy only"
            );
        }
        assert_eq!(
            fallback_counts(),
            BTreeMap::from([(why, (3, 1))]),
            "{what}: counted three times, warned once"
        );
        let mut out = String::new();
        render_metrics(&mut out);
        assert!(
            out.contains(&format!(
                "upf_d443f_lci_fallback_total{{why=\"{}\"}} 3\n",
                why.label()
            )),
            "{what}: {out}"
        );
    }

    // At the edges, still used: exactly stale_after_s old, exactly the skew ahead.
    for ts in [NOW - DEFAULT_STALE_AFTER_S, NOW + FUTURE_SKEW_S] {
        let path = dir.file("edge", &load_line(5, 50, ts));
        let _on = colocated(&path, 10);
        refresh_now();
        assert_eq!(heartbeat_lci_at(0, NOW).map(|l| l.1), Some(90), "ts {ts}");
        assert!(fallback_counts().is_empty(), "ts {ts}");
    }
}

/// A reading goes stale in the cache: the age is judged at the heartbeat, not
/// when the file was read.
#[test]
fn a_cached_reading_goes_stale_476() {
    let _l = lock();
    let dir = Scratch::new("aging");
    let file = dir.file("eas-load", &load_line(5, 50, NOW));
    let _on = colocated(&file, 10);
    refresh_now();
    assert_eq!(heartbeat_lci_at(0, NOW).map(|l| l.1), Some(90));
    assert_eq!(
        heartbeat_lci_at(0, NOW + DEFAULT_STALE_AFTER_S + 1).map(|l| l.1),
        Some(0),
        "not refreshed: stale"
    );
    assert_eq!(fallback_counts().get(&Why::Stale).map(|f| f.0), Some(1));
}

/// A FIFO with no writer, a symlink and a directory never block the reader,
/// and the heartbeat never reads the file at all: it uses the cache.
#[test]
fn the_reader_never_blocks_476() {
    let dir = Scratch::new("block");
    let fifo = dir.path("fifo");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "mkfifo");
    let (tx, rx) = std::sync::mpsc::channel();
    let p = fifo.clone();
    std::thread::spawn(move || tx.send(read_load_file(&p)).unwrap());
    let r = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the read of a FIFO with no writer returned");
    assert_eq!(r.map_err(|e| e.0), Err(Why::NotRegular));

    let _l = lock();
    let _on = colocated(&fifo, 10);
    // Nothing refreshed: the heartbeat answers from the cache at once.
    let started = Instant::now();
    assert_eq!(heartbeat_lci_at(10, NOW).map(|l| l.1), Some(10));
    assert!(started.elapsed() < Duration::from_secs(1));
}

/// The metric families exist only while the demo is on, every cause at 0 from
/// the start (so a scrape can assert 0), the gauge once an LCI was sent.
#[test]
fn the_metrics_476() {
    let _l = lock();
    let dir = Scratch::new("metrics");
    let file = dir.file("eas-load", &load_line(5, 50, NOW));
    let _on = colocated(&file, 10);
    let mut out = String::new();
    render_metrics(&mut out);
    assert!(
        !out.lines().any(|l| l.starts_with("upf_d443f_lci_metric ")),
        "no LCI sent yet: {out}"
    );
    for why in Why::ALL {
        assert!(
            out.contains(&format!(
                "upf_d443f_lci_fallback_total{{why=\"{}\"}} 0\n",
                why.label()
            )),
            "{out}"
        );
    }
    refresh_now();
    heartbeat_lci_at(0, NOW);
    let mut out = String::new();
    render_metrics(&mut out);
    assert!(out.contains("upf_d443f_lci_metric 90\n"), "{out}");
}

/// The labels are distinct and kebab-case.
#[test]
fn the_fallback_labels_476() {
    let labels: std::collections::BTreeSet<_> = Why::ALL.iter().map(|w| w.label()).collect();
    assert_eq!(labels.len(), Why::ALL.len());
    assert!(labels
        .iter()
        .all(|l| l.chars().all(|c| c.is_ascii_lowercase() || c == '-')));
}

/// The refresher reads the file at start and again every [`REFRESH_EVERY`], so
/// a change the EAS writes reaches the next heartbeat within one period.
// A `std::sync::Mutex` guard across awaits, deliberately: it serialises this
// test against the others that install the demo state (#308).
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_refresher_rereads_the_file_476() {
    let _l = lock();
    let dir = Scratch::new("refresher");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let file = dir.file("eas-load", &load_line(5, 50, now));
    let _on = colocated(&file, 10);
    let shutdown = Arc::new(AtomicBool::new(false));
    spawn_refresher(shutdown.clone());
    assert_eq!(
        heartbeat_lci_at(0, now).map(|l| l.1),
        Some(90),
        "read at start"
    );
    std::fs::write(&file, load_line(50, 50, now)).unwrap();
    tokio::time::sleep(REFRESH_EVERY + Duration::from_millis(700)).await;
    assert_eq!(
        heartbeat_lci_at(0, now).map(|l| l.1),
        Some(0),
        "re-read within one period"
    );
    shutdown.store(true, Ordering::Relaxed);
}
