use super::*;
use crate::context::state_records::file_for_test;
use crate::context::{smf_context_init, smf_self, SeededState, PROCESS_STATE_TEST_LOCK};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

type End = mpsc::Sender<Result<bool, String>>;

/// A writer whose writes the test ends, each with its result, and how many began.
fn writer() -> (&'static Writer, &'static AtomicUsize, End) {
    let (writer, started, _, end) = compacting_writer();
    (writer, started, end)
}

/// The same, with how many compactions there were.
fn compacting_writer() -> (
    &'static Writer,
    &'static AtomicUsize,
    &'static AtomicUsize,
    End,
) {
    let writer: &Writer = Box::leak(Box::new(Writer {
        requested: Mutex::new(0),
        wake: Condvar::new(),
        progress: watch::Sender::new(Progress::default()),
    }));
    let started: &AtomicUsize = Box::leak(Box::default());
    let compactions: &AtomicUsize = Box::leak(Box::default());
    let (end, ends) = mpsc::channel::<Result<bool, String>>();
    std::thread::spawn(move || {
        let ended = || {
            ends.recv().unwrap_or_else(|_| loop {
                // The test is over.
                std::thread::park();
            })
        };
        let write = || {
            started.fetch_add(1, Ordering::SeqCst);
            ended()
        };
        let compact = || {
            compactions.fetch_add(1, Ordering::SeqCst);
            let _ = ended();
        };
        writer.run(write, compact)
    });
    (writer, started, compactions, end)
}

async fn until(what: &str, mut holds: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !holds() {
        assert!(start.elapsed() < Duration::from_secs(10), "{what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// A caller waits for a write that began after its change, those that come during a write
/// share the next, and a failed write is reported to each caller it covers. The runtime
/// has one thread: it is free while they wait.
#[tokio::test]
async fn a_caller_returns_once_a_write_has_its_change_3232() {
    let (writer, started, end) = writer();
    let first = writer.request();
    until("the first write", || started.load(Ordering::SeqCst) == 1).await;
    // Too late for the write that runs.
    let waiting: Vec<_> = (0..50)
        .map(|_| tokio::spawn(writer.wait(writer.request())))
        .collect();
    end.send(Ok(false)).unwrap();
    assert_eq!(writer.wait(first).await, Ok(()));
    until("the second write", || started.load(Ordering::SeqCst) == 2).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        waiting.iter().all(|w| !w.is_finished()),
        "their write still runs"
    );

    end.send(Err("disk full".to_string())).unwrap();
    for w in waiting {
        assert_eq!(w.await.unwrap(), Err("disk full".to_string()));
    }
    assert_eq!(
        started.load(Ordering::SeqCst),
        2,
        "one write for all of them"
    );

    let next = writer.request();
    end.send(Ok(false)).unwrap();
    assert_eq!(writer.wait(next).await, Ok(()), "and the writer goes on");
    assert_eq!(writer.wait(first + 1).await, Ok(()), "on disk by now");
}

/// The callers of a write do not wait for the compaction that it is due for.
#[tokio::test]
async fn a_caller_does_not_wait_for_the_compaction_3232() {
    let (writer, started, compactions, end) = compacting_writer();
    let first = writer.request();
    end.send(Ok(true)).unwrap();
    assert_eq!(writer.wait(first).await, Ok(()));
    until("it compacts", || compactions.load(Ordering::SeqCst) == 1).await;
    let next = writer.request();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(started.load(Ordering::SeqCst), 1, "it still compacts");
    end.send(Ok(false)).unwrap();
    end.send(Ok(false)).unwrap();
    assert_eq!(writer.wait(next).await, Ok(()));
    assert_eq!(compactions.load(Ordering::SeqCst), 1);
}

/// A write that failed is tried again without another change.
#[tokio::test]
async fn a_failed_write_is_tried_again_3232() {
    let (writer, started, end) = writer();
    let change = writer.request();
    end.send(Err("disk full".to_string())).unwrap();
    assert_eq!(writer.wait(change).await, Err("disk full".to_string()));
    end.send(Ok(false)).unwrap();
    until("again", || started.load(Ordering::SeqCst) == 2).await;
    let written = async {
        while writer.wait(change).await.is_err() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let written = tokio::time::timeout(Duration::from_secs(10), written).await;
    assert_eq!(written, Ok(()));
    tokio::time::sleep(RETRY * 3).await;
    assert_eq!(started.load(Ordering::SeqCst), 2, "and not once more");
}

/// The answer to a request leaves once its change is in the file, without holding up a
/// request that changed nothing.
#[tokio::test]
async fn a_request_is_answered_once_its_change_is_on_disk_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = SeededState::track();
    smf_context_init(64, 256, 512);
    let path = std::env::temp_dir().join(format!("smf-3232-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let handle = smf_self();
    handle
        .write()
        .unwrap()
        .set_state_file(path.clone())
        .unwrap();
    let on_file = || file_for_test(&path).unwrap();
    let change = |upf_seid: u64| {
        // Also as a part of a larger change.
        let _change = upf_seid
            .is_multiple_of(2)
            .then(crate::context::state_records::change);
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        ctx.pfcp_sessions
            .write()
            .unwrap()
            .insert("3232".to_string(), upf_seid);
        ctx.persist();
    };
    let mut wrong = Vec::new();
    for n in 1..=20 {
        on_disk(async { change(n) }).await;
        let read = on_file()["pfcpSessions"]["3232"].clone();
        if read != n {
            wrong.push((n, read));
        }
    }

    // The writer cannot take its snapshot while this guard is held.
    let quick = {
        let guard = handle.write().unwrap();
        WRITER.request();
        let quick = futures_now(on_disk(async { 7 }));
        drop(guard);
        quick
    };
    let settled = written().await;
    handle.write().unwrap().clear_state_file_for_test();
    let _ = std::fs::remove_file(&path);
    assert_eq!(wrong, [], "answered before its change was on disk");
    assert_eq!(quick, Some(7), "it changed nothing, so it does not wait");
    assert_eq!(settled, Ok(()));
}

/// The result of a future that is ready at its first poll.
fn futures_now<T>(future: impl Future<Output = T>) -> Option<T> {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match std::pin::pin!(future).poll(&mut cx) {
        std::task::Poll::Ready(value) => Some(value),
        std::task::Poll::Pending => None,
    }
}

/// A change whose write was asked for just before the shutdown is in the file.
/// `smf_context_final` is `fini` of the global context; this one is the test's own, which
/// the writer thread does not know, so nobody else writes the change.
#[tokio::test]
async fn a_change_just_before_the_shutdown_is_written_3232() {
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = SeededState::track();
    let path = std::env::temp_dir().join(format!("smf-3232-end-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut ctx = crate::context::SmfContext::new().into_global_for_test();
    ctx.init(64, 256, 512);
    ctx.set_state_file(path.clone()).unwrap();
    ctx.pfcp_sessions
        .write()
        .unwrap()
        .insert("3232".to_string(), 7);
    ctx.persist();
    let read = || file_for_test(&path).unwrap()["pfcpSessions"].clone();
    let before = read();
    ctx.fini();
    let after = read();
    let _ = std::fs::remove_file(&path);
    assert_eq!(before, serde_json::json!({}), "only asked for");
    assert_eq!(after, serde_json::json!({ "3232": 7 }));
}

/// The shutdown comes in the middle of a change that has not read the context yet, alone and
/// while a write waits for that change too. Nobody waits for another for ever, and the change
/// is in the file. In a process of its own, which can be ended when it hangs.
#[test]
fn the_shutdown_waits_for_a_change_and_not_it_for_the_shutdown_3232() {
    let dir = std::env::temp_dir().join(format!("smf-3232-shutdown-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut ends = Vec::new();
    for with_write in ["", "with a write"] {
        let path = dir.join(format!("state{}.json", with_write.len()));
        let mut smf = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "state_writer::tests::shut_down_3232"])
            .args(["--ignored", "--nocapture"])
            .env(SHUT_DOWN_FILE, &path)
            .env(SHUT_DOWN_WITH_WRITE, with_write)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let start = std::time::Instant::now();
        let end = loop {
            if let Some(status) = smf.try_wait().unwrap() {
                break status.success().then_some("ended").unwrap_or("failed");
            }
            if start.elapsed() > Duration::from_secs(60) {
                smf.kill().unwrap();
                smf.wait().unwrap();
                break "hung";
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let sessions = file_for_test(&path).map(|state| state["pfcpSessions"].clone());
        ends.push((with_write, end, sessions));
    }
    let _ = std::fs::remove_dir_all(&dir);
    let there = Some(serde_json::json!({ "3232": 7 }));
    let good = ["", "with a write"].map(|w| (w, "ended", there.clone()));
    assert_eq!(ends, good);
}

/// How [`shut_down_3232`] is told of its file, and whether a write runs as well.
const SHUT_DOWN_FILE: &str = "SMF_TEST_3232_SHUT_DOWN_FILE";
const SHUT_DOWN_WITH_WRITE: &str = "SMF_TEST_3232_SHUT_DOWN_WITH_WRITE";

#[test]
#[ignore = "the_shutdown_waits_for_a_change_and_not_it_for_the_shutdown_3232 runs it"]
fn shut_down_3232() {
    // By hand, with the other ignored tests, it has nothing to do.
    let Some(path) = std::env::var_os(SHUT_DOWN_FILE) else {
        return;
    };
    let with_write = std::env::var_os(SHUT_DOWN_WITH_WRITE).is_some_and(|w| !w.is_empty());
    let _state = PROCESS_STATE_TEST_LOCK.blocking_lock();
    let _seeded = SeededState::track();
    smf_context_init(64, 256, 512);
    let handle = smf_self();
    let set = handle.write().unwrap().set_state_file(path.into());
    set.unwrap();
    // Long enough for a thread to come to where it waits.
    let let_it_wait = || std::thread::sleep(Duration::from_millis(300));
    std::thread::scope(|scope| {
        let change = crate::context::state_records::change();
        if with_write {
            scope.spawn(|| write_global_state().unwrap());
            let_it_wait();
        }
        let shutdown = scope.spawn(crate::context::smf_context_final);
        let_it_wait();
        assert!(!shutdown.is_finished(), "it does not wait for the change");
        {
            let ctx = handle.read().unwrap();
            let mut sessions = ctx.pfcp_sessions.write().unwrap();
            sessions.insert("3232".to_string(), 7);
        }
        // Nobody asks for a write: the ones that wait have the change.
        drop(change);
    });
    handle.write().unwrap().clear_state_file_for_test();
}

/// How the process that [`a_kill_during_a_write_loses_no_answered_change_3232`] kills is
/// told of its file.
const KILLED_FILE: &str = "SMF_TEST_3232_STATE_FILE";

/// The SMF is killed while it appends to its log, or while it compacts it. The file can be read
/// then, and has each change of the session that was answered; the one after it may be there
/// too.
#[test]
fn a_kill_during_a_write_loses_no_answered_change_3232() {
    use std::io::BufRead;
    let dir = std::env::temp_dir().join(format!("smf-3232-kill-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.json");
    let writes = || {
        let files = std::fs::read_dir(&dir).unwrap();
        files.flatten().any(|f| {
            let name = f.file_name();
            name.to_string_lossy().ends_with(".tmp")
        })
    };
    let mut wrong = Vec::new();
    for round in 0..8 {
        let mut smf = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "state_writer::tests::killed_3232"])
            .args(["--ignored", "--nocapture"])
            .env(KILLED_FILE, &path)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let out = std::io::BufReader::new(smf.stdout.take().unwrap());
        let (tell, answered) = mpsc::channel::<u64>();
        let reader = std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                if let Some((_, n)) = line.split_once("answered ") {
                    let _ = tell.send(n.parse().unwrap());
                }
            }
        });
        let mut last = 0;
        while last < 3 {
            match answered.recv_timeout(Duration::from_secs(60)) {
                Ok(n) => last = n,
                Err(e) => {
                    let _ = smf.kill();
                    let _ = smf.wait();
                    panic!("round {round}: no answer after {last}: {e}");
                }
            }
        }
        let start = std::time::Instant::now();
        let compacting = round % 2 == 0;
        let mut writing = !compacting;
        while !writing && start.elapsed() < Duration::from_secs(60) {
            writing = writes();
        }
        if !compacting {
            // Somewhere in an append: nothing else happens then.
            std::thread::sleep(Duration::from_micros(1700 * round));
        }
        smf.kill().unwrap();
        smf.wait().unwrap();
        reader.join().unwrap();
        last = answered.try_iter().last().unwrap_or(last);

        let mut again = crate::context::SmfContext::new();
        again.init(64, 256, 512);
        let read = again.set_state_file(path.clone()).map(|_| {
            let sessions = again.pfcp_sessions.read().unwrap();
            let of_other = again.upf_ul_endpoints.read().unwrap();
            let n = sessions.get("3232").copied();
            // One line has both.
            let other = of_other.get("3232").map(|(teid, _)| u64::from(*teid));
            assert_eq!(n, other, "round {round}: half a change");
            n
        });
        let whole = matches!(&read, Ok(Some(n)) if *n == last || *n == last + 1);
        if !writing || !whole {
            wrong.push((round, writing, last, format!("{read:?}")));
        }
        let _ = std::fs::remove_file(&path);
        for left in std::fs::read_dir(&dir).unwrap().flatten() {
            let _ = std::fs::remove_file(left.path());
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(wrong, [], "(round, during a write, last answered, read)");
}

/// Changes one session until it is killed, and says which change was answered.
#[tokio::test]
#[ignore = "a_kill_during_a_write_loses_no_answered_change_3232 runs it"]
async fn killed_3232() {
    // By hand, with the other ignored tests, it has nothing to do.
    let Some(path) = std::env::var_os(KILLED_FILE) else {
        return;
    };
    let _state = PROCESS_STATE_TEST_LOCK.lock().await;
    let _seeded = SeededState::track();
    smf_context_init(64, 256, 512);
    let handle = smf_self();
    {
        let mut ctx = handle.write().unwrap();
        ctx.set_state_file(path.into()).unwrap();
    }
    let start = std::time::Instant::now();
    let mut n = 0;
    // Ends by itself if nobody kills it.
    while start.elapsed() < Duration::from_secs(120) {
        n += 1;
        on_disk(async {
            let ctx = smf_self();
            let ctx = ctx.read().unwrap();
            let _change = ctx.change();
            let mut sessions = ctx.pfcp_sessions.write().unwrap();
            sessions.insert("3232".to_string(), n);
            drop(sessions);
            // So that the log is due for a compaction now and then.
            let mut failed = ctx.failed_up_paths.write().unwrap();
            failed.insert("x".repeat(400_000), n);
            drop(failed);
            let mut uplinks = ctx.upf_ul_endpoints.write().unwrap();
            uplinks.insert("3232".to_string(), (n as u32, [127, 0, 0, 1]));
            drop(uplinks);
            ctx.persist();
        })
        .await;
        println!("answered {n}");
    }
}

/// The histogram is cumulative, and a failed write counts in both families. The counts are
/// of the process, and other tests write meanwhile: each check is on one exposition, and on
/// this write at least.
#[test]
fn a_write_is_measured_3232() {
    let scrape = || {
        let mut out = String::new();
        render(&mut out);
        move |series: &str| nextgcore_metrics::nf::sample_value(&out, series).expect(series)
    };
    let name = "smf_state_write_duration_seconds";
    let [count, le5, inf, sum] = [
        "_count",
        "_bucket{le=\"5\"}",
        "_bucket{le=\"+Inf\"}",
        "_sum",
    ]
    .map(|s| format!("{name}{s}"));
    let failures = "smf_state_write_failures_total";
    let before = scrape();
    observe(Duration::from_secs(6), true);
    let after = scrape();
    assert_eq!(after(&inf), after(&count));
    let slow = |sample: &dyn Fn(&str) -> f64| sample(&count) - sample(&le5);
    assert!(slow(&after) >= slow(&before) + 1.0, "above 5 s");
    assert!(after(failures) >= before(failures) + 1.0);
    // 6 s, but for the rounding of the sums.
    assert!(after(&sum) - before(&sum) > 5.9);
}
