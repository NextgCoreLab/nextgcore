use super::*;
use crate::context::{smf_context_init, smf_self, SeededState, PROCESS_STATE_TEST_LOCK};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

/// A writer whose writes the test ends, each with its result.
fn writer() -> (
    &'static Writer,
    &'static AtomicUsize,
    mpsc::Sender<Result<(), String>>,
) {
    let writer: &Writer = Box::leak(Box::new(Writer {
        requested: Mutex::new(0),
        wake: Condvar::new(),
        progress: watch::Sender::new(Progress::default()),
    }));
    let started: &AtomicUsize = Box::leak(Box::default());
    let (end, ends) = mpsc::channel::<Result<(), String>>();
    std::thread::spawn(move || {
        writer.run(|| {
            started.fetch_add(1, Ordering::SeqCst);
            match ends.recv() {
                Ok(result) => result,
                // The test is over.
                Err(_) => loop {
                    std::thread::park();
                },
            }
        })
    });
    (writer, started, end)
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
    end.send(Ok(())).unwrap();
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
    end.send(Ok(())).unwrap();
    assert_eq!(writer.wait(next).await, Ok(()), "and the writer goes on");
    assert_eq!(writer.wait(first + 1).await, Ok(()), "on disk by now");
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
    let on_file =
        || -> serde_json::Value { serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap() };
    let change = |upf_seid: u64| {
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
    let read = || std::fs::read_to_string(&path).unwrap();
    let before = read();
    ctx.fini();
    let after = read();
    let _ = std::fs::remove_file(&path);
    assert!(!before.contains("3232"), "only asked for: {before}");
    assert!(after.contains("\"pfcpSessions\":{\"3232\":7}"), "{after}");
}

/// The histogram is cumulative, and a failed write counts in both families.
#[test]
fn a_write_is_measured_3232() {
    let sample = |series: &str| {
        let mut out = String::new();
        render(&mut out);
        nextgcore_metrics::nf::sample_value(&out, series).expect(series)
    };
    let name = "smf_state_write_duration_seconds";
    let slow = || sample(&format!("{name}_count")) - sample(&format!("{name}_bucket{{le=\"5\"}}"));
    let failed = || sample("smf_state_write_failures_total");
    let before = (slow(), failed());
    observe(Duration::from_secs(6), true);
    assert_eq!((slow(), failed()), (before.0 + 1.0, before.1 + 1.0));
    assert!(sample(&format!("{name}_bucket{{le=\"+Inf\"}}")) >= 1.0);
    assert!(sample(&format!("{name}_sum")) >= 6.0);
}
