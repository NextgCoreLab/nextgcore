//! The one thread that writes the state file (#2978).
//!
//! A change queues the records it changed and goes on; the thread appends what is queued as
//! one write, and compacts the log when it is due. So no async worker waits for the disk, and
//! changes that come during a write share the next one. A request waits in
//! [`StateWriter::written`] until its changes are in the file, and is answered then.
//!
//! When a write fails, the store goes on in memory, as before: the failure is logged, and
//! the next write is the whole state, tried at the next change or after [`RETRY`].

use nextgcore_core::state_log::StateLog;
use serde_json::Value;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// The wait before a write or a compaction that failed is tried again.
const RETRY: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Queue {
    ops: Vec<Value>,
    /// How many operations were ever queued: what a request waits for.
    queued: u64,
    closed: bool,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    wake: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub struct StateWriter {
    shared: Arc<Shared>,
    /// How many of the queued operations the thread is done with.
    written: watch::Receiver<u64>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl StateWriter {
    /// Start the thread for `log`. `all` gives the whole state, for a compaction. With
    /// `rewrite` the first write is the whole state: the file is a snapshot of an earlier
    /// release, or has much that is out of date.
    pub fn start(
        log: StateLog,
        rewrite: bool,
        all: impl Fn() -> Vec<Value> + Send + 'static,
    ) -> std::io::Result<Self> {
        let shared = Arc::new(Shared::default());
        let (done, written) = watch::channel(0);
        let queue = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("udr-state".to_string())
            .spawn(move || write_all(&queue, &done, log, rewrite, &all))?;
        Ok(Self {
            shared,
            written,
            thread: Some(thread),
        })
    }

    /// Queue `ops`. Called with the lock of the changed map held, so that two changes of one
    /// record are written in the order in which they were made.
    pub fn queue(&self, ops: Vec<Value>) {
        if self.thread.as_ref().is_none_or(|t| t.is_finished()) {
            log::error!("The UDR state file is not written any more: its thread has ended");
            return;
        }
        let mut queue = self.shared.lock();
        queue.queued += ops.len() as u64;
        queue.ops.extend(ops);
        drop(queue);
        self.shared.wake.notify_one();
    }

    /// Wait until everything queued so far is written, or its write has failed.
    pub async fn written(&self) {
        let queued = self.shared.lock().queued;
        // An error is the end of the thread: nothing to wait for.
        let _ = self.written.clone().wait_for(|done| *done >= queued).await;
    }
}

/// What is queued is written before the store is gone.
impl Drop for StateWriter {
    fn drop(&mut self) {
        self.shared.lock().closed = true;
        self.shared.wake.notify_one();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The thread.
fn write_all(
    shared: &Shared,
    done: &watch::Sender<u64>,
    mut log: StateLog,
    mut rewrite: bool,
    all: &dyn Fn() -> Vec<Value>,
) {
    let mut now = rewrite;
    let mut no_compaction_before = Instant::now();
    loop {
        let (ops, queued, closed) = {
            let mut queue = shared.lock();
            while queue.ops.is_empty() && !queue.closed && !now {
                if rewrite {
                    let waited = shared.wake.wait_timeout(queue, RETRY);
                    let (guard, timeout) = waited.unwrap_or_else(|e| e.into_inner());
                    queue = guard;
                    now = timeout.timed_out();
                } else {
                    queue = shared.wake.wait(queue).unwrap_or_else(|e| e.into_inner());
                }
            }
            (std::mem::take(&mut queue.ops), queue.queued, queue.closed)
        };
        now = false;
        // The state in memory has what `ops` say already.
        let result = if rewrite {
            log.compact(&all()).map(|()| false)
        } else if ops.is_empty() {
            Ok(false)
        } else {
            log.append(&ops)
        };
        rewrite = result.is_err();
        match result {
            Ok(true) if Instant::now() >= no_compaction_before => {
                if let Err(e) = log.compact(&all()) {
                    log::warn!("The UDR state file was not compacted: {e}");
                    no_compaction_before = Instant::now() + RETRY;
                }
            }
            Ok(_) => {}
            Err(e) => log::error!(
                "The UDR state is not on disk, and lost at a restart until a write succeeds: {e}"
            ),
        }
        done.send_replace(queued);
        if closed {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextgcore_core::state_log::Opened;
    use serde_json::json;
    use std::path::{Path, PathBuf};

    fn dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("udr-writer-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn ops_of(path: &Path) -> Vec<Value> {
        match StateLog::open(path).expect("opens").1 {
            Opened::Log { ops, .. } => ops,
            Opened::Legacy(_) => panic!("not a log"),
        }
    }

    /// On one thread, a disk that does not answer holds up only the request that waits for
    /// it, and what is queued meanwhile is written together.
    #[tokio::test(flavor = "current_thread")]
    async fn a_slow_disk_does_not_hold_up_the_worker_2978() {
        let dir = dir("slow");
        let path = dir.join("state");
        let (go, wait) = std::sync::mpsc::channel::<()>();
        // The first write is a compaction, which asks for the state: it hangs there.
        let all = move || {
            let _ = wait.recv();
            vec![json!({"t": "a", "k": "0", "v": 0})]
        };
        let (log, _) = StateLog::open(&path).expect("opens");
        let writer = StateWriter::start(log, true, all).expect("starts");
        writer.queue(vec![json!({"t": "a", "k": "1", "v": 1})]);
        let mut waits = Box::pin(writer.written());
        let short = Duration::from_millis(50);
        assert!(tokio::time::timeout(short, &mut waits).await.is_err());
        go.send(()).expect("the thread waits");
        waits.await;

        for k in 2..5 {
            writer.queue(vec![json!({"t": "a", "k": k.to_string(), "v": k})]);
        }
        writer.written().await;
        let kept: Vec<_> = ops_of(&path).iter().map(|op| op["k"].clone()).collect();
        assert!(
            kept.ends_with(&[json!("2"), json!("3"), json!("4")]),
            "{kept:?}"
        );
        drop(writer);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A record that changes often does not make the file grow without end.
    #[tokio::test]
    async fn the_file_is_compacted_2978() {
        let dir = dir("compacted");
        let path = dir.join("state");
        let record = json!({"t": "a", "k": "1", "v": "x".repeat(300_000)});
        let (log, _) = StateLog::open(&path).expect("opens");
        let all = vec![record.clone()];
        let writer = StateWriter::start(log, false, move || all.clone()).expect("starts");
        let mut longest = 0;
        for _ in 0..60 {
            writer.queue(vec![record.clone()]);
            writer.written().await;
            longest = longest.max(std::fs::metadata(&path).expect("the file").len());
        }
        // 18 MB were written.
        assert!((8_000_000..9_500_000).contains(&longest), "{longest}");
        drop(writer);
        assert_eq!(ops_of(&path).last(), Some(&record));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// After a write that failed, the next one is the whole state.
    #[tokio::test]
    async fn a_failed_write_is_made_good_by_the_next_2978() {
        let dir = dir("failed");
        let path = dir.join("state");
        let whole = vec![
            json!({"t": "a", "k": "1", "v": 1}),
            json!({"t": "a", "k": "2", "v": 2}),
        ];
        let (log, _) = StateLog::open(&path).expect("opens");
        let all = whole.clone();
        let writer = StateWriter::start(log, false, move || all.clone()).expect("starts");
        // A file where the directory must be.
        std::fs::write(&dir, b"").expect("a file");
        writer.queue(vec![whole[0].clone()]);
        // The request is answered: the store goes on in memory.
        writer.written().await;
        assert!(!path.exists());
        std::fs::remove_file(&dir).expect("removed");
        writer.queue(vec![whole[1].clone()]);
        writer.written().await;
        assert_eq!(ops_of(&path), whole);
        drop(writer);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
