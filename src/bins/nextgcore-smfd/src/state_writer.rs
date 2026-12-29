//! Writing the durable state of the SMF off the request path (#3232).
//!
//! The state is one document, so one write covers every change made before its snapshot
//! was taken. One thread writes: a change asks for a write ([`request`]), and changes that
//! come while one is running share the next. The snapshot is taken under the context's
//! read lock and written after it is released, so nobody waits for the disk but the
//! callers whose change it is.
//!
//! Those wait in [`written`]: before the answer to the request that made the change
//! ([`on_disk`]), and before a message to another NF or a UPF that follows from it. A
//! peer so never knows of a change that a restart of the SMF would lose, unless the write
//! failed, which is logged; the SMF goes on then.

use std::cell::Cell;
use std::fmt::Write as _;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::watch;

use crate::context::state_records::RETRY;
use crate::context::{compact_global_state, write_global_state};

/// The changes are numbered; a write covers all up to the number at its start.
#[derive(Debug, Default)]
struct Progress {
    /// The last change a write covered, whether it succeeded or not.
    done: u64,
    /// The last change on disk.
    on_disk: u64,
    /// Why the last failed write failed.
    error: String,
}

struct Writer {
    requested: Mutex<u64>,
    wake: Condvar,
    progress: watch::Sender<Progress>,
}

static WRITER: LazyLock<Writer> = LazyLock::new(|| Writer {
    requested: Mutex::new(0),
    wake: Condvar::new(),
    progress: watch::Sender::new(Progress::default()),
});

/// Whether the thread runs, started at the first change.
static RUNNING: LazyLock<bool> = LazyLock::new(|| {
    std::thread::Builder::new()
        .name("smf-state".to_string())
        .spawn(|| WRITER.run(write_global_state, compact_global_state))
        .inspect_err(|e| log::error!("SMF state: no thread to write it on: {e}"))
        .is_ok()
});

/// Upper bounds of `smf_state_write_duration_seconds`. A create waits for up to four
/// writes, so 0.125 s each keeps it within half a second.
const BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.125, 0.25, 0.5, 1.0, 2.5, 5.0,
];
/// Writes by bucket, the last one above them all.
static WRITES: [AtomicU64; BUCKETS.len() + 1] = [const { AtomicU64::new(0) }; BUCKETS.len() + 1];
static WRITE_MICROS: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);

/// Count one write, which took `elapsed` with its snapshot.
pub(crate) fn observe(elapsed: Duration, failed: bool) {
    let seconds = elapsed.as_secs_f64();
    let bucket = BUCKETS.partition_point(|le| *le < seconds);
    WRITES[bucket].fetch_add(1, Ordering::Relaxed);
    let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
    WRITE_MICROS.fetch_add(micros, Ordering::Relaxed);
    if failed {
        FAILURES.fetch_add(1, Ordering::Relaxed);
    }
}

/// The writes, for `/metrics`.
pub(crate) fn render(out: &mut String) {
    let name = "smf_state_write_duration_seconds";
    let help = "Time of one write of the state file, with its snapshot";
    nextgcore_metrics::nf::write_header(out, name, "histogram", help);
    let mut count = 0;
    for (i, writes) in WRITES.iter().enumerate() {
        count += writes.load(Ordering::Relaxed);
        let le = BUCKETS.get(i).map_or("+Inf".to_string(), f64::to_string);
        let _ = writeln!(out, "{name}_bucket{{le=\"{le}\"}} {count}");
    }
    let sum = Duration::from_micros(WRITE_MICROS.load(Ordering::Relaxed)).as_secs_f64();
    let _ = writeln!(out, "{name}_sum {sum}\n{name}_count {count}");
    nextgcore_metrics::nf::write_metric(
        out,
        "smf_state_write_failures_total",
        "counter",
        "Writes of the state file that failed; the changes are in memory only until one succeeds",
        FAILURES.load(Ordering::Relaxed),
    );
}

tokio::task_local! {
    /// The last change the running request made.
    static CHANGE: Cell<u64>;
}

impl Writer {
    fn request(&self) -> u64 {
        let mut requested = self
            .requested
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *requested += 1;
        self.wake.notify_one();
        *requested
    }

    fn requested(&self) -> u64 {
        *self
            .requested
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Call `write` for the changes requested, for ever, and `compact` when it says so. After
    /// a write that failed it is called without a new change too, every [`RETRY`].
    fn run(&self, write: impl Fn() -> Result<bool, String>, compact: impl Fn()) {
        let mut done = 0;
        let mut failed = false;
        loop {
            let covers = {
                let requested = self
                    .requested
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let wait = if failed { RETRY } else { Duration::MAX };
                let (requested, _) = self
                    .wake
                    .wait_timeout_while(requested, wait, |n| *n == done)
                    .unwrap_or_else(PoisonError::into_inner);
                *requested
            };
            // A panic fails this write, not every later one.
            let result = std::panic::catch_unwind(AssertUnwindSafe(&write))
                .unwrap_or_else(|_| Err("the write panicked".to_string()));
            done = covers;
            failed = result.is_err();
            let is_due = result == Ok(true);
            self.progress.send_modify(|p| {
                p.done = covers;
                match result {
                    Ok(_) => p.on_disk = covers,
                    Err(e) => {
                        // The sessions are in memory only: a restart loses the change,
                        // unless a later write succeeds.
                        log::error!("SMF state was NOT persisted: {e}");
                        p.error = e;
                    }
                }
            });
            // The callers have their answer before that.
            if is_due && std::panic::catch_unwind(AssertUnwindSafe(&compact)).is_err() {
                log::error!("SMF state: the compaction of the log panicked");
            }
        }
    }

    /// Wait for the write that covers `change`. The error of a failed one is given to
    /// every caller it covers, unless a later write has the change on disk by then.
    async fn wait(&self, change: u64) -> Result<(), String> {
        let mut progress = self.progress.subscribe();
        let Ok(p) = progress.wait_for(|p| p.done >= change).await else {
            return Err("the writer is gone".to_string());
        };
        if p.on_disk >= change {
            Ok(())
        } else {
            Err(p.error.clone())
        }
    }
}

/// Have the state written, with the change the caller just made. `false`: there is no
/// thread to do it.
pub(crate) fn request() -> bool {
    if !*RUNNING {
        return false;
    }
    let change = WRITER.request();
    let _ = CHANGE.try_with(|c| c.set(change));
    true
}

/// Wait until the changes of the running request ([`on_disk`]) are on disk; in a task that
/// is none, every change made so far. Returns at once without a state file, and when
/// there is no change to wait for.
pub(crate) async fn written() -> Result<(), String> {
    let change = CHANGE
        .try_with(Cell::get)
        .unwrap_or_else(|_| WRITER.requested());
    WRITER.wait(change).await
}

/// Run `request`, and return its result once the changes it made are on disk. What it
/// spawns is not part of it.
pub(crate) async fn on_disk<T>(request: impl Future<Output = T>) -> T {
    // Boxed: a request's future is large, and this one is part of the server's.
    let request = Box::pin(request);
    CHANGE
        .scope(Cell::new(0), async {
            let result = request.await;
            // A failed write is logged; the change holds in memory.
            let _ = written().await;
            result
        })
        .await
}

#[cfg(test)]
#[path = "tests/state_writer.rs"]
mod tests;
