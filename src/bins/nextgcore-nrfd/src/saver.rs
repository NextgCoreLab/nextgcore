//! The writer of the registry's state file: a thread of its own (#2711). The SBI server's
//! threads never wait for the disk, and the changes that come during one write share the
//! next one.

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use tokio::sync::watch;

/// Writes the state after each change, until it is dropped.
pub(crate) struct Saver {
    shared: Arc<Shared>,
    /// The number of the last change that a write covered.
    saved: watch::Receiver<u64>,
    thread: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct Shared {
    changes: Mutex<Changes>,
    wake: Condvar,
}

#[derive(Default)]
struct Changes {
    /// How many there were.
    made: u64,
    /// Write what there is, and end.
    stop: bool,
}

impl Shared {
    fn changes(&self) -> MutexGuard<'_, Changes> {
        self.changes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The number of the last change, once it is above `saved`; `None` at the end.
    fn next(&self, saved: u64) -> Option<u64> {
        let mut changes = self.changes();
        while changes.made == saved && !changes.stop {
            changes = self.wake.wait(changes).unwrap_or_else(|e| e.into_inner());
        }
        (changes.made > saved).then_some(changes.made)
    }
}

impl Saver {
    /// `write` stores the state as it is when it is called. It reports its own errors: a
    /// failed write is tried again with the next change.
    pub(crate) fn start(mut write: impl FnMut() + Send + 'static) -> Self {
        let shared = Arc::new(Shared::default());
        let (done, saved) = watch::channel(0);
        let changes = Arc::clone(&shared);
        let thread = std::thread::spawn(move || {
            let mut saved = 0;
            while let Some(made) = changes.next(saved) {
                write();
                saved = made;
                done.send_replace(saved);
            }
        });
        Self {
            shared,
            saved,
            thread: Some(thread),
        }
    }

    /// The state has changed. Call it after the change.
    pub(crate) fn changed(&self) {
        self.shared.changes().made += 1;
        self.shared.wake.notify_one();
    }

    /// Wait for a write that has every change made until now.
    pub(crate) async fn saved(&self) {
        let made = self.shared.changes().made;
        let mut saved = self.saved.clone();
        // An error is the end of the thread, after which nothing is written.
        let _ = saved.wait_for(|saved| *saved >= made).await;
    }
}

impl Drop for Saver {
    /// Wait for the last changes to be written.
    fn drop(&mut self) {
        self.shared.changes().stop = true;
        self.shared.wake.notify_one();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    /// A write that takes as long as the test wants: it takes one unit from `go` each time.
    fn slow() -> (Saver, mpsc::Sender<()>, Arc<AtomicUsize>) {
        let (go, wait) = mpsc::channel::<()>();
        let writes = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&writes);
        let saver = Saver::start(move || {
            let _ = wait.recv();
            count.fetch_add(1, Ordering::SeqCst);
        });
        (saver, go, writes)
    }

    /// One thread runs both the waiting and the timer, so it is not blocked.
    #[tokio::test]
    async fn a_change_waits_for_its_write_and_blocks_no_thread_2711() {
        let (saver, go, writes) = slow();
        saver.saved().await; // Nothing to write.
        saver.changed();
        let soon = Duration::from_millis(50);
        assert!(tokio::time::timeout(soon, saver.saved()).await.is_err());
        go.send(()).expect("the thread runs");
        saver.saved().await;
        assert_eq!(writes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_changes_during_a_write_share_the_next_2711() {
        let (saver, go, writes) = slow();
        for _ in 0..100 {
            saver.changed();
        }
        go.send(()).expect("the thread runs");
        go.send(()).expect("the thread runs");
        saver.saved().await;
        assert!((1..=2).contains(&writes.load(Ordering::SeqCst)));
    }

    #[test]
    fn the_end_waits_for_the_last_change_2711() {
        let (saver, go, writes) = slow();
        saver.changed();
        go.send(()).expect("the thread runs");
        drop(saver);
        assert_eq!(writes.load(Ordering::SeqCst), 1);
    }

    /// The thread ends with a panic: nobody waits for ever.
    #[tokio::test]
    async fn a_writer_that_is_gone_is_not_waited_for_2711() {
        let saver = Saver::start(|| panic!("the test's own panic"));
        saver.changed();
        saver.saved().await;
    }
}
