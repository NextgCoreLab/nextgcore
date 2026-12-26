//! What an association has to send and its peer does not take yet (#2675).
//!
//! A peer that does not read closes its receive window (RFC 9260 §6.1), and then the send
//! buffer of its socket fills. The messages after that wait here, so that whoever sends them
//! does not. The association ends when too much waits, or when nothing moves for too long.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::sync::Mutex;

use bytes::Bytes;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::{MAX_WAIT, MAX_WAITING};

/// What one waiting message costs besides its octets.
const OVERHEAD: usize = 64;

/// The socket of one association.
pub(crate) trait Wire {
    /// Send now, or fail with [`io::ErrorKind::WouldBlock`].
    fn send_now(&self, stream_id: u16, data: &[u8]) -> io::Result<()>;
    /// Send as soon as the socket has room. Nothing is sent when the future is dropped.
    fn send(&self, stream_id: u16, data: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}

#[derive(Default)]
struct Waiting {
    messages: VecDeque<(u16, Bytes)>,
    octets: usize,
    overflowed: bool,
}

impl Waiting {
    fn pop(&mut self) {
        if let Some((_, data)) = self.messages.pop_front() {
            self.octets -= data.len() + OVERHEAD;
        }
    }
}

/// The messages that wait for one association, in the order they were sent.
#[derive(Default)]
pub(crate) struct Outbound {
    waiting: Mutex<Waiting>,
    changed: Notify,
    emptied: Notify,
}

impl Outbound {
    /// Send `data`, or let it wait for [`Self::run`]. Never blocks.
    pub(crate) fn send(&self, wire: &impl Wire, stream_id: u16, data: &[u8]) -> io::Result<()> {
        let mut waiting = self.waiting.lock().unwrap();
        // What waits goes first: the message in transmission is still in the queue.
        if waiting.messages.is_empty() && !waiting.overflowed {
            match wire.send_now(stream_id, data) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                done => return done,
            }
        }
        let cost = data.len() + OVERHEAD;
        waiting.overflowed |= waiting.octets + cost > MAX_WAITING;
        self.changed.notify_one();
        if waiting.overflowed {
            return Err(io::Error::other("the peer does not take what it is sent"));
        }
        waiting.octets += cost;
        let data = Bytes::copy_from_slice(data);
        waiting.messages.push_back((stream_id, data));
        Ok(())
    }

    /// Completes when nothing waits.
    #[cfg(any(test, feature = "kernel"))]
    pub(crate) async fn emptied(&self) {
        loop {
            let emptied = self.emptied.notified();
            if self.waiting.lock().unwrap().messages.is_empty() {
                return;
            }
            emptied.await;
        }
    }

    /// Send what waits. Ends only when the association has to be aborted, and says why.
    pub(crate) async fn run(&self, wire: &impl Wire) -> String {
        let mut give_up = Instant::now() + MAX_WAIT;
        loop {
            let first = {
                let waiting = self.waiting.lock().unwrap();
                if waiting.overflowed {
                    return format!("the peer left {} octets waiting", waiting.octets);
                }
                waiting.messages.front().cloned()
            };
            let Some((stream_id, data)) = first else {
                self.emptied.notify_waiters();
                self.changed.notified().await;
                give_up = Instant::now() + MAX_WAIT;
                continue;
            };
            let sent = tokio::select! {
                sent = tokio::time::timeout_at(give_up, wire.send(stream_id, &data)) => sent,
                // More waits, perhaps too much.
                () = self.changed.notified() => continue,
            };
            let mut waiting = self.waiting.lock().unwrap();
            match sent {
                Err(_) => return format!("the peer took nothing for {} s", MAX_WAIT.as_secs()),
                Ok(Ok(())) => waiting.pop(),
                Ok(Err(e)) => {
                    log::warn!("SCTP: a message that waited was not sent: {e}");
                    waiting.pop();
                    // The association is gone, which its reader reports.
                    if matches!(
                        e.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::NotConnected
                    ) {
                        waiting.messages.clear();
                        waiting.octets = 0;
                    }
                }
            }
            give_up = Instant::now() + MAX_WAIT;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    /// A socket with room for `room` messages.
    #[derive(Default)]
    struct Socket {
        room: Mutex<usize>,
        more_room: Notify,
        sent: Mutex<Vec<(u16, Vec<u8>)>>,
        fails: Mutex<Option<io::ErrorKind>>,
    }

    impl Socket {
        fn make_room(&self, messages: usize) {
            *self.room.lock().unwrap() += messages;
            self.more_room.notify_one();
        }
        fn sent(&self) -> Vec<u8> {
            self.sent
                .lock()
                .unwrap()
                .iter()
                .map(|(_, d)| d[0])
                .collect()
        }
    }

    impl Wire for Socket {
        fn send_now(&self, stream_id: u16, data: &[u8]) -> io::Result<()> {
            if let Some(kind) = *self.fails.lock().unwrap() {
                return Err(kind.into());
            }
            let mut room = self.room.lock().unwrap();
            *room = room.checked_sub(1).ok_or(io::ErrorKind::WouldBlock)?;
            self.sent.lock().unwrap().push((stream_id, data.to_vec()));
            Ok(())
        }
        async fn send(&self, stream_id: u16, data: &[u8]) -> io::Result<()> {
            loop {
                match self.send_now(stream_id, data) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.more_room.notified().await
                    }
                    done => return done,
                }
            }
        }
    }

    type Running = tokio::task::JoinHandle<String>;

    fn start(room: usize) -> (Arc<Socket>, Arc<Outbound>, Running) {
        let (socket, outbound) = (Arc::<Socket>::default(), Arc::<Outbound>::default());
        socket.make_room(room);
        let (s, o) = (Arc::clone(&socket), Arc::clone(&outbound));
        (
            socket,
            outbound,
            tokio::spawn(async move { o.run(&*s).await }),
        )
    }

    /// The messages keep their order, also one sent when the socket has room again and an
    /// earlier one still waits.
    #[tokio::test(start_paused = true)]
    async fn what_waits_goes_first_2675() {
        let (socket, outbound, running) = start(2);
        for n in 0..5 {
            outbound.send(&*socket, n.into(), &[n]).unwrap();
        }
        assert_eq!(socket.sent(), [0, 1]);
        *socket.room.lock().unwrap() = 9;
        outbound.send(&*socket, 5, &[5]).unwrap();
        assert_eq!(socket.sent(), [0, 1], "2 to 4 are before it");
        socket.make_room(0);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(socket.sent(), [0, 1, 2, 3, 4, 5]);
        let streams: Vec<u16> = socket.sent.lock().unwrap().iter().map(|s| s.0).collect();
        assert_eq!(streams, [0, 1, 2, 3, 4, 5]);
        outbound.send(&*socket, 6, &[6]).unwrap();
        assert_eq!(socket.sent().last(), Some(&6), "at once again");
        assert_eq!(outbound.waiting.lock().unwrap().octets, 0);
        assert!(!running.is_finished());
    }

    /// A peer that takes nothing is given up after [`MAX_WAIT`], however much more is sent. A
    /// slow one is not.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_takes_nothing_is_given_up_2675() {
        let (socket, outbound, running) = start(0);
        tokio::time::sleep(MAX_WAIT * 2).await;
        assert!(!running.is_finished(), "nothing waits");
        for _ in 0..4 {
            outbound.send(&*socket, 0, &[1]).unwrap();
        }
        for _ in 0..3 {
            tokio::time::sleep(MAX_WAIT * 9 / 10).await;
            socket.make_room(1);
        }
        for _ in 0..9 {
            tokio::time::sleep(MAX_WAIT / 10).await;
            assert!(!running.is_finished());
            outbound.send(&*socket, 0, &[1]).unwrap();
        }
        let started = Instant::now();
        let why = running.await.unwrap();
        assert_eq!(why, "the peer took nothing for 30 s");
        assert!(started.elapsed() <= MAX_WAIT / 9, "{:?}", started.elapsed());
    }

    /// Whoever waits for the last message goes on when the socket has taken it.
    #[tokio::test(start_paused = true)]
    async fn an_empty_queue_is_reported() {
        let (socket, outbound, _running) = start(0);
        outbound.emptied().await;
        for n in 0..2 {
            outbound.send(&*socket, 0, &[n]).unwrap();
        }
        let waiting = Arc::clone(&outbound);
        let waiting = tokio::spawn(async move { waiting.emptied().await });
        for taken in [false, true] {
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert!(!waiting.is_finished());
            socket.make_room(1);
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert_eq!(waiting.is_finished(), taken);
        }
    }

    /// The memory for one association has a limit, which ends it at once.
    #[tokio::test(start_paused = true)]
    async fn what_waits_has_a_limit_2675() {
        let (socket, outbound, running) = start(0);
        outbound.send(&*socket, 0, &[0; 1000]).unwrap();
        // The task waits for room when the others come.
        tokio::time::sleep(Duration::from_millis(1)).await;
        let mut taken = 1000 + OVERHEAD;
        while outbound.send(&*socket, 0, &[0; 1000]).is_ok() {
            taken += 1000 + OVERHEAD;
        }
        assert!(
            taken <= MAX_WAITING && taken > MAX_WAITING - 2000,
            "{taken}"
        );
        let started = Instant::now();
        assert!(running.await.unwrap().contains("octets waiting"));
        assert!(started.elapsed() < Duration::from_secs(1));
        socket.make_room(1);
        assert!(outbound.send(&*socket, 0, &[0]).is_err(), "it is over");
    }

    /// An error of the socket is the answer to the message, and one for a message that waited
    /// does not end the association.
    #[tokio::test(start_paused = true)]
    async fn an_error_is_reported_2675() {
        let (socket, outbound, running) = start(0);
        for n in 0..3 {
            outbound.send(&*socket, 0, &[n]).unwrap();
        }
        *socket.fails.lock().unwrap() = Some(io::ErrorKind::BrokenPipe);
        socket.make_room(0);
        tokio::time::sleep(MAX_WAIT * 2).await;
        assert!(!running.is_finished(), "its reader reports the end");
        assert_eq!(outbound.waiting.lock().unwrap().octets, 0);
        let e = outbound.send(&*socket, 0, &[1]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
    }
}
