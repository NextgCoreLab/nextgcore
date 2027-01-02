//! Test-support helpers shared across the NF crates.
//!
//! Deliberately NOT `#[cfg(test)]`: a `cfg(test)` item in a library is invisible
//! to other crates' test binaries, which is exactly the sharing these helpers
//! exist to provide. Follows the repo's existing `pub mod test_support`
//! convention (see `nextgcore-bsfd`, `-amfd`, `-ausfd`, `-pcfd`, `-udmd`).

use std::collections::HashSet;
use std::future::Future;
use std::net::{SocketAddr, TcpListener};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::server::{SbiServer, SbiServerConfig};

#[cfg(any(test, feature = "test-support"))]
mod callback_base;
mod callback_sink;
#[cfg(any(test, feature = "test-support"))]
mod callback_target;
/// The shipped dev PKI for tests that run a real nrfd (#1617): issues private
/// keys, so never in a production build.
#[cfg(any(test, feature = "test-support"))]
mod dev_pki;
#[cfg(feature = "test-support")]
pub mod divided;
#[cfg(any(test, feature = "test-support"))]
pub mod left_containers;
mod listener_profile;
mod nf_process;
/// Token-minting OAuth2 stand-ins: never in a production build.
#[cfg(any(test, feature = "test-support"))]
pub mod oauth2;
#[cfg(any(test, feature = "test-support"))]
mod put_location;
pub mod restoration_peers;
#[cfg(feature = "test-support")]
pub mod served_subscribers;
#[cfg(any(test, feature = "test-support"))]
mod tls_option;
pub mod user_consent;
#[cfg(any(test, feature = "test-support"))]
pub use callback_base::assert_callback_base_follows_listener;
pub use callback_sink::{assert_callback, CallbackSink};
#[cfg(any(test, feature = "test-support"))]
pub use callback_target::{
    run_in_production, the_profile_decides_on_http, the_scheme_decides_on_tls, use_dev_profile,
    FirstOctet,
};
#[cfg(any(test, feature = "test-support"))]
pub use dev_pki::DevPki;
pub use listener_profile::assert_listener_follows_sbi_profile;
pub use nf_process::{
    claim_port, free_port_on, has_local_addr, spawn_port, NfProcess, NfSpawn, ADDR_IN_USE,
};
#[cfg(any(test, feature = "test-support"))]
pub use put_location::assert_put_location_is_a_uri;
#[cfg(any(test, feature = "test-support"))]
pub use tls_option::assert_tls_option_is_kept;

/// Every port this module has handed out in this process, by either route.
///
/// One set for both [`free_port`] and [`bound_listener`]: a bare-port caller and
/// a reserved-listener caller in the same process must not be given the same
/// number either. Declared at module scope rather than inside `free_port` so the
/// second route can reach it — the same "declare the global beside what guards
/// it" shape #308 imposed on the process-state test locks.
fn issued_ports() -> &'static Mutex<HashSet<u16>> {
    static ISSUED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    ISSUED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Whether a listener on `::1` has `port`. A client tries that address first when it dials
/// `localhost`, and so would reach another program instead of the test's server on
/// `127.0.0.1` (#3728).
fn taken_on_ipv6(port: u16) -> bool {
    let at = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
    std::net::TcpStream::connect_timeout(&at, std::time::Duration::from_secs(1)).is_ok()
}

/// A stand-in that bound a port by itself, and has stopped, can have left it held down. A new one
/// there would come after every other one.
fn is_held_down(port: u16) -> bool {
    crate::context::global_context().endpoint_held_down("127.0.0.1", port)
}

/// Record that `port` is handed out: false if it was before, or cannot be used.
fn issue(port: u16) -> bool {
    !taken_on_ipv6(port)
        && !is_held_down(port)
        && issued_ports().lock().expect("issued lock").insert(port)
}

/// Reserve a loopback port for a test server, never handing the same port to
/// two callers in this process.
///
/// # Prefer [`bound_listener`] when the port will be served
///
/// This helper still has the probe-drop window: it binds `127.0.0.1:0`, reads
/// the assigned port, drops the probe and returns a bare number, so between the
/// drop and the caller's real bind the port belongs to nobody. Excluding
/// already-issued ports closes the *in-process* race — the one parallel test
/// threads create — but each test BINARY has its own `ISSUED` set, so under
/// `cargo test --workspace`, which runs one binary per crate at once, two crates
/// can still be handed the same port and one of them then fails to bind. That
/// was #313, and the fix is [`bound_listener`] (plus
/// [`SbiServer::on_listener`]): the port is bound from the moment it is chosen,
/// so there is no window at all.
///
/// What is left for this helper is the callers that need a port but never bind
/// it — a URI in a notification body that is never dialled, a UDP peer. Holding a
/// TCP listener on those would change what the test measures, which is why #313
/// did not delete this function.
///
/// **Not** for a connection-refused test. This doc used to list that as a
/// legitimate use and it is not: the port is free, so a sibling test's
/// `bind(:0)` can be handed it and the refusal never happens. Use
/// [`refused_port`], which explains the flake that came of it.
///
/// The original symptom, for the record: 21 crates each had a private copy of
/// the unguarded probe-drop helper, and under parallel `cargo test` it surfaced
/// as spurious `Address already in use` failures — `nextgcore-scpd` at roughly 1
/// run in 10 before it was mitigated, and `nextgcore-nssfd` on a clean merged
/// main.
///
/// # Panics
///
/// If 256 consecutive probes all return already-issued ports, which would mean
/// the ephemeral range is effectively exhausted.
pub fn free_port() -> u16 {
    for _ in 0..256 {
        let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe");
        let port = probe.local_addr().expect("probe addr").port();
        drop(probe);
        if issue(port) {
            return port;
        }
    }
    panic!("could not obtain an unused ephemeral port in 256 attempts");
}

/// A loopback port that is guaranteed to REFUSE a connection, for a test whose
/// subject is the failure path.
///
/// [`free_port`] is the wrong tool for that, and this exists because using it
/// there is a real flake rather than a theoretical one. `free_port` binds a
/// probe, records the port and **drops** the listener, so the port is free — and
/// nothing stops the kernel handing that same port to a sibling test whose stub
/// server binds `127.0.0.1:0` a moment later. The port the first test picked for
/// "nothing is listening here" then has a server on it, the connection succeeds,
/// and its `assert!(result.is_err())` fails.
///
/// Observed as `nextgcore-amfd`'s `ue_policy_create_unreachable_is_err` failing
/// about **1 workspace run in 7** on a clean `main`. `issued_ports` cannot help:
/// it stops this helper handing the same port out twice, and the collision is
/// with a `bind(:0)` that never goes through this helper at all.
///
/// Port **1** is the answer, and the idiom was already in the tree —
/// `nextgcore-scpd`'s proxy tests use it with the note "Port 1 on loopback
/// refuses immediately (privileged, nothing listening)". It is below the
/// privileged threshold and far below `ip_local_port_range`, so no
/// `bind(:0)` in this process can ever be assigned it, which is what makes the
/// refusal deterministic rather than probable.
///
/// Use [`free_port`] only where the port is genuinely never dialled (a
/// notification URI in a body, a UDP peer). Use [`bound_listener`] where it will
/// be served.
pub fn refused_port() -> u16 {
    1
}

/// A loopback `SocketAddr` that refuses. See [`refused_port`].
pub fn refused_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], refused_port()))
}

/// A loopback `SocketAddr` on a port from [`free_port`], for the callers that
/// want an address rather than a bare port.
///
/// Carries [`free_port`]'s window. Use [`bound_listener`] when the address will
/// actually be served.
pub fn ephemeral_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], free_port()))
}

/// A loopback listener that is **already bound**, together with the address it
/// is bound to (#313).
///
/// The point of the type is that the port and the socket travel together: there
/// is no moment at which the port has been chosen but nothing holds it. Hand the
/// listener to [`SbiServer::on_listener`] (or to
/// [`BoundListener::into_listener`] for anything else that can adopt a
/// `std::net::TcpListener`).
#[derive(Debug)]
pub struct BoundListener {
    listener: TcpListener,
    addr: SocketAddr,
}

impl BoundListener {
    /// The address the listener is bound to. Never port 0.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The port the listener is bound to.
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Give up the listener, keeping it bound.
    pub fn into_listener(self) -> TcpListener {
        self.listener
    }

    /// Both halves, for a caller that needs the address after moving the
    /// listener.
    pub fn into_parts(self) -> (TcpListener, SocketAddr) {
        (self.listener, self.addr)
    }
}

/// Bind with `bind` until it yields a port never issued in this process, and
/// record it (#1640). A rejected socket stays bound until a fresh port is found,
/// so the kernel cannot hand the same port straight back.
///
/// # Why a reissued port is refused
///
/// A port issued earlier may still be named by something in this process: a
/// leaked event subscription, a callback URI, or an off-task request of a test
/// whose stand-in has stopped. Once the kernel reissues that port to a new
/// stand-in, those stale requests land there, in the wrong test (#1614, #1638:
/// a UES_IN_AREA notify recorded as an SMF call, and as a LOCATION_REPORT).
/// With every port issued once, a stale request always meets a closed port.
fn issue_unique<S>(what: &str, mut bind: impl FnMut() -> (S, u16)) -> (S, u16) {
    let mut rejected = Vec::new();
    for _ in 0..256 {
        let (socket, port) = bind();
        if issue(port) {
            return (socket, port);
        }
        rejected.push(socket);
    }
    panic!("could not bind {what} on a port not yet issued in 256 attempts");
}

/// Reserve a loopback port by **keeping it bound**, closing the window
/// [`free_port`] leaves open (#313).
///
/// The returned listener is still bound when it reaches the caller, so no other
/// process — not just no other thread — can take the port in between. The port
/// is never one this process was issued before by this helper, [`down_port`] or
/// [`free_port`] (#1640). A stale request to a stopped stand-in's port can
/// therefore never reach this listener.
///
/// # Panics
///
/// If `127.0.0.1:0` cannot be bound, or its local address cannot be read.
pub fn bound_listener() -> BoundListener {
    let (listener, port) = issue_unique("a reserved listener", || {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind reserved listener");
        let port = listener
            .local_addr()
            .expect("reserved listener addr")
            .port();
        (listener, port)
    });
    BoundListener {
        listener,
        addr: SocketAddr::from(([127, 0, 0, 1], port)),
    }
}

/// A loopback port held **but not listening**: a peer that is down now and can
/// come back later on the same address.
///
/// A connection to it is refused (the kernel answers the SYN with a RST), and the
/// port stays held for the whole test, so no other test's stand-in can be handed it
/// in the meantime. That second point is why this exists. The older idiom bound
/// `127.0.0.1:0`, dropped the listener and later rebound the port. In the window
/// between, a sibling test's `bind(:0)` could be given that port, so the "down"
/// peer answered, or the rebind failed (#1050). [`refused_port`] is simpler where
/// the peer never comes back. Use this where it does.
///
/// # How the port is held
///
/// - **Linux**: a socket bound to it and not listening. Linux answers a SYN to it
///   with a RST.
/// - **Elsewhere** (#2388): the local end of a connection to a private listener.
///   macOS drops a SYN to a bound, non-listening socket instead, so a connect
///   there timed out after about 8 s rather than being refused, and the tests
///   that wait less for a refusal failed on macOS only. A port held by a
///   connection has no listener, so a SYN to it gets a RST on every platform,
///   and no other socket can bind it without `SO_REUSEADDR`. [`DownPort::listen`]
///   binds its listener with `SO_REUSEADDR` before the connection is closed, so
///   the port is held throughout.
#[derive(Debug)]
pub struct DownPort {
    #[cfg(target_os = "linux")]
    socket: tokio::net::TcpSocket,
    /// The connection whose local end holds the port, and its peer's listener.
    #[cfg(not(target_os = "linux"))]
    holder: (std::net::TcpStream, TcpListener),
    addr: SocketAddr,
}

impl DownPort {
    /// The address the socket holds. Never port 0.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The port the socket holds.
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Bring the peer up: the held socket starts listening on the same address.
    ///
    /// # Panics
    ///
    /// If the socket cannot listen, or when called outside a Tokio runtime
    /// (`listen` registers the socket with the runtime's reactor before it is
    /// handed back as a `std` listener).
    pub fn listen(self) -> TcpListener {
        #[cfg(target_os = "linux")]
        let socket = self.socket;
        #[cfg(not(target_os = "linux"))]
        let socket = {
            let socket = tokio::net::TcpSocket::new_v4().expect("a TCP socket");
            socket.set_reuseaddr(true).expect("SO_REUSEADDR");
            socket.bind(self.addr).expect("bind the held port");
            socket
        };
        // `self`, the holding connection elsewhere, is dropped after this.
        socket
            .listen(64)
            .expect("listen on the held port")
            .into_std()
            .expect("a std listener")
    }
}

/// Hold a loopback port that refuses connections until [`DownPort::listen`].
///
/// Never a port this process was issued before, as for [`bound_listener`] (#1640).
///
/// # Panics
///
/// If a socket cannot be created or bound to `127.0.0.1:0`.
pub fn down_port() -> DownPort {
    #[cfg(target_os = "linux")]
    {
        let (socket, port) = issue_unique("a held port", || {
            let socket = tokio::net::TcpSocket::new_v4().expect("a TCP socket");
            socket
                .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                .expect("bind the held port");
            let port = socket.local_addr().expect("held port addr").port();
            (socket, port)
        });
        DownPort {
            socket,
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (holder, port) = issue_unique("a held port", || {
            let peer = TcpListener::bind("127.0.0.1:0").expect("the holder's peer");
            // On loopback the handshake completes in the peer's backlog; it is
            // never accepted, and needs not be.
            let stream = std::net::TcpStream::connect(peer.local_addr().expect("peer addr"))
                .expect("connect the holder");
            let port = stream.local_addr().expect("held port addr").port();
            ((stream, peer), port)
        });
        DownPort {
            holder,
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
        }
    }
}

/// Build and start an [`SbiServer`] on a reserved loopback port, with no window
/// in which the port is unbound (#313).
///
/// The common shape: `let (server, addr) = sbi_server_on_free_port(handler).await;`
/// replaces `free_port()` plus `SbiServer::new(SbiServerConfig::new(addr))` plus
/// `start()`.
///
/// # Panics
///
/// If the server fails to start, which after this change means a genuine
/// failure rather than a lost race.
pub async fn sbi_server_on_free_port<H: crate::server::SbiRequestHandler>(
    handler: H,
) -> (SbiServer, SocketAddr) {
    sbi_server_on_free_port_with(SbiServerConfig::new, handler).await
}

/// [`sbi_server_on_free_port`] for a caller that needs a customised
/// [`SbiServerConfig`] — TLS, an expected audience, an overload reporter.
///
/// `build` receives the reserved address, so a config that derives anything from
/// its own address still sees the real one.
///
/// # Panics
///
/// If the server fails to start.
pub async fn sbi_server_on_free_port_with<H, F>(build: F, handler: H) -> (SbiServer, SocketAddr)
where
    H: crate::server::SbiRequestHandler,
    F: FnOnce(SocketAddr) -> SbiServerConfig,
{
    let (listener, addr) = bound_listener().into_parts();
    let server = SbiServer::on_listener(build(addr), listener);
    server.start(handler).await.expect("sbi server start");
    (server, addr)
}

/// Poll `probe` until it yields a value or `budget` is spent, then give up and
/// return `None` (#370).
///
/// # Why a budget and not an iteration count
///
/// The shape this replaces is `for _ in 0..200 { ...; sleep(20ms).await }` nested
/// inside a `tokio::time::timeout(Duration::from_secs(20), ..)`. Counting
/// iterations makes the *inner* loop the real bound — 200 × 20 ms is 4 s, five
/// times tighter than the 20 s timeout enclosing it — so the outer timeout can
/// never be the one that fires. The test then reports a failed assertion that
/// reads like a wiring defect when all that happened is that a 2-worker runtime
/// went unscheduled under `cargo test --workspace` oversubscription. Measured on
/// #370: the failing run's group took 4.43 s against a 0.18–0.34 s norm over 25
/// runs under six CPU-burning background loops — exactly the 4 s inner budget,
/// so the thing that expired was patience, not the effect being waited for.
///
/// A budget fixes that by construction rather than by choosing a bigger count:
/// the caller states one duration, the loop honours it whatever the tick
/// interval, and two polls in one test share the enclosing bound instead of each
/// silently imposing its own. Pass the budget derived from the test's outer
/// timeout (see [`Deadline`]) so the inner wait cannot be the tighter of the two.
///
/// This weakens no assertion: a probe that never yields still ends the wait, and
/// the caller still asserts on the value. It only stops a starved runtime from
/// being reported as a missing effect.
pub async fn poll_until<T, F, Fut>(budget: Duration, tick: Duration, mut probe: F) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        if let Some(value) = probe().await {
            return Some(value);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        // Never sleep past the deadline: a long tick must not extend the budget.
        tokio::time::sleep(tick.min(deadline - now)).await;
    }
}

/// One deadline shared by every wait in a test, so no inner poll can be tighter
/// than the bound the test is actually given (#370).
///
/// Construct it once from the test's total budget and call [`Deadline::remaining`]
/// at each [`poll_until`]. Two successive polls then divide one budget between
/// them instead of each getting the whole of its own, which is the property the
/// fixed-count shape lacked: `sm_policy_update_wires_the_bsf_binding_update` had
/// *two* 4 s loops inside one 20 s timeout, so its worst case was neither 4 s nor
/// 20 s but 8 s.
///
/// Prefer this to wrapping the body in `tokio::time::timeout`: a timeout that
/// fires cancels the future at an arbitrary await point and reports only "timed
/// out", whereas a spent budget returns to the caller, which then fails on its
/// own assertion and says which effect never arrived.
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    at: tokio::time::Instant,
}

impl Deadline {
    /// A deadline `budget` from now.
    pub fn after(budget: Duration) -> Self {
        Self {
            at: tokio::time::Instant::now() + budget,
        }
    }

    /// What is left of the budget, saturating at zero once it is spent.
    ///
    /// Zero is a legitimate value to hand [`poll_until`]: the probe still runs
    /// once, so a wait that arrives exactly at the deadline is decided on the
    /// state of the world rather than on the clock.
    pub fn remaining(&self) -> Duration {
        self.at
            .saturating_duration_since(tokio::time::Instant::now())
    }
}

/// An address where a connect gets no answer at all, as that of a pod that is gone, for as
/// long as this is kept: nobody takes the connections, and there is no room for another one.
#[cfg(feature = "test-support")]
pub struct SilentAddress {
    /// The port, on 127.0.0.1.
    pub port: u16,
    _full: (
        tokio::net::TcpListener,
        Vec<tokio::task::JoinHandle<std::io::Result<tokio::net::TcpStream>>>,
    ),
}

#[cfg(feature = "test-support")]
impl SilentAddress {
    /// Fill the queue of a listener until a connect hangs.
    pub async fn start() -> Self {
        let socket = tokio::net::TcpSocket::new_v4().expect("a socket");
        socket.bind(([127, 0, 0, 1], 0).into()).expect("a port");
        let listener = socket.listen(1).expect("a listener");
        let at = listener.local_addr().expect("its address");
        let mut held = Vec::new();
        for _ in 0..64 {
            let connect = tokio::spawn(tokio::net::TcpStream::connect(at));
            tokio::time::sleep(Duration::from_millis(100)).await;
            let is_full = !connect.is_finished();
            held.push(connect);
            if is_full {
                return Self {
                    port: at.port(),
                    _full: (listener, held),
                };
            }
        }
        panic!("the listener takes all connections");
    }
}

/// #2385: an HTTP/2 peer that receives each request and then resets its stream
/// (`RST_STREAM` INTERNAL_ERROR) without answering. The request reached the
/// peer, which may have processed it, so a client sees a failure after send,
/// never the `ConnectionError` its resend paths take as "never sent". Counts the
/// requests it received.
#[cfg(any(test, feature = "test-support"))]
pub async fn reset_after_receipt() -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let received = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a loopback listener");
    let addr = listener.local_addr().expect("listener address");
    let count = Arc::clone(&received);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let count = Arc::clone(&count);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |_request: hyper::Request<hyper::body::Incoming>| {
                        count.fetch_add(1, Ordering::SeqCst);
                        async {
                            Err::<hyper::Response<http_body_util::Full<bytes::Bytes>>, _>(
                                std::io::Error::other("reset after receipt"),
                            )
                        }
                    },
                );
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
            });
        }
    });
    (addr, received)
}

/// A cleartext HTTP/2 peer that answers every request with status `status` and the
/// first bytes `sent` of a JSON body, and then goes quiet without ending the body
/// (#2910). Returns its address and the number of requests it has received.
pub async fn stalling_peer(
    status: u16,
    sent: &'static [u8],
) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Poll;

    struct Stalled(Option<bytes::Bytes>);
    impl hyper::body::Body for Stalled {
        type Data = bytes::Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            match self.0.take().filter(|b| !b.is_empty()) {
                Some(b) => Poll::Ready(Some(Ok(hyper::body::Frame::data(b)))),
                None => Poll::Pending,
            }
        }
    }

    let seen = std::sync::Arc::new(AtomicUsize::new(0));
    let (listener, addr) = bound_listener().into_parts();
    listener.set_nonblocking(true).expect("nonblocking");
    let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
    let count = seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let count = count.clone();
            let service =
                hyper::service::service_fn(move |_req: hyper::Request<hyper::body::Incoming>| {
                    count.fetch_add(1, Ordering::SeqCst);
                    async move {
                        hyper::Response::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .body(Stalled(Some(bytes::Bytes::from_static(sent))))
                    }
                });
            tokio::spawn(async move {
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
            });
        }
    });
    (addr, seen)
}

/// A cleartext HTTP/2 peer that takes its first connection and never reads from it,
/// like a deleted pod whose address goes nowhere, and answers 204 on every later one
/// (#2910). Returns its address and the number of connections it has taken.
pub async fn first_connection_silent(
) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let connections = std::sync::Arc::new(AtomicUsize::new(0));
    let (listener, addr) = bound_listener().into_parts();
    listener.set_nonblocking(true).expect("nonblocking");
    let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
    let count = connections.clone();
    tokio::spawn(async move {
        let mut silent = None;
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            if silent.is_none() {
                silent = Some(stream);
                continue;
            }
            let service =
                hyper::service::service_fn(|_req: hyper::Request<hyper::body::Incoming>| async {
                    hyper::Response::builder()
                        .status(204)
                        .body(http_body_util::Empty::<bytes::Bytes>::new())
                });
            tokio::spawn(async move {
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
            });
        }
    });
    (addr, connections)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet as Set;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A port that another stand-in has left held down is not handed out.
    #[test]
    fn a_port_that_is_held_down_is_not_issued() {
        // The kernel can offer a port that another test of this process had: `issue` refuses it.
        let mut offered = Vec::new();
        let port = loop {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("addr").port();
            offered.push(listener);
            let is_issued = issued_ports().lock().expect("issued lock").contains(&port);
            if !is_issued && !taken_on_ipv6(port) {
                break port;
            }
        };
        let context = crate::context::global_context();
        context.note_endpoint_failure("127.0.0.1", port, true);
        assert!(!issue(port));
        context.clear_endpoint_failure("127.0.0.1", port);
        assert!(issue(port));
    }

    /// #1640: a port the kernel hands back after its first listener closed is
    /// refused, and the caller gets a fresh one. The binder offers a port that was issued
    /// before, as the kernel may. It is still held, so no other program can take it meanwhile.
    ///
    /// REVERT-VERIFIED: with `issue_unique` returning the first bind again, the
    /// reissued port comes back.
    #[test]
    fn a_reissued_port_is_never_returned() {
        let (first, addr) = bound_listener().into_parts();
        let issued = addr.port();
        let mut first = Some(first);
        let mut offers = 0;
        let (listener, port) = issue_unique("a test listener", || {
            offers += 1;
            let again = first.take();
            let listener = again.unwrap_or_else(|| TcpListener::bind("127.0.0.1:0").expect("bind"));
            let port = listener.local_addr().expect("addr").port();
            (listener, port)
        });
        assert!(offers >= 2, "the issued port was offered and refused");
        assert_ne!(port, issued, "a reissued port is never returned");
        assert_eq!(listener.local_addr().expect("addr").port(), port);

        // And the public helpers never repeat a port among themselves.
        let mut seen = Set::new();
        let mut held = Vec::new();
        for _ in 0..100 {
            let l = bound_listener();
            assert!(seen.insert(l.port()), "port {} issued twice", l.port());
            drop(l);
            let d = down_port();
            assert!(seen.insert(d.port()), "port {} issued twice", d.port());
            held.push(d);
        }
    }

    /// A client that dials `localhost` reaches the test's server, and not another program that
    /// has the same port on `::1`.
    #[test]
    fn a_port_that_is_taken_on_ipv6_is_not_returned_3728() {
        let first = TcpListener::bind("127.0.0.1:0").expect("bind");
        let taken = first.local_addr().expect("addr").port();
        let Ok(_other_program) = TcpListener::bind(("::1", taken)) else {
            eprintln!("skipped: no IPv6 loopback, or the port is taken there");
            return;
        };
        assert!(!issue(taken));
        let mut first = Some(first);
        let (_listener, port) = issue_unique("a test listener", || {
            let listener = first
                .take()
                .unwrap_or_else(|| TcpListener::bind("127.0.0.1:0").expect("bind"));
            let port = listener.local_addr().expect("addr").port();
            (listener, port)
        });
        assert_ne!(port, taken);
    }

    /// The core guarantee: no port is ever issued twice in one process.
    #[test]
    fn free_port_never_repeats() {
        let mut seen = Set::new();
        for _ in 0..300 {
            let p = free_port();
            assert!(p != 0, "port 0 means the probe never bound");
            assert!(seen.insert(p), "port {p} was issued twice");
        }
    }

    /// Concurrent callers must also receive distinct ports -- the parallel
    /// `cargo test` case that produced the original flakes.
    #[test]
    fn free_port_distinct_across_threads() {
        let handles: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(|| (0..25).map(|_| free_port()).collect::<Vec<_>>()))
            .collect();
        let mut seen = Set::new();
        for h in handles {
            for p in h.join().expect("thread panicked") {
                assert!(seen.insert(p), "port {p} handed to two threads");
            }
        }
    }

    #[test]
    fn ephemeral_addr_is_loopback_with_a_real_port() {
        let a = ephemeral_addr();
        assert!(a.ip().is_loopback());
        assert_ne!(a.port(), 0);
    }

    /// The whole point of #313, pinned as a **difference** between the two
    /// helpers rather than as a property of one.
    ///
    /// `bound_listener` still holds the port when the caller gets it, so a
    /// competing bind fails; `free_port`/`ephemeral_addr` do not, so the same
    /// bind succeeds. The second half is the defect, and asserting it here is
    /// what makes the first half mean something: a `bound_listener` that had
    /// quietly reverted to the probe-drop shape would make BOTH binds succeed,
    /// and only a test that knows what the broken shape does can tell them
    /// apart.
    #[test]
    fn a_reserved_port_is_bound_and_a_free_port_is_not() {
        let reserved = bound_listener();
        let err = TcpListener::bind(reserved.addr())
            .expect_err("the reserved port must still be held by the reservation");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::AddrInUse,
            "expected the reserved port to be in use, got {err}"
        );

        // The window, demonstrated: a free_port address is claimable by whoever
        // asks first. This is why free_port must not be used for a port that
        // will be served.
        let unheld = ephemeral_addr();
        let squatter =
            TcpListener::bind(unheld).expect("a free_port address is unbound, that IS the window");
        drop(squatter);
    }

    /// `free_port` cannot hand back a port a reservation is already holding:
    /// both routes share one issued set.
    #[test]
    fn reserved_ports_are_excluded_from_free_port() {
        let reserved: Vec<_> = (0..16).map(|_| bound_listener()).collect();
        let held: Set<u16> = reserved.iter().map(BoundListener::port).collect();
        for _ in 0..200 {
            let p = free_port();
            assert!(!held.contains(&p), "free_port returned reserved port {p}");
        }
    }

    /// The reservation survives being split from its address.
    #[test]
    fn into_parts_keeps_the_listener_bound() {
        let (listener, addr) = bound_listener().into_parts();
        assert_eq!(listener.local_addr().expect("addr"), addr);
        assert!(TcpListener::bind(addr).is_err());
    }

    /// End to end: a server started on a reservation serves on exactly the
    /// reserved address, and `config.addr` reports that address rather than
    /// whatever placeholder the config was built with.
    #[tokio::test]
    async fn a_server_on_a_reservation_serves_the_reserved_address() {
        async fn ok200(_req: crate::message::SbiRequest) -> crate::message::SbiResponse {
            crate::server::send_error(200, "OK", "OK", None)
        }

        let (server, addr) = sbi_server_on_free_port(ok200).await;
        assert_eq!(server.config().addr, addr, "config must report the socket");
        assert!(server.is_running().await);

        // A real connection, so this is not a claim about configuration only.
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("the started server accepts on the reserved address");
        drop(stream);

        server.stop().await.expect("stop");
    }

    /// The happy path: a probe that eventually yields ends the wait with the
    /// value, without spending the budget.
    #[tokio::test(start_paused = true)]
    async fn poll_until_returns_the_first_value_a_probe_yields() {
        let calls = AtomicUsize::new(0);
        let got = poll_until(Duration::from_secs(20), Duration::from_millis(20), || {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move { (n >= 3).then_some(n) }
        })
        .await;
        assert_eq!(
            got,
            Some(3),
            "the third probe yields, so the wait ends there"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3, "and it stops probing");
    }

    /// The budget is the bound, and it is honoured rather than approximated: a
    /// probe that never yields must return `None` at the budget, not before and
    /// not after.
    #[tokio::test(start_paused = true)]
    async fn poll_until_gives_up_at_the_budget() {
        let start = tokio::time::Instant::now();
        let got = poll_until(
            Duration::from_secs(2),
            Duration::from_millis(20),
            || async { None::<()> },
        )
        .await;
        assert_eq!(got, None, "a probe that never yields must give up");
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(2),
            "the budget is the bound; a 20 ms tick must not overshoot it"
        );
    }

    /// A tick longer than the remaining budget must be clamped, not slept in
    /// full. This is the regression guard for the defect the whole helper exists
    /// to remove -- a wait whose real bound is its own tick arithmetic rather than
    /// the budget it was given.
    #[tokio::test(start_paused = true)]
    async fn a_tick_longer_than_the_budget_does_not_extend_it() {
        let start = tokio::time::Instant::now();
        let got = poll_until(
            Duration::from_millis(50),
            Duration::from_secs(30),
            || async { None::<()> },
        )
        .await;
        assert_eq!(got, None);
        assert_eq!(
            start.elapsed(),
            Duration::from_millis(50),
            "a 30 s tick inside a 50 ms budget must be clamped to the budget"
        );
    }

    /// The property the fixed-count shape lacked (#370): two successive waits
    /// DIVIDE one budget instead of each taking the whole of its own, so the
    /// worst case is the budget and not a multiple of it.
    #[tokio::test(start_paused = true)]
    async fn two_waits_on_one_deadline_share_the_budget() {
        let start = tokio::time::Instant::now();
        let deadline = Deadline::after(Duration::from_secs(4));

        let first = poll_until(deadline.remaining(), Duration::from_millis(20), || async {
            None::<()>
        })
        .await;
        assert_eq!(first, None);
        assert_eq!(
            deadline.remaining(),
            Duration::ZERO,
            "the first wait spent it"
        );

        // The second wait still probes once -- a deadline that has just expired
        // decides on the state of the world, not on the clock.
        let second = poll_until(deadline.remaining(), Duration::from_millis(20), || async {
            Some(7)
        })
        .await;
        assert_eq!(second, Some(7));
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(4),
            "two waits on one deadline total the budget, not twice it"
        );
    }

    /// A placeholder address in the config is replaced by the listener's real
    /// one; the config never wins over the socket.
    #[test]
    fn on_listener_overwrites_a_placeholder_config_address() {
        let (listener, addr) = bound_listener().into_parts();
        let placeholder = SocketAddr::from(([127, 0, 0, 1], 0));
        let server = SbiServer::on_listener(SbiServerConfig::new(placeholder), listener);
        assert_eq!(server.config().addr, addr);
    }

    /// A [`DownPort`] refuses while held, then serves on the same address once it
    /// listens.
    #[tokio::test]
    async fn a_down_port_refuses_until_it_listens() {
        let down = down_port();
        let addr = down.addr();
        assert_ne!(addr.port(), 0);
        let refused = tokio::net::TcpStream::connect(addr).await;
        assert_eq!(
            refused.map(|_| ()).map_err(|e| e.kind()),
            Err(std::io::ErrorKind::ConnectionRefused),
            "a held, non-listening port must refuse"
        );
        // Without SO_REUSEADDR, which `std::net::TcpListener::bind` sets on Unix
        // (and macOS then lets it share a port held only by a connection).
        let plain = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
            .expect("a TCP socket");
        assert!(
            plain.bind(&addr.into()).is_err(),
            "the port is held: a plain bind of it fails (#1050)"
        );
        let listener = down.listen();
        assert_eq!(listener.local_addr().expect("addr"), addr);
        listener.set_nonblocking(true).expect("nonblocking");
        let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
        let (accepted, connected) =
            tokio::join!(listener.accept(), tokio::net::TcpStream::connect(addr));
        accepted.expect("accepted");
        connected.expect("connected once it listens");
    }
}
