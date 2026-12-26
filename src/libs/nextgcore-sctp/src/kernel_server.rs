//! Async kernel-SCTP NGAP server (production remediation T0.2b).
//!
//! This is the server-side counterpart to [`crate::kernel::KernelSctpSocket`]:
//! a native (Linux kernel) SCTP listener that an **independent RAN**
//! (e.g. UERANSIM) can connect to over standard SCTP — the path the userspace
//! `sctp-proto` backend cannot serve, because that backend speaks SCTP-over-UDP
//! and only interoperates with the matched nextgsim gNB.
//!
//! It deliberately mirrors the public surface of the userspace
//! [`crate::server::SctpServer`] (`bind` / `local_addr` / `set_event_sender` /
//! `recv` / `send`) and emits the same [`ServerEvent`]s, so the AMF NGAP path
//! can dispatch over either backend behind one enum.
//!
//! ## Model
//! One-to-one SOCK_STREAM + `accept`: each gNB association is its own accepted
//! socket. The listener and every accepted socket are set non-blocking and
//! driven by tokio's [`AsyncFd`] readiness; an accept loop spawns one read loop
//! per association, with the messages its peer does not take yet (`outbound`, #2675).
//! Inbound data is delivered as [`ServerEvent::DataReceived`];
//! SCTP shutdown / comm-lost notifications and EOF become
//! [`ServerEvent::AssociationClosed`].
//!
//! ## DTLS
//! With [`KernelSctpServer::bind_with_dtls`] an association is reported only when its DTLS
//! handshake has ended ([`crate::kernel_dtls`], #2688). Nothing that comes before reaches the
//! owner of the server.
//!
//! ## Runtime status
//! Compiles under `--features kernel` (type-checked on any host) and **links +
//! runs only on Linux with `libsctp`**. It is wired but **not yet
//! runtime-validated** end-to-end against a real RAN — that is the job of the
//! strict-peer exit gate (T6.3), which runs in Linux Docker. Until then this is
//! reviewed, gated scaffolding, not a proven interop path.
//!
//! Gated on both `kernel` and `sctp-proto` because it reuses the server event
//! types defined alongside the userspace server.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

use crate::dtls::{self, HandshakeLimit, HandshakePermit, Session, NGAP_DTLS_PPID};
use crate::kernel::KernelSctpSocket;
use crate::kernel_dtls::{send_error, Got, Link, Shared};
use crate::kernel_io::{FdRef, Read, Reader, Socket};
use crate::outbound::{Outbound, Wire};
use crate::server::{RecvOutcome, Refusals, SctpServerConfig, ServerError, ServerEvent};
use crate::{ReceivedMessage, SctpError, NEXTGCORE_MAX_SDU_LEN};

type Result<T> = std::result::Result<T, ServerError>;

/// Name the application protocol a server carries, for its log lines, from the
/// PPID it is configured with (TS 38.412 §7: NGAP 60; TS 36.412 §7: S1AP 18).
fn protocol_name(ppid: u32) -> &'static str {
    match ppid {
        crate::NGAP_PPID => "NGAP",
        crate::NEXTGCORE_SCTP_S1AP_PPID => "S1AP",
        crate::NEXTGCORE_SCTP_SBCAP_PPID => "SBc-AP",
        _ => "SCTP",
    }
}

/// An association, shared between its task and the `send` path.
#[derive(Clone)]
struct Assoc {
    socket: Arc<Socket>,
    outbound: Arc<Outbound>,
    ppid: u32,
    /// `None`: without DTLS.
    dtls: Option<Shared>,
    _place: Arc<Place>,
}

/// One accepted association, reported or not, in the number that [`Admission`] looks at. It
/// counts for as long as somebody holds the association.
struct Place(Arc<AtomicUsize>);

impl Place {
    fn take(live: &Arc<AtomicUsize>) -> Self {
        live.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(live))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Assoc {
    /// Sends `data` as one message, or lets it wait.
    fn send_message(&self, stream_id: u16, data: &[u8]) -> io::Result<()> {
        let Some(dtls) = &self.dtls else {
            return self.outbound.send(self, stream_id, data);
        };
        let record = dtls.lock().send(Instant::now(), data).map_err(send_error)?;
        self.outbound.send(self, stream_id, &record)
    }
}

impl Wire for Assoc {
    fn send_now(&self, stream_id: u16, data: &[u8]) -> io::Result<()> {
        self.socket.send_now(stream_id, self.ppid, data)
    }

    async fn send(&self, stream_id: u16, data: &[u8]) -> io::Result<()> {
        self.socket.send(stream_id, self.ppid, data).await
    }
}

/// DTLS for the associations of a server (TS 33.501 §9.2).
#[derive(Clone)]
pub struct ServerDtls {
    pub config: dtls::ServerConfig,
    /// How many peers may be on their way to an association at the same time. Each one that can
    /// use DTLS counts from the start until its handshake has ended, or until its first message
    /// shows that it does not use DTLS.
    pub limit: Arc<HandshakeLimit>,
    /// Whether every association has to use DTLS. If not, the peer chooses with its first
    /// message, and whoever is on the path can make it look like a peer without DTLS.
    pub required: bool,
}

/// What became of the associations of a server with DTLS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DtlsCounts {
    /// Handshakes that ended well.
    pub opened: u64,
    /// Associations without DTLS, where that is allowed.
    pub unprotected: u64,
    /// Associations refused because of [`ServerDtls::limit`].
    pub refused: u64,
    /// Associations that ended before their handshake did.
    pub failed: u64,
}

/// [`DtlsCounts`], and when a line about the unwanted ones was logged. Whoever reaches the port
/// can cause those, so there is one line per [`LOG_INTERVAL`] at most.
#[derive(Default)]
struct DtlsLog {
    counts: DtlsCounts,
    refused_at: Option<Instant>,
    failed_at: Option<Instant>,
}

const LOG_INTERVAL: Duration = Duration::from_secs(10);

impl DtlsLog {
    /// Whether a line is due at `now`, and if so notes it.
    fn is_due(last: &mut Option<Instant>, now: Instant) -> bool {
        let due = last.is_none_or(|last| now.duration_since(last) >= LOG_INTERVAL);
        if due {
            *last = Some(now);
        }
        due
    }

    fn refused(&mut self, peer: SocketAddr, now: Instant) {
        self.counts.refused += 1;
        if Self::is_due(&mut self.refused_at, now) {
            log::warn!(
                "Kernel-SCTP: too many DTLS handshakes at the same time, {peer} refused \
                 ({} so far)",
                self.counts.refused
            );
        }
    }

    fn failed(&mut self, peer: SocketAddr, why: &str, now: Instant) {
        self.counts.failed += 1;
        if Self::is_due(&mut self.failed_at, now) {
            log::warn!(
                "Kernel-SCTP: no DTLS with {peer}: {why} ({} so far)",
                self.counts.failed
            );
        }
    }
}

/// Where the tasks put their events, and what ends the wait of the server's owner when they
/// do (#2676).
#[derive(Clone)]
struct Events {
    tx: mpsc::UnboundedSender<ServerEvent>,
    queued: Arc<Notify>,
}

impl Events {
    fn send(&self, event: ServerEvent) {
        let _ = self.tx.send(event);
        self.queued.notify_one();
    }
}

/// Why [`Admission`] refused an association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The peer is not in `allowed_peers`.
    Peer,
    /// `max_associations` are up.
    Limit,
}

/// Which associations the server accepts (#1071: SBc-AP takes only its configured
/// CBCs). A refused association is aborted at once (SCTP ABORT, `SO_LINGER` 0) and
/// never reported as a [`ServerEvent::NewAssociation`]; `on_refused` hears of it.
#[derive(Clone)]
pub struct Admission {
    /// The remote addresses allowed; an IPv4-mapped IPv6 peer is its IPv4 address.
    pub allowed_peers: Vec<std::net::IpAddr>,
    /// The most simultaneous associations. Those in the handshake of DTLS or in their last
    /// steps count too.
    pub max_associations: usize,
    /// Told of each refusal (counters, a rate-limited log).
    pub on_refused: Arc<dyn Fn(SocketAddr, Refusal) + Send + Sync>,
}

impl std::fmt::Debug for Admission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admission")
            .field("allowed_peers", &self.allowed_peers)
            .field("max_associations", &self.max_associations)
            .finish_non_exhaustive()
    }
}

impl Admission {
    /// The decision for `peer` with `live` associations up.
    pub fn check(&self, peer: std::net::IpAddr, live: usize) -> Option<Refusal> {
        let peer = match peer {
            std::net::IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(std::net::IpAddr::V4)
                .unwrap_or(std::net::IpAddr::V6(v6)),
            v4 => v4,
        };
        if !self.allowed_peers.contains(&peer) {
            Some(Refusal::Peer)
        } else if live >= self.max_associations {
            Some(Refusal::Limit)
        } else {
            None
        }
    }
}

/// Native kernel-SCTP server, used for NGAP (amfd) and S1AP (mmed S1-MME);
/// the protocol is selected by [`SctpServerConfig::ppid`].
pub struct KernelSctpServer {
    listener: Arc<KernelSctpSocket>,
    local_addr: SocketAddr,
    config: SctpServerConfig,
    associations: Arc<Mutex<HashMap<u64, Assoc>>>,
    next_id: Arc<AtomicU64>,
    accept_task: Option<JoinHandle<()>>,
    running: bool,
    admission: Option<Arc<Admission>>,
    queued: Arc<Notify>,
    not_reading: Arc<AtomicU64>,
    over_limit: Arc<AtomicU64>,
    dtls: Option<ServerDtls>,
    dtls_log: Arc<Mutex<DtlsLog>>,
}

impl KernelSctpServer {
    /// Bind a non-blocking listening SCTP socket on `addr`.
    pub async fn bind(addr: SocketAddr, config: SctpServerConfig) -> Result<Self> {
        Self::bind_with_dtls(addr, config, None).await
    }

    /// The same with DTLS. Fails if the kernel has no SCTP-AUTH.
    pub async fn bind_with_dtls(
        addr: SocketAddr,
        config: SctpServerConfig,
        dtls: Option<ServerDtls>,
    ) -> Result<Self> {
        let listener = match dtls {
            Some(_) => KernelSctpSocket::server_with_auth(addr),
            None => KernelSctpSocket::server(addr),
        };
        let listener = listener.map_err(sctp_to_server_err)?;
        listener.set_nonblocking(true).map_err(sctp_to_server_err)?;
        let local_addr = listener.local_addr();

        log::info!(
            "Kernel-SCTP {} server listening on {local_addr} (native one-to-one SCTP, PPID {}, \
             DTLS {})",
            protocol_name(config.ppid),
            config.ppid,
            match &dtls {
                None => "off",
                Some(dtls) if dtls.required => "required",
                Some(_) => "allowed",
            }
        );

        Ok(Self {
            listener: Arc::new(listener),
            local_addr,
            config,
            associations: Arc::new(Mutex::new(HashMap::new())),
            next_id: Arc::new(AtomicU64::new(1)),
            accept_task: None,
            running: true,
            admission: None,
            queued: Arc::default(),
            not_reading: Arc::default(),
            over_limit: Arc::default(),
            dtls,
            dtls_log: Arc::default(),
        })
    }

    /// Local bound address (after any ephemeral-port resolution).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Number of live associations that were reported.
    pub fn num_associations(&self) -> usize {
        self.associations.lock().unwrap().len()
    }

    /// What was turned away so far. The kernel itself limits INITs and what it receives.
    pub fn refusals(&self) -> Refusals {
        Refusals {
            handshakes: self.over_limit.load(Ordering::Relaxed),
            not_reading: self.not_reading.load(Ordering::Relaxed),
            ..Default::default()
        }
    }

    /// What became of the associations under DTLS.
    pub fn dtls_counts(&self) -> DtlsCounts {
        self.dtls_log.lock().unwrap().counts
    }

    /// The DNS names in the certificate of the peer; `None` for an association without DTLS and
    /// for an unknown one.
    pub fn peer_names(&self, association_id: u64) -> Option<Vec<String>> {
        let dtls = self
            .associations
            .lock()
            .unwrap()
            .get(&association_id)?
            .dtls
            .clone()?;
        let names = dtls.lock().peer_names();
        names
    }

    /// Accept only what `admission` allows (#1071). Call before
    /// [`Self::set_event_sender`], which starts accepting.
    pub fn set_admission(&mut self, admission: Admission) {
        self.admission = Some(Arc::new(admission));
    }

    /// Install the event sink and start accepting. Associations and their data
    /// are delivered asynchronously through `tx`; the AMF NGAP path drains that
    /// channel on each poll iteration (see [`Self::recv`]).
    pub fn set_event_sender(&mut self, tx: mpsc::UnboundedSender<ServerEvent>) {
        let listener = Arc::clone(&self.listener);
        let associations = Arc::clone(&self.associations);
        let next_id = Arc::clone(&self.next_id);
        let serving = Serving {
            events: Events {
                tx,
                queued: Arc::clone(&self.queued),
            },
            associations,
            not_reading: Arc::clone(&self.not_reading),
            recv_cap: (self.config.max_message_size as usize).max(NEXTGCORE_MAX_SDU_LEN),
            ppid: self.config.ppid,
            dtls: self.dtls.clone(),
            dtls_log: Arc::clone(&self.dtls_log),
            live: Arc::default(),
            max_associations: self.config.max_associations as usize,
            over_limit: Arc::clone(&self.over_limit),
        };
        let admission = self.admission.clone();

        let handle = tokio::spawn(accept_loop(listener, next_id, serving, admission));
        self.accept_task = Some(handle);
    }

    /// Mirror of [`crate::server::SctpServer::recv`]: whether an event was queued within
    /// `recv_timeout`.
    pub async fn recv(&mut self, recv_timeout: Duration) -> Result<bool> {
        let outcome = self.recv_or_wake(recv_timeout, std::future::pending());
        Ok(outcome.await? == RecvOutcome::Data)
    }

    /// Mirror of [`crate::server::SctpServer::recv_or_wake`] (#981).
    ///
    /// The tasks put their events straight into the channel of [`Self::set_event_sender`].
    /// This waits for one of them (#2676), at most for `recv_timeout`; it ends early when
    /// `wake` completes. Nothing is read here, so nothing can be lost.
    pub async fn recv_or_wake(
        &mut self,
        recv_timeout: Duration,
        wake: impl std::future::Future<Output = ()>,
    ) -> Result<RecvOutcome> {
        tokio::select! {
            biased;
            () = self.queued.notified() => Ok(RecvOutcome::Data),
            () = wake => Ok(RecvOutcome::Woken),
            () = tokio::time::sleep(recv_timeout) => Ok(RecvOutcome::Timeout),
        }
    }

    /// Number the next associations from `first`. For tests that share process-wide state
    /// keyed on the association id.
    #[doc(hidden)]
    pub fn number_associations_from(&mut self, first: u64) {
        self.next_id.store(first, Ordering::Relaxed);
    }

    /// Send `data` to `association_id` on `stream_id` with the configured PPID
    /// ([`SctpServerConfig::ppid`]; NGAP 60 by default, S1AP 18 for S1-MME).
    ///
    /// Does not wait for the peer (#2675). What its socket has no room for waits, and a peer
    /// that lets too much wait, or takes nothing for too long, has its association aborted.
    pub async fn send(&mut self, association_id: u64, stream_id: u16, data: &[u8]) -> Result<()> {
        let assoc = self
            .associations
            .lock()
            .unwrap()
            .get(&association_id)
            .cloned();
        let assoc = assoc.ok_or(ServerError::AssociationNotFound(association_id))?;
        assoc.send_message(stream_id, data).map_err(|e| {
            if e.kind() == io::ErrorKind::InvalidInput {
                log::error!("Kernel-SCTP: association {association_id}: message not sent: {e}");
            }
            ServerError::SendError(e.to_string())
        })
    }

    /// The negotiated number of outbound streams of `association_id`; `None` for an
    /// unknown association or when the kernel cannot report it (#813).
    pub fn outbound_streams(&self, association_id: u64) -> Option<u16> {
        let assoc = self
            .associations
            .lock()
            .unwrap()
            .get(&association_id)?
            .clone();
        match assoc.socket.sock.negotiated_streams() {
            Ok((_, outbound)) => Some(outbound),
            Err(e) => {
                log::warn!(
                    "Kernel-SCTP: association {association_id}: SCTP_STATUS unavailable ({e})"
                );
                None
            }
        }
    }

    /// Close one association (graceful SCTP SHUTDOWN). Its read loop reports it
    /// closed once the shutdown completes; an unknown id is a no-op.
    pub fn close_association(&mut self, association_id: u64) -> Result<()> {
        let assoc = self
            .associations
            .lock()
            .unwrap()
            .get(&association_id)
            .cloned();
        if let Some(assoc) = assoc {
            match &assoc.dtls {
                // Its task sends the close_notify first.
                Some(dtls) => dtls.close(),
                None => assoc.socket.sock.shutdown().map_err(sctp_to_server_err)?,
            }
            log::info!("Kernel-SCTP: association {association_id} shut down");
        }
        Ok(())
    }

    /// Stop accepting and drop all associations.
    pub fn stop(&mut self) {
        self.running = false;
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
        self.associations.lock().unwrap().clear();
    }

    /// Whether the server is still running.
    pub fn is_running(&self) -> bool {
        self.running
    }
}

impl Drop for KernelSctpServer {
    fn drop(&mut self) {
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
    }
}

/// What the tasks of the associations share.
#[derive(Clone)]
struct Serving {
    events: Events,
    associations: Arc<Mutex<HashMap<u64, Assoc>>>,
    not_reading: Arc<AtomicU64>,
    recv_cap: usize,
    ppid: u32,
    dtls: Option<ServerDtls>,
    dtls_log: Arc<Mutex<DtlsLog>>,
    /// See [`Place`].
    live: Arc<AtomicUsize>,
    max_associations: usize,
    over_limit: Arc<AtomicU64>,
}

impl Serving {
    /// Registers an association and reports it.
    fn announce(&self, id: u64, assoc: Assoc, remote: SocketAddr) {
        self.associations.lock().unwrap().insert(id, assoc);
        self.events.send(ServerEvent::NewAssociation {
            association_id: id,
            remote_addr: remote,
        });
    }

    fn deliver(&self, id: u64, stream_id: u16, ppid: u32, data: Bytes) {
        self.events.send(ServerEvent::DataReceived {
            association_id: id,
            message: ReceivedMessage {
                stream_id,
                data,
                ppid,
            },
        });
    }

    fn reader(&self) -> Reader {
        Reader::new(self.recv_cap, reassembly_limit(self.recv_cap))
    }

    /// The permit for a handshake with `remote`. Without one the association is to be aborted.
    fn permit(&self, dtls: &ServerDtls, remote: SocketAddr) -> Option<HandshakePermit> {
        let permit = dtls.limit.begin(remote.ip());
        if permit.is_none() {
            let mut log = self.dtls_log.lock().unwrap();
            log.refused(remote, Instant::now());
        }
        permit
    }

    /// Whether there is a place for an association with `remote`. If not, it is to be aborted.
    fn has_place(&self, remote: SocketAddr) -> bool {
        if self.live.load(Ordering::Relaxed) < self.max_associations {
            return true;
        }
        let refused = self.over_limit.fetch_add(1, Ordering::Relaxed) + 1;
        // Logged at 1, 2, 4, 8, ... refusals.
        if refused.is_power_of_two() {
            log::warn!(
                "Kernel-SCTP: association limit ({}) reached: {refused} refused so far, the \
                 latest from {remote}",
                self.max_associations
            );
        }
        false
    }

    fn dtls_failed(&self, remote: SocketAddr, why: &str) {
        let mut log = self.dtls_log.lock().unwrap();
        log.failed(remote, why, Instant::now());
    }
}

/// Makes closing `sock` an ABORT.
fn abort_on_close(sock: &KernelSctpSocket) {
    if let Err(e) = sock.set_abort_on_close() {
        log::warn!("Kernel-SCTP: SO_LINGER: {e}");
    }
}

/// Accept loop: register the listener with the reactor and, on each readiness,
/// drain pending associations, spawning a read loop per accepted socket.
async fn accept_loop(
    listener: Arc<KernelSctpSocket>,
    next_id: Arc<AtomicU64>,
    serving: Serving,
    admission: Option<Arc<Admission>>,
) {
    let afd = match AsyncFd::new(FdRef(listener.as_raw_fd())) {
        Ok(afd) => afd,
        Err(e) => {
            log::error!("Kernel-SCTP accept loop: failed to register listener fd: {e}");
            return;
        }
    };

    loop {
        let mut ready = match afd.readable().await {
            Ok(g) => g,
            Err(e) => {
                log::error!("Kernel-SCTP accept loop readiness error: {e}");
                return;
            }
        };

        let accepted = ready.try_io(|_| match listener.accept() {
            Ok(pair) => Ok(pair),
            Err(SctpError::ReceiveFailed(e)) => Err(e),
            Err(other) => Err(io::Error::other(other.to_string())),
        });

        match accepted {
            Ok(Ok((sock, remote))) => {
                if let Some(adm) = admission.as_deref() {
                    let live = serving.live.load(Ordering::Relaxed);
                    if let Some(refusal) = adm.check(remote.ip(), live) {
                        // Closed with SO_LINGER 0 right here: an SCTP ABORT, and the
                        // association never reaches the application.
                        abort_on_close(&sock);
                        drop(sock);
                        (adm.on_refused)(remote, refusal);
                        continue;
                    }
                }
                if !serving.has_place(remote) {
                    abort_on_close(&sock);
                    continue;
                }
                start(&next_id, sock, remote, &serving);
            }
            Ok(Err(e)) => {
                log::warn!("Kernel-SCTP accept error: {e}");
            }
            Err(_would_block) => { /* readiness cleared by try_io; await again */ }
        }
    }
}

/// Start the task of an accepted association, or abort it.
fn start(next_id: &AtomicU64, sock: KernelSctpSocket, remote: SocketAddr, serving: &Serving) {
    // What DTLS needs is known before the task: a flood is to cost little.
    let mut permit = None;
    if let Some(dtls) = &serving.dtls {
        let may_use_dtls = match sock.peer_wants_data_authenticated() {
            Ok(wants) => wants,
            // The peer has left already. That says nothing about SCTP-AUTH.
            Err(e) => {
                serving.dtls_failed(remote, &e.to_string());
                abort_on_close(&sock);
                return;
            }
        };
        if may_use_dtls {
            permit = serving.permit(dtls, remote);
        } else if dtls.required {
            serving.dtls_failed(remote, "the peer has no SCTP-AUTH for DATA chunks");
        }
        if permit.is_none() && (may_use_dtls || dtls.required) {
            abort_on_close(&sock);
            return;
        }
    }
    let socket = match Socket::new(sock) {
        Ok(socket) => socket,
        Err(e) => {
            log::error!("Kernel-SCTP: failed to register an accepted socket: {e}");
            return;
        }
    };
    let assoc = Assoc {
        socket: Arc::new(socket),
        outbound: Arc::default(),
        ppid: serving.ppid,
        dtls: None,
        _place: Arc::new(Place::take(&serving.live)),
    };
    let id = next_id.fetch_add(1, Ordering::Relaxed);
    let serving = serving.clone();
    match (serving.dtls.clone(), permit) {
        (Some(dtls), Some(permit)) => {
            tokio::spawn(serve_maybe_dtls(id, assoc, remote, dtls, permit, serving));
        }
        (dtls, _) => {
            if dtls.is_some() {
                serving.dtls_log.lock().unwrap().counts.unprotected += 1;
            }
            serving.announce(id, assoc.clone(), remote);
            let reader = serving.reader();
            tokio::spawn(async move { serve(id, assoc, reader, None, serving).await });
        }
    }
}

/// Serve an association whose peer can use DTLS. Where that is not required, its first message
/// shows whether it does (PPID 66).
async fn serve_maybe_dtls(
    id: u64,
    assoc: Assoc,
    remote: SocketAddr,
    dtls: ServerDtls,
    permit: HandshakePermit,
    serving: Serving,
) {
    // The first message and the handshake have the time of one handshake together.
    let accepted = Instant::now();
    let mut reader = serving.reader();
    let mut first = None;
    if !dtls.required {
        let message = async {
            loop {
                let read = reader.next(&assoc.socket).await?;
                if matches!(read, Read::Message { .. }) {
                    return Ok::<_, String>(read);
                }
            }
        };
        // Who is silent for so long is served like a peer without DTLS.
        first = match tokio::time::timeout(dtls::HANDSHAKE_TIME, message).await {
            Ok(Ok(message)) => Some(message),
            Ok(Err(reason)) => return serving.dtls_failed(remote, &reason),
            Err(_) => None,
        };
        if !matches!(first, Some(Read::Message { ppid, .. }) if ppid == NGAP_DTLS_PPID) {
            serving.dtls_log.lock().unwrap().counts.unprotected += 1;
            drop(permit);
            serving.announce(id, assoc.clone(), remote);
            return serve(id, assoc, reader, first, serving).await;
        }
    }
    let session = Session::server(&dtls.config, permit, accepted);
    let socket = Arc::clone(&assoc.socket);
    let outbound = Arc::clone(&assoc.outbound);
    let link = Link::new(socket, Some(outbound), session, reader, first);
    let assoc = Assoc {
        ppid: NGAP_DTLS_PPID,
        dtls: Some(link.shared()),
        ..assoc
    };
    serve_dtls(id, assoc, remote, link, serving).await;
}

/// Do the handshake, then the same as [`serve`].
async fn serve_dtls(id: u64, assoc: Assoc, remote: SocketAddr, mut link: Link, serving: Serving) {
    let mut announced = false;
    let reading = async {
        loop {
            match link.next().await {
                Ok(Got::Open) => {
                    log::info!("Kernel-SCTP: association {id} with {remote} is under DTLS");
                    announced = true;
                    serving.dtls_log.lock().unwrap().counts.opened += 1;
                    serving.announce(id, assoc.clone(), remote);
                }
                Ok(Got::Data { stream_id, data }) => {
                    serving.deliver(id, stream_id, serving.ppid, data);
                }
                Err(why) => {
                    let reason = why.to_string();
                    if !announced {
                        serving.dtls_failed(remote, &reason);
                    }
                    link.finish(&why).await;
                    return reason;
                }
            }
        }
    };
    let reason = until_the_end(id, &assoc, reading, &serving).await;
    drop(link);
    if announced {
        ended(id, assoc, reason, &serving);
    }
}

/// Read from and send to one association until it ends, and report that. `first` was read before.
async fn serve(id: u64, assoc: Assoc, reader: Reader, first: Option<Read>, serving: Serving) {
    let reading = read_loop(id, &assoc.socket, reader, first, &serving);
    let reason = until_the_end(id, &assoc, reading, &serving).await;
    ended(id, assoc, reason, &serving);
}

/// Send what waits while `reading` runs, and say why the association is over.
async fn until_the_end(
    id: u64,
    assoc: &Assoc,
    reading: impl std::future::Future<Output = String>,
    serving: &Serving,
) -> String {
    tokio::select! {
        reason = reading => reason,
        reason = assoc.outbound.run(assoc) => {
            serving.not_reading.fetch_add(1, Ordering::Relaxed);
            log::warn!("Kernel-SCTP: association {id} is aborted: {reason}");
            // A SHUTDOWN waits until the peer has taken everything (RFC 9260 §9.2).
            abort_on_close(&assoc.socket.sock);
            reason
        }
    }
}

fn ended(id: u64, assoc: Assoc, reason: String, serving: &Serving) {
    serving.associations.lock().unwrap().remove(&id);
    // The last one here: the socket closes.
    drop(assoc);
    serving.events.send(ServerEvent::AssociationClosed {
        association_id: id,
        reason,
    });
}

/// Per-association read loop: deliver data until a close notification, EOF or an error, and
/// say which.
async fn read_loop(
    id: u64,
    socket: &Socket,
    mut reader: Reader,
    mut first: Option<Read>,
    serving: &Serving,
) -> String {
    loop {
        let read = match first.take() {
            Some(read) => Ok(read),
            None => reader.next(socket).await,
        };
        match read {
            Ok(Read::Message {
                stream_id,
                ppid,
                data,
            }) => {
                // An inbound PPID of 0 means the peer did not stamp one; fall
                // back to the association's configured application protocol.
                let ppid = if ppid == 0 { serving.ppid } else { ppid };
                serving.deliver(id, stream_id, ppid, Bytes::from(data));
            }
            Ok(Read::Restarted) => {
                log::warn!("Kernel-SCTP: association {id} restarted by its peer");
                serving
                    .events
                    .send(ServerEvent::AssociationRestarted { association_id: id });
            }
            Ok(Read::Dry) => {}
            Err(reason) => return reason,
        }
    }
}

/// The largest message the read loop will reassemble from partial deliveries: 16
/// receive buffers, and never less than 1 MiB -- comfortably above any NGAP or
/// S1AP PDU, while still a hard stop for a peer that never sends MSG_EOR.
fn reassembly_limit(recv_cap: usize) -> usize {
    recv_cap.saturating_mul(16).max(1 << 20)
}

/// Map a primitive [`SctpError`] to a server-layer error for setup paths.
fn sctp_to_server_err(e: SctpError) -> ServerError {
    ServerError::Io(io::Error::other(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whoever reaches the port can make these, so each kind has one line in ten seconds.
    #[test]
    fn refusals_do_not_flood_the_log() {
        let peer = "192.0.2.1:9".parse().unwrap();
        let start = Instant::now();
        let after = |s| start + Duration::from_secs(s);
        let mut log = DtlsLog::default();
        log.refused(peer, start);
        log.refused(peer, after(9));
        assert_eq!(log.refused_at, Some(start));
        log.failed(peer, "why", after(9));
        assert_eq!(log.failed_at, Some(after(9)));
        log.refused(peer, after(10));
        assert_eq!(log.refused_at, Some(after(10)));
        let expected = DtlsCounts {
            refused: 3,
            failed: 1,
            ..DtlsCounts::default()
        };
        assert_eq!(log.counts, expected);
    }

    /// #1088 review: closing one association shuts it down at the SCTP level: the
    /// SHUTDOWN completes, and the read loop reports the association closed and
    /// forgets it.
    #[tokio::test]
    async fn closing_an_association_shuts_it_down() {
        let mut server = KernelSctpServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            crate::server::SctpServerConfig::default(),
        )
        .await
        .expect("bind");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        server.set_event_sender(tx);
        let client = KernelSctpSocket::client(server.local_addr(), None).expect("client");
        let id = match tokio::time::timeout(Duration::from_secs(3), rx.recv()).await {
            Ok(Some(ServerEvent::NewAssociation { association_id, .. })) => association_id,
            other => panic!("expected NewAssociation, got {other:?}"),
        };
        server.close_association(id).expect("close");
        let closed = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match rx.recv().await {
                    Some(ServerEvent::AssociationClosed { association_id, .. }) => {
                        break association_id
                    }
                    Some(_) => continue,
                    None => panic!("event channel closed"),
                }
            }
        })
        .await
        .expect("the association is reported closed");
        assert_eq!(closed, id);
        assert_eq!(server.num_associations(), 0);
        drop(client);
    }
}
