//! MME GTP Path Management
//!
//! Port of src/mme/mme-gtp-path.c - GTP path/send functions for S11 interface

use crate::context::MmeContext;
use crate::s11_build::{
    self, GtpCause, GtpCreateAction, GtpDeleteAction, GtpModifyAction, GtpReleaseAction,
};
use bytes::Bytes;
use nextgcore_gtp::v2::xact::{Gtp2XactConfig, Gtp2XactMgr};
use nextgcore_gtp::v2::{Gtp2IeType, Gtp2Message, Gtp2MessageType, Gtp2RecoveryIe};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Echo interval when nothing overrides it (TS 23.007 §20: 60 s is the value the
/// spec suggests for GTP-C path management).
const DEFAULT_ECHO_INTERVAL_SECS: u64 = 60;

/// GTP-C path state per peer (TS 23.007 §20).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GtpPeerState {
    /// Nothing heard from or sent to the peer yet.
    #[default]
    Idle,
    /// The peer has answered.
    Active,
    /// N3 retransmissions exhausted: the peer is unreachable.
    Failed,
}

struct GtpcInner {
    socket: UdpSocket,
    local_addr: SocketAddr,
    restart_counter: u8,
    xact: Mutex<Gtp2XactMgr>,
    /// Last Recovery (restart counter) seen per peer IP (TS 23.007 §18).
    peer_restart: Mutex<HashMap<IpAddr, u8>>,
    /// A Recovery value behind the stored one, being verified by an Echo Request
    /// (#798 review), per peer IP.
    stale_probe: Mutex<HashMap<IpAddr, StaleProbe>>,
    peer_state: Mutex<HashMap<SocketAddr, GtpPeerState>>,
    running: AtomicBool,
}

/// The MME's S11 GTPv2-C endpoint (#51).
///
/// Before this, `gtp_open` set a boolean and every `send_*` built a message into a
/// `_pkbuf` local that was dropped on the next line — twelve of them. So no Create
/// Session Request ever left the MME, nothing retransmitted, and nothing correlated
/// a response to a request. The EPS control plane was inoperable end to end.
///
/// Deliberately modelled on `sgwcd`'s `GtpcServer` rather than invented: the two are
/// the two ends of the same interface, and a second design would be two answers to
/// "how long may an S11 message take" and "when is a peer down". The shared
/// [`Gtp2XactMgr`] is what makes them agree — it was referenced only by sgwcd and
/// never instantiated by mmed, which is why the MME had no T3-RESPONSE/N3-REQUESTS
/// budget at all.
///
/// Synchronous (OS threads, blocking socket with a read timeout) for the same reason
/// sgwcd is: the NAS and S1AP paths that originate these messages are synchronous,
/// and putting an executor in front of them is a far larger change than this issue.
#[derive(Clone)]
pub struct GtpcServer {
    inner: Arc<GtpcInner>,
}

/// The process-wide S11 server, installed at startup.
///
/// A `OnceLock` and not a parameter, because the twelve senders are called from
/// synchronous NAS/S1AP code paths that thread no transport handle — the same shape
/// as `fd_path`'s S6a queue. `None` means the socket was never bound, and every send
/// then reports that rather than pretending to have transmitted.
static S11_SERVER: OnceLock<GtpcServer> = OnceLock::new();

/// Install the process-wide S11 server. Returns `false` if one is already installed.
pub fn install_server(server: GtpcServer) -> bool {
    S11_SERVER.set(server).is_ok()
}

/// The installed S11 server, or `None` when the socket was never bound.
pub fn server() -> Option<&'static GtpcServer> {
    S11_SERVER.get()
}

/// A test's own S11 server and stand-in Serving GW, used instead of [`S11_SERVER`]
/// and `sgwc_list` for requests sent on behalf of the GLOBAL context (#730).
///
/// The handover tests have to drive the real S1AP handler against `mme_self()`,
/// because the Modify Bearer Response is dispatched to that context from the S11
/// receive thread. `mme_self()`'s `sgwc_list` is fixed at first use and empty in a
/// test, and `S11_SERVER` is a `OnceLock` owned by one `nas_dispatch` test, so
/// neither can be pointed at a stand-in. A local context is never routed here, so a
/// test that expects "no S11 socket" from one is unaffected. Declared beside the
/// global it shadows; callers hold [`S11_TEST_LOCK`].
#[cfg(test)]
static S11_TEST_ROUTE: Mutex<Option<(&'static GtpcServer, SocketAddr)>> = Mutex::new(None);

/// Route the global context's S11 requests through `server` to `peer` until the
/// returned guard drops. The server is leaked (a test-lifetime `'static`) and
/// closed by the guard. Callers hold [`S11_TEST_LOCK`].
#[cfg(test)]
pub(crate) fn route_s11_for_test(server: GtpcServer, peer: SocketAddr) -> S11TestRoute {
    let server: &'static GtpcServer = Box::leak(Box::new(server));
    *S11_TEST_ROUTE.lock().unwrap_or_else(|e| e.into_inner()) = Some((server, peer));
    S11TestRoute { server }
}

/// Clears [`S11_TEST_ROUTE`] and closes its server on drop.
#[cfg(test)]
pub(crate) struct S11TestRoute {
    pub(crate) server: &'static GtpcServer,
}

#[cfg(test)]
impl Drop for S11TestRoute {
    fn drop(&mut self) {
        *S11_TEST_ROUTE.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.server.close();
    }
}

#[cfg(test)]
fn test_route(ctx: Option<&MmeContext>) -> Option<(&'static GtpcServer, SocketAddr)> {
    let route = *S11_TEST_ROUTE.lock().unwrap_or_else(|e| e.into_inner());
    // A context of a test's own has the route when it names its Serving GW.
    route.filter(|(_, peer)| {
        ctx.is_none_or(|ctx| {
            std::ptr::eq(ctx, crate::context::mme_self()) || ctx.sgwc_list.first() == Some(peer)
        })
    })
}

/// What a sent Create Session Request was for, so its response can continue the
/// procedure that started it (#329).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingCreate {
    /// The EMM/ESM procedure that triggered the request.
    pub create_action: GtpCreateAction,
    /// The eNB UE context the continuation has to answer on.
    pub enb_ue_id: u64,
    /// The session the response's PAA and bearer TEIDs belong to.
    pub sess_id: u64,
}

/// Pending Create Session Requests, keyed by S11 sequence number.
///
/// # Why this exists at all
///
/// `send_create_session_request` returns a `GtpXactData` carrying the create action
/// and the eNB UE id, and the caller was expected to hold it — but it had **no
/// caller**, so nothing did (#329). The response path
/// (`s11_handler::dispatch_triggered`) receives only the raw bytes, the message type,
/// the sequence number and the peer, so without this it cannot tell an attach's
/// Create Session Response from a TAU's, and would either answer every one with an
/// Attach Accept or none.
///
/// Keyed by SEQUENCE NUMBER because that is what the transaction layer already
/// correlates on (`GtpcInner::match_response`), so there is one notion of "which
/// request is this the answer to" rather than two that can disagree. Keyed by the
/// local TEID instead would collapse two concurrent requests for the same UE.
///
/// Entries are TAKEN, not read: a response consumes its record, so a retransmitted
/// or duplicated response cannot drive the continuation twice.
static PENDING_CREATES: OnceLock<Mutex<HashMap<u32, PendingCreate>>> = OnceLock::new();

fn pending_creates() -> &'static Mutex<HashMap<u32, PendingCreate>> {
    PENDING_CREATES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Record what a Create Session Request at `seq` was for.
fn record_pending_create(seq: u32, pending: PendingCreate) {
    if let Ok(mut map) = pending_creates().lock() {
        map.insert(seq, pending);
    }
}

/// Whether the Create Session Request of `sess_id` has no answer yet.
fn create_in_flight(sess_id: u64) -> bool {
    let map = pending_creates().lock();
    map.is_ok_and(|map| map.values().any(|pending| pending.sess_id == sess_id))
}

/// Whether the attach made `sess` for a subscribed APN and the UE has not asked for it: neither
/// the UE nor the Serving GW knows it (#3790).
pub(crate) fn is_unused(ctx: &MmeContext, sess: &crate::context::MmeSess) -> bool {
    let at_sgw = |id: &u64| {
        ctx.bearer_find_by_id(*id)
            .is_some_and(|b| b.sgw_s1u_teid != 0)
    };
    sess.session.is_some() && !sess.bearer_list.iter().any(at_sgw) && !create_in_flight(sess.id)
}

/// Take the record for the Create Session Request at `seq`, if this MME sent one.
///
/// `None` means either that the response is for a request this MME did not send, or
/// that its record was already consumed — both of which are reasons NOT to continue a
/// procedure, which is why the caller treats them the same way.
pub fn take_pending_create(seq: u32) -> Option<PendingCreate> {
    pending_creates().lock().ok()?.remove(&seq)
}

/// [`take_pending_create`] for the Create Session Request of a UE that came from 5GS (#3703);
/// the record of another procedure stays.
pub fn take_pending_move(seq: u32) -> Option<PendingCreate> {
    use GtpCreateAction::{HandoverFrom5gs, TrackingAreaUpdate};
    take_pending_for(seq, &[TrackingAreaUpdate, HandoverFrom5gs])
}

/// [`take_pending_create`] for a further PDN connection of an attached UE (#3778).
pub fn take_pending_further(seq: u32) -> Option<PendingCreate> {
    take_pending_for(seq, &[GtpCreateAction::UplinkNasTransport])
}

fn take_pending_for(seq: u32, actions: &[GtpCreateAction]) -> Option<PendingCreate> {
    let mut map = pending_creates().lock().ok()?;
    let found = map
        .get(&seq)
        .is_some_and(|p| actions.contains(&p.create_action));
    found.then(|| map.remove(&seq)).flatten()
}

/// Serialises every test that installs the process-wide S11 server, touches the MME
/// context's GTP-C configuration, or drives the S11 response path.
///
/// Declared beside the globals it guards rather than inside a `mod tests`, per #308,
/// and `pub(crate)` so `s11_handler`'s tests share THIS lock: the globals involved are
/// `S11_SERVER`, `PENDING_CREATES`, and `mme_self()`'s UE/session/bearer pools plus its
/// `gtpc_list` / `sgwc_list`, and they cannot be guarded separately. A second lock over
/// the same variables would be two disjoint agreements rather than one — #276 showed
/// that mistake HANGS the suite rather than merely flaking it, which is why this is
/// promoted here instead of re-declared in `s11_handler` (#329).
#[cfg(test)]
pub(crate) static S11_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take [`S11_TEST_LOCK`], recovering from a poisoned guard so one failing test does
/// not cascade into every sibling.
#[cfg(test)]
pub(crate) fn lock_s11() -> std::sync::MutexGuard<'static, ()> {
    S11_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Record a pending create without sending anything.
///
/// Test-only. The response path's behaviour turns entirely on whether a record exists
/// and what create action it names, and driving that through a real socket send would
/// make every response-side test also a transport test — so this seeds the one input
/// the response path reads. Callers hold [`S11_TEST_LOCK`].
#[cfg(test)]
pub(crate) fn record_pending_create_for_test(seq: u32, pending: PendingCreate) {
    record_pending_create(seq, pending);
}

/// Drop every pending record.
///
/// Declared here beside the map rather than in a `mod tests`: it is process-global, so
/// a test that mutates it races every sibling that reads it, and a second lock
/// declared elsewhere would be a second agreement rather than one. Callers hold
/// [`S11_TEST_LOCK`].
#[cfg(test)]
pub fn clear_pending_creates_for_test() {
    if let Ok(mut map) = pending_creates().lock() {
        map.clear();
    }
}

/// Send `msg` as an initial message to the configured Serving GW.
///
/// One place resolves the peer and reports the two ways a send can fail before it
/// reaches the wire — no socket, or no configured SGW-C — so the twelve senders do
/// not each grow their own version of that reporting.
fn send_to_sgwc(ctx: &MmeContext, msg: &Gtp2Message, data: u64) -> GtpPathResult<u32> {
    #[cfg(test)]
    if let Some((server, peer)) = test_route(Some(ctx)) {
        return server
            .send_request(peer, msg, data)
            .map_err(GtpPathError::SocketError);
    }
    let server = server().ok_or_else(|| {
        GtpPathError::SocketError(
            "no S11 socket bound: mme.gtpc.server is unset or the bind failed".to_string(),
        )
    })?;
    let peer = *ctx.sgwc_list.first().ok_or_else(|| {
        GtpPathError::InvalidState(
            "no Serving GW peer configured (mme.gtpc.client.sgwc)".to_string(),
        )
    })?;
    server
        .send_request(peer, msg, data)
        .map_err(GtpPathError::SocketError)
}

/// Send a triggered message to the Serving GW at `peer` (#584: the Delete
/// Bearer Response for an eNB-released bearer).
pub fn send_response_to_sgwc(peer: SocketAddr, msg: &Gtp2Message) -> GtpPathResult<()> {
    send_response_to(peer, msg)
}

/// Send `msg` as a triggered message, echoing the request's sequence number.
fn send_response_to(peer: SocketAddr, msg: &Gtp2Message) -> GtpPathResult<()> {
    #[cfg(test)]
    if let Some((server, _)) = test_route(None) {
        return server
            .send_response(peer, msg)
            .map_err(GtpPathError::SocketError);
    }
    let server = server().ok_or_else(|| {
        GtpPathError::SocketError("no S11 socket bound: cannot answer".to_string())
    })?;
    server
        .send_response(peer, msg)
        .map_err(GtpPathError::SocketError)
}

pub type GtpPathResult<T> = Result<T, GtpPathError>;

#[derive(Debug, Clone)]
pub enum GtpPathError {
    SocketError(String),
    BuildError(String),
    TransactionError(String),
    ContextNotFound,
    InvalidState(String),
}

impl std::fmt::Display for GtpPathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SocketError(msg) => write!(f, "Socket error: {msg}"),
            Self::BuildError(msg) => write!(f, "Build error: {msg}"),
            Self::TransactionError(msg) => write!(f, "Transaction error: {msg}"),
            Self::ContextNotFound => write!(f, "Context not found"),
            Self::InvalidState(msg) => write!(f, "Invalid state: {msg}"),
        }
    }
}

impl std::error::Error for GtpPathError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteIndirectAction {
    HandoverComplete,
    HandoverCancel,
}

#[derive(Debug, Clone, Default)]
pub struct GtpXactData {
    pub xact_id: u64,
    pub create_action: Option<GtpCreateAction>,
    pub delete_action: Option<GtpDeleteAction>,
    pub modify_action: Option<GtpModifyAction>,
    pub release_action: Option<GtpReleaseAction>,
    pub delete_indirect_action: Option<DeleteIndirectAction>,
    pub local_teid: u32,
    pub enb_ue_id: u64,
}

#[derive(Debug, Default)]
pub struct GtpPathState {
    pub gtpc_addr: Option<SocketAddr>,
    pub gtpc_addr6: Option<SocketAddr>,
    pub initialized: bool,
}

impl GtpcServer {
    /// Bind the S11 socket and start the receive and retransmission loops.
    pub fn open(bind: &str, config: Gtp2XactConfig, restart_counter: u8) -> Result<Self, String> {
        let socket = UdpSocket::bind(bind).map_err(|e| format!("bind {bind}: {e}"))?;
        // A read timeout rather than a non-blocking socket, so the receive thread
        // can observe `running` and exit at shutdown instead of spinning.
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|e| e.to_string())?;
        let local_addr = socket.local_addr().map_err(|e| e.to_string())?;

        let inner = Arc::new(GtpcInner {
            socket,
            local_addr,
            restart_counter,
            xact: Mutex::new(Gtp2XactMgr::new(config)),
            peer_restart: Mutex::new(HashMap::new()),
            stale_probe: Mutex::new(HashMap::new()),
            peer_state: Mutex::new(HashMap::new()),
            running: AtomicBool::new(true),
        });

        {
            let inner = inner.clone();
            std::thread::Builder::new()
                .name("mme-s11-recv".into())
                .spawn(move || {
                    // The largest datagram: an extended PCO has no small limit (#3775).
                    let mut buf = vec![0u8; usize::from(u16::MAX)];
                    while inner.running.load(Ordering::SeqCst) {
                        match inner.socket.recv_from(&mut buf) {
                            Ok((len, peer)) => handle_datagram(&inner, &buf[..len], peer),
                            Err(e)
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    || e.kind() == std::io::ErrorKind::TimedOut => {}
                            Err(e) => {
                                if inner.running.load(Ordering::SeqCst) {
                                    log::error!("S11 recv error: {e}");
                                }
                            }
                        }
                    }
                })
                .map_err(|e| e.to_string())?;
        }

        // T3-RESPONSE / N3-REQUESTS loop (TS 29.274 §7.6), which also drives Echo
        // path management because it already ticks.
        {
            let inner = inner.clone();
            let last_echo: Mutex<HashMap<SocketAddr, Instant>> = Mutex::new(HashMap::new());
            std::thread::Builder::new()
                .name("mme-s11-rtx".into())
                .spawn(move || {
                    while inner.running.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(20));
                        crate::moved_ue::expire(crate::context::mme_self(), Instant::now());
                        let poll = {
                            let mut xact = match inner.xact.lock() {
                                Ok(x) => x,
                                Err(_) => continue,
                            };
                            xact.poll(Instant::now())
                        };
                        for (peer, encoded) in poll.retransmits {
                            log::warn!("S11 T3 expiry: retransmitting to {peer}");
                            if let Err(e) = inner.socket.send_to(&encoded, peer) {
                                log::error!("S11 retransmit to {peer} failed: {e}");
                            }
                        }
                        for xact in poll.exhausted {
                            // TS 29.274 §7.6: the peer is unreachable once N3
                            // retransmissions are spent.
                            log::error!(
                                "S11 N3 exhausted: peer {} not responding (type={}, seq={})",
                                xact.peer,
                                xact.message_type,
                                xact.sequence_number
                            );
                            if let Ok(mut states) = inner.peer_state.lock() {
                                states.insert(xact.peer, GtpPeerState::Failed);
                            }
                            // #730: a handover waits on this Modify Bearer Request.
                            // Without this the Path Switch Request is never answered.
                            if xact.message_type == s11_build::message_type::MODIFY_BEARER_REQUEST {
                                // #1015: the Serving GW never took these endpoints.
                                drop_mbr_endpoints(xact.sequence_number);
                                if let Some(pending) =
                                    take_pending_handover_modification(xact.sequence_number)
                                {
                                    crate::handover_switch::on_modify_bearer_unanswered(
                                        crate::context::mme_self(),
                                        pending,
                                    );
                                }
                                // #736: an E-UTRAN initiated E-RAB modification
                                // waits on it too. Its confirm says every E-RAB
                                // failed, rather than never coming (TS 36.413
                                // §8.2.4), and the record does not leak.
                                if let Some(pending) =
                                    take_pending_erab_modification(xact.sequence_number)
                                {
                                    if let Some(send) =
                                        crate::s1ap_handler::erab_modification_unanswered(
                                            crate::context::mme_self(),
                                            pending,
                                        )
                                    {
                                        crate::s1ap_path::s1ap_send(send);
                                    }
                                }
                            }
                            // #1282: the UE's bearer resource request is
                            // refused rather than left to its T3480/T3481.
                            if xact.message_type == s11_build::message_type::BEARER_RESOURCE_COMMAND
                            {
                                crate::bearer_resource::on_command_unanswered(xact.sequence_number);
                            }
                            // #736 (and #616's record): nobody waits on an
                            // unanswered Change Notification, but its record
                            // must not stay forever.
                            if xact.message_type
                                == s11_build::message_type::CHANGE_NOTIFICATION_REQUEST
                            {
                                take_pending_change_notification(xact.sequence_number);
                            }
                            // #3703: a UE from 5GS does not wait for a Serving GW
                            // that does not answer.
                            if let Some(pending) = take_pending_move(xact.sequence_number) {
                                let ctx = crate::context::mme_self();
                                crate::moved_ue::answered(ctx, pending.sess_id, None);
                            }
                            if let Some(pending) = take_pending_further(xact.sequence_number) {
                                let ctx = crate::context::mme_self();
                                crate::pdn_connection::answered(ctx, 0, pending.sess_id, None);
                            }
                            // #1103: a detach (or a re-attach's Create Session)
                            // does not wait on a Serving GW that does not answer:
                            // the PDN connection is already released locally.
                            if xact.message_type == s11_build::message_type::DELETE_SESSION_REQUEST
                            {
                                DELETE_SESSION_TIMEOUTS_TOTAL.fetch_add(1, Ordering::Relaxed);
                                on_delete_session_settled(
                                    crate::context::mme_self(),
                                    xact.sequence_number,
                                );
                            }
                            // #956: an S1 release still completes when the Serving
                            // GW does not answer its Release Access Bearers Request.
                            if xact.message_type
                                == s11_build::message_type::RELEASE_ACCESS_BEARERS_REQUEST
                            {
                                if let Some(enb_ue_id) =
                                    take_pending_s1_release(xact.sequence_number)
                                {
                                    for send in crate::s1ap_handler::s1_release_command(
                                        crate::context::mme_self(),
                                        enb_ue_id,
                                    ) {
                                        crate::s1ap_path::s1ap_send(send);
                                    }
                                }
                            }
                        }

                        if let Some(interval) = echo_interval() {
                            let due: Vec<SocketAddr> = match inner.peer_state.lock() {
                                Ok(states) => states.keys().copied().collect(),
                                Err(_) => Vec::new(),
                            };
                            let now = Instant::now();
                            let mut last = match last_echo.lock() {
                                Ok(l) => l,
                                Err(_) => continue,
                            };
                            for peer in due {
                                // A peer is in `peer_state` BECAUSE we just heard
                                // from it, so the first sighting starts the interval
                                // rather than triggering a probe.
                                let send = match last.get(&peer) {
                                    Some(t) => now.duration_since(*t) >= interval,
                                    None => false,
                                };
                                if send || !last.contains_key(&peer) {
                                    last.insert(peer, now);
                                }
                                if send {
                                    let server = GtpcServer {
                                        inner: inner.clone(),
                                    };
                                    if let Err(e) = server.send_echo_request(peer) {
                                        log::warn!("S11 Echo Request to {peer} failed: {e}");
                                    }
                                }
                            }
                        }
                    }
                })
                .map_err(|e| e.to_string())?;
        }

        log::info!("MME S11 GTP-C server listening on {local_addr}");
        Ok(Self { inner })
    }

    /// Stop the receive and retransmission loops.
    pub fn close(&self) {
        self.inner.running.store(false, Ordering::SeqCst);
    }

    /// Local bound address.
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Path state for a peer.
    pub fn peer_state(&self, peer: SocketAddr) -> GtpPeerState {
        self.inner
            .peer_state
            .lock()
            .ok()
            .and_then(|s| s.get(&peer).copied())
            .unwrap_or(GtpPeerState::Idle)
    }

    /// Outstanding transactions awaiting a triggered message.
    pub fn outstanding(&self) -> usize {
        self.inner.xact.lock().map(|x| x.outstanding()).unwrap_or(0)
    }

    /// The restart counter this node advertises in Recovery IEs (TS 23.007 §18).
    ///
    /// Exposed for the N26 endpoint (#347), which must advertise the **same** value: §18
    /// makes the counter a property of the *node*, so two interfaces reporting different
    /// numbers would tell a peer the MME had restarted when it had not. That is not
    /// hypothetical — `advance_persistent_restart_counter` INCREMENTS and persists, so
    /// having N26 call it again at startup would produce exactly that disagreement.
    pub fn restart_counter(&self) -> u8 {
        self.inner.restart_counter
    }

    /// Allocate a GTPv2-C sequence number for an initial message.
    ///
    /// TS 29.274 §7.6 requires a sequence number per outstanding initial message,
    /// echoed in the corresponding response. Every builder used to write a literal
    /// `0`, so no response could be correlated to any request.
    pub fn alloc_sequence(&self) -> u32 {
        self.inner
            .xact
            .lock()
            .map(|mut x| x.alloc_sequence())
            .unwrap_or(1)
    }

    /// Allocate a GTPv2-C sequence number for a Command: most significant bit set
    /// (TS 29.274 §7.6, #727), so the SGW's own initial Requests, which have it
    /// clear, can never close one.
    pub fn alloc_command_sequence(&self) -> u32 {
        self.inner
            .xact
            .lock()
            .map(|mut x| x.alloc_command_sequence())
            .unwrap_or(nextgcore_gtp::v2::GTP2_COMMAND_SEQUENCE_FLAG | 1)
    }

    /// Send an initial (request) message and arm T3/N3 retransmission.
    pub fn send_request(
        &self,
        peer: SocketAddr,
        msg: &Gtp2Message,
        data: u64,
    ) -> Result<u32, String> {
        let encoded = Bytes::from(msg.encode().to_vec());
        let seq = msg.header.sequence_number;
        {
            let mut xact = self.inner.xact.lock().map_err(|e| e.to_string())?;
            xact.register_request(seq, msg.header.message_type, peer, encoded.clone(), data);
        }
        self.inner
            .socket
            .send_to(&encoded, peer)
            .map_err(|e| e.to_string())?;
        if let Ok(mut states) = self.inner.peer_state.lock() {
            states.entry(peer).or_insert(GtpPeerState::Idle);
        }
        log::debug!(
            "S11 TX request type={} seq={} to {peer} len={}",
            msg.header.message_type,
            seq,
            encoded.len()
        );
        Ok(seq)
    }

    /// Send a triggered (response) message bound to the request's sequence number,
    /// caching it so a retransmitted request is answered identically.
    pub fn send_response(&self, peer: SocketAddr, msg: &Gtp2Message) -> Result<(), String> {
        let encoded = Bytes::from(msg.encode().to_vec());
        if let Ok(mut xact) = self.inner.xact.lock() {
            xact.cache_response(peer, msg.header.sequence_number, encoded.clone());
        }
        self.inner
            .socket
            .send_to(&encoded, peer)
            .map_err(|e| e.to_string())?;
        log::debug!(
            "S11 TX response type={} seq={} to {peer} len={}",
            msg.header.message_type,
            msg.header.sequence_number,
            encoded.len()
        );
        Ok(())
    }

    /// Send an Echo Request (TS 29.274 §7.1.1).
    ///
    /// The builders for this existed and had no caller, so the MME had no path
    /// management at all: a Serving GW that went away was never noticed.
    pub fn send_echo_request(&self, peer: SocketAddr) -> Result<u32, String> {
        let seq = self.alloc_sequence();
        // The library's constructors already clear the TEID-presence flag, which a
        // node-level message requires (TS 29.274 §5.5.1).
        let mut msg = Gtp2Message::echo_request(seq);
        for ie in Gtp2Message::echo_response(seq, self.inner.restart_counter).ies {
            msg.add_ie(ie);
        }
        self.send_request(peer, &msg, 0)
    }
}

/// Where the local GTP-C restart counter is persisted (TS 23.007 §18).
const DEFAULT_RESTART_COUNTER_FILE: &str = "/var/lib/nextgcore/mme-restart-counter";

fn restart_counter_path() -> std::path::PathBuf {
    std::env::var("MME_RESTART_COUNTER_FILE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from(DEFAULT_RESTART_COUNTER_FILE))
}

/// Read the persisted restart counter, advance it, write it back, and return the
/// value to advertise in Recovery IEs.
///
/// The counter has to SURVIVE the restart it signals — a value that resets to the
/// same number every start tells a peer nothing changed. Mirrors sgwcd's, which is
/// the same requirement on the other end of the same interface; a second design here
/// would be two answers to "has this node restarted".
///
/// * absent file → first start, begin at 1 and persist it;
/// * unreadable or malformed → log loudly and fall back to 1, because a wrong
///   counter is worse silently than loudly;
/// * wraparound at 255 → back to 1, which a peer reads as a restart either way.
pub(crate) fn advance_persistent_restart_counter(path: &std::path::Path) -> u8 {
    let previous = match std::fs::read_to_string(path) {
        Ok(text) => match text.trim().parse::<u8>() {
            Ok(v) => Some(v),
            Err(_) => {
                log::error!(
                    "Restart counter file {} is malformed ({:?}); restarting the count at 1, so \
                     peers may not detect this MME restart (TS 23.007 §18)",
                    path.display(),
                    text.trim()
                );
                None
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            log::warn!(
                "Cannot read restart counter file {} (set MME_RESTART_COUNTER_FILE to a writable path): {e}; restarting the count at 1, so peers \
                 may not detect this MME restart",
                path.display()
            );
            None
        }
    };

    let next = match previous {
        Some(v) => v.checked_add(1).unwrap_or(1),
        None => 1,
    };

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                log::warn!(
                    "Cannot create {} for the restart counter (set MME_RESTART_COUNTER_FILE to a writable path): {e}",
                    parent.display()
                );
            }
        }
    }
    let tmp = path.with_extension("tmp");
    let write = std::fs::write(&tmp, next.to_string()).and_then(|()| std::fs::rename(&tmp, path));
    match write {
        Ok(()) => log::info!(
            "Local GTP-C restart counter advanced to {next} (persisted at {})",
            path.display()
        ),
        Err(e) => log::warn!(
            "Cannot persist restart counter to {} (set MME_RESTART_COUNTER_FILE to a writable path): {e}; the next start will not advance it and \
             peers will not detect that restart",
            path.display()
        ),
    }
    next
}

/// Echo interval, `0` disabling path management entirely.
fn echo_interval() -> Option<Duration> {
    let secs = std::env::var("MME_ECHO_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_ECHO_INTERVAL_SECS);
    if secs == 0 {
        None
    } else {
        Some(Duration::from_secs(secs))
    }
}

/// Note a peer's Recovery counter (TS 23.007 §18). Returns `true` only when the
/// peer restarted: the received counter is AHEAD of the stored one, taking the
/// 8-bit roll-over into account (#728).
///
/// The first counter seen from a peer is only recorded. A counter BEHIND the
/// stored one is, per §18, "a possible race condition (newer message arriving
/// before the older one)": a reordered datagram from the old incarnation, or an
/// old SGW-C still answering from the same address during a pod replacement. It
/// is discarded, and the stored value is kept, so the next message of the
/// current incarnation is not read as another restart. Before #728 any change was
/// a restart and the stored value was overwritten, so 3 -> 4 -> 3 -> 4 detached
/// every UE on the SGW three times.
/// A Recovery value behind the stored one under verification (#798 review).
#[derive(Debug, Clone, Copy)]
struct StaleProbe {
    /// The lower value seen.
    counter: u8,
    /// The Echo Request asking the peer for its current value.
    seq: u32,
    sent: Instant,
}

/// How long one verification stands before a further stale value probes again.
const STALE_PROBE_INTERVAL: Duration = Duration::from_secs(30);

/// TS 23.007 §18 discards a lower Recovery value as a reordered message from an
/// older incarnation. That reading is wrong when the peer LOST its persisted
/// counter and came back lower (a recreated volume, or a malformed file reset to
/// 1): every later message would read stale and its restarts would be missed. So
/// a stale value is verified (#798 review): an Echo Request is sent, and a fresh
/// Echo Response is the current incarnation speaking. One period of warning per
/// peer and value; the stale datagrams in between log at debug.
fn probe_stale_recovery(inner: &Arc<GtpcInner>, peer: SocketAddr, counter: u8) -> bool {
    let now = Instant::now();
    let Ok(mut probes) = inner.stale_probe.lock() else {
        return false;
    };
    // One probe per PEER per period (#955 review), whatever the value: a peer
    // flapping between stale values must not turn each datagram into an Echo
    // Request. The outstanding probe keeps the value it asked about.
    if probes
        .get(&peer.ip())
        .is_some_and(|p| now.duration_since(p.sent) < STALE_PROBE_INTERVAL)
    {
        return false;
    }
    let server = GtpcServer {
        inner: Arc::clone(inner),
    };
    match server.send_echo_request(peer) {
        Ok(seq) => {
            probes.insert(
                peer.ip(),
                StaleProbe {
                    counter,
                    seq,
                    sent: now,
                },
            );
            true
        }
        Err(e) => {
            log::warn!("S11 Echo Request to verify {peer}'s Recovery {counter} not sent: {e}");
            false
        }
    }
}

/// An Echo Response answering a stale-Recovery probe (#798 review). When it
/// carries the same lower value, the current incarnation of the peer uses it:
/// the peer restarted and lost its counter. The stored value is re-based and
/// `true` returned, a restart. Any other answer only closes the probe.
fn confirm_stale_recovery(inner: &Arc<GtpcInner>, peer: SocketAddr, seq: u32, counter: u8) -> bool {
    let probe = {
        let Ok(mut probes) = inner.stale_probe.lock() else {
            return false;
        };
        match probes.get(&peer.ip()) {
            Some(p) if p.seq == seq => probes.remove(&peer.ip()),
            _ => None,
        }
    };
    let Some(probe) = probe else {
        return false;
    };
    let Ok(mut seen) = inner.peer_restart.lock() else {
        return false;
    };
    let stored = seen.get(&peer.ip()).copied();
    // Only the probed value proves anything: a different one is an ordinary
    // Recovery, judged by `note_peer_recovery` as any other.
    if probe.counter == counter && stored != Some(counter) {
        seen.insert(peer.ip(), counter);
        drop(seen);
        log::warn!(
            "S11 peer {peer} answered an Echo Request with Recovery {counter}, behind the stored \
             {}: its current incarnation uses the lower value, so it restarted and lost its \
             persisted counter. Treated as a restart and re-based (TS 23.007 §18)",
            stored.unwrap_or_default()
        );
        return true;
    }
    false
}

fn note_peer_recovery(inner: &Arc<GtpcInner>, peer: SocketAddr, counter: u8) -> bool {
    use nextgcore_gtp::v2::RestartOrder;
    let Ok(mut seen) = inner.peer_restart.lock() else {
        return false;
    };
    let mut stored = seen.get(&peer.ip()).copied();
    let previous = stored;
    let order = nextgcore_gtp::v2::note_restart_counter(&mut stored, counter);
    if let Some(value) = stored {
        seen.insert(peer.ip(), value);
    }
    drop(seen);
    match (order, previous) {
        (RestartOrder::Restarted, Some(previous)) => {
            log::warn!(
                "S11 peer {peer} restarted: Recovery {previous} -> {counter}; the PDN \
                 connections this MME held with it are gone (TS 23.007 §18)"
            );
            true
        }
        (RestartOrder::Stale, Some(previous)) => {
            if probe_stale_recovery(inner, peer, counter) {
                log::warn!(
                    "S11 peer {peer} sent Recovery {counter}, behind the stored {previous}: \
                     discarded as a message from an older incarnation (TS 23.007 §18), and an \
                     Echo Request asks the peer for its current value"
                );
            } else {
                log::debug!(
                    "S11 peer {peer} Recovery {counter} behind the stored {previous}: discarded"
                );
            }
            false
        }
        _ => {
            log::debug!("S11 peer {peer} Recovery counter {counter}");
            false
        }
    }
}

/// TS 23.007 §15 (#689): a Serving GW restart lost every PDN connection the MME
/// had through it. The UEs on it are detached, re-attach required.
fn on_s11_peer_restart(peer: SocketAddr) {
    #[cfg(test)]
    S11_RESTARTS_SEEN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(peer);
    on_s11_peer_restart_in(crate::context::mme_self(), peer);
}

/// The peers `on_s11_peer_restart` was called for. Test-only: lets a socket
/// test assert the receive path acted, without inspecting the process-wide
/// context's UEs.
#[cfg(test)]
static S11_RESTARTS_SEEN: Mutex<Vec<SocketAddr>> = Mutex::new(Vec::new());

/// The effect of an S11 peer restart on `ctx`: the UEs with PDN connections
/// through it are detached, re-attach required (TS 23.007 §15). Returns how
/// many.
fn on_s11_peer_restart_in(ctx: &MmeContext, peer: SocketAddr) -> usize {
    let n = crate::network_detach::sgw_restarted(ctx, ctx.sgwc_list.first().copied(), peer.ip());
    log::warn!("S11 peer {peer} restart: {n} UE(s) detached, re-attach required");
    n
}

/// Dispatch one received datagram.
fn handle_datagram(inner: &Arc<GtpcInner>, data: &[u8], peer: SocketAddr) {
    let mut bytes = Bytes::copy_from_slice(data);
    let msg = match Gtp2Message::decode(&mut bytes) {
        Ok(m) => m,
        Err(e) => {
            log::error!("[DROP] cannot decode GTPv2-C datagram from {peer}: {e}");
            return;
        }
    };

    if let Some(rec_ie) = msg.get_ie(Gtp2IeType::Recovery as u8, 0) {
        if let Ok(rec) = Gtp2RecoveryIe::decode(&rec_ie.value) {
            // Acted on BEFORE the message is dispatched: a Create Session Response
            // from the new incarnation then lands on a UE whose S11 session is not
            // yet recorded, so its fresh PDN connection is not mistaken for a lost one.
            let echo_response = msg.header.message_type == Gtp2MessageType::EchoResponse as u8;
            if echo_response
                && confirm_stale_recovery(
                    inner,
                    peer,
                    msg.header.sequence_number,
                    rec.restart_counter,
                )
            {
                on_s11_peer_restart(peer);
            } else if note_peer_recovery(inner, peer, rec.restart_counter) {
                on_s11_peer_restart(peer);
            }
        }
    }

    let msg_type = msg.header.message_type;
    let seq = msg.header.sequence_number;

    // An Echo Request is answered from here: it is path management and needs no
    // session state, so routing it through the handler layer would only add a hop.
    if msg_type == Gtp2MessageType::EchoRequest as u8 {
        let reply = Gtp2Message::echo_response(seq, inner.restart_counter);
        let encoded = reply.encode();
        if let Err(e) = inner.socket.send_to(&encoded, peer) {
            log::error!("S11 Echo Response to {peer} failed: {e}");
        }
        if let Ok(mut states) = inner.peer_state.lock() {
            states.insert(peer, GtpPeerState::Active);
        }
        return;
    }

    // A triggered message closes its transaction. Matching FIRST and only then
    // dispatching is what makes the response correlated rather than merely received:
    // an unmatched response is one this MME did not ask for, and acting on it would
    // let a stray datagram mutate session state.
    //
    // #591: a Command (Delete Bearer / Bearer Resource / Modify Bearer Command) is
    // closed by its triggered message, which may itself be a Request (TS 29.274
    // §7.6), and only the peer the Command went to can close it.
    let matched = {
        match inner.xact.lock() {
            Ok(mut xact) => xact.match_response_from(peer, seq, msg_type),
            Err(_) => None,
        }
    };

    if let Some(xact) = matched {
        if let Ok(mut states) = inner.peer_state.lock() {
            states.insert(peer, GtpPeerState::Active);
        }
        log::debug!(
            "S11 RX response type={msg_type} seq={seq} from {peer} correlates to request type={}",
            xact.message_type
        );
        crate::s11_handler::dispatch_triggered(data, msg_type, seq, peer);
        return;
    }

    // Not a response to anything outstanding: either an initial message from the
    // SGW-C (Downlink Data Notification, Create/Update/Delete Bearer Request) or a
    // late duplicate of a response whose transaction has already closed.
    if let Ok(mut states) = inner.peer_state.lock() {
        states.entry(peer).or_insert(GtpPeerState::Active);
    }

    // A retransmitted request is answered with the response already sent for it
    // (TS 29.274 §7.6) rather than processed again. This matters for a triggered
    // Delete Bearer Request (#591): the first copy closed the Command and deleted
    // the bearers, so processing a retransmission again finds nothing and answers
    // nothing, and the Serving GW would run out its N3.
    if let Some(cached) = cached_response_for(inner, peer, seq, msg_type) {
        log::debug!("S11 duplicate request type={msg_type} seq={seq} from {peer}: cached response");
        if let Err(e) = inner.socket.send_to(&cached, peer) {
            log::error!("S11 cached response to {peer} failed: {e}");
        }
        return;
    }
    crate::s11_handler::dispatch_initial(data, msg_type, seq, peer);
}

/// The response this MME already sent for request `msg_type` at (`peer`, `seq`),
/// if one is cached and it answers that request.
///
/// The type check is needed because a sequence number does not name one
/// transaction on its own: a triggered Request echoes the MME's Command sequence
/// number, while the Serving GW's own requests use its sequence space (TS 29.274
/// §7.6), so the same (peer, number) can belong to a Delete Bearer Request and,
/// seconds later, to an unrelated Downlink Data Notification.
fn cached_response_for(
    inner: &Arc<GtpcInner>,
    peer: SocketAddr,
    seq: u32,
    msg_type: u8,
) -> Option<Bytes> {
    let expected = nextgcore_gtp::v2::xact::triggered_message_type(msg_type)?;
    let cached = inner.xact.lock().ok()?.lookup_cached_response(peer, seq)?;
    (cached.get(1) == Some(&expected)).then_some(cached)
}

/// Bind the S11 socket from configuration and install it process-wide (#51).
///
/// `gtp_open` used to set `state.initialized = true` and bind nothing, which is why
/// every `send_*` had nowhere to send. With no `mme.gtpc.server` configured this
/// still returns `Ok` and logs why: an MME with no S11 address is a deployment that
/// has not been given one, and refusing to start would break every existing config
/// that never needed the socket.
pub fn gtp_open(state: &mut GtpPathState) -> GtpPathResult<()> {
    let ctx = crate::context::mme_self();
    let Some(bind) = crate::config::preferred_listen(&ctx.gtpc_list) else {
        log::warn!(
            "no mme.gtpc.server address configured: the S11 interface is NOT bound, so no \
             Create Session Request can be sent and no EPS bearer can be established"
        );
        state.initialized = true;
        return Ok(());
    };

    // The restart counter advertised in Recovery, persisted so it survives the
    // restart it signals (TS 23.007 §18). An explicit override exists for tests and
    // for a deployment that manages the value itself.
    let restart_counter = match std::env::var("MME_RESTART_COUNTER")
        .ok()
        .and_then(|v| v.parse::<u8>().ok())
    {
        Some(v) => v,
        None => advance_persistent_restart_counter(&restart_counter_path()),
    };
    let server = GtpcServer::open(
        &bind.to_string(),
        Gtp2XactConfig::default(),
        restart_counter,
    )
    .map_err(GtpPathError::SocketError)?;
    state.gtpc_addr = Some(server.local_addr());
    if !install_server(server) {
        log::warn!("an S11 server is already installed; this one is dropped");
    }
    state.initialized = true;
    log::info!("S11 GTP-C path opened on {bind}");
    Ok(())
}

pub fn gtp_close(state: &mut GtpPathState) -> GtpPathResult<()> {
    log::info!("Closing GTP path");
    if let Some(server) = server() {
        server.close();
    }
    state.initialized = false;
    log::info!("GTP path closed");
    Ok(())
}

pub fn send_create_session_request(
    ctx: &MmeContext,
    enb_ue_id: u64,
    sess_id: u64,
    create_action: GtpCreateAction,
) -> GtpPathResult<GtpXactData> {
    log::debug!("Sending Create Session Request");

    let sess = ctx
        .sess_find_by_id(sess_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let mme_ue = ctx
        .mme_ue_find_by_id(sess.mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;

    let target_sgw_ue = if create_action == GtpCreateAction::PathSwitchRequest {
        ctx.sgw_ue_find_by_id(sgw_ue.target_ue_id)
            .ok_or(GtpPathError::ContextNotFound)?
    } else {
        sgw_ue.clone()
    };

    // The bearers to create. TS 29.274 Table 7.2.1-1 makes at least one Bearer
    // Context mandatory, and the builder refuses without one rather than emitting a
    // request the SGW-C must reject.
    let bearers = bearers_of_session(ctx, &sess);
    let bearer_refs: Vec<&crate::context::MmeBearer> = bearers.iter().collect();

    // The Sender F-TEID's address is this MME's bound S11 address, so it is the
    // socket's own rather than whatever configuration says — a mismatch would send
    // the SGW's response to an address nothing is listening on.
    let local_s11 = bound_s11_addr()
        .or_else(|| crate::config::preferred_listen(&ctx.gtpc_list))
        .ok_or_else(|| {
            GtpPathError::InvalidState("no S11 local address to put in the Sender F-TEID".into())
        })?;

    let seq = sequence()?;
    let msg = s11_build::build_create_session_request(
        &sess,
        &mme_ue,
        &target_sgw_ue,
        create_action,
        seq,
        &bearer_refs,
        local_s11,
    )
    .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    let xact_id = ctx.next_pool_id();
    // #329: what this request is for, so the response path can continue the procedure.
    // Recorded before the send, since the response can come at once (#359), and taken back
    // when the request does not go out.
    record_pending_create(
        seq,
        PendingCreate {
            create_action,
            enb_ue_id,
            sess_id,
        },
    );
    if let Err(e) = send_to_sgwc(ctx, &msg, xact_id) {
        take_pending_create(seq);
        return Err(e);
    }

    Ok(GtpXactData {
        xact_id,
        create_action: Some(create_action),
        // The LOCAL S11 TEID, which is what the SGW addresses the response to and
        // what `mme_ue_find_by_s11_local_teid` resolves. `gn.mme_gn_teid` is the Gn
        // interface's TEID and belongs to a different interface entirely.
        local_teid: mme_ue.mme_s11_teid,
        enb_ue_id,
        ..Default::default()
    })
}

pub fn send_modify_bearer_request(
    ctx: &MmeContext,
    enb_ue_id: u64,
    mme_ue_id: u64,
    uli_presence: bool,
    modify_action: GtpModifyAction,
) -> GtpPathResult<GtpXactData> {
    log::debug!("Sending Modify Bearer Request");

    let mme_ue = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;

    // The bearers whose eNB S1-U endpoint the SGW must switch to. Passed as an
    // EMPTY slice before #51, so the message asked the SGW to modify nothing.
    let bearers = bearers_of_ue(ctx, mme_ue_id);
    let bearer_refs: Vec<&crate::context::MmeBearer> = bearers.iter().collect();

    let seq = sequence()?;
    // `uli_presence` is not acted on: the builder does not encode ULI (a stated
    // ceiling of #730).
    let _ = uli_presence;
    let mut msg = s11_build::build_modify_bearer_request(&mme_ue, &sgw_ue, &bearer_refs, &[], seq)
        .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    let xact_id = ctx.next_pool_id();
    record_mbr_endpoints(seq, mme_ue_id, &bearer_refs);
    crate::without_n26::indicate(ctx, mme_ue_id, &bearers, seq, &mut msg);
    if let Err(e) = send_to_sgwc(ctx, &msg, xact_id) {
        drop_mbr_endpoints(seq);
        return Err(e);
    }

    Ok(GtpXactData {
        xact_id,
        modify_action: Some(modify_action),
        local_teid: mme_ue.mme_s11_teid,
        enb_ue_id,
        ..Default::default()
    })
}

pub fn send_delete_session_request(
    ctx: &MmeContext,
    enb_ue_id: Option<u64>,
    sgw_ue_id: u64,
    sess_id: u64,
    action: GtpDeleteAction,
) -> GtpPathResult<GtpXactData> {
    delete_session(ctx, enb_ue_id, sgw_ue_id, sess_id, action, None)
}

/// [`send_delete_session_request`], recording `pending` against the request's
/// sequence number (before the send: the response can race it, #359) so its
/// response or its N3 exhaustion continues what waits on it (#1103).
fn delete_session(
    ctx: &MmeContext,
    enb_ue_id: Option<u64>,
    sgw_ue_id: u64,
    sess_id: u64,
    action: GtpDeleteAction,
    pending: Option<&PendingDelete>,
) -> GtpPathResult<GtpXactData> {
    log::debug!("Sending Delete Session Request");

    let sess = ctx
        .sess_find_by_id(sess_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let mme_ue = ctx
        .mme_ue_find_by_id(sess.mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    // #1103: TEID 0 names no context at the Serving GW (its Create Session
    // Response never came), so there is nothing there to delete.
    if sgw_ue.sgw_s11_teid == 0 {
        return Err(GtpPathError::InvalidState(
            "no S11 session at the Serving GW".to_string(),
        ));
    }

    // The Linked EPS Bearer ID is the DEFAULT bearer of the PDN connection being
    // torn down (TS 29.274 Table 7.2.9.1-1). A literal 5 was passed before #51,
    // which tears down the wrong PDN for any UE holding more than one.
    let linked_ebi = default_bearer_ebi(ctx, &sess).ok_or_else(|| {
        GtpPathError::InvalidState(format!(
            "session {} has no default bearer, so no Linked EPS Bearer ID can be sent",
            sess.id
        ))
    })?;

    let seq = sequence()?;
    let msg =
        s11_build::build_delete_session_request(&sess, &mme_ue, &sgw_ue, linked_ebi, action, seq)
            .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    let xact_id = ctx.next_pool_id();
    if let Some(pending) = pending {
        if let Ok(mut book) = delete_book().lock() {
            book.pending.insert(seq, pending.clone());
        }
    }
    if let Err(e) = send_to_sgwc(ctx, &msg, xact_id) {
        if let Ok(mut book) = delete_book().lock() {
            book.pending.remove(&seq);
        }
        return Err(e);
    }
    DELETE_SESSION_REQUESTS_TOTAL.fetch_add(1, Ordering::Relaxed);

    Ok(GtpXactData {
        xact_id,
        delete_action: Some(action),
        local_teid: mme_ue.mme_s11_teid,
        enb_ue_id: enb_ue_id.unwrap_or(0),
        ..Default::default()
    })
}

pub fn send_delete_all_sessions(
    ctx: &MmeContext,
    enb_ue_id: Option<u64>,
    mme_ue_id: u64,
    action: GtpDeleteAction,
) -> GtpPathResult<Vec<GtpXactData>> {
    delete_all_sessions(ctx, enb_ue_id, mme_ue_id, action, None)
}

/// A UE-initiated detach (#1103, TS 23.401 §5.3.8.2.1 step 2): a Delete Session
/// Request, Operation Indication set, for every PDN connection of
/// `pending.mme_ue_id`, each recorded so that its response or its N3
/// exhaustion reaches `crate::nas_dispatch::on_detach_delete_answered`.
/// Returns how many went out: with none in flight the caller completes the
/// detach itself.
pub fn send_delete_all_sessions_for_detach(ctx: &MmeContext, pending: PendingDetach) -> usize {
    match delete_all_sessions(
        ctx,
        Some(pending.enb_ue_id),
        pending.mme_ue_id,
        GtpDeleteAction::SendDetachAccept,
        Some(&PendingDelete::Detach(pending)),
    ) {
        Ok(xacts) => xacts.len(),
        Err(GtpPathError::ContextNotFound) => 0,
        Err(e) => {
            log::warn!(
                "UE {}: no Delete Session Request sent for the detach: {e}",
                pending.mme_ue_id
            );
            0
        }
    }
}

fn delete_all_sessions(
    ctx: &MmeContext,
    enb_ue_id: Option<u64>,
    mme_ue_id: u64,
    action: GtpDeleteAction,
    pending: Option<&PendingDelete>,
) -> GtpPathResult<Vec<GtpXactData>> {
    log::debug!("Sending Delete All Sessions");

    // #3703: a PDN connection that the Serving GW has not answered for is deleted then.
    crate::moved_ue::stop(ctx, mme_ue_id);

    let mme_ue = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue_id = mme_ue.sgw_ue_id;

    // #828: one PDN connection that cannot be deleted must not keep the others'
    // Delete Session Requests from going out; the caller removes them all
    // locally, and a skipped one would leak at the gateways.
    let mut xacts = Vec::new();
    let mut first_error = None;
    for sess_id in &mme_ue.sess_list {
        let sess = ctx.sess_find_by_id(*sess_id);
        if sess.is_some_and(|sess| !is_unused(ctx, &sess)) {
            match delete_session(ctx, enb_ue_id, sgw_ue_id, *sess_id, action, pending) {
                Ok(xact) => xacts.push(xact),
                Err(e) => {
                    log::error!(
                        "[{}] Delete Session Request for session {sess_id} not sent: {e}; the \
                         other PDN connections are still deleted",
                        mme_ue.imsi_bcd
                    );
                    first_error.get_or_insert(e);
                }
            }
        }
    }
    match first_error {
        Some(e) if xacts.is_empty() => Err(e),
        _ => Ok(xacts),
    }
}

/// A context replaced by a re-attach (#1103, TS 23.401 §5.3.2.1 step 4): a
/// Delete Session Request, Operation Indication set, for each of its PDN
/// connections, recorded under `imsi` so the new attach's Create Session
/// Request waits for them ([`defer_create_while_replaced`]). Sent ahead of the
/// new session, a lost request retransmitted after it could otherwise delete
/// the new session at a Serving GW that finds the UE by IMSI.
pub fn send_delete_all_sessions_for_replaced(
    ctx: &MmeContext,
    stale_id: u64,
    imsi: &str,
) -> GtpPathResult<Vec<GtpXactData>> {
    delete_all_sessions(
        ctx,
        None,
        stale_id,
        GtpDeleteAction::NoAction,
        Some(&PendingDelete::Replaced {
            imsi: imsi.to_string(),
        }),
    )
}

/// A handover from 5GS ended before the UE came (#3706): the Serving GW ends what it prepared,
/// and the PDN GW does not hear of it, since the UE uses its PDN connections in 5GS. A new
/// preparation waits for the answers.
pub fn send_delete_all_prepared_sessions(
    ctx: &MmeContext,
    mme_ue_id: u64,
    imsi: &str,
) -> GtpPathResult<Vec<GtpXactData>> {
    delete_all_sessions(
        ctx,
        None,
        mme_ue_id,
        GtpDeleteAction::AtServingGwOnly,
        Some(&PendingDelete::Replaced {
            imsi: imsi.to_string(),
        }),
    )
}

/// Delete a PDN connection that no session here stands for (#3703): the Serving GW has it under
/// `sgw_s11_teid`, with the default bearer `linked_ebi`. Operation Indication is set, so the PDN
/// GW ends it too. A new PDN connection of `imsi` waits for it, as for a replaced context's.
pub fn delete_unowned_session(
    ctx: &MmeContext,
    imsi: &str,
    sgw_s11_teid: u32,
    linked_ebi: u8,
    action: GtpDeleteAction,
) -> GtpPathResult<()> {
    let sgw_ue = crate::context::SgwUe {
        sgw_s11_teid,
        ..Default::default()
    };
    let seq = sequence()?;
    let msg = s11_build::build_delete_session_request(
        &Default::default(),
        &Default::default(),
        &sgw_ue,
        linked_ebi,
        action,
        seq,
    )
    .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    let pending = PendingDelete::Replaced {
        imsi: imsi.to_string(),
    };
    if let Ok(mut book) = delete_book().lock() {
        book.pending.insert(seq, pending);
    }
    if let Err(e) = send_to_sgwc(ctx, &msg, ctx.next_pool_id()) {
        if let Ok(mut book) = delete_book().lock() {
            book.pending.remove(&seq);
        }
        return Err(e);
    }
    DELETE_SESSION_REQUESTS_TOTAL.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// A UE-initiated detach waiting for its Delete Session Responses before the
/// DETACH ACCEPT (unless switching off) and the S1 release (#1103, TS 23.401
/// §5.3.8.2.1 steps 2-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingDetach {
    /// The detaching UE.
    pub mme_ue_id: u64,
    /// The S1 connection the Detach Request came on.
    pub enb_ue_id: u64,
    /// TS 24.301 §5.5.2.2.2: a switch-off detach is not answered.
    pub switch_off: bool,
}

/// What waits on a Delete Session Request (#1103).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingDelete {
    /// A UE-initiated detach.
    Detach(PendingDetach),
    /// The new attach of the UE `imsi`, whose old context these delete.
    Replaced { imsi: String },
}

/// A Create Session Request held until a replaced context's deletions settle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DeferredCreate {
    /// The new context whose Create Session Request this is.
    mme_ue_id: u64,
    enb_ue_id: u64,
    sess_id: u64,
    action: GtpCreateAction,
}

/// The Delete Session Requests something waits on, by sequence number, and the
/// Create Session Requests held behind a replaced context's. One lock, so a
/// create cannot be deferred behind deletions that settle meanwhile.
/// Entries are TAKEN by the response, or by the request's N3 exhaustion, so
/// nothing waits on a Serving GW that does not answer.
#[derive(Default)]
struct DeleteBook {
    pending: HashMap<u32, PendingDelete>,
    deferred: HashMap<String, Vec<DeferredCreate>>,
}

impl DeleteBook {
    /// Whether a PDN connection of a replaced context of `imsi` is still to be deleted, or can
    /// still come up and be deleted then (#3703).
    fn outstanding_for(&self, imsi: &str) -> bool {
        self.pending
            .values()
            .any(|p| matches!(p, PendingDelete::Replaced { imsi: i } if i == imsi))
            || crate::moved_ue::late_answer_to_come(imsi)
    }
}

static DELETE_BOOK: OnceLock<Mutex<DeleteBook>> = OnceLock::new();

fn delete_book() -> &'static Mutex<DeleteBook> {
    DELETE_BOOK.get_or_init(|| Mutex::new(DeleteBook::default()))
}

/// The Delete Session Request at `seq` was answered or exhausted its
/// retransmissions: continue whatever waited on it.
pub fn on_delete_session_settled(ctx: &MmeContext, seq: u32) {
    let settled = {
        let Ok(mut book) = delete_book().lock() else {
            return;
        };
        book.pending.remove(&seq)
    };
    match settled {
        Some(PendingDelete::Detach(pending)) => {
            crate::nas_dispatch::on_detach_delete_answered(ctx, pending);
        }
        Some(PendingDelete::Replaced { imsi }) => send_deferred_creates(ctx, &imsi),
        None => {}
    }
}

/// Send the Create Session Requests held for `imsi`, unless one of the deletions they wait for
/// is still outstanding.
pub fn send_deferred_creates(ctx: &MmeContext, imsi: &str) {
    let creates = {
        let Ok(mut book) = delete_book().lock() else {
            return;
        };
        if book.outstanding_for(imsi) {
            return;
        }
        book.deferred.remove(imsi).unwrap_or_default()
    };
    for create in creates {
        crate::moved_ue::request_goes_out(create.sess_id);
        match send_create_session_request(ctx, create.enb_ue_id, create.sess_id, create.action) {
            Ok(_) => log::info!(
                "session {}: the replaced context's Delete Session Requests settled; Create \
                 Session Request sent",
                create.sess_id
            ),
            Err(e) => {
                log::error!(
                    "session {}: deferred Create Session Request not sent: {e}",
                    create.sess_id
                );
                crate::moved_ue::answered(ctx, create.sess_id, None);
            }
        }
    }
}

/// Hold the Create Session Request for `sess_id` while Delete Session Requests
/// of a context `imsi`'s re-attach replaced are unanswered; it is sent when
/// they settle ([`on_delete_session_settled`]). `false`: nothing outstanding,
/// send it now.
///
/// The hold is bounded by T3 × N3 (12 s by default) when the Serving GW does not
/// answer, which is inside the UE's T3410 (15 s, TS 24.301 §5.5.1.2.6) for an
/// attach.
pub fn defer_create_while_replaced(
    imsi: &str,
    mme_ue_id: u64,
    enb_ue_id: u64,
    sess_id: u64,
    action: GtpCreateAction,
) -> bool {
    let Ok(mut book) = delete_book().lock() else {
        return false;
    };
    let outstanding = book.outstanding_for(imsi);
    if outstanding {
        book.deferred
            .entry(imsi.to_string())
            .or_default()
            .push(DeferredCreate {
                mme_ue_id,
                enb_ue_id,
                sess_id,
                action,
            });
    }
    outstanding
}

/// Whether a Delete Session Request of `mme_ue_id`'s detach is still unanswered.
pub fn detach_deletes_outstanding(mme_ue_id: u64) -> bool {
    delete_book()
        .lock()
        .map(|book| {
            book.pending
                .values()
                .any(|p| matches!(p, PendingDelete::Detach(d) if d.mme_ue_id == mme_ue_id))
        })
        .unwrap_or(false)
}

/// How many Create Session Requests are held for `imsi`. Test-only; callers
/// hold [`S11_TEST_LOCK`].
#[cfg(test)]
pub(crate) fn creates_held_for_test(imsi: &str) -> usize {
    delete_book()
        .lock()
        .map(|book| book.deferred.get(imsi).map_or(0, Vec::len))
        .unwrap_or(0)
}

/// Forget what waits on behalf of `mme_ue_id`: its detach's Delete Session
/// records, and any Create Session Request of it held behind a replaced
/// context's deletions. Called when the context is removed
/// (`MmeContext::mme_ue_remove`).
pub fn forget_ue(mme_ue_id: u64) {
    crate::moved_ue::forget(mme_ue_id);
    crate::handover_from_5gs::forget(mme_ue_id);
    if let Ok(mut book) = delete_book().lock() {
        book.pending
            .retain(|_, p| !matches!(p, PendingDelete::Detach(d) if d.mme_ue_id == mme_ue_id));
        book.deferred.retain(|_, creates| {
            creates.retain(|c| c.mme_ue_id != mme_ue_id);
            !creates.is_empty()
        });
    }
}

/// Delete Session Requests sent to the Serving GW (#1103).
pub static DELETE_SESSION_REQUESTS_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Delete Session Responses received, Request accepted.
pub static DELETE_SESSION_ACCEPTED_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Delete Session Responses received with any other cause.
pub static DELETE_SESSION_REJECTED_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Delete Session Requests the Serving GW never answered (N3 exhausted).
pub static DELETE_SESSION_TIMEOUTS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Prometheus lines for the Delete Session counters (#1103).
pub fn render_delete_session_metrics() -> String {
    format!(
        "# HELP mme_s11_delete_session_requests_total Delete Session Requests sent to the \
         Serving GW\n\
         # TYPE mme_s11_delete_session_requests_total counter\n\
         mme_s11_delete_session_requests_total {}\n\
         # HELP mme_s11_delete_session_responses_total Delete Session Responses received, by \
         result\n\
         # TYPE mme_s11_delete_session_responses_total counter\n\
         mme_s11_delete_session_responses_total{{result=\"accepted\"}} {}\n\
         mme_s11_delete_session_responses_total{{result=\"rejected\"}} {}\n\
         # HELP mme_s11_delete_session_timeouts_total Delete Session Requests the Serving GW \
         never answered (N3 exhausted); the PDN connections were released locally\n\
         # TYPE mme_s11_delete_session_timeouts_total counter\n\
         mme_s11_delete_session_timeouts_total {}\n",
        DELETE_SESSION_REQUESTS_TOTAL.load(Ordering::Relaxed),
        DELETE_SESSION_ACCEPTED_TOTAL.load(Ordering::Relaxed),
        DELETE_SESSION_REJECTED_TOTAL.load(Ordering::Relaxed),
        DELETE_SESSION_TIMEOUTS_TOTAL.load(Ordering::Relaxed),
    )
}

pub fn send_create_bearer_response(
    ctx: &MmeContext,
    bearer_id: u64,
    cause_value: GtpCause,
    peer: SocketAddr,
    sequence_number: u32,
) -> GtpPathResult<()> {
    log::debug!("Sending Create Bearer Response");

    let bearer = ctx
        .bearer_find_by_id(bearer_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let mme_ue = ctx
        .mme_ue_find_by_id(bearer.mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;

    // A TRIGGERED message: it must echo the sequence number of the request it
    // answers and go back to the peer that sent it (TS 29.274 §7.6). Both are
    // supplied by the caller, because only the receive path knows them.
    let msg = s11_build::build_create_bearer_response(
        &bearer,
        &mme_ue,
        &sgw_ue,
        cause_value,
        sequence_number,
    )
    .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    send_response_to(peer, &msg)?;
    // #1015: an accepted Create Bearer Response gives the Serving GW the new
    // bearer's eNB S1-U F-TEID (TS 29.274 Table 7.2.4-2).
    if matches!(cause_value, GtpCause::RequestAccepted) && bearer.enb_s1u_teid != 0 {
        if let Some(b) = ctx.bearer_pool.write().unwrap().get_mut(&bearer_id) {
            b.enb_s1u_at_sgw = Some((bearer.enb_s1u_teid, bearer.enb_s1u_ip.clone()));
        }
    }
    Ok(())
}

pub fn send_update_bearer_response(
    ctx: &MmeContext,
    bearer_id: u64,
    cause_value: GtpCause,
    peer: SocketAddr,
    sequence_number: u32,
) -> GtpPathResult<()> {
    log::debug!("Sending Update Bearer Response");

    let bearer = ctx
        .bearer_find_by_id(bearer_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let mme_ue = ctx
        .mme_ue_find_by_id(bearer.mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;

    // A TRIGGERED message: it must echo the sequence number of the request it
    // answers and go back to the peer that sent it (TS 29.274 §7.6). Both are
    // supplied by the caller, because only the receive path knows them.
    let msg = s11_build::build_update_bearer_response(
        &bearer,
        &mme_ue,
        &sgw_ue,
        cause_value,
        sequence_number,
    )
    .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    send_response_to(peer, &msg)
}

pub fn send_delete_bearer_response(
    ctx: &MmeContext,
    bearer_id: u64,
    cause_value: GtpCause,
    peer: SocketAddr,
    sequence_number: u32,
) -> GtpPathResult<()> {
    log::debug!("Sending Delete Bearer Response");

    let bearer = ctx
        .bearer_find_by_id(bearer_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let mme_ue = ctx
        .mme_ue_find_by_id(bearer.mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;

    // A TRIGGERED message: it must echo the sequence number of the request it
    // answers and go back to the peer that sent it (TS 29.274 §7.6). Both are
    // supplied by the caller, because only the receive path knows them.
    let msg = s11_build::build_delete_bearer_response(
        &bearer,
        &mme_ue,
        &sgw_ue,
        cause_value,
        sequence_number,
    )
    .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    send_response_to(peer, &msg)
}

pub fn send_release_access_bearers_request(
    ctx: &MmeContext,
    enb_ue_id: u64,
    mme_ue_id: u64,
    action: GtpReleaseAction,
) -> GtpPathResult<GtpXactData> {
    log::debug!("Sending Release Access Bearers Request");

    let mme_ue = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;

    // An INITIAL message, so its sequence number comes from the transaction layer.
    // `ctx.next_pool_id() as u32` was a POOL INDEX in the sequence position — it
    // collides with every other pool allocation and means nothing to the peer.
    let seq = sequence()?;
    let msg = s11_build::build_release_access_bearers_request(sgw_ue.sgw_s11_teid, seq);
    let xact_id = ctx.next_pool_id();
    send_to_sgwc(ctx, &msg, xact_id)?;

    Ok(GtpXactData {
        xact_id,
        release_action: Some(action),
        local_teid: mme_ue.mme_s11_teid,
        enb_ue_id,
        ..Default::default()
    })
}

/// The eNB S1-U F-TEIDs one Modify Bearer Request carried, by EBI.
type SentEnbEndpoints = Vec<(u8, u32, crate::context::IpAddr)>;

/// Every Modify Bearer Request still waiting for its response, by sequence
/// number: the UE and the eNB S1-U F-TEIDs it gave the Serving GW (#1015).
/// The accepted response records them on the bearers
/// ([`MmeBearer::enb_s1u_at_sgw`](crate::context::MmeBearer::enb_s1u_at_sgw)),
/// and while a record is here the UE has a Modify Bearer Request in flight.
static PENDING_MBR_ENDPOINTS: OnceLock<Mutex<HashMap<u32, (u64, SentEnbEndpoints)>>> =
    OnceLock::new();

fn pending_mbr_endpoints() -> &'static Mutex<HashMap<u32, (u64, SentEnbEndpoints)>> {
    PENDING_MBR_ENDPOINTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Record, before the send (the #359 lesson), the eNB S1-U F-TEIDs the Modify
/// Bearer Request at `seq` carries for `mme_ue_id`.
fn record_mbr_endpoints(seq: u32, mme_ue_id: u64, bearers: &[&crate::context::MmeBearer]) {
    let sent = bearers
        .iter()
        .map(|b| (b.ebi, b.enb_s1u_teid, b.enb_s1u_ip.clone()))
        .collect();
    pending_mbr_endpoints()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(seq, (mme_ue_id, sent));
}

/// Forget the Modify Bearer Request at `seq` (unsent, or unanswered after N3).
fn drop_mbr_endpoints(seq: u32) {
    crate::without_n26::forget(seq);
    pending_mbr_endpoints()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&seq);
}

/// Whether `mme_ue_id` has a Modify Bearer Request the Serving GW has not
/// answered yet (#1015): until it has, the Serving GW may lack the eNB's S1-U
/// F-TEIDs for a reason that is not a failure.
pub fn modify_bearer_in_flight(mme_ue_id: u64) -> bool {
    pending_mbr_endpoints()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .any(|(ue, _)| *ue == mme_ue_id)
}

/// The Modify Bearer Response at `seq` (TS 29.274 §7.2.8): the eNB S1-U
/// F-TEIDs its request carried are now the Serving GW's, for every bearer it
/// accepted (#1015). Request accepted (16) covers each bearer that has no
/// Cause of its own; Request accepted partially (17) only the bearers whose own
/// Cause is 16 (Table 7.2.8-1). A bearer marked for removal is not held.
pub fn confirm_mbr_endpoints(
    ctx: &MmeContext,
    seq: u32,
    data: &crate::s11_handler::ModifyBearerResponseData,
) {
    use nextgcore_gtp::v2::cause::{REQUEST_ACCEPTED as ACCEPTED, REQUEST_ACCEPTED_PARTIALLY};
    let Some((mme_ue_id, sent)) = pending_mbr_endpoints()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&seq)
    else {
        return;
    };
    if data.cause != ACCEPTED && data.cause != REQUEST_ACCEPTED_PARTIALLY {
        return;
    }
    for (ebi, teid, ip) in sent {
        if data.bearers_marked_for_removal.contains(&ebi) {
            continue;
        }
        let own = data
            .bearer_contexts
            .iter()
            .find(|b| b.ebi == ebi)
            .and_then(|b| b.cause);
        let held = match own {
            Some(c) => c == ACCEPTED,
            None => data.cause == ACCEPTED,
        };
        if !held {
            continue;
        }
        // #1023 review: the bearer by its (UE, EBI) key, then the pool entry by
        // id, rather than a scan of every bearer under the write lock.
        let Some(id) = ctx.bearer_of_ue_by_ebi(mme_ue_id, ebi) else {
            continue;
        };
        if let Some(b) = ctx.bearer_pool.write().unwrap().get_mut(&id) {
            b.enb_s1u_at_sgw = Some((teid, ip));
        }
    }
}

/// The S1 releases (TS 23.401 §5.3.5) waiting for their Release Access Bearers
/// Response before the UE CONTEXT RELEASE COMMAND goes (step 5), by sequence
/// number: the eNB UE context to release (#956).
static PENDING_S1_RELEASES: OnceLock<Mutex<HashMap<u32, u64>>> = OnceLock::new();

fn pending_s1_releases() -> &'static Mutex<HashMap<u32, u64>> {
    PENDING_S1_RELEASES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Take the eNB UE context the Release Access Bearers Request at `seq` was for.
pub fn take_pending_s1_release(seq: u32) -> Option<u64> {
    pending_s1_releases().lock().ok()?.remove(&seq)
}

/// S1 release, TS 23.401 §5.3.5 step 2 (#956): the MME tells the Serving GW to
/// release the UE's S1-U bearers (it then buffers downlink and sends a Downlink
/// Data Notification), and forgets the eNB's S1-U endpoints itself, the UE going
/// ECM-IDLE. The UE CONTEXT RELEASE COMMAND for `enb_ue_id` waits for the
/// response (step 5, `take_pending_s1_release`). Returns the sequence number.
pub fn release_access_bearers_for_s1_release(
    ctx: &MmeContext,
    enb_ue_id: u64,
    mme_ue_id: u64,
) -> GtpPathResult<u32> {
    let mme_ue = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    if sgw_ue.sgw_s11_teid == 0 {
        return Err(GtpPathError::InvalidState(
            "no S11 session at the Serving GW".to_string(),
        ));
    }
    let seq = sequence()?;
    let msg = s11_build::build_release_access_bearers_request(sgw_ue.sgw_s11_teid, seq);
    // Recorded before the send (#359): the response can race `send_to`.
    if let Ok(mut map) = pending_s1_releases().lock() {
        map.insert(seq, enb_ue_id);
    }
    if let Err(e) = send_to_sgwc(ctx, &msg, enb_ue_id) {
        take_pending_s1_release(seq);
        return Err(e);
    }
    clear_enb_endpoints(ctx, mme_ue_id);
    Ok(seq)
}

/// Forget the eNB S1-U endpoints of every bearer of `mme_ue_id`: the S1-U
/// bearers are released (TS 23.401 §5.3.5) and the next Initial Context Setup
/// brings new ones.
pub fn clear_enb_endpoints(ctx: &MmeContext, mme_ue_id: u64) {
    let mut pool = ctx.bearer_pool.write().unwrap();
    for b in pool.values_mut().filter(|b| b.mme_ue_id == mme_ue_id) {
        b.enb_s1u_teid = 0;
        b.enb_s1u_ip = Default::default();
        // The Release Access Bearers Request releases them at the Serving GW.
        b.enb_s1u_at_sgw = None;
    }
}

/// Downlink Data Notification Failure Indication to the Serving GW of
/// `mme_ue_id` (TS 29.274 §7.2.11.3, TS 23.401 §5.3.4.3 step 3a, #956). An
/// initial message with no response, so it is sent once and not retransmitted.
pub fn send_downlink_data_notification_failure_indication(
    ctx: &MmeContext,
    mme_ue_id: u64,
    cause: GtpCause,
) -> GtpPathResult<()> {
    let mme_ue = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let seq = sequence()?;
    let msg = s11_build::build_downlink_data_notification_failure_indication(
        sgw_ue.sgw_s11_teid,
        seq,
        cause,
    )
    .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    #[cfg(test)]
    if let Some((server, peer)) = test_route(Some(ctx)) {
        return server
            .send_response(peer, &msg)
            .map_err(GtpPathError::SocketError);
    }
    let server =
        server().ok_or_else(|| GtpPathError::SocketError("no S11 socket bound".to_string()))?;
    let peer = *ctx
        .sgwc_list
        .first()
        .ok_or_else(|| GtpPathError::InvalidState("no Serving GW configured".to_string()))?;
    server
        .send_response(peer, &msg)
        .map_err(GtpPathError::SocketError)
}

/// Modify Bearer Request for the bearers of `mme_ue_id` the eNB set up (a
/// non-zero eNB S1-U TEID), after the Initial Context Setup of a SERVICE
/// REQUEST (TS 23.401 §5.3.4.1 step 8, #956). Returns the sequence number.
pub fn send_modify_bearer_request_for_service_request(
    ctx: &MmeContext,
    mme_ue_id: u64,
) -> GtpPathResult<u32> {
    modify_bearers(ctx, mme_ue_id, false, |b| b.enb_s1u_teid != 0)
}

/// Modify Bearer Request for the default bearer `ebi` of a further PDN connection (#3778, TS
/// 23.401 §5.10.2 step 13). Returns the sequence number.
pub fn send_modify_bearer_request_for_bearer(
    ctx: &MmeContext,
    mme_ue_id: u64,
    ebi: u8,
) -> GtpPathResult<u32> {
    modify_bearers(ctx, mme_ue_id, true, |b| {
        b.ebi == ebi && b.enb_s1u_teid != 0
    })
}

/// `is_new`: it is the first one of a PDN connection.
fn modify_bearers(
    ctx: &MmeContext,
    mme_ue_id: u64,
    is_new: bool,
    which: impl Fn(&crate::context::MmeBearer) -> bool,
) -> GtpPathResult<u32> {
    let mme_ue = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let bearers: Vec<crate::context::MmeBearer> = bearers_of_ue(ctx, mme_ue_id)
        .into_iter()
        .filter(which)
        .collect();
    if bearers.is_empty() {
        return Err(GtpPathError::InvalidState(
            "no bearer was set up by the eNB".to_string(),
        ));
    }
    let refs: Vec<&crate::context::MmeBearer> = bearers.iter().collect();
    let seq = sequence()?;
    let mut msg = s11_build::build_modify_bearer_request(&mme_ue, &sgw_ue, &refs, &[], seq)
        .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    record_mbr_endpoints(seq, mme_ue_id, &refs);
    if is_new {
        crate::without_n26::indicate(ctx, mme_ue_id, &bearers, seq, &mut msg);
    }
    if let Err(e) = send_to_sgwc(ctx, &msg, mme_ue_id) {
        drop_mbr_endpoints(seq);
        return Err(e);
    }
    Ok(seq)
}

pub fn send_release_all_ue_in_enb(
    ctx: &MmeContext,
    enb_id: u64,
    action: GtpReleaseAction,
) -> GtpPathResult<Vec<GtpXactData>> {
    log::debug!("Sending Release All UE in eNB");

    let enb = ctx
        .enb_find_by_id(enb_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let mut xacts = Vec::new();

    for enb_ue_id in &enb.enb_ue_list {
        if let Some(enb_ue) = ctx.enb_ue_find_by_id(*enb_ue_id) {
            if ctx.mme_ue_find_by_id(enb_ue.mme_ue_id).is_some() {
                let xact =
                    send_release_access_bearers_request(ctx, *enb_ue_id, enb_ue.mme_ue_id, action)?;
                xacts.push(xact);
            }
        }
    }
    Ok(xacts)
}

pub fn send_downlink_data_notification_ack(
    ctx: &MmeContext,
    bearer_id: u64,
    cause_value: GtpCause,
    sequence_number: u32,
) -> GtpPathResult<()> {
    log::debug!("Sending Downlink Data Notification Ack");

    let bearer = ctx
        .bearer_find_by_id(bearer_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let mme_ue = ctx
        .mme_ue_find_by_id(bearer.mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;

    let peer = *ctx
        .sgwc_list
        .first()
        .ok_or_else(|| GtpPathError::InvalidState("no Serving GW peer configured".to_string()))?;
    send_downlink_data_notification_ack_to(peer, sgw_ue.sgw_s11_teid, sequence_number, cause_value)
}

/// Answer a Downlink Data Notification, echoing its sequence number (TS 29.274
/// §7.2.11).
///
/// The Ack is a TRIGGERED message. `ctx.next_pool_id() as u32` used to occupy the
/// sequence position, which is a pool index: even had the message been transmitted,
/// the SGW-C could not have matched it to the notification it answered.
pub fn send_downlink_data_notification_ack_to(
    peer: SocketAddr,
    teid: u32,
    sequence_number: u32,
    cause_value: GtpCause,
) -> GtpPathResult<()> {
    let msg = s11_build::build_downlink_data_notification_ack(teid, sequence_number, cause_value)
        .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    send_response_to(peer, &msg)
}

pub fn send_create_indirect_data_forwarding_tunnel_request(
    ctx: &MmeContext,
    enb_ue_id: u64,
    mme_ue_id: u64,
) -> GtpPathResult<GtpXactData> {
    log::debug!("Sending Create Indirect Data Forwarding Tunnel Request");

    let mme_ue = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;

    let bearers = bearers_of_ue(ctx, mme_ue_id);
    let bearer_refs: Vec<&crate::context::MmeBearer> = bearers.iter().collect();
    let seq = sequence()?;
    let msg = s11_build::build_create_indirect_data_forwarding_tunnel_request(
        &mme_ue,
        &sgw_ue,
        &bearer_refs,
        seq,
    )
    .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    let xact_id = ctx.next_pool_id();
    send_to_sgwc(ctx, &msg, xact_id)?;

    Ok(GtpXactData {
        xact_id,
        local_teid: mme_ue.mme_s11_teid,
        enb_ue_id,
        ..Default::default()
    })
}

pub fn send_delete_indirect_data_forwarding_tunnel_request(
    ctx: &MmeContext,
    enb_ue_id: u64,
    mme_ue_id: u64,
    action: DeleteIndirectAction,
) -> GtpPathResult<GtpXactData> {
    log::debug!("Sending Delete Indirect Data Forwarding Tunnel Request");

    let mme_ue = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;

    Ok(GtpXactData {
        xact_id: ctx.next_pool_id(),
        delete_indirect_action: Some(action),
        local_teid: mme_ue.gn.mme_gn_teid,
        enb_ue_id,
        ..Default::default()
    })
}

/// Send the UE's Bearer Resource Command to the Serving GW (#1282, TS 23.401 §5.4.5
/// step 2, TS 29.274 §7.2.5). Returns its sequence number: a Command's has the
/// most significant bit set (§7.6), and its triggered message (a Create, Update or
/// Delete Bearer Request, or a Bearer Resource Failure Indication) carries it back.
pub fn send_bearer_resource_command(
    ctx: &MmeContext,
    mme_ue_id: u64,
    params: &s11_build::BearerResourceCommandParams<'_>,
) -> GtpPathResult<u32> {
    log::debug!("Sending Bearer Resource Command");

    let mme_ue = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;

    let seq = command_sequence()?;
    let msg = s11_build::build_bearer_resource_command(&sgw_ue, params, seq)
        .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    let xact_id = ctx.next_pool_id() | GTP_CMD_XACT_ID_FLAG;
    send_to_sgwc(ctx, &msg, xact_id)?;
    Ok(seq)
}

// ============================================================================
// E-UTRAN initiated E-RAB modification (#584, TS 23.401 §5.4.7)
// ============================================================================

/// An E-RAB MODIFICATION CONFIRM waiting for the Modify Bearer Response that
/// decides it (TS 23.401 §5.4.7 steps 2-5).
///
/// The confirm reports, per E-RAB, whether the core switched it (step 5), and
/// only the Serving GW's answer says so. Keyed by the Modify Bearer Request's
/// sequence number and TAKEN by the response, the shape `PENDING_CREATES` has
/// and for the same reasons.
#[derive(Debug, Clone)]
pub struct PendingErabModification {
    /// eNB pool id the confirm goes to.
    pub enb_id: u64,
    /// The confirm as it reads if the Serving GW accepts.
    pub confirm: crate::s1ap_gen::ErabModificationConfirm,
    /// `notify` IEs of the indication, for the confirm's diagnostics.
    pub notify: Vec<crate::s1ap_gen::DiagnosedIe>,
    /// The UE, and the new eNB endpoint of each E-RAB to modify: written to
    /// the bearer contexts only for the bearers the Serving GW accepts (#736),
    /// so the MME never names an endpoint the SGW does not use.
    pub mme_ue_id: u64,
    pub switched: Vec<SwitchedBearer>,
}

static PENDING_ERAB_MODIFICATIONS: OnceLock<Mutex<HashMap<u32, PendingErabModification>>> =
    OnceLock::new();

fn pending_erab_modifications() -> &'static Mutex<HashMap<u32, PendingErabModification>> {
    PENDING_ERAB_MODIFICATIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Take the pending E-RAB modification the Modify Bearer Request at `seq` was
/// sent for, if any.
pub fn take_pending_erab_modification(seq: u32) -> Option<PendingErabModification> {
    pending_erab_modifications().lock().ok()?.remove(&seq)
}

/// Record a pending E-RAB modification without sending. Test-only; declared
/// beside the map, callers hold [`S11_TEST_LOCK`].
#[cfg(test)]
pub(crate) fn record_pending_erab_modification_for_test(
    seq: u32,
    pending: PendingErabModification,
) {
    if let Ok(mut map) = pending_erab_modifications().lock() {
        map.insert(seq, pending);
    }
}

/// Send the Modify Bearer Request of an E-UTRAN initiated E-RAB modification
/// (TS 23.401 §5.4.7 step 2) for the bearers of `pending.switched`, carrying
/// their NEW eNB endpoints from that list (the bearer contexts are written only
/// when the Serving GW accepts them, #736), and park `pending` until the
/// response arrives. Returns the request's sequence number.
pub fn send_modify_bearer_request_for_erab_modification(
    ctx: &MmeContext,
    pending: PendingErabModification,
) -> GtpPathResult<u32> {
    let mme_ue_id = pending.mme_ue_id;
    let mme_ue = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    // Copies carrying the new endpoints: the bearer contexts keep the old ones
    // until the Serving GW accepts (#736).
    let bearers: Vec<crate::context::MmeBearer> = bearers_of_ue(ctx, mme_ue_id)
        .into_iter()
        .filter_map(|mut b| {
            let new = pending.switched.iter().find(|s| s.ebi == b.ebi)?;
            b.enb_s1u_teid = new.teid;
            b.enb_s1u_ip = new.ip.clone();
            Some(b)
        })
        .collect();
    let bearer_refs: Vec<&crate::context::MmeBearer> = bearers.iter().collect();
    let seq = sequence()?;
    let msg = s11_build::build_modify_bearer_request(&mme_ue, &sgw_ue, &bearer_refs, &[], seq)
        .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    // Recorded before the send (the #359 lesson): a response can race the
    // return of `send_to`.
    record_mbr_endpoints(seq, mme_ue_id, &bearer_refs);
    if let Ok(mut map) = pending_erab_modifications().lock() {
        map.insert(seq, pending);
    }
    if let Err(e) = send_to_sgwc(ctx, &msg, ctx.next_pool_id()) {
        drop_mbr_endpoints(seq);
        take_pending_erab_modification(seq);
        return Err(e);
    }
    Ok(seq)
}

// ============================================================================
// Handover completion: Path Switch and Handover Notify (#730, TS 23.401
// §5.5.1.1.2 steps 2-5, §5.5.1.2.2 steps 16-17)
// ============================================================================

/// The new downlink endpoint the target eNB gave one bearer.
#[derive(Debug, Clone, Default)]
pub struct SwitchedBearer {
    /// EPS Bearer ID (= E-RAB ID).
    pub ebi: u8,
    /// The target eNB's S1-U TEID.
    pub teid: u32,
    /// The target eNB's S1-U address.
    pub ip: crate::context::IpAddr,
}

/// What a handover's Modify Bearer Request was for. `Debug` is manual: the
/// X2 variant carries the derived NH key, which must never reach a log (#861).
#[derive(Clone)]
pub enum HandoverModifyKind {
    /// X2 handover: the PATH SWITCH REQUEST ACKNOWLEDGE (or FAILURE) waits on
    /// the response (TS 23.401 §5.5.1.1.2 step 5).
    PathSwitch {
        /// eNB pool id the answer goes to (the target eNB).
        enb_id: u64,
        mme_ue_s1ap_id: u32,
        enb_ue_s1ap_id: u32,
        /// The {NCC, NH} pair derived for the acknowledge (TS 33.401 §7.2.8.4.4).
        ncc: u8,
        nh: [u8; 32],
        /// E-RABs already known to be released when the request went out: absent
        /// from, or unknown in, the E-RAB To Be Switched DL List.
        released: Vec<nextgcore_s1ap::ErabItem>,
        /// `notify` IEs of the request, for the acknowledge's diagnostics.
        notify: Vec<crate::s1ap_gen::DiagnosedIe>,
    },
    /// S1 handover: HANDOVER NOTIFY has completed the radio side and nothing on
    /// S1 waits, but bearers the SGW refuses are still released (step 16).
    HandoverNotify {
        /// The target eNB, for an E-RAB RELEASE COMMAND naming refused bearers.
        enb_id: u64,
        mme_ue_s1ap_id: u32,
        enb_ue_s1ap_id: u32,
        /// Every E-RAB the target admitted (HANDOVER REQUEST ACKNOWLEDGE),
        /// before the bearers of PDN connections whose default bearer it did
        /// not admit were dropped from the request: the target holds a radio
        /// bearer for each, so any the core releases goes in the E-RAB RELEASE
        /// COMMAND (#730 review N1).
        admitted: Vec<u8>,
    },
}

impl std::fmt::Debug for HandoverModifyKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PathSwitch {
                enb_id,
                mme_ue_s1ap_id,
                enb_ue_s1ap_id,
                ncc,
                nh: _,
                released,
                notify,
            } => f
                .debug_struct("PathSwitch")
                .field("enb_id", enb_id)
                .field("mme_ue_s1ap_id", mme_ue_s1ap_id)
                .field("enb_ue_s1ap_id", enb_ue_s1ap_id)
                .field("ncc", ncc)
                .field("nh", &"<redacted>")
                .field("released", released)
                .field("notify", notify)
                .finish(),
            Self::HandoverNotify {
                enb_id,
                mme_ue_s1ap_id,
                enb_ue_s1ap_id,
                admitted,
            } => f
                .debug_struct("HandoverNotify")
                .field("enb_id", enb_id)
                .field("mme_ue_s1ap_id", mme_ue_s1ap_id)
                .field("enb_ue_s1ap_id", enb_ue_s1ap_id)
                .field("admitted", admitted)
                .finish(),
        }
    }
}

/// A handover's Modify Bearer Request waiting for its response, keyed by the
/// request's sequence number and TAKEN by the response or by N3 exhaustion: the
/// shape `PENDING_ERAB_MODIFICATIONS` has.
#[derive(Debug, Clone)]
pub struct PendingHandoverModification {
    pub mme_ue_id: u64,
    /// The bearers the request asked the SGW to switch. Written to the MME's
    /// bearer contexts only for those the SGW accepts.
    pub switched: Vec<SwitchedBearer>,
    /// EBIs of bearers the handover already lost when the request went out: an
    /// X2 target left them out of its E-RAB To Be Switched DL List (implicitly
    /// released, TS 36.413 §8.4.4.2), or an S1 target did not admit them.
    pub omitted: Vec<u8>,
    pub kind: HandoverModifyKind,
}

static PENDING_HANDOVER_MODIFICATIONS: OnceLock<Mutex<HashMap<u32, PendingHandoverModification>>> =
    OnceLock::new();

fn pending_handover_modifications() -> &'static Mutex<HashMap<u32, PendingHandoverModification>> {
    PENDING_HANDOVER_MODIFICATIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Take the handover the Modify Bearer Request at `seq` was sent for, if any.
pub fn take_pending_handover_modification(seq: u32) -> Option<PendingHandoverModification> {
    pending_handover_modifications()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&seq)
}

/// Whether a handover's Modify Bearer Request is outstanding for `mme_ue_id`.
pub fn handover_modification_pending(mme_ue_id: u64) -> bool {
    pending_handover_modifications()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .any(|p| p.mme_ue_id == mme_ue_id)
}

/// Pending handover modifications. Test-only; declared beside the map, callers
/// hold [`S11_TEST_LOCK`].
#[cfg(test)]
pub(crate) fn pending_handover_modifications_for_test() -> usize {
    pending_handover_modifications()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .len()
}

/// Send the Modify Bearer Request that tells the Serving GW the target eNB's
/// S1-U F-TEIDs after a handover (TS 23.401 §5.5.1.1.2 step 2, §5.5.1.2.2 step
/// 16), and park `pending` until the response. The MME's bearer contexts are
/// NOT changed here: the request carries copies with the new endpoints.
/// Returns the request's sequence number.
pub fn send_modify_bearer_request_for_handover(
    ctx: &MmeContext,
    pending: PendingHandoverModification,
) -> GtpPathResult<u32> {
    let mme_ue = ctx
        .mme_ue_find_by_id(pending.mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let bearers: Vec<crate::context::MmeBearer> = bearers_of_ue(ctx, pending.mme_ue_id)
        .into_iter()
        .filter_map(|mut b| {
            let new = pending.switched.iter().find(|s| s.ebi == b.ebi)?;
            b.enb_s1u_teid = new.teid;
            b.enb_s1u_ip = new.ip.clone();
            Some(b)
        })
        .collect();
    let bearer_refs: Vec<&crate::context::MmeBearer> = bearers.iter().collect();
    let seq = sequence()?;
    // The omitted bearers go as "Bearer Contexts to be removed" (Table 7.2.7-1,
    // NOTE 3): the SGW learns that the MME removes them by a separate procedure.
    let build_error = |e: s11_build::S11BuildError| GtpPathError::BuildError(e.to_string());
    let mut msg = s11_build::build_modify_bearer_request(
        &mme_ue,
        &sgw_ue,
        &bearer_refs,
        &pending.omitted,
        seq,
    )
    .map_err(build_error)?;
    // #3706: with this request the PDN GW hears that the UE is here, and where.
    if (ctx.enb_ue_find_by_id(mme_ue.enb_ue_id)).is_some_and(|enb_ue| enb_ue.came_from_5gs()) {
        msg.add_ie(s11_build::uli_ie(&mme_ue).map_err(build_error)?);
    }
    // Recorded before the send (the #359 lesson): a response can race the
    // return of `send_to`.
    record_mbr_endpoints(seq, pending.mme_ue_id, &bearer_refs);
    pending_handover_modifications()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(seq, pending);
    if let Err(e) = send_to_sgwc(ctx, &msg, ctx.next_pool_id()) {
        drop_mbr_endpoints(seq);
        take_pending_handover_modification(seq);
        return Err(e);
    }
    Ok(seq)
}

// ============================================================================
// Location change reporting (#593, TS 23.401 §5.9.2)
// ============================================================================

/// Change Notification Requests waiting for their response, keyed by S11
/// sequence number: the PDN connection each one reported, so the response's
/// Change Reporting Action lands on the right one. Taken by the response, the
/// shape `PENDING_ERAB_MODIFICATIONS` has.
static PENDING_CHANGE_NOTIFICATIONS: OnceLock<Mutex<HashMap<u32, u64>>> = OnceLock::new();

fn pending_change_notifications() -> &'static Mutex<HashMap<u32, u64>> {
    PENDING_CHANGE_NOTIFICATIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Take the session the Change Notification Request at `seq` reported.
/// Whether a Change Notification at `seq` is still parked. Test/diagnostic.
#[cfg(test)]
pub fn change_notification_pending(seq: u32) -> bool {
    pending_change_notifications()
        .lock()
        .map(|m| m.contains_key(&seq))
        .unwrap_or(false)
}

pub fn take_pending_change_notification(seq: u32) -> Option<u64> {
    pending_change_notifications().lock().ok()?.remove(&seq)
}

/// Change Notification Requests built for sending, newest last. Test-only;
/// declared beside the map it shadows, callers hold [`S11_TEST_LOCK`]. A test of
/// the S1 side cannot install the process-wide S11 server (a `OnceLock` owned by
/// `nas_dispatch`'s test), so this is how it sees what the handler sent.
#[cfg(test)]
pub(crate) static CHANGE_NOTIFICATIONS_BUILT: Mutex<Vec<Gtp2Message>> = Mutex::new(Vec::new());

/// Build the Change Notification Request for PDN connection `sess_id` of
/// `mme_ue_id` (TS 29.274 §7.3.14), numbered `seq`.
pub fn change_notification_request(
    ctx: &MmeContext,
    mme_ue_id: u64,
    sess_id: u64,
    seq: u32,
) -> GtpPathResult<Gtp2Message> {
    let mme_ue = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sess = ctx
        .sess_find_by_id(sess_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let lbi = default_bearer_ebi(ctx, &sess).ok_or_else(|| {
        GtpPathError::InvalidState(format!("session {sess_id} has no default bearer"))
    })?;
    let msg = s11_build::build_change_notification_request(&mme_ue, &sgw_ue, &sess, lbi, seq)
        .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    #[cfg(test)]
    if let Ok(mut built) = CHANGE_NOTIFICATIONS_BUILT.lock() {
        built.push(msg.clone());
    }
    Ok(msg)
}

/// Send the Change Notification Request for `sess_id` on `server` to `peer`
/// and park the session until the response (#593). Returns the sequence number.
pub fn send_change_notification_on(
    server: &GtpcServer,
    peer: SocketAddr,
    ctx: &MmeContext,
    mme_ue_id: u64,
    sess_id: u64,
) -> GtpPathResult<u32> {
    let seq = server.alloc_sequence();
    let msg = change_notification_request(ctx, mme_ue_id, sess_id, seq)?;
    // Recorded before the send (the #359 lesson): a response can race the
    // return of `send_to`.
    if let Ok(mut map) = pending_change_notifications().lock() {
        map.insert(seq, sess_id);
    }
    if let Err(e) = server.send_request(peer, &msg, sess_id) {
        take_pending_change_notification(seq);
        return Err(GtpPathError::SocketError(e));
    }
    Ok(seq)
}

/// Tell each PDN GW that asked for it where the UE now is (TS 23.401 §5.9.2):
/// one Change Notification Request per PDN connection in `sess_ids`, to the
/// configured Serving GW. Failures are logged per PDN connection.
pub fn send_change_notifications(ctx: &MmeContext, mme_ue_id: u64, sess_ids: &[u64]) {
    for sess_id in sess_ids {
        let sent = match (server(), ctx.sgwc_list.first()) {
            (Some(server), Some(peer)) => {
                send_change_notification_on(server, *peer, ctx, mme_ue_id, *sess_id)
            }
            _ => {
                // Still built, so a test of the S1 side sees what would go out.
                change_notification_request(ctx, mme_ue_id, *sess_id, 0).and(Err(
                    GtpPathError::SocketError(
                        "no S11 socket bound or no Serving GW peer configured".to_string(),
                    ),
                ))
            }
        };
        match sent {
            Ok(seq) => log::info!(
                "S11 Change Notification Request seq={seq} for UE {mme_ue_id} session {sess_id}"
            ),
            Err(e) => log::error!(
                "S11 Change Notification Request for UE {mme_ue_id} session {sess_id} not sent: \
                 {e:?}"
            ),
        }
    }
}

/// Send a Delete Bearer Command (TS 29.274 §7.2.17.1) for dedicated bearers the
/// eNB released (#584, TS 23.401 §5.4.4.2 step 2). Returns the sequence number.
pub fn send_delete_bearer_command(
    ctx: &MmeContext,
    mme_ue_id: u64,
    ebis: &[u8],
) -> GtpPathResult<u32> {
    let mme_ue = ctx
        .mme_ue_find_by_id(mme_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let sgw_ue = ctx
        .sgw_ue_find_by_id(mme_ue.sgw_ue_id)
        .ok_or(GtpPathError::ContextNotFound)?;
    let seq = command_sequence()?;
    let msg = s11_build::build_delete_bearer_command(&mme_ue, &sgw_ue, ebis, seq)
        .map_err(|e| GtpPathError::BuildError(e.to_string()))?;
    send_to_sgwc(ctx, &msg, ctx.next_pool_id() | GTP_CMD_XACT_ID_FLAG)
}

/// A sequence number from the transaction layer for an initial message.
///
/// Every builder wrote a literal `0` before #51, and two senders substituted
/// `ctx.next_pool_id()` — a pool index. TS 29.274 §7.6 requires one sequence number
/// per outstanding initial message, echoed in the response, so both spellings made
/// correlation impossible.
/// The bound S11 socket's address (in a test, the routed server's).
fn bound_s11_addr() -> Option<SocketAddr> {
    #[cfg(test)]
    if let Some((server, _)) = test_route(None) {
        return Some(server.local_addr());
    }
    server().map(|s| s.local_addr())
}

fn sequence() -> GtpPathResult<u32> {
    #[cfg(test)]
    if let Some((server, _)) = test_route(None) {
        return Ok(server.alloc_sequence());
    }
    server().map(|s| s.alloc_sequence()).ok_or_else(|| {
        GtpPathError::SocketError("no S11 socket bound: cannot allocate a sequence".to_string())
    })
}

/// A sequence number for a Command (Bearer Resource / Delete Bearer Command): the
/// most significant bit is set, TS 29.274 §7.6 (#727). [`sequence`] numbers never
/// have it.
fn command_sequence() -> GtpPathResult<u32> {
    #[cfg(test)]
    if let Some((server, _)) = test_route(None) {
        return Ok(server.alloc_command_sequence());
    }
    server().map(|s| s.alloc_command_sequence()).ok_or_else(|| {
        GtpPathError::SocketError("no S11 socket bound: cannot allocate a sequence".to_string())
    })
}

/// The bearers of one session, in EBI order.
fn bearers_of_session(
    ctx: &MmeContext,
    sess: &crate::context::MmeSess,
) -> Vec<crate::context::MmeBearer> {
    let mut bearers: Vec<crate::context::MmeBearer> = sess
        .bearer_list
        .iter()
        .filter_map(|id| ctx.bearer_find_by_id(*id))
        .collect();
    bearers.sort_by_key(|b| b.ebi);
    bearers
}

/// Every bearer of every session of one UE, in EBI order.
pub(crate) fn bearers_of_ue(ctx: &MmeContext, mme_ue_id: u64) -> Vec<crate::context::MmeBearer> {
    let Some(mme_ue) = ctx.mme_ue_find_by_id(mme_ue_id) else {
        return Vec::new();
    };
    let mut bearers: Vec<crate::context::MmeBearer> = mme_ue
        .sess_list
        .iter()
        .filter_map(|sess_id| ctx.sess_find_by_id(*sess_id))
        .flat_map(|sess| bearers_of_session(ctx, &sess))
        .collect();
    bearers.sort_by_key(|b| b.ebi);
    bearers
}

/// The EBI of a session's DEFAULT bearer — the lowest, since
/// `materialise_subscribed_sessions` allocates one default bearer per APN from the
/// bottom of the range (TS 24.007 §11.2.3.1.5 reserves 0-4).
///
/// `None` for a session with no bearers, which the caller reports rather than
/// falling back to a literal: TS 29.274 Table 7.2.9.1-1 makes the Linked EPS Bearer
/// ID mandatory and naming the wrong one tears down the wrong PDN connection.
fn default_bearer_ebi(ctx: &MmeContext, sess: &crate::context::MmeSess) -> Option<u8> {
    ctx.default_ebi(sess)
}

const GTP_CMD_XACT_ID_FLAG: u64 = 0x8000_0000_0000_0000;

#[cfg(test)]
mod tests {
    use super::*;

    fn lock_s11() -> std::sync::MutexGuard<'static, ()> {
        super::lock_s11()
    }

    #[test]
    fn test_gtp_path_state_default() {
        let state = GtpPathState::default();
        assert!(!state.initialized);
    }

    #[test]
    fn test_delete_indirect_action() {
        assert_ne!(
            DeleteIndirectAction::HandoverComplete,
            DeleteIndirectAction::HandoverCancel
        );
    }

    /// The restart counter must SURVIVE the restart it signals (TS 23.007 §18): a
    /// value that resets to the same number every start tells a peer nothing changed.
    #[test]
    fn the_restart_counter_advances_across_starts() {
        let dir = std::env::temp_dir().join(format!("mme-restart-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("counter");
        let _ = std::fs::remove_file(&path);

        assert_eq!(
            advance_persistent_restart_counter(&path),
            1,
            "a first start begins at 1"
        );
        assert_eq!(
            advance_persistent_restart_counter(&path),
            2,
            "the next start must ADVANCE, or the peer cannot detect the restart"
        );

        std::fs::write(&path, "not-a-number").expect("write");
        assert_eq!(
            advance_persistent_restart_counter(&path),
            1,
            "malformed contents fall back to 1 rather than panicking"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Install a server bound to an ephemeral port, with a stand-in SGW-C socket as
    /// its configured peer.
    ///
    /// The server is a real bound socket running its real receive and T3/N3 threads —
    /// the point of #51 is that these messages reach a wire, so a test that stubbed
    /// the transport would assert the half that already worked.
    fn spawn_server_and_peer(config: Gtp2XactConfig) -> (GtpcServer, UdpSocket, SocketAddr) {
        let peer = UdpSocket::bind("127.0.0.1:0").expect("peer bind");
        peer.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("peer timeout");
        let peer_addr = peer.local_addr().expect("peer addr");
        let server = GtpcServer::open("127.0.0.1:0", config, 7).expect("server bind");
        (server, peer, peer_addr)
    }

    /// #51 criterion 3: the Create Session Request carries every IE a conformant peer
    /// requires, asserted after a real round trip through the socket.
    ///
    /// The required set MIRRORS `sgwcd`'s `s11_parse.rs:85-120` — IMSI, RAT Type,
    /// Sender F-TEID, APN, and a Bearer Context with EBI and Bearer QoS. It is a
    /// mirrored list rather than a call into that parser because `sgwcd` is a binary
    /// with no lib target, so its `require()` is unreachable from here. See the spec's
    /// Ceilings.
    #[test]
    fn a_create_session_request_reaches_the_wire_with_every_mandatory_ie() {
        let _guard = lock_s11();
        let (server, peer, peer_addr) = spawn_server_and_peer(Gtp2XactConfig::default());

        // Build the message the way the sender does, from real context state.
        let mut mme_ue = crate::context::MmeUe {
            mme_s11_teid: 0x0000_1234,
            rat_type: s11_build::rat_type::EUTRAN,
            ..Default::default()
        };
        mme_ue.imsi_len = 8;
        mme_ue.imsi[..8].copy_from_slice(&[0x09, 0x91, 0x07, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let sess = crate::context::MmeSess {
            apn: "internet".to_string(),
            ..Default::default()
        };
        let sgw_ue = crate::context::SgwUe::default();
        let bearer = crate::context::MmeBearer {
            ebi: 5,
            qos: crate::context::Qos {
                qci: 9,
                arp: crate::context::Arp {
                    priority_level: 8,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        // The Sender F-TEID needs a configured local address; without one the builder
        // refuses rather than emitting a request missing a mandatory IE.
        let seq = server.alloc_sequence();
        let msg = s11_build::build_create_session_request(
            &sess,
            &mme_ue,
            &sgw_ue,
            GtpCreateAction::AttachRequest,
            seq,
            &[&bearer],
            server.local_addr(),
        )
        .expect("the CSR must build");
        server
            .send_request(peer_addr, &msg, 1)
            .expect("the CSR must reach the socket");

        let mut buf = [0u8; 4096];
        let (len, _) = peer.recv_from(&mut buf).expect("the peer must receive it");
        let mut bytes = Bytes::copy_from_slice(&buf[..len]);
        let received = Gtp2Message::decode(&mut bytes).expect("a conformant peer must decode it");

        assert_eq!(
            received.header.message_type,
            s11_build::message_type::CREATE_SESSION_REQUEST
        );
        assert_eq!(
            received.header.sequence_number, seq,
            "the sequence number on the wire is the allocated one, not 0"
        );

        // The mandatory set, mirroring sgwcd's require() list.
        for (ie_type, name) in [
            (Gtp2IeType::Imsi as u8, "IMSI"),
            (Gtp2IeType::RatType as u8, "RAT Type"),
            (Gtp2IeType::FTeid as u8, "Sender F-TEID"),
            (Gtp2IeType::Apn as u8, "APN"),
            (
                Gtp2IeType::BearerContext as u8,
                "Bearer Contexts to be created",
            ),
            // Added by #52: a conformant PGW answers ConditionalIeMissing for an E-UTRAN
            // session without these, so the MME -> SGW-C -> PGW chain cannot complete
            // while they are absent. Found by building the anchor, not by inspection.
            (Gtp2IeType::ServingNetwork as u8, "Serving Network"),
            (Gtp2IeType::Uli as u8, "User Location Information"),
        ] {
            assert!(
                received.get_ie(ie_type, 0).is_some(),
                "{name} is mandatory (TS 29.274 Table 7.2.1-1) and sgwcd's parser require()s it"
            );
        }

        // RAT Type from the UE context, not a literal.
        assert_eq!(
            received
                .get_ie(Gtp2IeType::RatType as u8, 0)
                .and_then(|ie| ie.value.first().copied()),
            Some(s11_build::rat_type::EUTRAN)
        );

        // The Sender F-TEID names the S11 MME control-plane interface and this UE's
        // own local TEID, which is what the response has to be addressed to.
        let fteid = nextgcore_gtp::v2::Gtp2FTeidIe::decode(
            &received.get_ie(Gtp2IeType::FTeid as u8, 0).unwrap().value,
        )
        .expect("the F-TEID must decode");
        assert_eq!(
            fteid.interface_type,
            s11_build::f_teid_interface::S11_MME_GTP_C
        );
        assert_eq!(fteid.teid, 0x0000_1234);

        // The Bearer Context carries both sub-IEs sgwcd require()s.
        let bc = nextgcore_gtp::v2::Gtp2BearerContextIe::decode(
            &received
                .get_ie(Gtp2IeType::BearerContext as u8, 0)
                .unwrap()
                .value,
        )
        .expect("the Bearer Context must decode");
        assert_eq!(bc.ebi().expect("EBI is mandatory"), 5);
        let qos = bc
            .bearer_qos()
            .expect("Bearer QoS must decode")
            .expect("Bearer QoS is mandatory");
        assert_eq!(qos.qci, 9);

        server.close();
    }

    /// #51 criterion 8(b): a response is correlated back to its request by sequence
    /// number, and an UNSOLICITED one is not.
    #[test]
    fn a_response_is_correlated_to_its_request_by_sequence_number() {
        let _guard = lock_s11();
        let (server, peer, peer_addr) = spawn_server_and_peer(Gtp2XactConfig::default());

        let seq = server.alloc_sequence();
        let request = s11_build::build_release_access_bearers_request(0x99, seq);
        server
            .send_request(peer_addr, &request, 4242)
            .expect("send");
        assert_eq!(server.outstanding(), 1, "the transaction must be armed");

        let mut buf = [0u8; 4096];
        let (_, from) = peer.recv_from(&mut buf).expect("peer receives");

        // Answer with the SAME sequence number: the transaction closes.
        let response = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(
            s11_build::message_type::RELEASE_ACCESS_BEARERS_RESPONSE,
            0x99,
            seq,
        ));
        peer.send_to(&response.encode(), from)
            .expect("peer answers");
        for _ in 0..200 {
            if server.outstanding() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            server.outstanding(),
            0,
            "a matching sequence number must close the transaction"
        );

        // And a response for a sequence nobody asked about must NOT close anything,
        // because acting on an uncorrelated datagram lets a stray packet mutate state.
        let seq2 = server.alloc_sequence();
        let request2 = s11_build::build_release_access_bearers_request(0x99, seq2);
        server.send_request(peer_addr, &request2, 1).expect("send");
        let (_, from2) = peer.recv_from(&mut buf).expect("peer receives");
        let stray = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(
            s11_build::message_type::RELEASE_ACCESS_BEARERS_RESPONSE,
            0x99,
            seq2.wrapping_add(1000),
        ));
        peer.send_to(&stray.encode(), from2).expect("peer answers");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            server.outstanding(),
            1,
            "a response for an unknown sequence number must leave the transaction open"
        );

        server.close();
    }

    /// #51 criterion 8(c): a dropped response triggers T3-RESPONSE retransmission, and
    /// N3-REQUESTS bounds it.
    ///
    /// The peer deliberately never answers. Before #51 there was no transaction layer
    /// at all, so a lost response stalled the procedure silently and forever.
    #[test]
    fn a_dropped_response_is_retransmitted_and_then_exhausts_n3() {
        let _guard = lock_s11();
        let (server, peer, peer_addr) = spawn_server_and_peer(Gtp2XactConfig {
            t3_response: Duration::from_millis(120),
            n3_requests: 2,
            response_hold: Duration::from_secs(1),
        });

        let seq = server.alloc_sequence();
        let request = s11_build::build_release_access_bearers_request(0x99, seq);
        server.send_request(peer_addr, &request, 1).expect("send");

        // The original plus n3_requests retransmissions, all with the same sequence
        // number — a retransmission that renumbered would be a new transaction.
        let mut seen = 0;
        let mut buf = [0u8; 4096];
        for _ in 0..3 {
            let (len, _) = match peer.recv_from(&mut buf) {
                Ok(v) => v,
                Err(_) => break,
            };
            let mut bytes = Bytes::copy_from_slice(&buf[..len]);
            let decoded = Gtp2Message::decode(&mut bytes).expect("decode");
            assert_eq!(
                decoded.header.sequence_number, seq,
                "a retransmission repeats the sequence number, it does not allocate a new one"
            );
            seen += 1;
        }
        assert!(
            seen >= 2,
            "T3-RESPONSE must retransmit an unanswered request; saw {seen} sends"
        );

        // Once N3 is spent the peer is declared unreachable rather than waited on.
        for _ in 0..200 {
            if server.peer_state(peer_addr) == GtpPeerState::Failed {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            server.peer_state(peer_addr),
            GtpPeerState::Failed,
            "N3 exhaustion must mark the path failed (TS 29.274 §7.6)"
        );
        assert_eq!(
            server.outstanding(),
            0,
            "an exhausted transaction must not stay outstanding forever"
        );

        server.close();
    }

    /// Wait until `server` has no outstanding transaction, or two seconds pass.
    fn wait_until_idle(server: &GtpcServer) {
        for _ in 0..200 {
            if server.outstanding() == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// #591: a Command is closed by its triggered message (TS 29.274 §7.6), so the
    /// MME stops retransmitting it once the Serving GW has answered. Before #591
    /// `match_response` knew no Command, so every one below ran out its N3 and
    /// marked the path failed although the SGW had answered.
    #[test]
    fn a_command_stops_retransmitting_once_its_triggered_message_arrives() {
        let _guard = lock_s11();
        use s11_build::message_type as mt;
        for (command, triggered) in [
            (mt::DELETE_BEARER_COMMAND, mt::DELETE_BEARER_REQUEST),
            (
                mt::DELETE_BEARER_COMMAND,
                mt::DELETE_BEARER_FAILURE_INDICATION,
            ),
            (mt::BEARER_RESOURCE_COMMAND, mt::CREATE_BEARER_REQUEST),
            (mt::BEARER_RESOURCE_COMMAND, mt::UPDATE_BEARER_REQUEST),
            (mt::BEARER_RESOURCE_COMMAND, mt::DELETE_BEARER_REQUEST),
            (
                mt::BEARER_RESOURCE_COMMAND,
                mt::BEARER_RESOURCE_FAILURE_INDICATION,
            ),
            (mt::MODIFY_BEARER_COMMAND, mt::UPDATE_BEARER_REQUEST),
            (
                mt::MODIFY_BEARER_COMMAND,
                mt::MODIFY_BEARER_FAILURE_INDICATION,
            ),
        ] {
            let (server, peer, peer_addr) = spawn_server_and_peer(Gtp2XactConfig {
                t3_response: Duration::from_millis(150),
                n3_requests: 2,
                response_hold: Duration::from_secs(1),
            });
            let seq = server.alloc_sequence();
            let cmd = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(command, 0x99, seq));
            server.send_request(peer_addr, &cmd, 1).expect("send");

            let mut buf = [0u8; 4096];
            let (_, from) = peer
                .recv_from(&mut buf)
                .expect("the SGW receives the Command");
            // The triggered message carries the Command's sequence number.
            let answer = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(triggered, 0x99, seq));
            peer.send_to(&answer.encode(), from)
                .expect("the SGW answers");
            wait_until_idle(&server);
            assert_eq!(
                server.outstanding(),
                0,
                "type {triggered} must close Command type {command}"
            );

            // Nothing more arrives: no retransmission of the Command.
            peer.set_read_timeout(Some(Duration::from_millis(450)))
                .expect("timeout");
            let mut retransmitted = 0;
            while let Ok((len, _)) = peer.recv_from(&mut buf) {
                if buf[..len].get(1) == Some(&command) {
                    retransmitted += 1;
                }
            }
            assert_eq!(retransmitted, 0, "Command type {command} retransmitted");
            assert_ne!(server.peer_state(peer_addr), GtpPeerState::Failed);
            server.close();
        }
    }

    /// The triggered message must come from the peer the Command went to: the
    /// same sequence number from anyone else closes nothing.
    #[test]
    fn a_triggered_message_from_another_peer_does_not_close_the_command() {
        let _guard = lock_s11();
        let (server, peer, peer_addr) = spawn_server_and_peer(Gtp2XactConfig::default());
        let seq = server.alloc_sequence();
        let cmd = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(
            s11_build::message_type::DELETE_BEARER_COMMAND,
            0x99,
            seq,
        ));
        server.send_request(peer_addr, &cmd, 1).expect("send");
        let mut buf = [0u8; 4096];
        peer.recv_from(&mut buf)
            .expect("the SGW receives the Command");

        let stranger = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let answer = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(
            s11_build::message_type::DELETE_BEARER_REQUEST,
            0x99,
            seq,
        ));
        stranger
            .send_to(&answer.encode(), server.local_addr())
            .expect("send");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(server.outstanding(), 1);
        server.close();
    }

    /// #591: a retransmitted request is answered with the response already sent
    /// for it, and only a request of the type that response answers is: a
    /// triggered Request reuses the MME's sequence number, so the same (peer,
    /// number) may later name a Serving GW request of another type.
    #[test]
    fn a_retransmitted_request_gets_the_cached_response_of_its_own_type() {
        let _guard = lock_s11();
        let (server, peer, peer_addr) = spawn_server_and_peer(Gtp2XactConfig::default());
        let rsp = s11_build::build_delete_bearer_response_for_ebis(
            0x99,
            &[6],
            GtpCause::RequestAccepted,
            0x77,
        )
        .expect("build");
        server.send_response(peer_addr, &rsp).expect("send");
        let mut buf = [0u8; 4096];
        let (len, _) = peer.recv_from(&mut buf).expect("first response");
        let first = buf[..len].to_vec();

        // The Serving GW retransmits the Delete Bearer Request: same answer.
        let dbr = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(
            s11_build::message_type::DELETE_BEARER_REQUEST,
            0x55,
            0x77,
        ));
        peer.send_to(&dbr.encode(), server.local_addr())
            .expect("send");
        let (len, _) = peer.recv_from(&mut buf).expect("cached response");
        assert_eq!(&buf[..len], first.as_slice());

        // A Downlink Data Notification at the same number is not answered with it.
        let ddn = Gtp2Message::new(nextgcore_gtp::v2::Gtp2Header::new(
            s11_build::message_type::DOWNLINK_DATA_NOTIFICATION,
            0x55,
            0x77,
        ));
        peer.set_read_timeout(Some(Duration::from_millis(300)))
            .expect("timeout");
        peer.send_to(&ddn.encode(), server.local_addr())
            .expect("send");
        if let Ok((len, _)) = peer.recv_from(&mut buf) {
            assert_ne!(
                buf.get(1),
                Some(&s11_build::message_type::DELETE_BEARER_RESPONSE),
                "a DDN must not be answered with a Delete Bearer Response ({:02x?})",
                &buf[..len]
            );
        }
        server.close();
    }

    /// #3775: a message longer than 4096 octets, as one with a large extended PCO, is read whole.
    #[test]
    fn a_long_message_is_read_whole_3775() {
        let _guard = lock_s11();
        let (server, peer, _) = spawn_server_and_peer(Gtp2XactConfig::default());
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut echo = Gtp2Message::echo_request(12);
        echo.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
            255, 0, &[0; 6000],
        ));
        peer.send_to(&echo.encode(), server.local_addr()).unwrap();
        let mut buf = [0u8; 4096];
        peer.recv_from(&mut buf).expect("an Echo Response");
        assert_eq!(buf[1], Gtp2MessageType::EchoResponse as u8);
        server.close();
    }

    /// An Echo Request is answered with a Recovery-bearing Echo Response, which is the
    /// path management the MME had none of: the Echo builders existed and were never
    /// called, so a Serving GW that went away was never noticed.
    #[test]
    fn an_echo_request_is_answered_with_this_nodes_recovery() {
        let _guard = lock_s11();
        let (server, peer, _) = spawn_server_and_peer(Gtp2XactConfig::default());

        let echo = Gtp2Message::echo_request(11);
        peer.send_to(&echo.encode(), server.local_addr())
            .expect("send echo");

        let mut buf = [0u8; 4096];
        let (len, _) = peer
            .recv_from(&mut buf)
            .expect("the MME must answer an Echo");
        let mut bytes = Bytes::copy_from_slice(&buf[..len]);
        let reply = Gtp2Message::decode(&mut bytes).expect("decode");
        assert_eq!(
            reply.header.message_type,
            Gtp2MessageType::EchoResponse as u8
        );
        assert_eq!(
            reply.header.sequence_number, 11,
            "the Echo Response echoes the request's sequence number"
        );
        let recovery = reply
            .get_ie(Gtp2IeType::Recovery as u8, 0)
            .expect("Recovery is mandatory in an Echo Response");
        assert_eq!(recovery.value.first().copied(), Some(7));

        server.close();
    }

    /// #689: a counter AHEAD of the stored one from a known peer is a restart.
    #[test]
    fn a_changed_recovery_counter_is_a_restart() {
        let _guard = lock_s11();
        let (server, _peer, peer_addr) = spawn_server_and_peer(Gtp2XactConfig::default());
        assert!(
            !note_peer_recovery(&server.inner, peer_addr, 3),
            "first sighting"
        );
        assert!(
            !note_peer_recovery(&server.inner, peer_addr, 3),
            "same incarnation"
        );
        assert!(note_peer_recovery(&server.inner, peer_addr, 4), "restarted");
        assert!(!note_peer_recovery(&server.inner, peer_addr, 4));
        server.close();
    }

    /// #728, TS 23.007 §18: 3 -> 4 -> 3 -> 4 is ONE restart. The stale 3 (a
    /// reordered old-incarnation datagram) is discarded and does not overwrite the
    /// stored 4, so the following 4 is not a second restart. 255 -> 0 is a restart
    /// (the roll-over).
    #[test]
    fn a_reordered_old_incarnation_counter_is_not_a_restart() {
        let _guard = lock_s11();
        let (server, _peer, peer_addr) = spawn_server_and_peer(Gtp2XactConfig::default());
        let restarts: Vec<bool> = [3u8, 4, 3, 4, 3, 4]
            .into_iter()
            .map(|c| note_peer_recovery(&server.inner, peer_addr, c))
            .collect();
        assert_eq!(restarts, [false, true, false, false, false, false]);
        assert_eq!(
            server
                .inner
                .peer_restart
                .lock()
                .unwrap()
                .get(&peer_addr.ip()),
            Some(&4),
            "the stale value must not replace the stored one"
        );
        // Roll-over: the incarnation after 255 is 0.
        let mut roll = Vec::new();
        for c in [100u8, 200, 255, 0, 255] {
            roll.push(note_peer_recovery(&server.inner, peer_addr, c));
        }
        assert_eq!(roll, [true, true, true, true, false]);
        server.close();
    }

    /// #798 review: a stale Recovery is verified with an Echo Request. A peer that
    /// lost its persisted counter answers with the same lower value: a restart,
    /// re-based, so its later restarts are caught again. A reordered old message is
    /// answered with the current (higher) value: still discarded. Repeated stale
    /// datagrams send one probe per period, not one per datagram.
    #[test]
    fn a_stale_recovery_is_verified_by_an_echo_request() {
        let _guard = lock_s11();
        let (server, peer, peer_addr) = spawn_server_and_peer(Gtp2XactConfig::default());
        let recv_echo = |peer: &UdpSocket| -> Option<u32> {
            let mut buf = [0u8; 4096];
            let (len, _) = peer.recv_from(&mut buf).ok()?;
            let msg = Gtp2Message::decode(&mut Bytes::copy_from_slice(&buf[..len])).ok()?;
            (msg.header.message_type == Gtp2MessageType::EchoRequest as u8)
                .then_some(msg.header.sequence_number)
        };
        let stored = |server: &GtpcServer| {
            server
                .inner
                .peer_restart
                .lock()
                .unwrap()
                .get(&peer_addr.ip())
                .copied()
        };

        // The peer lost its counter: stored 100, it now says 1.
        assert!(!note_peer_recovery(&server.inner, peer_addr, 100));
        assert!(
            !note_peer_recovery(&server.inner, peer_addr, 1),
            "stale, discarded"
        );
        let seq = recv_echo(&peer).expect("an Echo Request verifies it");
        peer.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        assert!(!note_peer_recovery(&server.inner, peer_addr, 1));
        assert!(recv_echo(&peer).is_none(), "one probe per period");
        assert!(
            !confirm_stale_recovery(&server.inner, peer_addr, seq.wrapping_add(1), 1),
            "only the probe's own answer counts"
        );
        assert!(
            confirm_stale_recovery(&server.inner, peer_addr, seq, 1),
            "the fresh answer carries the lower value: a restart"
        );
        assert_eq!(stored(&server), Some(1), "re-based");
        assert!(
            note_peer_recovery(&server.inner, peer_addr, 2),
            "the next restart is seen"
        );

        // A reordered old message: stored 4, a stray 3; the peer answers 4.
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert!(note_peer_recovery(&server.inner, peer_addr, 4));
        assert!(!note_peer_recovery(&server.inner, peer_addr, 3));
        let seq = recv_echo(&peer).expect("probed");
        // Per peer, not per value (#955 review): another stale value within the
        // period sends no second probe.
        peer.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        assert!(!note_peer_recovery(&server.inner, peer_addr, 2));
        assert!(recv_echo(&peer).is_none(), "one probe per peer per period");
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        // Answered over the socket, so the receive path's routing of an Echo
        // Response to the probe is what is tested.
        let answer = Gtp2Message::echo_response(seq, 4);
        peer.send_to(&answer.encode(), server.local_addr()).unwrap();
        for _ in 0..200 {
            if server.inner.stale_probe.lock().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            server.inner.stale_probe.lock().unwrap().is_empty(),
            "the Echo Response closed the probe"
        );
        assert_eq!(stored(&server), Some(4), "kept");
        server.close();
    }

    /// #955 review: the confirmed-restart path over the socket. A peer that lost
    /// its counter answers the probe with the same lower value: the receive path
    /// routes the Echo Response to the probe, re-bases the stored value, and the
    /// peer's next increment is a restart again.
    #[test]
    fn a_lost_counter_confirmed_by_echo_over_the_socket_is_re_based() {
        let _guard = lock_s11();
        // Only this test's restart is in the record (#1000 review).
        S11_RESTARTS_SEEN.lock().unwrap().clear();
        let (server, peer, peer_addr) = spawn_server_and_peer(Gtp2XactConfig::default());
        assert!(!note_peer_recovery(&server.inner, peer_addr, 100));
        assert!(!note_peer_recovery(&server.inner, peer_addr, 1), "stale");
        let mut buf = [0u8; 4096];
        let seq = loop {
            let (len, _) = peer.recv_from(&mut buf).expect("an Echo Request");
            let msg = Gtp2Message::decode(&mut Bytes::copy_from_slice(&buf[..len])).unwrap();
            if msg.header.message_type == Gtp2MessageType::EchoRequest as u8 {
                break msg.header.sequence_number;
            }
        };
        let answer = Gtp2Message::echo_response(seq, 1);
        peer.send_to(&answer.encode(), server.local_addr()).unwrap();
        let stored = || {
            server
                .inner
                .peer_restart
                .lock()
                .unwrap()
                .get(&peer_addr.ip())
                .copied()
        };
        for _ in 0..200 {
            if stored() == Some(1) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            stored(),
            Some(1),
            "re-based by the confirming Echo Response"
        );
        assert!(
            S11_RESTARTS_SEEN.lock().unwrap().contains(&peer_addr),
            "the receive path ran the restart handler (#991 review)"
        );
        assert!(server.inner.stale_probe.lock().unwrap().is_empty());
        assert!(
            note_peer_recovery(&server.inner, peer_addr, 4),
            "the next restart is caught"
        );
        server.close();
    }

    /// #987 review: what a confirmed restart (`confirm_stale_recovery`, a lost
    /// counter) does: the UEs whose PDN connections go through that Serving GW
    /// are detached, re-attach required, and a UE of another gateway is not. On
    /// its own context, so the process-wide one's UEs are untouched.
    #[test]
    fn a_confirmed_restart_detaches_the_ues_of_that_serving_gw() {
        let mut ctx = MmeContext::new();
        ctx.sgwc_list = vec!["127.0.0.1:2123".parse().unwrap()];
        let ctx = ctx;
        ctx.init();
        let enb_id = ctx.enb_add("127.0.0.1:36412".parse().unwrap());
        let enb_ue_id = ctx.enb_ue_add(enb_id, 987);
        let mme_ue_id = ctx.mme_ue_add(enb_ue_id);
        ctx.enb_ue_associate_mme_ue(enb_ue_id, mme_ue_id);
        let sgw_ue_id = ctx.mme_ue_find_by_id(mme_ue_id).expect("the UE").sgw_ue_id;
        ctx.sgw_ue_pool
            .write()
            .unwrap()
            .get_mut(&sgw_ue_id)
            .unwrap()
            .sgw_s11_teid = 0x987;
        ctx.mme_ue_pool
            .write()
            .unwrap()
            .get_mut(&mme_ue_id)
            .unwrap()
            .sgw_ue_id = sgw_ue_id;
        assert_eq!(
            on_s11_peer_restart_in(&ctx, "10.9.8.7:2123".parse().unwrap()),
            0,
            "another gateway's restart"
        );
        assert_eq!(
            on_s11_peer_restart_in(&ctx, "127.0.0.1:2123".parse().unwrap()),
            1
        );
        let detached = ctx.mme_ue_find_by_id(mme_ue_id).is_none_or(|ue| {
            ue.nas_eps.type_ == crate::context::MmeEpsType::DetachRequestToUe
                && ue.network_detach_type
                    == Some(crate::emm_build::DetachTypeToUe::ReAttachRequired)
        });
        assert!(detached, "detached, re-attach required (or implicitly)");
    }
}
