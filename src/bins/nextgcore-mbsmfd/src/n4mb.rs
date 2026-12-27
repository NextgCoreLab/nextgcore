//! N4mb PFCP node for MBS multicast transport (TS 29.244, TS 23.247 §7.3).
//!
//! A long-lived async PFCP control endpoint toward the MB-UPF that replaces the
//! previous fire-and-forget `UdpSocket::bind("0.0.0.0:0")` + `send_to` (which
//! dropped the socket, never read a response, and hard-coded the SBI reply to
//! `ESTABLISHMENT_PENDING`). [mbsmfd-02]
//!
//! The node:
//!   - owns one persistent UDP socket bound to the PFCP port;
//!   - performs a PFCP **Association Setup** with the MB-UPF and gates all
//!     session establishment on a successful association (TS 29.244 §6.2.6.1);
//!   - correlates responses by PFCP **sequence number** via a pending-request
//!     table fed by a background recv/decode loop;
//!   - drives **T1 / N1** retransmission of each request until a response
//!     arrives or the retries are exhausted (TS 29.244 §6.4);
//!   - on a Session Establishment Response surfaces the SEID, the ingress tunnel and
//!     the low layer SSM the MB-UPF allocated, or why there is no session. A session
//!     the caller does not get is deleted on the MB-UPF.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use nextgcore_pfcp::header::PfcpHeader;
use nextgcore_pfcp::mbs::{
    FailedRuleId, LocalIngressTunnel, MbsSessionIdentifier, MulticastTransport,
    N4mbControlInformation, SsmAddress,
};
use nextgcore_pfcp::message::{
    build_message, parse_message, AssociationSetupRequest, HeartbeatRequest, HeartbeatResponse,
    PfcpMessage, SessionDeletionRequest, SessionEstablishmentRequest, SessionModificationRequest,
    SessionReportResponse,
};
use nextgcore_pfcp::types::{FSeid, NodeId, PfcpCause};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, Notify};

use crate::n4mb_rules::{Fixed, Forwarding, Rules};

/// Default T1 retransmission timer (TS 29.244 §6.4) — time to wait for a
/// response before retransmitting.
pub const DEFAULT_T1: Duration = Duration::from_secs(3);
/// Default N1 retransmission count (TS 29.244 §6.4) — number of retransmissions
/// before the request is declared failed.
pub const DEFAULT_N1: u32 = 2;

/// How many given-up establishments a late answer is still matched to.
const MAX_ABANDONED: usize = 256;

/// How often a refused Session Deletion is sent again, once for each pass of
/// [`crate::n4mb_restore::supervise`].
const DELETION_RETRIES: u32 = 10;

/// How the media of an MBS session reaches the MB-UPF (TS 29.244 §5.34.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaSource {
    /// By unicast, in a tunnel the MB-UPF is to assign.
    Tunnel,
    /// By multicast: the MB-UPF joins the SSM of the session.
    Multicast(SsmAddress),
}

/// Parameters for an N4mb Session Establishment Request (TS 29.244 §7.5.2).
#[derive(Debug, Clone)]
pub struct N4mbEstablishParams {
    /// CP F-SEID local SEID (MB-SMF side).
    pub local_seid: u64,
    /// MB-SMF (CP function) Node ID / F-SEID IPv4 address.
    pub cp_addr: [u8; 4],
    pub session_id: MbsSessionIdentifier,
    pub source: MediaSource,
    /// Whether N3mb and N19mb use multicast transport: the MB-UPF is to allocate a
    /// low layer SSM with a C-TEID and to forward by it.
    pub multicast_transport: bool,
    pub forwarding: Forwarding,
    /// The addresses to allocate again, for a session that the MB-UPF lost (TS 23.527
    /// §8.2.2).
    pub restores: Option<Allocated>,
}

/// The addresses an MB-UPF allocated for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allocated {
    pub ingress: Option<(IpAddr, u16)>,
    pub transport: Option<MulticastTransport>,
}

/// Build the N4mb Session Establishment Request (TS 29.244 §5.34.2.2), and say which
/// rules it creates.
pub fn build_establishment_request(
    p: &N4mbEstablishParams,
) -> (SessionEstablishmentRequest, Rules) {
    let mut req = SessionEstablishmentRequest::new(
        NodeId::new_ipv4(p.cp_addr),
        FSeid::new_ipv4(p.local_seid, p.cp_addr),
    );
    req.n4mb_control = Some(N4mbControlInformation {
        session_id: p.session_id.clone(),
        area_session_id: None,
        provide_ll_ssm: p.multicast_transport && p.restores.is_none(),
        join_session_ssm: matches!(p.source, MediaSource::Multicast(_)),
        restoration: p.restores.is_some(),
        transport: p.restores.and_then(|r| r.transport),
    });
    let rules = Rules::new(&p.forwarding);
    let fixed = Fixed {
        source: p.source,
        multicast_transport: p.multicast_transport,
        ingress: p.restores.and_then(|r| r.ingress),
    };
    (req.create_pdrs, req.create_fars, req.create_qers) = rules.create(&fixed);
    (req, rules)
}

/// What the MB-UPF allocated for an N4mb session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstablishOutcome {
    /// UP-allocated remote SEID (from the response UP F-SEID).
    pub remote_seid: u64,
    /// Where the media is to be sent; present when it was to come in by a tunnel.
    pub ingress: Option<(IpAddr, u16)>,
    /// The low layer SSM and C-TEID; present with multicast transport.
    pub transport: Option<MulticastTransport>,
    /// The PFCP association the session belongs to.
    pub association: u32,
    /// The rules the MB-UPF has.
    pub rules: Rules,
}

/// Errors from the N4mb PFCP node.
#[derive(Debug)]
pub enum N4mbError {
    /// Socket I/O failure.
    Io(std::io::Error),
    /// The MB-UPF rejected the PFCP Association.
    AssociationRejected(PfcpCause),
    /// The MB-UPF rejected the Session Establishment.
    EstablishmentRejected {
        cause: PfcpCause,
        rule: Option<FailedRuleId>,
        offending_ie: Option<u16>,
    },
    /// The MB-UPF refused the Session Modification; the session is as it was.
    ModificationRejected {
        cause: PfcpCause,
        rule: Option<FailedRuleId>,
        offending_ie: Option<u16>,
    },
    /// The MB-UPF does not have the session (any more).
    SessionLost,
    /// The MB-UPF refused the Session Deletion, and may still have the session.
    DeletionRejected(PfcpCause),
    /// The UPF accepted the Session Establishment without allocating this.
    Incomplete(&'static str),
    /// No response after N1 retransmissions (T1 each).
    Timeout,
    /// A response of an unexpected type arrived.
    UnexpectedResponse,
}

impl std::fmt::Display for N4mbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "n4mb I/O error: {e}"),
            Self::AssociationRejected(c) => write!(f, "PFCP association rejected: {}", c.name()),
            Self::EstablishmentRejected {
                cause,
                rule,
                offending_ie,
            }
            | Self::ModificationRejected {
                cause,
                rule,
                offending_ie,
            } => {
                let what = match self {
                    Self::ModificationRejected { .. } => "modification",
                    _ => "establishment",
                };
                write!(f, "PFCP session {what} rejected: {}", cause.name())?;
                if let Some(rule) = rule {
                    write!(f, ", {rule}")?;
                }
                if let Some(ie) = offending_ie {
                    write!(f, ", IE {ie}")?;
                }
                if *cause == PfcpCause::RuleCreationModificationFailure {
                    f.write_str("; this UPF probably has no MBS support")?;
                }
                Ok(())
            }
            Self::SessionLost => write!(f, "the MB-UPF does not have the PFCP session any more"),
            Self::DeletionRejected(c) => {
                write!(f, "PFCP session deletion rejected: {}", c.name())
            }
            Self::Incomplete(what) => write!(
                f,
                "PFCP session accepted without {what}; this UPF probably has no MBS support"
            ),
            Self::Timeout => write!(f, "no PFCP response after N1 retransmissions"),
            Self::UnexpectedResponse => write!(f, "unexpected PFCP response type"),
        }
    }
}

impl std::error::Error for N4mbError {}

impl From<std::io::Error> for N4mbError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

type PendingTable = Mutex<HashMap<u32, oneshot::Sender<(PfcpHeader, PfcpMessage)>>>;

/// A Session Report the MB-UPF sent us, surfaced to the session driver (#76).
///
/// Carries the SEID it arrived on rather than a resolved session, because the
/// recv loop must not take the context lock: it would hold it across the reply
/// send, and the context's own writers call back into this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct N4mbSessionReport {
    /// The SEID the report arrived on — the MB-SMF's own local SEID, since the UP
    /// addresses a report to the CP F-SEID it was given at establishment.
    pub seid: u64,
    /// Whether the report carried a Downlink Data Report, i.e. traffic arrived for
    /// a deactivated session (TS 23.247 §7.2.5.2).
    pub downlink_data: bool,
}

/// The PFCP association with the MB-UPF. All sessions of one end with it: a later
/// Association Setup makes the MB-UPF delete them (TS 29.244 §6.2.6.2.2).
#[derive(Debug, Default)]
struct Association {
    up: bool,
    /// How many there have been; the number of the present one while it is up.
    number: u32,
    /// The Recovery Time Stamp of the MB-UPF in the heartbeats of this one. The stamp
    /// in the Association Setup is not to be used (TS 23.527 §8.1A).
    peer_started: Option<u32>,
}

/// A session whose deletion the MB-UPF did not confirm.
#[derive(Debug)]
struct Undeleted {
    remote_seid: u64,
    association: u32,
    retries_left: u32,
}

/// A long-lived N4mb PFCP node toward one MB-UPF (TS 29.244). [mbsmfd-02]
pub struct N4mbPfcpNode {
    socket: Arc<UdpSocket>,
    upf_dest: SocketAddr,
    cp_addr: [u8; 4],
    recovery_time_stamp: u32,
    seq: AtomicU32,
    association: Mutex<Association>,
    /// Told when the association is lost or set up.
    association_changed: Notify,
    /// Held during an Association Setup: a second one would end the sessions set up
    /// since the first (TS 29.244 §6.2.6.2.2).
    associating: tokio::sync::Mutex<()>,
    pending: Arc<PendingTable>,
    /// Sequence numbers of the last Session Establishments given up without an
    /// answer. The session of a late answer is deleted.
    abandoned: Mutex<VecDeque<u32>>,
    undeleted: Mutex<Vec<Undeleted>>,
    t1: Duration,
    n1: u32,
    /// Session Reports received from the MB-UPF, in arrival order (#76).
    ///
    /// A queue rather than a callback: the recv loop answers the report on the
    /// wire immediately (the UP is waiting, and TS 29.244 §7.5.8 makes the
    /// response mandatory), and the *consequence* — activating a deactivated
    /// multicast session per TS 23.247 §7.2.5.2 — is driven by whoever owns the
    /// session state. Invoking that from the recv loop would put a context-lock
    /// acquisition inside the socket loop, and the context's writers call back
    /// into this node.
    reports: Arc<Mutex<Vec<N4mbSessionReport>>>,
}

impl N4mbPfcpNode {
    /// Bind the persistent PFCP socket and spawn the background recv/decode loop.
    pub async fn new(
        bind_addr: SocketAddr,
        upf_dest: SocketAddr,
        cp_addr: [u8; 4],
    ) -> std::io::Result<Arc<Self>> {
        Self::with_timers(bind_addr, upf_dest, cp_addr, DEFAULT_T1, DEFAULT_N1).await
    }

    /// Like [`new`](Self::new) but with explicit T1 / N1 (used by tests to drive
    /// the retransmission path quickly).
    pub async fn with_timers(
        bind_addr: SocketAddr,
        upf_dest: SocketAddr,
        cp_addr: [u8; 4],
        t1: Duration,
        n1: u32,
    ) -> std::io::Result<Arc<Self>> {
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let node = Arc::new(Self {
            socket,
            upf_dest,
            cp_addr,
            // #995: NTP-era seconds (TS 29.244 §8.2.65), not Unix seconds.
            recovery_time_stamp: nextgcore_pfcp::recovery_time::now(),
            seq: AtomicU32::new(1),
            association: Default::default(),
            association_changed: Notify::new(),
            associating: tokio::sync::Mutex::new(()),
            pending: Arc::new(Mutex::new(HashMap::new())),
            abandoned: Mutex::new(VecDeque::new()),
            undeleted: Default::default(),
            t1,
            n1,
            reports: Arc::new(Mutex::new(Vec::new())),
        });
        node.clone().spawn_recv_loop();
        Ok(node)
    }

    /// Local socket address (useful for tests / diagnostics).
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Background loop: decode every datagram and hand it to the waiter keyed by
    /// the PFCP sequence number.
    fn spawn_recv_loop(self: Arc<Self>) {
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                match self.socket.recv_from(&mut buf).await {
                    Ok((n, src)) => {
                        let mut bytes = Bytes::copy_from_slice(&buf[..n]);
                        match parse_message(&mut bytes) {
                            Ok((header, msg)) => {
                                let seq = header.sequence_number;
                                // #76: UP-INITIATED requests are answered here,
                                // BEFORE the pending-table lookup. They have no
                                // waiter by definition, so the old code logged
                                // "unsolicited PFCP, ignoring" and dropped them --
                                // which meant the MB-UPF could not detect this node
                                // as alive (§6.2.3.2) and could not report downlink
                                // data arrival (§7.5.8), so a deactivated multicast
                                // session never reactivated when traffic resumed.
                                if self.handle_up_initiated(&header, &msg, src).await {
                                    continue;
                                }
                                // Lock, take the waiter, drop the guard before
                                // any await (none here, but keep it tight).
                                let waiter = {
                                    let mut pending =
                                        self.pending.lock().expect("pending table poisoned");
                                    pending.remove(&seq)
                                };
                                if let Some(tx) = waiter {
                                    let _ = tx.send((header, msg));
                                } else if let Some(seid) = self.late_session(seq, &msg) {
                                    log::warn!(
                                        "[N4mb] the MB-UPF accepted a session after its \
                                         establishment was given up; deleting it"
                                    );
                                    let node = self.clone();
                                    let association = self.first_live_association();
                                    tokio::spawn(async move {
                                        node.discard_session(seid, association).await
                                    });
                                } else {
                                    log::debug!("[N4mb] unsolicited PFCP seq={seq}, ignoring");
                                }
                            }
                            Err(e) => log::warn!("[N4mb] failed to decode PFCP datagram: {e}"),
                        }
                    }
                    Err(e) => {
                        log::warn!("[N4mb] recv loop terminated: {e}");
                        break;
                    }
                }
            }
        });
    }

    /// The UP SEID of a session accepted after its establishment was given up.
    fn late_session(&self, seq: u32, msg: &PfcpMessage) -> Option<u64> {
        let PfcpMessage::SessionEstablishmentResponse(r) = msg else {
            return None;
        };
        let mut abandoned = self.abandoned.lock().ok()?;
        let at = abandoned.iter().position(|s| *s == seq)?;
        abandoned.remove(at);
        r.up_f_seid
            .as_ref()
            .filter(|_| r.cause.is_success())
            .map(|f| f.seid)
    }

    /// Delete a session of the PFCP association numbered `association` that nobody
    /// here holds any more. When that fails it is kept for [`Self::retry_deletions`].
    /// Returns whether the MB-UPF confirmed the deletion.
    pub async fn discard_session(&self, remote_seid: u64, association: u32) -> bool {
        if association < self.first_live_association() {
            log::info!(
                "[N4mb] remote_seid=0x{remote_seid:016x} ended with its PFCP association; \
                 no Session Deletion is sent"
            );
            return false;
        }
        let Err(e) = self.release_session(remote_seid).await else {
            return true;
        };
        log::warn!(
            "[N4mb] the Session Deletion of remote_seid=0x{remote_seid:016x} failed: {e}; \
             it will be sent again"
        );
        self.delete_later(remote_seid, association);
        false
    }

    /// Send the Session Deletions again that failed. One whose association has ended
    /// is dropped, its session ended too.
    pub async fn retry_deletions(&self) {
        let take = || std::mem::take(&mut *self.undeleted.lock().expect("undeleted poisoned"));
        let mut kept = Vec::new();
        let mut silent = false;
        for mut session in take() {
            if session.association < self.first_live_association() {
                continue;
            }
            if silent {
                kept.push(session);
                continue;
            }
            let seid = session.remote_seid;
            match self.release_session(seid).await {
                Ok(()) => log::info!("[N4mb] remote_seid=0x{seid:016x} is deleted at last"),
                Err(e) if session.retries_left <= 1 => log::error!(
                    "[N4mb] the Session Deletion of remote_seid=0x{seid:016x} failed: {e}. \
                     Given up after {DELETION_RETRIES} retries; the MB-UPF keeps the session \
                     until the PFCP association ends"
                ),
                Err(e) => {
                    silent = matches!(e, N4mbError::Timeout);
                    session.retries_left -= 1;
                    kept.push(session);
                }
            }
        }
        self.undeleted
            .lock()
            .expect("undeleted poisoned")
            .append(&mut kept);
    }

    /// Answer a UP-initiated request, or return `false` when the message is not
    /// one (#76).
    ///
    /// The response echoes the request's **sequence number**, which is what makes
    /// it an answer rather than a new transaction: TS 29.244 §7.2.2.4 requires a
    /// response to carry the sequence number of the request it answers, and the UP
    /// correlates on exactly that.
    ///
    /// Sent to `src` rather than to `self.upf_dest`: a response must go back to
    /// whoever asked. Those are the same address in a normal deployment, and using
    /// the configured destination would silently swallow a request from a UP whose
    /// source port differs from the one we send to.
    async fn handle_up_initiated(
        &self,
        header: &PfcpHeader,
        msg: &PfcpMessage,
        src: SocketAddr,
    ) -> bool {
        let seq = header.sequence_number;
        match msg {
            // §6.2.3.2: "a node shall be prepared to receive a Heartbeat Request at
            // any time and shall reply with a Heartbeat Response."
            PfcpMessage::HeartbeatRequest(req) => {
                if src == self.upf_dest {
                    self.saw_recovery_time(req.recovery_time_stamp);
                }
                let resp = PfcpMessage::HeartbeatResponse(HeartbeatResponse::new(
                    self.recovery_time_stamp,
                ));
                let bytes = build_message(&resp, seq, None).to_vec();
                if let Err(e) = self.socket.send_to(&bytes, src).await {
                    log::warn!("[N4mb] failed to answer a Heartbeat Request from {src}: {e}");
                } else {
                    log::debug!("[N4mb] answered a Heartbeat Request from {src} (seq={seq})");
                }
                true
            }
            // §7.5.8: the UP reports events; the CP must respond. A Downlink Data
            // Report means traffic arrived for a session whose distribution is
            // deactivated (TS 23.247 §7.2.5.2), which is what reactivates it.
            PfcpMessage::SessionReportRequest(req) => {
                let downlink_data = req.downlink_data_report.is_some();
                let seid = header.seid.unwrap_or(0);
                let resp = PfcpMessage::SessionReportResponse(SessionReportResponse::new(
                    PfcpCause::RequestAccepted,
                ));
                // The response is addressed to the SEID the request arrived on,
                // per §7.2.2.4.2.
                let bytes = build_message(&resp, seq, Some(seid)).to_vec();
                if let Err(e) = self.socket.send_to(&bytes, src).await {
                    log::warn!("[N4mb] failed to answer a Session Report from {src}: {e}");
                }
                log::info!(
                    "[N4mb] Session Report from {src} (seid=0x{seid:016x}, \
                     downlink_data={downlink_data}) answered"
                );
                if let Ok(mut reports) = self.reports.lock() {
                    reports.push(N4mbSessionReport {
                        seid,
                        downlink_data,
                    });
                }
                true
            }
            _ => false,
        }
    }

    /// Drain the reports received since the last call (#76).
    ///
    /// Draining rather than peeking, so one report drives one activation: leaving
    /// them in place would have a periodic driver re-activate an already-active
    /// session on every tick.
    pub fn take_reports(&self) -> Vec<N4mbSessionReport> {
        self.reports
            .lock()
            .map(|mut r| std::mem::take(&mut *r))
            .unwrap_or_default()
    }

    /// As if the MB-UPF had reported downlink data for the session `seid`.
    #[cfg(test)]
    pub fn queue_downlink_data(&self, seid: u64) {
        self.reports.lock().unwrap().push(N4mbSessionReport {
            seid,
            downlink_data: true,
        });
    }

    /// How many reports are queued. For tests and diagnostics.
    pub fn pending_report_count(&self) -> usize {
        self.reports.lock().map(|r| r.len()).unwrap_or(0)
    }

    /// Send a request and await its correlated response, retransmitting on T1
    /// expiry up to N1 times (TS 29.244 §6.4).
    async fn transact(
        &self,
        msg: PfcpMessage,
        seid: Option<u64>,
    ) -> Result<(PfcpHeader, PfcpMessage), N4mbError> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let bytes = build_message(&msg, seq, seid).to_vec();

        for attempt in 0..=self.n1 {
            let (tx, rx) = oneshot::channel();
            {
                let mut pending = self.pending.lock().expect("pending table poisoned");
                pending.insert(seq, tx);
            }
            self.socket.send_to(&bytes, self.upf_dest).await?;

            match tokio::time::timeout(self.t1, rx).await {
                Ok(Ok(resp)) => return Ok(resp),
                // Sender dropped without a value (recv loop ended): treat as a
                // lost response and let the retransmission logic proceed.
                Ok(Err(_)) => {}
                Err(_elapsed) => {
                    // T1 expired: discard the stale waiter and retransmit.
                    let mut pending = self.pending.lock().expect("pending table poisoned");
                    pending.remove(&seq);
                }
            }
            if attempt < self.n1 {
                log::warn!(
                    "[N4mb] T1 expired (seq={seq}), retransmit {}/{}",
                    attempt + 1,
                    self.n1
                );
            }
        }
        if matches!(msg, PfcpMessage::SessionEstablishmentRequest(_)) {
            let mut abandoned = self.abandoned.lock().expect("abandoned list poisoned");
            if abandoned.len() == MAX_ABANDONED {
                abandoned.pop_front();
            }
            abandoned.push_back(seq);
        }
        Err(N4mbError::Timeout)
    }

    /// True once a PFCP association with the MB-UPF has been established.
    pub fn is_associated(&self) -> bool {
        self.association().up
    }

    fn association(&self) -> std::sync::MutexGuard<'_, Association> {
        self.association.lock().expect("association poisoned")
    }

    /// The number of the present PFCP association, or without one, of the next. The
    /// sessions of an earlier one do not exist at the MB-UPF any more.
    pub fn first_live_association(&self) -> u32 {
        let association = self.association();
        association.number + u32::from(!association.up)
    }

    /// Resolves when the association was lost or set up since the last call, or by
    /// [`Self::wake_supervisor`].
    pub async fn association_changed(&self) {
        self.association_changed.notified().await;
    }

    /// Give up the association numbered `number`, unless that has happened already.
    fn lose_association(&self, number: u32, why: &str) {
        let mut association = self.association();
        if association.up && association.number == number {
            association.up = false;
            drop(association);
            log::error!(
                "[N4mb] the PFCP association with {} is lost: {why}",
                self.upf_dest
            );
            self.association_changed.notify_one();
        }
    }

    /// Ask the MB-UPF for a heartbeat (TS 23.527 §8.1A). When none of the N1
    /// retransmissions is answered, or it has restarted, the association is lost.
    pub async fn check_peer(&self) {
        let number = {
            let association = self.association();
            if !association.up {
                return;
            }
            association.number
        };
        let request =
            PfcpMessage::HeartbeatRequest(HeartbeatRequest::new(self.recovery_time_stamp));
        match self.transact(request, None).await {
            Ok((_, PfcpMessage::HeartbeatResponse(r))) => {
                self.saw_recovery_time(r.recovery_time_stamp)
            }
            Ok(_) => log::warn!("[N4mb] the answer to a Heartbeat Request is of another type"),
            Err(e) => self.lose_association(number, &format!("no heartbeat, {e}")),
        }
    }

    /// The MB-UPF says when it started. Later than it said before: it has restarted.
    /// An earlier time is from a message that was overtaken.
    fn saw_recovery_time(&self, stamp: u32) {
        let mut association = self.association();
        if !association.up || stamp == 0 {
            return;
        }
        match association.peer_started {
            None => association.peer_started = Some(stamp),
            Some(before) if nextgcore_pfcp::recovery_time::is_newer(stamp, before) => {
                let number = association.number;
                drop(association);
                self.lose_association(number, "the MB-UPF has restarted");
            }
            Some(_) => {}
        }
    }

    /// Ensure a PFCP association exists (TS 29.244 §6.2.6.1). Idempotent: once
    /// associated, returns immediately. **Gates** session establishment.
    pub async fn ensure_association(&self) -> Result<(), N4mbError> {
        if self.is_associated() {
            return Ok(());
        }
        let _one_at_a_time = self.associating.lock().await;
        if self.is_associated() {
            return Ok(());
        }
        let req =
            AssociationSetupRequest::new(NodeId::new_ipv4(self.cp_addr), self.recovery_time_stamp);
        let (_h, resp) = self
            .transact(PfcpMessage::AssociationSetupRequest(req), None)
            .await?;
        match resp {
            PfcpMessage::AssociationSetupResponse(r) if r.cause.is_success() => {
                {
                    let mut association = self.association();
                    association.up = true;
                    association.number += 1;
                    association.peer_started = None;
                }
                self.association_changed.notify_one();
                log::info!("[N4mb] PFCP association established with {}", self.upf_dest);
                Ok(())
            }
            PfcpMessage::AssociationSetupResponse(r) => {
                Err(N4mbError::AssociationRejected(r.cause))
            }
            _ => Err(N4mbError::UnexpectedResponse),
        }
    }

    /// Establish the N4mb PFCP session of an MBS session, after the association.
    ///
    /// An MB-UPF that lost the association (cause 72, after a restart) gets a new one
    /// and the request once more. A session accepted without what was to be allocated
    /// is deleted again: a UPF that ignores the MBS IEs accepts it as an ordinary one.
    pub async fn establish_session(
        &self,
        params: &N4mbEstablishParams,
    ) -> Result<EstablishOutcome, N4mbError> {
        let had_association = self.is_associated();
        let number = self.association().number;
        match self.try_establish(params).await {
            Err(N4mbError::EstablishmentRejected {
                cause: PfcpCause::NoEstablishedPfcpAssociation,
                ..
            }) if had_association => {
                // Unless another create has set up a new one in the meantime.
                self.lose_association(number, "the MB-UPF does not know it");
                self.try_establish(params).await
            }
            result => result,
        }
    }

    async fn try_establish(
        &self,
        params: &N4mbEstablishParams,
    ) -> Result<EstablishOutcome, N4mbError> {
        self.ensure_association().await?;
        let association = self.association().number;

        let (req, rules) = build_establishment_request(params);
        // SEID toward the UP is 0 for the initial establishment (§7.2.2.4.2).
        let (_h, resp) = self
            .transact(PfcpMessage::SessionEstablishmentRequest(req), Some(0))
            .await?;
        let PfcpMessage::SessionEstablishmentResponse(r) = resp else {
            return Err(N4mbError::UnexpectedResponse);
        };
        if !r.cause.is_success() {
            return Err(N4mbError::EstablishmentRejected {
                cause: r.cause,
                rule: r.failed_rule,
                offending_ie: r.offending_ie,
            });
        }
        let Some(remote_seid) = r.up_f_seid.as_ref().map(|f| f.seid) else {
            return Err(N4mbError::Incomplete("a UP F-SEID"));
        };

        // One tunnel for all flows, returned with each PDR.
        let ingress = r
            .created_pdrs
            .iter()
            .find_map(|c| match c.local_ingress_tunnel {
                Some(LocalIngressTunnel::Assigned { addr, port }) => Some((addr, port)),
                _ => None,
            })
            // What was asked for by address need not be answered.
            .or(params.restores.and_then(|r| r.ingress));
        let transport = r
            .n4mb_transport
            .or(params.restores.and_then(|r| r.transport));
        let missing = if params.source == MediaSource::Tunnel && ingress.is_none() {
            Some("an ingress tunnel")
        } else if params.multicast_transport && transport.is_none() {
            Some("a low layer SSM")
        } else {
            None
        };
        if let Some(missing) = missing {
            self.discard_session(remote_seid, association).await;
            return Err(N4mbError::Incomplete(missing));
        }
        Ok(EstablishOutcome {
            remote_seid,
            ingress,
            transport,
            association,
            rules,
        })
    }

    /// Change the session `remote_seid` as `request` says (TS 29.244 §6.3.3).
    pub async fn modify_session(
        &self,
        remote_seid: u64,
        request: SessionModificationRequest,
    ) -> Result<(), N4mbError> {
        let number = self.association().number;
        let (_h, resp) = self
            .transact(
                PfcpMessage::SessionModificationRequest(request),
                Some(remote_seid),
            )
            .await?;
        let PfcpMessage::SessionModificationResponse(r) = resp else {
            return Err(N4mbError::UnexpectedResponse);
        };
        match r.cause {
            cause if cause.is_success() => Ok(()),
            PfcpCause::SessionContextNotFound => Err(N4mbError::SessionLost),
            PfcpCause::NoEstablishedPfcpAssociation => {
                self.lose_association(number, "the MB-UPF does not know it");
                Err(N4mbError::SessionLost)
            }
            cause => Err(N4mbError::ModificationRejected {
                cause,
                rule: r.failed_rule,
                offending_ie: r.offending_ie,
            }),
        }
    }

    /// Have the session `remote_seid` deleted by the next [`Self::retry_deletions`].
    pub fn delete_later(&self, remote_seid: u64, association: u32) {
        self.undeleted
            .lock()
            .expect("undeleted list poisoned")
            .push(Undeleted {
                remote_seid,
                association,
                retries_left: DELETION_RETRIES,
            });
    }

    /// Have [`crate::n4mb_restore::supervise`] look at the sessions soon.
    pub fn wake_supervisor(&self) {
        self.association_changed.notify_one();
    }

    /// Release a previously-established N4mb session (TS 29.244 §7.5.4). The
    /// request is addressed to the UP-allocated `remote_seid`. `Ok` when the MB-UPF does
    /// not have the session (any more).
    async fn release_session(&self, remote_seid: u64) -> Result<(), N4mbError> {
        let number = self.association().number;
        let (_h, resp) = self
            .transact(
                PfcpMessage::SessionDeletionRequest(SessionDeletionRequest::new()),
                Some(remote_seid),
            )
            .await?;
        match resp {
            PfcpMessage::SessionDeletionResponse(r) => match r.cause {
                cause if cause.is_success() => Ok(()),
                PfcpCause::SessionContextNotFound => Ok(()),
                PfcpCause::NoEstablishedPfcpAssociation => {
                    self.lose_association(number, "the MB-UPF does not know it");
                    Ok(())
                }
                cause => Err(N4mbError::DeletionRejected(cause)),
            },
            _ => Err(N4mbError::UnexpectedResponse),
        }
    }
}

/// A stand-in MB-UPF on a loopback socket.
#[cfg(test)]
pub(crate) mod test_upf {
    use super::*;
    use std::sync::atomic::AtomicBool;

    use nextgcore_pfcp::mbs::MbsUnicastParameters;
    use nextgcore_pfcp::message::{
        AssociationSetupResponse, CreatedPdr, SessionDeletionResponse,
        SessionEstablishmentResponse, SessionModificationResponse,
    };
    use nextgcore_pfcp::types::OuterHeaderCreation;

    /// What it answers a Session Establishment.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Answer {
        /// Everything the request asks for.
        Full,
        /// Accepted, as by a UPF that ignores the MBS IEs.
        Ordinary,
        /// The rule refused, as by a UPF that knows it cannot apply the IEs.
        Refused,
        /// Nothing.
        Silent,
    }

    pub const REMOTE_SEID: u64 = 0xDEAD_BEEF;
    pub const INGRESS: ([u8; 4], u16) = ([192, 0, 2, 7], 40_007);
    pub const TRANSPORT: MulticastTransport = MulticastTransport {
        c_teid: 0x0102_0304,
        ssm: SsmAddress {
            group: IpAddr::V4(std::net::Ipv4Addr::new(232, 1, 2, 3)),
            source: IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7)),
        },
    };

    pub struct TestUpf {
        pub addr: SocketAddr,
        received: Arc<Mutex<Vec<(Option<u64>, PfcpMessage)>>>,
        answer: Arc<Mutex<Answer>>,
        /// Whether a Session Deletion is answered.
        pub answers_deletion: Arc<AtomicBool>,
        /// Sessions answered "no established association" before the next setup.
        pub forgot_association: Arc<AtomicBool>,
        /// How long the answer to an establishment or a modification takes.
        pub delay: Arc<Mutex<Duration>>,
        /// The cause in the answer to a Session Deletion.
        pub deletion_cause: Arc<Mutex<PfcpCause>>,
        /// Whether anything is answered at all.
        pub reachable: Arc<AtomicBool>,
        /// The cause in the answer to a Session Modification, or none for silence.
        pub modification: Arc<Mutex<Option<PfcpCause>>>,
        /// A tunnel that no session may send to.
        pub refused_tunnel: Arc<Mutex<Option<OuterHeaderCreation>>>,
        /// The Recovery Time Stamp of its heartbeats.
        started: Arc<AtomicU32>,
        /// Whether its addresses are others now: the port and the C-TEID are
        /// one higher. Sessions cannot be restored with the old ones.
        pub moved: Arc<AtomicBool>,
    }

    impl TestUpf {
        pub async fn start(answer: Answer) -> Self {
            let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let upf = Self {
                addr: sock.local_addr().unwrap(),
                received: Default::default(),
                answer: Arc::new(Mutex::new(answer)),
                answers_deletion: Arc::new(AtomicBool::new(true)),
                forgot_association: Default::default(),
                delay: Default::default(),
                deletion_cause: Arc::new(Mutex::new(PfcpCause::RequestAccepted)),
                reachable: Arc::new(AtomicBool::new(true)),
                modification: Arc::new(Mutex::new(Some(PfcpCause::RequestAccepted))),
                refused_tunnel: Default::default(),
                started: Arc::new(AtomicU32::new(4_000_000_000)),
                moved: Default::default(),
            };
            let received = upf.received.clone();
            let answer = upf.answer.clone();
            let answers_deletion = upf.answers_deletion.clone();
            let forgot = upf.forgot_association.clone();
            let delay = upf.delay.clone();
            let deletion_cause = upf.deletion_cause.clone();
            let reachable = upf.reachable.clone();
            let modification = upf.modification.clone();
            let refused_tunnel = upf.refused_tunnel.clone();
            let started = upf.started.clone();
            let moved = upf.moved.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_535];
                while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                    let mut bytes = Bytes::copy_from_slice(&buf[..n]);
                    let (header, msg) = parse_message(&mut bytes).expect("a PFCP message");
                    received.lock().unwrap().push((header.seid, msg.clone()));
                    if !reachable.load(Ordering::SeqCst) {
                        continue;
                    }
                    let answer = *answer.lock().unwrap();
                    let mut wait = Duration::ZERO;
                    let (reply, seid) = match msg {
                        PfcpMessage::HeartbeatRequest(_) => {
                            let rsp = HeartbeatResponse::new(started.load(Ordering::SeqCst));
                            (PfcpMessage::HeartbeatResponse(rsp), None)
                        }
                        PfcpMessage::AssociationSetupRequest(_) => {
                            forgot.store(false, Ordering::SeqCst);
                            let rsp = AssociationSetupResponse::new(
                                NodeId::new_ipv4([127, 0, 0, 1]),
                                PfcpCause::RequestAccepted,
                                42,
                            );
                            (PfcpMessage::AssociationSetupResponse(rsp), None)
                        }
                        PfcpMessage::SessionEstablishmentRequest(req) => {
                            wait = *delay.lock().unwrap();
                            let peers = req.create_fars.iter().flat_map(|f| &f.mbs_unicast);
                            let rsp = if forgot.load(Ordering::SeqCst) {
                                refusal(PfcpCause::NoEstablishedPfcpAssociation)
                            } else if has_peer(peers, &refused_tunnel) {
                                refusal(PfcpCause::RuleCreationModificationFailure)
                            } else {
                                match establishment_answer(
                                    answer,
                                    &req,
                                    moved.load(Ordering::SeqCst),
                                ) {
                                    Some(rsp) => rsp,
                                    None => continue,
                                }
                            };
                            (
                                PfcpMessage::SessionEstablishmentResponse(rsp),
                                Some(req.cp_f_seid.seid),
                            )
                        }
                        PfcpMessage::SessionModificationRequest(req) => {
                            let Some(mut cause) = *modification.lock().unwrap() else {
                                continue;
                            };
                            wait = *delay.lock().unwrap();
                            let peers = req.update_fars.iter().flat_map(|f| &f.add_mbs_unicast);
                            if has_peer(peers, &refused_tunnel) {
                                cause = PfcpCause::RuleCreationModificationFailure;
                            }
                            let rsp = SessionModificationResponse::new(cause);
                            (PfcpMessage::SessionModificationResponse(rsp), header.seid)
                        }
                        PfcpMessage::SessionDeletionRequest(_)
                            if answers_deletion.load(Ordering::SeqCst) =>
                        {
                            let rsp = SessionDeletionResponse::new(*deletion_cause.lock().unwrap());
                            (PfcpMessage::SessionDeletionResponse(rsp), header.seid)
                        }
                        _ => continue,
                    };
                    let out = build_message(&reply, header.sequence_number, seid).to_vec();
                    let sock = sock.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(wait).await;
                        let _ = sock.send_to(&out, src).await;
                    });
                }
            });
            upf
        }

        /// An MB-SMF node toward it, with short timers.
        pub async fn node(&self) -> Arc<N4mbPfcpNode> {
            N4mbPfcpNode::with_timers(
                "127.0.0.1:0".parse().unwrap(),
                self.addr,
                [127, 0, 0, 1],
                Duration::from_millis(300),
                1,
            )
            .await
            .unwrap()
        }

        /// It restarts: the association and the sessions are gone.
        pub fn restart(&self) {
            self.started.fetch_add(60, Ordering::SeqCst);
            self.forgot_association.store(true, Ordering::SeqCst);
        }

        pub fn set_answer(&self, answer: Answer) {
            *self.answer.lock().unwrap() = answer;
        }

        /// The Session Establishment Requests received, retransmissions included.
        pub fn establishments(&self) -> Vec<SessionEstablishmentRequest> {
            let received = self.received.lock().unwrap();
            received
                .iter()
                .filter_map(|(_, m)| match m {
                    PfcpMessage::SessionEstablishmentRequest(r) => Some(r.clone()),
                    _ => None,
                })
                .collect()
        }

        /// The Session Modification Requests received, retransmissions included.
        pub fn modifications(&self) -> Vec<SessionModificationRequest> {
            let received = self.received.lock().unwrap();
            received
                .iter()
                .filter_map(|(seid, m)| match m {
                    PfcpMessage::SessionModificationRequest(r) => {
                        assert_eq!(*seid, Some(REMOTE_SEID));
                        Some(r.clone())
                    }
                    _ => None,
                })
                .collect()
        }

        /// Those of [`Self::modifications`] that have no part in the refused tunnel.
        pub fn modifications_taken(&self) -> Vec<SessionModificationRequest> {
            let mut all = self.modifications();
            all.retain(|r| {
                let peers = r.update_fars.iter().flat_map(|f| &f.add_mbs_unicast);
                !has_peer(peers, &self.refused_tunnel)
            });
            all
        }

        /// The SEIDs of the Session Deletion Requests received.
        pub fn deletions(&self) -> Vec<Option<u64>> {
            let received = self.received.lock().unwrap();
            received
                .iter()
                .filter(|(_, m)| matches!(m, PfcpMessage::SessionDeletionRequest(_)))
                .map(|(seid, _)| *seid)
                .collect()
        }

        pub fn associations(&self) -> usize {
            self.count(|m| matches!(m, PfcpMessage::AssociationSetupRequest(_)))
        }

        pub fn heartbeats(&self) -> usize {
            self.count(|m| matches!(m, PfcpMessage::HeartbeatRequest(_)))
        }

        fn count(&self, which: impl Fn(&PfcpMessage) -> bool) -> usize {
            let received = self.received.lock().unwrap();
            received.iter().filter(|(_, m)| which(m)).count()
        }
    }

    fn has_peer<'a>(
        mut peers: impl Iterator<Item = &'a MbsUnicastParameters>,
        tunnel: &Mutex<Option<OuterHeaderCreation>>,
    ) -> bool {
        let tunnel = tunnel.lock().unwrap();
        peers.any(|p| Some(&p.outer_header_creation) == tunnel.as_ref())
    }

    fn refusal(cause: PfcpCause) -> SessionEstablishmentResponse {
        let mut rsp = SessionEstablishmentResponse::new(cause);
        rsp.node_id = Some(NodeId::new_ipv4([127, 0, 0, 1]));
        rsp
    }

    fn establishment_answer(
        answer: Answer,
        req: &SessionEstablishmentRequest,
        moved: bool,
    ) -> Option<SessionEstablishmentResponse> {
        if moved && req.n4mb_control.as_ref().is_some_and(|c| c.restoration) {
            return Some(refusal(PfcpCause::PfcpSessionRestorationFailure));
        }
        let mut rsp = refusal(PfcpCause::RequestAccepted);
        match answer {
            Answer::Silent => return None,
            Answer::Refused => {
                rsp.cause = PfcpCause::RuleCreationModificationFailure;
                rsp.failed_rule = Some(FailedRuleId {
                    rule_type: 0,
                    id: 1,
                });
                return Some(rsp);
            }
            Answer::Ordinary | Answer::Full => {
                rsp.up_f_seid = Some(FSeid::new_ipv4(REMOTE_SEID, [127, 0, 0, 1]));
            }
        }
        if answer == Answer::Full {
            for pdr in &req.create_pdrs {
                if let Some(LocalIngressTunnel::Choose { .. }) = pdr.pdi.local_ingress_tunnel {
                    let mut created = CreatedPdr::new(pdr.pdr_id);
                    created.local_ingress_tunnel = Some(LocalIngressTunnel::Assigned {
                        addr: INGRESS.0.into(),
                        port: INGRESS.1 + u16::from(moved),
                    });
                    rsp.created_pdrs.push(created);
                }
            }
            if req.n4mb_control.as_ref().is_some_and(|c| c.provide_ll_ssm) {
                rsp.n4mb_transport = Some(MulticastTransport {
                    c_teid: TRANSPORT.c_teid + u32::from(moved),
                    ..TRANSPORT
                });
            }
        }
        Some(rsp)
    }
}

#[cfg(test)]
mod tests {
    use super::test_upf::{Answer, TestUpf, INGRESS, REMOTE_SEID, TRANSPORT};
    use super::*;
    use crate::n4mb_rules::{Media, PRECEDENCE_FILTER, PRECEDENCE_REST};
    use crate::service_info::{GbrRates, MbsQosFlow};
    use nextgcore_pfcp::mbs::{IpMulticastAddressing, MbsMulticastParameters};
    use nextgcore_pfcp::types::{
        ApplyAction, Bitrate, DestinationInterface, OuterHeaderCreation, SourceInterface,
    };

    fn loopback(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn params(source: MediaSource, multicast_transport: bool) -> N4mbEstablishParams {
        N4mbEstablishParams {
            local_seid: 0x100,
            cp_addr: [127, 0, 0, 1],
            session_id: MbsSessionIdentifier {
                tmgi: Some([1, 2, 3, 0x00, 0xF1, 0x10]),
                ssm: None,
            },
            source,
            multicast_transport,
            forwarding: Forwarding {
                media: Media::Forward,
                flows: vec![(MbsQosFlow::non_gbr(1, 9), vec![])],
                tunnels: Default::default(),
            },
            restores: None,
        }
    }

    /// The request as the MB-UPF decodes it.
    fn on_the_wire(p: &N4mbEstablishParams) -> SessionEstablishmentRequest {
        let msg = PfcpMessage::SessionEstablishmentRequest(build_establishment_request(p).0);
        let (header, msg) = parse_message(&mut build_message(&msg, 7, Some(0)).into()).unwrap();
        assert_eq!(header.seid, Some(0));
        match msg {
            PfcpMessage::SessionEstablishmentRequest(r) => r,
            other => panic!("{other:?}"),
        }
    }

    /// #3108: a multicast session with two QoS flows, its media by unicast: TS 29.244
    /// §5.34.2.2 IE by IE.
    #[test]
    fn a_multicast_session_asks_for_a_tunnel_and_a_low_layer_ssm() {
        let mut p = params(MediaSource::Tunnel, true);
        let mut gbr = MbsQosFlow::non_gbr(2, 2);
        gbr.gbr = Some(GbrRates {
            guaranteed: 3_000_000,
            maximum: 5_000_000,
            averaging_window: None,
        });
        let filters = [
            "permit out 17 from any to 232.0.0.1 5000",
            "permit out 6 from any to any",
        ];
        p.forwarding
            .flows
            .push((gbr, filters.iter().map(|f| f.to_string()).collect()));
        let req = on_the_wire(&p);

        assert_eq!(req.node_id, NodeId::new_ipv4([127, 0, 0, 1]));
        assert_eq!(req.cp_f_seid, FSeid::new_ipv4(0x100, [127, 0, 0, 1]));
        assert_eq!(
            req.n4mb_control,
            Some(N4mbControlInformation {
                session_id: p.session_id.clone(),
                area_session_id: None,
                provide_ll_ssm: true,
                join_session_ssm: false,
                restoration: false,
                transport: None,
            })
        );

        let pdrs: Vec<_> = req
            .create_pdrs
            .iter()
            .map(|p| (p.pdr_id, p.precedence, p.far_id, p.qer_id))
            .collect();
        assert_eq!(
            pdrs,
            [
                (1, PRECEDENCE_REST, Some(1), Some(1)),
                (2, PRECEDENCE_FILTER, Some(2), Some(2)),
                (3, PRECEDENCE_FILTER, Some(2), Some(2)),
            ]
        );
        for pdr in &req.create_pdrs {
            assert_eq!(pdr.pdi.source_interface, SourceInterface::Core);
            assert_eq!(
                pdr.pdi.local_ingress_tunnel,
                Some(LocalIngressTunnel::Choose { ipv6: false })
            );
            assert_eq!(pdr.pdi.local_f_teid, None);
            assert_eq!(pdr.ip_multicast, None);
        }
        assert_eq!(req.create_pdrs[0].pdi.sdf_filter, None);
        let sdf = req.create_pdrs[1].pdi.sdf_filter.as_ref().unwrap();
        assert_eq!(sdf[..4], [1, 0, 0, filters[0].len() as u8]);
        assert_eq!(&sdf[4..], filters[0].as_bytes());

        let qers: Vec<_> = req
            .create_qers
            .iter()
            .map(|q| (q.qer_id, q.qfi, q.insert_dl_mbs_qfi_sn))
            .collect();
        assert_eq!(qers, [(1, Some(1), true), (2, Some(2), true)]);
        assert_eq!(req.create_qers[0].maximum_bitrate, None);
        assert_eq!(
            req.create_qers[1].maximum_bitrate,
            Some(Bitrate::new(0, 5_000_000))
        );
        assert_eq!(
            req.create_qers[1].guaranteed_bitrate,
            Some(Bitrate::new(0, 3_000_000))
        );

        assert_eq!(req.create_fars.len(), 2);
        for far in &req.create_fars {
            assert_eq!(far.apply_action, ApplyAction::forward_to_ll_ssm());
            assert_eq!(
                far.mbs_multicast,
                Some(MbsMulticastParameters {
                    destination_interface: DestinationInterface::Access,
                    outer_header_creation: OuterHeaderCreation::new_low_layer_ssm(),
                })
            );
            assert_eq!(far.forwarding_parameters, None, "no invented address");
        }
    }

    /// #3113: a session the MB-UPF lost is asked for with the addresses it had, and
    /// none is to be allocated (TS 23.527 §8.2.2).
    #[test]
    fn a_restored_session_names_its_addresses() {
        let mut p = params(MediaSource::Tunnel, true);
        p.restores = Some(Allocated {
            ingress: Some((INGRESS.0.into(), INGRESS.1)),
            transport: Some(TRANSPORT),
        });
        let req = on_the_wire(&p);
        let control = req.n4mb_control.unwrap();
        assert!(control.restoration && !control.provide_ll_ssm);
        assert_eq!(control.transport, Some(TRANSPORT));
        assert_eq!(
            req.create_pdrs[0].pdi.local_ingress_tunnel,
            Some(LocalIngressTunnel::Assigned {
                addr: INGRESS.0.into(),
                port: INGRESS.1,
            })
        );
    }

    /// #3113: the MB-UPF's own heartbeats tell of its restart as well. A stamp that was
    /// overtaken, or none, does not, and neither does a stranger.
    #[tokio::test]
    async fn a_later_recovery_time_in_a_heartbeat_ends_the_association() {
        let upf = TestUpf::start(Answer::Full).await;
        let node = upf.node().await;
        node.ensure_association().await.unwrap();
        for (stamp, up) in [
            (500, true),
            (500, true),
            (499, true),
            (0, true),
            (501, false),
        ] {
            node.saw_recovery_time(stamp);
            assert_eq!(node.is_associated(), up, "{stamp}");
        }
        // The next association starts anew: the stamp of its setup does not count.
        assert_eq!(node.first_live_association(), 2);
        node.ensure_association().await.unwrap();
        assert_eq!(node.first_live_association(), 2);
        node.saw_recovery_time(501);
        assert!(node.is_associated());

        let stranger = UdpSocket::bind(loopback(0)).await.unwrap();
        let beat = PfcpMessage::HeartbeatRequest(HeartbeatRequest::new(900));
        stranger
            .send_to(&build_message(&beat, 1, None), node.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0; 64];
        stranger.recv_from(&mut buf).await.expect("an answer");
        assert!(node.is_associated(), "not the MB-UPF");
    }

    /// #3108: a session sent by unicast, its media by multicast.
    #[test]
    fn a_unicast_session_joins_its_ssm_and_drops_until_a_tunnel_is_known() {
        let ssm = SsmAddress {
            group: [232, 0, 0, 9].into(),
            source: [198, 51, 100, 1].into(),
        };
        let mut p = params(MediaSource::Multicast(ssm), false);
        p.session_id.ssm = Some(ssm);
        let req = on_the_wire(&p);
        let control = req.n4mb_control.unwrap();
        assert_eq!(control.session_id.ssm, Some(ssm));
        assert!(control.join_session_ssm && !control.provide_ll_ssm);
        let [pdr] = &req.create_pdrs[..] else {
            panic!("one PDR")
        };
        assert_eq!(pdr.pdi.local_ingress_tunnel, None);
        assert_eq!(
            pdr.ip_multicast,
            Some(IpMulticastAddressing {
                group: ssm.group,
                source: Some(ssm.source),
            })
        );
        assert_eq!(req.create_fars[0].apply_action, ApplyAction::drop());
        assert_eq!(req.create_fars[0].mbs_multicast, None);
    }

    /// Establishment drives the association first, once also for two at a time (a
    /// second Association Setup would end the sessions of the first).
    #[tokio::test]
    async fn two_establishments_share_one_association() {
        let upf = TestUpf::start(Answer::Full).await;
        let node = upf.node().await;
        assert!(!node.is_associated());
        let (tunnel, multicast) = (params(MediaSource::Tunnel, true), {
            let ssm = TRANSPORT.ssm;
            params(MediaSource::Multicast(ssm), false)
        });
        let (a, b) = tokio::join!(
            node.establish_session(&tunnel),
            node.establish_session(&multicast)
        );
        assert_eq!(
            a.unwrap(),
            EstablishOutcome {
                rules: Rules::new(&tunnel.forwarding),
                remote_seid: REMOTE_SEID,
                ingress: Some((INGRESS.0.into(), INGRESS.1)),
                transport: Some(TRANSPORT),
                association: 1,
            }
        );
        let b = b.unwrap();
        assert_eq!((b.ingress, b.transport), (None, None));
        assert_eq!(upf.associations(), 1);
        assert_eq!(upf.deletions(), []);
    }

    /// An MB-UPF that restarted has no association: a new one, also for two creates at
    /// a time, and the requests again.
    #[tokio::test]
    async fn a_lost_association_is_set_up_again() {
        let upf = TestUpf::start(Answer::Full).await;
        let node = upf.node().await;
        let p = params(MediaSource::Tunnel, true);
        node.establish_session(&p).await.unwrap();
        upf.forgot_association.store(true, Ordering::SeqCst);
        let (a, b) = tokio::join!(node.establish_session(&p), node.establish_session(&p));
        assert!(a.is_ok() && b.is_ok(), "{a:?} {b:?}");
        assert_eq!(upf.associations(), 2);
        assert_eq!(upf.establishments().len(), 5);
    }

    /// The MB-UPF answers after the last retransmission: its session is deleted.
    #[tokio::test]
    async fn the_session_of_a_late_answer_is_deleted() {
        let upf = TestUpf::start(Answer::Full).await;
        let node = upf.node().await;
        *upf.delay.lock().unwrap() = Duration::from_millis(900);
        let result = node
            .establish_session(&params(MediaSource::Tunnel, true))
            .await;
        assert!(matches!(result, Err(N4mbError::Timeout)), "{result:?}");
        assert_eq!(upf.deletions(), []);
        for _ in 0..50 {
            if !upf.deletions().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(upf.deletions().first(), Some(&Some(REMOTE_SEID)));
    }

    // mbsmfd-02 acceptance: with no responder, the node retransmits T1×(N1+1)
    // then surfaces a Timeout failure.
    #[tokio::test]
    async fn test_node_retransmits_then_times_out() {
        // A bound-but-silent destination (nothing ever replies).
        let silent = UdpSocket::bind(loopback(0)).await.unwrap();
        let dest = silent.local_addr().unwrap();

        let node = N4mbPfcpNode::with_timers(
            loopback(0),
            dest,
            [127, 0, 0, 1],
            Duration::from_millis(80),
            2,
        )
        .await
        .unwrap();

        let start = std::time::Instant::now();
        let err = node
            .ensure_association()
            .await
            .expect_err("association must fail without a responder");
        assert!(matches!(err, N4mbError::Timeout));
        assert!(!node.is_associated());
        // 1 initial + 2 retransmissions × 80ms ≈ ≥240ms elapsed.
        assert!(start.elapsed() >= Duration::from_millis(200));
    }

    // ---- #76: UP-initiated requests -----------------------------------------

    /// #76 criterion 1: a Heartbeat Request on the N4mb socket is ANSWERED.
    ///
    /// It used to be logged as "unsolicited PFCP, ignoring" and dropped, so the
    /// MB-UPF could not detect this node as alive — TS 29.244 §6.2.3.2 makes the
    /// response mandatory and peer-failure detection depends on it.
    ///
    /// The assertion is on the datagram the fake UP receives back, decoded with the
    /// production parser: a test that only checked no warning was logged would pass
    /// against a node that answered with garbage.
    #[tokio::test]
    async fn a_heartbeat_request_is_answered_with_a_heartbeat_response() {
        use nextgcore_pfcp::message::HeartbeatRequest;

        // The "UP" here is a bare socket: it sends the request and reads the reply.
        let upf = UdpSocket::bind(loopback(0)).await.unwrap();
        let upf_addr = upf.local_addr().unwrap();
        let node = N4mbPfcpNode::with_timers(
            loopback(0),
            upf_addr,
            [127, 0, 0, 1],
            Duration::from_millis(100),
            0,
        )
        .await
        .unwrap();
        let node_addr = node.local_addr().unwrap();

        let req = PfcpMessage::HeartbeatRequest(HeartbeatRequest::new(4242));
        let bytes = build_message(&req, 77, None).to_vec();
        upf.send_to(&bytes, node_addr).await.unwrap();

        let mut buf = vec![0u8; 4096];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), upf.recv_from(&mut buf))
            .await
            .expect("the node must answer a Heartbeat Request within 5s")
            .unwrap();
        assert_eq!(from, node_addr, "the answer must come from the node");

        let mut bytes = Bytes::copy_from_slice(&buf[..n]);
        let (header, msg) = parse_message(&mut bytes).expect("the answer is a PFCP message");
        assert_eq!(
            header.sequence_number, 77,
            "a response must echo the request's sequence number (§7.2.2.4); the UP \
             correlates on exactly that"
        );
        match msg {
            // #995: this node's own stamp, in NTP-era seconds.
            PfcpMessage::HeartbeatResponse(r) => assert!(
                nextgcore_pfcp::recovery_time::now().wrapping_sub(r.recovery_time_stamp) < 60,
                "the response must carry this node's own NTP Recovery Time Stamp, got {}",
                r.recovery_time_stamp
            ),
            other => panic!("expected a HeartbeatResponse, got {other:?}"),
        }
    }

    /// #76 criterion 2, the wire half: a Session Report Request is answered and
    /// surfaced.
    ///
    /// A Downlink Data Report means traffic arrived for a session whose distribution
    /// is deactivated (TS 23.247 §7.2.5.2), and it was being dropped — so a
    /// deactivated multicast session never reactivated when traffic resumed. The
    /// activation itself is driven by the report queue's consumer; what is asserted
    /// here is the response on the wire and the report being queued for it.
    #[tokio::test]
    async fn a_session_report_is_answered_and_queued_for_the_session_driver() {
        use nextgcore_pfcp::message::SessionReportRequest;
        use nextgcore_pfcp::types::{DownlinkDataReport, ReportType};

        let upf = UdpSocket::bind(loopback(0)).await.unwrap();
        let upf_addr = upf.local_addr().unwrap();
        let node = N4mbPfcpNode::with_timers(
            loopback(0),
            upf_addr,
            [127, 0, 0, 1],
            Duration::from_millis(100),
            0,
        )
        .await
        .unwrap();
        let node_addr = node.local_addr().unwrap();
        assert_eq!(node.pending_report_count(), 0);

        let mut req = SessionReportRequest::new(ReportType {
            dldr: true,
            ..Default::default()
        });
        req.downlink_data_report = Some(DownlinkDataReport::new(1));
        let bytes = build_message(
            &PfcpMessage::SessionReportRequest(req),
            88,
            Some(0x0102_0304_0506_0708),
        )
        .to_vec();
        upf.send_to(&bytes, node_addr).await.unwrap();

        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), upf.recv_from(&mut buf))
            .await
            .expect("the node must answer a Session Report within 5s")
            .unwrap();
        let mut bytes = Bytes::copy_from_slice(&buf[..n]);
        let (header, msg) = parse_message(&mut bytes).expect("the answer is a PFCP message");
        assert_eq!(header.sequence_number, 88);
        assert_eq!(
            header.seid,
            Some(0x0102_0304_0506_0708),
            "the response is addressed to the SEID the request arrived on (§7.2.2.4.2)"
        );
        match msg {
            PfcpMessage::SessionReportResponse(r) => {
                assert!(r.cause.is_success(), "got cause {}", r.cause.name())
            }
            other => panic!("expected a SessionReportResponse, got {other:?}"),
        }

        let reports = node.take_reports();
        assert_eq!(
            reports,
            vec![N4mbSessionReport {
                seid: 0x0102_0304_0506_0708,
                downlink_data: true,
            }],
            "the report must be surfaced so the session driver can activate the session"
        );
        assert!(
            node.take_reports().is_empty(),
            "reports are DRAINED, so one report drives one activation rather than \
             re-activating on every tick"
        );
    }

    /// A UP-initiated request must not consume a pending waiter.
    ///
    /// The dispatch runs before the pending-table lookup, and getting that order
    /// wrong the other way would have a Heartbeat Request arriving mid-transaction
    /// steal the waiter for an in-flight Session Establishment — which would look
    /// like a UPF timeout.
    #[tokio::test]
    async fn an_inbound_request_does_not_steal_a_pending_waiter() {
        let upf_addr = TestUpf::start(Answer::Full).await.addr;
        let node = N4mbPfcpNode::with_timers(
            loopback(0),
            upf_addr,
            [127, 0, 0, 1],
            Duration::from_millis(300),
            1,
        )
        .await
        .unwrap();
        let node_addr = node.local_addr().unwrap();

        // A heartbeat from a THIRD party arrives while the association is in flight.
        let intruder = UdpSocket::bind(loopback(0)).await.unwrap();
        let hb = build_message(
            &PfcpMessage::HeartbeatRequest(nextgcore_pfcp::message::HeartbeatRequest::new(1)),
            1,
            None,
        )
        .to_vec();

        let assoc = tokio::spawn({
            let node = node.clone();
            async move { node.ensure_association().await.is_ok() }
        });
        // Sequence 1 is also the first sequence number the node itself uses, which is
        // the collision this test is about.
        intruder.send_to(&hb, node_addr).await.unwrap();

        assert!(
            assoc.await.unwrap(),
            "the association must still complete: an inbound request must not consume \
             the waiter for an in-flight transaction"
        );
    }
    /// #76 criteria 3 + 4, the wire half: a Session Deletion Request is really
    /// transmitted, addressed to the UP-allocated SEID.
    ///
    /// `release_session` existed and had NO callers — `grep` found only its
    /// definition — so both the DELETE and TERMINATE paths mutated local state and
    /// left the MB-UPF session behind. This asserts the datagram the UP receives,
    /// decoded with the production parser: the SEID it carries is the thing that
    /// makes it a deletion of the right session, and addressing it to the LOCAL seid
    /// (which the old `session_context_terminate` discarded before anything could
    /// read it) would delete nothing.
    #[tokio::test]
    async fn a_session_deletion_request_is_transmitted_to_the_up_allocated_seid() {
        let seen: std::sync::Arc<
            Mutex<Vec<(nextgcore_pfcp::header::PfcpMessageType, Option<u64>)>>,
        > = std::sync::Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let sock = UdpSocket::bind(loopback(0)).await.unwrap();
        let upf_addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let mut bytes = Bytes::copy_from_slice(&buf[..n]);
                let Ok((header, msg)) = parse_message(&mut bytes) else {
                    continue;
                };
                if let Ok(mut s) = sink.lock() {
                    s.push((header.message_type, header.seid));
                }
                let reply = match msg {
                    PfcpMessage::SessionDeletionRequest(_) => PfcpMessage::SessionDeletionResponse(
                        nextgcore_pfcp::message::SessionDeletionResponse::new(
                            PfcpCause::RequestAccepted,
                        ),
                    ),
                    _ => continue,
                };
                let out = build_message(&reply, header.sequence_number, header.seid).to_vec();
                let _ = sock.send_to(&out, src).await;
            }
        });

        let node = N4mbPfcpNode::with_timers(
            loopback(0),
            upf_addr,
            [127, 0, 0, 1],
            Duration::from_millis(300),
            1,
        )
        .await
        .unwrap();

        node.release_session(0x00ab_cdef_0123_4567)
            .await
            .expect("the deletion must be acknowledged");

        let requests = seen.lock().unwrap().clone();
        let (msg_type, seid) = requests
            .iter()
            .find(|(t, _)| *t == nextgcore_pfcp::header::PfcpMessageType::SessionDeletionRequest)
            .copied()
            .unwrap_or_else(|| {
                panic!("a Session Deletion Request must reach the UP, got {requests:?}")
            });
        assert_eq!(
            msg_type,
            nextgcore_pfcp::header::PfcpMessageType::SessionDeletionRequest
        );
        assert_eq!(
            seid,
            Some(0x00ab_cdef_0123_4567),
            "the request must be addressed to the UP-ALLOCATED SEID (TS 29.244 §7.5.4); \
             the local one names a session the UP does not know"
        );
    }
}
