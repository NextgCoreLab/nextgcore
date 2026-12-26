//! SCTP Server for accepting connections
//!
//! This module provides SCTP server functionality using `sctp-proto`.
//! It can accept multiple client connections and manage them.
//!
//! # Usage
//!
//! This server is designed for use in the AMF (or any SCTP server) to accept
//! connections from gNBs. Both nextgsim and nextgcore use this implementation
//! for wire-compatible SCTP-over-UDP communication.

use bytes::Bytes;
use sctp_proto::{
    Association, AssociationError, AssociationHandle, DatagramEvent, Endpoint, EndpointConfig,
    Event, Payload, PayloadProtocolIdentifier, ServerConfig, StreamEvent, Transmit,
    TransportConfig,
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};
use tracing::{debug, info, trace, warn};

use crate::ReceivedMessage;

/// The PPID to report for a received chunk: the one the peer sent, verbatim.
///
/// PPID 0 means "not specified by the upper layer" (RFC 9260 §3.3.1); only then
/// is the server's configured PPID substituted, as [`SctpServerConfig::ppid`]
/// documents. Before #467 every received chunk was reported as NGAP_PPID, so
/// the PPID a peer actually sent was never visible.
fn received_ppid(ppi: PayloadProtocolIdentifier, configured: u32) -> u32 {
    match u32::from(ppi) {
        0 => configured,
        ppid => ppid,
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Server errors
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("Server not running")]
    NotRunning,
    #[error("Association not found: {0}")]
    AssociationNotFound(u64),
    #[error("Send error: {0}")]
    SendError(String),
    #[error("Configuration: {0}")]
    Config(String),
}

pub type Result<T> = std::result::Result<T, ServerError>;

/// Server configuration
#[derive(Debug, Clone)]
pub struct SctpServerConfig {
    /// Maximum number of inbound streams per association
    pub max_inbound_streams: u16,
    /// Maximum number of outbound streams per association
    pub max_outbound_streams: u16,
    /// Maximum message size
    pub max_message_size: u32,
    /// Receive buffer size
    pub receive_buffer_size: u32,
    /// SCTP Payload Protocol Identifier stamped on outbound messages, and
    /// substituted for an inbound PPID of 0.
    ///
    /// Defaults to [`crate::NGAP_PPID`] (60) so every existing NGAP call site is
    /// unchanged. An S1-MME server must set [`crate::NEXTGCORE_SCTP_S1AP_PPID`]
    /// (18) instead (TS 36.412): the application protocol carried over the
    /// association is what the PPID identifies, so it belongs to the server's
    /// configuration rather than being hardcoded at the send site.
    pub ppid: u32,
    /// When a peer that stopped answering is given up. The userspace backend applies it;
    /// the kernel backend uses the host's `net.sctp` settings.
    pub failure_detection: FailureDetection,
    /// How many associations are held at once (#2674). The handshake of one more is answered
    /// with an ABORT, by the userspace backend with "Out of Resource". The kernel backend
    /// completes the handshake first, and counts associations that it has not reported too.
    pub max_associations: u32,
}

/// The default of [`SctpServerConfig::max_associations`].
pub const DEFAULT_MAX_ASSOCIATIONS: u32 = 1024;

/// Unanswered probes in a row after which an association ends for a new one at the limit.
/// One can be a lost packet.
const YIELDS_AFTER: usize = 2;

/// How the userspace backend finds out that a peer is gone (RFC 9260 §8.1, §8.3): it
/// repeats DATA, and on an idle association sends a HEARTBEAT, and gives the peer up after
/// [`Self::max_retransmissions`] of them in a row without an answer.
///
/// The defaults find a silent peer in about 60 s when idle (at most 82 s) and in 22 s to
/// 28 s with data outstanding. RFC 9260 §16 suggests HB.interval 30 s, RTO.Max 60 s and 10
/// retransmissions, which take about 12 and 6 minutes: too long for UEs that cannot be
/// paged meanwhile. 5 retransmissions is Path.Max.Retrans, which the limit should not
/// exceed on an association with one path (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureDetection {
    /// HB.interval: the wait before a HEARTBEAT, added to the RTO.
    pub heartbeat_interval: Duration,
    /// RTO.Initial: the retransmission time-out before the first round trip is measured.
    pub rto_initial: Duration,
    /// RTO.Min.
    pub rto_min: Duration,
    /// RTO.Max: the bound of the doubling.
    pub rto_max: Duration,
    /// Association.Max.Retrans.
    pub max_retransmissions: usize,
}

impl Default for FailureDetection {
    fn default() -> Self {
        Self {
            heartbeat_interval: Duration::from_secs(5),
            rto_initial: Duration::from_secs(3),
            rto_min: Duration::from_secs(1),
            rto_max: Duration::from_secs(5),
            max_retransmissions: 5,
        }
    }
}

impl FailureDetection {
    /// Why these values cannot work, if they cannot.
    pub fn check(&self) -> std::result::Result<(), String> {
        for (name, value) in [
            ("heartbeat interval", self.heartbeat_interval),
            ("RTO.Initial", self.rto_initial),
            ("RTO.Min", self.rto_min),
            ("RTO.Max", self.rto_max),
        ] {
            if value.as_millis() == 0 {
                return Err(format!("the SCTP {name} must be at least 1 ms"));
            }
            if value > Self::LONGEST {
                return Err(format!(
                    "the SCTP {name} is {value:?}, above {:?}",
                    Self::LONGEST
                ));
            }
        }
        if self.max_retransmissions == 0 {
            return Err("the SCTP retransmission limit must be at least 1".to_string());
        }
        if self.rto_max < self.rto_min {
            return Err(format!(
                "SCTP RTO.Max ({:?}) is below RTO.Min ({:?})",
                self.rto_max, self.rto_min
            ));
        }
        if !(self.rto_min..=self.rto_max).contains(&self.rto_initial) {
            return Err(format!(
                "SCTP RTO.Initial ({:?}) is not between RTO.Min ({:?}) and RTO.Max ({:?})",
                self.rto_initial, self.rto_min, self.rto_max
            ));
        }
        Ok(())
    }

    /// A longer time is a mistake in the unit.
    const LONGEST: Duration = Duration::from_secs(3600);
}

impl Default for SctpServerConfig {
    fn default() -> Self {
        Self {
            max_inbound_streams: 2,
            max_outbound_streams: 2,
            max_message_size: 65536,
            receive_buffer_size: 262144,
            ppid: crate::NGAP_PPID,
            failure_detection: FailureDetection::default(),
            max_associations: DEFAULT_MAX_ASSOCIATIONS,
        }
    }
}

/// How [`SctpServer::recv_or_wake`] (and the kernel backend's twin) ended (#981).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvOutcome {
    /// A datagram was received and processed.
    Data,
    /// The receive timeout elapsed with nothing to read.
    Timeout,
    /// The caller's wake future completed first.
    Woken,
}

/// Events from the server
#[derive(Debug, Clone)]
pub enum ServerEvent {
    /// New association established
    NewAssociation {
        /// Association ID (internal handle)
        association_id: u64,
        /// Remote address
        remote_addr: SocketAddr,
    },
    /// The association is gone: the peer aborted it or shut it down, or stopped answering.
    /// Sent once, and not for [`SctpServer::close_association`]. The association id is no
    /// longer valid.
    AssociationClosed { association_id: u64, reason: String },
    /// The peer restarted the association (RFC 9260 §5.2.2; kernel `SCTP_RESTART`): the
    /// association id is unchanged, but the peer is a new endpoint instance and the stream
    /// counts were negotiated afresh, so nothing cached about the old instance holds.
    AssociationRestarted { association_id: u64 },
    /// Data received from an association
    DataReceived {
        association_id: u64,
        message: ReceivedMessage,
    },
}

/// Managed association state
struct ManagedAssociation {
    association: Association,
    remote_addr: SocketAddr,
    /// While something waits to be sent: [`sctp_proto::Waiting::taken`], and since when it
    /// is that number.
    waits: Option<(u64, Instant)>,
}

impl ManagedAssociation {
    /// Whether something waits to be sent, and none of it was taken for `most`.
    fn is_stuck(&mut self, now: Instant, most: Duration) -> bool {
        let waiting = self.association.waiting();
        self.waits = match self.waits {
            _ if waiting.octets == 0 => None,
            Some((taken, since)) if taken == waiting.taken => Some((taken, since)),
            _ => Some((waiting.taken, now)),
        };
        self.waits
            .is_some_and(|(_, since)| now.saturating_duration_since(since) >= most)
    }
}

/// What the server has turned away so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Refusals {
    /// Handshakes over [`SctpServerConfig::max_associations`] (#2674).
    pub handshakes: u64,
    /// INITs dropped because their source sent too many ([`crate::ootb::InitLimiter`]).
    pub inits: u64,
    /// Associations ended because the data received filled its store and none of it could be
    /// read before more arrived.
    pub out_of_room: u64,
    /// Associations ended because the peer did not take what it was sent (#2675).
    pub not_reading: u64,
}

/// The longest UDP datagram.
const LONGEST_DATAGRAM: usize = 65_535;

/// SCTP Server using sctp-proto
///
/// This server accepts SCTP connections and manages multiple associations.
/// It uses the same `sctp-proto` library as nextgsim's SctpAssociation,
/// ensuring wire compatibility between gNB (client) and AMF (server).
pub struct SctpServer {
    /// UDP socket for SCTP-over-UDP
    socket: Arc<UdpSocket>,
    /// Local bind address
    local_addr: SocketAddr,
    /// SCTP endpoint
    endpoint: Endpoint,
    /// Active associations by their handle
    associations: HashMap<AssociationHandle, ManagedAssociation>,
    /// Map from remote address to handle (for lookups)
    addr_to_handle: HashMap<SocketAddr, AssociationHandle>,
    /// Next association ID (for external use)
    next_association_id: u64,
    /// Handle to external ID mapping
    handle_to_id: HashMap<AssociationHandle, u64>,
    /// ID to handle mapping
    id_to_handle: HashMap<u64, AssociationHandle>,
    /// Packets to send. Not kept per association, so that the last ones of an association
    /// that just ended (a SHUTDOWN COMPLETE) still go out.
    outbox: VecDeque<Transmit>,
    /// Packets the socket refused to send.
    send_failures: u64,
    /// Configuration
    config: SctpServerConfig,
    /// Event sender
    event_tx: Option<mpsc::UnboundedSender<ServerEvent>>,
    /// Running flag
    running: bool,
    /// #1142 review: the bound on out-of-the-blue answers (RFC 9260 §8.4).
    ootb_limiter: crate::ootb::OotbLimiter,
    init_limiter: crate::ootb::InitLimiter,
    out_of_room: u64,
    not_reading: u64,
    max_wait: Duration,
    /// Datagrams are read into this and handled from a copy of their own length.
    recv_buf: Vec<u8>,
}

impl SctpServer {
    /// Create a new SCTP server bound to the given address
    pub async fn bind(addr: SocketAddr, config: SctpServerConfig) -> Result<Self> {
        let detection = config.failure_detection;
        detection.check().map_err(ServerError::Config)?;
        if config.max_associations == 0 {
            return Err(ServerError::Config(
                "the SCTP association limit must be at least 1".to_string(),
            ));
        }
        let socket = UdpSocket::bind(addr).await?;
        let local_addr = socket.local_addr()?;

        info!(
            "SCTP server listening on {} (sctp-proto over UDP)",
            local_addr
        );

        // Create endpoint config
        let endpoint_config = EndpointConfig::new();

        // Create server config with transport settings
        let transport_config = TransportConfig::default()
            .with_max_num_inbound_streams(config.max_inbound_streams)
            .with_max_num_outbound_streams(config.max_outbound_streams)
            .with_max_message_size(config.max_message_size)
            .with_max_receive_buffer_size(config.receive_buffer_size)
            .with_heartbeat_interval_ms(Some(millis(detection.heartbeat_interval)))
            .with_max_association_retransmits(Some(detection.max_retransmissions))
            .with_rto_initial_ms(millis(detection.rto_initial))
            .with_rto_min_ms(millis(detection.rto_min))
            .with_rto_max_ms(millis(detection.rto_max));

        let mut server_config =
            ServerConfig::new().with_concurrent_associations(config.max_associations);
        server_config.transport = Arc::new(transport_config);

        let endpoint = Endpoint::new(Arc::new(endpoint_config), Some(Arc::new(server_config)));

        Ok(Self {
            socket: Arc::new(socket),
            local_addr,
            endpoint,
            associations: HashMap::new(),
            addr_to_handle: HashMap::new(),
            next_association_id: 1,
            handle_to_id: HashMap::new(),
            id_to_handle: HashMap::new(),
            outbox: VecDeque::new(),
            send_failures: 0,
            config,
            event_tx: None,
            running: true,
            ootb_limiter: crate::ootb::OotbLimiter::new(
                crate::ootb::OOTB_ANSWER_BURST,
                crate::ootb::OOTB_ANSWERS_PER_SEC,
                std::time::Instant::now(),
            ),
            init_limiter: crate::ootb::InitLimiter::new(Instant::now()),
            out_of_room: 0,
            not_reading: 0,
            max_wait: crate::MAX_WAIT,
            recv_buf: vec![0; LONGEST_DATAGRAM],
        })
    }

    /// Get the local address
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Out-of-the-blue answers sent and suppressed by the rate limit (#1142 review).
    pub fn ootb_answer_counts(&self) -> (u64, u64) {
        (self.ootb_limiter.answered, self.ootb_limiter.suppressed)
    }

    /// Get number of active associations
    pub fn num_associations(&self) -> usize {
        self.associations.len()
    }

    /// The associations the SCTP endpoint holds: the same number as
    /// [`Self::num_associations`], or state has leaked (#2673).
    pub fn num_endpoint_associations(&self) -> usize {
        self.endpoint.num_associations()
    }

    /// What was turned away so far.
    pub fn refusals(&self) -> Refusals {
        Refusals {
            handshakes: self.endpoint.num_refused(),
            inits: self.init_limiter.dropped,
            out_of_room: self.out_of_room,
            not_reading: self.not_reading,
        }
    }

    /// Number the next associations from `first`. For tests that share process-wide state
    /// keyed on the association id.
    #[doc(hidden)]
    pub fn number_associations_from(&mut self, first: u64) {
        self.next_association_id = first;
    }

    /// Give up a peer that takes nothing of what waits for it after `wait`. For tests.
    #[doc(hidden)]
    pub fn give_up_waiting_after(&mut self, wait: Duration) {
        self.max_wait = wait;
    }

    /// Set event sender for receiving server events
    pub fn set_event_sender(&mut self, tx: mpsc::UnboundedSender<ServerEvent>) {
        self.event_tx = Some(tx);
    }

    /// Poll for incoming data and events (non-blocking)
    pub async fn poll(&mut self) -> Result<bool> {
        if !self.running {
            return Err(ServerError::NotRunning);
        }

        // Try to receive incoming packets
        match self.socket.try_recv_from(&mut self.recv_buf) {
            Ok((len, from)) => {
                let data = Bytes::copy_from_slice(&self.recv_buf[..len]);
                trace!("Received {} bytes from {}", len, from);

                self.handle_datagram(from, data).await;
                Ok(true)
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                // No data available, process timeouts
                self.process_timeouts().await;
                Ok(false)
            }
            Err(e) => Err(ServerError::Io(e)),
        }
    }

    /// Receive and process incoming data (blocking with timeout)
    pub async fn recv(&mut self, recv_timeout: Duration) -> Result<bool> {
        self.recv_or_wake(recv_timeout, std::future::pending())
            .await
            .map(|r| r == RecvOutcome::Data)
    }

    /// [`Self::recv`], ended early when `wake` completes (#981): the caller has other
    /// work ready (an off-task SBI answer) and must not sit out the receive timeout.
    ///
    /// Only the socket read itself is raced against `wake` and the timeout, and
    /// `recv_from` is cancel-safe; a datagram that was read is always processed in
    /// full, because the processing runs after the race, not inside it.
    pub async fn recv_or_wake(
        &mut self,
        recv_timeout: Duration,
        wake: impl std::future::Future<Output = ()>,
    ) -> Result<RecvOutcome> {
        if !self.running {
            return Err(ServerError::NotRunning);
        }

        let read = tokio::select! {
            r = timeout(recv_timeout, self.socket.recv_from(&mut self.recv_buf)) => Some(r),
            () = wake => None,
        };
        match read {
            Some(Ok(Ok((len, from)))) => {
                let data = Bytes::copy_from_slice(&self.recv_buf[..len]);
                trace!("Received {} bytes from {}", len, from);

                self.handle_datagram(from, data).await;
                Ok(RecvOutcome::Data)
            }
            Some(Ok(Err(e))) => Err(ServerError::Io(e)),
            Some(Err(_)) => {
                // Timeout, process any pending timeouts
                self.process_timeouts().await;
                Ok(RecvOutcome::Timeout)
            }
            None => {
                // Woken early: the association timers still run, as on a timeout.
                self.process_timeouts().await;
                Ok(RecvOutcome::Woken)
            }
        }
    }

    /// Handle an incoming datagram, then the timers that are due: a peer that keeps
    /// sending must not hold up the timers of the others (#2677).
    async fn handle_datagram(&mut self, from: SocketAddr, data: Bytes) {
        let now = Instant::now();

        // Chunk type 1 is INIT.
        if data.get(12) == Some(&1) && !self.init_limiter.allow(from.ip(), now) {
            // Logged at 1, 2, 4, 8, ... drops.
            let dropped = self.init_limiter.dropped;
            if dropped.is_power_of_two() {
                warn!(
                    "SCTP INITs over the limit ({} per s from one address, burst {}): {dropped} \
                     dropped so far, the latest from {from}",
                    crate::ootb::INIT_ANSWERS_PER_SEC,
                    crate::ootb::INIT_ANSWER_BURST,
                );
            }
            self.process_timeouts().await;
            return;
        }

        let raw = data.clone();
        let refused = self.endpoint.num_refused();
        // Chunk type 10 is COOKIE ECHO; the endpoint checks the packet.
        if self.associations.len() >= self.config.max_associations as usize
            && raw.get(12) == Some(&10)
        {
            let silent = self.most_silent();
            self.endpoint.set_yielding(silent);
        }
        match self.endpoint.handle(now, from, None, None, data) {
            None => self.answer_out_of_the_blue(from, &raw).await,
            Some((handle, DatagramEvent::NewAssociation(association))) => {
                // The association it replaces ends before the new one is reported, so that
                // the owner never sees two of a peer that restarted (#2674).
                if let Some(old) = association.replaces() {
                    self.end_replaced(old, from);
                }
                self.handle_new_association(handle, association, from);
                self.service(handle, now);
            }
            Some((handle, DatagramEvent::AssociationEvent(event))) => {
                if let Some(managed) = self.associations.get_mut(&handle) {
                    managed.association.handle_event(event);
                    self.service(handle, now);
                }
            }
        }

        let refused_now = self.endpoint.num_refused();
        // Logged at 1, 2, 4, 8, ... refusals.
        if refused_now > refused && refused_now.is_power_of_two() {
            warn!(
                "SCTP association limit ({}) reached: {refused_now} handshake(s) refused so \
                 far, the latest from {from}",
                self.config.max_associations
            );
        }

        self.process_timeouts().await;
    }

    /// The association whose peer has left the most probes in a row unanswered, at least
    /// [`YIELDS_AFTER`]. At the limit it ends for a peer that is there: a gNB that comes back
    /// from another address after a crash must not wait until its old association is given up.
    fn most_silent(&self) -> Option<AssociationHandle> {
        self.associations
            .iter()
            .map(|(handle, m)| (m.association.num_unanswered(), *handle))
            .filter(|(unanswered, _)| *unanswered >= YIELDS_AFTER)
            .max_by_key(|(unanswered, _)| *unanswered)
            .map(|(_, handle)| handle)
    }

    /// End the association that the one from `from` takes the place of: the peer restarted
    /// (RFC 9260 §5.2.4 A), or the limit is reached. Nothing is sent: the peer does not know
    /// it any more, or does not answer.
    fn end_replaced(&mut self, old: AssociationHandle, from: SocketAddr) {
        let Some(managed) = self.associations.get_mut(&old) else {
            return;
        };
        if let Err(e) = managed.association.close() {
            debug!("Closing the replaced association {old:?}: {e}");
        }
        let restarted = managed.remote_addr == from;
        if let Some(association_id) = self.release_if_ended(old) {
            let reason = if restarted {
                "restarted by the peer"
            } else {
                "not answering, and the association limit is reached"
            }
            .to_string();
            warn!("SCTP association {association_id} lost: {reason}");
            self.emit(ServerEvent::AssociationClosed {
                association_id,
                reason,
            });
        }
    }

    /// #1142, RFC 9260 §8.4: a packet no association claims. A peer still talking on an
    /// association this endpoint no longer has (it restarted, or gave the peer up) is told
    /// with an ABORT, so it sets up a new one at once.
    async fn answer_out_of_the_blue(&mut self, from: SocketAddr, raw: &[u8]) {
        let Some(answer) = crate::ootb::ootb_response(raw) else {
            return;
        };
        if self.ootb_limiter.allow(std::time::Instant::now()) {
            debug!("Out-of-the-blue packet from {from}: answered (RFC 9260 §8.4)");
            if let Err(e) = self.socket.send_to(&answer, from).await {
                warn!("Out-of-the-blue answer to {from} not sent: {e}");
            }
        } else if self.ootb_limiter.suppressed.is_power_of_two() {
            // Logged at 1, 2, 4, 8, ... suppressions, so a flood is visible
            // without the log becoming the flood.
            warn!(
                "Out-of-the-blue answers over the limit ({} per s, burst {}): {} \
                 suppressed so far, the latest to {from}",
                crate::ootb::OOTB_ANSWERS_PER_SEC,
                crate::ootb::OOTB_ANSWER_BURST,
                self.ootb_limiter.suppressed
            );
        }
    }

    /// Handle a new association
    fn handle_new_association(
        &mut self,
        handle: AssociationHandle,
        association: Association,
        remote_addr: SocketAddr,
    ) {
        let association_id = self.next_association_id;
        self.next_association_id += 1;

        info!(
            "New SCTP association from {} (id: {}, handle: {:?})",
            remote_addr, association_id, handle
        );

        let managed = ManagedAssociation {
            association,
            remote_addr,
            waits: None,
        };

        self.associations.insert(handle, managed);
        self.addr_to_handle.insert(remote_addr, handle);
        self.handle_to_id.insert(handle, association_id);
        self.id_to_handle.insert(association_id, handle);

        self.emit(ServerEvent::NewAssociation {
            association_id,
            remote_addr,
        });
    }

    /// Take everything out of an association after something was put in (a packet, a timer,
    /// data to send): its events, the data that arrived, the packets to send. When it has
    /// ended, release it and report it (#2673).
    fn service(&mut self, handle: AssociationHandle, now: Instant) {
        let mut lost = None;
        loop {
            let Some(managed) = self.associations.get_mut(&handle) else {
                return;
            };
            let mut progress = false;
            let mut check_data = false;
            let mut readable: Vec<u16> = Vec::new();
            while let Some(event) = managed.association.poll() {
                progress = true;
                match event {
                    Event::Connected => debug!("Association {handle:?} connected"),
                    Event::AssociationLost { reason } => lost = Some(reason),
                    Event::Stream(StreamEvent::Readable { id }) => {
                        check_data = true;
                        if !readable.contains(&id) {
                            readable.push(id);
                        }
                    }
                    Event::Stream(_) | Event::DatagramReceived => check_data = true,
                }
            }
            while let Some(transmit) = managed.association.poll_transmit(now) {
                progress = true;
                self.outbox.push_back(transmit);
            }
            if check_data {
                self.check_for_data(handle, readable);
            }
            // Sending the SHUTDOWN COMPLETE ends an association, so look again.
            if !progress {
                break;
            }
        }
        if let Some(association_id) = self.release_if_ended(handle) {
            self.out_of_room += u64::from(lost == Some(AssociationError::OutOfRoom));
            self.not_reading += u64::from(lost == Some(AssociationError::NotReading));
            let reason = lost.map_or_else(|| "closed".to_string(), |r| r.to_string());
            warn!("SCTP association {association_id} lost: {reason}");
            self.emit(ServerEvent::AssociationClosed {
                association_id,
                reason,
            });
        }
    }

    /// Drop an association that has ended from the endpoint and from the maps. Its id, if
    /// it had ended.
    fn release_if_ended(&mut self, handle: AssociationHandle) -> Option<u64> {
        let managed = self.associations.get_mut(&handle)?;
        let ended = managed.association.poll_endpoint_event()?;
        let remote_addr = managed.remote_addr;
        self.endpoint.handle_event(handle, ended);
        self.associations.remove(&handle);
        // A newer association from the same address keeps its entry.
        if self.addr_to_handle.get(&remote_addr) == Some(&handle) {
            self.addr_to_handle.remove(&remote_addr);
        }
        let association_id = self.handle_to_id.remove(&handle)?;
        self.id_to_handle.remove(&association_id);
        Some(association_id)
    }

    fn emit(&self, event: ServerEvent) {
        if let Some(tx) = &self.event_tx {
            let _ = tx.send(event);
        }
    }

    /// Deliver every message waiting on the association's inbound streams.
    ///
    /// `readable` holds the streams sctp-proto reported as readable
    /// (`StreamEvent::Readable`) in this batch of events. Newly accepted streams are
    /// read as well. Each stream is drained, not read once: one batch can carry several
    /// messages on the same stream. Before #864 only a newly accepted stream and the
    /// fixed streams 0 and 1 were read, so a second message on stream 2 or higher stayed
    /// queued in sctp-proto and was never delivered (TS 38.412 §7 and TS 36.412 §7 allow
    /// a peer to use every negotiated stream).
    fn check_for_data(&mut self, handle: AssociationHandle, readable: Vec<u16>) {
        let configured_ppid = self.config.ppid;
        let Some(managed) = self.associations.get_mut(&handle) else {
            return;
        };
        let association_id = self.handle_to_id.get(&handle).copied();

        // Newly opened streams first, then the ones reported readable, each once, in
        // the order sctp-proto reported them.
        let mut stream_ids: Vec<u16> = Vec::new();
        while let Some(stream) = managed.association.accept_stream() {
            let stream_id = stream.stream_identifier();
            debug!("Accepted stream {} on association {:?}", stream_id, handle);
            if !stream_ids.contains(&stream_id) {
                stream_ids.push(stream_id);
            }
        }
        for stream_id in readable {
            if !stream_ids.contains(&stream_id) {
                stream_ids.push(stream_id);
            }
        }

        for stream_id in stream_ids {
            let Ok(mut stream) = managed.association.stream(stream_id) else {
                continue;
            };
            while let Ok(Some(chunks)) = stream.read() {
                let total_len = chunks.len();
                if total_len == 0 {
                    continue;
                }
                let mut buf = vec![0u8; total_len];
                if let Err(e) = chunks.read(&mut buf) {
                    warn!(
                        "Dropped a {total_len}-byte message on stream {stream_id} of {handle:?}: \
                         reading its chunks failed: {e}"
                    );
                    continue;
                }
                let message = ReceivedMessage {
                    stream_id,
                    data: Bytes::from(buf),
                    ppid: received_ppid(chunks.ppi, configured_ppid),
                };
                debug!(
                    "Received {} bytes on stream {} from {:?}",
                    message.data.len(),
                    stream_id,
                    handle
                );
                if let (Some(id), Some(tx)) = (association_id, &self.event_tx) {
                    let _ = tx.send(ServerEvent::DataReceived {
                        association_id: id,
                        message,
                    });
                }
            }
        }
    }

    /// Run the timers that are due, for all associations, give up the peers that take nothing
    /// of what waits for them, and send what there is to send.
    async fn process_timeouts(&mut self) {
        let now = Instant::now();
        let due: Vec<AssociationHandle> = self
            .associations
            .iter_mut()
            .filter_map(|(handle, managed)| {
                (managed.association.poll_timeout()? <= now).then_some(*handle)
            })
            .collect();
        for handle in due {
            if let Some(managed) = self.associations.get_mut(&handle) {
                managed.association.handle_timeout(now);
            }
            self.service(handle, now);
        }
        let max_wait = self.max_wait;
        let stuck: Vec<AssociationHandle> = self
            .associations
            .iter_mut()
            .filter_map(|(handle, managed)| managed.is_stuck(now, max_wait).then_some(*handle))
            .collect();
        for handle in stuck {
            self.give_up(handle, now);
        }
        self.flush().await;
    }

    /// End the association with an ABORT: its peer does not take what it is sent.
    fn give_up(&mut self, handle: AssociationHandle, now: Instant) {
        if let Some(managed) = self.associations.get_mut(&handle) {
            managed.association.give_up();
        }
        self.service(handle, now);
    }

    /// Send every waiting packet. One the socket refuses, for example because there is no
    /// route to that peer any more, is lost as if on the wire: SCTP repeats what matters,
    /// and the packets of the other peers still go out.
    async fn flush(&mut self) {
        while let Some(transmit) = self.endpoint.poll_transmit() {
            self.outbox.push_back(transmit);
        }
        while let Some(transmit) = self.outbox.pop_front() {
            let Payload::RawEncode(packets) = &transmit.payload else {
                continue;
            };
            for packet in packets {
                match self.socket.send_to(packet, transmit.remote).await {
                    Ok(_) => trace!("Sent {} bytes to {}", packet.len(), transmit.remote),
                    Err(e) => {
                        self.send_failures += 1;
                        // Logged at 1, 2, 4, 8, ... failures.
                        if self.send_failures.is_power_of_two() {
                            warn!(
                                "SCTP packet to {} not sent: {e} ({} failed so far)",
                                transmit.remote, self.send_failures
                            );
                        }
                    }
                }
            }
        }
    }

    /// The negotiated number of outbound streams of `association_id` (RFC 9260 §5.1.1):
    /// stream identifiers `0..n` are valid toward the peer. `None` for an unknown
    /// association (#813).
    pub fn outbound_streams(&self, association_id: u64) -> Option<u16> {
        let handle = self.id_to_handle.get(&association_id)?;
        self.associations
            .get(handle)
            .map(|managed| managed.association.max_num_outbound_streams())
    }

    /// Send data to a specific association with the server's configured PPID
    /// ([`SctpServerConfig::ppid`]: NGAP 60 by default, S1AP 18 for S1-MME).
    pub async fn send(&mut self, association_id: u64, stream_id: u16, data: &[u8]) -> Result<()> {
        let ppid = self.config.ppid;
        self.send_with_ppid(association_id, stream_id, data, ppid)
            .await
    }

    /// Send data to a specific association with an explicit PPID, which goes on
    /// the wire verbatim (#467). What the peer has no room for waits here. When that gets too
    /// much the association ends, which is reported as every other end.
    pub async fn send_with_ppid(
        &mut self,
        association_id: u64,
        stream_id: u16,
        data: &[u8],
        ppid: u32,
    ) -> Result<()> {
        let handle = *self
            .id_to_handle
            .get(&association_id)
            .ok_or(ServerError::AssociationNotFound(association_id))?;

        if let Some(managed) = self.associations.get_mut(&handle) {
            if managed.association.waiting().octets + data.len() > crate::MAX_WAITING {
                self.give_up(handle, Instant::now());
                self.flush().await;
                let why = AssociationError::NotReading.to_string();
                return Err(ServerError::SendError(why));
            }
            let ppi = PayloadProtocolIdentifier::from(ppid);

            // Try to get an existing stream first, fall back to opening a new one
            let mut stream = match managed.association.stream(stream_id) {
                Ok(s) => s,
                Err(_) => {
                    // Stream doesn't exist, try to open a new one
                    managed
                        .association
                        .open_stream(stream_id, ppi)
                        .map_err(|e| ServerError::SendError(e.to_string()))?
                }
            };

            stream
                .write_with_ppi(data, ppi)
                .map_err(|e| ServerError::SendError(e.to_string()))?;

            debug!(
                "Queued {} bytes to association {} on stream {}",
                data.len(),
                association_id,
                stream_id
            );

            self.service(handle, Instant::now());
            self.flush().await;

            Ok(())
        } else {
            Err(ServerError::AssociationNotFound(association_id))
        }
    }

    /// Send data to an association by remote address
    pub async fn send_to_addr(
        &mut self,
        remote_addr: SocketAddr,
        stream_id: u16,
        data: &[u8],
    ) -> Result<()> {
        let handle = self
            .addr_to_handle
            .get(&remote_addr)
            .ok_or(ServerError::AssociationNotFound(0))?;

        if let Some(&id) = self.handle_to_id.get(handle) {
            self.send(id, stream_id, data).await
        } else {
            Err(ServerError::AssociationNotFound(0))
        }
    }

    /// End one association with a SHUTDOWN (RFC 9260 §9.2). Its end is reported with
    /// [`ServerEvent::AssociationClosed`]; an unknown or ending one is left as it is.
    pub async fn shutdown_association(&mut self, association_id: u64) {
        let Some(&handle) = self.id_to_handle.get(&association_id) else {
            return;
        };
        if let Some(managed) = self.associations.get_mut(&handle) {
            if let Err(e) = managed.association.shutdown() {
                debug!("Association {association_id} not shut down: {e}");
            }
        }
        self.service(handle, Instant::now());
        self.flush().await;
    }

    /// Close a specific association. The caller ends it, so no
    /// [`ServerEvent::AssociationClosed`] follows. Nothing is sent now; the peer's next
    /// packet is answered with an ABORT (RFC 9260 §8.4).
    pub fn close_association(&mut self, association_id: u64) -> Result<()> {
        let Some(&handle) = self.id_to_handle.get(&association_id) else {
            return Ok(());
        };
        if let Some(managed) = self.associations.get_mut(&handle) {
            let _ = managed.association.close();
        }
        if self.release_if_ended(handle).is_some() {
            info!("Closed association {}", association_id);
        }
        Ok(())
    }

    /// End every association with a SHUTDOWN (RFC 9260 §9.2) before the server stops
    /// (#1142), waiting at most `wait` for the peers' SHUTDOWN ACKs. A peer that does
    /// not answer in time is left to the closed socket: it then gets an ABORT from the
    /// restarted endpoint's out-of-the-blue handling (§8.4) on its next packet.
    pub async fn shutdown_gracefully(&mut self, wait: Duration) -> Result<()> {
        let now = Instant::now();
        let handles: Vec<AssociationHandle> = self.associations.keys().copied().collect();
        for handle in handles {
            if let Some(managed) = self.associations.get_mut(&handle) {
                if let Err(e) = managed.association.shutdown() {
                    debug!("Association to {} not shut down: {e}", managed.remote_addr);
                }
            }
            self.service(handle, now);
        }
        self.flush().await;
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline
            && self
                .associations
                .values()
                .any(|m| !m.association.is_closed())
        {
            let left = deadline.saturating_duration_since(Instant::now());
            self.recv(left.min(Duration::from_millis(20))).await?;
        }
        let open = self
            .associations
            .values()
            .filter(|m| !m.association.is_closed())
            .count();
        if open > 0 {
            warn!("{open} SCTP association(s) not shut down within {wait:?}");
        }
        self.stop();
        Ok(())
    }

    /// Stop the server
    pub fn stop(&mut self) {
        info!("Stopping SCTP server on {}", self.local_addr);
        self.running = false;

        let ids: Vec<u64> = self.id_to_handle.keys().copied().collect();
        for id in ids {
            let _ = self.close_association(id);
        }
    }

    /// Check if running
    pub fn is_running(&self) -> bool {
        self.running
    }

    /// Get socket for external async operations
    pub fn socket(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.socket)
    }
}

impl Drop for SctpServer {
    fn drop(&mut self) {
        if self.running {
            self.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn received_ppid_is_verbatim_and_zero_takes_the_configured_one() {
        use sctp_proto::PayloadProtocolIdentifier as P;
        // NGAP and S1AP arrive as themselves, whatever the server is configured for.
        assert_eq!(
            received_ppid(P::from(60), crate::NEXTGCORE_SCTP_S1AP_PPID),
            60
        );
        assert_eq!(received_ppid(P::from(18), crate::NGAP_PPID), 18);
        // An unexpected PPID is reported, not rewritten.
        assert_eq!(received_ppid(P::from(58), crate::NGAP_PPID), 58);
        // PPID 0 (unspecified, RFC 9260 §3.3.1) takes the configured PPID.
        assert_eq!(
            received_ppid(P::from(0), crate::NGAP_PPID),
            crate::NGAP_PPID
        );
        assert_eq!(
            received_ppid(P::from(0), crate::NEXTGCORE_SCTP_S1AP_PPID),
            crate::NEXTGCORE_SCTP_S1AP_PPID
        );
    }

    #[test]
    fn test_server_config_default() {
        let config = SctpServerConfig::default();
        assert_eq!(config.max_inbound_streams, 2);
        assert_eq!(config.max_outbound_streams, 2);
        assert_eq!(config.max_message_size, 65536);
        assert_eq!(config.receive_buffer_size, 262144);
    }

    #[test]
    fn test_server_config_custom() {
        let config = SctpServerConfig {
            max_inbound_streams: 4,
            max_outbound_streams: 4,
            max_message_size: 131072,
            receive_buffer_size: 524288,
            ..Default::default()
        };
        assert_eq!(config.max_inbound_streams, 4);
        assert_eq!(config.max_outbound_streams, 4);
        assert_eq!(config.max_message_size, 131072);
        assert_eq!(config.receive_buffer_size, 524288);
        // Unset ppid keeps the NGAP default, so existing NGAP callers are
        // unaffected by the field being added.
        assert_eq!(config.ppid, crate::NGAP_PPID);
    }

    #[tokio::test]
    async fn test_server_bind() {
        let config = SctpServerConfig::default();
        let server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config).await;

        assert!(server.is_ok());
        let server = server.unwrap();
        assert!(server.is_running());
        assert_eq!(server.num_associations(), 0);
    }

    /// #981: a completed wake ends the receive wait at once; without one the
    /// receive times out as before.
    #[tokio::test]
    async fn recv_or_wake_ends_on_the_wake_or_the_timeout() {
        let mut server =
            SctpServer::bind("127.0.0.1:0".parse().unwrap(), SctpServerConfig::default())
                .await
                .unwrap();
        let started = std::time::Instant::now();
        let woken = server
            .recv_or_wake(Duration::from_secs(30), std::future::ready(()))
            .await
            .unwrap();
        assert_eq!(woken, RecvOutcome::Woken);
        assert!(started.elapsed() < Duration::from_secs(5));
        let quiet = server
            .recv_or_wake(Duration::from_millis(20), std::future::pending())
            .await
            .unwrap();
        assert_eq!(quiet, RecvOutcome::Timeout);
        assert!(!server.recv(Duration::from_millis(20)).await.unwrap());
    }

    /// #2673: a packet the socket refuses does not cost the other peers theirs.
    #[tokio::test]
    async fn a_failed_send_loses_only_its_own_packet() {
        let mut server =
            SctpServer::bind("127.0.0.1:0".parse().unwrap(), SctpServerConfig::default())
                .await
                .unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // A broadcast without SO_BROADCAST is refused by the socket.
        let refused = "255.255.255.255:9".parse().unwrap();
        for remote in [refused, peer.local_addr().unwrap()] {
            server.outbox.push_back(Transmit {
                now: Instant::now(),
                remote,
                ecn: None,
                local_ip: None,
                payload: Payload::RawEncode(vec![Bytes::from_static(b"packet")]),
            });
        }
        server.flush().await;
        assert_eq!(server.send_failures, 1);
        let mut buf = [0u8; 16];
        let got = timeout(Duration::from_secs(1), peer.recv(&mut buf)).await;
        assert_eq!(got.expect("sent").unwrap(), 6);
    }

    #[tokio::test]
    async fn test_server_bind_ipv6() {
        let config = SctpServerConfig::default();
        let server = SctpServer::bind("[::1]:0".parse().unwrap(), config).await;

        assert!(server.is_ok());
        let server = server.unwrap();
        assert!(server.is_running());
        assert!(server.local_addr().is_ipv6());
    }

    #[tokio::test]
    async fn test_server_local_addr() {
        let config = SctpServerConfig::default();
        let server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();

        let addr = server.local_addr();
        assert_eq!(addr.ip().to_string(), "127.0.0.1");
        assert!(addr.port() > 0);
    }

    #[tokio::test]
    async fn test_server_stop() {
        let config = SctpServerConfig::default();
        let mut server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();

        assert!(server.is_running());
        server.stop();
        assert!(!server.is_running());
    }

    #[tokio::test]
    async fn test_server_double_stop() {
        let config = SctpServerConfig::default();
        let mut server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();

        server.stop();
        assert!(!server.is_running());
        // Second stop should be safe
        server.stop();
        assert!(!server.is_running());
    }

    #[tokio::test]
    async fn test_server_poll_not_running() {
        let config = SctpServerConfig::default();
        let mut server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();

        server.stop();
        let result = server.poll().await;
        assert!(result.is_err());
        match result {
            Err(ServerError::NotRunning) => {}
            _ => panic!("Expected NotRunning error"),
        }
    }

    #[tokio::test]
    async fn test_server_recv_not_running() {
        let config = SctpServerConfig::default();
        let mut server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();

        server.stop();
        let result = server.recv(Duration::from_millis(10)).await;
        assert!(result.is_err());
        match result {
            Err(ServerError::NotRunning) => {}
            _ => panic!("Expected NotRunning error"),
        }
    }

    #[tokio::test]
    async fn test_server_event_sender() {
        let config = SctpServerConfig::default();
        let mut server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        server.set_event_sender(tx);

        // Verify we can receive (no events yet, so this should be empty)
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_server_socket_access() {
        let config = SctpServerConfig::default();
        let server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();

        let socket = server.socket();
        let addr = socket.local_addr().unwrap();
        assert_eq!(addr, server.local_addr());
    }

    #[tokio::test]
    async fn test_server_poll_timeout() {
        let config = SctpServerConfig::default();
        let mut server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();

        // Poll with short timeout - should return false (no data)
        let result = server.recv(Duration::from_millis(10)).await;
        assert!(result.is_ok());
        assert!(!result.unwrap());
    }

    #[tokio::test]
    async fn test_server_close_nonexistent_association() {
        let config = SctpServerConfig::default();
        let mut server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();

        // Closing a non-existent association should be ok
        let result = server.close_association(999);
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_server_send_to_nonexistent_association() {
        let config = SctpServerConfig::default();
        let mut server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();

        // Sending to non-existent association should fail
        let result = server.send(999, 0, b"test").await;
        assert!(result.is_err());
        match result {
            Err(ServerError::AssociationNotFound(id)) => assert_eq!(id, 999),
            _ => panic!("Expected AssociationNotFound error"),
        }
    }

    #[tokio::test]
    async fn test_server_send_to_addr_nonexistent() {
        let config = SctpServerConfig::default();
        let mut server = SctpServer::bind("127.0.0.1:0".parse().unwrap(), config)
            .await
            .unwrap();

        // Sending to non-existent address should fail
        let addr: SocketAddr = "192.168.1.1:12345".parse().unwrap();
        let result = server.send_to_addr(addr, 0, b"test").await;
        assert!(result.is_err());
    }

    #[test]
    fn test_server_error_display() {
        let io_err = ServerError::Io(std::io::Error::other("test error"));
        assert!(io_err.to_string().contains("I/O error"));

        let not_running = ServerError::NotRunning;
        assert!(not_running.to_string().contains("not running"));

        let assoc_not_found = ServerError::AssociationNotFound(123);
        assert!(assoc_not_found.to_string().contains("123"));

        let send_err = ServerError::SendError("test".to_string());
        assert!(send_err.to_string().contains("test"));
    }

    #[test]
    fn test_server_event_variants() {
        let new_assoc = ServerEvent::NewAssociation {
            association_id: 1,
            remote_addr: "127.0.0.1:12345".parse().unwrap(),
        };
        match new_assoc {
            ServerEvent::NewAssociation { association_id, .. } => {
                assert_eq!(association_id, 1);
            }
            _ => panic!("Wrong variant"),
        }

        let closed = ServerEvent::AssociationClosed {
            association_id: 2,
            reason: "test".to_string(),
        };
        match closed {
            ServerEvent::AssociationClosed {
                association_id,
                reason,
            } => {
                assert_eq!(association_id, 2);
                assert_eq!(reason, "test");
            }
            _ => panic!("Wrong variant"),
        }

        let data = ServerEvent::DataReceived {
            association_id: 3,
            message: crate::ReceivedMessage {
                stream_id: 0,
                data: Bytes::from_static(b"test"),
                ppid: 60,
            },
        };
        match data {
            ServerEvent::DataReceived {
                association_id,
                message,
            } => {
                assert_eq!(association_id, 3);
                assert_eq!(message.stream_id, 0);
                assert_eq!(message.ppid, 60);
            }
            _ => panic!("Wrong variant"),
        }
    }
}
