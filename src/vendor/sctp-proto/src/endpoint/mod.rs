pub(crate) mod cookie;
#[cfg(test)]
mod endpoint_test;
#[cfg(test)]
mod handshake_test;

use std::{
    collections::{HashMap, VecDeque},
    fmt, iter,
    net::{IpAddr, SocketAddr},
    ops::{Index, IndexMut},
    sync::Arc,
    time::Instant,
};

use self::cookie::{Cookie, CookieJar, Refused};
use crate::association::Association;
use crate::chunk::chunk_abort::ChunkAbort;
use crate::chunk::chunk_error::ChunkError;
use crate::chunk::chunk_init::ChunkInit;
use crate::chunk::chunk_type::{CT_COOKIE_ECHO, CT_INIT};
use crate::chunk::{Chunk, ErrorCause, OUT_OF_RESOURCE, STALE_COOKIE_ERROR};
use crate::config::{ClientConfig, EndpointConfig, ServerConfig, TransportConfig};
use crate::packet::{CommonHeader, Packet, PartialDecode};
use crate::param::param_state_cookie::ParamStateCookie;
use crate::shared::{
    AssociationEvent, AssociationEventInner, AssociationId, EndpointEvent, EndpointEventInner,
};
use crate::util::{AssociationIdGenerator, RandomAssociationIdGenerator};
use crate::{EcnCodepoint, Payload, Transmit};

use bytes::Bytes;
use log::{debug, trace};
use rand::{rngs::StdRng, SeedableRng};
use rustc_hash::FxHashMap;
use slab::Slab;
use thiserror::Error;

/// The main entry point to the library
///
/// This object performs no I/O whatsoever. Instead, it generates a stream of packets to send via
/// `poll_transmit`, and consumes incoming packets and association-generated events via `handle` and
/// `handle_event`.
pub struct Endpoint {
    rng: StdRng,
    transmits: VecDeque<Transmit>,
    /// Identifies associations based on the INIT Dst AID the peer utilized
    ///
    /// Uses a standard `HashMap` to protect against hash collision attacks.
    association_ids_init: HashMap<AssociationId, AssociationHandle>,
    /// Identifies associations based on locally created CIDs
    ///
    /// Uses a cheaper hash function since keys are locally created
    association_ids: FxHashMap<AssociationId, AssociationHandle>,

    associations: Slab<AssociationMeta>,
    local_cid_generator: Box<dyn AssociationIdGenerator>,
    config: Arc<EndpointConfig>,
    server_config: Option<Arc<ServerConfig>>,
    /// Whether incoming associations should be unconditionally rejected by a server
    ///
    /// Equivalent to a `ServerConfig.accept_buffer` of `0`, but can be changed after the endpoint is constructed.
    reject_new_associations: bool,

    // The server side of the handshake, nextgcore patch (#2674).
    /// Made with the first INIT.
    cookies: Option<CookieJar>,
    /// The live association of each peer that set one up here.
    peers: HashMap<Peer, AssociationHandle>,
    /// Handshakes answered with an ABORT, "Out of Resource".
    refused: u64,
    /// The association that may end for a new one at the limit.
    yielding: Option<AssociationHandle>,
}

/// What tells the peers of an endpoint apart: the UDP address, the SCTP port of the peer and
/// the one it sends to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Peer {
    remote: SocketAddr,
    peer_port: u16,
    local_port: u16,
}

impl Peer {
    fn sender_of(remote: SocketAddr, header: &CommonHeader) -> Self {
        Self {
            remote,
            peer_port: header.source_port,
            local_port: header.destination_port,
        }
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("Endpoint<T>")
            .field("rng", &self.rng)
            .field("transmits", &self.transmits)
            .field("association_ids_initial", &self.association_ids_init)
            .field("association_ids", &self.association_ids)
            .field("associations", &self.associations)
            .field("config", &self.config)
            .field("server_config", &self.server_config)
            .field("reject_new_associations", &self.reject_new_associations)
            .finish()
    }
}

impl Endpoint {
    /// Create a new endpoint
    ///
    /// Returns `Err` if the configuration is invalid.
    pub fn new(config: Arc<EndpointConfig>, server_config: Option<Arc<ServerConfig>>) -> Self {
        let rng = {
            let mut base = rand::rng();
            StdRng::from_rng(&mut base)
        };
        Self {
            rng,
            transmits: VecDeque::new(),
            association_ids_init: HashMap::default(),
            association_ids: FxHashMap::default(),
            associations: Slab::new(),
            local_cid_generator: (config.aid_generator_factory.as_ref())(),
            reject_new_associations: false,
            cookies: None,
            peers: HashMap::default(),
            refused: 0,
            yielding: None,
            config,
            server_config,
        }
    }

    /// Get the next packet to transmit
    #[must_use]
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.transmits.pop_front()
    }

    /// Replace the server configuration, affecting new incoming associations only
    pub fn set_server_config(&mut self, server_config: Option<Arc<ServerConfig>>) {
        self.server_config = server_config;
    }

    /// Process `EndpointEvent`s emitted from related `Association`s
    ///
    /// In turn, processing this event may return a `AssociationEvent` for the same `Association`.
    pub fn handle_event(
        &mut self,
        ch: AssociationHandle,
        event: EndpointEvent,
    ) -> Option<AssociationEvent> {
        match event.0 {
            EndpointEventInner::Drained => {
                let conn = self.associations.remove(ch.0);
                self.association_ids_init.remove(&conn.init_cid);
                for cid in conn.loc_cids.values() {
                    self.association_ids.remove(cid);
                }
                // After a restart the peer's entry is the new association's.
                if let Some(peer) = conn.peer {
                    if self.peers.get(&peer) == Some(&ch) {
                        self.peers.remove(&peer);
                    }
                }
            }
        }
        None
    }

    /// The number of associations this endpoint holds. nextgcore patch (#2673).
    pub fn num_associations(&self) -> usize {
        self.associations.len()
    }

    /// How many handshakes were refused because `ServerConfig::with_concurrent_associations`
    /// is reached. nextgcore patch (#2674).
    pub fn num_refused(&self) -> u64 {
        self.refused
    }

    /// Name the association that may end for a new one while the limit is reached. The new
    /// one then names it in `Association::replaces()`. The endpoint does not see which peers
    /// still answer; its owner does. nextgcore patch (#2674).
    pub fn set_yielding(&mut self, association: Option<AssociationHandle>) {
        self.yielding = association;
    }

    /// Process an incoming UDP datagram
    pub fn handle(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<EcnCodepoint>,
        data: Bytes,
    ) -> Option<(AssociationHandle, DatagramEvent)> {
        let partial_decode = match PartialDecode::unmarshal(&data) {
            Ok(x) => x,
            Err(err) => {
                trace!("malformed header: {}", err);
                return None;
            }
        };

        //
        // Handle packet on existing association, if any
        //
        // nextgcore patch (#2674): an INIT never reaches an association. Upstream looked its
        // Initiate Tag up among the local tags.
        if partial_decode.first_chunk_type == CT_INIT {
            self.handle_init(now, remote, local_ip, &data);
            return None;
        }
        let dst_cid = partial_decode.common_header.verification_tag;
        let known_ch = self.association_ids.get(&dst_cid).cloned();

        // nextgcore #1142, RFC 9260 §8.5.1 B: an ABORT or SHUTDOWN COMPLETE with the T
        // bit carries the peer's tag, which this endpoint does not index. It belongs to
        // the one association with that remote; the association checks the tag.
        let known_ch = known_ch.or_else(|| {
            if !partial_decode.is_reflected_end() {
                return None;
            }
            let mut matching = self
                .associations
                .iter()
                .filter(|(_, meta)| meta.initial_remote == remote)
                .map(|(i, _)| AssociationHandle(i));
            match (matching.next(), matching.next()) {
                (Some(ch), None) => Some(ch),
                _ => None,
            }
        });

        if let Some(ch) = known_ch {
            return Some((
                ch,
                DatagramEvent::AssociationEvent(AssociationEvent(AssociationEventInner::Datagram(
                    Transmit {
                        now,
                        remote,
                        ecn,
                        payload: Payload::PartialDecode(partial_decode),
                        local_ip,
                    },
                ))),
            ));
        }

        //
        // Potentially create a new association
        //
        self.handle_cookie_echo(now, remote, local_ip, ecn, partial_decode, &data)
            .map(|(ch, a)| (ch, DatagramEvent::NewAssociation(a)))
    }

    /// Initiate an Association
    pub fn connect(
        &mut self,
        config: ClientConfig,
        remote: SocketAddr,
    ) -> Result<(AssociationHandle, Association), ConnectError> {
        if self.is_full() {
            return Err(ConnectError::TooManyAssociations);
        }
        if remote.port() == 0 {
            return Err(ConnectError::InvalidRemoteAddress(remote));
        }

        let remote_aid = RandomAssociationIdGenerator::new().generate_aid();
        let local_aid = self.new_aid();

        let (ch, conn) = self.add_association(
            remote_aid,
            local_aid,
            remote,
            None,
            Instant::now(),
            None,
            config.transport,
        );
        Ok((ch, conn))
    }

    fn new_aid(&mut self) -> AssociationId {
        loop {
            let aid = self.local_cid_generator.generate_aid();
            if aid != 0 && !self.association_ids.contains_key(&aid) {
                break aid;
            }
        }
    }

    /// Whether one more association is too many. nextgcore patch (#2674).
    fn at_limit(&self, server_config: &ServerConfig) -> bool {
        self.is_full() || self.associations.len() >= server_config.concurrent_associations as usize
    }

    /// Answers an INIT with an INIT ACK and keeps nothing (RFC 9260 section 5.1.3), also when
    /// the peer has an association here (section 5.2.2). nextgcore patch (#2674).
    fn handle_init(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        data: &Bytes,
    ) {
        // An endpoint that only connects has no server configuration.
        let Some(server_config) = self.server_config.clone() else {
            return;
        };
        if self.reject_new_associations {
            return;
        }
        let packet = match Packet::unmarshal(data).and_then(|p| p.check_packet().map(|_| p)) {
            Ok(packet) => packet,
            Err(err) => {
                debug!("INIT from {remote} discarded: {err}");
                return;
            }
        };
        let Some(init) = packet
            .chunks
            .first()
            .and_then(|c| c.as_any().downcast_ref::<ChunkInit>())
        else {
            return;
        };
        if let Err(err) = init.check() {
            debug!("INIT from {remote} discarded: {err}");
            return;
        }
        let peer = Peer::sender_of(remote, &packet.common_header);
        let tie_tag = self
            .peers
            .get(&peer)
            .map_or(0, |ch| self.associations[*ch].tie_tag);

        let transport = &server_config.transport;
        // Section 5.1.1: the outbound streams are bounded by the peer's MIS, the inbound
        // ones by its OS (#813).
        let cookie = Cookie {
            local_tag: self.new_aid(),
            peer_tag: init.initiate_tag,
            local_tsn: rand::random(),
            peer_tsn: init.initial_tsn,
            peer_window: init.advertised_receiver_window_credit,
            outbound_streams: transport
                .max_num_outbound_streams()
                .min(init.num_inbound_streams),
            inbound_streams: transport
                .max_num_inbound_streams()
                .min(init.num_outbound_streams),
            local_port: peer.local_port,
            peer_port: peer.peer_port,
            forward_tsn: init.supports_forward_tsn(),
            tie_tag,
        };
        let sealed = self
            .cookies
            .get_or_insert_with(|| CookieJar::new(now))
            .seal(now, remote, &cookie);
        let mut init_ack = ChunkInit {
            is_ack: true,
            initiate_tag: cookie.local_tag,
            initial_tsn: cookie.local_tsn,
            num_outbound_streams: cookie.outbound_streams,
            num_inbound_streams: cookie.inbound_streams,
            advertised_receiver_window_credit: transport.max_receive_buffer_size(),
            params: vec![Box::new(ParamStateCookie { cookie: sealed })],
        };
        init_ack.set_supported_extensions();
        self.send(now, peer, local_ip, cookie.peer_tag, Box::new(init_ack));
    }

    /// Sets the association of a COOKIE ECHO up (RFC 9260 sections 5.1.5 and 5.2.4). One that
    /// names a live association by its tag does not come here: the association answers it.
    /// nextgcore patch (#2674).
    fn handle_cookie_echo(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<EcnCodepoint>,
        partial_decode: PartialDecode,
        data: &Bytes,
    ) -> Option<(AssociationHandle, Association)> {
        if partial_decode.first_chunk_type != CT_COOKIE_ECHO {
            return None;
        }
        let server_config = self.server_config.clone()?;
        if self.reject_new_associations {
            return None;
        }
        let peer = Peer::sender_of(remote, &partial_decode.common_header);
        let sealed = partial_decode.cookie.clone()?;
        let opened = self.cookies.as_ref()?.open(now, remote, &sealed);
        let (Ok(cookie) | Err(Refused::Stale(cookie, _))) = opened else {
            debug!("COOKIE ECHO from {remote} discarded: not a cookie for it");
            return None;
        };
        if cookie.local_tag != partial_decode.common_header.verification_tag
            || cookie.peer_port != peer.peer_port
            || cookie.local_port != peer.local_port
        {
            debug!("COOKIE ECHO from {remote} discarded: not its tag or ports");
            return None;
        }
        if let Err(Refused::Stale(_, over)) = opened {
            debug!("COOKIE ECHO from {remote}: the cookie is {over:?} too old");
            let micros = u32::try_from(over.as_micros()).unwrap_or(u32::MAX);
            let stale = ChunkError {
                error_causes: vec![ErrorCause {
                    code: STALE_COOKIE_ERROR,
                    raw: Bytes::copy_from_slice(&micros.to_be_bytes()),
                }],
            };
            self.send(now, peer, local_ip, cookie.peer_tag, Box::new(stale));
            return None;
        }
        // The DATA in the same packet belongs to the association, so all of it must parse.
        if let Err(err) = Packet::unmarshal(data).and_then(|p| p.check_packet()) {
            debug!("COOKIE ECHO from {remote} discarded: {err}");
            return None;
        }

        // Table 12: a peer with an association here has restarted if the cookie answers an
        // INIT that came while that association lived (A). Any other one is late (C).
        let replaces = self.peers.get(&peer).copied();
        if replaces.is_some_and(|ch| self.associations[ch].tie_tag != cookie.tie_tag) {
            debug!("COOKIE ECHO from {remote} discarded: its association is up");
            return None;
        }
        // The peer has shown that it is at its address. Only here the limit counts: an INIT
        // costs nothing.
        let replaces = match replaces {
            None if self.at_limit(&server_config) => {
                let yielding = self.yielding.filter(|ch| self.associations.contains(ch.0));
                if yielding.is_none() {
                    self.refuse(now, peer, local_ip, cookie.peer_tag);
                    return None;
                }
                yielding
            }
            other => other,
        };

        let mut conn = Association::accept(
            server_config.clone(),
            self.config.get_max_payload_size(),
            remote,
            local_ip,
            now,
            &cookie,
            sealed,
            replaces,
        );
        let ch = self.register(AssociationMeta {
            init_cid: cookie.peer_tag,
            cids_issued: 0,
            loc_cids: iter::once((0, cookie.local_tag)).collect(),
            initial_remote: remote,
            peer: Some(peer),
            tie_tag: rand::random::<u64>().max(1),
        });
        self.peers.insert(peer, ch);

        conn.handle_event(AssociationEvent(AssociationEventInner::Datagram(
            Transmit {
                now,
                remote,
                ecn,
                payload: Payload::PartialDecode(partial_decode),
                local_ip,
            },
        )));
        Some((ch, conn))
    }

    /// The ABORT for a handshake above the limit (RFC 9260 section 3.3.10.4).
    fn refuse(&mut self, now: Instant, peer: Peer, local_ip: Option<IpAddr>, tag: u32) {
        self.refused += 1;
        let abort = ChunkAbort {
            error_causes: vec![ErrorCause {
                code: OUT_OF_RESOURCE,
                raw: Bytes::new(),
            }],
        };
        self.send(now, peer, local_ip, tag, Box::new(abort));
    }

    /// Queues one chunk for a peer without an association.
    fn send(
        &mut self,
        now: Instant,
        peer: Peer,
        local_ip: Option<IpAddr>,
        verification_tag: u32,
        chunk: Box<dyn Chunk + Send + Sync>,
    ) {
        let packet = Packet {
            common_header: CommonHeader {
                source_port: peer.local_port,
                destination_port: peer.peer_port,
                verification_tag,
            },
            chunks: vec![chunk],
        };
        match packet.marshal() {
            Ok(raw) => self.transmits.push_back(Transmit {
                now,
                remote: peer.remote,
                ecn: None,
                payload: Payload::RawEncode(vec![raw]),
                local_ip,
            }),
            Err(err) => debug!("answer to {} not sent: {err}", peer.remote),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_association(
        &mut self,
        remote_aid: AssociationId,
        local_aid: AssociationId,
        remote_addr: SocketAddr,
        local_ip: Option<IpAddr>,
        now: Instant,
        server_config: Option<Arc<ServerConfig>>,
        transport_config: Arc<TransportConfig>,
    ) -> (AssociationHandle, Association) {
        let conn = Association::new(
            server_config,
            transport_config,
            self.config.get_max_payload_size(),
            local_aid,
            remote_addr,
            local_ip,
            now,
        );

        let ch = self.register(AssociationMeta {
            init_cid: remote_aid,
            cids_issued: 0,
            loc_cids: iter::once((0, local_aid)).collect(),
            initial_remote: remote_addr,
            peer: None,
            tie_tag: 0,
        });

        (ch, conn)
    }

    fn register(&mut self, meta: AssociationMeta) -> AssociationHandle {
        let tags: Vec<_> = meta.loc_cids.values().copied().collect();
        let ch = AssociationHandle(self.associations.insert(meta));
        for tag in tags {
            self.association_ids.insert(tag, ch);
        }
        ch
    }

    /// Unconditionally reject future incoming associations
    pub fn reject_new_associations(&mut self) {
        self.reject_new_associations = true;
    }

    /// Access the configuration used by this endpoint
    pub fn config(&self) -> &EndpointConfig {
        &self.config
    }

    /// Whether we've used up 3/4 of the available AID space
    fn is_full(&self) -> bool {
        (((u32::MAX >> 1) + (u32::MAX >> 2)) as usize) < self.association_ids.len()
    }
}

#[derive(Debug)]
pub(crate) struct AssociationMeta {
    init_cid: AssociationId,
    /// Number of local association IDs.
    cids_issued: u64,
    loc_cids: FxHashMap<u64, AssociationId>,
    /// Remote address the association began with
    ///
    /// Only needed to support associations with zero-length AIDs, which cannot migrate, so we don't
    /// bother keeping it up to date.
    initial_remote: SocketAddr,
    /// Set for an association a peer set up here. nextgcore patch (#2674).
    peer: Option<Peer>,
    /// The Tie-Tag for the cookies of INITs that come while it lives, not 0 if `peer` is set.
    tie_tag: u64,
}

/// Internal identifier for an `Association` currently associated with an endpoint
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct AssociationHandle(pub usize);

impl From<AssociationHandle> for usize {
    fn from(x: AssociationHandle) -> usize {
        x.0
    }
}

impl Index<AssociationHandle> for Slab<AssociationMeta> {
    type Output = AssociationMeta;
    fn index(&self, ch: AssociationHandle) -> &AssociationMeta {
        &self[ch.0]
    }
}

impl IndexMut<AssociationHandle> for Slab<AssociationMeta> {
    fn index_mut(&mut self, ch: AssociationHandle) -> &mut AssociationMeta {
        &mut self[ch.0]
    }
}

/// Event resulting from processing a single datagram
#[allow(clippy::large_enum_variant)] // Not passed around extensively
pub enum DatagramEvent {
    /// The datagram is redirected to its `Association`
    AssociationEvent(AssociationEvent),
    /// The datagram has resulted in starting a new `Association`
    NewAssociation(Association),
}

/// Errors in the parameters being used to create a new association
///
/// These arise before any I/O has been performed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConnectError {
    /// The endpoint can no longer create new associations
    ///
    /// Indicates that a necessary component of the endpoint has been dropped or otherwise disabled.
    #[error("endpoint stopping")]
    EndpointStopping,
    /// The number of active associations on the local endpoint is at the limit
    ///
    /// Try using longer association IDs.
    #[error("too many associations")]
    TooManyAssociations,
    /// The domain name supplied was malformed
    #[error("invalid DNS name: {0}")]
    InvalidDnsName(String),
    /// The remote [`SocketAddr`] supplied was malformed
    ///
    /// Examples include attempting to connect to port 0, or using an inappropriate address family.
    #[error("invalid remote address: {0}")]
    InvalidRemoteAddress(SocketAddr),
    /// No default client configuration was set up
    ///
    /// Use `Endpoint::connect_with` to specify a client configuration.
    #[error("no default client config")]
    NoDefaultClientConfig,
}
