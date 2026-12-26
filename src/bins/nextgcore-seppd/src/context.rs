//! SEPP Context Management
//!
//! Port of src/sepp/context.c - SEPP context with peer node and association management

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use tokio::time::Instant;

use crate::handshake_sm::HandshakeState;
use crate::n32_server::{OLD_CONTEXT_TIME, SEND_ON_OLD_CONTEXT};
use crate::n32c_handler::{ApiIeMapping, ParameterUpdate};
use crate::peer_policy::{same_route, PeerPolicy};
use crate::prins::VerifyingKeys;

/// Maximum number of PLMN IDs per SEPP node
pub const MAX_NUM_OF_PLMN: usize = 16;

/// Security capability enumeration (from OpenAPI)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecurityCapability {
    #[default]
    Null,
    Tls,
    Prins,
    None,
}

impl SecurityCapability {
    pub fn to_string(&self) -> &'static str {
        match self {
            SecurityCapability::Null => "NULL",
            SecurityCapability::Tls => "TLS",
            SecurityCapability::Prins => "PRINS",
            SecurityCapability::None => "NONE",
        }
    }

    pub fn from_string(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            "TLS" => SecurityCapability::Tls,
            "PRINS" => SecurityCapability::Prins,
            "NONE" => SecurityCapability::None,
            _ => SecurityCapability::Null,
        }
    }
}

/// NF Type enumeration (from OpenAPI)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NfType {
    #[default]
    Null,
    Nrf,
    Udm,
    Amf,
    Smf,
    Ausf,
    Nef,
    Pcf,
    Smsf,
    Nssf,
    Udr,
    Sepp,
    Scp,
    Bsf,
}

impl NfType {
    pub fn to_string(&self) -> &'static str {
        match self {
            NfType::Null => "NULL",
            NfType::Nrf => "NRF",
            NfType::Udm => "UDM",
            NfType::Amf => "AMF",
            NfType::Smf => "SMF",
            NfType::Ausf => "AUSF",
            NfType::Nef => "NEF",
            NfType::Pcf => "PCF",
            NfType::Smsf => "SMSF",
            NfType::Nssf => "NSSF",
            NfType::Udr => "UDR",
            NfType::Sepp => "SEPP",
            NfType::Scp => "SCP",
            NfType::Bsf => "BSF",
        }
    }

    pub fn from_string(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            "NRF" => NfType::Nrf,
            "UDM" => NfType::Udm,
            "AMF" => NfType::Amf,
            "SMF" => NfType::Smf,
            "AUSF" => NfType::Ausf,
            "NEF" => NfType::Nef,
            "PCF" => NfType::Pcf,
            "SMSF" => NfType::Smsf,
            "NSSF" => NfType::Nssf,
            "UDR" => NfType::Udr,
            "SEPP" => NfType::Sepp,
            "SCP" => NfType::Scp,
            "BSF" => NfType::Bsf,
            _ => NfType::Null,
        }
    }
}

/// SBI Service Type enumeration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SbiServiceType {
    #[default]
    Null,
    NnrfNfm,
    NnrfDisc,
    N32cHandshake,
}

impl SbiServiceType {
    pub fn from_name(name: &str) -> Self {
        match name {
            "nnrf-nfm" => SbiServiceType::NnrfNfm,
            "nnrf-disc" => SbiServiceType::NnrfDisc,
            "n32c-handshake" => SbiServiceType::N32cHandshake,
            _ => SbiServiceType::Null,
        }
    }

    pub fn to_name(&self) -> &'static str {
        match self {
            SbiServiceType::Null => "",
            SbiServiceType::NnrfNfm => "nnrf-nfm",
            SbiServiceType::NnrfDisc => "nnrf-disc",
            SbiServiceType::N32cHandshake => "n32c-handshake",
        }
    }
}

/// PLMN ID structure
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PlmnId {
    pub mcc: u16,
    pub mnc: u16,
    pub mnc_len: u8,
}

impl PlmnId {
    pub fn new(mcc: u16, mnc: u16, mnc_len: u8) -> Self {
        Self { mcc, mnc, mnc_len }
    }

    pub fn build(mcc: i32, mnc: i32, mnc_len: usize) -> Self {
        Self {
            mcc: mcc as u16,
            mnc: mnc as u16,
            mnc_len: mnc_len as u8,
        }
    }

    pub fn mcc(&self) -> u16 {
        self.mcc
    }

    pub fn mnc(&self) -> u16 {
        self.mnc
    }
}

/// A SEPP FQDN as a certificate's DNS SAN is compared: trimmed, without a
/// trailing dot, lowercase.
pub fn normalized_sepp_fqdn(fqdn: &str) -> String {
    fqdn.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// N32-f security material established via the N32-c exchange-params
/// handshake (TS 29.573 sec 6.1.5.3, TS 33.501 §13.2.4.4.1)
#[derive(Debug, Clone)]
pub struct N32fSecurityInfo {
    /// N32-f context ID allocated by the local SEPP (peer addresses us with it)
    pub local_context_id: String,
    /// N32-f context ID allocated by the peer SEPP (we address the peer with it)
    pub peer_context_id: String,
    /// The full N32-f key hierarchy (four A256GCM session keys + four IV
    /// salts) derived from the 64-octet N32 master via the N32-KDF.
    pub key_material: crate::n32c_handler::N32fKeyMaterial,
    /// This SEPP's N32-c role: selects which half of the key hierarchy we use
    /// to protect the messages we originate (initiator → parallel,
    /// responder → reverse).
    pub role: crate::n32c_handler::N32fRole,
    /// Key identifier for JOSE headers (the canonical N32-f context ID)
    pub kid: String,
    /// The SEQ counters and replay windows that belong to `key_material`.
    pub seq: Arc<crate::prins::SeqState>,
    /// Selected JWE cipher suite (e.g. "A256GCM")
    pub jwe_cipher_suite: String,
    /// Selected JWS cipher suite (e.g. "ES256")
    pub jws_cipher_suite: String,
    /// The ES256 keys that the peer SEPP listed in this exchange, by
    /// `ipxProviderId` (TS 33.501 §13.2.4.7). They serve the messages of this
    /// context only, and go away with it.
    pub verifying_keys: VerifyingKeys,
    /// The IEs that the intermediaries on the side of the peer SEPP may change, from
    /// its policy.
    pub modifiable: Arc<Vec<ApiIeMapping>>,
}

/// The N32-f context that a newer one has replaced.
#[derive(Debug, Clone)]
pub struct PreviousContext {
    pub security: N32fSecurityInfo,
    /// Messages of the peer are taken until then.
    pub until: Instant,
    /// This SEPP sends with it until then, or until the peer has used the new one:
    /// the peer started the exchange, and may not have the answer yet.
    pub send_until: Option<Instant>,
}

/// SEPP Node structure - represents a peer SEPP
/// Port of sepp_node_t from context.h
#[derive(Debug, Clone)]
pub struct SeppNode {
    /// Node ID (pool ID)
    pub id: u64,
    /// Receiver FQDN (peer SEPP identifier)
    pub receiver: String,
    /// Negotiated security scheme
    pub negotiated_security_scheme: SecurityCapability,
    /// Whether target API root is supported
    pub target_apiroot_supported: bool,
    /// PLMN IDs served by this peer SEPP
    pub plmn_ids: Vec<PlmnId>,
    /// Target PLMN ID (for outbound routing)
    pub target_plmn_id: Option<PlmnId>,
    /// Supported features bitmap
    pub supported_features: u64,
    /// Handshake state machine state
    pub handshake_state: HandshakeState,
    /// Timer for peer establishment retry
    pub establish_timer_active: bool,
    /// Client ID for N32c interface
    pub client_id: Option<u64>,
    /// Client ID for N32f interface
    pub n32f_client_id: Option<u64>,
    /// The apiRoot of the peer SEPP (e.g. "https://host:port"), from the
    /// configuration only. Without it nothing can be sent to that SEPP.
    pub peer_api_root: Option<String>,
    /// N32-f security material (PRINS), established via exchange-params
    pub n32f_security: Option<N32fSecurityInfo>,
    /// The PRINS context before that one, for messages under way.
    pub n32f_previous: Option<PreviousContext>,
    /// The PRINS context is in use and should be replaced ([`crate::prins::SeqState`]).
    pub renewal_due: bool,
    /// An N32-c exchange that this SEPP started with the peer is not finished.
    pub own_exchange: bool,
    /// How many handshakes with the peer were completed, by either side.
    pub handshakes: u64,
    /// When the peer completed the last of them, if it was the peer.
    pub completed_by_peer: Option<Instant>,
    /// The peer answered that it does not have the context of the last handshake.
    pub context_refused: bool,
    /// The log has said that the peer uses the older form of PRINS messages.
    pub older_form_logged: bool,
    /// This SEPP starts no handshake with the peer before this time.
    pub next_handshake: Option<Instant>,
}

/// Why the result of an N32-c exchange is not stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreRefusal {
    /// The peer started the exchange, and one that this SEPP started is not
    /// finished.
    OwnExchange,
    /// Another peer SEPP has this PLMN ID (TS 33.501 §13.1.2).
    PlmnTaken(PlmnId),
    /// There is no such node.
    NoNode,
}

impl SeppNode {
    pub fn new(id: u64, receiver: &str) -> Self {
        Self {
            id,
            receiver: receiver.to_string(),
            negotiated_security_scheme: SecurityCapability::Null,
            target_apiroot_supported: false,
            plmn_ids: Vec::new(),
            target_plmn_id: None,
            supported_features: 0,
            handshake_state: HandshakeState::Initial,
            establish_timer_active: false,
            client_id: None,
            n32f_client_id: None,
            peer_api_root: None,
            n32f_security: None,
            n32f_previous: None,
            renewal_due: false,
            own_exchange: false,
            handshakes: 0,
            completed_by_peer: None,
            context_refused: false,
            older_form_logged: false,
            next_handshake: None,
        }
    }

    /// Whether messages can go to the peer only after another handshake.
    pub fn needs_handshake(&self) -> bool {
        self.handshake_state != HandshakeState::Established || self.context_refused
    }

    /// The PRINS context for the next message to the peer.
    pub fn sending_context(&self) -> Option<&N32fSecurityInfo> {
        let now = Instant::now();
        self.n32f_previous
            .as_ref()
            .filter(|previous| previous.send_until.is_some_and(|until| now < until))
            .map(|previous| &previous.security)
            .or(self.n32f_security.as_ref())
    }

    /// The PRINS context with the ID that this SEPP gave it, which the peer puts
    /// into its messages.
    pub fn context_with_id(&self, local_context_id: &str) -> Option<&N32fSecurityInfo> {
        let now = Instant::now();
        let previous = self.n32f_previous.as_ref();
        self.n32f_security
            .iter()
            .chain(previous.filter(|p| now < p.until).map(|p| &p.security))
            .find(|security| security.local_context_id == local_context_id)
    }

    pub fn add_plmn_id(&mut self, plmn_id: PlmnId) {
        if self.plmn_ids.len() < MAX_NUM_OF_PLMN {
            self.plmn_ids.push(plmn_id);
        }
    }

    pub fn set_target_plmn_id(&mut self, plmn_id: PlmnId) {
        self.target_plmn_id = Some(plmn_id);
    }

    pub fn has_plmn_id(&self, mcc: u16, mnc: u16) -> bool {
        self.plmn_ids.iter().any(|p| p.mcc == mcc && p.mnc == mnc)
    }
}

/// SEPP Association structure - tracks forwarded requests
/// Port of sepp_assoc_t from context.h
#[derive(Debug, Clone)]
pub struct SeppAssoc {
    /// Association pool ID
    pub id: u64,
    /// Stream ID for the associated HTTP/2 stream
    pub stream_id: u64,
    /// Client ID (for response routing)
    pub client_id: Option<u64>,
    /// Original request (stored for forwarding)
    pub request: Option<SbiRequest>,
    /// Service type
    pub service_type: SbiServiceType,
    /// Requester NF type
    pub requester_nf_type: NfType,
    /// NF service producer instance ID
    pub nf_service_producer_id: Option<String>,
}

/// Simplified SBI request for storage
#[derive(Debug, Clone)]
pub struct SbiRequest {
    pub method: String,
    pub uri: String,
    pub headers: HashMap<String, String>,
    pub body: Option<Vec<u8>>,
}

impl SeppAssoc {
    pub fn new(id: u64, stream_id: u64) -> Self {
        Self {
            id,
            stream_id,
            client_id: None,
            request: None,
            service_type: SbiServiceType::Null,
            requester_nf_type: NfType::Null,
            nf_service_producer_id: None,
        }
    }
}

/// SEPP security capability configuration
#[derive(Debug, Clone, Default)]
pub struct SecurityCapabilityConfig {
    pub tls: bool,
    pub prins: bool,
}

/// SEPP Context - main context structure for SEPP
/// Port of sepp_context_t from context.h
pub struct SeppContext {
    /// Sender FQDN (this SEPP's identifier)
    pub sender: Option<String>,
    /// Security capability configuration
    pub security_capability: SecurityCapabilityConfig,
    /// Whether target API root is supported
    pub target_apiroot_supported: bool,
    /// PLMN IDs served by this SEPP (sent in N32-c handshake messages)
    pub serving_plmn_ids: Vec<PlmnId>,
    /// The serving PLMN a message without an originating network is of, when
    /// there are several (`--originating-plmn`)
    pub originating_plmn: Option<PlmnId>,
    /// The port where NFs reach this SEPP, for the telescopic FQDNs that it writes into
    /// messages; `None` when it writes none (`--telescopic-fqdn`)
    pub telescopic_port: Option<u16>,
    /// What the peers do not get to know of this PLMN (`--hide-domain`, `--hide-network`)
    pub topology: Option<Arc<crate::topology::Hiding>>,
    /// Which PLMN IDs each peer SEPP may represent (`--peer-plmn`)
    pub peer_policy: PeerPolicy,
    /// Peer SEPP node list (by ID)
    peer_list: RwLock<HashMap<u64, SeppNode>>,
    /// Association list (by ID)
    assoc_list: RwLock<HashMap<u64, SeppAssoc>>,
    /// Next node ID
    next_node_id: AtomicUsize,
    /// Next association ID
    next_assoc_id: AtomicUsize,
    /// Maximum number of nodes
    max_num_of_node: usize,
    /// Maximum number of associations
    max_num_of_assoc: usize,
    /// Context initialized flag
    initialized: AtomicBool,
}

impl SeppContext {
    pub fn new() -> Self {
        Self {
            sender: None,
            security_capability: SecurityCapabilityConfig {
                tls: true,
                prins: false,
            },
            target_apiroot_supported: true,
            serving_plmn_ids: Vec::new(),
            originating_plmn: None,
            telescopic_port: None,
            topology: None,
            peer_policy: PeerPolicy::default(),
            peer_list: RwLock::new(HashMap::new()),
            assoc_list: RwLock::new(HashMap::new()),
            next_node_id: AtomicUsize::new(1),
            next_assoc_id: AtomicUsize::new(1),
            max_num_of_node: 0,
            max_num_of_assoc: 0,
            initialized: AtomicBool::new(false),
        }
    }

    /// The security mechanisms for peer SEPP `fqdn`
    /// ([`PeerPolicy::security_with`]).
    pub fn security_with(&self, fqdn: &str) -> SecurityCapabilityConfig {
        self.peer_policy
            .security_with(fqdn, &self.security_capability)
    }

    pub fn init(&mut self, max_node: usize, max_assoc: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.max_num_of_node = max_node;
        self.max_num_of_assoc = max_assoc;
        self.initialized.store(true, Ordering::SeqCst);
        log::info!("SEPP context initialized (max_node={max_node}, max_assoc={max_assoc})");
    }

    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.node_remove_all();
        self.assoc_remove_all();
        self.initialized.store(false, Ordering::SeqCst);
        log::info!("SEPP context finalized");
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    pub fn set_sender(&mut self, sender: &str) {
        self.sender = Some(sender.to_string());
    }

    /// Set the serving PLMN ID list (from configuration)
    pub fn set_serving_plmn_ids(&mut self, plmn_ids: Vec<PlmnId>) {
        self.serving_plmn_ids = plmn_ids;
    }

    /// Check whether a PLMN is served by this SEPP
    pub fn serves_plmn(&self, mcc: u16, mnc: u16) -> bool {
        self.serving_plmn_ids
            .iter()
            .any(|p| p.mcc == mcc && p.mnc == mnc)
    }

    // Node management functions

    /// Add a new SEPP peer node
    /// Port of sepp_node_add
    pub fn node_add(&self, receiver: &str) -> Option<SeppNode> {
        let mut peer_list = self.peer_list.write().ok()?;

        if peer_list.len() >= self.max_num_of_node {
            log::error!("Maximum number of nodes [{}] reached", self.max_num_of_node);
            return None;
        }

        let id = self.next_node_id.fetch_add(1, Ordering::SeqCst) as u64;
        let node = SeppNode::new(id, receiver);

        peer_list.insert(id, node.clone());
        log::debug!("SEPP node added (id={id}, receiver={receiver})");

        Some(node)
    }

    /// The node of `receiver`, added if there is none: in one step, so a SEPP has
    /// one node. With `api_root`, the node gets that apiRoot.
    pub fn node_find_or_add(&self, receiver: &str, api_root: Option<&str>) -> Option<SeppNode> {
        let mut peer_list = self.peer_list.write().ok()?;
        let fqdn = normalized_sepp_fqdn(receiver);
        let known = peer_list
            .values()
            .find(|node| normalized_sepp_fqdn(&node.receiver) == fqdn)
            .map(|node| node.id);
        let id = match known {
            Some(id) => id,
            None if peer_list.len() >= self.max_num_of_node => {
                log::error!("Maximum number of nodes [{}] reached", self.max_num_of_node);
                return None;
            }
            None => {
                let id = self.next_node_id.fetch_add(1, Ordering::SeqCst) as u64;
                peer_list.insert(id, SeppNode::new(id, receiver));
                log::debug!("SEPP node added (id={id}, receiver={receiver})");
                id
            }
        };
        let node = peer_list.get_mut(&id)?;
        if let Some(api_root) = api_root {
            node.peer_api_root = Some(api_root.to_string());
        }
        Some(node.clone())
    }

    /// Remove a SEPP peer node
    /// Port of sepp_node_remove
    pub fn node_remove(&self, id: u64) -> Option<SeppNode> {
        let mut peer_list = self.peer_list.write().ok()?;

        if let Some(node) = peer_list.remove(&id) {
            log::debug!("SEPP node removed (id={}, receiver={})", id, node.receiver);
            return Some(node);
        }
        None
    }

    /// Remove all SEPP peer nodes
    /// Port of sepp_node_remove_all
    pub fn node_remove_all(&self) {
        if let Ok(mut peer_list) = self.peer_list.write() {
            peer_list.clear();
        }
    }

    /// Find node by receiver FQDN, without case or a trailing dot
    /// Port of sepp_node_find_by_receiver
    pub fn node_find_by_receiver(&self, receiver: &str) -> Option<SeppNode> {
        let peer_list = self.peer_list.read().ok()?;
        let receiver = normalized_sepp_fqdn(receiver);
        for node in peer_list.values() {
            if normalized_sepp_fqdn(&node.receiver) == receiver {
                return Some(node.clone());
            }
        }
        None
    }

    /// Find node by PLMN ID
    /// Port of sepp_node_find_by_plmn_id
    pub fn node_find_by_plmn_id(&self, mcc: u16, mnc: u16) -> Option<SeppNode> {
        let peer_list = self.peer_list.read().ok()?;
        for node in peer_list.values() {
            if node.has_plmn_id(mcc, mnc) {
                return Some(node.clone());
            }
        }
        None
    }

    /// Find node by ID
    pub fn node_find(&self, id: u64) -> Option<SeppNode> {
        let peer_list = self.peer_list.read().ok()?;
        peer_list.get(&id).cloned()
    }

    /// The first of `names`, in alphabetical order, that is a peer SEPP known here:
    /// a configured one, or one with a node.
    pub fn known_peer_among(&self, names: &[String]) -> Option<String> {
        let peer_list = self.peer_list.read().ok()?;
        let known = |name: &&String| {
            let name = normalized_sepp_fqdn(name);
            self.peer_policy.knows(&name)
                || peer_list
                    .values()
                    .any(|node| normalized_sepp_fqdn(&node.receiver) == name)
        };
        names.iter().filter(known).min().cloned()
    }

    /// Find node by the locally-allocated N32-f context ID (the ID the
    /// peer uses in the metaData of N32-f messages it sends to us)
    pub fn node_find_by_n32f_context_id(&self, context_id: &str) -> Option<SeppNode> {
        let peer_list = self.peer_list.read().ok()?;
        peer_list
            .values()
            .find(|n| n.context_with_id(context_id).is_some())
            .cloned()
    }

    /// Update node in the context
    pub fn node_update(&self, node: &SeppNode) -> bool {
        if let Ok(mut peer_list) = self.peer_list.write() {
            if let Some(existing) = peer_list.get_mut(&node.id) {
                *existing = node.clone();
                return true;
            }
        }
        false
    }

    /// Mark that this SEPP starts an N32-c exchange with the peer. `None` if one
    /// that it started is not finished, else the node as it is now.
    pub fn node_begin_exchange(&self, id: u64) -> Option<SeppNode> {
        let mut peer_list = self.peer_list.write().ok()?;
        let node = peer_list.get_mut(&id).filter(|node| !node.own_exchange)?;
        node.own_exchange = true;
        Some(node.clone())
    }

    /// The exchange of [`Self::node_begin_exchange`] is finished.
    pub fn node_end_exchange(&self, id: u64) {
        if let Ok(mut peer_list) = self.peer_list.write() {
            if let Some(node) = peer_list.get_mut(&id) {
                node.own_exchange = false;
            }
        }
    }

    /// Store what a capability negotiation agreed on, taken from `agreed`; the
    /// other fields stay as they are now. Checked and stored under one lock: a
    /// PLMN ID belongs to at most one peer SEPP (TS 33.501 §13.1.2), and a
    /// negotiation `by_peer` does not cross one of this SEPP.
    ///
    /// TLS mode is established by it. PRINS needs the parameter exchange; until
    /// then a context that the two SEPPs have stays in use.
    pub fn node_store_capabilities(
        &self,
        agreed: &SeppNode,
        by_peer: bool,
    ) -> Result<(), StoreRefusal> {
        let mut peer_list = self.peer_list.write().map_err(|_| StoreRefusal::NoNode)?;
        let taken = agreed.plmn_ids.iter().find(|p| {
            peer_list.values().any(|other| {
                other.id != agreed.id && other.plmn_ids.iter().any(|o| same_route(o, p))
            })
        });
        if let Some(plmn) = taken {
            return Err(StoreRefusal::PlmnTaken(plmn.clone()));
        }
        let node = peer_list.get_mut(&agreed.id).ok_or(StoreRefusal::NoNode)?;
        if by_peer && node.own_exchange {
            return Err(StoreRefusal::OwnExchange);
        }
        node.negotiated_security_scheme = agreed.negotiated_security_scheme;
        node.target_apiroot_supported = agreed.target_apiroot_supported;
        node.plmn_ids = agreed.plmn_ids.clone();
        node.target_plmn_id = agreed.target_plmn_id.clone();
        node.supported_features = agreed.supported_features;
        if agreed.negotiated_security_scheme != SecurityCapability::Prins {
            node.n32f_security = None;
            node.n32f_previous = None;
            node.renewal_due = false;
        }
        node.handshake_state = match agreed.negotiated_security_scheme {
            SecurityCapability::Tls => {
                node.handshakes += 1;
                node.completed_by_peer = by_peer.then(Instant::now);
                node.context_refused = false;
                HandshakeState::Established
            }
            SecurityCapability::Prins if node.n32f_security.is_some() => node.handshake_state,
            _ => HandshakeState::WillEstablish,
        };
        Ok(())
    }

    /// Store the PRINS context of `agreed`, which a parameter exchange made. The
    /// one that it replaces takes messages of the peer for `OLD_CONTEXT_TIME`.
    /// The answer to an exchange `by_peer` is still on its way, so this SEPP sends
    /// with the old one until the peer uses the new one, unless the peer has said
    /// that it does not have the old one.
    pub fn node_store_context(&self, agreed: &SeppNode, by_peer: bool) -> Result<(), StoreRefusal> {
        let mut peer_list = self.peer_list.write().map_err(|_| StoreRefusal::NoNode)?;
        let node = peer_list.get_mut(&agreed.id).ok_or(StoreRefusal::NoNode)?;
        if by_peer && node.own_exchange {
            return Err(StoreRefusal::OwnExchange);
        }
        if let Some(old) = std::mem::replace(&mut node.n32f_security, agreed.n32f_security.clone())
        {
            let now = Instant::now();
            let send = by_peer && !node.context_refused;
            node.n32f_previous = Some(PreviousContext {
                security: old,
                until: now + OLD_CONTEXT_TIME,
                send_until: send.then(|| now + SEND_ON_OLD_CONTEXT),
            });
        }
        node.renewal_due = false;
        node.handshake_state = HandshakeState::Established;
        node.handshakes += 1;
        node.completed_by_peer = by_peer.then(Instant::now);
        node.context_refused = false;
        Ok(())
    }

    /// Replace the parts of the PRINS context `local_context_id` that the peer has sent
    /// again (TS 29.573 §5.2.3.3, §5.2.3.4).
    pub fn node_update_context(
        &self,
        id: u64,
        local_context_id: &str,
        update: ParameterUpdate,
    ) -> Result<(), StoreRefusal> {
        let mut peer_list = self.peer_list.write().map_err(|_| StoreRefusal::NoNode)?;
        let node = peer_list.get_mut(&id).ok_or(StoreRefusal::NoNode)?;
        let context = node
            .n32f_security
            .as_mut()
            .filter(|context| context.local_context_id == local_context_id)
            .ok_or(StoreRefusal::NoNode)?;
        if let Some(keys) = update.verifying_keys {
            context.verifying_keys = keys;
        }
        if let Some(modifiable) = update.modifiable {
            context.modifiable = Arc::new(modifiable);
        }
        Ok(())
    }

    /// The peer does not have the context of handshake number `handshake`: another
    /// one is needed, if no later one has replaced it.
    pub fn node_refuse_handshake(&self, id: u64, handshake: u64) {
        self.with_node(id, |node| {
            node.context_refused |= node.handshakes == handshake;
        });
    }

    /// The peer does not have the PRINS context `kid`: the same, if it is the one
    /// in use. If a newer one has replaced it, this SEPP sends with that now.
    pub fn node_refuse_context(&self, id: u64, kid: &str) {
        self.with_node(id, |node| {
            let is_it = |security: &N32fSecurityInfo| security.kid == kid;
            node.context_refused |= node.n32f_security.as_ref().is_some_and(is_it);
            if let Some(previous) = node.n32f_previous.as_mut() {
                if is_it(&previous.security) {
                    previous.send_until = None;
                }
            }
        });
    }

    /// The peer uses the older form of PRINS messages. Whether this is the first
    /// time that it is noted.
    pub fn node_note_older_form(&self, id: u64) -> bool {
        let mut first = false;
        self.with_node(id, |node| {
            first = !std::mem::replace(&mut node.older_form_logged, true);
        });
        first
    }

    /// The peer has sent a message with the PRINS context `kid`: it has it, and
    /// this SEPP sends with it too if it is the one in use.
    pub fn node_confirm_context(&self, id: u64, kid: &str) {
        self.with_node(id, |node| {
            if node.n32f_security.as_ref().is_some_and(|s| s.kid == kid) {
                if let Some(previous) = node.n32f_previous.as_mut() {
                    previous.send_until = None;
                }
            }
        });
    }

    /// The PRINS context `kid` should be replaced, if it is the one in use.
    pub fn node_renew_context(&self, id: u64, kid: &str) {
        self.with_node(id, |node| {
            node.renewal_due |= node.n32f_security.as_ref().is_some_and(|s| s.kid == kid);
        });
    }

    /// The time of the replaced PRINS context `kid` is over: its keys and SEQ
    /// counters go, and nothing more is sent with it.
    pub fn node_end_previous(&self, id: u64, kid: &str) {
        self.with_node(id, |node| {
            if let Some(old) = node.n32f_previous.take_if(|p| p.security.kid == kid) {
                old.security.seq.close();
            }
        });
    }

    fn with_node(&self, id: u64, change: impl FnOnce(&mut SeppNode)) {
        if let Ok(mut peer_list) = self.peer_list.write() {
            if let Some(node) = peer_list.get_mut(&id) {
                change(node);
            }
        }
    }

    /// This SEPP starts the next handshake with the peer at `at` or later.
    pub fn node_set_next_handshake(&self, id: u64, at: Instant) {
        self.with_node(id, |node| node.next_handshake = Some(at));
    }

    /// Delete the PRINS context `context_id` of a node, with its keys, SEQ
    /// counters and replay windows; nothing more is sent with it, also not the
    /// answer to a request under way. `false` if the node has no such context.
    pub fn node_delete_context(&self, id: u64, context_id: &str) -> bool {
        let Ok(mut peer_list) = self.peer_list.write() else {
            return false;
        };
        let Some(node) = peer_list.get_mut(&id) else {
            return false;
        };
        let is_it = |security: &N32fSecurityInfo| security.local_context_id == context_id;
        if let Some(old) = node.n32f_previous.take_if(|p| is_it(&p.security)) {
            old.security.seq.close();
            return true;
        }
        let Some(old) = node.n32f_security.take_if(|security| is_it(security)) else {
            return false;
        };
        old.seq.close();
        if let Some(previous) = node.n32f_previous.take() {
            previous.security.seq.close();
        }
        node.renewal_due = false;
        node.handshake_state = HandshakeState::Initial;
        true
    }

    /// Get all nodes
    pub fn node_list(&self) -> Vec<SeppNode> {
        self.peer_list
            .read()
            .map(|l| l.values().cloned().collect())
            .expect("value expected")
    }

    /// Get node count
    pub fn node_count(&self) -> usize {
        self.peer_list.read().map(|l| l.len()).unwrap_or(0)
    }

    // Association management functions

    /// Add a new association
    /// Port of sepp_assoc_add
    pub fn assoc_add(&self, stream_id: u64) -> Option<SeppAssoc> {
        let mut assoc_list = self.assoc_list.write().ok()?;

        if assoc_list.len() >= self.max_num_of_assoc {
            log::error!(
                "Maximum number of associations [{}] reached",
                self.max_num_of_assoc
            );
            return None;
        }

        let id = self.next_assoc_id.fetch_add(1, Ordering::SeqCst) as u64;
        let assoc = SeppAssoc::new(id, stream_id);

        assoc_list.insert(id, assoc.clone());
        log::debug!("SEPP association added (id={id}, stream_id={stream_id})");

        Some(assoc)
    }

    /// Remove an association
    /// Port of sepp_assoc_remove
    pub fn assoc_remove(&self, id: u64) -> Option<SeppAssoc> {
        let mut assoc_list = self.assoc_list.write().ok()?;

        if let Some(assoc) = assoc_list.remove(&id) {
            log::debug!("SEPP association removed (id={id})");
            return Some(assoc);
        }
        None
    }

    /// Remove all associations
    /// Port of sepp_assoc_remove_all
    pub fn assoc_remove_all(&self) {
        if let Ok(mut assoc_list) = self.assoc_list.write() {
            assoc_list.clear();
        }
    }

    /// Find association by ID
    pub fn assoc_find(&self, id: u64) -> Option<SeppAssoc> {
        let assoc_list = self.assoc_list.read().ok()?;
        assoc_list.get(&id).cloned()
    }

    /// Find association by stream ID
    pub fn assoc_find_by_stream_id(&self, stream_id: u64) -> Option<SeppAssoc> {
        let assoc_list = self.assoc_list.read().ok()?;
        for assoc in assoc_list.values() {
            if assoc.stream_id == stream_id {
                return Some(assoc.clone());
            }
        }
        None
    }

    /// Update association in the context
    pub fn assoc_update(&self, assoc: &SeppAssoc) -> bool {
        if let Ok(mut assoc_list) = self.assoc_list.write() {
            if let Some(existing) = assoc_list.get_mut(&assoc.id) {
                *existing = assoc.clone();
                return true;
            }
        }
        false
    }

    /// Get association count
    pub fn assoc_count(&self) -> usize {
        self.assoc_list.read().map(|l| l.len()).unwrap_or(0)
    }
}

impl Default for SeppContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global SEPP context (thread-safe singleton)
static GLOBAL_SEPP_CONTEXT: std::sync::OnceLock<Arc<RwLock<SeppContext>>> =
    std::sync::OnceLock::new();

/// Get the global SEPP context
pub fn sepp_self() -> Arc<RwLock<SeppContext>> {
    GLOBAL_SEPP_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(SeppContext::new())))
        .clone()
}

/// Initialize the global SEPP context
/// Serializes every test that touches this crate's process-global state: the SEPP
/// context (`sender`, the peer/node list), the N32-c TLS exporter-secret store, the
/// `allow_insecure_no_tls` flag, and the telescopic-FQDN mapping store
/// (`telescopic::MAPPINGS`, #1870).
///
/// ONE lock for all of it, across modules, on purpose. #100 first added a
/// per-module lock in `n32c_handler` and another in `n32_server`, and they still
/// raced — both write `context.sender`, so two locks are two disjoint agreements
/// about the same variable. A single lock is the only arrangement that cannot be
/// half-taken.
#[cfg(test)]
pub static GLOBAL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take [`GLOBAL_TEST_LOCK`], ignoring poisoning so one panicking test does not
/// cascade into spurious failures elsewhere.
#[cfg(test)]
pub fn lock_global_test_state() -> std::sync::MutexGuard<'static, ()> {
    GLOBAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn sepp_context_init(max_node: usize, max_assoc: usize) {
    let ctx = sepp_self();
    if let Ok(mut context) = ctx.write() {
        context.init(max_node, max_assoc);
    };
}

/// Finalize the global SEPP context
pub fn sepp_context_final() {
    let ctx = sepp_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}
