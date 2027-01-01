//! UPF PFCP Path Management
//!
//! Port of src/upf/pfcp-path.c - PFCP path management for UPF

use crate::n4_build::{
    build_association_release_response, build_association_setup_response, build_failure_response,
    build_heartbeat_response, build_session_deletion_response,
    build_session_establishment_response, build_session_modification_response,
    build_session_modification_response_full, build_session_report_request, parse_create_bar,
    parse_create_far, parse_create_pdr, parse_create_qer, parse_create_urr, parse_pfcpsmreq_flags,
    parse_recovery_time_stamp, pfcp_ie, pfcp_type, pfcpsmreq_flags, CreatedPdr, DownlinkDataReport,
    DownlinkDataServiceInfo, ErrorIndicationReport, FSeid, FTeid, NodeId, ParsedCreateBar,
    ParsedCreateFar, ParsedCreatePdr, ParsedCreateQer, ParsedCreateUrr, ParsedFSeid, ParsedIe,
    ParsedPfcpHeader, PfcpCause, ReportType, UserPlaneReport,
};
use crate::session_apply::NewFilters;
use nextgcore_pfcp::peer_policy::{
    is_request_type, is_response_type, same_host, PeerAllowlist, RefusalLog,
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

// ============================================================================
// PFCP Header
// ============================================================================

/// PFCP message header
#[derive(Debug, Clone, Default)]
pub struct PfcpHeader {
    pub version: u8,
    pub msg_type: u8,
    pub length: u16,
    pub seid: u64,
    pub sequence_number: u32,
}

impl PfcpHeader {
    /// Create a new PFCP header
    pub fn new(msg_type: u8, seid: u64, seq: u32) -> Self {
        Self {
            version: 1,
            msg_type,
            length: 0,
            seid,
            sequence_number: seq,
        }
    }

    /// Encode header to bytes
    pub fn encode(&self, payload_len: usize) -> Vec<u8> {
        let mut buf = Vec::with_capacity(16);
        let flags = (self.version << 5) | 0x01; // SEID present
        buf.push(flags);
        buf.push(self.msg_type);
        let total_len = (12 + payload_len) as u16; // header after length + payload
        buf.extend_from_slice(&total_len.to_be_bytes());
        buf.extend_from_slice(&self.seid.to_be_bytes());
        buf.extend_from_slice(&self.sequence_number.to_be_bytes()[1..4]); // 3 bytes
        buf.push(0); // spare
        buf
    }
}

// ============================================================================
// PFCP Transaction
// ============================================================================

/// PFCP transaction state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XactState {
    Initial,
    Pending,
    Complete,
    Timeout,
}

/// PFCP transaction
#[derive(Debug, Clone)]
pub struct PfcpXact {
    pub id: u64,
    pub sequence_number: u32,
    pub msg_type: u8,
    pub state: XactState,
    pub local: bool,
    pub remote_addr: Option<SocketAddr>,
    pub seid: u64,
    pub request: Option<Vec<u8>>,
    pub response: Option<Vec<u8>>,
}

impl PfcpXact {
    /// Create a new local transaction
    pub fn local_create(seq: u32, seid: u64) -> Self {
        Self {
            id: seq as u64,
            sequence_number: seq,
            msg_type: 0,
            state: XactState::Initial,
            local: true,
            remote_addr: None,
            seid,
            request: None,
            response: None,
        }
    }

    /// Create a new remote transaction
    pub fn remote_create(seq: u32, seid: u64, remote_addr: SocketAddr) -> Self {
        Self {
            id: seq as u64,
            sequence_number: seq,
            msg_type: 0,
            state: XactState::Initial,
            local: false,
            remote_addr: Some(remote_addr),
            seid,
            request: None,
            response: None,
        }
    }

    /// Update transaction with TX message
    pub fn update_tx(&mut self, header: &PfcpHeader, payload: Vec<u8>) {
        self.msg_type = header.msg_type;
        let mut msg = header.encode(payload.len());
        msg.extend(payload);
        if self.local {
            self.request = Some(msg);
        } else {
            self.response = Some(msg);
        }
        self.state = XactState::Pending;
    }

    /// Commit transaction (send message)
    pub fn commit(&mut self) -> Result<Vec<u8>, &'static str> {
        self.state = XactState::Complete;
        if self.local {
            self.request.clone().ok_or("No request to send")
        } else {
            self.response.clone().ok_or("No response to send")
        }
    }
}

// ============================================================================
// PFCP Node
// ============================================================================

/// PFCP peer node
#[derive(Debug, Clone)]
pub struct PfcpNode {
    pub node_id: NodeId,
    pub addr: SocketAddr,
    pub recovery_time_stamp: u32,
    pub associated: bool,
    pub restoration_required: bool,
}

impl Default for PfcpNode {
    fn default() -> Self {
        Self {
            node_id: NodeId::Ipv4(Ipv4Addr::UNSPECIFIED),
            addr: SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 8805),
            recovery_time_stamp: 0,
            associated: false,
            restoration_required: false,
        }
    }
}

// ============================================================================
// PFCP Path Context
// ============================================================================

/// PFCP path context for UPF
#[derive(Debug, Default)]
pub struct PfcpPathContext {
    pub local_node_id: NodeId,
    pub local_addr: Option<SocketAddr>,
    pub recovery_time_stamp: u32,
    pub next_sequence: u32,
    pub transactions: HashMap<u32, PfcpXact>,
}

impl PfcpPathContext {
    /// Create a new PFCP path context
    pub fn new() -> Self {
        Self {
            local_node_id: NodeId::Ipv4(Ipv4Addr::UNSPECIFIED),
            local_addr: None,
            recovery_time_stamp: 0,
            next_sequence: 1,
            transactions: HashMap::new(),
        }
    }

    /// Get next sequence number
    pub fn next_seq(&mut self) -> u32 {
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        if self.next_sequence == 0 {
            self.next_sequence = 1;
        }
        seq
    }

    /// Create a local transaction
    pub fn create_local_xact(&mut self, seid: u64) -> u32 {
        let seq = self.next_seq();
        let xact = PfcpXact::local_create(seq, seid);
        self.transactions.insert(seq, xact);
        seq
    }

    /// Find transaction by sequence number
    pub fn find_xact(&mut self, seq: u32) -> Option<&mut PfcpXact> {
        self.transactions.get_mut(&seq)
    }

    /// Remove transaction
    pub fn remove_xact(&mut self, seq: u32) -> Option<PfcpXact> {
        self.transactions.remove(&seq)
    }
}

// ============================================================================
// PFCP Send Functions
// ============================================================================

/// Send Session Establishment Response
/// Port of upf_pfcp_send_session_establishment_response
pub fn send_session_establishment_response(
    ctx: &mut PfcpPathContext,
    xact: &mut PfcpXact,
    upf_n4_seid: u64,
    smf_n4_seid: u64,
    created_pdrs: &[CreatedPdr],
) -> Result<Vec<u8>, &'static str> {
    let f_seid = FSeid {
        seid: upf_n4_seid,
        ipv4: match &ctx.local_node_id {
            NodeId::Ipv4(addr) => Some(*addr),
            _ => None,
        },
        ipv6: match &ctx.local_node_id {
            NodeId::Ipv6(addr) => Some(*addr),
            _ => None,
        },
    };

    let payload = build_session_establishment_response(
        crate::n4_build::pfcp_type::SESSION_ESTABLISHMENT_RESPONSE,
        upf_n4_seid,
        &ctx.local_node_id,
        &f_seid,
        created_pdrs,
    );

    let header = PfcpHeader::new(
        crate::n4_build::pfcp_type::SESSION_ESTABLISHMENT_RESPONSE,
        smf_n4_seid,
        xact.sequence_number,
    );

    xact.update_tx(&header, payload);
    xact.commit()
}

/// Send Session Modification Response
/// Port of upf_pfcp_send_session_modification_response
pub fn send_session_modification_response(
    xact: &mut PfcpXact,
    smf_n4_seid: u64,
    created_pdrs: &[CreatedPdr],
) -> Result<Vec<u8>, &'static str> {
    let payload = build_session_modification_response(
        crate::n4_build::pfcp_type::SESSION_MODIFICATION_RESPONSE,
        created_pdrs,
    );

    let header = PfcpHeader::new(
        crate::n4_build::pfcp_type::SESSION_MODIFICATION_RESPONSE,
        smf_n4_seid,
        xact.sequence_number,
    );

    xact.update_tx(&header, payload);
    xact.commit()
}

/// Send Session Deletion Response
/// Port of upf_pfcp_send_session_deletion_response
pub fn send_session_deletion_response(
    xact: &mut PfcpXact,
    smf_n4_seid: u64,
    usage_reports: &[crate::n4_build::UsageReport],
) -> Result<Vec<u8>, &'static str> {
    let payload = build_session_deletion_response(
        crate::n4_build::pfcp_type::SESSION_DELETION_RESPONSE,
        usage_reports,
    );

    let header = PfcpHeader::new(
        crate::n4_build::pfcp_type::SESSION_DELETION_RESPONSE,
        smf_n4_seid,
        xact.sequence_number,
    );

    xact.update_tx(&header, payload);
    xact.commit()
}

/// Send Session Report Request
/// Port of upf_pfcp_send_session_report_request
pub fn send_session_report_request(
    ctx: &mut PfcpPathContext,
    smf_n4_seid: u64,
    report: &UserPlaneReport,
) -> Result<(u32, Vec<u8>), &'static str> {
    let seq = ctx.create_local_xact(smf_n4_seid);

    let payload =
        build_session_report_request(crate::n4_build::pfcp_type::SESSION_REPORT_REQUEST, report);

    let header = PfcpHeader::new(
        crate::n4_build::pfcp_type::SESSION_REPORT_REQUEST,
        smf_n4_seid,
        seq,
    );

    if let Some(xact) = ctx.find_xact(seq) {
        xact.update_tx(&header, payload);
        let msg = xact.commit()?;
        Ok((seq, msg))
    } else {
        Err("Transaction not found")
    }
}

// ============================================================================
// PFCP Open/Close
// ============================================================================

/// Open PFCP path (initialize)
/// Port of upf_pfcp_open
pub fn pfcp_open(ctx: &mut PfcpPathContext, local_addr: SocketAddr) -> Result<(), &'static str> {
    ctx.local_addr = Some(local_addr);
    ctx.local_node_id = match local_addr {
        SocketAddr::V4(addr) => NodeId::Ipv4(*addr.ip()),
        SocketAddr::V6(addr) => NodeId::Ipv6(*addr.ip()),
    };
    // #995: NTP-era seconds (TS 29.244 §8.2.65).
    ctx.recovery_time_stamp = nextgcore_pfcp::recovery_time::now();

    log::info!("PFCP path opened on {local_addr}");
    Ok(())
}

/// Close PFCP path (cleanup)
/// Port of upf_pfcp_close
pub fn pfcp_close(ctx: &mut PfcpPathContext) {
    ctx.transactions.clear();
    ctx.local_addr = None;
    log::info!("PFCP path closed");
}

// ============================================================================
// PFCP Session Event (for data plane notification)
// ============================================================================

/// #2287: the data plane's side of [`AppliedEvents`]: the consumer of the
/// session event channel marks each event applied, in order.
pub struct EventsApplied(tokio::sync::watch::Sender<u64>);

impl EventsApplied {
    /// One more event of the channel is in effect in the data plane.
    pub fn mark_applied(&self) {
        self.0.send_modify(|n| *n = n.wrapping_add(1));
    }
}

/// #2287: the PFCP server's side: how many of the events it sent the data plane
/// has applied. A pair from [`applied_events`]; the server waits on it before it
/// answers, so a response means the change is in effect (TS 29.244 §6.3.2.3,
/// §6.3.3.3, §6.3.4.3).
#[derive(Clone)]
pub struct AppliedEvents(tokio::sync::watch::Receiver<u64>);

/// A connected [`EventsApplied`] / [`AppliedEvents`] pair.
pub fn applied_events() -> (EventsApplied, AppliedEvents) {
    let (tx, rx) = tokio::sync::watch::channel(0);
    (EventsApplied(tx), AppliedEvents(rx))
}

/// #2287: resolves when the data plane's applied count moves, or its consumer
/// ends; never without one. Cancel safe (`watch::Receiver::changed`).
async fn applied_moved(applied: &mut Option<tokio::sync::watch::Receiver<u64>>) {
    match applied {
        Some(rx) => {
            let _ = rx.changed().await;
        }
        None => std::future::pending().await,
    }
}

/// #2287: a response to a Session Establishment, Modification or Deletion, and
/// what follows it on the wire.
struct Answer {
    /// The response. With `final_usage`, a Session Deletion Response without its
    /// Usage Reports, which stands in for it (its Sequence Number) until it is sent:
    /// [`PfcpServer::send_answer`] builds the one sent.
    response: Vec<u8>,
    to: SocketAddr,
    /// The response's name, for the logs.
    what: &'static str,
    upf_seid: u64,
    /// The QoS monitoring stop reports, sent after the response (§5.24.4.3).
    stop_reports: Vec<crate::qos_flow_mon::SrrReport>,
    /// #2301: whether the session's reports wait behind this answer while it is
    /// queued: an Establishment's or a Modification's, whose change a report may
    /// follow from (#2289, R1 M1). Not a Deletion's: the SMF drops the session's
    /// context on that response, so a report held behind it (a usage report
    /// harvested just before the Deletion was handled) would be refused, and its
    /// usage, reset at the harvest, would be in no report.
    reports_follow: bool,
    /// #2301: a Session Deletion Response's final usage, taken when it is sent.
    final_usage: Option<FinalUsage>,
}

/// #2301, TS 29.244 §6.3.4.3: a Session Deletion Response includes "any pending
/// Usage Report(s)", with the TERMR trigger (§7.5.7.2). The response waits until
/// the data plane has removed the session (#2287), and the session forwards, and
/// counts, until then; so its final reports are taken when it is sent, from the
/// data-plane session held here, which still has its URRs once out of the table.
/// Taken on receipt, they left out what the session forwarded while the deletion
/// was applied, and that usage was in no report: no harvest finds the session once
/// the PFCP table has dropped it (#821), and its URRs went with it.
struct FinalUsage {
    session: Arc<crate::data_plane::DataPlaneSession>,
    smf_seid: u64,
    sequence_number: u32,
}

/// #2287 (R45 M1): an [`Answer`] that goes out once the data plane has applied
/// the event at `place` in the session event channel. Queued rather than awaited,
/// so the receive loop reads on: Heartbeats and other requests are not held
/// behind an apply.
struct DeferredAnswer {
    place: u64,
    /// The session the answer is about: a Session Report Request for it waits
    /// behind the answer (`held`) when `reports_follow`.
    upf_seid: u64,
    /// #2301: [`Answer::reports_follow`], kept while the answer is being sent.
    reports_follow: bool,
    /// `None` once [`PfcpServer::run`] is sending it. The entry stays queued until
    /// the reports held behind it are sent too, so a report raised in between still
    /// follows the response.
    answer: Option<Answer>,
    queued_at: std::time::Instant,
    /// #2287 (R1 M1): the Session Report Requests for `upf_seid` raised while the
    /// answer waited, sent right after it.
    held: Vec<HeldReport>,
}

/// #2287 (R1 M1): a Session Report Request held behind a queued answer for its
/// session, as [`PfcpServer::send_and_track_report`] was given it.
///
/// A change's response used to go out before the change reached the data plane,
/// so every report the change caused followed it. Now the response waits for the
/// apply while the report task sends at once, and a Downlink Data Report for the
/// packets an Update FAR to BUFF|NOCP found buffered (#1631) reached the SMF before
/// that Modification's response. smfd records the user plane DEACTIVATED only on
/// the response and pages only a DEACTIVATED session, so it ignored the report,
/// and upfd reports a buffering episode once: the UE was never paged.
struct HeldReport {
    smf_seid: u64,
    smf_addr: SocketAddr,
    payload: Vec<u8>,
    what: String,
    content: ReportContent,
}

/// The upper bounds of [`ApplyWaitStats`]' histogram buckets, in seconds.
pub const APPLY_WAIT_BUCKETS: [f64; 9] = [0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 3.0, 10.0];

/// #2287 (R45): how long responses waited for the data plane to apply their
/// change, and how many wait now, for `/metrics`. A wait near the CP function's T1
/// (3 s) means it retransmits; this is how an operator sees that coming.
#[derive(Debug, Default)]
pub struct ApplyWaitStats {
    /// Cumulative: `buckets[i]` counts the waits of at most
    /// `APPLY_WAIT_BUCKETS[i]` seconds.
    buckets: [AtomicU64; APPLY_WAIT_BUCKETS.len()],
    count: AtomicU64,
    sum_micros: AtomicU64,
    awaiting: AtomicUsize,
}

impl ApplyWaitStats {
    /// One response waited `waited`.
    pub fn observe(&self, waited: std::time::Duration) {
        let secs = waited.as_secs_f64();
        for (bound, bucket) in APPLY_WAIT_BUCKETS.iter().zip(&self.buckets) {
            if secs <= *bound {
                bucket.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        let micros = u64::try_from(waited.as_micros()).unwrap_or(u64::MAX);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
    }

    /// How many responses wait for the data plane now.
    pub fn awaiting(&self) -> usize {
        self.awaiting.load(Ordering::Relaxed)
    }

    /// `upf_pfcp_apply_wait_seconds` (histogram) and
    /// `upf_pfcp_responses_awaiting_apply` (gauge), in Prometheus text format.
    pub fn render_prometheus(&self) -> String {
        let name = "upf_pfcp_apply_wait_seconds";
        let mut out = format!(
            "# HELP {name} Time a PFCP Session Establishment, Modification or Deletion Response waited for the data plane to apply its change (TS 29.244 6.3.2.3, 6.3.3.3, 6.3.4.3)\n\
             # TYPE {name} histogram\n"
        );
        for (bound, bucket) in APPLY_WAIT_BUCKETS.iter().zip(&self.buckets) {
            out.push_str(&format!(
                "{name}_bucket{{le=\"{bound}\"}} {}\n",
                bucket.load(Ordering::Relaxed)
            ));
        }
        let count = self.count.load(Ordering::Relaxed);
        let sum = self.sum_micros.load(Ordering::Relaxed) as f64 / 1e6;
        out.push_str(&format!(
            "{name}_bucket{{le=\"+Inf\"}} {count}\n{name}_sum {sum}\n{name}_count {count}\n\
             # HELP upf_pfcp_responses_awaiting_apply PFCP responses waiting for the data plane to apply their change\n\
             # TYPE upf_pfcp_responses_awaiting_apply gauge\n\
             upf_pfcp_responses_awaiting_apply {}\n",
            self.awaiting()
        ));
        out
    }
}

/// Event sent to data plane when PFCP session is created/modified/deleted
#[derive(Debug, Clone)]
// One event per accepted PFCP session request, moved once through the channel to
// the data plane; the modification is the common one, so boxing it would allocate
// for most events to shrink the rare ones (clippy `large_enum_variant`, crossed
// when the modification gained `refiltered_pdrs`).
#[allow(clippy::large_enum_variant)]
pub enum PfcpSessionEvent {
    /// Session established - create forwarding rules
    SessionEstablished {
        upf_seid: u64,
        smf_seid: u64,
        /// UE IPv4 address assigned
        ue_ipv4: Option<Ipv4Addr>,
        /// #2396: the UE's IPv6 prefix, the downlink lookup key of IPv6 packets
        ue_ipv6: Option<crate::data_plane::UeIpv6Prefix>,
        /// Uplink TEID (UPF receives from gNB)
        ul_teid: u32,
        /// Downlink TEID (UPF sends to gNB)
        dl_teid: u32,
        /// gNB address for downlink
        gnb_addr: Option<Ipv4Addr>,
        /// Parsed PDR rules from PFCP
        pdrs: Vec<ParsedCreatePdr>,
        /// Parsed FAR rules from PFCP
        fars: Vec<ParsedCreateFar>,
        /// Parsed QER rules from PFCP
        qers: Vec<ParsedCreateQer>,
        /// Parsed URR rules from PFCP
        urrs: Vec<ParsedCreateUrr>,
        /// Parsed BAR rules from PFCP
        bars: Vec<ParsedCreateBar>,
    },
    /// Session modified - update forwarding rules
    ///
    /// Carries every rule operation TS 29.244 Table 7.5.4.1-1 defines. Before #306
    /// it carried Update FAR, Update QER and BAR only, and the handler parsed only
    /// those — so a Create/Update/Remove URR, a Remove QER and every PDR and FAR
    /// operation were answered `RequestAccepted` and dropped.
    SessionModified {
        upf_seid: u64,
        /// Updated downlink TEID
        dl_teid: Option<u32>,
        /// Updated gNB address
        gnb_addr: Option<Ipv4Addr>,
        /// Rule ids to detach, applied BEFORE the creates so a modification that
        /// removes and re-creates the same id ends with the new rule (see
        /// `held_after` for the order).
        removed_pdr_ids: Vec<u16>,
        removed_far_ids: Vec<u32>,
        removed_qer_ids: Vec<u32>,
        removed_urr_ids: Vec<u32>,
        /// Rules created on this live session.
        created_pdrs: Vec<ParsedCreatePdr>,
        created_fars: Vec<ParsedCreateFar>,
        created_qers: Vec<ParsedCreateQer>,
        created_urrs: Vec<ParsedCreateUrr>,
        /// Updated PDR rules: each the changes to merge into the stored PDR
        /// (#1673, TS 29.244 §5.6.3).
        updated_pdrs: Vec<crate::n4_build::ParsedUpdatePdr>,
        /// Updated FAR rules: each the changes to merge into the stored FAR
        /// (#2743, TS 29.244 §5.6.3).
        updated_fars: Vec<crate::n4_build::ParsedUpdateFar>,
        /// Updated QERs
        updated_qers: Vec<crate::n4_build::ParsedUpdateQer>,
        /// Updated URRs. Re-threshold in place: the volume already measured against
        /// the rule must survive (see `DataPlaneUrr::set_reporting`).
        updated_urrs: Vec<ParsedCreateUrr>,
        /// Removed BARs (#3241), before those created.
        removed_bar_ids: Vec<u8>,
        /// Created/updated BARs, each the changes to merge (#2743)
        updated_bars: Vec<crate::n4_build::ParsedUpdateBar>,
        /// SMF requested buffered packets to be dropped (DROBU)
        drop_buffered: bool,
        /// The SDF filters, compiled, of each PDR the message does not touch that
        /// names a bidirectional SDF filter the message redefines (TS 29.244
        /// §5.2.1A.3, [`crate::session_apply::BidSdfFilters`]).
        refiltered_pdrs: Vec<(u16, crate::session_apply::NewFilters)>,
    },
    /// Session deleted - remove forwarding rules
    SessionDeleted {
        upf_seid: u64,
        ue_ipv4: Option<Ipv4Addr>,
    },
    /// The control-plane peer restarted (Recovery Time Stamp changed) or the
    /// association was released: all sessions belonging to it are stale and
    /// must be removed (TS 23.527 4.2). `upf_seids` names them; the sessions of the
    /// other CP functions stay (#2760).
    PeerFailure {
        peer: SocketAddr,
        upf_seids: Vec<u64>,
    },
}

// ============================================================================
// Async PFCP Server
// ============================================================================

/// State of the PFCP association with one CP function (TS 29.244 §5.8.1, §6.2.6). A UP
/// function may have one with each of several CP functions (#2760).
#[derive(Debug)]
pub struct PfcpAssociation {
    pub peer_addr: SocketAddr,
    /// The CP function's Node ID IE value, the identifier of the association
    /// (TS 29.244 §6.2.6.2.2), kept as the raw IE value so an FQDN Node ID compares
    /// exactly as an IPv4 or IPv6 one does (#718).
    ///
    /// The source address does NOT identify the association: a restarted SMF pod
    /// comes back with the same Node ID at a new IP.
    pub node_id: Vec<u8>,
    /// The peer's Recovery Time Stamp from Association Setup / Heartbeat —
    /// a change means the peer restarted and all its sessions are stale
    pub recovery_time_stamp: u32,
    /// The host addresses this association's CP function speaks from (security,
    /// #968): the Association Setup source and, for an IPv4 or IPv6 Node ID, the
    /// Node ID address. Compared by IP only: TS 29.244 §6.2.6 associates Node IDs,
    /// not one UDP 4-tuple, so an SMF that sends requests from another port, or from
    /// the address its Node ID names, is still this association.
    pub addrs: Vec<IpAddr>,
    /// Outstanding heartbeats, and how many rounds in a row went unanswered (TS
    /// 23.007 §19A). Without this the heartbeat was fire-and-forget, so a silently
    /// dead SMF/SGW-C was never detected: the association and every session stayed in
    /// place indefinitely while traffic blackholed.
    heartbeat: std::sync::Mutex<HeartbeatState>,
    /// #1513: what this CP function has been told about the user-plane paths.
    path_ledger: std::sync::Mutex<PathReportLedger>,
}

/// How many CP functions may be associated at once. An allowlisted host writes its
/// Node ID itself, so the number is bounded (#2760).
const MAX_ASSOCIATIONS: usize = 64;

/// The association of the CP function that sent a message from `src` (#2760): the one
/// of the Node ID `named` in it, when that CP function has one -- `None` when `src` is
/// not its host, so naming another CP function gives nothing. Otherwise the only
/// association `src` is a host of, or, when CP functions share the host, the one set
/// up from that very port.
fn sender_association<'a>(
    associations: &'a [Arc<PfcpAssociation>],
    src: SocketAddr,
    named: Option<&[u8]>,
) -> Option<&'a Arc<PfcpAssociation>> {
    if let Some(a) = named.and_then(|id| associations.iter().find(|a| a.node_id == id)) {
        return a.owns(src.ip()).then_some(a);
    }
    let mut owners = associations.iter().filter(|a| a.owns(src.ip()));
    let first = owners.next()?;
    if owners.next().is_none() {
        return Some(first);
    }
    associations.iter().find(|a| a.peer_addr == src)
}

impl PfcpAssociation {
    /// Whether `ip` is one of this association's own host addresses.
    pub fn owns(&self, ip: IpAddr) -> bool {
        self.addrs.iter().any(|a| same_host(*a, ip))
    }
}

/// The FQDN of a Node ID IE value of type 2 (§8.2.38), decoded from its DNS label
/// encoding (TS 23.003 §19.4.2). `None` for any other type or a malformed value.
fn node_id_fqdn(node_id: &[u8]) -> Option<String> {
    if node_id.first().map(|b| b & 0x0f) != Some(2) {
        return None;
    }
    let mut labels = Vec::new();
    let mut rest = &node_id[1..];
    while let Some((&len, tail)) = rest.split_first() {
        let len = usize::from(len);
        if len == 0 {
            break;
        }
        let label = tail.get(..len)?;
        if !label
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        {
            return None;
        }
        labels.push(std::str::from_utf8(label).ok()?);
        rest = &tail[len..];
    }
    (!labels.is_empty()).then(|| labels.join("."))
}

/// How long an FQDN Node ID may take to resolve while its Association Setup is
/// answered. Bounded so a slow resolver cannot stall the N4 receive loop.
const NODE_ID_RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// The addresses an FQDN Node ID resolves to (empty on failure or timeout).
async fn resolve_node_id_fqdn(fqdn: &str) -> Vec<IpAddr> {
    match tokio::time::timeout(
        NODE_ID_RESOLVE_TIMEOUT,
        tokio::net::lookup_host((fqdn, nextgcore_pfcp::PFCP_UDP_PORT)),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs.map(|a| a.ip().to_canonical()).collect(),
        Ok(Err(e)) => {
            log::warn!("PFCP Node ID FQDN '{fqdn}' does not resolve: {e}");
            Vec::new()
        }
        Err(_) => {
            log::warn!("PFCP Node ID FQDN '{fqdn}' did not resolve in time");
            Vec::new()
        }
    }
}

/// The host addresses of an association set up from `src` with Node ID IE value
/// `node_id` (§8.2.38: octet 0 bits 1-4 are the type, 0 = IPv4, 1 = IPv6, 2 = FQDN).
/// An FQDN Node ID's addresses are added by the caller once resolved.
fn association_addrs(src: SocketAddr, node_id: &[u8]) -> Vec<IpAddr> {
    let mut addrs = vec![src.ip().to_canonical()];
    let from_node_id = match (node_id.first().map(|b| b & 0x0f), node_id.len()) {
        (Some(0), 5) => Some(IpAddr::from([
            node_id[1], node_id[2], node_id[3], node_id[4],
        ])),
        (Some(1), 17) => <[u8; 16]>::try_from(&node_id[1..17])
            .ok()
            .map(|o| IpAddr::from(o).to_canonical()),
        _ => None,
    };
    if let Some(ip) = from_node_id {
        if !addrs.contains(&ip) {
            addrs.push(ip);
        }
    }
    addrs
}

/// PFCP request retransmission timer T1 (TS 29.244 / Open5GS default 3s).
/// A request message (e.g. a Session Report Request carrying a Downlink Data
/// Report) is retransmitted if no response arrives within this window.
pub const PFCP_T1_DURATION: std::time::Duration = std::time::Duration::from_secs(3);

/// PFCP maximum retransmission count N1 (TS 29.244 / Open5GS default 3).
/// After the original transmission plus N1 retransmissions go unanswered, the
/// request is abandoned and the peer is treated as unresponsive.
pub const PFCP_N1_MAX_RETRANSMIT: u32 = 3;

/// What a Session Report Request carries that must not be lost with it.
#[derive(Debug, Clone, Default)]
pub struct ReportContent {
    /// The usage this request carries, TAKEN from its URRs by the harvest (#771).
    /// Handed back to the data plane if the request is abandoned after N1, so a
    /// report the CP function never acknowledged does not take its usage with it
    /// (#780 review m2). Empty for requests that carry no harvested usage.
    pub usage: Vec<crate::data_plane::UrrReportEntry>,
    /// The flow whose buffered downlink packets it reports: reported again when it is
    /// not delivered (#2749).
    pub downlink: Option<crate::dl_buffer::Flow>,
}

/// A request message awaiting a response, tracked for T1/N1 retransmission
/// (TS 29.244 §7.2.2.3). Keyed by PFCP sequence number.
#[derive(Debug, Clone)]
pub struct PendingReport {
    /// Fully encoded PFCP request message (resent verbatim with same seq).
    pub message: Vec<u8>,
    /// Destination (the CP function / SMF address).
    pub dest: SocketAddr,
    /// UPF SEID of the owning session (for diagnostics / give-up cleanup).
    pub upf_seid: u64,
    /// Number of retransmissions performed so far (0 = only the original sent).
    pub attempts: u32,
    /// When the current (re)transmission was sent.
    pub last_sent: std::time::Instant,
    pub content: ReportContent,
}

/// PFCP messages refused because they did not come from an associated CP function, or
/// came from another one than the session's or the report's (rejected requests and
/// dropped responses). Rendered as
/// `upf_pfcp_unauthorized_messages_total`.
pub static PFCP_UNAUTHORIZED: AtomicU64 = AtomicU64::new(0);

/// Session Report Requests the CP function answered with a cause other than success
/// (#2763). Rendered as `upf_pfcp_session_reports_refused_total`.
pub static SESSION_REPORTS_REFUSED: AtomicU64 = AtomicU64::new(0);

/// Sessions deleted because the CP function does not know them (#2763, cause 65).
/// Rendered as `upf_pfcp_unknown_sessions_deleted_total`.
pub static UNKNOWN_SESSIONS_DELETED: AtomicU64 = AtomicU64::new(0);

/// How long after its establishment a session may be unknown to the CP function, which
/// learns the UP F-SEID from an answer it may still be asking for: the time a request is
/// retransmitted (T1 for the first transmission and each of the N1 others).
const ESTABLISHMENT_SETTLED: std::time::Duration = std::time::Duration::from_secs(
    PFCP_T1_DURATION.as_secs() * (PFCP_N1_MAX_RETRANSMIT as u64 + 1),
);

/// Rate limit for the refusal log lines (#968 review): the counter above counts every
/// refused datagram; the log speaks once per interval so a flood is not a log flood.
static REFUSAL_LOG: RefusalLog = RefusalLog::new();

/// Count one refused PFCP message and log it, rate-limited.
fn note_refusal(what: std::fmt::Arguments<'_>) {
    PFCP_UNAUTHORIZED.fetch_add(1, Ordering::Relaxed);
    log_refusal(what);
}

/// Log a refused PFCP message, rate-limited, without counting its sender as a stranger.
fn log_refusal(what: std::fmt::Arguments<'_>) {
    if let Some(suppressed) = REFUSAL_LOG.note() {
        if suppressed > 0 {
            log::warn!("{what} ({suppressed} earlier refusal(s) not logged)");
        } else {
            log::warn!("{what}");
        }
    }
}

/// #1389 part 2: N6 Delay Measurement Report IEs per Node Report Request.
pub const N6_REPORTS_PER_NODE_REPORT: usize = 16;

/// User plane paths named in one Node Report (#3242): with IPv6 peers it still fits an
/// Ethernet frame.
pub const PATHS_PER_NODE_REPORT: usize = 64;

/// What the CP function of the current association has been told about the N3/N9
/// user-plane paths (#1513).
///
/// TS 29.244 §6.2.9.2: only a PFCP Node Report Response "with the cause success"
/// means the information was delivered. A path report is sent once per transition, so
/// one the CP function refused (cause 72 "No established PFCP Association", §8.2.1,
/// from an SMF that has marked this UPF down) or never answered (N1) would otherwise
/// be lost. The current path state is re-reported instead: T1 after such a refusal,
/// and at once after every re-association that retains the sessions.
///
/// Bound: at most [`PFCP_N1_MAX_RETRANSMIT`] re-report rounds follow each live path
/// report (one sent for a transition) and each retained re-association. Rounds are
/// counted, not refusals, so a CP function that accepts one report of a round and
/// refuses another cannot keep the rounds going (#1531 review).
#[derive(Debug, Default)]
struct PathReportLedger {
    /// Peers named in a failure report to this CP function and not since named in a
    /// recovery report it accepted: the CP function may hold them as failed.
    told_failed: std::collections::HashSet<IpAddr>,
    /// The sequence number of the latest path report naming each peer, so a late
    /// acceptance of an older report does not undo a newer one.
    latest: HashMap<IpAddr, u32>,
    /// Path reports awaiting their response: sequence number -> (failure, peers).
    in_flight: HashMap<u32, (bool, Vec<IpAddr>)>,
    /// When the current path state is next re-reported.
    resend_at: Option<std::time::Instant>,
    /// Re-report rounds run since the last live path report or retained Setup.
    resends: u32,
}

impl PathReportLedger {
    /// A path report with sequence number `seq` was sent: a live one (`resend`
    /// false) for a transition, or one of a re-report round.
    fn sent(&mut self, seq: u32, failure: bool, peers: &[IpAddr], resend: bool) {
        if !resend {
            self.resends = 0;
        }
        for ip in peers {
            self.latest.insert(*ip, seq);
            if failure {
                self.told_failed.insert(*ip);
            }
        }
        self.in_flight.insert(seq, (failure, peers.to_vec()));
    }

    /// The response to `seq` arrived with `accepted` (cause success), or the request
    /// was abandoned after N1 (`accepted` false). Whether `seq` was a path report.
    fn answered(&mut self, seq: u32, accepted: bool) -> bool {
        let Some((failure, peers)) = self.in_flight.remove(&seq) else {
            return false;
        };
        if accepted {
            if !failure {
                for ip in peers {
                    if self.latest.get(&ip) == Some(&seq) {
                        self.latest.remove(&ip);
                        self.told_failed.remove(&ip);
                    }
                }
            }
        } else if self.resend_at.is_some() {
            // A re-report is already scheduled; it carries the whole state.
        } else if self.resends < PFCP_N1_MAX_RETRANSMIT {
            self.resend_at = Some(std::time::Instant::now() + PFCP_T1_DURATION);
        } else {
            log::warn!(
                "user-plane path state still not delivered after {} re-report rounds; it \
                 is re-reported after the next transition or retained re-association",
                self.resends
            );
        }
        true
    }

    /// Start a re-report round if one is due: whether one starts.
    fn start_round(&mut self, now: std::time::Instant) -> bool {
        match self.resend_at {
            Some(at) if at <= now => {
                self.resend_at = None;
                self.resends += 1;
                true
            }
            _ => false,
        }
    }
}

/// #1815: the local F-TEIDs this UP function chose (CH set, or this tree's zero TEID,
/// TS 29.244 §5.5.3), and the cursor the next one is taken from.
///
/// A TEID is held from the moment a request asks for it until the request is
/// rejected or the PDRs that detect on it are gone, and only then given back. Before
/// this, a bare counter handed out TEIDs and nothing ever gave one back: a rejected
/// Session Modification burned the TEIDs chosen while parsing it, and after the
/// counter wrapped a new tunnel could be given a live session's TEID (or TEID 0).
/// The cursor still walks forward, so a released TEID is not reused until the space
/// wraps, which keeps a late G-PDU on a just-freed tunnel from reaching a new
/// session.
#[derive(Debug)]
pub(crate) struct TeidPool {
    inner: std::sync::Mutex<TeidPoolInner>,
}

#[derive(Debug)]
struct TeidPoolInner {
    next: u32,
    in_use: std::collections::HashSet<u32>,
}

impl TeidPool {
    /// The first TEID this UPF hands out; lower values are left to statically
    /// configured tunnels.
    const FIRST: u32 = 0x10000;

    /// A pool that hands out `first` first, or [`Self::FIRST`] when it is lower.
    fn starting_at(first: u32) -> Self {
        Self {
            inner: std::sync::Mutex::new(TeidPoolInner {
                next: first.max(Self::FIRST),
                in_use: std::collections::HashSet::new(),
            }),
        }
    }

    /// The next free TEID, or `None` when every TEID from [`Self::FIRST`] up is held.
    fn alloc(&self) -> Option<u32> {
        let mut p = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if p.in_use.len() as u64 > u64::from(u32::MAX - Self::FIRST) {
            return None;
        }
        loop {
            let teid = p.next;
            p.next = if teid == u32::MAX {
                Self::FIRST
            } else {
                teid + 1
            };
            if p.in_use.insert(teid) {
                return Some(teid);
            }
        }
    }

    /// #1834: hold `teid`, which the CP function named itself (TS 29.244 §5.5.3:
    /// F-TEID allocation by the UP function is optional), so [`Self::alloc`] never
    /// hands it to another session. `false` when it is already held.
    fn reserve(&self, teid: u32) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_use
            .insert(teid)
    }

    /// #1834: whether `teid` is held, by any session or by a request in flight.
    fn is_held(&self, teid: u32) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_use
            .contains(&teid)
    }

    /// Give `teid` back. A TEID the pool did not hand out is ignored.
    fn release(&self, teid: u32) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_use
            .remove(&teid);
    }

    /// How many TEIDs are held.
    #[cfg(test)]
    pub(crate) fn in_use(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_use
            .len()
    }
}

/// #2747: the TEID and the UP SEID this run hands out first, at random. TS 23.527
/// §4.3.2: "the UPF shall ensure that previously used F-TEID values [...] are not
/// immediately reused after a UPF restart". Both used to start at a constant, so after
/// a restart the uplink of a UE whose gNB still held the old tunnel went into a new
/// session. The SEIDs stay below 2^49.
fn first_ids() -> (u32, u64) {
    let random = uuid::Uuid::new_v4().as_u128();
    let seid = (random as u64) & 0xFFFF_FFFF_FFFF;
    ((random >> 96) as u32, seid.max(1))
}

/// Async PFCP server for handling SMF requests
pub struct PfcpServer {
    socket: Arc<UdpSocket>,
    _local_addr: SocketAddr,
    local_node_id: NodeId,
    recovery_time_stamp: u32,
    /// How many messages of another PFCP version are answered (#2754).
    version_answers: crate::cp_tunnel::Limit,
    next_seid: AtomicU64,
    /// #1815: the local F-TEIDs this UPF chose, held until released.
    teids: TeidPool,
    /// Sequence numbers for UPF-initiated requests (Session Report, Heartbeat)
    next_seq: AtomicU32,
    shutdown: Arc<AtomicBool>,
    /// Channel to send session events to data plane
    session_tx: mpsc::Sender<PfcpSessionEvent>,
    /// #2287: how many events have been sent on `session_tx`, counted under the
    /// lock the send is made under, so the count is the event's place in the
    /// channel.
    events_sent: tokio::sync::Mutex<u64>,
    /// #2287: how many of them the data plane has applied, when its consumer
    /// reports it ([`Self::set_applied_events`]; `runtime::start` does).
    applied: std::sync::RwLock<Option<AppliedEvents>>,
    /// #2287 (R45 M1): the responses waiting for the data plane, in channel
    /// order; [`Self::run`] sends each once its event is applied.
    deferred: std::sync::Mutex<std::collections::VecDeque<DeferredAnswer>>,
    /// #2287 (R45): how long they waited, for `/metrics`.
    apply_wait: Arc<ApplyWaitStats>,
    /// #2301, tests: a stall of the receive loop right after it hands a session
    /// event to the data plane ([`Self::set_send_stall_for_test`]).
    #[cfg(any(test, feature = "test-support"))]
    send_stall_for_test: std::sync::Mutex<Option<std::time::Duration>>,
    /// Active sessions: UPF SEID -> SessionInfo
    sessions: tokio::sync::RwLock<HashMap<u64, PfcpSessionInfo>>,
    /// How many sessions [`Self::sessions`] holds, published for
    /// `UpfContext::get_load` (#325).
    ///
    /// `sessions` is behind a `tokio` lock, so a synchronous load gauge cannot read
    /// it; this is the sync-readable projection. Maintained by
    /// [`Self::publish_session_count`], which is called inside EVERY write scope
    /// that changes the map's size and always ASSIGNS `sessions.len()` -- never
    /// increments -- so it cannot hold a count the map never had. A future mutation
    /// site that forgot it would leave a stale number until the next write, which is
    /// a wrong gauge, not a wrong forwarding decision.
    session_count: Arc<AtomicUsize>,
    /// The PFCP associations, one for each CP function, by Node ID (#2760, TS 29.244
    /// §5.8.1). Lock order: this before [`Self::sessions`].
    associations: tokio::sync::RwLock<Vec<Arc<PfcpAssociation>>>,
    /// How many [`Self::associations`] there are, readable without the `tokio` guard
    /// (#380), for the Prometheus render, a plain `Fn() -> String`. Same shape and same
    /// reason as `session_count` above.
    ///
    /// Maintained by [`Self::publish_associations`], called inside every write scope
    /// that changes the associations and always ASSIGNING their number, so it cannot
    /// report a state that never was.
    association_count: Arc<AtomicUsize>,
    /// Data plane handle for pulling final URR counters on session deletion
    data_plane: std::sync::RwLock<Option<Arc<crate::data_plane::DataPlane>>>,
    /// #1389: per GTP-U path QoS monitoring is enabled by the operator
    /// (`--gtpu-path-qos-monitoring`). Only then is GPQM advertised and GTP-U
    /// Path QoS Control Information acted on.
    gpqm: AtomicBool,
    /// #1389 part 2: N6 delay measurement (UN6DM) enabled.
    un6dm: AtomicBool,
    /// #1389 part 3: per QoS flow per UE QoS monitoring (QFQM) enabled
    /// (`--qos-flow-monitoring`). Only then is QFQM advertised and an SRR's QoS
    /// Monitoring per QoS flow Control Information acted on.
    qfqm: AtomicBool,
    /// UPF-initiated requests awaiting a response, tracked by sequence number
    /// for T1/N1 retransmission (TS 29.244 §7.2.2.3). Currently used for
    /// Session Report Requests (Downlink Data / Error Indication Reports).
    pending_reports: tokio::sync::Mutex<HashMap<u32, PendingReport>>,
    /// #1531 review M-1: held while a path report is numbered and sent, and while a
    /// re-report round reads the path table and sends. Path reports therefore leave
    /// in the order their state was read, so a transition the round did not see is
    /// reported after it, never before.
    path_send: tokio::sync::Mutex<()>,
    /// Test hook: a re-report round signals the first and waits for the second
    /// after it has read the path table.
    #[cfg(test)]
    resend_hold: std::sync::Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// Setups from unlisted addresses waiting for a re-resolution (#1112).
    admission: std::sync::Mutex<PendingAdmission>,
    /// Set while a held Setup is judged again, so it is answered, not held twice.
    rejudging: AtomicBool,
    /// How a held Setup's re-resolution resolves: [`PeerAllowlist::resolve_hosts`],
    /// or a test's stand-in for a slow resolver.
    resolver: std::sync::RwLock<fn(&PeerAllowlist)>,
    /// The CP-function hosts an Association Setup is accepted from (security, #968).
    /// Fail closed: empty refuses every Setup.
    allowed_peers: std::sync::RwLock<PeerAllowlist>,
    /// #2742: the N3 IPv4 address of a chosen local F-TEID ([`Self::set_n3_ipv4`]).
    n3_ipv4: std::sync::RwLock<Option<Ipv4Addr>>,
    /// The IPv6 N3 GTP-U address, set once the IPv6 GTP-U socket is bound (#985).
    n3_ipv6: std::sync::RwLock<Option<Ipv6Addr>>,
    /// #1851: recent responses, so a retransmitted request is answered with the
    /// response its original got and is not executed again (TS 29.244 §6.4).
    replies: std::sync::Mutex<crate::pfcp_dup::ResponseCache>,
}

/// Outstanding-heartbeat bookkeeping for peer-failure detection.
#[derive(Debug, Default)]
pub struct HeartbeatState {
    /// Sequence numbers sent and not yet answered.
    pub outstanding: std::collections::HashSet<u32>,
    /// Consecutive heartbeat rounds with no response at all.
    ///
    /// Counting ROUNDS rather than elapsed time is the point: the previous
    /// fallback sweep fired on `last_check.elapsed() > timeout`, which signals
    /// on liveness of the timer rather than on missed responses, so it would
    /// have declared failure against a perfectly healthy peer.
    pub consecutive_misses: u32,
}

/// Consecutive unanswered heartbeat rounds before the peer is declared down
/// (TS 23.007 §19A). Three rounds at the ~10 s heartbeat cadence is ~30 s of
/// silence, which tolerates a transient loss without holding dead state for
/// minutes.
pub const HEARTBEAT_MAX_MISSES: u32 = 3;

/// Why a Usage Report is being generated, which decides its Usage Report Trigger
/// (TS 29.244 §8.2.36, #306).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageReportReason {
    /// The URR is going away — the session is being deleted, or the URR removed.
    Termination,
    /// The CP function asked for a report now (QAURR).
    Immediate,
}

/// Record the FIRST rule operation that could not be honoured (#306).
///
/// First and not last, because TS 29.244 §7.5.5 gives ONE Cause and ONE Offending IE
/// for the whole message: with several failures the CP function can only act on one,
/// and the earliest is the one whose rejection explains the rest.
fn note_first_failure(slot: &mut Option<N4Failure>, cause: PfcpCause, ie_type: u16) {
    if slot.is_none() {
        *slot = Some(N4Failure::Ie(cause, ie_type));
    }
}

/// [`note_first_failure`] for a rule that could not be created or modified (#1154):
/// answered "Rule creation/modification Failure" with the Failed Rule ID, not an
/// Offending IE (TS 29.244 Table 7.5.5.1-1).
fn note_first_rule_failure(slot: &mut Option<N4Failure>, rule: crate::n4_build::FailedRule) {
    if slot.is_none() {
        *slot = Some(N4Failure::Rule(rule));
    }
}

/// #3563: the answer to a request whose framed route cannot be applied.
fn framed_route_failure(refusal: &crate::framed_routes::Refusal) -> N4Failure {
    let rule = crate::n4_build::FailedRule::Pdr(refusal.pdr_id);
    N4Failure::FaultyRule(rule, refusal.ie_type)
}

/// The UE's addresses that `pdis` name, as ranges.
fn ue_addresses<'a>(
    pdis: impl IntoIterator<Item = &'a crate::n4_build::ParsedPdi>,
) -> Vec<crate::framed_routes::Route> {
    pdis.into_iter()
        .flat_map(|pdi| ue_ranges(update_pdr_ue_ipv4(pdi), pdi_ue_ipv6(pdi)))
        .collect()
}

fn ue_ranges(
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<crate::data_plane::UeIpv6Prefix>,
) -> impl Iterator<Item = crate::framed_routes::Route> {
    let ipv4 = ipv4.map(|ip| (IpAddr::V4(ip), 32));
    let ranges = [ipv4, ipv6.map(|p| (IpAddr::V6(p.prefix), p.len))];
    let ranges = ranges.into_iter().flatten();
    ranges.filter_map(|(ip, len)| crate::framed_routes::Route::new(ip, len))
}

/// #2394: the first PDR of `pdrs` (`(PDR ID, its PDI if the IE carries one)`)
/// whose SDF filters this UP function cannot apply
/// ([`crate::session_apply::sdf_rules_of`]), as the Failed Rule ID of a "Rule
/// creation/modification Failure" (TS 29.244 §6.3.2.3, §6.3.3.3).
fn first_unappliable_pdr<'a>(
    pdrs: impl IntoIterator<Item = (u16, Option<&'a crate::n4_build::ParsedPdi>)>,
    from: SocketAddr,
) -> Option<crate::n4_build::FailedRule> {
    pdrs.into_iter().find_map(|(pdr_id, pdi)| {
        let e = crate::session_apply::sdf_rules_of(pdi?).err()?;
        log::warn!("PDR {pdr_id} from {from}: {e}; the request is refused");
        Some(crate::n4_build::FailedRule::Pdr(pdr_id))
    })
}

/// #3626: the same for the first of `urrs` with an Exempted SDF Filter for Quota Action that
/// cannot be applied.
fn first_unappliable_urr<'a>(
    urrs: impl IntoIterator<Item = &'a crate::n4_build::ParsedCreateUrr>,
    from: SocketAddr,
) -> Option<crate::n4_build::FailedRule> {
    urrs.into_iter().find_map(|urr| {
        let e = crate::session_apply::exempted_of(urr).err()?;
        log::warn!(
            "URR {} from {from}: {e}; the request is refused",
            urr.urr_id
        );
        Some(crate::n4_build::FailedRule::Urr(urr.urr_id))
    })
}

/// #2759: the first Create PDR of an establishment that no packet can be found for.
///
/// The data plane finds a packet's session by the UE's address (from N6) or by the
/// F-TEID it arrived on (from N3 and N9), and the UE IP Address is optional in a PDI
/// (TS 29.244 Table 7.5.2.2-2). Without a UE address in the request, a PDR therefore
/// needs a local F-TEID; an Access PDR may leave it to another Access PDR, whose
/// tunnel is the session's uplink. In an `ethernet` session a frame from N6 is found by its MAC
/// addresses (#3509).
fn undetectable_pdr(pdrs: &[crate::n4_build::ParsedCreatePdr], ethernet: bool) -> Option<u16> {
    let ue_named = pdrs.iter().any(|p| {
        !p.pdi.framed_routes.is_empty()
            || pdi_ue_ipv6(&p.pdi).is_some()
            || p.pdi
                .ue_ip_address
                .as_ref()
                .is_some_and(|ip| ip.ipv4.is_some())
    });
    if ue_named {
        return None;
    }
    let access = |p: &crate::n4_build::ParsedCreatePdr| {
        p.pdi.source_interface == crate::data_plane::SRC_INTF_ACCESS
    };
    let uplink_tunnel = pdrs
        .iter()
        .any(|p| access(p) && p.pdi.local_f_teid.is_some());
    pdrs.iter()
        .filter(|p| !(ethernet && p.pdi.source_interface == crate::data_plane::SRC_INTF_CORE))
        .find(|p| p.pdi.local_f_teid.is_none() && !(access(p) && uplink_tunnel))
        .map(|p| p.pdr_id)
}

/// #2395: whether the PDR `(PDR ID, FAR ID, QER IDs, URR IDs)` (the IDs a Create
/// PDR or an Update PDR carries) names a FAR, QER or URR the session would not
/// hold; `far`, `qer` and `urr` tell which it would. Logged when it does.
fn dangling_reference(
    (pdr_id, far_id, qer_ids, urr_ids): (u16, Option<u32>, Option<&Vec<u32>>, Option<&Vec<u32>>),
    far: impl Fn(u32) -> bool,
    qer: impl Fn(u32) -> bool,
    urr: impl Fn(u32) -> bool,
    from: SocketAddr,
) -> bool {
    let missing = far_id
        .filter(|id| !far(*id))
        .map(|id| ("FAR", id))
        .or_else(|| {
            qer_ids
                .into_iter()
                .flatten()
                .find(|id| !qer(**id))
                .map(|id| ("QER", *id))
        })
        .or_else(|| {
            urr_ids
                .into_iter()
                .flatten()
                .find(|id| !urr(**id))
                .map(|id| ("URR", *id))
        });
    if let Some((kind, id)) = missing {
        log::warn!(
            "PDR {pdr_id} from {from} names {kind} {id}, which the session does not hold; \
             the request is refused"
        );
    }
    missing.is_some()
}

/// Why a Session Modification is refused: a missing or faulty IE (its Cause and
/// Offending IE), or a rule it could not create or modify (Failed Rule ID, #1154).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum N4Failure {
    Ie(PfcpCause, u16),
    Rule(crate::n4_build::FailedRule),
    /// A rule that cannot be created or modified for one of its IEs, by its type (#3563).
    FaultyRule(crate::n4_build::FailedRule, u16),
}

impl N4Failure {
    fn response_body(self) -> Vec<u8> {
        match self {
            Self::Ie(cause, ie) => build_failure_response(cause, Some(ie)),
            Self::Rule(rule) => crate::n4_build::build_rule_failure_response(rule),
            Self::FaultyRule(rule, ie) => {
                crate::n4_build::build_faulty_rule_response(rule, Some(ie))
            }
        }
    }
}

/// Pull the `u32` rule id out of a Remove X IE body (TS 29.244 §7.5.4.6-§7.5.4.9).
///
/// `None` when the id sub-IE is absent or short — a malformed removal, which the
/// caller reports rather than skipping.
fn parse_rule_id_u32(body: &[u8], id_ie_type: u16) -> Option<u32> {
    let ies = ParsedIe::parse_all(body);
    let ie = ParsedIe::find_ie(&ies, id_ie_type)?;
    if ie.value.len() < 4 {
        return None;
    }
    Some(u32::from_be_bytes([
        ie.value[0],
        ie.value[1],
        ie.value[2],
        ie.value[3],
    ]))
}

/// [`parse_rule_id_u32`] for the PDR ID, which TS 29.244 §8.2.36 makes 16-bit.
fn parse_rule_id_u16(body: &[u8], id_ie_type: u16) -> Option<u16> {
    let ies = ParsedIe::parse_all(body);
    let ie = ParsedIe::find_ie(&ies, id_ie_type)?;
    if ie.value.len() < 2 {
        return None;
    }
    Some(u16::from_be_bytes([ie.value[0], ie.value[1]]))
}

/// The rule-ID IE a rule-bearing grouped IE embeds as Mandatory (TS 29.244
/// Tables 7.5.2.2-1 to 7.5.2.5-1 and 7.5.2.9-1 for Create, 7.5.4.2-1 to 7.5.4.5-1
/// and 7.5.4.20-1 for Update, 7.5.4.6-1 to 7.5.4.10-1 and 7.5.4.19-1 for Remove
/// and Query URR), or `None` for an IE that is not a rule (#1598).
fn embedded_rule_id_ie(grouped: u16) -> Option<u16> {
    match grouped {
        pfcp_ie::CREATE_PDR | pfcp_ie::UPDATE_PDR | pfcp_ie::REMOVE_PDR => Some(pfcp_ie::PDR_ID),
        pfcp_ie::CREATE_FAR | pfcp_ie::UPDATE_FAR | pfcp_ie::REMOVE_FAR => Some(pfcp_ie::FAR_ID),
        pfcp_ie::CREATE_URR | pfcp_ie::UPDATE_URR | pfcp_ie::REMOVE_URR | pfcp_ie::QUERY_URR => {
            Some(pfcp_ie::URR_ID)
        }
        pfcp_ie::CREATE_QER | pfcp_ie::UPDATE_QER | pfcp_ie::REMOVE_QER => Some(pfcp_ie::QER_ID),
        pfcp_ie::CREATE_SRR | pfcp_ie::UPDATE_SRR | pfcp_ie::REMOVE_SRR => Some(pfcp_ie::SRR_ID),
        pfcp_ie::CREATE_BAR | pfcp_ie::UPDATE_BAR | pfcp_ie::REMOVE_BAR => Some(pfcp_ie::BAR_ID),
        _ => None,
    }
}

/// The type of the rule-ID IE `body` (a `grouped` IE's value) lacks, if it lacks
/// it (#1598).
fn missing_rule_id(grouped: u16, body: &[u8]) -> Option<u16> {
    let id = embedded_rule_id_ie(grouped)?;
    ParsedIe::find_ie(&ParsedIe::parse_all(body), id)
        .is_none()
        .then_some(id)
}

/// The Cause for a rule-bearing grouped IE whose rule ID is absent (#1598).
///
/// The rule ID is Mandatory inside every Create, Update and Remove rule IE, and
/// TS 29.244 §7.2.2.4.1 (29244-k00.txt:14248-14274) sets how the receiver views
/// it: Mandatory inside a Mandatory grouped IE, Conditional inside a Conditional
/// one. Session Establishment carries Create PDR and Create FAR as M and Create
/// URR and Create QER as C (Table 7.5.2.1-1); every rule IE of a Session
/// Modification is C (Table 7.5.4.1-1). §7.6.6 then answers a missing Mandatory
/// IE "Mandatory IE missing" (66) and a missing Conditional one "Conditional IE
/// missing" (67), each with the missing IE's own type as the Offending IE. Cause
/// 69 (§7.6.8) is for an ID that is present but wrong, not absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleIdPresence {
    /// The grouped IE is Mandatory in this message: a missing ID is cause 66.
    Mandatory,
    /// The grouped IE is Conditional in this message: a missing ID is cause 67.
    Conditional,
}

impl RuleIdPresence {
    fn missing_cause(self) -> PfcpCause {
        match self {
            Self::Mandatory => PfcpCause::MandatoryIeMissing,
            Self::Conditional => PfcpCause::ConditionalIeMissing,
        }
    }
}

/// Parse every IE of one type with the establishment path's parser, noting a
/// malformed body as an Offending IE rather than dropping it silently (#306;
/// Session Establishment too since #1532).
///
/// A body without its rule ID (#1598) or another mandatory IE (#2755) is noted as
/// that IE missing, with the cause `presence` gives; any other refusal is "Mandatory IE incorrect" with
/// the grouped IE as the Offending IE (§7.6.8).
fn parse_rule_list<T>(
    ies: &[ParsedIe],
    ie_type: u16,
    presence: RuleIdPresence,
    parse: impl Fn(&[u8]) -> Result<T, &'static str>,
    failure: &mut Option<N4Failure>,
) -> Vec<T> {
    let mut out = Vec::new();
    for ie in ParsedIe::find_all_ies(ies, ie_type) {
        let missing = embedded_rule_id_ie(ie_type)
            .and_then(|id| crate::malformed::missing_ie(ie_type, id, &ie.value));
        if let Some(missing) = missing {
            log::warn!("rule IE {ie_type} does not carry its mandatory IE {missing}");
            note_first_failure(failure, presence.missing_cause(), missing);
            continue;
        }
        match parse(&ie.value) {
            Ok(rule) => out.push(rule),
            Err(e) => {
                log::warn!("Failed to parse rule in IE {ie_type}: {e}");
                note_first_failure(failure, PfcpCause::MandatoryIeIncorrect, ie_type);
            }
        }
    }
    out
}

/// PFCP session information stored in server
#[derive(Debug, Clone)]
pub struct PfcpSessionInfo {
    pub upf_seid: u64,
    pub smf_seid: u64,
    pub smf_addr: SocketAddr,
    /// The IPv4 and IPv6 addresses of the CP F-SEID. They name the CP PFCP entity
    /// that a PFCP Session Retention Information IE lists (TS 29.244 §8.2.135, #718).
    pub cp_f_seid_ipv4: Option<Ipv4Addr>,
    pub cp_f_seid_ipv6: Option<std::net::Ipv6Addr>,
    /// #2424: the Node ID IE value of the Session Establishment Request: with
    /// the CP F-SEID, which CP function's session this is.
    pub cp_node_id: Vec<u8>,
    /// #2760: the Node ID of the association the session was established in. Only that
    /// CP function may modify or delete it, and it ends with that association.
    pub owner: crate::per_cp::CpNodeId,
    pub ue_ipv4: Option<Ipv4Addr>,
    /// #2396: the UE's IPv6 prefix (TS 29.244 §8.2.62).
    pub ue_ipv6: Option<crate::data_plane::UeIpv6Prefix>,
    pub ul_teid: u32,
    pub dl_teid: u32,
    pub gnb_addr: Option<Ipv4Addr>,
    /// Which rule ids this session holds, by kind (#306).
    ///
    /// The PFCP layer tracks the ids; the data plane holds the rules' behaviour.
    /// Both are needed, and the split is not redundancy: a Session Modification
    /// Response has to be built and sent BEFORE the data plane has consumed the
    /// event, so validating an Update against the data plane's store would reject
    /// a rule created by a modification one round earlier that the consumer has
    /// not applied yet. These sets are written synchronously in the handler, in
    /// the same order the CP function sent the requests, so they are the only
    /// race-free answer to "does this rule exist" at response-building time.
    pub rules: SessionRuleIds,
    /// The 5GS TSN bridge this session is part of, once the SMF has configured one
    /// over N4 (#321, TS 23.501 §5.28).
    ///
    /// `None` until a Session Modification carries TSC management information —
    /// which is the transition #284's criterion 4 asks to be demonstrated.
    ///
    /// # Why here and not on `context::UpfSess`
    ///
    /// `UpfSess` also has a `tsn_bridge` field, and it is UNREACHABLE: nothing in
    /// production calls `UpfContext::sess_add`, so that session store is never
    /// populated (`rule_match` reads it and therefore always finds nothing).
    /// Populating it would be a correct change in a place no wire path runs through,
    /// and a test for it could only assert against a session it had hand-built
    /// itself — which is exactly the unit test that already exists and is exactly
    /// why #284's criterion 4 stayed unmet. THIS map is the store the N4 handler
    /// writes, so it is the one where "the UPF's own state" means something. The
    /// parallel-store defect is filed as its own issue rather than fixed here.
    pub tsn_bridge: Option<crate::context::TsnBridge>,
    /// When the session was established (#2763: `ESTABLISHMENT_SETTLED`).
    pub established_at: std::time::Instant,
}

/// The UE IPv4 address an Update PDR's PDI moves the session to (#1682): the one it
/// carries, unless it is the unspecified address, which names no UE (smfd puts it in
/// a PDI for a session with no IPv4 address).
pub(crate) fn update_pdr_ue_ipv4(pdi: &crate::n4_build::ParsedPdi) -> Option<Ipv4Addr> {
    pdi.ue_ip_address
        .as_ref()
        .and_then(|ue| ue.ipv4)
        .filter(|ip| !ip.is_unspecified())
}

/// #2424: the sessions an establishment `new` replaces, or the live session
/// holding a UE address it names.
///
/// A session with `new`'s CP F-SEID, sent by the same CP function (Node ID),
/// is stale, whatever its addresses, and is returned to be replaced. "The SEID
/// uniquely identifies a PFCP session at an IP address of a PFCP entity" and
/// "an F-SEID shall be released after the PFCP session is released" (TS 29.244
/// §5.6.2); a CP function sends each session "a new PFCP F-SEID" (§6.3.2.2),
/// unique within its SMF set (§5.22.2, §5.22.3). One that establishes with an
/// F-SEID this UPF still holds has therefore released that session, or lost
/// it and is re-establishing it (TS 23.527 §4.3.2, §4.4). Kept, the old session
/// would hold its TEIDs, rules and routes for good, beside a second session
/// on the same F-SEID.
///
/// Any other session holding `new`'s UE IPv4 address (not the unspecified one,
/// which names no UE) or an IPv6 prefix overlapping its own (one holds the
/// other, §8.2.62) is live: a session that CP function, another PFCP entity of
/// its SMF set (§5.22) or another CP function still controls. Its address is not
/// this request's to take: `Err((holder, ipv4))`, `ipv4` false for a prefix.
///
/// After a CP function restart the holders are already gone: the restart is
/// detected by the Recovery Time Stamp of a Heartbeat or of the Association
/// Setup without session retention, which delete the association's sessions
/// first (TS 23.527 §4.2, §4.4.2.1).
fn establishment_conflicts(
    sessions: &HashMap<u64, PfcpSessionInfo>,
    new: &PfcpSessionInfo,
) -> Result<Vec<u64>, (u64, bool)> {
    let ipv4 = new.ue_ipv4.filter(|ip| !ip.is_unspecified());
    let mut stale = Vec::new();
    for other in sessions.values() {
        let same_cp_f_seid = other.smf_seid == new.smf_seid
            && other.cp_f_seid_ipv4 == new.cp_f_seid_ipv4
            && other.cp_f_seid_ipv6 == new.cp_f_seid_ipv6
            && other.cp_node_id == new.cp_node_id
            && other.owner == new.owner;
        if same_cp_f_seid {
            stale.push(other.upf_seid);
            continue;
        }
        let on_ipv4 = ipv4.is_some() && other.ue_ipv4 == ipv4;
        let on_ipv6 = new
            .ue_ipv6
            .is_some_and(|p| other.ue_ipv6.is_some_and(|o| o.overlaps(&p)));
        if on_ipv4 || on_ipv6 {
            return Err((other.upf_seid, on_ipv4));
        }
    }
    Ok(stale)
}

/// #2396: the UE IPv6 prefix a PDI names ([`update_pdr_ue_ipv4`]'s counterpart),
/// an establishment's or the one an Update PDR moves the session to.
pub(crate) fn pdi_ue_ipv6(
    pdi: &crate::n4_build::ParsedPdi,
) -> Option<crate::data_plane::UeIpv6Prefix> {
    pdi.ue_ip_address
        .as_ref()
        .and_then(crate::data_plane::UeIpv6Prefix::of)
}

/// The FARs a Session Modification creates with a tunnel of their own (#619): each
/// one a PDR the same message creates or updates uses, and created with an Outer
/// Header Creation.
///
/// That is #583's indirect forwarding tunnel (an Access PDR's FAR toward the target
/// RAN), a dedicated EPS bearer's S5/S8-U tunnel (a Core PDR's FAR toward the SGW,
/// TS 23.401 §5.4.1), or a split PDU session's additional NG-U tunnel that an
/// existing dedicated flow's PDR is moved onto with an Update PDR (#582; smfd updates
/// that PDR rather than removing and creating it again, TS 29.244 §6.3.3.2). None is
/// the session's downlink tunnel. A FAR created with no endpoint (FAR 2 buffering
/// until the access side is known) is the session's, and its first Update sets the
/// session's tunnel. The PFCP layer and the data plane both apply this one rule,
/// each to its own store.
pub(crate) fn own_tunnel_fars_created(
    created_pdrs: &[crate::n4_build::ParsedCreatePdr],
    updated_pdrs: &[crate::n4_build::ParsedUpdatePdr],
    created_fars: &[crate::n4_build::ParsedCreateFar],
) -> std::collections::HashSet<u32> {
    let used: std::collections::HashSet<u32> = created_pdrs
        .iter()
        .filter_map(|p| p.far_id)
        .chain(updated_pdrs.iter().filter_map(|u| u.far_id))
        .collect();
    created_fars
        .iter()
        .filter(|f| used.contains(&f.far_id))
        .filter(|f| {
            f.forwarding_parameters
                .as_ref()
                .is_some_and(|fp| fp.outer_header_creation.is_some())
        })
        .map(|f| f.far_id)
        .collect()
}

/// The FARs a Session Establishment creates with a tunnel of their own (#619 review):
/// each one a PDR of the message uses, created with an Outer Header Creation that is not
/// the session's downlink tunnel (`session_tunnel`, the TEID and IPv4 address the
/// establishment takes as the session's).
///
/// A session established with a dedicated bearer already in it (a restoration, or an
/// SMF that sends the whole rule set at once) has that bearer's FAR toward its own
/// tunnel; without this, the session's first move re-pointed it.
pub(crate) fn own_tunnel_fars_established(
    pdrs: &[crate::n4_build::ParsedCreatePdr],
    fars: &[crate::n4_build::ParsedCreateFar],
    session_tunnel: (u32, Option<Ipv4Addr>),
) -> std::collections::HashSet<u32> {
    let used: std::collections::HashSet<u32> = pdrs.iter().filter_map(|p| p.far_id).collect();
    fars.iter()
        .filter(|f| used.contains(&f.far_id))
        .filter(|f| {
            f.forwarding_parameters
                .as_ref()
                .and_then(|fp| fp.outer_header_creation.as_ref())
                .is_some_and(|ohc| (ohc.teid, ohc.ipv4) != session_tunnel)
        })
        .map(|f| f.far_id)
        .collect()
}

/// The Destination Interface of `far`.
fn far_interface(far: &ParsedCreateFar) -> Option<u8> {
    let to = far.forwarding_parameters.as_ref()?;
    Some(to.destination_interface)
}

/// Whether a FAR with this Destination Interface can be the session's downlink tunnel: not one
/// toward the Core (N6 or N9) or the SMF (#2668).
fn may_be_downlink(interface: Option<u8>) -> bool {
    interface.is_none_or(|i| i == crate::data_plane::SRC_INTF_ACCESS)
}

/// The rule ids a session holds, by kind (TS 29.244 §7.5.4, #306).
#[derive(Debug, Clone, Default)]
pub struct SessionRuleIds {
    pub pdr_ids: std::collections::HashSet<u16>,
    pub far_ids: std::collections::HashSet<u32>,
    pub qer_ids: std::collections::HashSet<u32>,
    pub urr_ids: std::collections::HashSet<u32>,
    /// FARs with a tunnel endpoint of their own, not the session's downlink tunnel
    /// (#619): a FAR created by a Session Modification together with a PDR that uses
    /// it. That is #583's indirect forwarding tunnel (Access PDR) or a dedicated EPS
    /// bearer's S5/S8-U tunnel (Core PDR, TS 23.401 §5.4.1). An Update FAR on one of
    /// these moves that FAR only, never the session's tunnel.
    pub own_tunnel_far_ids: std::collections::HashSet<u32>,
    /// The Destination Interface of each FAR that has one. An Update FAR that carries
    /// none keeps it (#2743), so this tells whether its Outer Header Creation moves
    /// the downlink tunnel.
    pub far_interfaces: HashMap<u32, u8>,
    /// #1389 part 3: the SRRs the session holds (only with QFQM enabled).
    pub srr_ids: std::collections::HashSet<u8>,
    /// #1682: the local F-TEID (TEID) each PDR of the session detects on, from
    /// its Create PDR (establishment or modification) or its latest Update PDR.
    /// The UPF-wide set of these is what an Update PDR naming its own F-TEID is
    /// checked against: a TEID another session holds is refused, because it
    /// routes that session's uplink.
    pub pdr_teids: HashMap<u16, u32>,
    /// #1815: the TEIDs of [`Self::pdr_teids`] the session holds in the UPF's
    /// TEID pool: the ones this UPF chose, and (#1834) the ones the CP function
    /// named itself, reserved so the pool never hands them to another session.
    /// Each goes back to the pool once no PDR of the session detects on it, or
    /// with the session.
    pub held_teids: std::collections::HashSet<u32>,
    /// The session's bidirectional SDF filters, and the PDRs naming them (TS
    /// 29.244 §5.2.1A.3).
    pub bid_sdf_filters: crate::session_apply::BidSdfFilters,
    /// #3509: the network instance of an Ethernet PDU session, and its filters with an ID.
    pub ethernet: Option<String>,
    pub ethernet_filters: crate::ethernet::NamedFilters,
    /// #3563: the framed routes of each PDR that has some.
    pub framed_routes: crate::framed_routes::ByPdr,
}

/// #1741: whether a Session Modification leaves `id` held: created by it, or held
/// before it and not removed by it. Lets an Update naming no rule be refused before
/// anything is written.
///
/// This UP function applies a message's removals, then its creates, then its
/// updates. TS 29.244 §7.5.4 sets no order; §6.3.3.2 has the CP function never name
/// one rule id twice in a message ("shall not include multiple updates ... for the
/// same rule identified by the Rule ID"), and this order is the only reading that
/// makes sense of a message that does (#2395).
fn held_after<T: Copy + Eq + std::hash::Hash>(
    held: &std::collections::HashSet<T>,
    removed: &[T],
    mut created: impl Iterator<Item = T>,
    id: T,
) -> bool {
    created.any(|c| c == id) || (held.contains(&id) && !removed.contains(&id))
}

/// The time IEs of a usage report, from the times taken with its usage (#818, TS
/// 29.244 Table 7.5.8.3-1): Start Time and End Time always; Duration Measurement when
/// the URR measures time; Time of First / Last Packet when traffic was seen.
fn report_time_ies(
    t: &crate::data_plane::ReportTimes,
) -> (
    Option<u32>,
    Option<u32>,
    Option<u32>,
    Option<u32>,
    Option<u32>,
) {
    use crate::data_plane::ntp_secs;
    (
        Some(ntp_secs(t.start)),
        Some(ntp_secs(t.end)),
        t.duration.map(|d| d.as_secs().min(u32::MAX as u64) as u32),
        t.first_pkt.map(ntp_secs),
        t.last_pkt.map(ntp_secs),
    )
}

/// Association Setup Requests from addresses the last resolution of the allowlist's
/// host names does not contain, held while those names are re-resolved (#1112).
///
/// A restarted SMF pod is at an IP the periodic refresh may not have seen yet: it was
/// refused cause 64 and admitted only on its retry, 10 s later, while it took creates
/// it had no UPF for. Now its Setup waits for a fresh resolution and is judged
/// against it. The lookup runs off the receive task, so nobody's PFCP traffic
/// waits for DNS; the held Setups are judged again by the receive loop when it
/// ends (or after [`ADMISSION_LOOKUP_MAX`]). Still fail-closed: an address the fresh
/// answer does not list is refused, as is one beyond [`ADMISSION_MAX_HELD`].
#[derive(Default)]
struct PendingAdmission {
    /// The resolution in flight, and when it began.
    lookup: Option<(tokio::task::JoinHandle<()>, std::time::Instant)>,
    /// The Setups waiting for it: (datagram, source).
    held: Vec<(Vec<u8>, SocketAddr)>,
}

/// How long held Setups wait for a resolution before they are judged without it.
const ADMISSION_LOOKUP_MAX: std::time::Duration = std::time::Duration::from_secs(2);

/// How many Setups may wait at once; beyond it they are refused at once.
const ADMISSION_MAX_HELD: usize = 64;

impl PfcpServer {
    /// Create a new PFCP server
    pub async fn new(
        local_addr: SocketAddr,
        shutdown: Arc<AtomicBool>,
        session_tx: mpsc::Sender<PfcpSessionEvent>,
    ) -> Result<Self, std::io::Error> {
        let socket = UdpSocket::bind(local_addr).await?;
        log::info!("PFCP server bound to {local_addr}");

        let local_node_id = match local_addr {
            SocketAddr::V4(addr) => NodeId::Ipv4(*addr.ip()),
            SocketAddr::V6(addr) => NodeId::Ipv6(*addr.ip()),
        };

        // #995: NTP-era seconds (TS 29.244 §8.2.65), not Unix seconds.
        let recovery_time_stamp = nextgcore_pfcp::recovery_time::now();
        let (first_teid, first_seid) = first_ids();

        Ok(Self {
            socket: Arc::new(socket),
            _local_addr: local_addr,
            local_node_id,
            recovery_time_stamp,
            version_answers: Default::default(),
            next_seid: AtomicU64::new(first_seid),
            teids: TeidPool::starting_at(first_teid),
            next_seq: AtomicU32::new(1),
            shutdown,
            session_tx,
            events_sent: tokio::sync::Mutex::new(0),
            applied: std::sync::RwLock::new(None),
            deferred: std::sync::Mutex::new(std::collections::VecDeque::new()),
            apply_wait: Arc::new(ApplyWaitStats::default()),
            #[cfg(any(test, feature = "test-support"))]
            send_stall_for_test: std::sync::Mutex::new(None),
            sessions: tokio::sync::RwLock::new(HashMap::new()),
            session_count: Arc::new(AtomicUsize::new(0)),
            associations: tokio::sync::RwLock::new(Vec::new()),
            association_count: Arc::new(AtomicUsize::new(0)),
            data_plane: std::sync::RwLock::new(None),
            gpqm: AtomicBool::new(false),
            un6dm: AtomicBool::new(false),
            qfqm: AtomicBool::new(false),
            pending_reports: tokio::sync::Mutex::new(HashMap::new()),
            path_send: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            resend_hold: std::sync::Mutex::new(None),
            allowed_peers: std::sync::RwLock::new(PeerAllowlist::default()),
            admission: std::sync::Mutex::new(PendingAdmission::default()),
            rejudging: AtomicBool::new(false),
            resolver: std::sync::RwLock::new(|list: &PeerAllowlist| {
                list.resolve_hosts();
            }),
            n3_ipv4: std::sync::RwLock::new(None),
            n3_ipv6: std::sync::RwLock::new(None),
            replies: std::sync::Mutex::new(crate::pfcp_dup::ResponseCache::default()),
        })
    }

    /// The IPv4 address the UPF's GTP-U peers send to (#2742), which a local F-TEID
    /// carries. `runtime::start` takes it from the data plane. Not the N4 address
    /// of the Node ID: N3 and N4 may be on different networks.
    pub fn set_n3_ipv4(&self, addr: Option<Ipv4Addr>) {
        if let Ok(mut a) = self.n3_ipv4.write() {
            *a = addr;
        }
    }

    /// The UPF's IPv6 N3 GTP-U address, once its IPv6 GTP-U socket is bound
    /// (`--gtpu-addr6`, #985). Only then may a local F-TEID carry an IPv6 address.
    pub fn set_n3_ipv6(&self, addr: Option<Ipv6Addr>) {
        if let Ok(mut a) = self.n3_ipv6.write() {
            *a = addr;
        }
    }

    /// The addresses of a local F-TEID the UP function assigns (TS 29.244 §8.2.3,
    /// #985). With CH set, "the UP function shall assign an F-TEID with an IPv4 or an
    /// IPv6 address if the V4 or V6 bit is set respectively", and both may be set.
    /// Both are addresses of the GTP-U sockets (#2742, §5.5.3: the F-TEID is assigned
    /// for the interface of the PDR's Source Interface). An IPv6 address is given only
    /// when the UPF has an IPv6 GTP-U socket. No flag at all (this tree's SMF asks
    /// with a zero TEID and no address) means IPv4.
    ///
    /// `None` when the UPF has no address of a family that was asked for: the
    /// request cannot be met, so the caller refuses the rule rather than answering
    /// with an F-TEID the CP function did not ask for (#985 review). With V4 and
    /// V6 both set, one of them meets it.
    fn local_f_teid_addrs(
        &self,
        req: &crate::n4_build::ParsedFTeid,
    ) -> Option<(Option<Ipv4Addr>, Option<Ipv6Addr>)> {
        let n3_v4 = self.n3_ipv4.read().ok().and_then(|a| *a);
        let n3_v6 = self.n3_ipv6.read().ok().and_then(|a| *a);
        let ipv6 = if req.v6 { n3_v6 } else { None };
        let ipv4 = if req.v4 || !req.v6 { n3_v4 } else { None };
        if req.v6 && !req.v4 && ipv6.is_none() {
            log::warn!(
                "F-TEID with IPv6 only requested, but the UPF has no IPv6 GTP-U socket \
                 (set --gtpu-addr6): the PDR is refused"
            );
            return None;
        }
        if ipv4.is_none() && ipv6.is_none() {
            log::warn!("F-TEID requested, but the UPF has no GTP-U address: the PDR is refused");
            return None;
        }
        Some((ipv4, ipv6))
    }

    /// Tests: the UP SEID of the next session. One run does not repeat the SEIDs of the
    /// last (#2747), so a test of a CP function facing a UPF that does sets it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_next_seid_for_test(&self, seid: u64) {
        self.next_seid.store(seid, Ordering::SeqCst);
    }

    /// Allocate a new SEID
    fn alloc_seid(&self) -> u64 {
        self.next_seid.fetch_add(1, Ordering::SeqCst)
    }

    /// #1815: choose a local F-TEID for a PDR, recording it in `chosen` so the
    /// request can give it back if it is rejected. PDRs naming one CHOOSE ID share
    /// one TEID (TS 29.244 §5.5.3), so a CHOOSE ID seen before returns its TEID and
    /// allocates nothing. `None` when the pool is exhausted.
    fn choose_teid(
        &self,
        choose_id: Option<u8>,
        by_choose_id: &mut HashMap<u8, u32>,
        chosen: &mut Vec<u32>,
    ) -> Option<u32> {
        if let Some(teid) = choose_id.and_then(|id| by_choose_id.get(&id)) {
            return Some(*teid);
        }
        let teid = self.teids.alloc()?;
        chosen.push(teid);
        if let Some(id) = choose_id {
            by_choose_id.insert(id, teid);
        }
        Some(teid)
    }

    /// #1815: give back the TEIDs a rejected or abandoned request chose.
    fn release_teids(&self, teids: impl IntoIterator<Item = u32>) {
        for teid in teids {
            self.teids.release(teid);
        }
    }

    /// Allocate the next sequence number for a UPF-initiated request
    fn alloc_seq(&self) -> u32 {
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst) & 0x00FF_FFFF;
        if seq == 0 {
            self.next_seq.fetch_add(1, Ordering::SeqCst) & 0x00FF_FFFF
        } else {
            seq
        }
    }

    /// Set the CP-function addresses an Association Setup Request is accepted from
    /// (`--pfcp-allowed-peers`, security #968).
    /// The address the PFCP socket is bound to (#2208: an in-process user binds
    /// port 0 and needs to know where to send).
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn set_allowed_peers(&self, allowlist: PeerAllowlist) {
        if let Ok(mut a) = self.allowed_peers.write() {
            *a = allowlist;
        }
    }

    fn allowed_peers(&self) -> PeerAllowlist {
        self.allowed_peers
            .read()
            .map(|a| a.clone())
            .unwrap_or_default()
    }

    /// Whether a PFCP association with any CP function is currently up
    pub async fn is_associated(&self) -> bool {
        !self.associations.read().await.is_empty()
    }

    /// The associations as they are now.
    async fn associations(&self) -> Vec<Arc<PfcpAssociation>> {
        self.associations.read().await.clone()
    }

    /// [`sender_association`] of the present associations.
    async fn association_of(
        &self,
        src: SocketAddr,
        named: Option<&[u8]>,
    ) -> Option<Arc<PfcpAssociation>> {
        sender_association(&self.associations.read().await, src, named).cloned()
    }

    /// Whether the session `upf_seid` is another CP function's than the one at `src`:
    /// it was not established in an association of that host (#2760). A SEID this UPF
    /// does not hold is nobody's.
    async fn is_anothers_session(&self, src: SocketAddr, upf_seid: u64) -> bool {
        let associations = self.associations.read().await;
        let sessions = self.sessions.read().await;
        sessions.get(&upf_seid).is_some_and(|s| {
            !associations
                .iter()
                .any(|a| a.node_id == s.owner && a.owns(src.ip()))
        })
    }

    /// Whether the report `seq` waits for the answer of another CP function than the one
    /// at `src` (#2760). A CP function answers from the host the report went to, or from
    /// another host of its association: the one of the reported session, or the one a
    /// Node Report went to. A report that no longer waits is nobody's.
    async fn is_anothers_report(&self, src: SocketAddr, seq: u32) -> bool {
        let report = {
            let pending = self.pending_reports.lock().await;
            pending.get(&seq).map(|p| (p.dest, p.upf_seid))
        };
        let Some((dest, upf_seid)) = report else {
            return false;
        };
        if same_host(dest.ip(), src.ip()) {
            return false;
        }
        let associations = self.associations.read().await;
        let sessions = self.sessions.read().await;
        let owner = sessions.get(&upf_seid).map(|s| &s.owner);
        !associations.iter().any(|a| {
            a.owns(src.ip()) && owner.map_or(a.peer_addr == dest, |owner| a.node_id == *owner)
        })
    }

    /// Republish the sync-readable association gauge from the guard's own value (#380).
    ///
    /// Takes the guard so it can only be called from inside a critical section that
    /// already holds the associations: a projection computed outside the lock could
    /// publish a state that is no longer true.
    fn publish_associations(&self, associations: &[Arc<PfcpAssociation>]) {
        self.association_count
            .store(associations.len(), Ordering::Relaxed);
    }

    /// A read handle on the live number of associations, for the Prometheus render
    /// (#380).
    ///
    /// Handed out rather than read through the server, matching
    /// [`Self::session_count_handle`]: this server owns the associations, and the
    /// render owning a *copy* of the state would be the two-stores-one-path shape #325
    /// rejected.
    pub fn association_count_handle(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.association_count)
    }

    /// End the association `gone`: its CP function restarted, released it or fell
    /// silent. Its sessions and what it provisioned go with it, here and in the data
    /// plane.
    ///
    /// Nothing of another CP function is touched: an association is scoped to one CP/UP
    /// function pair (TS 29.244 §5.8.1), and stale-session cleanup to the failed peer's
    /// sessions (TS 23.527 4.2). An association that has been replaced meanwhile (a
    /// Setup crossing a heartbeat timeout) is not `gone` any more, and nothing happens.
    async fn end_association(&self, gone: &Arc<PfcpAssociation>, reason: &str) {
        let peer = gone.peer_addr;
        let upf_seids = {
            let mut associations = self.associations.write().await;
            let before = associations.len();
            associations.retain(|a| !Arc::ptr_eq(a, gone));
            if associations.len() == before {
                log::warn!(
                    "ignoring PFCP peer failure of {peer} ({reason}): its association has \
                     been replaced or released"
                );
                return;
            }
            self.publish_associations(&associations);
            if let Some(dp) = self.data_plane.read().unwrap().as_ref() {
                // #1389: its GTP-U path QoS monitoring and N6 delay measurement.
                dp.path_qos.lock().unwrap().remove(&gone.node_id);
                dp.n6_delay.lock().unwrap().remove(&gone.node_id);
            }
            // Taken while the associations are locked: an establishment is only
            // committed in an association that is still there.
            self.take_sessions_of(&gone.node_id).await
        };
        log::warn!("PFCP peer {peer} failure ({reason}): its association is cleared");
        // #1851: and the responses it was given -- a restarted peer's requests are new.
        self.forget_replies(gone);
        self.sessions_gone(peer, upf_seids, reason).await;
    }

    /// Forget the responses kept for the CP function of `association` (#1851).
    fn forget_replies(&self, association: &PfcpAssociation) {
        self.replies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .forget(|ip| association.owns(ip));
    }

    /// Take every session established in the association of the Node ID `owner` out of
    /// the table, and return their UPF SEIDs. Their TEIDs go back (#1815).
    async fn take_sessions_of(&self, owner: &[u8]) -> Vec<u64> {
        let mut sessions = self.sessions.write().await;
        let gone: Vec<u64> = sessions
            .values()
            .filter(|s| s.owner == owner)
            .map(|s| s.upf_seid)
            .collect();
        for seid in &gone {
            if let Some(info) = sessions.remove(seid) {
                self.release_teids(info.rules.held_teids);
            }
        }
        self.publish_session_count(&sessions);
        gone
    }

    /// Tell the data plane that the sessions `upf_seids` of the CP function at `peer`
    /// are gone.
    async fn sessions_gone(&self, peer: SocketAddr, upf_seids: Vec<u64>, reason: &str) {
        log::warn!(
            "Cleared {} PFCP sessions of the association with {peer} ({reason})",
            upf_seids.len()
        );
        // #1451 review m5: their QoS monitoring goes with them here, including that of
        // one whose data-plane install never happened (the data plane only removes the
        // sessions it holds). #1450: and their Transport Delay Reporting.
        if let Some(dp) = self.data_plane.read().unwrap().clone() {
            dp.with_qos_flow_monitor(|m| upf_seids.iter().for_each(|s| m.remove_session(*s)));
            dp.with_transport_delay(|m| upf_seids.iter().for_each(|s| m.remove_session(*s)));
        }
        let _ = self
            .send_session_event(PfcpSessionEvent::PeerFailure { peer, upf_seids })
            .await;
    }

    /// Keep the sessions a PFCP Session Retention Information IE asks for, delete the
    /// rest, and re-address the kept ones to the association's new peer (#718,
    /// TS 29.244 §6.2.6.2.2). Only the sessions of the association of the Node ID
    /// `owner` are looked at (#2760).
    ///
    /// `entities` empty means keep every session (Table 7.4.4.1-2). Otherwise a
    /// session is kept when its CP F-SEID address is one of the listed CP PFCP
    /// entities (§8.2.135), or, as an extension the spec does not define, when the
    /// address the session was established from is: a CP function that put an
    /// unroutable address in its F-SEID (smfd before #797 sent 0.0.0.0) is still
    /// matched by the address it actually used. Kept sessions now report to
    /// `new_peer`: the association is the same CP function at a new address, and the
    /// old address may be dead. Returns how many sessions were kept.
    async fn retain_association_sessions(
        &self,
        owner: &[u8],
        entities: &[std::net::IpAddr],
        new_peer: SocketAddr,
    ) -> usize {
        let wanted = |info: &PfcpSessionInfo| {
            entities.is_empty()
                || entities.iter().any(|ip| {
                    *ip == info.smf_addr.ip()
                        || info.cp_f_seid_ipv4.map(std::net::IpAddr::V4) == Some(*ip)
                        || info.cp_f_seid_ipv6.map(std::net::IpAddr::V6) == Some(*ip)
                })
        };
        let (kept, dropped) = {
            let mut sessions = self.sessions.write().await;
            let mut kept = 0;
            let mut dropped: Vec<(u64, Option<Ipv4Addr>)> = Vec::new();
            for info in sessions.values_mut().filter(|s| s.owner == owner) {
                if wanted(info) {
                    info.smf_addr = new_peer;
                    kept += 1;
                } else {
                    dropped.push((info.upf_seid, info.ue_ipv4));
                }
            }
            for (seid, _) in &dropped {
                // #1815: a dropped session's TEIDs go back with it.
                if let Some(info) = sessions.remove(seid) {
                    self.release_teids(info.rules.held_teids);
                }
            }
            self.publish_session_count(&sessions);
            (kept, dropped)
        };
        for (upf_seid, ue_ipv4) in &dropped {
            let event = PfcpSessionEvent::SessionDeleted {
                upf_seid: *upf_seid,
                ue_ipv4: *ue_ipv4,
            };
            let _ = self.send_session_event(event).await;
        }
        log::info!(
            "PFCP Session Retention Information from {new_peer}: kept {kept} session(s), \
             deleted {} not requested",
            dropped.len()
        );
        kept
    }

    /// Run the PFCP server main loop
    pub async fn run(&self) -> Result<(), std::io::Error> {
        let mut buf = vec![0u8; 65536];
        log::info!("PFCP server starting main loop");
        // #2287 (R45 M1): the data plane's count of applied session events, when
        // it reports one. The loop wakes when it moves, to send the responses that
        // waited for it, and otherwise reads on.
        let mut applied: Option<tokio::sync::watch::Receiver<u64>> = None;

        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                log::info!("PFCP server shutting down");
                break;
            }

            // Use timeout to check shutdown periodically
            let recv_result = tokio::select! {
                r = tokio::time::timeout(
                    tokio::time::Duration::from_millis(100),
                    self.socket.recv_from(&mut buf),
                ) => Some(r),
                () = applied_moved(&mut applied) => None,
            };

            match recv_result {
                Some(Ok(Ok((len, src_addr)))) => {
                    let data = &buf[..len];
                    log::trace!("PFCP received {len} bytes from {src_addr}");

                    if let Err(e) = self.handle_message(data, src_addr).await {
                        log::error!("PFCP message handling error: {e}");
                    }
                }
                Some(Ok(Err(e))) => {
                    log::error!("PFCP socket error: {e}");
                }
                Some(Err(_)) | None => {
                    // Timeout, or the data plane applied more - continue loop
                }
            }

            // #2287: answer what the data plane has applied by now.
            self.send_applied_answers(&mut applied).await;

            // Drive PFCP request retransmission (T1) / give-up (N1) for any
            // outstanding Session Report Requests (TS 29.244 §7.2.2.3). The
            // 100ms recv timeout gives this a sub-second polling cadence,
            // well under the multi-second T1 window.
            self.retransmit_pending_reports().await;
            // #1513: re-report the user-plane path state the CP function refused.
            self.resend_path_state_if_due().await;
            // #1112: Setups held for a re-resolution of the allowed CP names.
            self.rejudge_held_setups().await;
        }

        Ok(())
    }

    /// Handle incoming PFCP message
    async fn handle_message(&self, data: &[u8], src_addr: SocketAddr) -> Result<(), String> {
        if let Some(response) = crate::malformed::version_not_supported(data) {
            log_refusal(format_args!(
                "PFCP message of version {} from {src_addr}: discarded",
                data[0] >> 5
            ));
            // Anybody may have sent it, so only some are answered (#2754).
            if self.version_answers.allows(std::time::Instant::now()) {
                let sent = self.reply(&response, src_addr).await;
                sent.map_err(|e| format!("Send error: {e}"))?;
            }
            return Ok(());
        }
        let (header, payload) = ParsedPfcpHeader::parse(data).map_err(|e| e.to_string())?;

        log::trace!(
            "PFCP message: type={}, seq={}, seid={:#x}",
            header.msg_type,
            header.sequence_number,
            header.seid
        );

        // SECURITY (#968): only an ASSOCIATED CP function may drive sessions, release
        // its association or answer our requests. Only Heartbeat Request and Association
        // Setup Request may come from anyone (TS 29.244 §8.2.1 cause 72), and the Setup
        // handler applies the peer allowlist itself. Before, a Session Modification or
        // Deletion from ANY source was executed on a guessed SEID -- redirecting or
        // tearing down a UE's user plane -- and a stray response could acknowledge our
        // reports or keep a dead peer looking alive.
        //
        // The source is matched by IP, never by port: the association is between Node
        // IDs (§6.2.6), so any of the association's host addresses qualifies (its Setup
        // source, its IPv4/IPv6 Node ID, or the addresses its FQDN Node ID resolves to).
        // #1851, TS 29.244 §6.4: a retransmitted request (same Sequence Number, same
        // content, same peer address and port) is answered with the response its
        // original got, and NOT executed again. Checked before the association gate:
        // a retransmitted Association Release must get its success again, not the
        // cause 72 the release it repeats has since made true.
        let is_request = is_request_type(header.msg_type);
        if is_request {
            let cached = self
                .replies
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .replay(
                    src_addr,
                    header.sequence_number,
                    data,
                    std::time::Instant::now(),
                );
            match cached {
                Some(crate::pfcp_dup::Replay::Response(response)) => {
                    log::debug!(
                        "PFCP request type={} seq={} from {src_addr} is a retransmission: \
                         resending its response, not executing it again",
                        header.msg_type,
                        header.sequence_number
                    );
                    self.resend_cached(&response, src_addr)
                        .await
                        .map_err(|e| format!("Send error: {e}"))?;
                    return Ok(());
                }
                Some(crate::pfcp_dup::Replay::Pending) => {
                    // #2287: the original's change is still being applied; its
                    // response goes out once it is in effect.
                    log::debug!(
                        "PFCP request type={} seq={} from {src_addr} is a retransmission \
                         of one still being applied: dropped, its response follows",
                        header.msg_type,
                        header.sequence_number
                    );
                    return Ok(());
                }
                None => {}
            }
        }

        let src_ip = src_addr.ip();
        let from_peer = self.is_peer_host(src_ip).await;
        // A report response is accepted from the host its request went to.
        let answers_our_report = header.msg_type == pfcp_type::SESSION_REPORT_RESPONSE
            && self
                .pending_reports
                .lock()
                .await
                .get(&header.sequence_number)
                .is_some_and(|p| same_host(p.dest.ip(), src_ip));
        if !from_peer && !answers_our_report {
            let t = header.msg_type;
            match t {
                pfcp_type::HEARTBEAT_REQUEST | pfcp_type::ASSOCIATION_SETUP_REQUEST => {}
                t if is_response_type(t) => {
                    // Not ours to accept: dropped and counted.
                    note_refusal(format_args!(
                        "PFCP response type={t} seq={} from {src_addr}, which is not an \
                         associated CP function: dropped",
                        header.sequence_number
                    ));
                    return Ok(());
                }
                t if is_request_type(t) => {
                    // A request: rejected with "No established PFCP Association" (§5.8.3,
                    // cause 72), never executed, and counted.
                    note_refusal(format_args!(
                        "PFCP request type={t} from {src_addr}, which is not an associated \
                         CP function: rejected (cause 72), not executed"
                    ));
                    let resp_payload =
                        build_failure_response(PfcpCause::NoEstablishedPfcpAssociation, None);
                    let session_level = t >= pfcp_type::SESSION_ESTABLISHMENT_REQUEST;
                    // `t` is a Table 7.3-1 request type, so `t + 1` is its response.
                    let response = self.build_response(
                        t + 1,
                        0,
                        header.sequence_number,
                        &resp_payload,
                        session_level,
                    );
                    let _ = self.reply(&response, src_addr).await;
                    return Ok(());
                }
                t => {
                    // An unknown message type is ignored (TS 29.244 §7.6), never answered:
                    // there is no response type to answer it with (255 + 1 overflowed).
                    note_refusal(format_args!(
                        "PFCP message of unknown type {t} from {src_addr}: ignored"
                    ));
                    return Ok(());
                }
            }
        }

        if !is_request {
            return self.dispatch(&header, payload, data, src_addr).await;
        }
        self.replies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .begin(src_addr, header.sequence_number, data);
        let result = self.dispatch(&header, payload, data, src_addr).await;
        // Kept only for a CP function this UPF is associated with -- before the request
        // (from_peer) or because of it (an accepted Setup). Anyone else got a refusal
        // that is answered the same way again without state, so caching it would only
        // let strangers push the CP functions' responses out.
        let keep = from_peer || self.is_peer_host(src_ip).await;
        if keep && header.msg_type == pfcp_type::ASSOCIATION_SETUP_REQUEST {
            // A Setup that is not a retransmission starts a new association: what
            // the previous one was answered is no answer to the new one's requests,
            // which a restarted CP function numbers from the start again.
            if let Some(a) = self.association_of(src_addr, None).await {
                self.forget_replies(&a);
            }
        }
        let mut replies = self.replies.lock().unwrap_or_else(|e| e.into_inner());
        replies.finish(keep, std::time::Instant::now());
        result
    }

    /// Whether `ip` is a host of an associated CP function.
    async fn is_peer_host(&self, ip: IpAddr) -> bool {
        self.associations.read().await.iter().any(|a| a.owns(ip))
    }

    /// Send `response` to `to`, keeping it for a retransmission of the request it
    /// answers (#1851). Every response to a request goes out through here, so every
    /// one is replayed rather than re-executed (#1898); the source guard
    /// `every_pfcp_send_goes_through_one_of_three_helpers_1898` holds it there.
    async fn reply(&self, response: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        self.replies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record(to, response);
        self.socket.send_to(response, to).await
    }

    /// Send again the cached `response` a retransmitted request is answered with
    /// (#1851). Not recorded: it is already the cache's.
    async fn resend_cached(&self, response: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        self.socket.send_to(response, to).await
    }

    /// Send a request this UPF originates (Heartbeat, Session Report, Node Report),
    /// or a T1 retransmission of one. Responses never go through here (#1898).
    async fn send_request(&self, request: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        self.socket.send_to(request, to).await
    }

    /// Handle one PFCP message the association gate admitted.
    async fn dispatch(
        &self,
        header: &ParsedPfcpHeader,
        payload: &[u8],
        data: &[u8],
        src_addr: SocketAddr,
    ) -> Result<(), String> {
        // SECURITY (#2760): a session belongs to the CP function whose association it was
        // established in. To another one it does not exist: the answer is that of an
        // unknown SEID, and nothing is executed.
        if matches!(
            header.msg_type,
            pfcp_type::SESSION_MODIFICATION_REQUEST | pfcp_type::SESSION_DELETION_REQUEST
        ) && self.is_anothers_session(src_addr, header.seid).await
        {
            note_refusal(format_args!(
                "PFCP request type={} from {src_addr} for SEID {:#x}, a session of \
                 another CP function: rejected (cause 65), not executed",
                header.msg_type, header.seid
            ));
            let body = build_failure_response(PfcpCause::SessionContextNotFound, None);
            let response =
                self.build_response(header.msg_type + 1, 0, header.sequence_number, &body, true);
            self.reply(&response, src_addr)
                .await
                .map_err(|e| format!("Send error: {e}"))?;
            return Ok(());
        }
        // SECURITY (#2760): so does the answer to a report. The sequence numbers are easy
        // to guess, and an answer can delete the session (cause 65) or end the
        // retransmission of what was not delivered. The report keeps waiting.
        if matches!(
            header.msg_type,
            pfcp_type::SESSION_REPORT_RESPONSE | pfcp_type::NODE_REPORT_RESPONSE
        ) && self
            .is_anothers_report(src_addr, header.sequence_number)
            .await
        {
            note_refusal(format_args!(
                "PFCP response type={} seq={} from {src_addr} to a report sent to another \
                 CP function: dropped",
                header.msg_type, header.sequence_number
            ));
            return Ok(());
        }
        // A Setup is judged after its sender.
        if header.msg_type != pfcp_type::ASSOCIATION_SETUP_REQUEST {
            if let Some(response) = self.wrong_length_refusal(header, data, src_addr).await {
                let sent = self.reply(&response, src_addr).await;
                return sent.map(drop).map_err(|e| format!("Send error: {e}"));
            }
        }
        match header.msg_type {
            pfcp_type::HEARTBEAT_REQUEST => {
                self.handle_heartbeat_request(header, payload, src_addr)
                    .await?;
            }
            pfcp_type::HEARTBEAT_RESPONSE => {
                // Response to a UPF-initiated heartbeat: clear the outstanding
                // request so silence is distinguishable from liveness, then
                // check the peer's recovery timestamp for restart detection.
                let answering = self
                    .note_heartbeat_response(header.sequence_number, src_addr)
                    .await;
                if let (Some(a), Some(rts)) = (answering, parse_recovery_time_stamp(payload)) {
                    self.check_peer_recovery(&a, rts).await;
                }
            }
            pfcp_type::ASSOCIATION_SETUP_REQUEST => {
                self.handle_association_setup_request(header, payload, data, src_addr)
                    .await?;
            }
            pfcp_type::ASSOCIATION_RELEASE_REQUEST => {
                self.handle_association_release_request(header, payload, src_addr)
                    .await?;
            }
            pfcp_type::ASSOCIATION_UPDATE_REQUEST => {
                self.handle_association_update_request(header, payload, src_addr)
                    .await?;
            }
            pfcp_type::SESSION_ESTABLISHMENT_REQUEST => {
                self.handle_session_establishment_request(header, payload, src_addr)
                    .await?;
            }
            pfcp_type::SESSION_MODIFICATION_REQUEST => {
                self.handle_session_modification_request(header, payload, src_addr)
                    .await?;
            }
            pfcp_type::SESSION_DELETION_REQUEST => {
                self.handle_session_deletion_request(header, payload, src_addr)
                    .await?;
            }
            pfcp_type::NODE_REPORT_RESPONSE => {
                // #935: the CP function answered a Node Report; stop T1/N1.
                let removed = self
                    .pending_reports
                    .lock()
                    .await
                    .remove(&header.sequence_number)
                    .is_some();
                // #1513, TS 29.244 §6.2.9.2: only the cause "success" delivers the
                // report. A refused path report is re-reported (see PathReportLedger).
                let ies = ParsedIe::parse_all(payload);
                let cause = ParsedIe::find_ie(&ies, pfcp_ie::CAUSE)
                    .and_then(|ie| ie.value.first().copied())
                    .unwrap_or(0);
                let accepted = cause == PfcpCause::RequestAccepted as u8;
                let path_report = removed
                    && self
                        .path_report_answered(header.sequence_number, accepted)
                        .await;
                if accepted {
                    log::debug!(
                        "Node Report accepted (seq={}, tracked={removed})",
                        header.sequence_number
                    );
                } else {
                    log::warn!(
                        "Node Report refused: cause={cause} (seq={}){}",
                        header.sequence_number,
                        if path_report {
                            "; the user-plane path state is re-reported"
                        } else {
                            ""
                        }
                    );
                }
                return Ok(());
            }
            pfcp_type::SESSION_REPORT_RESPONSE => {
                // Response to a UPF-initiated Session Report Request: clear the
                // matching pending request so T1/N1 retransmission stops
                // (TS 29.244 §7.2.2.3).
                let pending = self
                    .pending_reports
                    .lock()
                    .await
                    .remove(&header.sequence_number);
                let removed = pending.is_some();
                let ies = ParsedIe::parse_all(payload);
                let cause = ParsedIe::find_ie(&ies, pfcp_ie::CAUSE)
                    .and_then(|ie| ie.value.first().copied())
                    .unwrap_or(0);
                if cause == PfcpCause::RequestAccepted as u8 {
                    log::debug!(
                        "Session Report accepted (seq={}, tracked={removed})",
                        header.sequence_number
                    );
                    let data_plane = self.data_plane.read().unwrap().clone();
                    if let (Some(report), Some(dp)) = (pending, data_plane) {
                        if let Some(flow) = report.content.downlink {
                            dp.dl_buffers.report_delivered(report.upf_seid, flow);
                        }
                        // #3241, Table 7.5.9.1-1
                        let bar = ParsedIe::find_ie(&ies, pfcp_ie::UPDATE_BAR_IN_REPORT_RESPONSE);
                        let session = dp.sessions.find_by_seid(report.upf_seid);
                        if let (Some(bar), Some(session)) = (bar, session) {
                            match crate::n4_build::parse_update_bar(&bar.value) {
                                Ok(bar) => dp.update_bar(&session, &bar),
                                Err(why) => log::warn!("Session Report Response: {why}"),
                            }
                        }
                    }
                } else {
                    log::warn!(
                        "Session Report rejected: cause={cause} (seq={}, tracked={removed})",
                        header.sequence_number
                    );
                    if let Some(pending) = pending {
                        self.on_report_refused(pending, cause).await;
                    }
                }
            }
            _ => {
                log::warn!("Unhandled PFCP message type: {}", header.msg_type);
            }
        }

        Ok(())
    }

    /// #2753: the refusal of a request in which a length does not fit, the one in the header
    /// (TS 29.244 §7.6.3) or that of an IE (§7.6.7). Nothing of the request is executed. A
    /// Heartbeat Response has no Cause, so a Heartbeat Request is answered as it is.
    async fn wrong_length_refusal(
        &self,
        header: &ParsedPfcpHeader,
        datagram: &[u8],
        src_addr: SocketAddr,
    ) -> Option<Vec<u8>> {
        let request = header.msg_type;
        let node = matches!(
            request,
            pfcp_type::ASSOCIATION_SETUP_REQUEST
                | pfcp_type::ASSOCIATION_UPDATE_REQUEST
                | pfcp_type::ASSOCIATION_RELEASE_REQUEST
        );
        let session = matches!(
            request,
            pfcp_type::SESSION_ESTABLISHMENT_REQUEST
                | pfcp_type::SESSION_MODIFICATION_REQUEST
                | pfcp_type::SESSION_DELETION_REQUEST
        );
        if !node && !session {
            return None;
        }
        let payload = &datagram[if header.seid_present { 16 } else { 8 }..];
        let offending = if usize::from(header.length) + 4 == datagram.len() {
            crate::malformed::check_lengths(payload).err()?.0
        } else {
            None
        };
        log_refusal(format_args!(
            "PFCP request type={request} from {src_addr} of {}B, length {}, has a wrong length \
             (IE {offending:?}): rejected (cause 68), not executed",
            datagram.len(),
            header.length
        ));
        let body = build_failure_response(PfcpCause::InvalidLength, offending);
        let sequence = header.sequence_number;
        Some(match request {
            pfcp_type::SESSION_ESTABLISHMENT_REQUEST => {
                let ies = ParsedIe::parse_all(payload);
                let cp_f_seid = ParsedIe::find_ie(&ies, pfcp_ie::F_SEID)
                    .and_then(|ie| ParsedFSeid::parse(&ie.value).ok());
                self.establishment_refusal(cp_f_seid.map_or(0, |f| f.seid), sequence, &body)
            }
            _ if session => {
                let sessions = self.sessions.read().await;
                let cp_seid = sessions.get(&header.seid).map_or(0, |s| s.smf_seid);
                self.build_response(request + 1, cp_seid, sequence, &body, true)
            }
            _ => {
                let mut node_id = crate::n4_build::PfcpMessageBuilder::new();
                node_id.add_node_id(&self.local_node_id);
                let body = [node_id.build(), body].concat();
                self.build_response(request + 1, 0, sequence, &body, false)
            }
        })
    }

    /// #2763: the CP function refused a Session Report, so nothing in it was delivered
    /// (TS 29.244 §6.3.5.2: only the cause "success" delivers it). Its usage goes back to
    /// the URRs, as after N1. With "Session context not found" the CP function does not
    /// have the session, and would never delete it: it is deleted here, unless it is so
    /// new that the CP function may not have its establishment answer yet.
    async fn on_report_refused(&self, report: PendingReport, cause: u8) {
        SESSION_REPORTS_REFUSED.fetch_add(1, Ordering::Relaxed);
        let upf_seid = report.upf_seid;
        let mut content = report.content;
        // A cause that finds fault with the message itself (TS 29.244 §8.2.1) would
        // answer the same report again.
        if matches!(cause, 66..=69) || cause == PfcpCause::ServiceNotSupported as u8 {
            content.downlink = None;
            for usage in &mut content.usage {
                usage.macs = Default::default();
            }
        }
        {
            // Under the session table, so a deletion's final report has it (#842).
            let _sessions = self.sessions.read().await;
            self.report_not_delivered(upf_seid, &content);
        }
        if cause != PfcpCause::SessionContextNotFound as u8 {
            return;
        }
        let deleted = {
            let mut sessions = self.sessions.write().await;
            match sessions.get(&upf_seid) {
                None => return,
                Some(s) if s.established_at.elapsed() < ESTABLISHMENT_SETTLED => {
                    log::info!(
                        "Session {upf_seid:#x} is not known to the CP function yet: kept, it \
                         was established less than {ESTABLISHMENT_SETTLED:?} ago"
                    );
                    return;
                }
                Some(_) => {}
            }
            let deleted = sessions.remove(&upf_seid);
            self.publish_session_count(&sessions);
            deleted
        };
        let Some(info) = deleted else { return };
        self.release_teids(info.rules.held_teids.iter().copied());
        UNKNOWN_SESSIONS_DELETED.fetch_add(1, Ordering::Relaxed);
        let unreported: u64 = self
            .data_plane
            .read()
            .unwrap()
            .as_ref()
            .and_then(|dp| dp.sessions.find_by_seid(upf_seid))
            .map_or(0, |s| {
                let urrs = s.urrs.read().unwrap();
                urrs.values().map(|u| u.usage().total_bytes()).sum()
            });
        log::warn!(
            "Session {upf_seid:#x} (CP SEID {:#x}) deleted: the CP function does not have it \
             (cause 65); {unreported}B counted by its URRs were not reported",
            info.smf_seid
        );
        let event = PfcpSessionEvent::SessionDeleted {
            upf_seid,
            ue_ipv4: info.ue_ipv4,
        };
        let _ = self.send_session_event(event).await;
    }

    /// What the lost or refused report `content` carried is reported again: its usage
    /// goes back to the URRs, its downlink data is notified after a back-off (#2749).
    fn report_not_delivered(&self, upf_seid: u64, content: &ReportContent) {
        let Some(dp) = self.data_plane.read().unwrap().clone() else {
            return;
        };
        if !content.usage.is_empty() {
            dp.restore_urr_usage(&content.usage);
        }
        if let Some(flow) = content.downlink {
            dp.dl_buffers
                .report_lost(upf_seid, flow, std::time::Instant::now());
        }
    }

    /// Compare the Recovery Time Stamp the CP function of `association` reported with
    /// the stored one; a change means the peer restarted (TS 29.244 6.2.7.2).
    async fn check_peer_recovery(&self, association: &Arc<PfcpAssociation>, rts: u32) {
        if association.recovery_time_stamp != rts {
            self.end_association(association, "recovery time stamp changed")
                .await;
        }
    }

    /// Handle Heartbeat Request
    async fn handle_heartbeat_request(
        &self,
        header: &ParsedPfcpHeader,
        payload: &[u8],
        src_addr: SocketAddr,
    ) -> Result<(), String> {
        log::debug!("Handling Heartbeat Request from {src_addr}");

        // Peer restart detection from the Recovery Time Stamp (mandatory IE)
        // Only the sender's own association: a datagram from any other address says
        // nothing about whether that association's peer restarted.
        if let Some(rts) = parse_recovery_time_stamp(payload) {
            if let Some(a) = self.association_of(src_addr, None).await {
                self.check_peer_recovery(&a, rts).await;
            }
        } else {
            log::warn!("Heartbeat Request from {src_addr} missing Recovery Time Stamp");
        }

        let payload = build_heartbeat_response(self.recovery_time_stamp);
        let response = self.build_response(
            pfcp_type::HEARTBEAT_RESPONSE,
            0, // No SEID for heartbeat
            header.sequence_number,
            &payload,
            false, // No SEID in header
        );

        self.reply(&response, src_addr)
            .await
            .map_err(|e| format!("Send error: {e}"))?;

        log::debug!("Sent Heartbeat Response to {src_addr}");
        Ok(())
    }

    /// Hold the Setup `datagram` from the unlisted `src_addr` for a re-resolution of
    /// the allowlist's host names (#1112): `true` when held, `false` when it is to be
    /// refused now -- it is being judged again already, the list names no host, a
    /// resolution just ran (its answer decides), or too many are held.
    fn hold_for_resolution(
        &self,
        allowed: &PeerAllowlist,
        datagram: &[u8],
        src_addr: SocketAddr,
    ) -> bool {
        if self.rejudging.load(Ordering::SeqCst) || allowed.hosts().is_empty() {
            return false;
        }
        let mut pending = self.admission.lock().unwrap_or_else(|e| e.into_inner());
        // One held Setup per source (#1115 review n3): a retransmission is answered
        // once, and one host cannot fill the queue with Setups under new sequence
        // numbers and so push a real CP function's Setup past the cap.
        if pending.held.iter().any(|(_, from)| *from == src_addr) {
            return true;
        }
        if pending.held.len() >= ADMISSION_MAX_HELD {
            return false;
        }
        if pending.lookup.is_none() {
            if !allowed.try_begin_resolution() {
                return false;
            }
            let list = allowed.clone();
            let resolve = *self.resolver.read().unwrap_or_else(|e| e.into_inner());
            let lookup = tokio::task::spawn_blocking(move || resolve(&list));
            pending.lookup = Some((lookup, std::time::Instant::now()));
        }
        log::info!(
            "PFCP Association Setup Request from {src_addr}, not in the last resolution of \
             {:?}: held while they are re-resolved",
            allowed.hosts()
        );
        pending.held.push((datagram.to_vec(), src_addr));
        true
    }

    /// Resolve held Setups' names with `resolver` instead (a slow DNS, in a test).
    #[cfg(test)]
    fn set_resolver_for_test(&self, resolver: fn(&PeerAllowlist)) {
        *self.resolver.write().unwrap_or_else(|e| e.into_inner()) = resolver;
    }

    /// Judge again the Setups held for a resolution that has ended, or has taken
    /// longer than [`ADMISSION_LOOKUP_MAX`] (#1112). Called by the receive loop.
    async fn rejudge_held_setups(&self) {
        let held = {
            let mut pending = self.admission.lock().unwrap_or_else(|e| e.into_inner());
            let due = pending.lookup.as_ref().is_some_and(|(lookup, began)| {
                lookup.is_finished() || began.elapsed() >= ADMISSION_LOOKUP_MAX
            });
            if !due {
                return;
            }
            pending.lookup = None;
            std::mem::take(&mut pending.held)
        };
        self.rejudging.store(true, Ordering::SeqCst);
        for (datagram, src_addr) in held {
            if let Err(e) = self.handle_message(&datagram, src_addr).await {
                log::error!("PFCP held Association Setup from {src_addr}: {e}");
            }
        }
        self.rejudging.store(false, Ordering::SeqCst);
    }

    /// Handle Association Setup Request
    async fn handle_association_setup_request(
        &self,
        header: &ParsedPfcpHeader,
        payload: &[u8],
        datagram: &[u8],
        src_addr: SocketAddr,
    ) -> Result<(), String> {
        log::info!("Handling Association Setup Request from {src_addr}");

        // SECURITY (#968): an association is accepted only from a configured CP function.
        // A refused Setup changes nothing: the live association and its sessions stay.
        let allowed = self.allowed_peers();
        if !allowed.permits(src_addr.ip()) {
            // #1112: held for a fresh resolution of the allowed names, and judged again
            // when it ends, instead of refused on a resolution that predates the peer.
            if self.hold_for_resolution(&allowed, datagram, src_addr) {
                return Ok(());
            }
            // Refused. The background refresh is still kicked (rate-limited, sharing the
            // slot above) so a later attempt is judged against current DNS.
            allowed.kick_refresh();
            note_refusal(format_args!(
                "PFCP Association Setup Request from {src_addr}, which is not an allowed CP \
                 function ({allowed}): rejected (cause 64)"
            ));
            return self
                .reject_association_setup(header.sequence_number, src_addr)
                .await;
        }

        if let Some(response) = self.wrong_length_refusal(header, datagram, src_addr).await {
            let sent = self.reply(&response, src_addr).await;
            return sent.map(drop).map_err(|e| format!("Send error: {e}"));
        }

        // Node ID and Recovery Time Stamp are mandatory (TS 29.244 7.4.4.1)
        let ies = ParsedIe::parse_all(payload);
        let node_id_present = ParsedIe::find_ie(&ies, pfcp_ie::NODE_ID).is_some();
        let rts = parse_recovery_time_stamp(payload);

        if !node_id_present || rts.is_none() {
            let offending = if node_id_present {
                pfcp_ie::RECOVERY_TIME_STAMP
            } else {
                pfcp_ie::NODE_ID
            };
            log::warn!(
                "Association Setup Request from {src_addr} missing mandatory IE {offending}"
            );
            let resp_payload =
                build_failure_response(PfcpCause::MandatoryIeMissing, Some(offending));
            let response = self.build_response(
                pfcp_type::ASSOCIATION_SETUP_RESPONSE,
                0,
                header.sequence_number,
                &resp_payload,
                false,
            );
            self.reply(&response, src_addr)
                .await
                .map_err(|e| format!("Send error: {e}"))?;
            return Ok(());
        }
        // TS 29.244 §8.2.65: NTP-era seconds, kept as sent (#1033).
        let rts = rts.unwrap();
        let node_id = ParsedIe::find_ie(&ies, pfcp_ie::NODE_ID)
            .map(|ie| ie.value.clone())
            .unwrap_or_default();
        let retention = crate::n4_build::parse_session_retention_information(payload);

        // #718, TS 29.244 §6.2.6.2.2: a request from a Node ID that already has an
        // association overwrites it "regardless of the Recovery Timestamp", and the
        // existing association's sessions are deleted unless the request asks for them
        // to be retained. Keyed by Node ID, not source address: a restarted SMF pod
        // keeps its Node ID and comes back at a new IP, and keying by address left
        // every session of the previous incarnation here with no CP function able to
        // modify or release it, while the new incarnation reused its CP SEIDs.
        //
        // A request from a DIFFERENT Node ID is another CP function's (#2760, §5.8.1):
        // it gets an association of its own, and the others keep theirs, their
        // sessions included. Retention is defined only for the same Node ID.
        //
        // SECURITY (#968): only an allowlisted CP function got this far (fail closed,
        // above). It may move a LIVE association only by presenting its Node ID (the
        // same CP function at a new address, #718). Residual risk: the Node ID is
        // written by the sender, so with a broad allowlist (a pod CIDR, 0.0.0.0/0) any
        // host in range that knows the SMF's Node ID can still take the association
        // over; list the CP's own address or headless Service name where possible.
        //
        // Resolved ONCE, here: a CP whose FQDN later resolves to new addresses must
        // re-associate for them to count.
        // A CP function identified by an FQDN may send from any address it resolves to
        // (§6.2.6: the association is the Node ID's), and one with an IPv4/IPv6 Node ID
        // from that address. Only addresses the allowlist permits are taken.
        let mut addrs = association_addrs(src_addr, &node_id);
        addrs.retain(|ip| same_host(*ip, src_addr.ip()) || allowed.permits(*ip));
        if let Some(fqdn) = node_id_fqdn(&node_id) {
            for ip in resolve_node_id_fqdn(&fqdn).await {
                if allowed.permits(ip) && !addrs.contains(&ip) {
                    addrs.push(ip);
                }
            }
        }
        // One UDP endpoint is one PFCP entity: a CP function that comes back there under
        // another Node ID has replaced the previous one, which can answer no more.
        let displaced: Vec<_> = self
            .associations()
            .await
            .into_iter()
            .filter(|a| a.peer_addr == src_addr && a.node_id != node_id)
            .collect();
        for old in &displaced {
            self.end_association(old, "another Node ID associated from its address and port")
                .await;
        }
        let new = Arc::new(PfcpAssociation {
            peer_addr: src_addr,
            addrs,
            node_id: node_id.clone(),
            recovery_time_stamp: rts,
            heartbeat: Default::default(),
            path_ledger: Default::default(),
        });
        // In place before the previous one's sessions are looked at, so that a heartbeat
        // timeout of the previous one can no longer take them.
        let previous = {
            let mut associations = self.associations.write().await;
            let at = associations.iter().position(|a| a.node_id == node_id);
            let previous = match at {
                Some(i) => Some(std::mem::replace(&mut associations[i], new.clone())),
                None if associations.len() >= MAX_ASSOCIATIONS => {
                    drop(associations);
                    note_refusal(format_args!(
                        "PFCP Association Setup Request from {src_addr}: {MAX_ASSOCIATIONS} CP \
                         functions are associated already: rejected (cause 64)"
                    ));
                    return self
                        .reject_association_setup(header.sequence_number, src_addr)
                        .await;
                }
                None => {
                    associations.push(new.clone());
                    None
                }
            };
            self.publish_associations(&associations);
            previous
        };
        // #3563: no framed route takes the answer.
        if let Some(dp) = self.data_plane.read().unwrap().as_ref() {
            new.addrs.iter().for_each(|ip| dp.keep_reachable(*ip));
        }
        let mut sessions_retained = false;
        if let Some(prev) = previous {
            if let Some(entities) = &retention {
                self.retain_association_sessions(&node_id, entities, src_addr)
                    .await;
                sessions_retained = true;
                // #1513: a CP function that keeps its sessions is told the current path
                // state once this response is out (the run loop sends it): a report it
                // refused while it considered this UPF down, or one it never received,
                // is not lost. Without retention its sessions are gone, and with them
                // what it was told.
                let mut ledger = std::mem::take(&mut *prev.path_ledger.lock().unwrap());
                ledger.resends = 0;
                ledger.resend_at = Some(std::time::Instant::now());
                *new.path_ledger.lock().unwrap() = ledger;
            } else {
                let reason = "the same Node ID set up a new association without session retention";
                log::warn!(
                    "Association Setup from {src_addr} replaces the association with {} \
                     (peer RTS {} -> {rts}): {reason}",
                    prev.peer_addr,
                    prev.recovery_time_stamp
                );
                let gone = self.take_sessions_of(&node_id).await;
                self.sessions_gone(prev.peer_addr, gone, reason).await;
            }
        }

        // #1389: a new association replaces the GTP-U path QoS monitoring with
        // what this request provisions (none clears it).
        self.apply_path_qos_control(&node_id, payload, true);
        // #1389 part 2: likewise the N6 delay measurement (§5.33.8.2).
        self.apply_n6_delay_control(&node_id, payload, true);

        let resp_payload = build_association_setup_response(
            &self.local_node_id,
            self.recovery_time_stamp,
            PfcpCause::RequestAccepted,
            sessions_retained,
            self.optional_features(),
        );

        let response = self.build_response(
            pfcp_type::ASSOCIATION_SETUP_RESPONSE,
            0,
            header.sequence_number,
            &resp_payload,
            false,
        );

        self.reply(&response, src_addr)
            .await
            .map_err(|e| format!("Send error: {e}"))?;

        log::info!("PFCP Association established with {src_addr} (peer RTS={rts})");
        Ok(())
    }

    /// Answer a refused Association Setup Request with "Request rejected" (cause 64,
    /// §8.2.1) and change nothing.
    async fn reject_association_setup(&self, seq: u32, src_addr: SocketAddr) -> Result<(), String> {
        let resp_payload = build_association_setup_response(
            &self.local_node_id,
            self.recovery_time_stamp,
            PfcpCause::RequestRejected,
            false,
            self.optional_features(),
        );
        let response = self.build_response(
            pfcp_type::ASSOCIATION_SETUP_RESPONSE,
            0,
            seq,
            &resp_payload,
            false,
        );
        self.reply(&response, src_addr)
            .await
            .map_err(|e| format!("Send error: {e}"))?;
        Ok(())
    }

    /// Handle Association Release Request (TS 29.244 7.4.4.2): acknowledge,
    /// drop the sender's association, and delete the sessions belonging to it.
    async fn handle_association_release_request(
        &self,
        header: &ParsedPfcpHeader,
        payload: &[u8],
        src_addr: SocketAddr,
    ) -> Result<(), String> {
        log::info!("Handling Association Release Request from {src_addr}");

        let ies = ParsedIe::parse_all(payload);
        let named = ParsedIe::find_ie(&ies, pfcp_ie::NODE_ID).map(|ie| ie.value.as_slice());
        let association = self.association_of(src_addr, named).await;
        let cause = if association.is_some() {
            PfcpCause::RequestAccepted
        } else {
            note_refusal(format_args!(
                "PFCP Association Release Request from {src_addr} for the association of \
                 another CP function: rejected (cause 72)"
            ));
            PfcpCause::NoEstablishedPfcpAssociation
        };

        let resp_payload = build_association_release_response(&self.local_node_id, cause);
        let response = self.build_response(
            pfcp_type::ASSOCIATION_RELEASE_RESPONSE,
            0,
            header.sequence_number,
            &resp_payload,
            false,
        );
        self.reply(&response, src_addr)
            .await
            .map_err(|e| format!("Send error: {e}"))?;

        if let Some(a) = association {
            self.end_association(&a, "association released by peer")
                .await;
        }
        Ok(())
    }

    /// Send a Heartbeat Request to every associated CP function (UPF-initiated
    /// direction, TS 29.244 7.4.2). Returns to how many one was sent.
    pub async fn send_heartbeat_requests(&self) -> usize {
        let mut sent = 0;
        for association in self.associations().await {
            sent += usize::from(self.send_heartbeat_request(&association).await);
        }
        sent
    }

    async fn send_heartbeat_request(&self, association: &PfcpAssociation) -> bool {
        let peer = association.peer_addr;
        let seq = self.alloc_seq();
        // Issue #20 (compute-aware-upf): piggy-back the session-occupancy
        // load metric on the periodic heartbeat as a Load Control
        // Information IE. The LCI sequence number reuses this request's
        // monotonic PFCP sequence number so the SMF can discard stale
        // updates. Off by default: the wire bytes are unchanged unless the
        // feature is enabled.
        #[cfg(feature = "compute-aware-upf")]
        let payload = {
            let occupancy = crate::context::upf_self().get_load();
            // nextgsim#476: with the d443f demo on, its metric and its dedicated
            // LCI sequence number; off, the above, unchanged.
            #[cfg(feature = "demo-d443f-compute-upf")]
            let (load_seq, load_metric) =
                crate::demo_d443f::heartbeat_lci(occupancy).unwrap_or((seq, occupancy));
            #[cfg(not(feature = "demo-d443f-compute-upf"))]
            let (load_seq, load_metric) = (seq, occupancy);
            crate::n4_build::build_heartbeat_request_with_load(
                self.recovery_time_stamp,
                load_seq,
                load_metric,
            )
        };
        #[cfg(not(feature = "compute-aware-upf"))]
        let payload = crate::n4_build::build_heartbeat_request(self.recovery_time_stamp);
        let message = self.build_response(pfcp_type::HEARTBEAT_REQUEST, 0, seq, &payload, false);
        match self.send_request(&message, peer).await {
            Ok(_) => {
                // Track it: an untracked heartbeat can never reveal silence.
                let mut hb = association.heartbeat.lock().unwrap();
                hb.outstanding.insert(seq);
                log::debug!("Sent Heartbeat Request to {peer} (seq={seq})");
                true
            }
            Err(e) => {
                log::warn!("Failed to send Heartbeat Request to {peer}: {e}");
                false
            }
        }
    }

    /// Clear the outstanding heartbeat `seq` that `src` answers and reset its miss
    /// counter. Returns the association it belongs to.
    ///
    /// Any heartbeat response of a CP function resets its counter, not just the matching
    /// one: a response proves the peer is alive regardless of which round it answers,
    /// and an out-of-order or duplicated response must not leave a peer marked
    /// as missing. It says nothing about another CP function (#2760).
    async fn note_heartbeat_response(
        &self,
        seq: u32,
        src: SocketAddr,
    ) -> Option<Arc<PfcpAssociation>> {
        let associations = self.associations.read().await;
        let asked = |a: &&Arc<PfcpAssociation>| {
            a.owns(src.ip()) && a.heartbeat.lock().unwrap().outstanding.contains(&seq)
        };
        let association = associations
            .iter()
            .find(asked)
            .or_else(|| sender_association(&associations, src, None))?;
        let mut hb = association.heartbeat.lock().unwrap();
        hb.outstanding.remove(&seq);
        if hb.consecutive_misses > 0 {
            log::debug!(
                "Heartbeat response received; clearing {} missed round(s)",
                hb.consecutive_misses
            );
        }
        hb.consecutive_misses = 0;
        Some(association.clone())
    }

    /// Close one heartbeat round of every CP function: if it answered nothing, count a
    /// miss and declare it down once [`HEARTBEAT_MAX_MISSES`] rounds have gone
    /// unanswered (TS 23.007 §19A).
    ///
    /// Returns the highest number of consecutive misses after this round, so the caller
    /// and tests can observe the progression rather than only its end state.
    pub async fn close_heartbeat_round(&self) -> u32 {
        let mut highest = 0;
        for association in self.associations().await {
            let misses = {
                let mut hb = association.heartbeat.lock().unwrap();
                if hb.outstanding.is_empty() {
                    // Everything sent has been answered.
                    hb.consecutive_misses = 0;
                } else {
                    hb.consecutive_misses += 1;
                    // Drop the stale sequence numbers: the next round issues its own,
                    // and keeping them would grow the set without bound.
                    hb.outstanding.clear();
                }
                hb.consecutive_misses
            };
            highest = highest.max(misses);
            if misses >= HEARTBEAT_MAX_MISSES {
                log::error!(
                    "PFCP peer {} missed {misses} consecutive heartbeat rounds; declaring it \
                     down (TS 23.007 Section 19A)",
                    association.peer_addr
                );
                self.end_association(&association, "heartbeat timeout")
                    .await;
            }
        }
        highest
    }

    /// Handle Session Establishment Request
    async fn handle_session_establishment_request(
        &self,
        header: &ParsedPfcpHeader,
        payload: &[u8],
        src_addr: SocketAddr,
    ) -> Result<(), String> {
        log::info!("Handling Session Establishment Request from {src_addr}");

        let ies = ParsedIe::parse_all(payload);

        // TS 29.244 6.2.6.2: session messages require an established
        // PFCP association with the peer. #2760: the sender's own, never that of
        // another CP function whose Node ID the request names.
        let named = ParsedIe::find_ie(&ies, pfcp_ie::NODE_ID).map(|ie| ie.value.as_slice());
        let Some(association) = self.association_of(src_addr, named).await else {
            log::warn!("Session Establishment from {src_addr} without PFCP association");
            let resp_payload =
                build_failure_response(PfcpCause::NoEstablishedPfcpAssociation, None);
            let response =
                self.establishment_refusal(header.seid, header.sequence_number, &resp_payload);
            self.reply(&response, src_addr)
                .await
                .map_err(|e| format!("Send error: {e}"))?;
            return Ok(());
        };

        // Mandatory IEs per TS 29.244 Table 7.5.2.1-1: Node ID, CP F-SEID,
        // Create PDR, Create FAR
        let missing_ie = if ParsedIe::find_ie(&ies, pfcp_ie::NODE_ID).is_none() {
            Some(pfcp_ie::NODE_ID)
        } else if ParsedIe::find_ie(&ies, pfcp_ie::F_SEID).is_none() {
            Some(pfcp_ie::F_SEID)
        } else if ParsedIe::find_ie(&ies, pfcp_ie::CREATE_PDR).is_none() {
            Some(pfcp_ie::CREATE_PDR)
        } else if ParsedIe::find_ie(&ies, pfcp_ie::CREATE_FAR).is_none() {
            Some(pfcp_ie::CREATE_FAR)
        } else {
            None
        };
        if let Some(offending) = missing_ie {
            log::warn!(
                "Session Establishment from {src_addr} missing mandatory IE {offending} — rejecting"
            );
            let resp_payload =
                build_failure_response(PfcpCause::MandatoryIeMissing, Some(offending));
            let response =
                self.establishment_refusal(header.seid, header.sequence_number, &resp_payload);
            self.reply(&response, src_addr)
                .await
                .map_err(|e| format!("Send error: {e}"))?;
            return Ok(());
        }

        // #2424: the sending CP function, part of the session's identity.
        let cp_node_id = ParsedIe::find_ie(&ies, pfcp_ie::NODE_ID)
            .map(|ie| ie.value.clone())
            .unwrap_or_default();
        // Parse CP F-SEID (SMF's SEID) — presence checked above
        let f_seid_ie = ParsedIe::find_ie(&ies, pfcp_ie::F_SEID).unwrap();
        let (smf_seid, cp_f_seid_ipv4, cp_f_seid_ipv6) = match ParsedFSeid::parse(&f_seid_ie.value)
        {
            Ok(f_seid) => {
                log::debug!("SMF F-SEID: {:#x}", f_seid.seid);
                (f_seid.seid, f_seid.ipv4, f_seid.ipv6)
            }
            Err(e) => {
                log::warn!("Malformed CP F-SEID from {src_addr}: {e}");
                let resp_payload =
                    build_failure_response(PfcpCause::MandatoryIeIncorrect, Some(pfcp_ie::F_SEID));
                let response =
                    self.establishment_refusal(header.seid, header.sequence_number, &resp_payload);
                self.reply(&response, src_addr)
                    .await
                    .map_err(|e| format!("Send error: {e}"))?;
                return Ok(());
            }
        };

        // #1478: the Create QERs are parsed before anything is allocated. A malformed
        // one (an MBR or GBR shorter than its two 5-octet fields, TS 29.244 §8.2.8,
        // §8.2.9) rejects the establishment with "Mandatory IE incorrect" (§7.6.8). It
        // used to be dropped with a warning, so the session ran without that QER's
        // gates and rate caps.
        let mut parsed_qers = Vec::new();
        for qer_ie in ParsedIe::find_all_ies(&ies, pfcp_ie::CREATE_QER) {
            match parse_create_qer(&qer_ie.value) {
                Ok(qer) => {
                    log::debug!(
                        "QER {}: ul_gate={}, dl_gate={}, ul_mbr={} kbps, dl_mbr={} kbps, qfi={:?}",
                        qer.qer_id,
                        qer.ul_gate,
                        qer.dl_gate,
                        qer.ul_mbr,
                        qer.dl_mbr,
                        qer.qfi
                    );
                    parsed_qers.push(qer);
                }
                Err(e) => {
                    log::warn!(
                        "Session Establishment from {src_addr}: malformed Create QER ({e}) — \
                         rejecting"
                    );
                    // #1598: a Create QER without its QER ID is "Conditional IE
                    // missing" with the QER ID's type (Create QER is C at
                    // establishment, Table 7.5.2.1-1, §7.2.2.4.1, §7.6.6); any other
                    // refusal stays "Mandatory IE incorrect" with the Create QER.
                    let resp_payload = match missing_rule_id(pfcp_ie::CREATE_QER, &qer_ie.value) {
                        Some(id) => {
                            build_failure_response(PfcpCause::ConditionalIeMissing, Some(id))
                        }
                        None => build_failure_response(
                            PfcpCause::MandatoryIeIncorrect,
                            Some(pfcp_ie::CREATE_QER),
                        ),
                    };
                    let response =
                        self.establishment_refusal(smf_seid, header.sequence_number, &resp_payload);
                    self.reply(&response, src_addr)
                        .await
                        .map_err(|e| format!("Send error: {e}"))?;
                    return Ok(());
                }
            }
        }

        // #1532: the Create PDRs, FARs and URRs too, before anything is allocated. A
        // Create PDR, FAR or URR its parser refuses (a malformed F-TEID, UE IP
        // Address or Outer Header Creation inside it) is a mandatory or verifiable
        // conditional IE with a semantically invalid value, so the request is
        // discarded and answered "Mandatory IE incorrect" with the offending grouped
        // IE (TS 29.244 §7.6.8), as Session Modification already does
        // (`parse_rule_list`). #1598: one with no PDR/FAR/URR ID is instead a missing
        // IE, cause 66 for the Mandatory Create PDR and FAR and 67 for the
        // Conditional Create URR (`RuleIdPresence`). These used to be logged and
        // skipped, so the session ran without that rule: a PDR that never matched,
        // a missing FAR, a URR that never reported.
        let mut malformed: Option<N4Failure> = None;
        let mut create_pdrs = parse_rule_list(
            &ies,
            pfcp_ie::CREATE_PDR,
            RuleIdPresence::Mandatory,
            parse_create_pdr,
            &mut malformed,
        );
        let create_fars = parse_rule_list(
            &ies,
            pfcp_ie::CREATE_FAR,
            RuleIdPresence::Mandatory,
            parse_create_far,
            &mut malformed,
        );
        let create_urrs = parse_rule_list(
            &ies,
            pfcp_ie::CREATE_URR,
            RuleIdPresence::Conditional,
            parse_create_urr,
            &mut malformed,
        );
        let parsed_bars = parse_rule_list(
            &ies,
            pfcp_ie::CREATE_BAR,
            RuleIdPresence::Conditional,
            parse_create_bar,
            &mut malformed,
        );
        // #1389 part 3: Create SRR (Table 7.5.2.9-1), acted on only with QFQM.
        let parsed_srrs = if self.qfqm() {
            parse_rule_list(
                &ies,
                pfcp_ie::CREATE_SRR,
                RuleIdPresence::Conditional,
                crate::n4_build::parse_srr,
                &mut malformed,
            )
        } else {
            Vec::new()
        };
        if let Some(failure) = malformed {
            log::warn!("Session Establishment from {src_addr}: {failure:?} — rejecting");
            let resp_payload = failure.response_body();
            let response =
                self.establishment_refusal(smf_seid, header.sequence_number, &resp_payload);
            self.reply(&response, src_addr)
                .await
                .map_err(|e| format!("Send error: {e}"))?;
            return Ok(());
        }

        // #2756: a rule with an IE this UP function does not apply refuses the
        // establishment, naming the rule (TS 29.244 §6.3.2.3).
        if let Some((rule, ie)) = crate::unapplied_ie::refused_rule(&ies, self.has_ethernet()) {
            log::warn!(
                "Session Establishment from {src_addr}: {rule:?} carries {ie}, which this UP \
                 function does not apply; refused"
            );
            let resp_payload = crate::n4_build::build_rule_failure_response(rule);
            let response =
                self.establishment_refusal(smf_seid, header.sequence_number, &resp_payload);
            self.reply(&response, src_addr)
                .await
                .map_err(|e| format!("Send error: {e}"))?;
            return Ok(());
        }

        // #3509: an Ethernet PDU session needs a TAP device for its network instance.
        let ethernet = crate::ethernet::network_of(&create_pdrs, &create_fars);
        if let Some(network) = ethernet.as_deref().filter(|n| !self.has_ethernet_on(n)) {
            log::warn!(
                "Session Establishment from {src_addr}: an Ethernet PDU session for network \
                 instance {network:?}, which has no TAP device (--ethernet-tap); refused"
            );
            let resp_payload = build_failure_response(PfcpCause::ServiceNotSupported, None);
            let response =
                self.establishment_refusal(smf_seid, header.sequence_number, &resp_payload);
            self.reply(&response, src_addr)
                .await
                .map_err(|e| format!("Send error: {e}"))?;
            return Ok(());
        }
        let mut ethernet_filters = crate::ethernet::NamedFilters::default();
        let named = ethernet_filters
            .apply(&[], create_pdrs.iter_mut().map(|p| (p.pdr_id, &mut p.pdi)))
            .err()
            .map(|(id, why)| (crate::n4_build::FailedRule::Pdr(id), why.to_string()));
        let pdrs = create_pdrs.iter();
        let pdrs = pdrs.map(|p| (p.pdr_id, Some(&p.pdi), p.outer_header_removal));
        let refused = named
            .or_else(|| crate::ethernet::refused_pdr(ethernet.as_deref(), pdrs))
            .or_else(|| {
                let fars = create_fars.iter().map(Into::into);
                crate::ethernet::refused_far(ethernet.as_deref(), fars)
            });
        if let Some((rule, why)) = refused {
            log::warn!("Session Establishment from {src_addr}: {rule:?} has {why}; refused");
            let resp_payload = crate::n4_build::build_rule_failure_response(rule);
            let response =
                self.establishment_refusal(smf_seid, header.sequence_number, &resp_payload);
            self.reply(&response, src_addr)
                .await
                .map_err(|e| format!("Send error: {e}"))?;
            return Ok(());
        }

        // #2394: a Create PDR whose SDF filter this UP function cannot apply refuses
        // the establishment with "Rule creation/modification Failure" and its PDR
        // ID, before anything is allocated: "discard all the received rules and not
        // create any PFCP session context" (TS 29.244 §6.3.2.3). It used to be
        // installed with the filter left out, matching every packet on its
        // interface.
        //
        // TS 29.244 §5.2.1A.3: a PDR naming a bidirectional SDF filter by its ID
        // alone is given the Flow Description another PDR of the request defines
        // with that ID; an ID none defines is refused likewise.
        let mut bid_sdf_filters = crate::session_apply::BidSdfFilters::default();
        let bid_refusal = bid_sdf_filters
            .apply(&[], create_pdrs.iter_mut().map(|p| (p.pdr_id, &mut p.pdi)))
            .err();
        if let Some(rule) = bid_refusal
            .map(|(pdr_id, why)| {
                log::warn!(
                    "PDR {pdr_id} from {src_addr}: {why} (TS 29.244 §5.2.1A.3); the \
                     request is refused"
                );
                crate::n4_build::FailedRule::Pdr(pdr_id)
            })
            .or_else(|| {
                first_unappliable_pdr(
                    create_pdrs.iter().map(|p| (p.pdr_id, Some(&p.pdi))),
                    src_addr,
                )
            })
            .or_else(|| first_unappliable_urr(&create_urrs, src_addr))
        {
            let resp_payload = crate::n4_build::build_rule_failure_response(rule);
            let response =
                self.establishment_refusal(smf_seid, header.sequence_number, &resp_payload);
            self.reply(&response, src_addr)
                .await
                .map_err(|e| format!("Send error: {e}"))?;
            return Ok(());
        }

        // #3563: and so does one with a framed route that cannot be applied, naming its IE.
        let pdis = create_pdrs.iter().map(|p| (p.pdr_id, &p.pdi));
        let framed_routes = crate::framed_routes::after(&Default::default(), &[], pdis.clone());
        if let Some(near) = self.surroundings(pdis.clone(), src_addr).await {
            let ue = ue_addresses(pdis.clone().map(|(_, pdi)| pdi));
            if let Some(refusal) = near.first_refusal(pdis, &ue, ethernet.is_some()) {
                return self
                    .refuse_framed_route(smf_seid, header.sequence_number, &refusal, src_addr)
                    .await;
            }
        }

        // #2668: and so does a rule for an interface this UP function does not have, or for
        // the SMF without a tunnel.
        let pdis = create_pdrs.iter().map(|p| (p.pdr_id, &p.pdi));
        if let Some((rule, why)) = crate::cp_tunnel::refused(pdis, &create_fars, &[], |_| None) {
            log::warn!("Session Establishment from {src_addr}: {rule:?} has {why}; refused");
            let resp_payload = crate::n4_build::build_rule_failure_response(rule);
            let response =
                self.establishment_refusal(smf_seid, header.sequence_number, &resp_payload);
            self.reply(&response, src_addr)
                .await
                .map_err(|e| format!("Send error: {e}"))?;
            return Ok(());
        }

        // #2759: and so does a Create PDR that no packet could be found for.
        if let Some(pdr_id) = undetectable_pdr(&create_pdrs, ethernet.is_some()) {
            log::warn!(
                "Session Establishment from {src_addr}: PDR {pdr_id} names no local F-TEID and \
                 the session no UE IP address, so no packet can match it; refused"
            );
            let resp_payload = crate::n4_build::build_rule_failure_response(
                crate::n4_build::FailedRule::Pdr(pdr_id),
            );
            let response =
                self.establishment_refusal(smf_seid, header.sequence_number, &resp_payload);
            self.reply(&response, src_addr)
                .await
                .map_err(|e| format!("Send error: {e}"))?;
            return Ok(());
        }

        // #2395: and so does a Create PDR naming a FAR, QER or URR that no Create
        // FAR, QER or URR of the request defines: the rule could not be applied as
        // the CP function asked (TS 29.244 §6.3.2.3). Such a PDR used to run without
        // it, for a QER unpoliced (`check_qer_gates` skips a QER it does not hold).
        {
            let far_ids: std::collections::HashSet<u32> =
                create_fars.iter().map(|f| f.far_id).collect();
            let qer_ids: std::collections::HashSet<u32> =
                parsed_qers.iter().map(|q| q.qer_id).collect();
            let urr_ids: std::collections::HashSet<u32> =
                create_urrs.iter().map(|u| u.urr_id).collect();
            let dangling = create_pdrs.iter().find(|p| {
                dangling_reference(
                    (p.pdr_id, p.far_id, Some(&p.qer_ids), Some(&p.urr_ids)),
                    |id| far_ids.contains(&id),
                    |id| qer_ids.contains(&id),
                    |id| urr_ids.contains(&id),
                    src_addr,
                )
            });
            if let Some(p) = dangling {
                let resp_payload = crate::n4_build::build_rule_failure_response(
                    crate::n4_build::FailedRule::Pdr(p.pdr_id),
                );
                let response =
                    self.establishment_refusal(smf_seid, header.sequence_number, &resp_payload);
                self.reply(&response, src_addr)
                    .await
                    .map_err(|e| format!("Send error: {e}"))?;
                return Ok(());
            }
        }

        // Allocate UPF SEID
        let upf_seid = self.alloc_seid();
        log::debug!("Allocated UPF SEID: {upf_seid:#x}");

        // Parse Create PDRs
        let mut ue_ipv4: Option<Ipv4Addr> = None;
        let mut ue_ipv6: Option<crate::data_plane::UeIpv6Prefix> = None;
        // #2424: the PDR each UE address came from, the Failed Rule ID of a refusal.
        let mut ue_ipv4_pdr: u16 = 0;
        let mut ue_ipv6_pdr: u16 = 0;
        let mut ul_teid: u32 = 0;
        let mut created_pdrs = Vec::new();
        let mut parsed_pdrs = Vec::new();
        // #1682: the TEID each PDR detects on, for `SessionRuleIds::pdr_teids`.
        let mut pdr_teids: HashMap<u16, u32> = HashMap::new();
        // #1815: the TEIDs this request holds in the pool, chosen or (#1834) named
        // by the CP function and reserved; given back if it is refused.
        let mut chosen_teids: Vec<u32> = Vec::new();
        // #2234 (R47 M1): PDRs of the establishment with the same CHOOSE ID share
        // the F-TEID the UP function chooses (TS 29.244 §5.5.3), as in a
        // modification (#1682).
        let mut by_choose_id: HashMap<u8, u32> = HashMap::new();

        for mut pdr in create_pdrs {
            // #1450: Transport Delay Reporting is acted on only with GPQM (§5.24.5).
            if !self.gpqm() {
                pdr.transport_delay_reporting = None;
            }
            log::debug!(
                "PDR {}: src_if={}, precedence={}, far_id={:?}, qer_ids={:?}, urr_ids={:?}",
                pdr.pdr_id,
                pdr.pdi.source_interface,
                pdr.precedence,
                pdr.far_id,
                pdr.qer_ids,
                pdr.urr_ids,
            );

            // Check if this PDR needs a local F-TEID (uplink PDR).
            //
            // The SMF asks the UPF to allocate the N3 uplink F-TEID in
            // one of two ways (TS 29.244 8.2.3 / 7.5.3.2):
            //   * CH (CHOOSE) flag set — the canonical "UP function
            //     shall assign the F-TEID" request, with TEID/address
            //     omitted on the wire; or
            //   * a PDI F-TEID with TEID == 0 (no concrete tunnel to
            //     bind to). Our SMF signals allocation this way.
            // In either case the UPF allocates a fresh non-zero TEID +
            // its N3 GTP-U address and returns it in the Created PDR so
            // uplink GTP-U traffic matches.
            let access = pdr.pdi.source_interface == crate::data_plane::SRC_INTF_ACCESS;
            let local_f_teid = if let Some(ref fteid) = pdr.pdi.local_f_teid {
                if fteid.ch || fteid.teid == 0 {
                    // #1815: one TEID per PDR, unless PDRs share a CHOOSE ID
                    // (#2234: then they share the TEID, §5.5.3).
                    let choose_id = fteid.choose_id.filter(|_| fteid.chid);
                    let chosen = self.local_f_teid_addrs(fteid).and_then(|addrs| {
                        let teid =
                            self.choose_teid(choose_id, &mut by_choose_id, &mut chosen_teids)?;
                        Some((addrs, teid))
                    });
                    let Some(((ipv4, ipv6), teid)) = chosen else {
                        // #985 review: an IPv6-only F-TEID this UPF cannot
                        // assign refuses the establishment (§7.5.3.1), and so
                        // does an exhausted TEID pool (#1815).
                        // #1154: the Failed Rule ID, not an Offending IE.
                        // #1815: the TEIDs earlier PDRs took go back.
                        self.release_teids(chosen_teids.drain(..));
                        let resp_payload = crate::n4_build::build_rule_failure_response(
                            crate::n4_build::FailedRule::Pdr(pdr.pdr_id),
                        );
                        let response = self.establishment_refusal(
                            smf_seid,
                            header.sequence_number,
                            &resp_payload,
                        );
                        self.reply(&response, src_addr)
                            .await
                            .map_err(|e| format!("Send error: {e}"))?;
                        return Ok(());
                    };
                    if access {
                        ul_teid = teid;
                    }
                    pdr_teids.insert(pdr.pdr_id, teid);
                    log::debug!(
                        "Allocated F-TEID for PDR {}: teid={teid:#x} (ch={})",
                        pdr.pdr_id,
                        fteid.ch
                    );
                    Some(FTeid {
                        teid,
                        ipv4,
                        ipv6,
                        choose: false,
                        choose_id: None,
                    })
                } else {
                    // #1834: a TEID the SMF named itself is held in the pool like a
                    // chosen one, so no later CHOOSE hands it to another session. One
                    // another session (or request) already holds would route that
                    // session's uplink here: refused as a rule failure (§7.5.3.1),
                    // and the TEIDs earlier PDRs took go back. PDRs of this one
                    // establishment may share it.
                    let teid = fteid.teid;
                    if !chosen_teids.contains(&teid) {
                        if !self.teids.reserve(teid) {
                            log::warn!(
                                "PDR {}: F-TEID {teid:#x} named by the CP function is \
                                 another session's; the establishment is refused",
                                pdr.pdr_id
                            );
                            self.release_teids(chosen_teids.drain(..));
                            let resp_payload = crate::n4_build::build_rule_failure_response(
                                crate::n4_build::FailedRule::Pdr(pdr.pdr_id),
                            );
                            let response = self.establishment_refusal(
                                smf_seid,
                                header.sequence_number,
                                &resp_payload,
                            );
                            self.reply(&response, src_addr)
                                .await
                                .map_err(|e| format!("Send error: {e}"))?;
                            return Ok(());
                        }
                        chosen_teids.push(teid);
                    }
                    if access {
                        ul_teid = teid;
                    }
                    pdr_teids.insert(pdr.pdr_id, teid);
                    None
                }
            } else {
                None
            };
            // #1450: an I-UPF's downlink PDR (Source Interface Core) detects on the
            // F-TEID of its N9 tunnel from the PSA. It is not the session's uplink
            // TEID; the data plane routes it to the PDR, so the TEID is written into
            // the parsed PDI, as a modification does (#583).
            //
            // #2234 (R47 M1): so is every Access PDR's. Only the last one becomes the
            // session's `ul_teid`; the others are routed to the session by the
            // TEID the PDI now names, not by the UE-address fallback that is gone.
            {
                if let (Some(&teid), Some(f)) =
                    (pdr_teids.get(&pdr.pdr_id), pdr.pdi.local_f_teid.as_mut())
                {
                    f.teid = teid;
                    f.ch = false;
                }
            }

            // Extract UE IP address
            if let Some(ref ue_ip) = pdr.pdi.ue_ip_address {
                if let Some(addr) = ue_ip.ipv4 {
                    ue_ipv4 = Some(addr);
                    ue_ipv4_pdr = pdr.pdr_id;
                    log::debug!("UE IPv4: {addr}");
                }
            }
            if let Some(p) = pdi_ue_ipv6(&pdr.pdi) {
                ue_ipv6 = Some(p);
                ue_ipv6_pdr = pdr.pdr_id;
                log::debug!("UE IPv6 prefix: {}/{}", p.prefix, p.len);
            }

            created_pdrs.push(CreatedPdr {
                pdr_id: pdr.pdr_id,
                local_f_teid,
                ue_ip_address: None,
            });
            parsed_pdrs.push(pdr);
        }

        // Parse Create FARs
        let mut dl_teid: u32 = 0;
        let mut gnb_addr: Option<Ipv4Addr> = None;
        let mut parsed_fars = Vec::new();

        for far in create_fars {
            log::debug!("FAR {}: apply_action={:#x}", far.far_id, far.apply_action);

            // #1450: a FAR toward the Core with an Outer Header Creation is an
            // I-UPF's N9 tunnel to the PSA, not the session's downlink tunnel. #2668: nor is
            // the SMF's.
            if let Some(fp) = far
                .forwarding_parameters
                .as_ref()
                .filter(|fp| fp.destination_interface == crate::data_plane::SRC_INTF_ACCESS)
            {
                if let Some(ref ohc) = fp.outer_header_creation {
                    dl_teid = ohc.teid;
                    gnb_addr = ohc.ipv4;
                    log::debug!("Downlink: TEID={dl_teid:#x}, gNB={gnb_addr:?}");
                }
            }
            parsed_fars.push(far);
        }

        // #619 (#1170 review): the session's downlink tunnel is the one its catch-all
        // downlink takes -- the FAR of the Core-source PDR with no SDF filter (the
        // default bearer's / flow's). A dedicated bearer's Core PDR carries its TFT's
        // filters and a FAR toward its own tunnel; taking the last OHC on the wire
        // made that FAR the session's whenever it came after the default one. With no
        // such PDR the last OHC stands, as before.
        if let Some((teid, addr)) = parsed_pdrs
            .iter()
            .filter(|p| p.pdi.source_interface == 1 && p.pdi.sdf_filters.is_empty())
            .filter_map(|p| p.far_id)
            .find_map(|id| {
                parsed_fars
                    .iter()
                    .find(|f| f.far_id == id && may_be_downlink(far_interface(f)))
                    .and_then(|f| f.forwarding_parameters.as_ref())
                    .and_then(|fp| fp.outer_header_creation.as_ref())
                    .map(|ohc| (ohc.teid, ohc.ipv4))
            })
        {
            dl_teid = teid;
            gnb_addr = addr;
        }

        // Parse Create URRs
        let mut parsed_urrs = Vec::new();
        for urr in create_urrs {
            log::debug!(
                "URR {}: vol_thresh={:?}, time_thresh={:?}",
                urr.urr_id,
                urr.volume_threshold_total,
                urr.time_threshold_secs
            );
            parsed_urrs.push(urr);
        }

        // Build response
        let f_seid = FSeid {
            seid: upf_seid,
            ipv4: match &self.local_node_id {
                NodeId::Ipv4(addr) => Some(*addr),
                _ => None,
            },
            // §8.2.37: at least one of the two (#2765).
            ipv6: match &self.local_node_id {
                NodeId::Ipv6(addr) => Some(*addr),
                _ => None,
            },
        };

        let resp_payload = build_session_establishment_response(
            pfcp_type::SESSION_ESTABLISHMENT_RESPONSE,
            upf_seid,
            &self.local_node_id,
            &f_seid,
            &created_pdrs,
        );

        let response = self.build_response(
            pfcp_type::SESSION_ESTABLISHMENT_RESPONSE,
            smf_seid,
            header.sequence_number,
            &resp_payload,
            true,
        );

        // Store session info, including which rule ids the session now holds so a
        // later modification's Update/Remove can be validated against them (#306).
        let session_info = PfcpSessionInfo {
            upf_seid,
            smf_seid,
            smf_addr: src_addr,
            cp_f_seid_ipv4,
            cp_f_seid_ipv6,
            cp_node_id,
            owner: association.node_id.clone(),
            ue_ipv4,
            ue_ipv6,
            ul_teid,
            dl_teid,
            gnb_addr,
            rules: SessionRuleIds {
                pdr_ids: parsed_pdrs.iter().map(|p| p.pdr_id).collect(),
                far_ids: parsed_fars.iter().map(|f| f.far_id).collect(),
                qer_ids: parsed_qers.iter().map(|q| q.qer_id).collect(),
                urr_ids: parsed_urrs.iter().map(|u| u.urr_id).collect(),
                own_tunnel_far_ids: own_tunnel_fars_established(
                    &parsed_pdrs,
                    &parsed_fars,
                    (dl_teid, gnb_addr),
                ),
                far_interfaces: parsed_fars
                    .iter()
                    .filter_map(|f| Some((f.far_id, far_interface(f)?)))
                    .collect(),
                srr_ids: parsed_srrs.iter().map(|r| r.srr_id).collect(),
                pdr_teids,
                held_teids: chosen_teids.into_iter().collect(),
                bid_sdf_filters,
                ethernet,
                ethernet_filters,
                framed_routes,
            },
            // #321: no bridge until the SMF configures one. An establishment
            // deliberately does not create an empty one — `Some(empty bridge)` and
            // `None` would then both mean "not configured", and the transition
            // #284's criterion 4 asks about would no longer be observable.
            tsn_bridge: None,
            established_at: std::time::Instant::now(),
        };

        // #2424: the session this one replaces (its CP F-SEID), or a UE address a
        // live session holds. Checked and committed under one write lock, so two
        // establishments cannot both take an address or an F-SEID.
        // #2760: and only in an association that is still there, so that none is left
        // behind by a heartbeat timeout that took the others.
        let replaced = {
            let associations = self.associations.read().await;
            let mut sessions = self.sessions.write().await;
            if !associations.iter().any(|a| Arc::ptr_eq(a, &association)) {
                drop(sessions);
                log::warn!("The PFCP association with {src_addr} ended during its establishment");
                self.release_teids(session_info.rules.held_teids.iter().copied());
                let resp_payload =
                    build_failure_response(PfcpCause::NoEstablishedPfcpAssociation, None);
                let response =
                    self.establishment_refusal(smf_seid, header.sequence_number, &resp_payload);
                self.reply(&response, src_addr)
                    .await
                    .map_err(|e| format!("Send error: {e}"))?;
                return Ok(());
            }
            let conflicts = establishment_conflicts(&sessions, &session_info);
            // #3563: a framed route that a session which stays has.
            if let Ok(stale) = &conflicts {
                let others = sessions.values().filter(|s| !stale.contains(&s.upf_seid));
                let others = others.map(|s| &s.rules.framed_routes);
                let wanted = &session_info.rules.framed_routes;
                if let Some(refusal) = crate::framed_routes::conflict(wanted, others) {
                    drop(sessions);
                    self.release_teids(session_info.rules.held_teids.iter().copied());
                    return self
                        .refuse_framed_route(smf_seid, header.sequence_number, &refusal, src_addr)
                        .await;
                }
            }
            match conflicts {
                Err((holder, ipv4)) => {
                    drop(sessions);
                    let pdr_id = if ipv4 { ue_ipv4_pdr } else { ue_ipv6_pdr };
                    log::warn!(
                        "PDR {pdr_id} from {src_addr}: its UE {} is held by session \
                         {holder:#x} of another CP F-SEID; the establishment is refused \
                         (TS 29.244 §6.3.2.3)",
                        if ipv4 { "IPv4 address" } else { "IPv6 prefix" }
                    );
                    self.release_teids(session_info.rules.held_teids.iter().copied());
                    let resp_payload = crate::n4_build::build_rule_failure_response(
                        crate::n4_build::FailedRule::Pdr(pdr_id),
                    );
                    let response =
                        self.establishment_refusal(smf_seid, header.sequence_number, &resp_payload);
                    self.reply(&response, src_addr)
                        .await
                        .map_err(|e| format!("Send error: {e}"))?;
                    return Ok(());
                }
                Ok(stale) => {
                    let mut replaced = Vec::new();
                    for seid in stale {
                        if let Some(old) = sessions.remove(&seid) {
                            self.release_teids(old.rules.held_teids.iter().copied());
                            replaced.push((seid, old.ue_ipv4));
                        }
                    }
                    sessions.insert(upf_seid, session_info.clone());
                    self.publish_session_count(&sessions);
                    replaced
                }
            }
        };
        // The data plane drops each replaced session before it installs this one,
        // so the address routes here once the response is sent.
        for (old_seid, old_ue_ipv4) in replaced {
            log::warn!(
                "Session {old_seid:#x} replaced by {upf_seid:#x}: established again with \
                 its CP F-SEID (SEID {smf_seid:#x}), which the CP function releases with \
                 a session (TS 29.244 §5.6.2)"
            );
            let _ = self
                .send_session_event(PfcpSessionEvent::SessionDeleted {
                    upf_seid: old_seid,
                    ue_ipv4: old_ue_ipv4,
                })
                .await;
        }
        self.apply_srrs(upf_seid, &[], &parsed_srrs, &[]);

        // Notify data plane with full rule set
        let event = PfcpSessionEvent::SessionEstablished {
            upf_seid,
            smf_seid,
            ue_ipv4,
            ue_ipv6,
            ul_teid,
            dl_teid,
            gnb_addr,
            pdrs: parsed_pdrs,
            fars: parsed_fars,
            qers: parsed_qers,
            urrs: parsed_urrs,
            bars: parsed_bars,
        };

        // #2287: answered once the session is in effect in the data plane
        // (TS 29.244 §6.3.2.3: "stored and applied"), not on receipt. #1815 answered first and stored
        // after, releasing the TEIDs when the answer could not be sent; now the
        // session is stored and applied before. A response that cannot be sent is
        // in the duplicate cache (`reply` records it first, #1851), so the CP
        // function's retransmission is answered with it and both ends hold the
        // same session, as when the datagram is lost on the way.
        self.answer_once_applied(
            Some(event),
            Answer {
                response,
                to: src_addr,
                what: "Session Establishment Response",
                upf_seid,
                stop_reports: Vec::new(),
                reports_follow: true,
                final_usage: None,
            },
        )
        .await;

        log::info!(
            "Session established: UPF_SEID={upf_seid:#x}, SMF_SEID={smf_seid:#x}, UE_IP={ue_ipv4:?}, UL_TEID={ul_teid:#x}, DL_TEID={dl_teid:#x}"
        );

        Ok(())
    }

    /// Handle Session Modification Request
    async fn handle_session_modification_request(
        &self,
        header: &ParsedPfcpHeader,
        payload: &[u8],
        src_addr: SocketAddr,
    ) -> Result<(), String> {
        let upf_seid = header.seid;
        log::info!("Handling Session Modification Request for SEID {upf_seid:#x}");

        let ies = ParsedIe::parse_all(payload);

        // Every rule operation TS 29.244 Table 7.5.4.1-1 defines. Before #306 this
        // parsed Update FAR, Update QER and BAR only; the rest were answered
        // `RequestAccepted` and dropped on the floor.
        //
        // `offending` records the first IE type whose operation could not be honoured,
        // so the response can carry a Cause plus an Offending IE (§7.5.5) rather than
        // a bare acceptance. Collected while parsing and evaluated once, because
        // §7.5.5 gives ONE Cause for the whole message: a partially-applied
        // modification has no truthful per-rule answer on this message, and reporting
        // the FIRST failure is the only thing the CP function can act on.
        let mut failure: Option<N4Failure> = None;

        let mut updated_dl_teid: Option<u32> = None;
        let mut updated_gnb_addr: Option<Ipv4Addr> = None;

        // ---- Removals: rule id only (TS 29.244 §7.5.4.6-7.5.4.9) ----
        let removed_pdr_ids: Vec<u16> = ParsedIe::find_all_ies(&ies, pfcp_ie::REMOVE_PDR)
            .iter()
            .filter_map(|ie| parse_rule_id_u16(&ie.value, pfcp_ie::PDR_ID))
            .collect();
        let removed_far_ids: Vec<u32> = ParsedIe::find_all_ies(&ies, pfcp_ie::REMOVE_FAR)
            .iter()
            .filter_map(|ie| parse_rule_id_u32(&ie.value, pfcp_ie::FAR_ID))
            .collect();
        let removed_qer_ids: Vec<u32> = ParsedIe::find_all_ies(&ies, pfcp_ie::REMOVE_QER)
            .iter()
            .filter_map(|ie| parse_rule_id_u32(&ie.value, pfcp_ie::QER_ID))
            .collect();
        let removed_urr_ids: Vec<u32> = ParsedIe::find_all_ies(&ies, pfcp_ie::REMOVE_URR)
            .iter()
            .filter_map(|ie| parse_rule_id_u32(&ie.value, pfcp_ie::URR_ID))
            .collect();
        // Query URR (IE 77, TS 29.244 §7.5.4.10): report these URRs' ongoing
        // measurement now. The per-URR counterpart of the QAURR flag below, which
        // this daemon has honoured since #306 while the explicit IE was ignored
        // outright -- an SMF naming individual URRs got a bare acceptance and no
        // reports, which is the same defect QAURR had before #306, one level down.
        //
        // Parsed with the same helper as the removals so a Query URR whose URR ID
        // sub-IE is missing or short is counted as malformed below rather than
        // silently dropped.
        let queried_urr_ids: Vec<u32> = ParsedIe::find_all_ies(&ies, pfcp_ie::QUERY_URR)
            .iter()
            .filter_map(|ie| parse_rule_id_u32(&ie.value, pfcp_ie::URR_ID))
            .collect();
        // #1835: Query URR Reference (IE 125, §8.2.90, an Unsigned32). Optional,
        // beside a Query URR or QAURR (Table 7.5.4.1-1), and echoed in every usage
        // report sent in response to the query (§5.2.2.3.1, Table 7.5.5.2-1), so the
        // SMF can tell which query a report answers. It was not parsed at all. One
        // too short to hold its value is an optional IE with an invalid value, so it
        // is discarded and the message processed as if it were absent (§7.6.8).
        let query_urr_reference: Option<u32> =
            ParsedIe::find_ie(&ies, pfcp_ie::QUERY_URR_REFERENCE).and_then(|ie| {
                let value = ie.value.get(..4).and_then(|v| <[u8; 4]>::try_from(v).ok());
                if value.is_none() {
                    log::warn!(
                        "Query URR Reference shorter than its 4-octet value; discarded \
                         (TS 29.244 §7.6.8)"
                    );
                }
                value.map(u32::from_be_bytes)
            });

        // A Remove IE whose rule-id sub-IE is missing or short is malformed, and is
        // reported rather than skipped: silently dropping it is the defect #306 is
        // about, one level down. #1598: a missing ID is "Conditional IE missing"
        // with the ID's own type (every Remove and Query IE is C in a Session
        // Modification, §7.2.2.4.1, §7.6.6); a present but short one is "Mandatory
        // IE incorrect" with the grouped IE (§7.6.8), as a short Create QER ID is.
        for ie_type in [
            pfcp_ie::REMOVE_PDR,
            pfcp_ie::REMOVE_FAR,
            pfcp_ie::REMOVE_QER,
            pfcp_ie::REMOVE_URR,
            pfcp_ie::QUERY_URR,
        ] {
            for ie in ParsedIe::find_all_ies(&ies, ie_type) {
                let id_ok = if ie_type == pfcp_ie::REMOVE_PDR {
                    parse_rule_id_u16(&ie.value, pfcp_ie::PDR_ID).is_some()
                } else {
                    embedded_rule_id_ie(ie_type)
                        .and_then(|id| parse_rule_id_u32(&ie.value, id))
                        .is_some()
                };
                if id_ok {
                    continue;
                }
                if let Some(id) = missing_rule_id(ie_type, &ie.value) {
                    log::warn!("Remove/Query IE {ie_type} carries no rule ID (IE {id})");
                    note_first_failure(&mut failure, PfcpCause::ConditionalIeMissing, id);
                } else {
                    log::warn!("Remove/Query IE {ie_type} carries a short rule ID");
                    note_first_failure(&mut failure, PfcpCause::MandatoryIeIncorrect, ie_type);
                }
            }
        }

        // ---- Creates and updates ----
        // Update X carries the same IE set as Create X (Table 7.5.4.2-1 vs
        // 7.5.2.2-1 and siblings), so the establishment path's parsers are reused
        // rather than duplicated.
        let mut created_pdrs = parse_rule_list(
            &ies,
            pfcp_ie::CREATE_PDR,
            RuleIdPresence::Conditional,
            crate::n4_build::parse_create_pdr,
            &mut failure,
        );
        // #583: a PDR created mid-session whose F-TEID the UP function is to choose (CH,
        // or a zero TEID as this tree's SMF signals it) gets one now, exactly as at
        // establishment, and the response carries it in a Created PDR (TS 29.244
        // §7.5.5.2). Before this the modification answered no Created PDR at all, so the
        // N3 uplink of an EPS→5GS handover and every indirect forwarding tunnel had no
        // F-TEID. PDRs sharing a CHOOSE ID share the TEID (§5.5.3). The allocated value is
        // written back into the parsed PDR, so the data plane detects on it.
        let mut allocated_pdrs = Vec::new();
        // #1682: shared with the Update PDRs below, so a CHOOSE ID names one TEID
        // across the whole message.
        let mut by_choose_id: HashMap<u8, u32> = HashMap::new();
        // #1815: every TEID this message takes from the pool. A rejected modification
        // applies nothing (TS 29.244 §6.3.3), so they all go back; an accepted one
        // hands them to the session.
        let mut chosen_teids: Vec<u32> = Vec::new();
        {
            for pdr in created_pdrs.iter_mut() {
                let Some(fteid) = pdr.pdi.local_f_teid.as_mut() else {
                    continue;
                };
                if !(fteid.ch || fteid.teid == 0) {
                    continue;
                }
                let Some((ipv4, ipv6)) = self.local_f_teid_addrs(fteid) else {
                    // #985 review: refused, not answered with an IPv4 F-TEID.
                    note_first_rule_failure(
                        &mut failure,
                        crate::n4_build::FailedRule::Pdr(pdr.pdr_id),
                    );
                    continue;
                };
                let choose_id = fteid.choose_id.filter(|_| fteid.chid);
                let Some(teid) = self.choose_teid(choose_id, &mut by_choose_id, &mut chosen_teids)
                else {
                    log::warn!("PDR {}: no free TEID; refused", pdr.pdr_id);
                    note_first_rule_failure(
                        &mut failure,
                        crate::n4_build::FailedRule::Pdr(pdr.pdr_id),
                    );
                    continue;
                };
                *fteid = crate::n4_build::ParsedFTeid {
                    teid,
                    ipv4,
                    ipv6,
                    v4: ipv4.is_some(),
                    v6: ipv6.is_some(),
                    ch: false,
                    chid: false,
                    choose_id: None,
                };
                log::debug!(
                    "PDR {}: allocated F-TEID {teid:#x} in a modification",
                    pdr.pdr_id
                );
                allocated_pdrs.push(CreatedPdr {
                    pdr_id: pdr.pdr_id,
                    local_f_teid: Some(FTeid {
                        teid,
                        ipv4,
                        ipv6,
                        choose: false,
                        choose_id: None,
                    }),
                    ue_ip_address: None,
                });
            }
        }
        let mut updated_pdrs = parse_rule_list(
            &ies,
            pfcp_ie::UPDATE_PDR,
            RuleIdPresence::Conditional,
            // #1673: only the changes it carries (TS 29.244 §5.6.3).
            crate::n4_build::parse_update_pdr,
            &mut failure,
        );
        // #1450: Transport Delay Reporting is acted on only with GPQM (§5.24.5).
        if !self.gpqm() {
            for p in created_pdrs.iter_mut() {
                p.transport_delay_reporting = None;
            }
            for p in updated_pdrs.iter_mut() {
                p.transport_delay_reporting = None;
            }
        }
        // #1682: an Update PDR's PDI replaces the stored one (Table 7.5.4.2-1), so a
        // Local F-TEID in it with CHOOSE set (or this tree's zero TEID) asks for a new
        // F-TEID, allocated as for a Create PDR above, and the response carries it in
        // an Updated PDR (§7.5.5.5). The value is written back into the parsed PDI, so
        // the data plane detects on it.
        let mut reallocated_pdrs = Vec::new();
        for pdr in updated_pdrs.iter_mut() {
            let Some(fteid) = pdr.pdi.as_mut().and_then(|p| p.local_f_teid.as_mut()) else {
                continue;
            };
            if !(fteid.ch || fteid.teid == 0) {
                continue;
            }
            let Some((ipv4, ipv6)) = self.local_f_teid_addrs(fteid) else {
                note_first_rule_failure(&mut failure, crate::n4_build::FailedRule::Pdr(pdr.pdr_id));
                continue;
            };
            let choose_id = fteid.choose_id.filter(|_| fteid.chid);
            let Some(teid) = self.choose_teid(choose_id, &mut by_choose_id, &mut chosen_teids)
            else {
                log::warn!("Update PDR {}: no free TEID; refused", pdr.pdr_id);
                note_first_rule_failure(&mut failure, crate::n4_build::FailedRule::Pdr(pdr.pdr_id));
                continue;
            };
            *fteid = crate::n4_build::ParsedFTeid {
                teid,
                ipv4,
                ipv6,
                v4: ipv4.is_some(),
                v6: ipv6.is_some(),
                ch: false,
                chid: false,
                choose_id: None,
            };
            log::debug!("Update PDR {}: allocated F-TEID {teid:#x}", pdr.pdr_id);
            reallocated_pdrs.push(CreatedPdr {
                pdr_id: pdr.pdr_id,
                local_f_teid: Some(FTeid {
                    teid,
                    ipv4,
                    ipv6,
                    choose: false,
                    choose_id: None,
                }),
                ue_ip_address: None,
            });
        }
        let created_fars = parse_rule_list(
            &ies,
            pfcp_ie::CREATE_FAR,
            RuleIdPresence::Conditional,
            parse_create_far,
            &mut failure,
        );
        let mut mod_fars = parse_rule_list(
            &ies,
            pfcp_ie::UPDATE_FAR,
            RuleIdPresence::Conditional,
            // #2743: only the changes it carries (TS 29.244 §5.6.3).
            crate::n4_build::parse_update_far,
            &mut failure,
        );
        let created_qers = parse_rule_list(
            &ies,
            pfcp_ie::CREATE_QER,
            RuleIdPresence::Conditional,
            parse_create_qer,
            &mut failure,
        );
        // #1478: an Update QER keeps which IEs it carries (Table 7.5.4.5-1).
        let mod_qers = parse_rule_list(
            &ies,
            pfcp_ie::UPDATE_QER,
            RuleIdPresence::Conditional,
            crate::n4_build::parse_update_qer,
            &mut failure,
        );
        let created_urrs = parse_rule_list(
            &ies,
            pfcp_ie::CREATE_URR,
            RuleIdPresence::Conditional,
            crate::n4_build::parse_create_urr,
            &mut failure,
        );
        let mod_urrs = parse_rule_list(
            &ies,
            pfcp_ie::UPDATE_URR,
            RuleIdPresence::Conditional,
            crate::n4_build::parse_create_urr,
            &mut failure,
        );
        // #1389 part 3: Remove / Create / Update SRR (Tables 7.5.4.19-1, 7.5.2.9-1,
        // 7.5.4.20-1), acted on only with QFQM: a UPF that did not advertise it
        // ignores them, as before.
        let (removed_srr_ids, created_srrs, mod_srrs) = if self.qfqm() {
            let removes = ParsedIe::find_all_ies(&ies, pfcp_ie::REMOVE_SRR);
            let removed: Vec<u8> = removes
                .iter()
                .filter_map(|ie| crate::n4_build::parse_remove_srr(&ie.value))
                .collect();
            // #1598: as for the other Remove IEs, a missing SRR ID is cause 67
            // with the SRR ID's type, an empty one 69 with the Remove SRR.
            for ie in &removes {
                if crate::n4_build::parse_remove_srr(&ie.value).is_some() {
                    continue;
                }
                log::warn!("a Remove SRR carried no usable SRR ID");
                match missing_rule_id(pfcp_ie::REMOVE_SRR, &ie.value) {
                    Some(id) => {
                        note_first_failure(&mut failure, PfcpCause::ConditionalIeMissing, id)
                    }
                    None => note_first_failure(
                        &mut failure,
                        PfcpCause::MandatoryIeIncorrect,
                        pfcp_ie::REMOVE_SRR,
                    ),
                }
            }
            (
                removed,
                parse_rule_list(
                    &ies,
                    pfcp_ie::CREATE_SRR,
                    RuleIdPresence::Conditional,
                    crate::n4_build::parse_srr,
                    &mut failure,
                ),
                parse_rule_list(
                    &ies,
                    pfcp_ie::UPDATE_SRR,
                    RuleIdPresence::Conditional,
                    crate::n4_build::parse_srr,
                    &mut failure,
                ),
            )
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };

        // #2756: a rule with an IE this UP function does not apply refuses the
        // modification, which then changes nothing (TS 29.244 §6.3.3.3).
        if let Some((rule, ie)) = crate::unapplied_ie::refused_rule(&ies, self.has_ethernet()) {
            log::warn!(
                "Session Modification for SEID {upf_seid:#x}: {rule:?} carries {ie}, which this \
                 UP function does not apply; refused"
            );
            note_first_rule_failure(&mut failure, rule);
        }

        // The DL tunnel this session forwards on is whatever the LAST Outer Header
        // Creation on the message names, from a Create or an Update alike. Creates
        // are considered first so an Update in the same message wins, which is the
        // order this UP function applies them in (`held_after`).
        //
        // #583: except a FAR created together with an ACCESS-source PDR that uses it --
        // a tunnel relaying toward the access side (indirect data forwarding), whose
        // endpoint is its own and not the session's downlink.
        //
        // #619: and likewise a FAR created together with a CORE-source PDR that uses
        // it: a second downlink tunnel of the session (a dedicated EPS bearer's own
        // S5/S8-U tunnel, TS 23.401 §5.4.1). Counting it as the session's tunnel
        // moving re-pointed the default bearer's FAR at the dedicated bearer's TEID.
        // Such a FAR is remembered (`own_tunnel_far_ids`, and the data plane's
        // `DataPlaneSession::own_tunnel_fars`), so a later Update FAR on it moves that
        // FAR alone, and a move of the session's tunnel leaves it where it points. Which Updates move the session's tunnel therefore
        // depends on the session, and is decided under its lock below.
        //
        // #2395: a FAR created together with an Update PDR that moves onto it is one
        // too: smfd moves a split PDU session's dedicated flow onto an additional NG-U
        // tunnel that way, not by removing and creating its PDR again (TS 29.244
        // §6.3.3.2: no two operations on one Rule ID in a message).
        let own_tunnel_fars = own_tunnel_fars_created(&created_pdrs, &updated_pdrs, &created_fars);
        // #1450: and never a FAR toward the Core: that is an I-UPF's N9 tunnel to the
        // PSA, not a downlink.
        // An Update FAR may leave the interface out (#2743): `far_interfaces` has it.
        let created_tunnels: Vec<(u32, u32, Option<Ipv4Addr>)> = created_fars
            .iter()
            .filter(|f| !own_tunnel_fars.contains(&f.far_id) && may_be_downlink(far_interface(f)))
            .filter_map(|f| {
                let ohc = f
                    .forwarding_parameters
                    .as_ref()?
                    .outer_header_creation
                    .as_ref()?;
                Some((f.far_id, ohc.teid, ohc.ipv4))
            })
            .collect();
        let updated_tunnels: Vec<(u32, u32, Option<Ipv4Addr>)> = mod_fars
            .iter()
            .filter_map(|f| {
                let ohc = f.outer_header_creation.as_ref()?.as_ref()?;
                Some((f.far_id, ohc.teid, ohc.ipv4))
            })
            .collect();

        let removed_bar_ids = parse_rule_list(
            &ies,
            pfcp_ie::REMOVE_BAR,
            RuleIdPresence::Conditional,
            |body| {
                let ies = ParsedIe::parse_all(body);
                let id = ParsedIe::find_ie(&ies, pfcp_ie::BAR_ID);
                id.and_then(|id| id.value.first().copied())
                    .ok_or("BAR ID empty")
            },
            &mut failure,
        );
        // Parse Create/Update BARs
        let mut mod_bars = parse_rule_list(
            &ies,
            pfcp_ie::CREATE_BAR,
            RuleIdPresence::Conditional,
            |body| parse_create_bar(body).map(crate::n4_build::ParsedUpdateBar::from),
            &mut failure,
        );
        mod_bars.extend(parse_rule_list(
            &ies,
            pfcp_ie::UPDATE_BAR,
            RuleIdPresence::Conditional,
            crate::n4_build::parse_update_bar,
            &mut failure,
        ));

        // TSC Management Information (IE 199, TS 29.244 §7.5.4.18), #321. Parsed
        // here with the rest of the message so a malformed instance is reported
        // through the same `failure` channel as every other rule operation, rather
        // than being answered `RequestAccepted` and dropped — the defect #306 fixed
        // for the rule IEs and this issue fixes for the TSC ones.
        let mut tsc_ies: Vec<nextgcore_pfcp::types::TscManagementInformation> = Vec::new();
        for ie in ParsedIe::find_all_ies(
            &ies,
            pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST,
        ) {
            let mut data = bytes::Bytes::copy_from_slice(&ie.value);
            match nextgcore_pfcp::types::TscManagementInformation::decode(&mut data) {
                Ok(tsc) if tsc.conditional_holds() => tsc_ies.push(tsc),
                Ok(_) => {
                    // A PMIC with no NW-TT Port Number names no port to apply it to.
                    // Answered with the Conditional-IE-missing cause rather than
                    // accepted, because accepting it would report success for
                    // configuration the UPF cannot attribute.
                    log::warn!(
                        "TSC Management Information carries a PMIC with no NW-TT Port \
                         Number (TS 29.244 Table 7.5.4.18-1)"
                    );
                    note_first_failure(
                        &mut failure,
                        PfcpCause::ConditionalIeMissing,
                        pfcp_ie::NW_TT_PORT_NUMBER,
                    );
                }
                Err(e) => {
                    log::warn!("malformed TSC Management Information IE: {e}");
                    note_first_failure(
                        &mut failure,
                        PfcpCause::MandatoryIeIncorrect,
                        pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST,
                    );
                }
            }
        }

        // PFCPSMReq-Flags (TS 29.244 8.2.50): SNDEM → emit End Marker on the
        // old tunnel of each FAR the message moves (its place is in the FAR, #2761;
        // smfd builds before that sent it here); DROBU → discard buffered DL packets;
        // QAURR → report every URR immediately in this response. QAURR was declared
        // as a constant and read nowhere until #306, so an SMF asking for all usage
        // reports got a bare acceptance and no reports.
        let smreq_flags = parse_pfcpsmreq_flags(payload).unwrap_or(0);
        if smreq_flags & pfcpsmreq_flags::SNDEM != 0 {
            for far in &mut mod_fars {
                far.send_end_marker |= far.outer_header_creation.is_some();
            }
        }
        let drop_buffered = smreq_flags & pfcpsmreq_flags::DROBU != 0;
        let query_all_urrs = smreq_flags & pfcpsmreq_flags::QAURR != 0;
        // #1816: QAURR and the Query URR IE are EXCLUSIVE in one Session Modification
        // Request (TS 29.244 Table 7.5.4.1-1 NOTE 3, `29244-k00.txt:22672`), so a
        // request carrying both is not one the CP function may send. It is REJECTED,
        // here with the rest of the message's checks so that nothing of it is applied
        // (§6.3.3): no rule changes, and no URR reports or resets its counters.
        // Before, it was answered Request accepted with no Usage Report at all, which
        // told the SMF its query had been honoured. Cause "Mandatory IE incorrect"
        // with the PFCPSMReq-Flags as the offending IE (§7.6.8): each Query URR is
        // well formed on its own, and it is the QAURR bit that NOTE 3 rules out
        // beside them.
        if query_all_urrs && !queried_urr_ids.is_empty() {
            log::warn!(
                "Session Modification for SEID {upf_seid:#x} carries BOTH the QAURR flag \
                 and {} Query URR IE(s), which TS 29.244 Table 7.5.4.1-1 NOTE 3 makes \
                 exclusive; rejected, nothing applied",
                queried_urr_ids.len()
            );
            note_first_failure(
                &mut failure,
                PfcpCause::MandatoryIeIncorrect,
                pfcp_ie::PFCPSMREQ_FLAGS,
            );
        }

        // Update session info; respond Session Context Not Found for an
        // unknown SEID (TS 29.244 7.5.5, cause 65)
        //
        // The rule-id bookkeeping is updated in the SAME critical section, in
        // this UP function's order — remove, then create, then update (`held_after`) — so a
        // modification that removes and re-creates one id ends holding it, and an
        // Update naming a rule this session does not hold is caught HERE, before a
        // response claiming acceptance has been sent.
        let mut refiltered_pdrs = Vec::new();
        let pdis = created_pdrs.iter().map(|p| (p.pdr_id, &p.pdi));
        let pdis = pdis.chain(
            updated_pdrs
                .iter()
                .filter_map(|u| Some((u.pdr_id, u.pdi.as_ref()?))),
        );
        let near = self.surroundings(pdis.clone(), src_addr).await;
        let lookup = {
            let mut sessions = self.sessions.write().await;
            // #3563: the framed routes that the message leaves to the session.
            let mut framed_routes = Default::default();
            if let Some(session) = sessions.get(&upf_seid) {
                let held = &session.rules.framed_routes;
                framed_routes = crate::framed_routes::after(held, &removed_pdr_ids, pdis.clone());
                let mut ue = ue_addresses(pdis.clone().map(|(_, pdi)| pdi));
                ue.extend(ue_ranges(session.ue_ipv4, session.ue_ipv6));
                let ethernet = session.rules.ethernet.is_some();
                let refusal = near.and_then(|n| n.first_refusal(pdis, &ue, ethernet));
                let others = sessions.values().filter(|s| s.upf_seid != upf_seid);
                let others = others.map(|s| &s.rules.framed_routes);
                let refusal =
                    refusal.or_else(|| crate::framed_routes::conflict(&framed_routes, others));
                if let Some(refusal) = refusal {
                    log::warn!(
                        "PDR {} on SEID {upf_seid:#x}: {}; refused",
                        refusal.pdr_id,
                        refusal.why
                    );
                    failure = failure.or(Some(framed_route_failure(&refusal)));
                }
            }
            // #1682: an Update PDR's new F-TEID or UE IP address must not be another
            // session's: that key routes the other session's uplink or downlink, so
            // taking it would hijack its traffic. Checked against every other session
            // here, under the same lock that commits the change below. A linear scan,
            // and only for an Update PDR that carries a PDI with one of these keys.
            let key_collisions: Vec<u16> = updated_pdrs
                .iter()
                .filter_map(|u| {
                    let pdi = u.pdi.as_ref()?;
                    let teid = pdi.local_f_teid.as_ref().map(|f| f.teid);
                    let ue_ip = update_pdr_ue_ipv4(pdi);
                    let ue_ipv6 = pdi_ue_ipv6(pdi);
                    sessions
                        .iter()
                        .filter(|(seid, _)| **seid != upf_seid)
                        .any(|(_, other)| {
                            teid.is_some_and(|t| other.rules.pdr_teids.values().any(|v| *v == t))
                                || (ue_ip.is_some() && other.ue_ipv4 == ue_ip)
                                || ue_ipv6
                                    .is_some_and(|p| other.ue_ipv6.is_some_and(|o| o.overlaps(&p)))
                        })
                        .then_some(u.pdr_id)
                })
                .collect();
            if let Some(session) = sessions.get_mut(&upf_seid) {
                // #1682 review M1: a collision is known before anything is written, so
                // a colliding modification writes NOTHING here: no rule IDs removed or
                // created, no `dl_teid`/`gnb_addr` moved, no TSC applied. TS 29.244
                // §6.3.3 (29244-k00.txt:13687-13693): a rejected request leaves the
                // PFCP session context "as if the PFCP Session Modification Request
                // had not been received". The data plane is left alone below too.
                if !key_collisions.is_empty() {
                    for pdr_id in &key_collisions {
                        log::warn!(
                            "Update PDR {pdr_id} on SEID {upf_seid:#x}: its F-TEID or UE IP \
                             address is another session's; refused, nothing applied"
                        );
                        note_first_rule_failure(
                            &mut failure,
                            crate::n4_build::FailedRule::Pdr(*pdr_id),
                        );
                    }
                } else {
                    // #2394: a Create or Update PDR whose SDF filter this UP function
                    // cannot apply refuses the modification, which then changes
                    // nothing (§6.3.3.3). Judged once its bidirectional SDF filters
                    // named by ID alone are given the session's definitions (TS
                    // 29.244 §5.2.1A.3), on a copy kept only if the modification is
                    // accepted; an ID the session does not define is refused too.
                    let mut bid_sdf_filters = session.rules.bid_sdf_filters.clone();
                    match bid_sdf_filters.apply(
                        &removed_pdr_ids,
                        created_pdrs
                            .iter_mut()
                            .map(|p| (p.pdr_id, &mut p.pdi))
                            .chain(
                                updated_pdrs
                                    .iter_mut()
                                    .filter_map(|u| Some((u.pdr_id, u.pdi.as_mut()?))),
                            ),
                    ) {
                        Ok(refiltered) => refiltered_pdrs.extend(
                            refiltered
                                .into_iter()
                                .map(|(id, f)| (id, NewFilters::Sdf(f))),
                        ),
                        Err((pdr_id, why)) => {
                            log::warn!(
                                "PDR {pdr_id} on SEID {upf_seid:#x}: {why} (TS 29.244 \
                                 §5.2.1A.3); refused"
                            );
                            note_first_rule_failure(
                                &mut failure,
                                crate::n4_build::FailedRule::Pdr(pdr_id),
                            );
                        }
                    }
                    // #3509: the same for the Ethernet filters, and for what an Ethernet
                    // PDU session cannot have.
                    let mut ethernet_filters = session.rules.ethernet_filters.clone();
                    let created = created_pdrs.iter_mut().map(|p| (p.pdr_id, &mut p.pdi));
                    let updated = updated_pdrs.iter_mut();
                    let updated = updated.filter_map(|u| Some((u.pdr_id, u.pdi.as_mut()?)));
                    let mut refused = None;
                    match ethernet_filters.apply(&removed_pdr_ids, created.chain(updated)) {
                        Ok(refiltered) => refiltered_pdrs.extend(
                            refiltered
                                .into_iter()
                                .map(|(id, f)| (id, NewFilters::Ethernet(f))),
                        ),
                        Err((id, why)) => {
                            let rule = crate::n4_build::FailedRule::Pdr(id);
                            refused = Some((rule, why.to_string()));
                        }
                    }
                    let network = session.rules.ethernet.as_deref();
                    let created = created_pdrs.iter();
                    let created = created.map(|p| (p.pdr_id, Some(&p.pdi), p.outer_header_removal));
                    let updated = updated_pdrs.iter();
                    let updated = updated
                        .map(|u| (u.pdr_id, u.pdi.as_ref(), u.outer_header_removal.flatten()));
                    let fars = created_fars.iter().map(Into::into);
                    let fars = fars.chain(mod_fars.iter().map(Into::into));
                    let refused = refused
                        .or_else(|| crate::ethernet::refused_pdr(network, created.chain(updated)))
                        .or_else(|| crate::ethernet::refused_far(network, fars));
                    if let Some((rule, why)) = refused {
                        log::warn!("{rule:?} on SEID {upf_seid:#x} has {why}; refused");
                        note_first_rule_failure(&mut failure, rule);
                    }
                    if let Some(rule) = first_unappliable_pdr(
                        created_pdrs
                            .iter()
                            .map(|p| (p.pdr_id, Some(&p.pdi)))
                            .chain(updated_pdrs.iter().map(|u| (u.pdr_id, u.pdi.as_ref()))),
                        src_addr,
                    ) {
                        note_first_rule_failure(&mut failure, rule);
                    }
                    let urrs = created_urrs.iter().chain(&mod_urrs);
                    if let Some(rule) = first_unappliable_urr(urrs, src_addr) {
                        note_first_rule_failure(&mut failure, rule);
                    }
                    // #2668: a rule for an interface this UP function does not have, or
                    // for the SMF without a tunnel, as the FAR is after the message.
                    let pdis = created_pdrs.iter().map(|p| (p.pdr_id, &p.pdi)).chain(
                        updated_pdrs
                            .iter()
                            .filter_map(|u| Some((u.pdr_id, u.pdi.as_ref()?))),
                    );
                    let held = |id: u32| {
                        let created = created_fars.iter().find(|f| f.far_id == id);
                        match created {
                            Some(f) => far_interface(f),
                            None => session.rules.far_interfaces.get(&id).copied(),
                        }
                    };
                    let refused = crate::cp_tunnel::refused(pdis, &created_fars, &mod_fars, held);
                    if let Some((rule, why)) = refused {
                        log::warn!("{rule:?} on SEID {upf_seid:#x} has {why}; refused");
                        note_first_rule_failure(&mut failure, rule);
                    }
                    // #1741: every check that can reject the modification runs BEFORE
                    // anything is written. A rejected request leaves the PFCP session
                    // context "as if the PFCP Session Modification Request had not been
                    // received" (TS 29.244 §6.3.3, 29244-k00.txt:13687-13693), so the
                    // "no such rule" refusals below are judged against the rule set the
                    // message WOULD leave (held, minus its removals, plus its creates, in
                    // that order, see `held_after`), and only an accepted modification
                    // then writes it.
                    // #1834: a TEID the CP function names itself in a Create PDR or
                    // an Update PDR must not be one the pool holds for another
                    // session (or for this message's own CHOOSE): that would route
                    // the other session's uplink here. One this session already
                    // holds is fine, since its PDRs may share an F-TEID. The rest are
                    // reserved below, only if the modification is accepted.
                    let mut cp_teids: Vec<u32> = Vec::new();
                    let named = created_pdrs
                        .iter()
                        .map(|p| (p.pdr_id, p.pdi.local_f_teid.as_ref()))
                        .chain(updated_pdrs.iter().map(|u| {
                            (
                                u.pdr_id,
                                u.pdi.as_ref().and_then(|p| p.local_f_teid.as_ref()),
                            )
                        }));
                    for (pdr_id, fteid) in named {
                        let Some(teid) = fteid.filter(|f| !f.ch && f.teid != 0).map(|f| f.teid)
                        else {
                            continue;
                        };
                        if chosen_teids.contains(&teid)
                            || session.rules.held_teids.contains(&teid)
                            || cp_teids.contains(&teid)
                        {
                            continue;
                        }
                        if self.teids.is_held(teid) {
                            log::warn!(
                                "PDR {pdr_id} on SEID {upf_seid:#x}: F-TEID {teid:#x} named \
                                 by the CP function is another session's; refused"
                            );
                            note_first_rule_failure(
                                &mut failure,
                                crate::n4_build::FailedRule::Pdr(pdr_id),
                            );
                        } else {
                            cp_teids.push(teid);
                        }
                    }

                    for r in &mod_srrs {
                        if !held_after(
                            &session.rules.srr_ids,
                            &removed_srr_ids,
                            created_srrs.iter().map(|c| c.srr_id),
                            r.srr_id,
                        ) {
                            log::warn!(
                                "Update SRR {}: no such rule on SEID {upf_seid:#x}",
                                r.srr_id
                            );
                            note_first_rule_failure(
                                &mut failure,
                                crate::n4_build::FailedRule::Srr(r.srr_id),
                            );
                        }
                    }

                    // Updating a rule the session does NOT hold is a different case from
                    // removing one: the new threshold, gate or forwarding action has
                    // nowhere to land, so the CP function's intent is not satisfied and
                    // §7.5.5's Rule creation/modification Failure is the truthful answer.
                    // Ignoring it is precisely the "accepted a modification it did not
                    // apply" defect this issue is about.
                    for p in &updated_pdrs {
                        if !held_after(
                            &session.rules.pdr_ids,
                            &removed_pdr_ids,
                            created_pdrs.iter().map(|c| c.pdr_id),
                            p.pdr_id,
                        ) {
                            log::warn!(
                                "Update PDR {}: no such rule on SEID {upf_seid:#x}",
                                p.pdr_id
                            );
                            note_first_rule_failure(
                                &mut failure,
                                crate::n4_build::FailedRule::Pdr(p.pdr_id),
                            );
                        }
                    }
                    // #2395: every FAR, QER and URR a Create PDR or an Update PDR
                    // names must be one the session holds once the message is
                    // applied (§6.3.3.3); a PDR naming one it would not is refused
                    // as a rule it cannot apply, and nothing is written.
                    let refs =
                        created_pdrs
                            .iter()
                            .map(|p| (p.pdr_id, p.far_id, Some(&p.qer_ids), Some(&p.urr_ids)))
                            .chain(updated_pdrs.iter().map(|u| {
                                (u.pdr_id, u.far_id, u.qer_ids.as_ref(), u.urr_ids.as_ref())
                            }));
                    let created_far_ids: Vec<u32> = created_fars.iter().map(|c| c.far_id).collect();
                    let created_qer_ids: Vec<u32> = created_qers.iter().map(|c| c.qer_id).collect();
                    let created_urr_ids: Vec<u32> = created_urrs.iter().map(|c| c.urr_id).collect();
                    let rules = &session.rules;
                    for r in refs {
                        if dangling_reference(
                            r,
                            |id| {
                                held_after(
                                    &rules.far_ids,
                                    &removed_far_ids,
                                    created_far_ids.iter().copied(),
                                    id,
                                )
                            },
                            |id| {
                                held_after(
                                    &rules.qer_ids,
                                    &removed_qer_ids,
                                    created_qer_ids.iter().copied(),
                                    id,
                                )
                            },
                            |id| {
                                held_after(
                                    &rules.urr_ids,
                                    &removed_urr_ids,
                                    created_urr_ids.iter().copied(),
                                    id,
                                )
                            },
                            src_addr,
                        ) {
                            note_first_rule_failure(
                                &mut failure,
                                crate::n4_build::FailedRule::Pdr(r.0),
                            );
                        }
                    }
                    for f in &mod_fars {
                        if !held_after(
                            &session.rules.far_ids,
                            &removed_far_ids,
                            created_fars.iter().map(|c| c.far_id),
                            f.far_id,
                        ) {
                            log::warn!(
                                "Update FAR {}: no such rule on SEID {upf_seid:#x}",
                                f.far_id
                            );
                            note_first_rule_failure(
                                &mut failure,
                                crate::n4_build::FailedRule::Far(f.far_id),
                            );
                        }
                    }
                    for q in &mod_qers {
                        if !held_after(
                            &session.rules.qer_ids,
                            &removed_qer_ids,
                            created_qers.iter().map(|c| c.qer_id),
                            q.qer_id,
                        ) {
                            log::warn!(
                                "Update QER {}: no such rule on SEID {upf_seid:#x}",
                                q.qer_id
                            );
                            note_first_rule_failure(
                                &mut failure,
                                crate::n4_build::FailedRule::Qer(q.qer_id),
                            );
                        }
                    }
                    for u in &mod_urrs {
                        if !held_after(
                            &session.rules.urr_ids,
                            &removed_urr_ids,
                            created_urrs.iter().map(|c| c.urr_id),
                            u.urr_id,
                        ) {
                            log::warn!(
                                "Update URR {}: no such rule on SEID {upf_seid:#x}",
                                u.urr_id
                            );
                            note_first_rule_failure(
                                &mut failure,
                                crate::n4_build::FailedRule::Urr(u.urr_id),
                            );
                        }
                    }

                    if failure.is_none() {
                        session.rules.framed_routes = framed_routes;
                        session.rules.bid_sdf_filters = bid_sdf_filters;
                        session.rules.ethernet_filters = ethernet_filters;
                        for id in &removed_far_ids {
                            session.rules.own_tunnel_far_ids.remove(id);
                        }
                        for f in &created_fars {
                            if own_tunnel_fars.contains(&f.far_id) {
                                session.rules.own_tunnel_far_ids.insert(f.far_id);
                            } else {
                                // A re-created id that is now an ordinary FAR.
                                session.rules.own_tunnel_far_ids.remove(&f.far_id);
                            }
                        }
                        // Where each FAR forwards to, in `held_after`'s order.
                        let interfaces = &mut session.rules.far_interfaces;
                        interfaces.retain(|id, _| !removed_far_ids.contains(id));
                        for f in &created_fars {
                            match far_interface(f) {
                                Some(to) => interfaces.insert(f.far_id, to),
                                None => interfaces.remove(&f.far_id),
                            };
                        }
                        for f in &mod_fars {
                            if let Some(to) = f.destination_interface {
                                interfaces.insert(f.far_id, to);
                            }
                        }
                        for &(far_id, teid, ipv4) in created_tunnels.iter().chain(
                            updated_tunnels.iter().filter(|(id, ..)| {
                                !session.rules.own_tunnel_far_ids.contains(id)
                                    && may_be_downlink(
                                        session.rules.far_interfaces.get(id).copied(),
                                    )
                            }),
                        ) {
                            updated_dl_teid = Some(teid);
                            updated_gnb_addr = ipv4;
                            log::debug!(
                                "Updated downlink: FAR {far_id}, TEID={teid:#x}, gNB={ipv4:?}"
                            );
                        }
                        if let Some(teid) = updated_dl_teid {
                            session.dl_teid = teid;
                        }
                        if let Some(addr) = updated_gnb_addr {
                            session.gnb_addr = Some(addr);
                        }

                        // Removing a rule the session does not hold is IDEMPOTENT SUCCESS,
                        // deliberately: the CP function asked for the rule to be gone and it
                        // is gone, so answering §7.5.5's rule-failure cause would fail a
                        // modification that achieved exactly what was requested. Logged at
                        // debug so it is visible without being an error.
                        for id in &removed_pdr_ids {
                            if !session.rules.pdr_ids.remove(id) {
                                log::debug!(
                                    "Remove PDR {id}: not held by SEID {upf_seid:#x}, idempotent"
                                );
                            }
                        }
                        for id in &removed_far_ids {
                            if !session.rules.far_ids.remove(id) {
                                log::debug!(
                                    "Remove FAR {id}: not held by SEID {upf_seid:#x}, idempotent"
                                );
                            }
                        }
                        for id in &removed_qer_ids {
                            if !session.rules.qer_ids.remove(id) {
                                log::debug!(
                                    "Remove QER {id}: not held by SEID {upf_seid:#x}, idempotent"
                                );
                            }
                        }
                        for id in &removed_urr_ids {
                            if !session.rules.urr_ids.remove(id) {
                                log::debug!(
                                    "Remove URR {id}: not held by SEID {upf_seid:#x}, idempotent"
                                );
                            }
                        }

                        for p in &created_pdrs {
                            session.rules.pdr_ids.insert(p.pdr_id);
                        }
                        for f in &created_fars {
                            session.rules.far_ids.insert(f.far_id);
                        }
                        for q in &created_qers {
                            session.rules.qer_ids.insert(q.qer_id);
                        }
                        for u in &created_urrs {
                            session.rules.urr_ids.insert(u.urr_id);
                        }
                        for id in &removed_srr_ids {
                            if !session.rules.srr_ids.remove(id) {
                                log::debug!(
                                    "Remove SRR {id}: not held by SEID {upf_seid:#x}, idempotent"
                                );
                            }
                        }
                        for r in &created_srrs {
                            session.rules.srr_ids.insert(r.srr_id);
                        }
                        // #1682: which F-TEID each PDR detects on, and the session's UE IP
                        // address, in `held_after`'s order (remove, create, update). Committed only
                        // for a modification that is accepted: a rejected one applies nothing
                        // (below), so recording its keys would refuse a later session the TEID
                        // or address this one never took.
                        let teids = &mut session.rules.pdr_teids;
                        for id in &removed_pdr_ids {
                            teids.remove(id);
                        }
                        let pdis = created_pdrs.iter().map(|p| (p.pdr_id, &p.pdi)).chain(
                            updated_pdrs
                                .iter()
                                .filter_map(|u| Some((u.pdr_id, u.pdi.as_ref()?))),
                        );
                        for (pdr_id, pdi) in pdis {
                            match pdi.local_f_teid.as_ref().filter(|f| !f.ch && f.teid != 0) {
                                Some(f) => teids.insert(pdr_id, f.teid),
                                None => teids.remove(&pdr_id),
                            };
                        }
                        // #1815: the session now holds what this message chose, and a
                        // chosen TEID no PDR detects on any more (removed, or moved by
                        // an Update PDR) goes back to the pool.
                        let chosen = &mut session.rules.held_teids;
                        chosen.extend(chosen_teids.drain(..));
                        // #1834: and the CP-named TEIDs it now detects on.
                        for teid in cp_teids {
                            self.teids.reserve(teid);
                            chosen.insert(teid);
                        }
                        let held: std::collections::HashSet<u32> =
                            teids.values().copied().collect();
                        let freed: Vec<u32> = chosen
                            .iter()
                            .filter(|t| !held.contains(t))
                            .copied()
                            .collect();
                        for teid in &freed {
                            chosen.remove(teid);
                        }
                        self.release_teids(freed);
                        for u in &updated_pdrs {
                            if let Some(ip) = u.pdi.as_ref().and_then(update_pdr_ue_ipv4) {
                                session.ue_ipv4 = Some(ip);
                            }
                            if let Some(p) = u.pdi.as_ref().and_then(pdi_ue_ipv6) {
                                session.ue_ipv6 = Some(p);
                            }
                        }
                    }

                    // #321: apply the TSC containers in the SAME critical section as the
                    // rule bookkeeping, so the response's echo (IE 200) describes state
                    // that is already committed rather than state a concurrent
                    // modification could still change.
                    // #1741: and only for an accepted modification.
                    if failure.is_none() && !tsc_ies.is_empty() {
                        let bridge = session.tsn_bridge.get_or_insert_with(|| {
                            // The bridge ID is the UPF's own 5GS User Plane Node ID. The
                            // SEID is used as its basis so it is stable per session and
                            // distinct across sessions; a real deployment reads it from
                            // configuration (TS 29.244 §5.26.2 says these identities "may
                            // be pre-configured in the UPF based on deployment"), which is
                            // a recorded ceiling rather than something to invent here.
                            crate::context::TsnBridge::new(upf_seid.to_be_bytes())
                        });
                        let mut applied = 0usize;
                        for tsc in &tsc_ies {
                            if bridge.apply_tsc_management_information(tsc) {
                                applied += 1;
                            }
                        }
                        log::info!(
                            "TSC management information applied to SEID {upf_seid:#x}: \
                         {applied}/{} IE(s), bridge now holds {} port(s)",
                            tsc_ies.len(),
                            bridge.port_count()
                        );
                    }
                }

                Some((
                    session.smf_seid,
                    session
                        .tsn_bridge
                        .as_ref()
                        .map(|b| b.tsc_management_information())
                        .unwrap_or_default(),
                ))
            } else {
                None
            }
        };
        // #1815: a modification that did not commit (rejected, or for an unknown
        // SEID) gives back every TEID it chose; an accepted one drained them into
        // the session above.
        self.release_teids(chosen_teids);
        let (smf_seid, tsc_echo) = match lookup {
            Some(v) => v,
            None => {
                log::warn!("Session Modification for unknown SEID {upf_seid:#x} — rejecting");
                let resp_payload = build_failure_response(PfcpCause::SessionContextNotFound, None);
                let response = self.build_response(
                    pfcp_type::SESSION_MODIFICATION_RESPONSE,
                    0, // CP SEID unknown
                    header.sequence_number,
                    &resp_payload,
                    true,
                );
                self.reply(&response, src_addr)
                    .await
                    .map_err(|e| format!("Send error: {e}"))?;
                return Ok(());
            }
        };

        // Usage Reports the response owes the CP function, carried in IE 78
        // (USAGE_REPORT_SMR — the Session-Modification-Response carrier).
        //
        // A removed URR must report before it is detached (TS 29.244 §8.2.36's TERMR
        // covers "removal of the URR" as well as session termination). Dropping the
        // residual instead would lose measured volume the CP function is billing on —
        // the compromise #215 had to settle for on the SGW-U side, and it is
        // avoidable here because this server already holds a data-plane handle for the
        // deletion path's final reports.
        //
        // QAURR (§8.2.50) asks for every URR to report immediately; the flag was
        // parsed nowhere before #306, so an SMF setting it got a bare acceptance and
        // no reports at all.
        //
        // #1741: only for an ACCEPTED modification. Taking a report resets the URR's
        // counters (§5.2.2.3.1), and a rejected response carries no Usage Report, so a
        // rejected Remove URR or QAURR taken here lost that usage outright: it reached
        // neither this response nor any later report. A rejected request applies
        // nothing (§6.3.3), and the counters are part of what it must not touch.
        let mut usage_reports = Vec::new();
        // Whether the query in this message (QAURR, or a Query URR naming it) covers
        // the URR `id`.
        let queried = |id: u32| query_all_urrs || queried_urr_ids.contains(&id);
        if failure.is_none() && !removed_urr_ids.is_empty() {
            usage_reports.extend(
                self.collect_usage_reports(
                    upf_seid,
                    Some(&removed_urr_ids),
                    UsageReportReason::Termination,
                )
                .into_iter()
                // #1852: a removed URR the query also covers reports once (below it is
                // filtered out of the query's reports), so this final report is ALSO
                // the query's answer: it carries the Query URR Reference
                // (§5.2.2.3.1, Table 7.5.5.2-1) and IMMER beside TERMR (§8.2.41: more
                // than one trigger bit may be set). One the query does not cover
                // answers only the removal and carries neither.
                .map(|mut r| {
                    if queried(r.urr_id) {
                        r.query_urr_reference = query_urr_reference;
                        r.trigger.immediate_report = true;
                    }
                    r
                }),
            );
        }
        // QAURR together with a Query URR IE was rejected above (#1816, NOTE 3), so
        // at most one of the two forms reaches here.
        if failure.is_none() && (query_all_urrs || !queried_urr_ids.is_empty()) {
            let already: std::collections::HashSet<u32> =
                usage_reports.iter().map(|r| r.urr_id).collect();
            // `None` means every URR of the session (QAURR); `Some(ids)` means the
            // ones the Query URR IEs named. One call either way, so the two forms
            // cannot drift in how they build a report.
            let only: Option<&[u32]> = if query_all_urrs {
                None
            } else {
                Some(&queried_urr_ids)
            };
            usage_reports.extend(
                self.collect_usage_reports(upf_seid, only, UsageReportReason::Immediate)
                    .into_iter()
                    // A URR removed by this same message has already reported with
                    // TERMR; reporting it twice would double-count it.
                    .filter(|r| !already.contains(&r.urr_id))
                    // #1835: each report answering the query carries its reference
                    // (a removed URR's TERMR report was tagged above, #1852).
                    .map(|mut r| {
                        r.query_urr_reference = query_urr_reference;
                        r
                    }),
            );
        }

        // Build response. A rule operation that could not be honoured answers with
        // §7.5.5's Cause and Offending IE instead of a bare RequestAccepted — the
        // whole point of #306.
        let resp_payload = match failure {
            Some(why) => {
                log::warn!("Session Modification for SEID {upf_seid:#x} rejected: {why:?}");
                why.response_body()
            }
            None => build_session_modification_response_full(
                pfcp_type::SESSION_MODIFICATION_RESPONSE,
                &allocated_pdrs,
                &reallocated_pdrs,
                &usage_reports,
                // #321: echo the TSC configuration this session now holds, so the SMF
                // can tell an applied modification from a merely accepted one. Empty
                // for every non-TSC session, so no existing response changes.
                &tsc_echo,
            ),
        };

        let response = self.build_response(
            pfcp_type::SESSION_MODIFICATION_RESPONSE,
            smf_seid,
            header.sequence_number,
            &resp_payload,
            true,
        );

        // A rejected modification applies NOTHING, and is answered at once.
        // Sending the event anyway would leave the data plane holding rules the
        // response just said were refused, which is the same divergence in the
        // other direction.
        if failure.is_some() {
            self.reply(&response, src_addr)
                .await
                .map_err(|e| format!("Send error: {e}"))?;
            return Ok(());
        }

        let stop_reports = self.apply_srrs(upf_seid, &removed_srr_ids, &created_srrs, &mod_srrs);

        // Notify data plane
        let has_changes = updated_dl_teid.is_some()
            || updated_gnb_addr.is_some()
            || !removed_pdr_ids.is_empty()
            || !removed_far_ids.is_empty()
            || !removed_qer_ids.is_empty()
            || !removed_urr_ids.is_empty()
            || !created_pdrs.is_empty()
            || !created_fars.is_empty()
            || !created_qers.is_empty()
            || !created_urrs.is_empty()
            || !updated_pdrs.is_empty()
            || !mod_fars.is_empty()
            || !mod_qers.is_empty()
            || !mod_urrs.is_empty()
            || !removed_bar_ids.is_empty()
            || !mod_bars.is_empty()
            || drop_buffered;

        let event = has_changes.then_some(PfcpSessionEvent::SessionModified {
            upf_seid,
            dl_teid: updated_dl_teid,
            gnb_addr: updated_gnb_addr,
            removed_pdr_ids,
            removed_far_ids,
            removed_qer_ids,
            removed_urr_ids,
            created_pdrs,
            created_fars,
            created_qers,
            created_urrs,
            updated_pdrs,
            updated_fars: mod_fars,
            updated_qers: mod_qers,
            updated_urrs: mod_urrs,
            removed_bar_ids,
            updated_bars: mod_bars,
            drop_buffered,
            refiltered_pdrs,
        });

        // #2287: in effect before it is answered (TS 29.244 §6.3.3.3:
        // "accepted and performed successfully"). #1389 part 3: what a stopped QoS
        // monitoring measured is reported once more (§5.24.4.3), after the
        // response.
        self.answer_once_applied(
            event,
            Answer {
                response,
                to: src_addr,
                what: "Session Modification Response",
                upf_seid,
                reports_follow: true,
                stop_reports,
                final_usage: None,
            },
        )
        .await;

        log::info!("Session {upf_seid:#x} modified");
        Ok(())
    }

    /// Handle Session Deletion Request
    async fn handle_session_deletion_request(
        &self,
        header: &ParsedPfcpHeader,
        _payload: &[u8],
        src_addr: SocketAddr,
    ) -> Result<(), String> {
        let upf_seid = header.seid;
        log::info!("Handling Session Deletion Request for SEID {upf_seid:#x}");

        // Remove session
        let session_info = {
            let mut sessions = self.sessions.write().await;
            let removed = sessions.remove(&upf_seid);
            self.publish_session_count(&sessions);
            removed
        };
        // #1815: the session's TEIDs go back with it.
        if let Some(info) = &session_info {
            self.release_teids(info.rules.held_teids.iter().copied());
        }

        // Unknown SEID → Session Context Not Found (TS 29.244 7.5.7, cause 65)
        let session_info = match session_info {
            Some(info) => info,
            None => {
                log::warn!("Session Deletion for unknown SEID {upf_seid:#x} — rejecting");
                let resp_payload = build_failure_response(PfcpCause::SessionContextNotFound, None);
                let response = self.build_response(
                    pfcp_type::SESSION_DELETION_RESPONSE,
                    0,
                    header.sequence_number,
                    &resp_payload,
                    true,
                );
                self.reply(&response, src_addr)
                    .await
                    .map_err(|e| format!("Send error: {e}"))?;
                return Ok(());
            }
        };
        let smf_seid = session_info.smf_seid;
        let ue_ipv4 = session_info.ue_ipv4;

        // Final usage reports (TS 29.244 §7.5.7.2: Usage Report within Session
        // Deletion Response, with the TERMR trigger) from the data-plane URR
        // accounting state: #2301, taken when the response is sent, once the data
        // plane has removed the session ([`FinalUsage`]). Without a data-plane
        // session there are none.
        let final_usage = self
            .data_plane
            .read()
            .unwrap()
            .as_ref()
            .and_then(|dp| dp.sessions.find_by_seid(upf_seid))
            .map(|session| FinalUsage {
                session,
                smf_seid,
                sequence_number: header.sequence_number,
            });
        let resp_payload =
            build_session_deletion_response(pfcp_type::SESSION_DELETION_RESPONSE, &[]);

        let response = self.build_response(
            pfcp_type::SESSION_DELETION_RESPONSE,
            smf_seid,
            header.sequence_number,
            &resp_payload,
            true,
        );

        // #2287: removed from the data plane before it is answered (TS 29.244
        // §6.3.4.3: "deleted successfully"), so a CP function that reuses what the response released finds
        // nothing of this session still forwarding.
        let event = PfcpSessionEvent::SessionDeleted { upf_seid, ue_ipv4 };
        self.answer_once_applied(
            Some(event),
            Answer {
                response,
                to: src_addr,
                what: "Session Deletion Response",
                reports_follow: false,
                upf_seid,
                stop_reports: Vec::new(),
                final_usage,
            },
        )
        .await;

        log::info!("Session {upf_seid:#x} deleted");
        Ok(())
    }

    /// #2301 (R1 m1 on #2289), tests: stall the receive loop for `d` right after
    /// it hands a session event whose answer waits to the data plane, the window
    /// R1 forced with a 5 ms stall. Awaited, so a data plane stand-in runs in it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_send_stall_for_test(&self, d: Option<std::time::Duration>) {
        *self
            .send_stall_for_test
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = d;
    }

    /// #2287: the data plane reports which session events it has applied; from
    /// now on a Session Establishment, Modification or Deletion is answered only
    /// once its event is in effect (TS 29.244 §6.3.2.3, §6.3.3.3, §6.3.4.3).
    pub fn set_applied_events(&self, applied: AppliedEvents) {
        *self.applied.write().unwrap_or_else(|e| e.into_inner()) = Some(applied);
    }

    /// Send `event` to the data plane, counted ([`Self::events_sent`]). Returns
    /// its place in the channel, `None` when it could not be sent.
    async fn send_session_event(&self, event: PfcpSessionEvent) -> Option<u64> {
        let mut sent = self.events_sent.lock().await;
        if let Err(e) = self.session_tx.send(event).await {
            log::error!("Failed to send session event: {e}");
            return None;
        }
        *sent = sent.wrapping_add(1);
        Some(*sent)
    }

    /// #2287: send `event` to the data plane and `answer` once the event is in
    /// effect there, so a response is about a change in effect. TS 29.244 answers
    /// success when the rules "are stored and applied" (§6.3.2.3), the
    /// modifications "accepted and performed successfully" (§6.3.3.3), the session
    /// and its rules "deleted successfully" (§6.3.4.3). A CP function orders its
    /// requests on the responses (the SMF updates an I-UPF before the PSA it relays
    /// for, so the PSA's flushed buffer meets an I-UPF already forwarding);
    /// answering on receipt let the PSA's change overtake the I-UPF's.
    ///
    /// R45 M1: the answer is QUEUED, not awaited, so the receive loop reads on and
    /// a slow data plane delays only this response, never a Heartbeat or another
    /// request; [`Self::run`] sends it when the data plane's count reaches the
    /// event. Its request is pending in the duplicate cache meanwhile, so a
    /// retransmission is dropped rather than executed again (§6.4).
    ///
    /// Answered at once with no event, without a data plane reporting (a test
    /// reading the channel itself), or when the event could not be sent.
    async fn answer_once_applied(&self, event: Option<PfcpSessionEvent>, answer: Answer) {
        let reporting = self
            .applied
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        let event = match event {
            Some(event) if reporting => event,
            Some(event) => {
                let _ = self.send_session_event(event).await;
                return self.send_answer(&answer).await;
            }
            None => return self.send_answer(&answer).await,
        };
        // #2301 (R1 m1 on #2289): the answer is queued at the event's place BEFORE
        // the event reaches the data plane, under the lock that numbers the
        // events. A data plane already running elsewhere can then apply it and
        // raise its reports at any moment after the send, and each finds the
        // answer to wait behind; queued after the send, a preemption in between
        // let a report go first.
        let mut sent = self.events_sent.lock().await;
        let place = sent.wrapping_add(1);
        let (to, upf_seid) = (answer.to, answer.upf_seid);
        self.replies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .defer(to, &answer.response);
        self.deferred
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(DeferredAnswer {
                place,
                upf_seid,
                reports_follow: answer.reports_follow,
                answer: Some(answer),
                queued_at: std::time::Instant::now(),
                held: Vec::new(),
            });
        self.apply_wait.awaiting.fetch_add(1, Ordering::Relaxed);
        if let Err(e) = self.session_tx.send(event).await {
            drop(sent);
            log::error!("Failed to send session event: {e}");
            // Not sent, so never applied: taken back and answered at once, with
            // whatever was held behind it.
            let taken = {
                let mut q = self.deferred.lock().unwrap_or_else(|e| e.into_inner());
                q.iter()
                    .position(|d| d.place == place && d.upf_seid == upf_seid)
                    .and_then(|i| q.remove(i))
            };
            if let Some(mut d) = taken {
                self.apply_wait.awaiting.fetch_sub(1, Ordering::Relaxed);
                if let Some(answer) = d.answer.take() {
                    self.send_answer(&answer).await;
                }
                for h in d.held {
                    self.send_held_report(upf_seid, h).await;
                }
            }
            return;
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            let stall = *self
                .send_stall_for_test
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(d) = stall {
                tokio::time::sleep(d).await;
            }
        }
        *sent = place;
    }

    /// #2287: send the queued answers whose event the data plane has applied, in
    /// order, each followed by the Session Report Requests held behind it (R1 M1). A
    /// data plane that stopped reporting (its consumer ended) gets every queued
    /// answer sent, with a warning, and later requests answered at once.
    async fn send_applied_answers(&self, applied: &mut Option<tokio::sync::watch::Receiver<u64>>) {
        if applied.is_none() {
            *applied = self
                .applied
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|a| a.0.clone());
        }
        let Some(rx) = applied.as_mut() else {
            return;
        };
        let stopped = rx.has_changed().is_err();
        let upto = *rx.borrow_and_update();
        if stopped {
            // R1 m2: only the pair this receiver belongs to. A data plane reporting
            // through a newer pair keeps its answers waiting.
            let mut current = self.applied.write().unwrap_or_else(|e| e.into_inner());
            if current.as_ref().is_some_and(|a| a.0.same_channel(rx)) {
                *current = None;
            }
            drop(current);
            *applied = None;
        }
        loop {
            // Taken out of its entry, which stays at the front while it is sent.
            let next = {
                let mut q = self.deferred.lock().unwrap_or_else(|e| e.into_inner());
                match q.front_mut() {
                    Some(d) if stopped || d.place <= upto => {
                        d.answer.take().map(|answer| (d.place, d.queued_at, answer))
                    }
                    _ => None,
                }
            };
            let Some((place, queued_at, answer)) = next else {
                break;
            };
            self.apply_wait.awaiting.fetch_sub(1, Ordering::Relaxed);
            let waited = queued_at.elapsed();
            if place > upto {
                log::warn!(
                    "{} for SEID {:#x} sent without its change reported applied: the data \
                     plane stopped",
                    answer.what,
                    answer.upf_seid
                );
            } else {
                self.apply_wait.observe(waited);
                if waited > PFCP_T1_DURATION {
                    log::warn!(
                        "{} for SEID {:#x} waited {waited:?} for the data plane, longer than \
                         T1 ({PFCP_T1_DURATION:?}): the CP function has retransmitted",
                        answer.what,
                        answer.upf_seid
                    );
                }
            }
            self.send_answer(&answer).await;
            // R1 M1: then the reports held behind it, including any raised while it
            // was sent (its own QoS stop reports among them). The entry goes only
            // when none is left, under the lock a new report is attached under.
            loop {
                let held = {
                    let mut q = self.deferred.lock().unwrap_or_else(|e| e.into_inner());
                    match q.front_mut() {
                        Some(d) if !d.held.is_empty() => std::mem::take(&mut d.held),
                        Some(_) => {
                            q.pop_front();
                            break;
                        }
                        None => break,
                    }
                };
                for h in held {
                    self.send_held_report(answer.upf_seid, h).await;
                }
            }
        }
    }

    /// Send `a`'s response, then its QoS monitoring stop reports (§5.24.4.3).
    async fn send_answer(&self, a: &Answer) {
        // #2301: a Deletion's final usage, taken now that the session is out of the
        // data plane.
        let with_usage = a.final_usage.as_ref().map(|f| self.deletion_response(f));
        if let Err(e) = self
            .reply(with_usage.as_deref().unwrap_or(&a.response), a.to)
            .await
        {
            // `reply` recorded it first (#1851): the CP function's retransmission
            // is answered with it, as when the datagram is lost on the way.
            log::warn!(
                "{} for SEID {:#x} not sent ({e}); a retransmitted request is answered \
                 from the duplicate cache",
                a.what,
                a.upf_seid
            );
            return;
        }
        if !a.stop_reports.is_empty() {
            if let Err(e) = self
                .send_qos_monitoring_report(a.upf_seid, &a.stop_reports)
                .await
            {
                log::warn!("QoS monitoring stop report was NOT sent: {e}");
            }
        }
    }

    /// #2301: the Session Deletion Response with the session's final usage
    /// ([`FinalUsage`]), taken now.
    fn deletion_response(&self, f: &FinalUsage) -> Vec<u8> {
        let usage_reports = Self::usage_reports(
            f.session.take_urr_reports(None),
            UsageReportReason::Termination,
        );
        let payload =
            build_session_deletion_response(pfcp_type::SESSION_DELETION_RESPONSE, &usage_reports);
        self.build_response(
            pfcp_type::SESSION_DELETION_RESPONSE,
            f.smf_seid,
            f.sequence_number,
            &payload,
            true,
        )
    }

    /// #2287 (R45): how long responses waited for the data plane, for `/metrics`.
    pub fn apply_wait_handle(&self) -> Arc<ApplyWaitStats> {
        self.apply_wait.clone()
    }

    /// Attach the data plane so PFCP handlers can pull final URR counters
    /// for Session Deletion Responses.
    pub fn set_data_plane(&self, dp: Arc<crate::data_plane::DataPlane>) {
        *self.data_plane.write().unwrap() = Some(dp);
    }

    /// #1389: enable per GTP-U path QoS monitoring (GPQM, TS 29.244 §5.24.5).
    pub fn set_path_qos_monitoring(&self, enabled: bool) {
        self.gpqm.store(enabled, Ordering::Relaxed);
    }

    fn gpqm(&self) -> bool {
        self.gpqm.load(Ordering::Relaxed)
    }

    /// #1389 part 2: enable N6 delay measurement and reporting (UN6DM, TS 29.244
    /// §5.33.8).
    pub fn set_n6_delay_measurement(&self, enabled: bool) {
        self.un6dm.store(enabled, Ordering::Relaxed);
    }

    fn un6dm(&self) -> bool {
        self.un6dm.load(Ordering::Relaxed)
    }

    /// #1389 part 3: enable per QoS flow per UE QoS monitoring for packet delay
    /// (QFQM, TS 29.244 §5.24.4).
    pub fn set_qos_flow_monitoring(&self, enabled: bool) {
        self.qfqm.store(enabled, Ordering::Relaxed);
    }

    fn qfqm(&self) -> bool {
        self.qfqm.load(Ordering::Relaxed)
    }

    fn optional_features(&self) -> crate::n4_build::OptionalFeatures {
        crate::n4_build::OptionalFeatures {
            gpqm: self.gpqm(),
            un6dm: self.un6dm(),
            qfqm: self.qfqm(),
            macd: self.has_ethernet(),
        }
    }

    /// #3509: whether a network instance has Ethernet, and whether `network` has.
    fn has_ethernet(&self) -> bool {
        let dp = self.data_plane.read().unwrap();
        dp.as_ref().is_some_and(|dp| !dp.switches().is_empty())
    }

    fn has_ethernet_on(&self, network: &str) -> bool {
        let dp = self.data_plane.read().unwrap();
        dp.as_ref().is_some_and(|dp| dp.switch(network).is_some())
    }

    /// #1389 part 3: apply an establishment's or modification's SRR operations to
    /// the per QoS flow monitor, in `held_after`'s order (remove, create, update).
    /// Returns the stop reports of the monitoring that ended.
    fn apply_srrs(
        &self,
        upf_seid: u64,
        removed: &[u8],
        created: &[crate::n4_build::ParsedSrr],
        updated: &[crate::n4_build::ParsedSrr],
    ) -> Vec<crate::qos_flow_mon::SrrReport> {
        if removed.is_empty() && created.is_empty() && updated.is_empty() {
            return Vec::new();
        }
        let Some(dp) = self.data_plane.read().unwrap().clone() else {
            return Vec::new();
        };
        let now = std::time::Instant::now();
        let wall = std::time::SystemTime::now();
        let mut out = Vec::new();
        dp.with_qos_flow_monitor(|m| {
            for id in removed {
                out.extend(m.remove_srr(upf_seid, *id, wall));
            }
            for r in created {
                let controls = crate::qos_flow_mon::controls_of(&r.qos_controls, self.gpqm());
                if !controls.is_empty() {
                    log::info!(
                        "SEID {upf_seid:#x}: SRR {} provisions QoS monitoring of QFI(s) {:?}",
                        r.srr_id,
                        controls
                            .iter()
                            .flat_map(|c| c.qfis.clone())
                            .collect::<Vec<_>>()
                    );
                }
                // A Create of an SRR ID already held replaces it: what it measured
                // is reported, as for a removal.
                out.extend(m.remove_srr(upf_seid, r.srr_id, wall));
                m.create_srr(upf_seid, r.srr_id, controls, now, wall);
            }
            for r in updated {
                let controls = crate::qos_flow_mon::controls_of(&r.qos_controls, self.gpqm());
                out.extend(m.update_srr(upf_seid, r.srr_id, controls, now, wall));
            }
        });
        out
    }

    /// #1389 part 3: report per QoS flow QoS monitoring to the CP function in a
    /// PFCP Session Report Request (§5.24.4.3, Report Type SESR, Session Report
    /// IE per SRR), tracked for T1/N1 retransmission.
    pub async fn send_qos_monitoring_report(
        &self,
        upf_seid: u64,
        reports: &[crate::qos_flow_mon::SrrReport],
    ) -> Result<(), String> {
        if reports.is_empty() {
            return Err("no QoS monitoring reports".to_string());
        }
        let (smf_seid, smf_addr) = {
            let sessions = self.sessions.read().await;
            sessions.get(&upf_seid).map(|s| (s.smf_seid, s.smf_addr))
        }
        .ok_or_else(|| {
            // A monitor entry that outlived its PFCP session reports nothing
            // further (#1451 review m5).
            if let Some(dp) = self.data_plane.read().unwrap().clone() {
                dp.with_qos_flow_monitor(|m| m.remove_session(upf_seid));
            }
            format!("Session {upf_seid:#x} not found for a QoS monitoring report")
        })?;
        // A message stays well under the path MTU: 16 reports of at most ~50 octets.
        for chunk in reports.chunks(16) {
            let payload = crate::n4_build::build_qos_monitoring_session_report(chunk);
            self.send_and_track_report(
                upf_seid,
                smf_seid,
                smf_addr,
                &payload,
                "QoS Monitoring Report",
                ReportContent::default(),
            )
            .await?;
        }
        for (srr, r) in reports {
            let m = r.qos_monitoring_measurement;
            if m.packet_delay_measurement_failure {
                log::info!(
                    "QoS monitoring report to {smf_addr}: SEID {upf_seid:#x} SRR {srr} QFI {} \
                     packet delay measurement FAILURE",
                    r.qfi
                );
            } else {
                log::info!(
                    "QoS monitoring report to {smf_addr}: SEID {upf_seid:#x} SRR {srr} QFI {} \
                     DL {:?} ms UL {:?} ms RTT {:?} ms",
                    r.qfi,
                    m.downlink_packet_delay,
                    m.uplink_packet_delay,
                    m.round_trip_packet_delay
                );
            }
        }
        Ok(())
    }

    /// #1389 part 2: apply the N6 Delay Measurement Control Information of an
    /// Association Setup (`setup`: replaces everything) or Update Request
    /// (§5.33.8.2: per instance). Ignored unless UN6DM is enabled: a UPF that did
    /// not advertise the feature does not act on it.
    fn apply_n6_delay_control(&self, cp: &[u8], payload: &[u8], setup: bool) {
        if !self.un6dm() {
            return;
        }
        let values = crate::n4_build::n6_delay_control_values(payload);
        let Some(dp) = self.data_plane.read().unwrap().clone() else {
            return;
        };
        let mut all = dp.n6_delay.lock().unwrap();
        let m = all.of(cp);
        if setup {
            use nextgcore_pfcp::qos_monitoring::{N6DelayMeasurementControlInformation, TypedIe};
            let ies: Vec<_> = values
                .iter()
                .filter_map(
                    |v| match N6DelayMeasurementControlInformation::decode_value(v) {
                        Ok(ie) => Some(ie),
                        Err(e) => {
                            log::warn!("N6 Delay Measurement Control Information ignored: {e}");
                            None
                        }
                    },
                )
                .collect();
            m.configure(&ies);
        } else if !values.is_empty() {
            m.apply_update(&values);
        }
    }

    /// #1389 part 2: report N6 delay measurements to the CP function in PFCP
    /// Node Report Requests with N6DR (§5.33.8.3, §7.4.5.1), at most
    /// [`N6_REPORTS_PER_NODE_REPORT`] IEs each so a message stays well under the
    /// path MTU, each tracked for T1/N1 retransmission.
    pub async fn send_n6_delay_report(
        &self,
        cp: &[u8],
        reports: &[nextgcore_pfcp::qos_monitoring::N6DelayMeasurementReport],
    ) -> Result<(), String> {
        if reports.is_empty() {
            return Err("no N6 delay measurement reports".to_string());
        }
        for chunk in reports.chunks(N6_REPORTS_PER_NODE_REPORT) {
            let payload = crate::n4_build::build_n6_delay_node_report(&self.local_node_id, chunk);
            let peer = self.send_tracked_node_report(cp, &payload).await?;
            for r in chunk {
                let a = r.measurement_endpoint_address;
                let endpoint = a
                    .ipv4
                    .map(IpAddr::from)
                    .or(a.ipv6.map(IpAddr::from))
                    .map_or_else(|| "?".to_string(), |ip| ip.to_string());
                let t = r.measurement_reporting_type;
                let kind = [(t.per, "PER"), (t.evt, "EVT"), (t.ire, "IRE")]
                    .iter()
                    .filter(|(on, _)| *on)
                    .map(|(_, k)| *k)
                    .collect::<Vec<_>>()
                    .join("+");
                match (r.information, r.failure_information) {
                    (Some(i), _) => log::info!(
                        "N6 delay report to {peer}: endpoint {endpoint} {kind} avg {} ms \
                         min {:?} max {:?}",
                        i.average_packet_delay,
                        i.minimum_packet_delay,
                        i.maximum_packet_delay
                    ),
                    (None, f) => log::info!(
                        "N6 delay report to {peer}: endpoint {endpoint} {kind} FAILURE cause {:?}",
                        f.map(|f| f.cause)
                    ),
                }
            }
        }
        Ok(())
    }

    /// Send a UPF-initiated Node Report Request with `payload` to the CP function `cp`
    /// (its Node ID), tracked for T1/N1 retransmission. Returns the peer.
    async fn send_tracked_node_report(
        &self,
        cp: &[u8],
        payload: &[u8],
    ) -> Result<SocketAddr, String> {
        let associations = self.associations().await;
        let Some(peer) = associations
            .iter()
            .find(|a| a.node_id == cp)
            .map(|a| a.peer_addr)
        else {
            return Err("the PFCP association of the CP function that asked is gone".to_string());
        };
        let seq = self.alloc_seq();
        let message = self.build_response(pfcp_type::NODE_REPORT_REQUEST, 0, seq, payload, false);
        self.pending_reports.lock().await.insert(
            seq,
            PendingReport {
                message: message.clone(),
                dest: peer,
                upf_seid: 0,
                attempts: 0,
                last_sent: std::time::Instant::now(),
                content: ReportContent::default(),
            },
        );
        if let Err(e) = self.send_request(&message, peer).await {
            self.pending_reports.lock().await.remove(&seq);
            return Err(format!("Failed to send Node Report Request: {e}"));
        }
        Ok(peer)
    }

    /// #1389: apply the GTP-U Path QoS Control Information of an Association
    /// Setup or Update Request (§5.24.5.2). Ignored unless GPQM is enabled: a
    /// UPF that did not advertise the feature does not act on it.
    fn apply_path_qos_control(&self, cp: &[u8], payload: &[u8], replace_when_absent: bool) {
        if !self.gpqm() {
            return;
        }
        let controls = crate::n4_build::parse_gtpu_path_qos_control_information(payload);
        if controls.is_empty() && !replace_when_absent {
            return;
        }
        if let Some(dp) = self.data_plane.read().unwrap().as_ref() {
            dp.path_qos.lock().unwrap().of(cp).configure(&controls);
        }
        if !controls.is_empty() {
            log::info!(
                "GTP-U path QoS monitoring provisioned: {} control instance(s)",
                controls.len()
            );
        }
    }

    /// #1389: report GTP-U path QoS to the CP function in a PFCP Node Report
    /// Request (§5.24.5.2, §7.4.5.1), tracked for T1/N1 retransmission.
    pub async fn send_gtpu_path_qos_report(
        &self,
        cp: &[u8],
        reports: &[nextgcore_pfcp::qos_monitoring::GtpUPathQosReport],
    ) -> Result<(), String> {
        if reports.is_empty() {
            return Err("no GTP-U path QoS reports".to_string());
        }
        let payload =
            crate::n4_build::build_gtpu_path_qos_node_report(&self.local_node_id, reports);
        let peer = self.send_tracked_node_report(cp, &payload).await?;
        for r in reports {
            log::info!(
                "GTP-U path QoS report to {peer}: peer {:?}{:?} trigger {:?} avg {} ms",
                r.remote_gtpu_peer.ipv4,
                r.remote_gtpu_peer.ipv6,
                r.qos_report_trigger,
                r.qos_information
                    .first()
                    .map_or(0, |q| q.average_packet_delay)
            );
        }
        Ok(())
    }

    /// Handle an Association Update Request (TS 29.244 §7.4.4.3) from the
    /// associated CP function (#1389): acknowledged with the UP Function
    /// Features, and its GTP-U Path QoS Control Information applied. An update
    /// without one leaves the current monitoring as it is.
    async fn handle_association_update_request(
        &self,
        header: &ParsedPfcpHeader,
        payload: &[u8],
        src_addr: SocketAddr,
    ) -> Result<(), String> {
        let ies = ParsedIe::parse_all(payload);
        let node_id = ParsedIe::find_ie(&ies, pfcp_ie::NODE_ID).map(|ie| ie.value.clone());
        // §6.2.7.2.2: an Update from a Node ID with no established association is
        // answered "No established PFCP Association" (cause 72) and changes nothing
        // (#1417 review M1). Only the associated CP function may update it.
        let associated = match &node_id {
            Some(id) => self
                .association_of(src_addr, Some(id))
                .await
                .is_some_and(|a| &a.node_id == id),
            None => false,
        };
        let cause = match (&node_id, associated) {
            (None, _) => PfcpCause::MandatoryIeMissing,
            (Some(_), false) => {
                note_refusal(format_args!(
                    "PFCP Association Update Request from {src_addr} whose Node ID has no \
                     association with it: rejected (cause 72)"
                ));
                PfcpCause::NoEstablishedPfcpAssociation
            }
            (Some(id), true) => {
                self.apply_path_qos_control(id, payload, false);
                self.apply_n6_delay_control(id, payload, false);
                PfcpCause::RequestAccepted
            }
        };
        let mut resp_payload = crate::n4_build::build_association_update_response(
            &self.local_node_id,
            cause,
            self.optional_features(),
        );
        if cause == PfcpCause::MandatoryIeMissing {
            let mut offending = crate::n4_build::PfcpMessageBuilder::new();
            offending.add_u16(pfcp_ie::OFFENDING_IE, pfcp_ie::NODE_ID);
            resp_payload.extend_from_slice(&offending.build());
        }
        let response = self.build_response(
            pfcp_type::ASSOCIATION_UPDATE_RESPONSE,
            0,
            header.sequence_number,
            &resp_payload,
            false,
        );
        self.reply(&response, src_addr)
            .await
            .map_err(|e| format!("Send error: {e}"))?;
        Ok(())
    }

    /// Republish the session count from the map's own length.
    ///
    /// Takes the write guard so it can only be called from inside a critical section
    /// that already holds the map — which is the point: a projection computed
    /// outside the lock could publish a length the map no longer has. Assignment
    /// rather than increment/decrement for the same reason.
    fn publish_session_count(&self, sessions: &HashMap<u64, PfcpSessionInfo>) {
        self.session_count
            .store(sessions.len(), std::sync::atomic::Ordering::Relaxed);
    }

    /// A read handle on the live N4 session count, for `UpfContext::get_load`.
    ///
    /// Handed to the process-global context at start-up rather than read from it:
    /// this server owns the session store, and the context owning a *copy* is the
    /// two-stores-one-path shape #325 rejected.
    pub fn session_count_handle(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.session_count)
    }

    /// Collect final usage reports (TERMR trigger) from the data-plane URRs of a
    /// session still in the data plane. Tests only: a Session Deletion takes them
    /// from the session it holds, when it answers ([`FinalUsage`], #2301).
    #[cfg(test)]
    fn collect_final_usage_reports(&self, upf_seid: u64) -> Vec<crate::n4_build::UsageReport> {
        self.collect_usage_reports(upf_seid, None, UsageReportReason::Termination)
    }

    /// TAKE the usage of a session's URRs and build Usage Reports (#821).
    ///
    /// `only` restricts the set to named URR ids — which is what a Remove URR needs,
    /// so a modification reports the residual volume of the rules it is detaching and
    /// nothing else (#306). `None` means every URR on the session, for a deletion's
    /// final reports or a QAURR query.
    ///
    /// Resetting, as TS 29.244 §5.2.2.3.1 requires of every usage report ("reset its
    /// ongoing measurement counts"): a query reports the usage since the last report
    /// and starts a new measurement. It used to READ the counters, so a racing or later
    /// harvest re-reported the same bytes and a CP function summing reports billed
    /// them twice.
    fn collect_usage_reports(
        &self,
        upf_seid: u64,
        only: Option<&[u32]>,
        reason: UsageReportReason,
    ) -> Vec<crate::n4_build::UsageReport> {
        let dp = match self.data_plane.read().unwrap().clone() {
            Some(dp) => dp,
            None => return Vec::new(),
        };
        Self::usage_reports(dp.take_urr_reports(upf_seid, only), reason)
    }

    /// The Usage Reports of the URR usage `taken`, with the trigger of `reason`.
    fn usage_reports(
        taken: Vec<crate::data_plane::UrrReportEntry>,
        reason: UsageReportReason,
    ) -> Vec<crate::n4_build::UsageReport> {
        taken
            .into_iter()
            .map(|r| {
                let mut trigger = crate::n4_build::UsageReportTrigger::default();
                match reason {
                    // TS 29.244 §8.2.36: TERMR covers the removal of the URR as well
                    // as the termination of the session.
                    UsageReportReason::Termination => trigger.termination_report = true,
                    UsageReportReason::Immediate => trigger.immediate_report = true,
                }
                let times = report_time_ies(&r.times);
                crate::n4_build::UsageReport {
                    urr_id: r.urr_id,
                    ur_seqn: r.ur_seqn,
                    trigger,
                    volume_measurement: r.volume.then_some(crate::n4_build::VolumeMeasurement {
                        total_volume: Some(r.total_bytes),
                        uplink_volume: Some(r.ul_bytes),
                        downlink_volume: Some(r.dl_bytes),
                        total_packets: Some(r.total_pkts),
                        uplink_packets: Some(r.ul_pkts),
                        downlink_packets: Some(r.dl_pkts),
                    }),
                    start_time: times.0,
                    end_time: times.1,
                    duration_measurement: times.2,
                    time_of_first_packet: times.3,
                    time_of_last_packet: times.4,
                    query_urr_reference: None,
                    macs: Default::default(),
                }
            })
            .collect()
    }

    /// #1513: the Node Report `seq` was answered, `accepted` or not, or abandoned.
    /// Whether it was a path report (of whichever CP function, #2760).
    async fn path_report_answered(&self, seq: u32, accepted: bool) -> bool {
        let associations = self.associations.read().await;
        associations
            .iter()
            .any(|a| a.path_ledger.lock().unwrap().answered(seq, accepted))
    }

    /// #1513: when a re-report to a CP function is due, tell it the current user-plane
    /// path state, from the data plane's path table: every failed path, and every
    /// path it may hold as failed that has answered since. Nothing is sent when there
    /// is nothing to tell.
    async fn resend_path_state_if_due(&self) {
        let now = std::time::Instant::now();
        let due: Vec<_> = self
            .associations()
            .await
            .into_iter()
            .filter(|a| a.path_ledger.lock().unwrap().start_round(now))
            .collect();
        if due.is_empty() {
            return;
        }
        let Some(dp) = self.data_plane.read().unwrap().clone() else {
            return;
        };
        // The table is read under `path_send` (#1531 review M-1). A transition after
        // the read is reported live, which waits for this round's sends, so the
        // newer state always reaches the CP function last.
        let _sending = self.path_send.lock().await;
        let states = dp.path_table.read().unwrap().path_states();
        #[cfg(test)]
        {
            let hold = self.resend_hold.lock().unwrap().clone();
            if let Some((reached, proceed)) = hold {
                reached.notify_one();
                proceed.notified().await;
            }
        }
        let mut failed: Vec<IpAddr> = states
            .iter()
            .filter(|(_, failed)| **failed)
            .map(|(ip, _)| *ip)
            .collect();
        failed.sort();
        for association in due {
            let mut recovered: Vec<IpAddr> = {
                let ledger = association.path_ledger.lock().unwrap();
                ledger
                    .told_failed
                    .iter()
                    .filter(|ip| states.get(ip) == Some(&false))
                    .copied()
                    .collect()
            };
            recovered.sort();
            let of = |failure, paths| {
                let reports = <[IpAddr]>::chunks(paths, PATHS_PER_NODE_REPORT);
                reports.map(move |peers| (failure, peers))
            };
            for (failure, peers) in of(true, &failed).chain(of(false, &recovered)) {
                if let Err(e) = self
                    .send_path_report(&association, failure, peers, true)
                    .await
                {
                    log::warn!("User-plane path state for {peers:?} was NOT re-reported: {e}");
                }
            }
        }
    }

    /// Report N3/N9 user-plane path FAILURE or RECOVERY for `peers` to every CP
    /// function (#2760), each in a PFCP Node Report Request (#935, TS 29.244 §7.4.5.1), tracked for
    /// T1/N1 retransmission like a Session Report Request until its Node Report
    /// Response arrives. Without an association there is nobody to report to.
    pub async fn send_node_report(
        &self,
        failure: bool,
        peers: &[std::net::IpAddr],
    ) -> Result<(), String> {
        if peers.is_empty() {
            return Err("no peers to report".to_string());
        }
        let _sending = self.path_send.lock().await;
        let associations = self.associations().await;
        if associations.is_empty() {
            return Err("no PFCP association: no CP function to report the path to".to_string());
        }
        // One that cannot be reached does not keep the report from the others.
        let mut result = Ok(());
        for association in &associations {
            if let Err(e) = self
                .send_path_report(association, failure, peers, false)
                .await
            {
                result = Err(e);
            }
        }
        result
    }

    /// [`Self::send_node_report`] to one CP function, with `path_send` held; `resend`
    /// for a report of a re-report round.
    async fn send_path_report(
        &self,
        association: &PfcpAssociation,
        failure: bool,
        peers: &[std::net::IpAddr],
        resend: bool,
    ) -> Result<(), String> {
        let peer = association.peer_addr;
        let payload =
            crate::n4_build::build_node_report_request(&self.local_node_id, failure, peers);
        let seq = self.alloc_seq();
        let message = self.build_response(pfcp_type::NODE_REPORT_REQUEST, 0, seq, &payload, false);
        // #1513: recorded before it is sent, so its response always finds it.
        association
            .path_ledger
            .lock()
            .unwrap()
            .sent(seq, failure, peers, resend);
        self.pending_reports.lock().await.insert(
            seq,
            PendingReport {
                message: message.clone(),
                dest: peer,
                upf_seid: 0,
                attempts: 0,
                last_sent: std::time::Instant::now(),
                content: ReportContent::default(),
            },
        );
        if let Err(e) = self.send_request(&message, peer).await {
            self.pending_reports.lock().await.remove(&seq);
            association.path_ledger.lock().unwrap().answered(seq, false);
            return Err(format!("Failed to send Node Report Request: {e}"));
        }
        log::info!(
            "Sent Node Report Request to {peer}: user-plane path {} for {peers:?}",
            if failure { "FAILURE" } else { "RECOVERY" }
        );
        Ok(())
    }

    /// Send a Session Report Request carrying a Downlink Data Report
    /// (TS 29.244 7.5.8.2) when the first DL packet is buffered under a
    /// BUFF+NOCP FAR. One that is not delivered is raised again (#2749).
    pub async fn send_downlink_data_report(
        &self,
        upf_seid: u64,
        smf_seid: u64,
        pdr_id: u16,
        flow: crate::dl_buffer::Flow,
    ) -> Result<(), String> {
        let content = ReportContent {
            usage: Vec::new(),
            downlink: Some(flow),
        };
        self.try_downlink_data_report(upf_seid, smf_seid, pdr_id, content.clone())
            .await
            .inspect_err(|_| self.report_not_delivered(upf_seid, &content))
    }

    async fn try_downlink_data_report(
        &self,
        upf_seid: u64,
        smf_seid: u64,
        pdr_id: u16,
        content: ReportContent,
    ) -> Result<(), String> {
        let qfi = content.downlink.and_then(|flow| flow.1);
        let smf_addr = {
            let sessions = self.sessions.read().await;
            sessions.get(&upf_seid).map(|s| s.smf_addr)
        }
        .ok_or_else(|| format!("Session {upf_seid:#x} not found for DL data report"))?;

        let report = UserPlaneReport {
            report_type: ReportType {
                downlink_data_report: true,
                ..Default::default()
            },
            downlink_data_report: Some(DownlinkDataReport {
                pdr_id,
                downlink_data_service_info: qfi.map(|q| DownlinkDataServiceInfo {
                    ppi: None,
                    qfi: Some(q),
                }),
            }),
            ..Default::default()
        };

        let payload = build_session_report_request(pfcp_type::SESSION_REPORT_REQUEST, &report);
        self.send_and_track_report(
            upf_seid,
            smf_seid,
            smf_addr,
            &payload,
            "Downlink Data Report",
            content,
        )
        .await?;
        log::info!(
            "Sent Downlink Data Report to {smf_addr}: SEID=0x{upf_seid:x}, PDR={pdr_id}, QFI={qfi:?}"
        );
        Ok(())
    }

    /// Send a Session Report Request carrying an Error Indication Report
    /// (TS 29.244 7.5.8.4) after a GTP-U Error Indication was received on a
    /// DL tunnel.
    pub async fn send_error_indication_report(
        &self,
        upf_seid: u64,
        smf_seid: u64,
        remote_teid: u32,
        peer: Option<IpAddr>,
    ) -> Result<(), String> {
        let smf_addr = {
            let sessions = self.sessions.read().await;
            sessions.get(&upf_seid).map(|s| s.smf_addr)
        }
        .ok_or_else(|| format!("Session {upf_seid:#x} not found for error indication report"))?;

        let report = UserPlaneReport {
            report_type: ReportType {
                error_indication_report: true,
                ..Default::default()
            },
            error_indication_report: Some(ErrorIndicationReport {
                // §7.5.8.4 / §8.2.3: the Remote F-TEID carries the peer's address
                // in its own family, so an IPv6 gNB is reported as V6 (#985).
                remote_f_teid: FTeid {
                    teid: remote_teid,
                    ipv4: match peer {
                        Some(IpAddr::V4(a)) => Some(a),
                        _ => None,
                    },
                    ipv6: match peer {
                        Some(IpAddr::V6(a)) => Some(a),
                        _ => None,
                    },
                    choose: false,
                    choose_id: None,
                },
            }),
            ..Default::default()
        };

        let payload = build_session_report_request(pfcp_type::SESSION_REPORT_REQUEST, &report);
        self.send_and_track_report(
            upf_seid,
            smf_seid,
            smf_addr,
            &payload,
            "Error Indication Report",
            ReportContent::default(),
        )
        .await?;
        log::info!(
            "Sent Error Indication Report to {smf_addr}: SEID=0x{upf_seid:x}, TEID=0x{remote_teid:x}"
        );
        Ok(())
    }

    /// Take the reports due on one session and send them, while the session is held
    /// in the PFCP table (#821).
    ///
    /// The take happens UNDER `sessions.read()`, and the request is registered and on
    /// the wire before that guard is released. A Session Deletion needs
    /// `sessions.write()`, so it either ran first -- the session is gone, nothing is
    /// taken here, and its TERMR carries every byte -- or waits until this report is
    /// sent, and its TERMR carries only what came after. Before, the harvest took the
    /// usage with no such ordering; a deletion in between made the send fail with
    /// "session not found" and the taken usage was in no report.
    ///
    /// A report that cannot be sent hands its usage back (#780 m2).
    pub async fn send_due_urr_reports(
        &self,
        upf_seid: u64,
        smf_seid: u64,
    ) -> Result<usize, String> {
        let sessions = self.sessions.read().await;
        self.send_due_urr_reports_held(&sessions, upf_seid, smf_seid)
            .await
    }

    /// The body of [`Self::send_due_urr_reports`], run while the caller holds the
    /// session table: the take, the send and -- on failure -- the restore all complete
    /// before the guard can be released (#842 review). Restoring after the release let
    /// a deletion waiting on the table build its TERMR in between and miss the bytes.
    async fn send_due_urr_reports_held(
        &self,
        sessions: &HashMap<u64, PfcpSessionInfo>,
        upf_seid: u64,
        smf_seid: u64,
    ) -> Result<usize, String> {
        let Some(smf_addr) = sessions.get(&upf_seid).map(|s| s.smf_addr) else {
            return Ok(0);
        };
        let dp = self.data_plane.read().unwrap().clone();
        let Some(dp) = dp else {
            return Ok(0);
        };
        let reports = dp.take_due_urr_reports(upf_seid);
        if reports.is_empty() {
            return Ok(0);
        }
        let n = reports.len();
        match self
            .send_urr_report_to(upf_seid, smf_seid, smf_addr, reports.clone())
            .await
        {
            Ok(()) => Ok(n),
            Err(e) => {
                dp.restore_urr_usage(&reports);
                Err(e)
            }
        }
    }

    /// Send a PFCP Session Report Request for URR usage reports already taken.
    pub async fn send_urr_report(
        &self,
        upf_seid: u64,
        smf_seid: u64,
        reports: Vec<crate::data_plane::UrrReportEntry>,
    ) -> Result<(), String> {
        // Look up the SMF address from the session
        let smf_addr = {
            let sessions = self.sessions.read().await;
            sessions.get(&upf_seid).map(|s| s.smf_addr)
        };

        let smf_addr = match smf_addr {
            Some(addr) => addr,
            None => {
                return Err(format!("Session {upf_seid:#x} not found for URR report"));
            }
        };
        self.send_urr_report_to(upf_seid, smf_seid, smf_addr, reports)
            .await
    }

    async fn send_urr_report_to(
        &self,
        upf_seid: u64,
        smf_seid: u64,
        smf_addr: SocketAddr,
        reports: Vec<crate::data_plane::UrrReportEntry>,
    ) -> Result<(), String> {
        // Build usage reports
        let usage_reports: Vec<crate::n4_build::UsageReport> = reports
            .iter()
            .map(|r| {
                // #80: the trigger the report CARRIES, from the reason it was
                // generated. This used to hardcode `volume_threshold = true` on every
                // report, so a periodic report went out mislabelled as a threshold
                // report and a quota exhaustion could not be expressed at all -- a CP
                // function reading the trigger to decide whether to top a subscriber up
                // was being told the wrong thing (TS 29.244 §8.2.19).
                use crate::data_plane::UrrReportReason;
                let trigger = match r.trigger {
                    UrrReportReason::VolumeThreshold => crate::n4_build::UsageReportTrigger {
                        volume_threshold: true,
                        ..Default::default()
                    },
                    UrrReportReason::TimeThreshold => crate::n4_build::UsageReportTrigger {
                        time_threshold: true,
                        ..Default::default()
                    },
                    UrrReportReason::Periodic => crate::n4_build::UsageReportTrigger {
                        periodic_reporting: true,
                        ..Default::default()
                    },
                    UrrReportReason::VolumeQuota => crate::n4_build::UsageReportTrigger {
                        volume_quota: true,
                        ..Default::default()
                    },
                    UrrReportReason::TimeQuota => crate::n4_build::UsageReportTrigger {
                        time_quota: true,
                        ..Default::default()
                    },
                    UrrReportReason::MacAddresses => Default::default(),
                };
                let trigger = crate::n4_build::UsageReportTrigger {
                    mac_addresses_reporting: !r.macs.is_empty(),
                    ..trigger
                };

                let times = report_time_ies(&r.times);
                crate::n4_build::UsageReport {
                    urr_id: r.urr_id,
                    ur_seqn: r.ur_seqn,
                    trigger,
                    volume_measurement: r.volume.then_some(crate::n4_build::VolumeMeasurement {
                        total_volume: Some(r.total_bytes),
                        uplink_volume: Some(r.ul_bytes),
                        downlink_volume: Some(r.dl_bytes),
                        total_packets: Some(r.total_pkts),
                        uplink_packets: Some(r.ul_pkts),
                        downlink_packets: Some(r.dl_pkts),
                    }),
                    start_time: times.0,
                    end_time: times.1,
                    duration_measurement: times.2,
                    time_of_first_packet: times.3,
                    time_of_last_packet: times.4,
                    query_urr_reference: None,
                    macs: r.macs.clone(),
                }
            })
            .collect();

        let user_plane_report = UserPlaneReport {
            report_type: crate::n4_build::ReportType {
                usage_report: true,
                ..Default::default()
            },
            usage_reports,
            ..Default::default()
        };

        let payload =
            build_session_report_request(pfcp_type::SESSION_REPORT_REQUEST, &user_plane_report);

        self.send_and_track_report(
            upf_seid,
            smf_seid,
            smf_addr,
            &payload,
            "Session Report Request (URR)",
            ReportContent {
                usage: reports.clone(),
                downlink: None,
            },
        )
        .await?;

        log::info!(
            "Sent Session Report Request to {smf_addr} for SEID={upf_seid:#x} ({} URR reports)",
            reports.len()
        );
        Ok(())
    }

    /// Send a Session Report Request the instant a Volume/Time Quota is exhausted
    /// (#80, TS 29.244 §5.2.2.2.2, §8.2.19).
    ///
    /// Distinct from [`Self::send_urr_report`] because it is driven by a data-plane
    /// EVENT rather than by the harvest. It TAKES the URR's usage, as every usage report
    /// must (§5.2.2.3.1, #821), so the next report does not carry the same bytes again.
    ///
    /// The take and the send happen while the session is held in the PFCP table (#842
    /// review), as in [`Self::send_due_urr_reports`]: a Session Deletion either ran
    /// first -- nothing is taken and its TERMR carries everything -- or runs after this
    /// report is on the wire. Releasing the table before the take let a deletion's TERMR
    /// miss the bytes this report then sent for a session the SMF had already deleted.
    ///
    /// It also does not clear the exhaustion latch: a report is an announcement, not a
    /// grant. Only the CP function provisioning more quota (an Update URR) resumes
    /// forwarding.
    pub async fn send_quota_exhausted_report(
        &self,
        upf_seid: u64,
        smf_seid: u64,
        urr_id: u32,
    ) -> Result<(), String> {
        let sessions = self.sessions.read().await;
        let smf_addr = sessions
            .get(&upf_seid)
            .map(|s| s.smf_addr)
            .ok_or_else(|| format!("Session {upf_seid:#x} not found for quota report"))?;

        // The live counters and the trigger, read off the URR that latched. Without the
        // data plane attached there is nothing to read, which is not an error: a UPF
        // running with `--no-dataplane` has no forwarding path to have exhausted a quota
        // on, so the event cannot arise.
        // Cloned out of the guard immediately: the guard is a std lock and must not be
        // held across the `.await` below.
        let dp = self.data_plane.read().unwrap().clone();
        let Some(dp) = dp else {
            return Err("no data plane attached; cannot read URR counters".to_string());
        };
        let Some(report) = dp.urr_report_take(upf_seid, urr_id) else {
            return Err(format!(
                "URR {urr_id} not found on SEID {upf_seid:#x} for quota report"
            ));
        };

        let trigger = match report.trigger {
            crate::data_plane::UrrReportReason::TimeQuota => crate::n4_build::UsageReportTrigger {
                time_quota: true,
                ..Default::default()
            },
            // VOLQU for a volume quota, and for anything else: this path is only
            // reached from a quota exhaustion, so a VOLTH/PERIO reason here would mean
            // the latch and the provisioned values disagree — reported as the volume
            // quota it was rather than silently as a threshold.
            _ => crate::n4_build::UsageReportTrigger {
                volume_quota: true,
                ..Default::default()
            },
        };

        let times = report_time_ies(&report.times);
        let user_plane_report = UserPlaneReport {
            report_type: crate::n4_build::ReportType {
                usage_report: true,
                ..Default::default()
            },
            usage_reports: vec![crate::n4_build::UsageReport {
                urr_id,
                ur_seqn: report.ur_seqn,
                trigger,
                volume_measurement: Some(crate::n4_build::VolumeMeasurement {
                    total_volume: Some(report.total_bytes),
                    uplink_volume: Some(report.ul_bytes),
                    downlink_volume: Some(report.dl_bytes),
                    total_packets: Some(report.total_pkts),
                    uplink_packets: Some(report.ul_pkts),
                    downlink_packets: Some(report.dl_pkts),
                }),
                start_time: times.0,
                end_time: times.1,
                duration_measurement: times.2,
                time_of_first_packet: times.3,
                time_of_last_packet: times.4,
                query_urr_reference: None,
                macs: Default::default(),
            }],
            ..Default::default()
        };

        let payload =
            build_session_report_request(pfcp_type::SESSION_REPORT_REQUEST, &user_plane_report);
        self.send_and_track_report(
            upf_seid,
            smf_seid,
            smf_addr,
            &payload,
            "Session Report Request (quota exhausted)",
            ReportContent {
                usage: vec![report.clone()],
                downlink: None,
            },
        )
        .await
        .inspect_err(|_| {
            // #821: the usage was TAKEN for this report; not sent, it goes back, and the
            // report flag is re-raised so the harvest reports the exhaustion instead.
            dp.restore_urr_usage(std::slice::from_ref(&report));
            if let Some(urr) = dp
                .sessions
                .find_by_seid(upf_seid)
                .and_then(|s| s.urrs.read().unwrap().get(&urr_id).cloned())
            {
                urr.threshold_exceeded
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        })?;
        log::info!(
            "Sent quota-exhausted Usage Report to {smf_addr} for SEID={upf_seid:#x} URR={urr_id} \
             ({}B total) — matching traffic is being dropped (TS 29.244 §5.2.2.2.2)",
            report.total_bytes
        );
        drop(sessions);
        Ok(())
    }

    /// Build a Session Report Request from a pre-built payload, send it, and
    /// register it for T1/N1 retransmission (TS 29.244 §7.2.2.3). The request
    /// is removed from the pending set when the matching Session Report
    /// Response arrives (see `handle_message`) or abandoned after N1 retries
    /// (see `retransmit_pending_reports`).
    ///
    /// #2287 (R1 M1): while an answer about `upf_seid` waits for the data plane,
    /// the report waits behind it ([`HeldReport`]) and is sent right after it, so a
    /// response still precedes the reports its change triggers. `Ok` then means
    /// queued; a held report that cannot be sent stays pending, so T1 retransmits
    /// it and N1 gives its usage back, as for a lost one.
    async fn send_and_track_report(
        &self,
        upf_seid: u64,
        smf_seid: u64,
        smf_addr: SocketAddr,
        payload: &[u8],
        what: &str,
        content: ReportContent,
    ) -> Result<(), String> {
        {
            let mut q = self.deferred.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(d) = q
                .iter_mut()
                .rev()
                .find(|d| d.upf_seid == upf_seid && d.reports_follow)
            {
                d.held.push(HeldReport {
                    smf_seid,
                    smf_addr,
                    payload: payload.to_vec(),
                    what: what.to_string(),
                    content,
                });
                log::debug!(
                    "{what} for SEID {upf_seid:#x} held behind the response that is waiting \
                     for the data plane"
                );
                return Ok(());
            }
        }
        self.transmit_report(upf_seid, smf_seid, smf_addr, payload, content, false)
            .await
            .map_err(|e| format!("Failed to send {what}: {e}"))
    }

    /// #2287 (R1 M1): send a report that waited behind an answer. Not sent, it
    /// stays pending: T1 retransmits it and N1 gives its usage back.
    async fn send_held_report(&self, upf_seid: u64, h: HeldReport) {
        if let Err(e) = self
            .transmit_report(
                upf_seid, h.smf_seid, h.smf_addr, &h.payload, h.content, true,
            )
            .await
        {
            log::warn!(
                "{} for SEID {upf_seid:#x} not sent ({e}); T1 retransmits it",
                h.what
            );
        }
    }

    /// Register a Session Report Request for T1/N1 (§7.2.2.3) and send it. One that
    /// cannot be sent stays pending when `keep_unsent` (a report held behind an
    /// answer, whose caller was told it was queued, [`Self::send_held_report`]);
    /// otherwise it is dropped and its caller gets the error.
    async fn transmit_report(
        &self,
        upf_seid: u64,
        smf_seid: u64,
        smf_addr: SocketAddr,
        payload: &[u8],
        content: ReportContent,
        keep_unsent: bool,
    ) -> std::io::Result<()> {
        let seq = self.alloc_seq();
        let message = self.build_response(
            pfcp_type::SESSION_REPORT_REQUEST,
            smf_seid,
            seq,
            payload,
            true,
        );

        // Register BEFORE sending so a fast response cannot race the insert.
        {
            let mut pending = self.pending_reports.lock().await;
            pending.insert(
                seq,
                PendingReport {
                    message: message.clone(),
                    dest: smf_addr,
                    upf_seid,
                    attempts: 0,
                    last_sent: std::time::Instant::now(),
                    content,
                },
            );
        }

        if let Err(e) = self.send_request(&message, smf_addr).await {
            // Send failed outright: drop the pending entry, nothing to retry on,
            // unless its caller has already been told it is on its way.
            if !keep_unsent {
                self.pending_reports.lock().await.remove(&seq);
            }
            return Err(e);
        }
        Ok(())
    }

    /// Retransmit any Session Report Requests whose T1 timer has expired and
    /// abandon those that have exhausted N1 retransmissions (TS 29.244
    /// §7.2.2.3). Called periodically from the server run loop.
    async fn retransmit_pending_reports(&self) {
        // Collect work under the lock, then send without holding it.
        let now = std::time::Instant::now();
        let mut to_send: Vec<(u32, Vec<u8>, SocketAddr)> = Vec::new();
        let mut gave_up: Vec<(u32, u64, ReportContent)> = Vec::new();
        {
            let mut pending = self.pending_reports.lock().await;
            pending.retain(|&seq, p| {
                if now.duration_since(p.last_sent) < PFCP_T1_DURATION {
                    return true; // T1 not yet expired
                }
                if p.attempts >= PFCP_N1_MAX_RETRANSMIT {
                    // N1 exhausted: give up on this request.
                    gave_up.push((seq, p.upf_seid, std::mem::take(&mut p.content)));
                    return false;
                }
                p.attempts += 1;
                p.last_sent = now;
                to_send.push((seq, p.message.clone(), p.dest));
                true
            });
        }
        for (seq, msg, dest) in to_send {
            match self.send_request(&msg, dest).await {
                Ok(_) => log::warn!(
                    "Retransmitting Session Report Request (seq={seq}) to {dest} (T1 expired)"
                ),
                Err(e) => log::error!("Failed to retransmit Session Report (seq={seq}): {e}"),
            }
        }
        for (seq, upf_seid, content) in gave_up {
            // #1513: an abandoned path report was not delivered either.
            self.path_report_answered(seq, false).await;
            log::error!(
                "Session Report Request (seq={seq}, SEID=0x{upf_seid:x}) abandoned after {} retransmissions (N1) — peer unresponsive",
                PFCP_N1_MAX_RETRANSMIT
            );
            // #780 review m2: no response after N1+1 transmissions, so the CP function
            // has not acknowledged this usage. It goes back to its URRs and rides on the
            // next report rather than vanishing. (The opposite risk -- a request that
            // arrived but whose every response was lost -- is the less likely of the
            // two, and an over-report is visible to the CP function where a dropped one
            // is not.)
            self.report_not_delivered(upf_seid, &content);
        }
    }

    /// Number of Session Report Requests currently awaiting a response
    /// (test/diagnostic accessor).
    pub async fn pending_report_count(&self) -> usize {
        self.pending_reports.lock().await.len()
    }

    /// #3563: what the framed routes of `pdis`, of a request from `from`, are checked against;
    /// `None` when there are none.
    async fn surroundings<'a>(
        &self,
        mut pdis: impl Iterator<Item = (u16, &'a crate::n4_build::ParsedPdi)>,
        from: SocketAddr,
    ) -> Option<crate::framed_routes::Surroundings> {
        if !pdis.any(|(_, pdi)| !pdi.framed_routes.is_empty()) {
            return None;
        }
        let associations = self.associations.read().await;
        let mut n4: Vec<IpAddr> = associations.iter().flat_map(|a| a.addrs.clone()).collect();
        drop(associations);
        n4.push(from.ip());
        let mut near = match self.data_plane.read().unwrap().as_ref() {
            Some(dp) => dp.surroundings(),
            None => Default::default(),
        };
        near.peers.extend(n4);
        Some(near)
    }

    /// #3563: refuse an establishment for a framed route.
    async fn refuse_framed_route(
        &self,
        smf_seid: u64,
        sequence_number: u32,
        refusal: &crate::framed_routes::Refusal,
        to: SocketAddr,
    ) -> Result<(), String> {
        log::warn!(
            "Session Establishment from {to}: PDR {} has {}; refused",
            refusal.pdr_id,
            refusal.why
        );
        let body = framed_route_failure(refusal).response_body();
        let response = self.establishment_refusal(smf_seid, sequence_number, &body);
        self.reply(&response, to)
            .await
            .map_err(|e| format!("Send error: {e}"))?;
        Ok(())
    }

    /// Build PFCP response message
    /// A Session Establishment Response refusing the request: the Node ID, which
    /// Table 7.5.3.1-1 makes mandatory in every one ("M"), then `body` (the Cause
    /// and its Offending IE or Failed Rule ID). Every refusal goes through here,
    /// so none leaves the Node ID out; the accepted response is
    /// [`build_session_establishment_response`]'s.
    fn establishment_refusal(&self, seid: u64, seq: u32, body: &[u8]) -> Vec<u8> {
        let mut payload = crate::n4_build::PfcpMessageBuilder::new();
        payload.add_node_id(&self.local_node_id);
        let mut payload = payload.build();
        payload.extend_from_slice(body);
        self.build_response(
            pfcp_type::SESSION_ESTABLISHMENT_RESPONSE,
            seid,
            seq,
            &payload,
            true,
        )
    }

    fn build_response(
        &self,
        msg_type: u8,
        seid: u64,
        seq: u32,
        payload: &[u8],
        seid_present: bool,
    ) -> Vec<u8> {
        let mut response = Vec::with_capacity(16 + payload.len());

        // Flags: version=1, SEID present flag
        let flags = if seid_present { 0x21 } else { 0x20 };
        response.push(flags);
        response.push(msg_type);

        // Length (will be calculated)
        let length = if seid_present {
            12 + payload.len() as u16
        } else {
            4 + payload.len() as u16
        };
        response.extend_from_slice(&length.to_be_bytes());

        // SEID if present
        if seid_present {
            response.extend_from_slice(&seid.to_be_bytes());
        }

        // Sequence number (3 bytes) + spare
        response.extend_from_slice(&seq.to_be_bytes()[1..4]);
        response.push(0); // spare

        // Payload
        response.extend_from_slice(payload);

        response
    }
}

#[cfg(test)]
impl PfcpServer {
    /// Test hook (#1513): make a scheduled path state re-report due now (avoids
    /// waiting the real T1). Returns whether one was scheduled.
    fn test_path_resend_now(&self) -> bool {
        let mut scheduled = false;
        for a in self.test_associations() {
            let mut ledger = a.path_ledger.lock().unwrap();
            if ledger.resend_at.is_some() {
                ledger.resend_at = Some(std::time::Instant::now());
                scheduled = true;
            }
        }
        scheduled
    }

    /// Test hook: the associations, from code that is not async.
    fn test_associations(&self) -> Vec<Arc<PfcpAssociation>> {
        loop {
            if let Ok(a) = self.associations.try_read() {
                return a.clone();
            }
            std::thread::yield_now();
        }
    }

    /// Test hook: the only association.
    fn test_association(&self) -> Arc<PfcpAssociation> {
        let all = self.test_associations();
        assert_eq!(all.len(), 1, "one association");
        all[0].clone()
    }

    /// Test hook (#1513): path reports awaiting their response.
    fn test_path_in_flight(&self) -> usize {
        self.test_associations()
            .iter()
            .map(|a| a.path_ledger.lock().unwrap().in_flight.len())
            .sum()
    }

    /// Test hook (#1513): the peers a CP function may hold as failed.
    fn test_told_failed(&self) -> Vec<IpAddr> {
        let mut v: Vec<IpAddr> = Vec::new();
        for a in self.test_associations() {
            v.extend(a.path_ledger.lock().unwrap().told_failed.iter());
        }
        v.sort();
        v
    }

    /// Test hook: insert a session so UPF-initiated reports can resolve the
    /// CP function (SMF) address.
    async fn test_insert_session(&self, info: PfcpSessionInfo) {
        let mut sessions = self.sessions.write().await;
        sessions.insert(info.upf_seid, info);
        self.publish_session_count(&sessions);
    }

    /// Test hook: force every pending report's T1 timer to be considered
    /// expired so the next `retransmit_pending_reports` acts immediately
    /// (avoids waiting the real multi-second T1 window).
    async fn test_expire_pending_t1(&self) {
        let past = std::time::Instant::now() - PFCP_T1_DURATION - std::time::Duration::from_secs(1);
        let mut pending = self.pending_reports.lock().await;
        for p in pending.values_mut() {
            p.last_sent = past;
        }
    }

    /// Test hook: the sequence number of the single pending report (panics if
    /// not exactly one).
    async fn test_only_pending_seq(&self) -> u32 {
        let pending = self.pending_reports.lock().await;
        assert_eq!(pending.len(), 1, "expected exactly one pending report");
        *pending.keys().next().unwrap()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    // ------------------------------------------------------------------
    // Strict-peer test harness: a real PfcpServer on localhost plus a fake
    // SMF socket that sends raw PFCP messages and inspects the responses.
    // ------------------------------------------------------------------

    async fn spawn_test_server() -> (
        Arc<PfcpServer>,
        UdpSocket,
        SocketAddr,
        mpsc::Receiver<PfcpSessionEvent>,
    ) {
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel(32);
        let server = Arc::new(
            PfcpServer::new("127.0.0.1:0".parse().unwrap(), shutdown, tx)
                .await
                .unwrap(),
        );
        server.set_n3_ipv4(Some(Ipv4Addr::LOCALHOST));
        // The test SMF's host and its Node ID address (fail closed, #968).
        server.set_allowed_peers(PeerAllowlist::parse("127.0.0.1, 127.0.0.9").unwrap());
        let server_addr = server.socket.local_addr().unwrap();
        let smf_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv = server.clone();
        tokio::spawn(async move { srv.run().await });
        (server, smf_sock, server_addr, rx)
    }

    fn encode_pfcp(msg_type: u8, seid: Option<u64>, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::new();
        match seid {
            Some(seid) => {
                pkt.push(0x21);
                pkt.push(msg_type);
                pkt.extend_from_slice(&((12 + payload.len()) as u16).to_be_bytes());
                pkt.extend_from_slice(&seid.to_be_bytes());
            }
            None => {
                pkt.push(0x20);
                pkt.push(msg_type);
                pkt.extend_from_slice(&((4 + payload.len()) as u16).to_be_bytes());
            }
        }
        pkt.extend_from_slice(&seq.to_be_bytes()[1..4]);
        pkt.push(0);
        pkt.extend_from_slice(payload);
        pkt
    }

    async fn exchange(sock: &UdpSocket, server: SocketAddr, pkt: &[u8]) -> Vec<u8> {
        sock.send_to(pkt, server).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .expect("server must respond")
                .unwrap();
        buf.truncate(len);
        buf
    }

    fn response_cause(resp: &[u8]) -> u8 {
        let (header, payload) = ParsedPfcpHeader::parse(resp).unwrap();
        let _ = header;
        let ies = ParsedIe::parse_all(payload);
        ParsedIe::find_ie(&ies, pfcp_ie::CAUSE)
            .and_then(|ie| ie.value.first().copied())
            .unwrap_or(0)
    }

    fn build_association_setup_request_payload(rts: Option<u32>) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        if let Some(rts) = rts {
            b.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, rts);
        }
        b.build()
    }

    /// **#2287 (R45 M1).** With a data plane that reports what it applied, a
    /// Session Establishment's response WAITS (queued, the loop reading on) and
    /// goes out once its event is marked applied. When the data plane stops
    /// reporting (its consumer ended), the waiting response goes out anyway, and
    /// later requests are answered at once, as with no reporting data plane.
    ///
    /// REVERT-VERIFIED: with `send_applied_answers` not sending on a stopped data
    /// plane, this fails at "the data plane stopped"; with it not observing the
    /// wait, at "the wait is observed for /metrics".
    #[tokio::test]
    async fn a_waiting_response_goes_out_when_applied_or_when_the_data_plane_stops_2287() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let (events_applied, applied) = applied_events();
        server.set_applied_events(applied);
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        /// Each on its own SMF-named TEID (`cp_seid`'s low 32 bits): two sessions
        /// cannot share one (#1834).
        fn establishment(seq: u32, cp_seid: u64) -> Vec<u8> {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
            b.add_f_seid(&crate::n4_build::FSeid {
                seid: cp_seid,
                ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
                ipv6: None,
            });
            b.add_tlv(
                pfcp_ie::CREATE_PDR,
                &pdr_body_on(1, 100, 1, 1, 1, cp_seid as u32),
            );
            b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
            b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 5));
            b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, None, None, None));
            encode_pfcp(50, Some(0), seq, &b.build())
        }
        async fn event(rx: &mut mpsc::Receiver<PfcpSessionEvent>) -> Option<PfcpSessionEvent> {
            tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                .await
                .ok()
                .flatten()
        }
        async fn answered(smf: &UdpSocket) -> Option<Vec<u8>> {
            let mut buf = vec![0u8; 4096];
            let (n, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                    .await
                    .ok()?
                    .ok()?;
            buf.truncate(n);
            Some(buf)
        }
        /// Whether `n` responses wait for the data plane, within a second.
        async fn awaiting(server: &PfcpServer, n: usize) -> bool {
            for _ in 0..200 {
                if server.apply_wait.awaiting() == n {
                    return true;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            false
        }

        // Applied: answered.
        smf.send_to(&establishment(2, 0x22_87), addr).await.unwrap();
        assert!(
            matches!(
                event(&mut rx).await,
                Some(PfcpSessionEvent::SessionEstablished { .. })
            ),
            "the establishment is sent to the data plane"
        );
        assert!(
            awaiting(&server, 1).await,
            "the response waits for the data plane"
        );
        events_applied.mark_applied();
        let resp = answered(&smf).await.expect("answered once applied");
        assert_eq!(resp[1], pfcp_type::SESSION_ESTABLISHMENT_RESPONSE);
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert!(awaiting(&server, 0).await);
        assert_eq!(
            server.apply_wait.count.load(Ordering::Relaxed),
            1,
            "the wait is observed for /metrics"
        );

        // The data plane stops before applying the next one.
        smf.send_to(&establishment(3, 0x22_88), addr).await.unwrap();
        assert!(
            event(&mut rx).await.is_some(),
            "the establishment is sent to the data plane"
        );
        assert!(
            awaiting(&server, 1).await,
            "the response waits for the data plane"
        );
        drop(events_applied);
        let resp = answered(&smf)
            .await
            .expect("the data plane stopped: the waiting response goes out");
        assert_eq!(resp[1], pfcp_type::SESSION_ESTABLISHMENT_RESPONSE);
        assert!(awaiting(&server, 0).await);

        // From then on answered at once.
        smf.send_to(&establishment(4, 0x22_89), addr).await.unwrap();
        let resp = answered(&smf)
            .await
            .expect("answered at once without a reporting data plane");
        assert_eq!(resp[1], pfcp_type::SESSION_ESTABLISHMENT_RESPONSE);
        assert_eq!(server.apply_wait.awaiting(), 0);
    }

    /// **#2287 (R1 M1).** A Session Report Request for a session whose answer is
    /// waiting for the data plane waits behind that answer: the report is raised
    /// while the Establishment's response is queued, nothing reaches the SMF, and
    /// once the event is applied the response arrives first and the report right
    /// after it. Sent at once, the report overtook the response, and smfd, which
    /// acts on the response, ignored it (a Downlink Data Report for a session not
    /// yet DEACTIVATED is not paged).
    ///
    /// REVERT-VERIFIED: with `send_and_track_report` holding nothing, this fails at
    /// "the report waits behind the response".
    #[tokio::test]
    async fn a_report_for_a_session_with_a_waiting_answer_follows_it_2287() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let (events_applied, applied) = applied_events();
        server.set_applied_events(applied);
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x2287_0003,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(
            pfcp_ie::CREATE_PDR,
            &pdr_body_on(1, 100, 1, 1, 1, 0x2287_0003),
        );
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 5));
        b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, None, None, None));
        smf.send_to(&encode_pfcp(50, Some(0), 2, &b.build()), addr)
            .await
            .unwrap();
        let event = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .ok()
            .flatten();
        assert!(
            event.is_some(),
            "the establishment is sent to the data plane"
        );
        let mut upf_seid = None;
        for _ in 0..200 {
            if server.apply_wait.awaiting() == 1 {
                upf_seid = server.sessions.read().await.keys().copied().next();
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let upf_seid = upf_seid.expect("the response waits for the data plane");

        server
            .send_downlink_data_report(upf_seid, 0x2287_0003, 1, (2, None))
            .await
            .expect("queued");
        let mut buf = vec![0u8; 4096];
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(300),
                smf.recv_from(&mut buf)
            )
            .await
            .is_err(),
            "the report waits behind the response"
        );

        events_applied.mark_applied();
        let mut types = Vec::new();
        while types.len() < 2 {
            let (n, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                    .await
                    .expect("the response and the report arrive")
                    .unwrap();
            types.push(buf[..n][1]);
        }
        assert_eq!(
            types,
            vec![
                pfcp_type::SESSION_ESTABLISHMENT_RESPONSE,
                pfcp_type::SESSION_REPORT_REQUEST
            ],
            "the response first, then the report its session raised meanwhile"
        );
        assert_eq!(
            server.pending_report_count().await,
            1,
            "the report is tracked"
        );
    }

    /// **#2301 (R1 m2 on #2289).** A report is not held behind a Deletion's
    /// answer: the SMF drops the session's context on that response, so a report
    /// that followed it (a usage report harvested just before the Deletion was
    /// handled) would be refused and its usage lost. With the Deletion's answer
    /// waiting for the data plane, the report goes out at once, and the answer
    /// follows when applied.
    ///
    /// REVERT-VERIFIED: with the Deletion's answer holding reports too, this fails
    /// at "a report is not held behind a Deletion's answer".
    #[tokio::test]
    async fn a_report_is_not_held_behind_a_deletion_s_answer_2301() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let (events_applied, applied) = applied_events();
        server.set_applied_events(applied);
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x2301_0001,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(
            pfcp_ie::CREATE_PDR,
            &pdr_body_on(1, 100, 1, 1, 1, 0x2301_0001),
        );
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 5));
        b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, None, None, None));
        smf.send_to(&encode_pfcp(50, Some(0), 2, &b.build()), addr)
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        async fn event(rx: &mut mpsc::Receiver<PfcpSessionEvent>) -> Option<PfcpSessionEvent> {
            tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                .await
                .ok()
                .flatten()
        }
        assert!(event(&mut rx).await.is_some(), "the establishment is sent");
        events_applied.mark_applied();
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("the establishment is answered")
                .unwrap();
        assert_eq!(buf[..n][1], pfcp_type::SESSION_ESTABLISHMENT_RESPONSE);
        let upf_seid = server
            .sessions
            .read()
            .await
            .keys()
            .copied()
            .next()
            .expect("the session");

        // The Deletion's answer waits for the data plane.
        smf.send_to(&encode_pfcp(54, Some(upf_seid), 3, &[]), addr)
            .await
            .unwrap();
        assert!(event(&mut rx).await.is_some(), "the deletion is sent");
        for _ in 0..200 {
            if server.apply_wait.awaiting() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            server.apply_wait.awaiting(),
            1,
            "the deletion's answer waits"
        );

        // A usage report harvested before the deletion was handled.
        server
            .send_and_track_report(
                upf_seid,
                0x2301_0001,
                smf.local_addr().unwrap(),
                &[],
                "Session Report Request (URR)",
                ReportContent::default(),
            )
            .await
            .expect("sent");
        let first = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            smf.recv_from(&mut buf),
        )
        .await
        .map(|r| buf[..r.unwrap().0][1]);
        assert_eq!(
            first.ok(),
            Some(pfcp_type::SESSION_REPORT_REQUEST),
            "a report is not held behind a Deletion's answer"
        );
        events_applied.mark_applied();
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("the deletion is answered once applied")
                .unwrap();
        assert_eq!(buf[..n][1], pfcp_type::SESSION_DELETION_RESPONSE);
    }

    /// **#2301 (R1 m1 on #2289).** The answer is queued before its event is
    /// sent, so an event that cannot be sent (the data plane's channel closed)
    /// leaves an answer that will never be applied: it is taken back and sent at
    /// once, and nothing stays waiting.
    ///
    /// REVERT-VERIFIED: with the answer left queued on a failed send, the
    /// establishment is never answered ("answered at once").
    #[tokio::test]
    async fn an_answer_whose_event_cannot_be_sent_is_sent_at_once_2301() {
        let (server, smf, addr, rx) = spawn_test_server().await;
        let (_events_applied, applied) = applied_events();
        server.set_applied_events(applied);
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        drop(rx);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x2301_0002,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(
            pfcp_ie::CREATE_PDR,
            &pdr_body_on(1, 100, 1, 1, 1, 0x2301_0002),
        );
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 5));
        b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, None, None, None));
        smf.send_to(&encode_pfcp(50, Some(0), 2, &b.build()), addr)
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("answered at once")
                .unwrap();
        assert_eq!(buf[..n][1], pfcp_type::SESSION_ESTABLISHMENT_RESPONSE);
        assert_eq!(server.apply_wait.awaiting(), 0, "nothing stays waiting");
    }

    /// An Establishment of one UL PDR, FAR, QER and URR 1 for CP SEID `cp_seid`.
    fn establishment_2301(seq: u32, cp_seid: u32) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: cp_seid.into(),
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr_body_on(1, 100, 1, 1, 1, cp_seid));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 5));
        b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, None, None, None));
        encode_pfcp(50, Some(0), seq, &b.build())
    }

    /// **#2301, TS 29.244 §6.3.4.3 / §7.5.7.2.** A Session Deletion Response
    /// carries the session's final usage, including what it counted while the
    /// deletion was applied. The response waits until the data plane has removed
    /// the session (#2287), and the session forwards until then; its final reports
    /// were taken on receipt, so that usage was in no report: no harvest finds a
    /// session the PFCP table has dropped (#821), and its URRs went with it. A
    /// retransmitted Deletion Request is answered with the same final usage.
    ///
    /// REVERT-VERIFIED: with the final reports taken on receipt, this fails at
    /// "the usage counted while the deletion was applied" (400, not 1300).
    #[tokio::test]
    async fn a_deletion_s_final_usage_covers_its_apply_2301() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let (events_applied, applied) = applied_events();
        server.set_applied_events(applied);
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        async fn event(rx: &mut mpsc::Receiver<PfcpSessionEvent>) -> PfcpSessionEvent {
            tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                .await
                .ok()
                .flatten()
                .expect("the event reaches the data plane")
        }
        let mut buf = vec![0u8; 4096];
        smf.send_to(&establishment_2301(2, 0x2301_0003), addr)
            .await
            .unwrap();
        crate::handle_pfcp_session_event(&dp, event(&mut rx).await).await;
        events_applied.mark_applied();
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("the establishment is answered")
                .unwrap();
        assert_eq!(buf[..n][1], pfcp_type::SESSION_ESTABLISHMENT_RESPONSE);
        let upf_seid = server
            .sessions
            .read()
            .await
            .keys()
            .copied()
            .next()
            .expect("the session");
        let urr = urr1(&dp, upf_seid);
        urr.record(400, true);

        // The Deletion: its answer waits while the data plane applies it.
        let deletion = encode_pfcp(54, Some(upf_seid), 3, &[]);
        smf.send_to(&deletion, addr).await.unwrap();
        let deleted = event(&mut rx).await;
        for _ in 0..200 {
            if server.apply_wait.awaiting() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(server.apply_wait.awaiting(), 1, "the answer waits");
        // The session forwards until the data plane removes it.
        urr.record(900, true);
        crate::handle_pfcp_session_event(&dp, deleted).await;
        assert!(dp.sessions.find_by_seid(upf_seid).is_none(), "removed");
        events_applied.mark_applied();
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("the deletion is answered once applied")
                .unwrap();
        assert_eq!(buf[..n][1], pfcp_type::SESSION_DELETION_RESPONSE);
        assert_eq!(
            usage_reports_of(&buf[..n], pfcp_ie::USAGE_REPORT_SDR),
            vec![(1, 1300)],
            "the usage counted while the deletion was applied"
        );
        assert_eq!(urr.usage().total_bytes(), 0, "taken");

        smf.send_to(&deletion, addr).await.unwrap();
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("the retransmission is answered")
                .unwrap();
        assert_eq!(
            usage_reports_of(&buf[..n], pfcp_ie::USAGE_REPORT_SDR),
            vec![(1, 1300)],
            "from the duplicate cache, with the final usage"
        );
    }

    /// **#2301 (R1 m1 on #2289).** The answer is queued before its event reaches
    /// the data plane. A data plane already running elsewhere can apply the event
    /// and raise a report while the loop is still handing the event over, and the
    /// report finds the answer to wait behind. R1 probed that window with a 5 ms
    /// stall of the loop right after the hand-over (0 of 200 then: a data plane
    /// the loop wakes waits in that worker's LIFO slot). Here the stall is
    /// awaited ([`PfcpServer::set_send_stall_for_test`]), so the data plane
    /// stand-in runs inside it every time.
    ///
    /// REVERT-VERIFIED: with the answer queued after the hand-over and its stall,
    /// as before #2301, this fails at "the response first" (the report arrives
    /// first).
    #[tokio::test]
    async fn a_report_raised_during_the_hand_over_follows_the_response_2301() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let (events_applied, applied) = applied_events();
        server.set_applied_events(applied);
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        server.set_send_stall_for_test(Some(std::time::Duration::from_millis(5)));
        // The data plane stand-in: it applies the event the moment it gets it,
        // and the session raises a report.
        let data_plane = {
            let server = Arc::clone(&server);
            tokio::spawn(async move {
                let event = rx.recv().await;
                assert!(event.is_some(), "the establishment reaches the data plane");
                events_applied.mark_applied();
                let upf_seid = server.sessions.read().await.keys().copied().next();
                let upf_seid = upf_seid.expect("the session");
                server
                    .send_downlink_data_report(upf_seid, 0x2301_0004, 1, (2, None))
                    .await
                    .expect("sent or held");
                (rx, events_applied)
            })
        };
        smf.send_to(&establishment_2301(2, 0x2301_0004), addr)
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let mut types = Vec::new();
        while types.len() < 2 {
            let (n, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                    .await
                    .expect("the response and the report arrive")
                    .unwrap();
            types.push(buf[..n][1]);
        }
        assert_eq!(
            types,
            vec![
                pfcp_type::SESSION_ESTABLISHMENT_RESPONSE,
                pfcp_type::SESSION_REPORT_REQUEST
            ],
            "the response first"
        );
        let _keep = data_plane.await.expect("the stand-in ran");
    }

    /// **#2287 (R1 m2).** A data plane whose reporting pair ended clears only that
    /// pair: one the server was given since keeps answers waiting. Cleared
    /// unconditionally, the old pair's end turned waiting off for good.
    ///
    /// REVERT-VERIFIED: with the stopped pair cleared without `same_channel`, this
    /// fails at "the newer pair still makes the response wait".
    #[tokio::test]
    async fn a_stopped_pair_does_not_clear_a_newer_one_2287() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let (first, applied) = applied_events();
        server.set_applied_events(applied);
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let establishment = |seq: u32, cp_seid: u64| {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
            b.add_f_seid(&crate::n4_build::FSeid {
                seid: cp_seid,
                ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
                ipv6: None,
            });
            b.add_tlv(
                pfcp_ie::CREATE_PDR,
                &pdr_body_on(1, 100, 1, 1, 1, cp_seid as u32),
            );
            b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
            b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 5));
            b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, None, None, None));
            encode_pfcp(50, Some(0), seq, &b.build())
        };
        let mut buf = vec![0u8; 4096];

        // The loop holds the first pair: its mark answers.
        smf.send_to(&establishment(2, 0x2287_0004), addr)
            .await
            .unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await;
        for _ in 0..200 {
            if server.apply_wait.awaiting() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        first.mark_applied();
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("answered through the first pair")
                .unwrap();
        assert_eq!(buf[..n][1], pfcp_type::SESSION_ESTABLISHMENT_RESPONSE);

        // A newer pair, then the first one ends.
        let (second, applied) = applied_events();
        server.set_applied_events(applied);
        drop(first);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        smf.send_to(&establishment(3, 0x2287_0005), addr)
            .await
            .unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await;
        let mut waiting = false;
        for _ in 0..200 {
            if server.apply_wait.awaiting() == 1 {
                waiting = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(waiting, "the newer pair still makes the response wait");
        // The newer pair counts from 0: its first mark is the second event.
        second.mark_applied();
        second.mark_applied();
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("answered once the newer pair reports it")
                .unwrap();
        assert_eq!(buf[..n][1], pfcp_type::SESSION_ESTABLISHMENT_RESPONSE);
    }

    #[tokio::test]
    async fn test_association_setup_roundtrip_and_features() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let payload = build_association_setup_request_payload(Some(0x5000_0000));
        let resp = exchange(&smf, addr, &encode_pfcp(5, None, 1, &payload)).await;
        assert_eq!(resp[1], pfcp_type::ASSOCIATION_SETUP_RESPONSE);
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert!(server.is_associated().await);

        // The response must advertise the real UP Function Features
        // (8 feature octets; FTUP + EMPU set, nothing else)
        let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        let feat = ParsedIe::find_ie(&ies, pfcp_ie::UP_FUNCTION_FEATURES)
            .expect("UP Function Features must be present");
        assert_eq!(feat.value.len(), 8, "full Rel-17 feature octets");
        let mut bytes = bytes::Bytes::copy_from_slice(&feat.value);
        let decoded = nextgcore_pfcp::types::UpFunctionFeatures::decode(&mut bytes).unwrap();
        assert!(decoded.ftup, "FTUP must be advertised");
        assert!(decoded.empu, "EMPU must be advertised");
        assert!(decoded.quoac && decoded.quasf && decoded.treu, "#3626");
        assert!(
            !decoded.bucp && !decoded.udbc && !decoded.trace,
            "unimplemented features must not be advertised"
        );
        // Recovery Time Stamp must be present and non-zero
        let rts = crate::n4_build::parse_recovery_time_stamp(body).unwrap();
        assert!(rts > 0, "recovery time stamp must be real, not hardcoded 0");
    }

    /// IE 238 for N3 paths by type, immediate reporting (#1389).
    fn path_qos_control_ie() -> Vec<u8> {
        use nextgcore_pfcp::qos_monitoring::{
            GtpUPathInterfaceType, GtpUPathQosControlInformation, QosReportTrigger, TypedIe,
        };
        let mut buf = bytes::BytesMut::new();
        GtpUPathQosControlInformation {
            gtpu_path_interface_type: Some(GtpUPathInterfaceType {
                n9: false,
                n3: true,
            }),
            qos_report_trigger: QosReportTrigger {
                ire: true,
                ..Default::default()
            },
            ..Default::default()
        }
        .encode_ie(&mut buf);
        buf.to_vec()
    }

    fn up_features(resp: &[u8]) -> Vec<u8> {
        let (_, body) = ParsedPfcpHeader::parse(resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        ParsedIe::find_ie(&ies, pfcp_ie::UP_FUNCTION_FEATURES)
            .expect("UP Function Features")
            .value
            .clone()
    }

    /// #1389: OFF by default. An SMF that provisions GTP-U Path QoS Control
    /// Information to a UPF without `--gtpu-path-qos-monitoring` gets the same
    /// 8-octet features as before (no GPQM) and nothing is monitored.
    #[tokio::test]
    async fn path_qos_control_is_ignored_unless_enabled() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let mut payload = build_association_setup_request_payload(Some(0x5000_0000));
        payload.extend_from_slice(&path_qos_control_ie());
        let resp = exchange(&smf, addr, &encode_pfcp(5, None, 1, &payload)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(up_features(&resp), vec![0x94, 0x29, 0, 0, 0, 0x02, 0, 0x02]);
        assert!(!dp.path_qos.lock().unwrap().values().any(|m| m.is_active()));
    }

    /// #1417 review M1, §6.2.7.2.2: with no association, an Association Update
    /// Request is answered cause 72 and changes nothing, also with GPQM enabled.
    #[tokio::test]
    async fn association_update_without_an_association_is_cause_72() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        server.set_path_qos_monitoring(true);
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let mut upd = crate::n4_build::PfcpMessageBuilder::new();
        upd.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        let mut upd = upd.build();
        upd.extend_from_slice(&path_qos_control_ie());
        let resp = exchange(&smf, addr, &encode_pfcp(7, None, 1, &upd)).await;
        assert_eq!(resp[1], pfcp_type::ASSOCIATION_UPDATE_RESPONSE);
        assert_eq!(
            response_cause(&resp),
            PfcpCause::NoEstablishedPfcpAssociation as u8
        );
        assert!(!dp.path_qos.lock().unwrap().values().any(|m| m.is_active()));
        assert!(!server.is_associated().await);
    }

    /// #1389 (TS 29.244 §5.24.5.1-2, §7.4.4.3): enabled, the UPF advertises GPQM
    /// (octet 9 bit 3, still 8 octets) and applies IE 238 from the Association
    /// Setup; an Association Update replaces it, one without IE 238 keeps it, and
    /// the release of the association clears it.
    #[tokio::test]
    async fn path_qos_control_follows_setup_update_and_release() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        server.set_path_qos_monitoring(true);
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());

        let mut payload = build_association_setup_request_payload(Some(0x5000_0000));
        payload.extend_from_slice(&path_qos_control_ie());
        let resp = exchange(&smf, addr, &encode_pfcp(5, None, 1, &payload)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            up_features(&resp),
            vec![0x94, 0x29, 0, 0, 0x04, 0x02, 0, 0x02]
        );
        assert!(dp.path_qos.lock().unwrap().of(&SMF_NODE_IE).controls()[0].n3);

        // Association Update with a periodic control on an explicit peer.
        use nextgcore_pfcp::qos_monitoring::{
            GtpUPathQosControlInformation, QosReportTrigger, TypedIe,
        };
        let mut upd = crate::n4_build::PfcpMessageBuilder::new();
        upd.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        let mut upd = upd.build();
        let mut ie = bytes::BytesMut::new();
        GtpUPathQosControlInformation {
            remote_gtpu_peers: vec![nextgcore_pfcp::types::RemoteGtpUPeer {
                ipv4: Some([10, 0, 0, 9]),
                ..Default::default()
            }],
            qos_report_trigger: QosReportTrigger {
                per: true,
                ..Default::default()
            },
            measurement_period: Some(5),
            ..Default::default()
        }
        .encode_ie(&mut ie);
        upd.extend_from_slice(&ie);
        let resp = exchange(&smf, addr, &encode_pfcp(7, None, 2, &upd)).await;
        assert_eq!(resp[1], pfcp_type::ASSOCIATION_UPDATE_RESPONSE);
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(up_features(&resp)[4], 0x04, "GPQM");
        {
            let mut all = dp.path_qos.lock().unwrap();
            let m = all.of(&SMF_NODE_IE);
            assert_eq!(m.controls().len(), 1);
            assert_eq!(
                m.controls()[0].peers,
                vec!["10.0.0.9".parse::<IpAddr>().unwrap()]
            );
        }

        // An update without IE 238 keeps what was provisioned.
        let mut bare = crate::n4_build::PfcpMessageBuilder::new();
        bare.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        let resp = exchange(&smf, addr, &encode_pfcp(7, None, 3, &bare.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert!(dp.path_qos.lock().unwrap().values().any(|m| m.is_active()));

        // Node ID is M in the Update (Table 7.4.4.3-1).
        let resp = exchange(&smf, addr, &encode_pfcp(7, None, 4, &[])).await;
        assert_eq!(response_cause(&resp), PfcpCause::MandatoryIeMissing as u8);

        // #1417 review M1, §6.2.7.2.2: an Update from another Node ID is cause 72
        // and leaves the provisioning alone, even when it carries IE 238.
        let mut other = crate::n4_build::PfcpMessageBuilder::new();
        other.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        let mut other = other.build();
        other.extend_from_slice(&path_qos_control_ie());
        let resp = exchange(&smf, addr, &encode_pfcp(7, None, 6, &other)).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::NoEstablishedPfcpAssociation as u8
        );
        assert_eq!(
            dp.path_qos.lock().unwrap().of(&SMF_NODE_IE).controls()[0].peers,
            vec!["10.0.0.9".parse::<IpAddr>().unwrap()],
            "a foreign Update must not replace the provisioning"
        );

        // Release clears it.
        let mut rel = crate::n4_build::PfcpMessageBuilder::new();
        rel.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        let resp = exchange(&smf, addr, &encode_pfcp(9, None, 5, &rel.build())).await;
        assert_eq!(resp[1], pfcp_type::ASSOCIATION_RELEASE_RESPONSE);
        assert!(!dp.path_qos.lock().unwrap().values().any(|m| m.is_active()));
    }

    /// #1389: a GTP-U path QoS report goes out as a Node Report Request with GPQR
    /// and the GTP-U Path QoS Report IE, tracked until its response.
    #[tokio::test]
    async fn path_qos_reports_go_out_as_node_reports() {
        use nextgcore_pfcp::qos_monitoring::{
            GtpUPathQosReport, QosInformationInGtpUPathQosReport, QosReportTrigger, TypedIe,
        };
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let payload = build_association_setup_request_payload(Some(0x5000_0000));
        exchange(&smf, addr, &encode_pfcp(5, None, 1, &payload)).await;
        let report = GtpUPathQosReport {
            remote_gtpu_peer: nextgcore_pfcp::types::RemoteGtpUPeer {
                ipv4: Some([10, 0, 0, 5]),
                ..Default::default()
            },
            qos_report_trigger: QosReportTrigger {
                per: true,
                ..Default::default()
            },
            time_stamp: 0xe8a0_0000,
            qos_information: vec![QosInformationInGtpUPathQosReport {
                average_packet_delay: 21,
                ..Default::default()
            }],
            ..Default::default()
        };
        server
            .send_gtpu_path_qos_report(&SMF_NODE_IE, std::slice::from_ref(&report))
            .await
            .unwrap();
        let mut buf = vec![0u8; 2048];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(buf[1], pfcp_type::NODE_REPORT_REQUEST);
        let (hdr, body) = ParsedPfcpHeader::parse(&buf[..n]).unwrap();
        let ies = ParsedIe::parse_all(body);
        let t = ParsedIe::find_ie(&ies, pfcp_ie::NODE_REPORT_TYPE).unwrap();
        assert_eq!(t.value, vec![0x08], "GPQR (bit 4)");
        let r = ParsedIe::find_ie(&ies, 239).expect("GTP-U Path QoS Report");
        assert_eq!(GtpUPathQosReport::decode_value(&r.value).unwrap(), report);
        assert_eq!(server.pending_report_count().await, 1);
        let mut ack = crate::n4_build::PfcpMessageBuilder::new();
        ack.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        ack.add_cause(PfcpCause::RequestAccepted);
        smf.send_to(
            &encode_pfcp(
                pfcp_type::NODE_REPORT_RESPONSE,
                None,
                hdr.sequence_number,
                &ack.build(),
            ),
            addr,
        )
        .await
        .unwrap();
        for _ in 0..50 {
            if server.pending_report_count().await == 0 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("the Node Report Response did not stop retransmission");
    }

    /// IE 355 for one STAMP endpoint, immediate reporting (#1389 part 2).
    fn n6_delay_control_ie(id: u16, endpoint: [u8; 4]) -> Vec<u8> {
        use nextgcore_pfcp::qos_monitoring::{
            MeasurementEndpointAddress, MeasurementReportingType,
            N6DelayMeasurementControlInformation, N6DelayMeasurementProtocols, TypedIe,
        };
        let mut buf = bytes::BytesMut::new();
        N6DelayMeasurementControlInformation {
            id,
            measurement_endpoint_addresses: vec![MeasurementEndpointAddress {
                ipv4: Some(endpoint),
                ipv6: None,
            }],
            network_instance: b"\x08internet".to_vec(),
            measurement_protocols: vec![N6DelayMeasurementProtocols {
                stamp: true,
                ..Default::default()
            }],
            measurement_reporting_type: MeasurementReportingType {
                ire: true,
                ..Default::default()
            },
            ..Default::default()
        }
        .encode_ie(&mut buf);
        buf.to_vec()
    }

    fn n6_ids(dp: &crate::data_plane::DataPlane) -> Vec<u16> {
        dp.n6_delay
            .lock()
            .unwrap()
            .of(&SMF_NODE_IE)
            .controls()
            .map(|c| c.id)
            .collect()
    }

    fn find(resp: &[u8], ie: u16) -> Option<Vec<u8>> {
        let (_, body) = ParsedPfcpHeader::parse(resp).unwrap();
        ParsedIe::find_ie(&ParsedIe::parse_all(body), ie).map(|i| i.value.clone())
    }

    /// #1389 part 2: OFF by default. An SMF that provisions N6 Delay Measurement
    /// Control Information to a UPF without `--n6-delay-measurement` gets the same
    /// 8-octet features as before, no N6 Delay Measurement Protocols IE, and
    /// nothing is measured.
    #[tokio::test]
    async fn n6_delay_control_is_ignored_unless_enabled() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let mut payload = build_association_setup_request_payload(Some(0x5000_0000));
        payload.extend_from_slice(&n6_delay_control_ie(1, [10, 0, 0, 1]));
        let resp = exchange(&smf, addr, &encode_pfcp(5, None, 1, &payload)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(up_features(&resp), vec![0x94, 0x29, 0, 0, 0, 0x02, 0, 0x02]);
        assert_eq!(find(&resp, 354), None);
        assert!(!dp.n6_delay.lock().unwrap().values().any(|m| m.is_active()));
        let mut upd = crate::n4_build::PfcpMessageBuilder::new();
        upd.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        let mut upd = upd.build();
        upd.extend_from_slice(&n6_delay_control_ie(2, [10, 0, 0, 2]));
        let resp = exchange(&smf, addr, &encode_pfcp(7, None, 2, &upd)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(up_features(&resp), vec![0x94, 0x29, 0, 0, 0, 0x02, 0, 0x02]);
        assert_eq!(find(&resp, 354), None);
        assert!(!dp.n6_delay.lock().unwrap().values().any(|m| m.is_active()));
    }

    /// #1389 part 2 (TS 29.244 §5.33.8.1-2, §8.2.25): enabled, the UPF advertises
    /// UN6DM (octet 14 bit 2, so 10 octets) and STAMP in IE 354, applies IE 355
    /// from the Association Setup, updates it per instance, ignores a foreign
    /// Update (cause 72), and the release clears it.
    #[tokio::test]
    async fn n6_delay_control_follows_setup_update_and_release() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        server.set_n6_delay_measurement(true);
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let mut payload = build_association_setup_request_payload(Some(0x5000_0000));
        payload.extend_from_slice(&n6_delay_control_ie(1, [10, 0, 0, 1]));
        let resp = exchange(&smf, addr, &encode_pfcp(5, None, 1, &payload)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            up_features(&resp),
            vec![0x94, 0x29, 0, 0, 0, 0x02, 0, 0x02, 0, 0x02]
        );
        assert_eq!(find(&resp, 354), Some(vec![0x04]), "STAMP");
        assert_eq!(n6_ids(&dp), vec![1]);

        // The Update adds instance 2 and keeps 1.
        let node = |b: &mut crate::n4_build::PfcpMessageBuilder| {
            b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        };
        let mut upd = crate::n4_build::PfcpMessageBuilder::new();
        node(&mut upd);
        let mut upd = upd.build();
        upd.extend_from_slice(&n6_delay_control_ie(2, [10, 0, 0, 2]));
        let resp = exchange(&smf, addr, &encode_pfcp(7, None, 2, &upd)).await;
        assert_eq!(resp[1], pfcp_type::ASSOCIATION_UPDATE_RESPONSE);
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(up_features(&resp).len(), 10);
        assert_eq!(find(&resp, 354), Some(vec![0x04]));
        assert_eq!(n6_ids(&dp), vec![1, 2]);

        // A foreign Node ID: cause 72, nothing changes.
        let mut other = crate::n4_build::PfcpMessageBuilder::new();
        other.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        let mut other = other.build();
        other.extend_from_slice(&[0x01, 0x63, 0x00, 0x00]); // IE 355, null length
        let resp = exchange(&smf, addr, &encode_pfcp(7, None, 3, &other)).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::NoEstablishedPfcpAssociation as u8
        );
        assert_eq!(n6_ids(&dp), vec![1, 2]);

        // ID alone stops instance 1.
        let mut stop1 = crate::n4_build::PfcpMessageBuilder::new();
        node(&mut stop1);
        let mut stop1 = stop1.build();
        stop1.extend_from_slice(&[0x01, 0x63, 0x00, 0x06, 0x01, 0x79, 0x00, 0x02, 0x00, 0x01]);
        let resp = exchange(&smf, addr, &encode_pfcp(7, None, 4, &stop1)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(n6_ids(&dp), vec![2]);

        // An Update without IE 355 keeps it; one with a null-length IE 355 stops all.
        let mut bare = crate::n4_build::PfcpMessageBuilder::new();
        node(&mut bare);
        exchange(&smf, addr, &encode_pfcp(7, None, 5, &bare.build())).await;
        assert_eq!(n6_ids(&dp), vec![2]);
        let mut all = crate::n4_build::PfcpMessageBuilder::new();
        node(&mut all);
        let mut all = all.build();
        all.extend_from_slice(&[0x01, 0x63, 0x00, 0x00]);
        exchange(&smf, addr, &encode_pfcp(7, None, 6, &all)).await;
        assert!(n6_ids(&dp).is_empty());

        // Provision again, then the release clears it.
        let mut again = crate::n4_build::PfcpMessageBuilder::new();
        node(&mut again);
        let mut again = again.build();
        again.extend_from_slice(&n6_delay_control_ie(3, [10, 0, 0, 3]));
        exchange(&smf, addr, &encode_pfcp(7, None, 7, &again)).await;
        assert_eq!(n6_ids(&dp), vec![3]);
        let mut rel = crate::n4_build::PfcpMessageBuilder::new();
        node(&mut rel);
        let resp = exchange(&smf, addr, &encode_pfcp(9, None, 8, &rel.build())).await;
        assert_eq!(resp[1], pfcp_type::ASSOCIATION_RELEASE_RESPONSE);
        assert!(!dp.n6_delay.lock().unwrap().values().any(|m| m.is_active()));
    }

    /// #1389 part 2, mixed versions: the Association Setup Response of a UPF with
    /// UN6DM on (10-octet features, IE 354) decodes with the shared library
    /// decoder an unchanged smfd uses (`AssociationSetupResponse::decode`), with
    /// FTUP and EMPU intact; the extra IE is skipped.
    #[tokio::test]
    async fn un6dm_setup_response_decodes_in_an_unchanged_smf() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        server.set_n6_delay_measurement(true);
        let payload = build_association_setup_request_payload(Some(0x5000_0000));
        let resp = exchange(&smf, addr, &encode_pfcp(5, None, 1, &payload)).await;
        let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
        let mut b = bytes::Bytes::copy_from_slice(body);
        let decoded = nextgcore_pfcp::message::AssociationSetupResponse::decode(&mut b).unwrap();
        let f = decoded.up_function_features.expect("features");
        assert!(f.ftup && f.empu && f.un6dm && !f.gpqm);
        assert_eq!(decoded.cause as u8, PfcpCause::RequestAccepted as u8);
    }

    /// #1389 part 2: N6 delay reports go out as Node Report Requests with N6DR
    /// (bit 7) and IE 356, at most 16 per message, each tracked until answered.
    #[tokio::test]
    async fn n6_delay_reports_go_out_as_node_reports() {
        use nextgcore_pfcp::qos_monitoring::{
            MeasurementEndpointAddress, MeasurementReportingType, N6DelayMeasurementInformation,
            N6DelayMeasurementReport, TypedIe,
        };
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let payload = build_association_setup_request_payload(Some(0x5000_0000));
        exchange(&smf, addr, &encode_pfcp(5, None, 1, &payload)).await;
        let report = |i: u8| N6DelayMeasurementReport {
            measurement_endpoint_address: MeasurementEndpointAddress {
                ipv4: Some([10, 0, 1, i]),
                ipv6: None,
            },
            network_instance: b"\x08internet".to_vec(),
            measurement_reporting_type: MeasurementReportingType {
                ire: true,
                ..Default::default()
            },
            time_stamp: 0xe8a0_0000,
            information: Some(N6DelayMeasurementInformation {
                average_packet_delay: 21,
                minimum_packet_delay: Some(21),
                maximum_packet_delay: Some(21),
            }),
            ..Default::default()
        };
        let reports: Vec<_> = (0..20).map(report).collect();
        server
            .send_n6_delay_report(&SMF_NODE_IE, &reports)
            .await
            .unwrap();
        let mut got = Vec::new();
        let mut buf = vec![0u8; 4096];
        for _ in 0..2 {
            let (n, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(buf[1], pfcp_type::NODE_REPORT_REQUEST);
            let (_, body) = ParsedPfcpHeader::parse(&buf[..n]).unwrap();
            let ies = ParsedIe::parse_all(body);
            let t = ParsedIe::find_ie(&ies, pfcp_ie::NODE_REPORT_TYPE).unwrap();
            assert_eq!(t.value, vec![0x40], "N6DR (bit 7)");
            let these: Vec<_> = ies
                .iter()
                .filter(|ie| ie.ie_type == 356)
                .map(|ie| N6DelayMeasurementReport::decode_value(&ie.value).unwrap())
                .collect();
            assert!(these.len() <= N6_REPORTS_PER_NODE_REPORT);
            got.extend(these);
        }
        assert_eq!(got, reports);
        assert_eq!(server.pending_report_count().await, 2);
    }

    /// #935 (TS 29.244 §7.4.5.1, Tables 7.4.5.1.2-1/7.4.5.1.3-1) on the wire: a path
    /// failure goes out as a Node Report Request with UPFR and a User Plane Path Failure
    /// Report naming the peer; a recovery with UPRR and a User Plane Path Recovery
    /// Report; the Node Report Response stops T1/N1; without an association nothing
    /// is sent.
    #[tokio::test]
    async fn path_reports_go_out_as_node_reports() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        assert!(server
            .send_node_report(true, &["10.0.0.1".parse().unwrap()])
            .await
            .is_err());

        let payload = build_association_setup_request_payload(Some(0x5000_0000));
        let resp = exchange(&smf, addr, &encode_pfcp(5, None, 1, &payload)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);

        for (failure, nrt, ie) in [
            (
                true,
                0x01u8,
                crate::n4_build::pfcp_ie::USER_PLANE_PATH_FAILURE_REPORT,
            ),
            (
                false,
                0x02u8,
                crate::n4_build::pfcp_ie::USER_PLANE_PATH_RECOVERY_REPORT,
            ),
        ] {
            server
                .send_node_report(failure, &["10.0.0.1".parse().unwrap()])
                .await
                .expect("sent");
            let mut buf = vec![0u8; 2048];
            let (len, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                    .await
                    .expect("a Node Report arrives")
                    .expect("recv");
            let (hdr, body) = ParsedPfcpHeader::parse(&buf[..len]).unwrap();
            assert_eq!(buf[1], pfcp_type::NODE_REPORT_REQUEST);
            let ies = ParsedIe::parse_all(body);
            let t = ParsedIe::find_ie(&ies, crate::n4_build::pfcp_ie::NODE_REPORT_TYPE).unwrap();
            assert_eq!(t.value[0], nrt);
            let report = ParsedIe::find_ie(&ies, ie).expect("the path report IE");
            let inner = ParsedIe::parse_all(&report.value);
            let peer =
                ParsedIe::find_ie(&inner, crate::n4_build::pfcp_ie::REMOTE_GTP_U_PEER).unwrap();
            assert_eq!(peer.value, vec![0x02, 10, 0, 0, 1], "V4 flag + 10.0.0.1");
            assert_eq!(server.pending_report_count().await, 1, "tracked for T1/N1");

            // The SMF answers; the request stops being tracked.
            let mut ok = crate::n4_build::PfcpMessageBuilder::new();
            ok.add_u8(pfcp_ie::CAUSE, PfcpCause::RequestAccepted as u8);
            smf.send_to(
                &encode_pfcp(
                    pfcp_type::NODE_REPORT_RESPONSE,
                    None,
                    hdr.sequence_number,
                    &ok.build(),
                ),
                addr,
            )
            .await
            .unwrap();
            for _ in 0..50 {
                if server.pending_report_count().await == 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(server.pending_report_count().await, 0, "acknowledged");
        }
    }

    #[tokio::test]
    async fn test_association_setup_missing_recovery_ts_rejected() {
        let (_server, smf, addr, _rx) = spawn_test_server().await;
        let payload = build_association_setup_request_payload(None);
        let resp = exchange(&smf, addr, &encode_pfcp(5, None, 2, &payload)).await;
        assert_eq!(response_cause(&resp), PfcpCause::MandatoryIeMissing as u8);
        let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        let off = ParsedIe::find_ie(&ies, pfcp_ie::OFFENDING_IE).unwrap();
        assert_eq!(
            u16::from_be_bytes([off.value[0], off.value[1]]),
            pfcp_ie::RECOVERY_TIME_STAMP
        );
    }

    #[tokio::test]
    async fn test_session_establishment_without_association_rejected() {
        let (_server, smf, addr, _rx) = spawn_test_server().await;
        // Valid-looking establishment, but no association exists yet
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&FSeid {
            seid: 0x42,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 3, &b.build())).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::NoEstablishedPfcpAssociation as u8
        );
    }

    #[tokio::test]
    async fn test_session_establishment_missing_mandatory_ie_rejected() {
        let (_server, smf, addr, _rx) = spawn_test_server().await;
        // Associate first
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        // Establishment without CP F-SEID → cause 66 + Offending IE 57
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 4, &b.build())).await;
        assert_eq!(resp[1], pfcp_type::SESSION_ESTABLISHMENT_RESPONSE);
        assert_eq!(response_cause(&resp), PfcpCause::MandatoryIeMissing as u8);
        let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        let off = ParsedIe::find_ie(&ies, pfcp_ie::OFFENDING_IE).unwrap();
        assert_eq!(
            u16::from_be_bytes([off.value[0], off.value[1]]),
            pfcp_ie::F_SEID
        );
    }

    // ================================================================
    // #306: a Session Modification's rule operations reach the rule store
    //
    // Every one of these drives a REAL datagram into the bound socket and then runs
    // the event through `crate::handle_pfcp_session_event` -- the production apply
    // path, not a copy of it. Asserting the parsed event alone would pass in exactly
    // the broken state this issue describes, because before #306 the parse was the
    // half that was missing and the apply was the half that did not exist.
    // ================================================================

    /// Body of a Create/Update URR IE. Update URR carries the same IE set as Create
    /// URR (TS 29.244 Table 7.5.4.10-1 vs 7.5.2.4-1), which is why one helper serves.
    fn urr_body(
        id: u32,
        vol_total: Option<u64>,
        time_threshold: Option<u32>,
        period: Option<u32>,
    ) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::URR_ID, id);
        // Measurement Method: VOLUM | DURAT
        b.add_u8(pfcp_ie::MEASUREMENT_METHOD, 0x02 | 0x01);
        // Reporting Triggers: PERIO | VOLTH | TIMTH
        b.add_u8(pfcp_ie::REPORTING_TRIGGERS, 0x01 | 0x02 | 0x04);
        if let Some(v) = vol_total {
            // Volume Threshold (§8.2.13): flags byte then the selected u64s.
            let mut value = vec![0x01u8];
            value.extend_from_slice(&v.to_be_bytes());
            b.add_tlv(pfcp_ie::VOLUME_THRESHOLD, &value);
        }
        if let Some(s) = time_threshold {
            b.add_u32(pfcp_ie::TIME_THRESHOLD, s);
        }
        if let Some(s) = period {
            b.add_u32(pfcp_ie::MEASUREMENT_PERIOD, s);
        }
        b.build()
    }

    /// Body of a Remove FAR / Remove QER / Remove URR IE: the rule id, nothing else.
    fn remove_body_u32(id_ie: u16, id: u32) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u32(id_ie, id);
        b.build()
    }

    /// Body of a Remove PDR IE (the PDR ID is 16-bit).
    fn remove_body_u16(id: u16) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_pdr_id(id);
        b.build()
    }

    fn qer_body(id: u32, qfi: u8) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::QER_ID, id);
        b.add_u8(pfcp_ie::QFI, qfi);
        b.build()
    }

    fn far_body(id: u32, apply_action: u16) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::FAR_ID, id);
        // #1008: octet 5 first, as a conformant SMF sends it.
        b.add_tlv(
            pfcp_ie::APPLY_ACTION,
            &[apply_action as u8, (apply_action >> 8) as u8],
        );
        b.build()
    }

    /// The UE IPv4 address [`pdr_body_on`] names for `teid`: 10.45.0.42 for
    /// 0x1234, otherwise one in 10.0.0.0/8 made of its low 24 bits.
    fn ue_of_teid(teid: u32) -> Ipv4Addr {
        if teid == 0x1234 {
            Ipv4Addr::new(10, 45, 0, 42)
        } else {
            let [_, a, b, c] = teid.to_be_bytes();
            Ipv4Addr::new(10, a, b, c)
        }
    }

    fn pdr_body(pdr_id: u16, precedence: u32, far_id: u32, qer_id: u32, urr_id: u32) -> Vec<u8> {
        pdr_body_on(pdr_id, precedence, far_id, qer_id, urr_id, 0x1234)
    }

    /// [`pdr_body`] on the SMF-named TEID `teid`. Two sessions cannot share one
    /// (#1834), so a test establishing several gives each its own; nor a UE
    /// address (#2424), so each TEID but [`pdr_body`]'s 0x1234 (UE 10.45.0.42)
    /// names its own, [`ue_of_teid`].
    fn pdr_body_on(
        pdr_id: u16,
        precedence: u32,
        far_id: u32,
        qer_id: u32,
        urr_id: u32,
        teid: u32,
    ) -> Vec<u8> {
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 0); // Access
        pdi.add_f_teid(&crate::n4_build::FTeid {
            teid,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 4)),
            ipv6: None,
            choose: false,
            choose_id: None,
        });
        pdi.add_ue_ip_address(
            &crate::n4_build::UeIpAddress {
                ipv4: Some(ue_of_teid(teid)),
                ipv6: None,
                ipv6_prefix_len: 0,
            },
            false,
        );
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_pdr_id(pdr_id);
        b.add_u32(pfcp_ie::PRECEDENCE, precedence);
        b.add_tlv(pfcp_ie::PDI, &pdi.build());
        b.add_u32(pfcp_ie::FAR_ID, far_id);
        b.add_u32(pfcp_ie::QER_ID, qer_id);
        b.add_u32(pfcp_ie::URR_ID, urr_id);
        b.build()
    }

    /// An associated server with ONE established session carrying PDR 1, FAR 1,
    /// QER 1 and URR 1, applied to a real data plane.
    ///
    /// The data plane is attached to the server (`set_data_plane`), which is what
    /// lets a Remove URR pull the residual counters for its Usage Report.
    async fn established_session() -> (
        Arc<PfcpServer>,
        UdpSocket,
        SocketAddr,
        mpsc::Receiver<PfcpSessionEvent>,
        Arc<crate::data_plane::DataPlane>,
        u64,
    ) {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let mut dp = crate::data_plane::DataPlane::new(Arc::new(AtomicBool::new(false)));
        dp.gtpu_socket = Some(Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()));
        let dp = Arc::new(dp);
        server.set_data_plane(dp.clone());

        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x4242,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr_body(1, 100, 1, 1, 1));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 5));
        b.add_tlv(
            pfcp_ie::CREATE_URR,
            &urr_body(1, Some(1_000_000), Some(60), Some(30)),
        );
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 2, &b.build())).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RequestAccepted as u8,
            "the establishment this fixture depends on must succeed"
        );
        let (hdr, _) = ParsedPfcpHeader::parse(&resp).unwrap();
        let _ = hdr;
        let upf_seid = server
            .sessions
            .read()
            .await
            .keys()
            .copied()
            .next()
            .expect("the server must hold the session it just accepted");

        let evt = rx.recv().await.expect("SessionEstablished");
        crate::handle_pfcp_session_event(&dp, evt).await;
        assert!(
            dp.sessions.find_by_seid(upf_seid).is_some(),
            "the data plane must hold the session before any modification"
        );
        (server, smf, addr, rx, dp, upf_seid)
    }

    /// Apply the next session event through the production handler.
    async fn apply_next(
        rx: &mut mpsc::Receiver<PfcpSessionEvent>,
        dp: &crate::data_plane::DataPlane,
    ) {
        let evt = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .expect("a session event must be emitted")
            .expect("channel open");
        crate::handle_pfcp_session_event(dp, evt).await;
    }

    // ------------------------------------------------------------------
    // #1475: the QER MBR is policed at the rate the SMF put on the wire.
    // ------------------------------------------------------------------

    /// A Create/Update QER body as smfd's `build_create_qer` encodes the
    /// Session-AMBR QER: QER ID, Gate Status (both OPEN), MBR, QFI. The MBR IE
    /// is spelled out byte for byte: TS 29.244 §8.2.8, two 5-octet binary
    /// fields in kbit/s (1 kbps = 1000 bps), UL then DL.
    fn ambr_qer_body_1475(id: u32, ul_kbps: u64, dl_kbps: u64) -> Vec<u8> {
        let mut mbr = Vec::new();
        mbr.extend_from_slice(&ul_kbps.to_be_bytes()[3..8]);
        mbr.extend_from_slice(&dl_kbps.to_be_bytes()[3..8]);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::QER_ID, id);
        b.add_u8(25, 0x00); // Gate Status (§8.2.7): UL and DL OPEN
        b.add_tlv(26, &mbr); // MBR (§8.2.8)
        b.add_u8(pfcp_ie::QFI, 9);
        b.build()
    }

    /// UL G-PDU from UE 10.45.0.42 on TEID 0x1234 (the F-TEID `pdr_body` sets),
    /// carrying an IPv4/UDP packet of exactly `len` bytes.
    fn ul_gpdu_1475(len: usize) -> Vec<u8> {
        let mut ip = vec![0u8; len];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17; // UDP
        ip[12..16].copy_from_slice(&[10, 45, 0, 42]);
        ip[16..20].copy_from_slice(&[8, 8, 8, 8]);
        let csum = crate::data_plane::ipv4_header_checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        ip[20..22].copy_from_slice(&1234u16.to_be_bytes());
        ip[22..24].copy_from_slice(&53u16.to_be_bytes());
        ip[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
        crate::data_plane::encapsulate_dl_gpdu(&ip, 0x1234, None)
    }

    /// How `offer_ul_1475` spaces its packets.
    #[derive(Clone, Copy)]
    enum Pace1475 {
        /// Back-to-back, as fast as the runner goes.
        Flat,
        /// At least this long between packets (sleep after each send). A
        /// stalled runner only widens the gaps, so the offer never exceeds
        /// the nominal rate and never bunches.
        MinGap(std::time::Duration),
        /// Packet `i` at `start + i * gap`. A stalled runner catches up in a
        /// burst, so the offer never falls below the nominal rate.
        Deadline(std::time::Duration),
    }

    /// Offer exactly `count` UL packets of `len` bytes through the real
    /// `handle_uplink_packet`. The volume is fixed, never "as many as fit in a
    /// wall-clock window", so the outcome depends on the bytes offered and the
    /// elapsed time returned, not on how fast the runner is.
    /// Returns (qer_gate drops, elapsed s).
    async fn offer_ul_1475(
        dp: &crate::data_plane::DataPlane,
        tun: &std::fs::File,
        len: usize,
        count: u32,
        pace: Pace1475,
    ) -> (u64, f64) {
        use crate::data_plane::DropReason;
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(tun);
        let gnb: SocketAddr = "127.0.0.1:2152".parse().unwrap();
        let pkt = ul_gpdu_1475(len);
        let drops_before = dp.stats.drops(DropReason::QerGate);
        let start = tokio::time::Instant::now();
        for i in 0..count {
            match pace {
                Pace1475::Flat => {}
                Pace1475::MinGap(gap) if i > 0 => tokio::time::sleep(gap).await,
                Pace1475::MinGap(_) => {}
                Pace1475::Deadline(gap) => tokio::time::sleep_until(start + gap * i).await,
            }
            dp.handle_uplink_packet(&pkt, gnb, fd).await;
        }
        let elapsed = start.elapsed().as_secs_f64();
        (dp.stats.drops(DropReason::QerGate) - drops_before, elapsed)
    }

    /// **#1475, TS 29.244 §8.2.8 / §5.4.** A Session-AMBR QER installed through
    /// the real N4 path (Establishment, then the Update QER smfd sends when the
    /// PCF lowers the AMBR, as in demo d444a) is policed at the rate on the wire.
    ///
    /// upfd used to scale the kbit/s field to bit/s and hand that to a policer
    /// that takes kbit/s, so 64 kbps was policed as 64 Mbps and nothing was ever
    /// dropped (the EKS run's `qer_gate` stayed 0).
    #[tokio::test]
    async fn a_64_kbps_session_ambr_drops_above_64_kbps_as_qer_gate_1475() {
        use crate::data_plane::DropReason;
        let ms = std::time::Duration::from_millis;
        let (_server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let tun = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null stands in for the TUN");

        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        // PDR 1 (UL, Access) -> FAR 1 FORW, QER 1 = the subscribed 1 Gbps AMBR.
        let mut pdr = crate::n4_build::PfcpMessageBuilder::new();
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 0);
        pdi.add_f_teid(&crate::n4_build::FTeid {
            teid: 0x1234,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 4)),
            ipv6: None,
            choose: false,
            choose_id: None,
        });
        pdi.add_ue_ip_address(
            &crate::n4_build::UeIpAddress {
                ipv4: Some(Ipv4Addr::new(10, 45, 0, 42)),
                ipv6: None,
                ipv6_prefix_len: 0,
            },
            false,
        );
        pdr.add_pdr_id(1);
        pdr.add_u32(pfcp_ie::PRECEDENCE, 100);
        pdr.add_tlv(pfcp_ie::PDI, &pdi.build());
        pdr.add_u32(pfcp_ie::FAR_ID, 1);
        pdr.add_u32(pfcp_ie::QER_ID, 1);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x1475,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr.build());
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(
            pfcp_ie::CREATE_QER,
            &ambr_qer_body_1475(1, 1_000_000, 1_000_000),
        );
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 2, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let (hdr, _) = ParsedPfcpHeader::parse(&resp).unwrap();
        let _ = hdr;
        apply_next(&mut rx, &dp).await;
        let upf_seid = dp
            .sessions
            .find_by_ul_teid(0x1234)
            .expect("the data plane holds the established session")
            .upf_seid;

        // At 1 Gbps (125 MB/s, a 250 MB burst that starts full), 1 MB offered
        // back-to-back fits inside the burst and passes untouched however fast
        // the runner offers it (#1487: a fixed-duration offer reached 1.5 Gbps
        // on a fast runner and was rightly policed). A policer reading the
        // field 1000x too LOW (1 Mbps: 125 kB/s, 250 kB burst) would pass only
        // 250 kB + 125 kB/s x elapsed, so it drops here whenever the offer ran
        // above 1.4 Mbps; asserting 2 Mbps keeps that guard meaningful.
        let (drops, secs) = offer_ul_1475(&dp, &tun, 500, 2000, Pace1475::Flat).await;
        let offered_bps = (2000 * 500 * 8) as f64 / secs;
        assert!(
            offered_bps > 2.0 * 1_000_000.0,
            "the 1 Gbps leg offered only {offered_bps:.0} bit/s: cannot tell 1 Gbps from 1 Mbps"
        );
        assert_eq!(drops, 0, "1 Gbps AMBR must not drop 1 MB (2000 x 500 B)");

        // The PCF lowers UL Session-AMBR to 64 kbps: smfd sends Update QER with
        // UL MBR = 64 (kbit/s) on the wire.
        let mut m = crate::n4_build::PfcpMessageBuilder::new();
        m.add_tlv(pfcp_ie::UPDATE_QER, &ambr_qer_body_1475(1, 64, 1_000_000));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &m.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        // Below the AMBR: 10 x 200 B at least 50 ms apart (<= 32 kbps). Each gap
        // refills a 64 kbps bucket (8000 B/s, 16 kB cap) by >= 400 B, more
        // than the 200 B the next packet takes, so all of it passes however
        // slow the runner is.
        let (drops, _) = offer_ul_1475(&dp, &tun, 200, 10, Pace1475::MinGap(ms(50))).await;
        assert_eq!(drops, 0, "32 kbps under a 64 kbps AMBR must all pass");

        // Above it: 200 x 500 B on a 5 ms schedule (800 kbps) for about 1 s. A
        // late runner catches up, so the offer stays above 64 kbps; the 100 kB
        // offered exceeds what the bucket can pass (16 kB + 8000 B/s) unless
        // the leg takes over 10 s.
        let sent = 200u64;
        let (drops, secs) =
            offer_ul_1475(&dp, &tun, 500, sent as u32, Pace1475::Deadline(ms(5))).await;
        let offered_bps = (sent * 500 * 8) as f64 / secs;
        assert!(
            offered_bps > 2.0 * 64_000.0,
            "the above-rate leg offered only {offered_bps:.0} bit/s"
        );
        assert!(
            drops > 0,
            "traffic above a 64 kbps AMBR must be dropped as qer_gate ({sent} sent)"
        );
        // What passed is the 64 kbps refill plus the 16 kB burst, ~1 packet slack.
        let passed_bytes = ((sent - drops) * 500) as f64;
        let ceiling = 16_000.0 + 8000.0 * secs + 500.0;
        assert!(
            passed_bytes <= ceiling,
            "passed {passed_bytes} B in {secs:.3} s: above 64 kbps (ceiling {ceiling:.0} B)"
        );
        assert!(
            passed_bytes >= 0.5 * 8000.0 * secs,
            "passed only {passed_bytes} B in {secs:.3} s: policed well below 64 kbps"
        );
        assert_eq!(
            dp.stats
                .dropped_packets
                .load(std::sync::atomic::Ordering::Relaxed),
            dp.stats.drops(DropReason::QerGate),
            "every drop is qer_gate: {}",
            dp.stats.summary()
        );
    }

    // ------------------------------------------------------------------
    // #1478: an Update QER changes only the IEs it carries (Table 7.5.4.5-1).
    // ------------------------------------------------------------------

    /// A QER body of QER ID `id` with the given IEs, each left out when `None`:
    /// Gate Status octet (§8.2.7), the MBR and GBR as raw values (§8.2.8, §8.2.9: two
    /// 5-octet kbit/s fields), QFI.
    fn qer_body_1478(
        id: u32,
        gate: Option<u8>,
        mbr: Option<&[u8]>,
        gbr: Option<&[u8]>,
        qfi: Option<u8>,
    ) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::QER_ID, id);
        if let Some(g) = gate {
            b.add_u8(25, g);
        }
        if let Some(m) = mbr {
            b.add_tlv(26, m);
        }
        if let Some(g) = gbr {
            b.add_tlv(27, g);
        }
        if let Some(q) = qfi {
            b.add_u8(pfcp_ie::QFI, q);
        }
        b.build()
    }

    /// An MBR or GBR value: UL then DL, 5 octets each, kbit/s.
    fn rates_1478(ul_kbps: u64, dl_kbps: u64) -> Vec<u8> {
        let mut v = ul_kbps.to_be_bytes()[3..8].to_vec();
        v.extend_from_slice(&dl_kbps.to_be_bytes()[3..8]);
        v
    }

    /// Establish, through the real N4 handler, the #1475 session (UL PDR 1 on TEID
    /// 0x1234, FAR 1 FORW) with QER 1 = `qer`, apply it to `dp` and return the
    /// Establishment Response.
    async fn establish_with_qer_1478(
        smf: &UdpSocket,
        addr: SocketAddr,
        rx: &mut mpsc::Receiver<PfcpSessionEvent>,
        dp: &crate::data_plane::DataPlane,
        qer: &[u8],
    ) -> Vec<u8> {
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 0);
        pdi.add_f_teid(&crate::n4_build::FTeid {
            teid: 0x1234,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 4)),
            ipv6: None,
            choose: false,
            choose_id: None,
        });
        pdi.add_ue_ip_address(
            &crate::n4_build::UeIpAddress {
                ipv4: Some(Ipv4Addr::new(10, 45, 0, 42)),
                ipv6: None,
                ipv6_prefix_len: 0,
            },
            false,
        );
        let mut pdr = crate::n4_build::PfcpMessageBuilder::new();
        pdr.add_pdr_id(1);
        pdr.add_u32(pfcp_ie::PRECEDENCE, 100);
        pdr.add_tlv(pfcp_ie::PDI, &pdi.build());
        pdr.add_u32(pfcp_ie::FAR_ID, 1);
        pdr.add_u32(pfcp_ie::QER_ID, 1);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x1478,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr.build());
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_QER, qer);
        let resp = exchange(smf, addr, &encode_pfcp(50, Some(0), 2, &b.build())).await;
        if response_cause(&resp) == PfcpCause::RequestAccepted as u8 {
            apply_next(rx, dp).await;
        }
        resp
    }

    /// Send a Session Modification carrying `update_qer` as its only IE; apply the
    /// event when it is accepted. Returns the response.
    async fn update_qer_1478(
        smf: &UdpSocket,
        addr: SocketAddr,
        rx: &mut mpsc::Receiver<PfcpSessionEvent>,
        dp: &crate::data_plane::DataPlane,
        update_qer: &[u8],
    ) -> Vec<u8> {
        let upf_seid = dp.sessions.find_by_ul_teid(0x1234).expect("held").upf_seid;
        let mut m = crate::n4_build::PfcpMessageBuilder::new();
        m.add_tlv(pfcp_ie::UPDATE_QER, update_qer);
        let resp = exchange(smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &m.build())).await;
        if response_cause(&resp) == PfcpCause::RequestAccepted as u8 {
            apply_next(rx, dp).await;
        }
        resp
    }

    fn offending_ie_1478(resp: &[u8]) -> Option<u16> {
        let (_, body) = ParsedPfcpHeader::parse(resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        ParsedIe::find_ie(&ies, pfcp_ie::OFFENDING_IE)
            .map(|ie| u16::from_be_bytes([ie.value[0], ie.value[1]]))
    }

    /// **#1478.** A third-party SMF's Update QER that changes only the QFI keeps the
    /// 64 kbps UL MBR: traffic above it is still dropped as qer_gate. upfd used to
    /// rebuild the QER from the Update's IEs, so the cap was lifted and nothing was
    /// dropped. The fixed-volume, deadline-paced offer is the #1487 rule.
    #[tokio::test]
    async fn an_update_qer_without_an_mbr_keeps_the_rate_cap_1478() {
        let ms = std::time::Duration::from_millis;
        let (_server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let tun = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null stands in for the TUN");
        let create = qer_body_1478(
            1,
            Some(0x00),
            Some(&rates_1478(64, 1_000_000)),
            None,
            Some(9),
        );
        let resp = establish_with_qer_1478(&smf, addr, &mut rx, &dp, &create).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);

        // The Update carries the QER ID and a new QFI only.
        let update = qer_body_1478(1, None, None, None, Some(5));
        let resp = update_qer_1478(&smf, addr, &mut rx, &dp, &update).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let session = dp.sessions.find_by_ul_teid(0x1234).unwrap();
        {
            let qers = session.qers.read().unwrap();
            assert_eq!(qers[&1].qfi, Some(5), "the QFI it carried is applied");
            assert_eq!((qers[&1].ul_mbr, qers[&1].dl_mbr), (64, 1_000_000));
            assert!(qers[&1].ul_gate_open && qers[&1].dl_gate_open);
        }

        // 200 x 500 B on a 5 ms schedule (800 kbps): above 64 kbps, so it drops.
        let sent = 200u64;
        let (drops, secs) =
            offer_ul_1475(&dp, &tun, 500, sent as u32, Pace1475::Deadline(ms(5))).await;
        let offered_bps = (sent * 500 * 8) as f64 / secs;
        assert!(
            offered_bps > 2.0 * 64_000.0,
            "the offer ran at only {offered_bps:.0} bit/s"
        );
        assert!(drops > 0, "the 64 kbps cap must still drop ({sent} sent)");
        let passed_bytes = ((sent - drops) * 500) as f64;
        let ceiling = 16_000.0 + 8000.0 * secs + 500.0;
        assert!(
            passed_bytes <= ceiling,
            "passed {passed_bytes} B in {secs:.3} s: above 64 kbps (ceiling {ceiling:.0} B)"
        );
    }

    /// #4095 (TS 29.244 §8.2.115): the Averaging Window of a QER is used from the
    /// Establishment, from a Create QER of a Modification, and from an Update QER.
    #[tokio::test]
    async fn the_averaging_window_over_n4_is_used_4095() {
        let (_server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let body = |id, mbr: Option<&[u8]>, window_ms: u32| {
            let mut b = qer_body_1478(id, None, mbr, None, None);
            b.extend_from_slice(&[0, 157, 0, 4]);
            b.extend_from_slice(&window_ms.to_be_bytes());
            b
        };
        let rates = rates_1478(64, 64);
        let create = body(1, Some(&rates), 500);
        establish_with_qer_1478(&smf, addr, &mut rx, &dp, &create).await;
        let session = dp.sessions.find_by_ul_teid(0x1234).expect("held");
        let window = |id| session.qers.read().unwrap()[&id].averaging_window_ms;
        assert_eq!(window(1), 500);

        let mut m = crate::n4_build::PfcpMessageBuilder::new();
        m.add_tlv(pfcp_ie::CREATE_QER, &body(2, Some(&rates), 700));
        m.add_tlv(pfcp_ie::UPDATE_QER, &body(1, None, 900));
        let request = encode_pfcp(52, Some(session.upf_seid), 3, &m.build());
        let resp = exchange(&smf, addr, &request).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!((window(1), window(2)), (900, 700));
    }

    /// **#1478.** An Update QER that changes only the MBR leaves a CLOSED uplink gate
    /// closed: every UL packet is still dropped. upfd used to rebuild the QER, so the
    /// absent Gate Status opened both gates.
    #[tokio::test]
    async fn an_update_qer_without_gate_status_keeps_a_closed_gate_1478() {
        use crate::data_plane::DropReason;
        let (_server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let tun = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null stands in for the TUN");
        // Gate Status 0x04: UL CLOSED (bits 3-4 = 1), DL OPEN (§8.2.7).
        let create = qer_body_1478(1, Some(0x04), None, None, Some(9));
        let resp = establish_with_qer_1478(&smf, addr, &mut rx, &dp, &create).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);

        let update = qer_body_1478(1, None, Some(&rates_1478(1_000_000, 1_000_000)), None, None);
        let resp = update_qer_1478(&smf, addr, &mut rx, &dp, &update).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let session = dp.sessions.find_by_ul_teid(0x1234).unwrap();
        {
            let qers = session.qers.read().unwrap();
            assert_eq!(qers[&1].ul_mbr, 1_000_000, "the MBR it carried is applied");
            assert!(!qers[&1].ul_gate_open, "the UL gate stays closed");
            assert!(qers[&1].dl_gate_open);
            assert_eq!(qers[&1].qfi, Some(9), "the QFI is kept");
        }

        // 10 x 500 B is far inside the 1 Gbps burst: only the gate can drop them.
        let (drops, _) = offer_ul_1475(&dp, &tun, 500, 10, Pace1475::Flat).await;
        assert_eq!(drops, 10, "a closed UL gate drops every UL packet");
        assert_eq!(dp.stats.drops(DropReason::QerGate), 10);
    }

    /// **#1478.** An MBR or GBR IE shorter than its two 5-octet fields is malformed:
    /// an Update QER carrying one is refused with "Mandatory IE incorrect" naming the
    /// Update QER (§7.6.8), and the QER keeps its cap. It used to be ignored, which
    /// in an Update QER also lifted the cap.
    #[tokio::test]
    async fn a_short_mbr_or_gbr_in_an_update_qer_is_refused_1478() {
        let (_server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let create = qer_body_1478(1, Some(0x00), Some(&rates_1478(64, 64)), None, Some(9));
        let resp = establish_with_qer_1478(&smf, addr, &mut rx, &dp, &create).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);

        let short = rates_1478(1_000_000, 1_000_000)[..9].to_vec();
        for update in [
            qer_body_1478(1, Some(0x00), Some(&short), None, None),
            qer_body_1478(1, Some(0x00), None, Some(&short), None),
            qer_body_1478(1, Some(0x00), Some(&[]), None, None),
        ] {
            let resp = update_qer_1478(&smf, addr, &mut rx, &dp, &update).await;
            assert_eq!(response_cause(&resp), PfcpCause::MandatoryIeIncorrect as u8);
            assert_eq!(offending_ie_1478(&resp), Some(pfcp_ie::UPDATE_QER));
        }
        let session = dp.sessions.find_by_ul_teid(0x1234).unwrap();
        let qers = session.qers.read().unwrap();
        assert_eq!(
            (qers[&1].ul_mbr, qers[&1].dl_mbr),
            (64, 64),
            "the cap stands"
        );
    }

    /// **#1478.** A Create QER with a short MBR rejects the Session Establishment with
    /// "Mandatory IE incorrect" naming the Create QER (§7.6.8); no session is held.
    /// It used to be ignored, so the QER was installed without its cap.
    #[tokio::test]
    async fn a_short_mbr_in_a_create_qer_rejects_the_establishment_1478() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let short = rates_1478(64, 64)[..5].to_vec();
        let create = qer_body_1478(1, Some(0x00), Some(&short), None, Some(9));
        let resp = establish_with_qer_1478(&smf, addr, &mut rx, &dp, &create).await;
        assert_eq!(resp[1], pfcp_type::SESSION_ESTABLISHMENT_RESPONSE);
        assert_eq!(response_cause(&resp), PfcpCause::MandatoryIeIncorrect as u8);
        assert_eq!(offending_ie_1478(&resp), Some(pfcp_ie::CREATE_QER));
        assert!(
            server.sessions.read().await.is_empty(),
            "no session is held"
        );
    }

    /// A grouped IE body holding only `ies`, each `(type, value)`.
    fn grouped_1532(ies: &[(u16, &[u8])]) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        for (t, v) in ies {
            b.add_tlv(*t, v);
        }
        b.build()
    }

    /// An association, then a Session Establishment of PDR 1 (QER 1, URR 1),
    /// FAR 1 FORW, QER 1 and URR 1, plus `extra` IEs. Returns the response.
    async fn establish_1532(
        smf: &UdpSocket,
        addr: SocketAddr,
        seq: u32,
        extra: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(smf, addr, &encode_pfcp(5, None, seq, &assoc)).await;
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x1532,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr_body(1, 100, 1, 1, 1));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 9));
        b.add_tlv(
            pfcp_ie::CREATE_URR,
            &urr_body(1, Some(1_000_000), None, None),
        );
        for (t, v) in extra {
            b.add_tlv(*t, v);
        }
        exchange(smf, addr, &encode_pfcp(50, Some(0), seq + 1, &b.build())).await
    }

    /// **#1532.** A Create PDR, FAR or URR that its parser refuses rejects the
    /// Session Establishment with "Mandatory IE incorrect" naming the grouped IE
    /// (TS 29.244 §7.6.8); no session is held and nothing reaches the data plane.
    /// Each used to be dropped with a warning and the session accepted without it.
    /// The same request without the malformed IE is accepted.
    #[tokio::test]
    async fn a_malformed_create_pdr_far_or_urr_rejects_the_establishment_1532() {
        let pdi_short_fteid =
            grouped_1532(&[(pfcp_ie::SOURCE_INTERFACE, &[0]), (pfcp_ie::F_TEID, &[])]);
        let pdi_short_ue_ip = grouped_1532(&[
            (pfcp_ie::SOURCE_INTERFACE, &[1]),
            (pfcp_ie::UE_IP_ADDRESS, &[]),
        ]);
        let fp_short_ohc = grouped_1532(&[
            (pfcp_ie::DESTINATION_INTERFACE, &[0]),
            (pfcp_ie::OUTER_HEADER_CREATION, &[0x01, 0x00]),
        ]);
        // #1598: a missing rule ID is cause 66 (Create PDR, Create FAR: M at
        // establishment) or 67 (Create URR: C) with the ID's type; a malformed
        // value stays 69 with the grouped IE.
        let incorrect = PfcpCause::MandatoryIeIncorrect;
        let cases: Vec<(&str, u16, Vec<u8>, PfcpCause, u16)> = vec![
            (
                "PDR without a PDR ID",
                pfcp_ie::CREATE_PDR,
                grouped_1532(&[(pfcp_ie::PRECEDENCE, &200u32.to_be_bytes())]),
                PfcpCause::MandatoryIeMissing,
                pfcp_ie::PDR_ID,
            ),
            (
                "PDR with an empty F-TEID",
                pfcp_ie::CREATE_PDR,
                grouped_1532(&[
                    (pfcp_ie::PDR_ID, &2u16.to_be_bytes()),
                    (pfcp_ie::PRECEDENCE, &200u32.to_be_bytes()),
                    (pfcp_ie::PDI, &pdi_short_fteid),
                    (pfcp_ie::FAR_ID, &1u32.to_be_bytes()),
                ]),
                incorrect,
                pfcp_ie::CREATE_PDR,
            ),
            (
                "PDR with an empty UE IP Address",
                pfcp_ie::CREATE_PDR,
                grouped_1532(&[
                    (pfcp_ie::PDR_ID, &2u16.to_be_bytes()),
                    (pfcp_ie::PRECEDENCE, &200u32.to_be_bytes()),
                    (pfcp_ie::PDI, &pdi_short_ue_ip),
                    (pfcp_ie::FAR_ID, &1u32.to_be_bytes()),
                ]),
                incorrect,
                pfcp_ie::CREATE_PDR,
            ),
            (
                "FAR without a FAR ID",
                pfcp_ie::CREATE_FAR,
                grouped_1532(&[(pfcp_ie::APPLY_ACTION, &[0x02, 0x00])]),
                PfcpCause::MandatoryIeMissing,
                pfcp_ie::FAR_ID,
            ),
            (
                "FAR with a short Outer Header Creation",
                pfcp_ie::CREATE_FAR,
                grouped_1532(&[
                    (pfcp_ie::FAR_ID, &2u32.to_be_bytes()),
                    (pfcp_ie::APPLY_ACTION, &[0x02, 0x00]),
                    (pfcp_ie::FORWARDING_PARAMETERS, &fp_short_ohc),
                ]),
                incorrect,
                pfcp_ie::CREATE_FAR,
            ),
            (
                "URR without a URR ID",
                pfcp_ie::CREATE_URR,
                grouped_1532(&[(pfcp_ie::MEASUREMENT_METHOD, &[0x02])]),
                PfcpCause::ConditionalIeMissing,
                pfcp_ie::URR_ID,
            ),
        ];
        for (seq, (what, ie_type, body, cause, offending)) in (0u32..).step_by(10).zip(cases) {
            let (server, smf, addr, mut rx) = spawn_test_server().await;
            let resp = establish_1532(&smf, addr, seq + 1, &[(ie_type, body)]).await;
            assert_eq!(resp[1], pfcp_type::SESSION_ESTABLISHMENT_RESPONSE, "{what}");
            assert_eq!(response_cause(&resp), cause as u8, "{what}");
            assert_eq!(offending_ie_1478(&resp), Some(offending), "{what}");
            assert!(
                server.sessions.read().await.is_empty(),
                "{what}: no session"
            );
            assert!(rx.try_recv().is_err(), "{what}: nothing installed");
        }

        // Control: the same establishment without the malformed IE is accepted.
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let resp = establish_1532(&smf, addr, 1, &[]).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(server.sessions.read().await.len(), 1);
    }

    fn usage_reports_in(resp: &[u8]) -> Vec<(u32, u64)> {
        usage_reports_of(resp, pfcp_ie::USAGE_REPORT_SMR)
    }

    /// `(urr_id, total volume)` of the Usage Reports in a Session Report REQUEST.
    fn usage_reports_in_report(req: &[u8]) -> Vec<(u32, u64)> {
        usage_reports_of(req, pfcp_ie::USAGE_REPORT_SRR)
    }

    fn usage_reports_of(resp: &[u8], ie_type: u16) -> Vec<(u32, u64)> {
        let (_, body) = ParsedPfcpHeader::parse(resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        ParsedIe::find_all_ies(&ies, ie_type)
            .iter()
            .filter_map(|ie| {
                let inner = ParsedIe::parse_all(&ie.value);
                let id = ParsedIe::find_ie(&inner, pfcp_ie::URR_ID)?;
                let urr_id =
                    u32::from_be_bytes([id.value[0], id.value[1], id.value[2], id.value[3]]);
                // Volume Measurement (§8.2.14): flags byte then the selected u64s,
                // total first.
                let vm = ParsedIe::find_ie(&inner, pfcp_ie::VOLUME_MEASUREMENT)?;
                let total = if vm.value.len() >= 9 && vm.value[0] & 0x01 != 0 {
                    u64::from_be_bytes(vm.value[1..9].try_into().ok()?)
                } else {
                    0
                };
                Some((urr_id, total))
            })
            .collect()
    }

    /// #583: a forwarding tunnel created mid-session -- an Access-source PDR whose F-TEID
    /// the UPF chooses (zero TEID, this tree's SMF's spelling) and a FAR back toward the
    /// access side. The response must carry the allocated F-TEID in a Created PDR, the
    /// data plane must route that TEID to the session and detect the PDR on it, and the
    /// FAR's endpoint must not move the session's own DL tunnel.
    #[tokio::test]
    async fn a_modification_allocates_the_f_teid_of_a_pdr_it_creates() {
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let dl_before = server.sessions.read().await[&upf_seid].dl_teid;

        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 0);
        pdi.add_tlv(pfcp_ie::F_TEID, &[0x00, 0, 0, 0, 0]); // TEID 0: the UPF chooses
        let mut pdr = crate::n4_build::PfcpMessageBuilder::new();
        pdr.add_pdr_id(0x55);
        pdr.add_u32(pfcp_ie::PRECEDENCE, 10);
        pdr.add_tlv(pfcp_ie::PDI, &pdi.build());
        pdr.add_u8(pfcp_ie::OUTER_HEADER_REMOVAL, 0);
        pdr.add_u32(pfcp_ie::FAR_ID, 0x50);
        pdr.add_u32(pfcp_ie::QER_ID, 0x55);
        let mut fp = crate::n4_build::PfcpMessageBuilder::new();
        fp.add_u8(pfcp_ie::DESTINATION_INTERFACE, 0);
        fp.add_tlv(
            pfcp_ie::OUTER_HEADER_CREATION,
            &[0x01, 0x00, 0x00, 0x00, 0x0F, 0x0D, 127, 58, 3, 1],
        );
        let mut far = crate::n4_build::PfcpMessageBuilder::new();
        far.add_u32(pfcp_ie::FAR_ID, 0x50);
        far.add_tlv(pfcp_ie::APPLY_ACTION, &[0x02, 0x00]); // FORW, octet 5
        far.add_tlv(pfcp_ie::FORWARDING_PARAMETERS, &fp.build());
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr.build());
        b.add_tlv(pfcp_ie::CREATE_FAR, &far.build());
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(0x55, 5));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);

        let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        let created = ParsedIe::find_ie(&ies, pfcp_ie::CREATED_PDR)
            .expect("a Created PDR for the PDR whose F-TEID the UPF chose");
        let inner = ParsedIe::parse_all(&created.value);
        let id = ParsedIe::find_ie(&inner, pfcp_ie::PDR_ID).unwrap();
        assert_eq!(id.value[..], [0x00, 0x55]);
        let fteid = crate::n4_build::ParsedFTeid::parse(
            &ParsedIe::find_ie(&inner, pfcp_ie::F_TEID).unwrap().value,
        )
        .unwrap();
        assert_ne!(fteid.teid, 0);
        assert!(fteid.ipv4.is_some(), "the UPF's GTP-U address");

        apply_next(&mut rx, &dp).await;
        let session = dp
            .sessions
            .find_by_ul_teid(fteid.teid)
            .expect("the allocated TEID routes to the session");
        assert_eq!(session.upf_seid, upf_seid);
        assert_eq!(
            session.pdr_teids.read().unwrap().get(&0x55),
            Some(&fteid.teid),
            "the PDR detects on the tunnel allocated for it"
        );
        assert_eq!(
            server.sessions.read().await[&upf_seid].dl_teid,
            dl_before,
            "a relay FAR's endpoint is not the session's downlink tunnel"
        );
    }

    /// The F-TEID of the Created PDR for `pdr_id` in a session response.
    fn created_f_teid(resp: &[u8], pdr_id: u16) -> crate::n4_build::ParsedFTeid {
        let (_, body) = ParsedPfcpHeader::parse(resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        for created in ParsedIe::find_all_ies(&ies, pfcp_ie::CREATED_PDR) {
            let inner = ParsedIe::parse_all(&created.value);
            let id = ParsedIe::find_ie(&inner, pfcp_ie::PDR_ID).unwrap();
            if id.value[..] == pdr_id.to_be_bytes() {
                return crate::n4_build::ParsedFTeid::parse(
                    &ParsedIe::find_ie(&inner, pfcp_ie::F_TEID).unwrap().value,
                )
                .unwrap();
            }
        }
        panic!("no Created PDR {pdr_id}");
    }

    /// A Session Modification creating Access PDR `pdr_id` whose F-TEID IE value is
    /// `f_teid`; returns the response.
    /// The Failed Rule ID IE value of a response (#1154).
    fn failed_rule_id(resp: &[u8]) -> Option<Vec<u8>> {
        let (_, body) = ParsedPfcpHeader::parse(resp).ok()?;
        ParsedIe::find_ie(&ParsedIe::parse_all(body), pfcp_ie::FAILED_RULE_ID)
            .map(|ie| ie.value.to_vec())
    }

    async fn modify_creating_pdr(
        smf: &UdpSocket,
        addr: SocketAddr,
        upf_seid: u64,
        seq: u32,
        pdr_id: u16,
        f_teid: &[u8],
    ) -> Vec<u8> {
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 0);
        pdi.add_tlv(pfcp_ie::F_TEID, f_teid);
        let mut pdr = crate::n4_build::PfcpMessageBuilder::new();
        pdr.add_pdr_id(pdr_id);
        pdr.add_u32(pfcp_ie::PRECEDENCE, 10);
        pdr.add_tlv(pfcp_ie::PDI, &pdi.build());
        pdr.add_u8(pfcp_ie::OUTER_HEADER_REMOVAL, 0);
        pdr.add_u32(pfcp_ie::FAR_ID, 1);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr.build());
        let resp = exchange(smf, addr, &encode_pfcp(52, Some(upf_seid), seq, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        resp
    }

    // ------------------------------------------------------------------
    // #1815: TEIDs the UPF chose go back to its pool when the request that
    // chose them is rejected, and when the PDRs or the session holding them
    // go away.

    /// A Create PDR `pdr_id` (Access, FAR 1) whose F-TEID is `f_teid`.
    fn create_pdr_1815(pdr_id: u16, f_teid: &[u8]) -> Vec<u8> {
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 0);
        pdi.add_tlv(pfcp_ie::F_TEID, f_teid);
        let mut pdr = crate::n4_build::PfcpMessageBuilder::new();
        pdr.add_pdr_id(pdr_id);
        pdr.add_u32(pfcp_ie::PRECEDENCE, 10);
        pdr.add_tlv(pfcp_ie::PDI, &pdi.build());
        pdr.add_u32(pfcp_ie::FAR_ID, 1);
        pdr.build()
    }

    /// A Session Modification creating PDRs 0x70 (CH|CHID, CHOOSE ID 7), 0x71
    /// (the same CHOOSE ID) and 0x72 (CH): two TEIDs. With `reject`, it also
    /// updates FAR 99, which the session does not hold, so it is refused.
    fn choosing_modification_1815(reject: bool) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::CREATE_PDR, &create_pdr_1815(0x70, &[0x0D, 7]));
        b.add_tlv(pfcp_ie::CREATE_PDR, &create_pdr_1815(0x71, &[0x0D, 7]));
        b.add_tlv(pfcp_ie::CREATE_PDR, &create_pdr_1815(0x72, &[0x05]));
        if reject {
            b.add_tlv(pfcp_ie::UPDATE_FAR, &far_body(99, 0x02));
        }
        b.build()
    }

    /// **#1815, TS 29.244 §6.3.3.** A rejected Session Modification gives back
    /// every TEID it chose while being parsed: a Create PDR's CHOOSE, a CHOOSE ID
    /// two PDRs share, and an Update PDR's CHOOSE. So does one for an unknown
    /// SEID. Repeating the rejection takes nothing, and the accepted control
    /// shows the same message does take TEIDs. Before, every rejection burned
    /// the TEIDs it chose.
    #[tokio::test]
    async fn a_rejected_modification_gives_back_the_teids_it_chose_1815() {
        let (server, smf, addr, _rx, _dp, upf_seid) = established_session().await;
        // #1834: PDR 1's SMF-named TEID 0x1234 is reserved, so the pool holds one.
        assert_eq!(server.teids.in_use(), 1, "PDR 1's SMF-named TEID");
        let base = server.teids.in_use();

        for seq in 10..15 {
            let resp = exchange(
                &smf,
                addr,
                &encode_pfcp(52, Some(upf_seid), seq, &choosing_modification_1815(true)),
            )
            .await;
            assert_eq!(
                response_cause(&resp),
                PfcpCause::RuleCreationModificationFailure as u8,
                "Update FAR 99 names no rule of the session"
            );
            assert_eq!(server.teids.in_use(), base, "rejection {seq} holds no TEID");
        }

        // An Update PDR's CHOOSE in a rejected message is given back too.
        let mut upd = crate::n4_build::PfcpMessageBuilder::new();
        upd.add_pdr_id(1);
        upd.add_tlv(pfcp_ie::PDI, &pdi_1682(0, Some(vec![0x05]), None));
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::UPDATE_PDR, &upd.build());
        b.add_tlv(pfcp_ie::UPDATE_FAR, &far_body(99, 0x02));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 20, &b.build())).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RuleCreationModificationFailure as u8
        );
        assert_eq!(server.teids.in_use(), base, "the Update PDR's TEID is back");

        // An unknown SEID: the TEIDs were chosen before the lookup failed.
        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(52, Some(0xdead), 21, &choosing_modification_1815(false)),
        )
        .await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::SessionContextNotFound as u8
        );
        assert_eq!(
            server.teids.in_use(),
            base,
            "nothing held for an unknown SEID"
        );

        // Control: accepted, the same PDRs hold two TEIDs (one per CHOOSE ID).
        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(52, Some(upf_seid), 22, &choosing_modification_1815(false)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(server.teids.in_use(), base + 2, "CHOOSE ID 7 and PDR 0x72");
    }

    /// **#1815.** A chosen TEID is held while a PDR detects on it and given back
    /// once none does: a Remove PDR of one of two PDRs sharing a CHOOSE ID keeps
    /// it, removing the second frees it, an Update PDR moving off a chosen TEID
    /// frees it, and deleting the session frees the rest.
    #[tokio::test]
    async fn a_chosen_teid_is_held_until_no_pdr_detects_on_it_1815() {
        let (server, smf, addr, _rx, _dp, upf_seid) = established_session().await;
        // #1834: PDR 1's SMF-named TEID is held too.
        let base = server.teids.in_use();
        let modify = |seq: u32, body: Vec<u8>| encode_pfcp(52, Some(upf_seid), seq, &body);
        let remove_pdr = |id: u16| {
            let mut r = crate::n4_build::PfcpMessageBuilder::new();
            r.add_pdr_id(id);
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(pfcp_ie::REMOVE_PDR, &r.build());
            b.build()
        };

        let resp = exchange(&smf, addr, &modify(10, choosing_modification_1815(false))).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(server.teids.in_use(), base + 2);

        let resp = exchange(&smf, addr, &modify(11, remove_pdr(0x70))).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            server.teids.in_use(),
            base + 2,
            "PDR 0x71 still detects on CHOOSE ID 7's TEID"
        );

        let resp = exchange(&smf, addr, &modify(12, remove_pdr(0x71))).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            server.teids.in_use(),
            base + 1,
            "no PDR detects on it any more"
        );

        // PDR 0x72 moves to a TEID the SMF names: its chosen one goes back, and
        // the SMF's 0x7777 is held in its place (#1834).
        let mut upd = crate::n4_build::PfcpMessageBuilder::new();
        upd.add_pdr_id(0x72);
        upd.add_tlv(pfcp_ie::PDI, &pdi_1682(0, Some(f_teid_1682(0x7777)), None));
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::UPDATE_PDR, &upd.build());
        let resp = exchange(&smf, addr, &modify(13, b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            server.teids.in_use(),
            base + 1,
            "the moved PDR's chosen TEID is back, and 0x7777 is held"
        );

        // A fresh CHOOSE, then the session goes, and its TEID with it.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::CREATE_PDR, &create_pdr_1815(0x73, &[0x05]));
        let resp = exchange(&smf, addr, &modify(14, b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(server.teids.in_use(), base + 2);
        let resp = exchange(&smf, addr, &encode_pfcp(54, Some(upf_seid), 15, &[])).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            server.teids.in_use(),
            0,
            "every TEID the deleted session held is back, the SMF-named ones too"
        );
    }

    /// **#1815.** A refused establishment gives back the TEIDs its earlier PDRs
    /// chose (PDR 2's CH+V6 cannot be met with no IPv6 GTP-U socket), and an
    /// association's sessions give theirs back when the association goes.
    #[tokio::test]
    async fn establishment_and_association_teids_go_back_1815() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let establish = |pdrs: &[(u16, &[u8])]| {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
            b.add_f_seid(&crate::n4_build::FSeid {
                seid: 0x1815,
                ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
                ipv6: None,
            });
            for (id, f) in pdrs {
                b.add_tlv(pfcp_ie::CREATE_PDR, &create_pdr_1815(*id, f));
            }
            b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
            b.build()
        };

        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(50, Some(0), 2, &establish(&[(1, &[0x05]), (2, &[0x06])])),
        )
        .await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RuleCreationModificationFailure as u8,
            "CH+V6 with no IPv6 socket is refused"
        );
        assert_eq!(server.teids.in_use(), 0, "PDR 1's TEID is back");

        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(50, Some(0), 3, &establish(&[(1, &[0x05]), (2, &[0x05])])),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(server.teids.in_use(), 2);

        // A Session Retention Information naming another CP entity drops it.
        let kept = server
            .retain_association_sessions(
                &SMF_NODE_IE,
                &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
                addr,
            )
            .await;
        assert_eq!(kept, 0);
        assert_eq!(
            server.teids.in_use(),
            0,
            "a dropped session's TEIDs are back"
        );

        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(50, Some(0), 4, &establish(&[(1, &[0x05]), (2, &[0x05])])),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(server.teids.in_use(), 2);
        server
            .end_association(&server.test_association(), "#1815 test")
            .await;
        assert_eq!(
            server.teids.in_use(),
            0,
            "the association's sessions' TEIDs are back"
        );
    }

    /// An establishment from the test SMF (CP F-SEID `cp_seid`) whose PDRs name
    /// the F-TEIDs `teids` (`None` means CH: the UPF chooses).
    fn establishment_1834(cp_seid: u64, teids: &[Option<u32>]) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: cp_seid,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        for (i, teid) in teids.iter().enumerate() {
            let f = match teid {
                Some(t) => f_teid_1682(*t),
                None => vec![0x05],
            };
            b.add_tlv(pfcp_ie::CREATE_PDR, &create_pdr_1815(1 + i as u16, &f));
        }
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.build()
    }

    /// The F-TEID of the Created PDR `pdr_id` in a response.
    fn created_teid_1834(resp: &[u8], pdr_id: u16) -> Option<u32> {
        let (_, body) = ParsedPfcpHeader::parse(resp).ok()?;
        ParsedIe::find_all_ies(&ParsedIe::parse_all(body), pfcp_ie::CREATED_PDR)
            .iter()
            .find_map(|c| {
                let inner = ParsedIe::parse_all(&c.value);
                let id = ParsedIe::find_ie(&inner, pfcp_ie::PDR_ID)?;
                (u16::from_be_bytes([id.value[0], id.value[1]]) == pdr_id).then_some(())?;
                let f = ParsedIe::find_ie(&inner, pfcp_ie::F_TEID)?;
                crate::n4_build::ParsedFTeid::parse(&f.value)
                    .ok()
                    .map(|f| f.teid)
            })
    }

    /// **#1834, TS 29.244 §5.5.3.** A TEID the SMF names itself is held in the
    /// pool, so a later CHOOSE skips it: session A names the very TEID the pool
    /// would hand out next, and session B's CHOOSE gets a different one. Before,
    /// the pool knew only the TEIDs it chose, and gave B session A's tunnel.
    #[tokio::test]
    async fn an_smf_named_teid_is_never_chosen_for_another_session_1834() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let next = server.teids.inner.lock().unwrap().next;
        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(50, Some(0), 2, &establishment_1834(0xA, &[Some(next)])),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(server.teids.in_use(), 1, "A's SMF-named TEID is held");

        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(50, Some(0), 3, &establishment_1834(0xB, &[None])),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let chosen = created_teid_1834(&resp, 1).expect("B's chosen F-TEID");
        assert_ne!(chosen, next, "the pool skips the TEID session A named");
        assert_eq!(chosen, next + 1);
    }

    /// **#1834.** A TEID another session holds, named by the SMF, is refused with
    /// a rule failure naming the PDR and applies nothing: in an establishment
    /// (no session stored, no TEID kept), and in a modification's Create PDR. PDRs
    /// of ONE session may share an SMF-named TEID, at establishment and later. Once
    /// the holder is deleted, the TEID may be named again.
    #[tokio::test]
    async fn a_teid_another_session_holds_is_refused_1834() {
        let (server, smf, addr, _rx, _dp, a_seid) = established_session().await;
        let held = server.teids.in_use();
        let sessions = || server.sessions.try_read().expect("sessions").len();

        // An establishment naming A's 0x1234 (after a CHOOSE, which goes back).
        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(
                50,
                Some(0),
                20,
                &establishment_1834(0xB, &[None, Some(0x1234)]),
            ),
        )
        .await;
        assert_eq!(
            (response_cause(&resp), failed_rule_id(&resp)),
            (
                PfcpCause::RuleCreationModificationFailure as u8,
                Some(vec![0x00, 0x00, 0x02])
            ),
            "PDR 2 names session A's TEID"
        );
        assert_eq!(sessions(), 1, "no session B");
        assert_eq!(server.teids.in_use(), held, "and no TEID kept for it");

        // Two PDRs of one session sharing an SMF-named TEID is fine.
        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(
                50,
                Some(0),
                21,
                &establishment_1834(0xC, &[Some(0x5555), Some(0x5555)]),
            ),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(server.teids.in_use(), held + 1);
        let c_seid = *server
            .sessions
            .try_read()
            .unwrap()
            .keys()
            .find(|k| **k != a_seid)
            .unwrap();

        // A modification of C creating a PDR on A's TEID: refused, nothing applied.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(
            pfcp_ie::CREATE_PDR,
            &create_pdr_1815(0x77, &f_teid_1682(0x1234)),
        );
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(c_seid), 22, &b.build())).await;
        assert_eq!(
            (response_cause(&resp), failed_rule_id(&resp)),
            (
                PfcpCause::RuleCreationModificationFailure as u8,
                Some(vec![0x00, 0x00, 0x77])
            )
        );
        assert!(!server.sessions.try_read().unwrap()[&c_seid]
            .rules
            .pdr_ids
            .contains(&0x77));

        // ... while a PDR on C's own 0x5555, and one on a free TEID, are accepted.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(
            pfcp_ie::CREATE_PDR,
            &create_pdr_1815(0x78, &f_teid_1682(0x5555)),
        );
        b.add_tlv(
            pfcp_ie::CREATE_PDR,
            &create_pdr_1815(0x79, &f_teid_1682(0x6666)),
        );
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(c_seid), 23, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(server.teids.in_use(), held + 2, "0x6666 is now C's");

        // A goes; its TEID may be named again.
        let resp = exchange(&smf, addr, &encode_pfcp(54, Some(a_seid), 24, &[])).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(50, Some(0), 25, &establishment_1834(0xD, &[Some(0x1234)])),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// #2747 (TS 23.527 §4.3.2): a UPF started again does not choose the TEIDs and UP
    /// SEIDs of its last run again.
    ///
    /// REVERT-VERIFIED: with the constant start both servers choose the same ones.
    #[tokio::test]
    async fn a_restarted_upf_does_not_reuse_teids_and_seids_2747() {
        let mut runs = Vec::new();
        for _ in 0..2 {
            let (_server, smf, addr, _rx) = spawn_test_server().await;
            let assoc = build_association_setup_request_payload(Some(1));
            let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
            let body = establishment_1834(0xA, &[None]);
            let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 2, &body)).await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            let teid = created_teid_1834(&resp, 1).expect("a chosen F-TEID");
            assert!(teid >= TeidPool::FIRST);
            let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
            let ies = ParsedIe::parse_all(body);
            let f_seid = ParsedIe::find_ie(&ies, pfcp_ie::F_SEID).unwrap();
            let seid = u64::from_be_bytes(f_seid.value[1..9].try_into().unwrap());
            assert_ne!(seid, 0);
            runs.push((teid, seid));
        }
        assert_ne!(runs[0].0, runs[1].0, "the chosen TEIDs");
        assert_ne!(runs[0].1, runs[1].1, "the UP SEIDs");
    }

    /// **#1815.** The pool skips a TEID still held when its cursor wraps, and
    /// wraps to its first TEID, never to 0.
    #[test]
    fn the_teid_pool_wraps_past_held_teids_1815() {
        let pool = TeidPool::starting_at(0);
        let first = pool.alloc().unwrap();
        assert_eq!(first, TeidPool::FIRST);
        pool.inner.lock().unwrap().next = u32::MAX;
        assert_eq!(pool.alloc(), Some(u32::MAX));
        assert_eq!(
            pool.alloc(),
            Some(TeidPool::FIRST + 1),
            "wrapped past the held first TEID, not to 0"
        );
        pool.release(first);
        pool.inner.lock().unwrap().next = u32::MAX;
        pool.release(u32::MAX);
        assert_eq!(
            pool.alloc(),
            Some(u32::MAX),
            "a released TEID is free again"
        );
        assert_eq!(pool.alloc(), Some(TeidPool::FIRST));
        assert_eq!(pool.in_use(), 3);
    }

    /// #985 (TS 29.244 §8.2.3): with CH set, V4 / V6 say which address family the UP
    /// function assigns. With an IPv6 GTP-U socket the UPF now answers CH+V6 with its
    /// IPv6 address (it always answered IPv4, so an IPv6 gNB sent uplink to IPv4);
    /// CH+V4+V6 gets both; CH+V4 and this tree's zero-TEID request stay IPv4 only.
    #[tokio::test]
    async fn a_chosen_f_teid_carries_the_ipv6_n3_address_when_v6_is_asked_for() {
        let (server, smf, addr, _rx, _dp, upf_seid) = established_session().await;
        let n3_v6: Ipv6Addr = "2001:db8::985".parse().unwrap();
        let node_v4 = Ipv4Addr::LOCALHOST;

        // No IPv6 socket yet: CH+V6 cannot be met, so the PDR is refused (#985
        // review) rather than answered with an IPv4 F-TEID; CH+V4+V6 gets IPv4.
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 0);
        pdi.add_tlv(pfcp_ie::F_TEID, &[0x06]);
        let mut pdr = crate::n4_build::PfcpMessageBuilder::new();
        pdr.add_pdr_id(0x60);
        pdr.add_u32(pfcp_ie::PRECEDENCE, 10);
        pdr.add_tlv(pfcp_ie::PDI, &pdi.build());
        pdr.add_u32(pfcp_ie::FAR_ID, 1);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr.build());
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RuleCreationModificationFailure as u8
        );
        assert_eq!(
            failed_rule_id(&resp),
            Some(vec![0x00, 0x00, 0x60]),
            "#1154: the Failed Rule ID names PDR 0x60"
        );
        let resp = modify_creating_pdr(&smf, addr, upf_seid, 8, 0x65, &[0x07]).await;
        let f = created_f_teid(&resp, 0x65);
        assert_eq!((f.ipv4, f.ipv6), (Some(node_v4), None));

        server.set_n3_ipv6(Some(n3_v6));
        for (seq, pdr_id, flags, want) in [
            (4, 0x61, vec![0x06], (None, Some(n3_v6))), // CH + V6
            (5, 0x62, vec![0x07], (Some(node_v4), Some(n3_v6))), // CH + V4 + V6
            (6, 0x63, vec![0x05], (Some(node_v4), None)), // CH + V4
            (7, 0x64, vec![0x00, 0, 0, 0, 0], (Some(node_v4), None)), // zero TEID, no flag
        ] {
            let resp = modify_creating_pdr(&smf, addr, upf_seid, seq, pdr_id, &flags).await;
            let f = created_f_teid(&resp, pdr_id);
            assert_ne!(f.teid, 0);
            assert_eq!((f.ipv4, f.ipv6), want, "F-TEID request flags {flags:02x?}");
            assert_eq!((f.v4, f.v6), (want.0.is_some(), want.1.is_some()));
        }
    }

    /// #2742 (TS 29.244 §5.5.3): a chosen F-TEID carries the GTP-U address, at an
    /// establishment and in a modification, while the Node ID and the UP F-SEID keep
    /// the N4 address. Without a GTP-U address the PDR is refused.
    #[tokio::test]
    async fn a_chosen_f_teid_carries_the_n3_address_not_the_n4_one_2742() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let n3 = Ipv4Addr::new(198, 51, 100, 7);
        server.set_n3_ipv4(Some(n3));
        let assoc = build_association_setup_request_payload(Some(1));
        let resp = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
        assert_eq!(
            ParsedIe::find_ie(&ParsedIe::parse_all(body), pfcp_ie::NODE_ID)
                .unwrap()
                .value,
            [0, 127, 0, 0, 1],
            "the Node ID is the N4 address"
        );
        let est = establishment_choosing(&[0x05]);
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 2, &est)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(created_f_teid(&resp, 1).ipv4, Some(n3), "establishment");
        let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
        let f_seid = ParsedIe::find_ie(&ParsedIe::parse_all(body), pfcp_ie::F_SEID)
            .unwrap()
            .value
            .clone();
        assert_eq!(
            f_seid[9..],
            [127, 0, 0, 1],
            "the UP F-SEID is the N4 address"
        );
        let upf_seid = u64::from_be_bytes(f_seid[1..9].try_into().unwrap());
        let resp = modify_creating_pdr(&smf, addr, upf_seid, 3, 0x70, &[0x05]).await;
        assert_eq!(created_f_teid(&resp, 0x70).ipv4, Some(n3), "modification");

        server.set_n3_ipv4(None);
        let est = establishment_choosing(&[0x05]);
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 4, &est)).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RuleCreationModificationFailure as u8
        );
    }

    /// #985: the establishment path assigns the same way: CH+V6 with an IPv6 GTP-U
    /// socket gives an IPv6-only local F-TEID in the Created PDR, and without one the
    /// establishment is refused (#985 review).
    #[tokio::test]
    async fn an_establishment_chosen_f_teid_can_be_ipv6() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let n3_v6: Ipv6Addr = "2001:db8::986".parse().unwrap();
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let refused = exchange(
            &smf,
            addr,
            &encode_pfcp(50, Some(0), 2, &establishment_ch_v6()),
        )
        .await;
        assert_eq!(
            response_cause(&refused),
            PfcpCause::RuleCreationModificationFailure as u8,
            "no IPv6 N3 address: CH+V6 cannot be met"
        );
        assert_eq!(
            failed_rule_id(&refused),
            Some(vec![0x00, 0x00, 0x01]),
            "#1154: the Failed Rule ID names PDR 1"
        );
        let (_, body) = ParsedPfcpHeader::parse(&refused).unwrap();
        assert!(
            ParsedIe::find_ie(&ParsedIe::parse_all(body), pfcp_ie::OFFENDING_IE).is_none(),
            "no Offending IE for a rule failure (Table 7.5.3.1-1)"
        );
        assert!(
            server.sessions.read().await.is_empty(),
            "no session was created"
        );
        server.set_n3_ipv6(Some(n3_v6));
        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(50, Some(0), 3, &establishment_ch_v6()),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let f = created_f_teid(&resp, 1);
        assert_ne!(f.teid, 0);
        assert_eq!((f.ipv4, f.ipv6), (None, Some(n3_v6)));
    }

    /// A Session Establishment Request with one Access PDR whose F-TEID is CH+V6.
    fn establishment_ch_v6() -> Vec<u8> {
        establishment_choosing(&[0x06])
    }

    /// A Session Establishment Request with one Access PDR whose F-TEID IE is `f_teid`.
    fn establishment_choosing(f_teid: &[u8]) -> Vec<u8> {
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 0);
        pdi.add_tlv(pfcp_ie::F_TEID, f_teid);
        let mut pdr = crate::n4_build::PfcpMessageBuilder::new();
        pdr.add_pdr_id(1);
        pdr.add_u32(pfcp_ie::PRECEDENCE, 100);
        pdr.add_tlv(pfcp_ie::PDI, &pdi.build());
        pdr.add_u32(pfcp_ie::FAR_ID, 1);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x4986,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr.build());
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.build()
    }

    /// #985 (TS 29.244 §7.5.8.4, §8.2.3): an Error Indication about an IPv6 gNB is
    /// reported with a V6 Remote F-TEID carrying that address, not an F-TEID with no
    /// address at all. IPv4 still gives a V4 one.
    #[tokio::test]
    async fn an_error_indication_report_carries_an_ipv6_remote_f_teid() {
        let (server, smf, _addr, _rx, _dp, upf_seid) = established_session().await;
        let gnb6: Ipv6Addr = "2001:db8::7".parse().unwrap();
        for (peer, want) in [
            (IpAddr::V6(gnb6), (None, Some(gnb6))),
            (
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
                (Some(Ipv4Addr::new(192, 0, 2, 7)), None),
            ),
        ] {
            server
                .send_error_indication_report(upf_seid, 0x4242, 0xABCD, Some(peer))
                .await
                .unwrap();
            let mut buf = [0u8; 2048];
            let (n, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                    .await
                    .expect("a Session Report Request")
                    .unwrap();
            assert_eq!(buf[1], pfcp_type::SESSION_REPORT_REQUEST);
            let (_, body) = ParsedPfcpHeader::parse(&buf[..n]).unwrap();
            let ies = ParsedIe::parse_all(body);
            let eir = ParsedIe::find_ie(&ies, 99).expect("Error Indication Report");
            let inner = ParsedIe::parse_all(&eir.value);
            let f = crate::n4_build::ParsedFTeid::parse(
                &ParsedIe::find_ie(&inner, pfcp_ie::F_TEID).unwrap().value,
            )
            .unwrap();
            assert_eq!(f.teid, 0xABCD);
            assert_eq!((f.ipv4, f.ipv6), want, "peer {peer}");
        }
    }

    /// A Core-source PDR and a FAR forwarding to the access side toward `ohc`
    /// (`(teid, addr)`); `None` for a buffering FAR.
    ///
    /// A dedicated bearer's PDR (any id but 2) carries its TFT's downlink filter as an
    /// SDF Filter; PDR 2 is the catch-all default downlink.
    fn downlink_rule(pdr_id: u16, far_id: u32, ohc: Option<(u32, [u8; 4])>) -> Vec<u8> {
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 1); // Core
        if pdr_id != 2 {
            let fd = b"permit out 17 from 198.51.100.7 5004 to assigned";
            let mut sdf = vec![0x01, 0x00];
            sdf.extend_from_slice(&(fd.len() as u16).to_be_bytes());
            sdf.extend_from_slice(fd);
            pdi.add_tlv(pfcp_ie::SDF_FILTER, &sdf);
        }
        let mut pdr = crate::n4_build::PfcpMessageBuilder::new();
        pdr.add_pdr_id(pdr_id);
        pdr.add_u32(pfcp_ie::PRECEDENCE, 50);
        pdr.add_tlv(pfcp_ie::PDI, &pdi.build());
        pdr.add_u32(pfcp_ie::FAR_ID, far_id);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr.build());
        b.add_tlv(pfcp_ie::CREATE_FAR, &forwarding_far(far_id, ohc, false));
        b.build()
    }

    /// A FAR (or Update FAR, `update`) body forwarding to Access toward `ohc`, or
    /// buffering when `ohc` is `None`.
    fn forwarding_far(far_id: u32, ohc: Option<(u32, [u8; 4])>, update: bool) -> Vec<u8> {
        let mut far = crate::n4_build::PfcpMessageBuilder::new();
        far.add_u32(pfcp_ie::FAR_ID, far_id);
        match ohc {
            Some((teid, addr)) => {
                let mut fp = crate::n4_build::PfcpMessageBuilder::new();
                fp.add_u8(pfcp_ie::DESTINATION_INTERFACE, 0);
                let mut v = vec![0x01, 0x00];
                v.extend_from_slice(&teid.to_be_bytes());
                v.extend_from_slice(&addr);
                fp.add_tlv(pfcp_ie::OUTER_HEADER_CREATION, &v);
                far.add_tlv(pfcp_ie::APPLY_ACTION, &[0x02, 0x00]); // FORW, octet 5
                far.add_tlv(
                    if update {
                        pfcp_ie::UPDATE_FORWARDING_PARAMETERS
                    } else {
                        pfcp_ie::FORWARDING_PARAMETERS
                    },
                    &fp.build(),
                );
            }
            None => {
                far.add_tlv(pfcp_ie::APPLY_ACTION, &[0x04, 0x00]); // BUFF, octet 5
            }
        }
        far.build()
    }

    /// #2743 (TS 29.244 §5.6.3, Tables 7.5.4.3-1, 7.5.4.3-2 and 7.5.4.11-1): an Update
    /// FAR and an Update BAR change only the IEs they carry, and a null IE removes its
    /// value.
    ///
    /// REVERT-VERIFIED: with the update replacing the stored FAR, one of the BAR ID
    /// alone loses the Apply Action and the tunnel.
    #[tokio::test]
    async fn an_update_far_changes_only_what_it_carries_2743() {
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        let far = |id: u32| {
            let f = session.fars.read().unwrap()[&id].clone();
            let to = f.ohc_teid.zip(f.ohc_addr.map(|a| a.to_string()));
            (f.apply_action, f.destination_interface, to, f.bar_id)
        };
        let tunnel = |teid: u32| Some((teid, "127.0.0.1".to_string()));
        let ies = |list: &[(u16, &[u8])]| {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            for (t, v) in list {
                b.add_tlv(*t, v);
            }
            b.build()
        };
        // An Update FAR of only an Outer Header Creation (GTP-U/UDP/IPv4).
        let ohc_only = |far_id: u32, teid: u32| {
            let mut ohc = vec![0x01, 0x00];
            ohc.extend_from_slice(&teid.to_be_bytes());
            ohc.extend_from_slice(&[127, 0, 0, 1]);
            let ufp = ies(&[(pfcp_ie::OUTER_HEADER_CREATION, &ohc)]);
            let id = far_id.to_be_bytes();
            let body = ies(&[
                (pfcp_ie::FAR_ID, &id),
                (pfcp_ie::UPDATE_FORWARDING_PARAMETERS, &ufp),
            ]);
            ies(&[(pfcp_ie::UPDATE_FAR, &body)])
        };
        let action_only = |action: u16| ies(&[(pfcp_ie::UPDATE_FAR, &far_body(2, action))]);
        let mut seq = 10;
        let mut modify = |body: Vec<u8>| {
            seq += 1;
            encode_pfcp(52, Some(upf_seid), seq, &body)
        };

        // FAR 2 forwards to the gNB and has BAR 1; FAR 3 forwards on N9, toward Core.
        let mut create = downlink_rule(2, 2, Some((0x0A0A, [127, 0, 0, 1])));
        let n9 = {
            let mut fp = vec![0, 42, 0, 1, 1, 0, 84, 0, 10, 1, 0];
            fp.extend_from_slice(&0x0909u32.to_be_bytes());
            fp.extend_from_slice(&[127, 0, 0, 1]);
            ies(&[
                (pfcp_ie::FAR_ID, &3u32.to_be_bytes()),
                (pfcp_ie::APPLY_ACTION, &[0x02, 0]),
                (pfcp_ie::FORWARDING_PARAMETERS, &fp),
            ])
        };
        let bar = ies(&[
            (pfcp_ie::BAR_ID, &[1]),
            (pfcp_ie::DOWNLINK_DATA_NOTIFICATION_DELAY, &[3]),
            (pfcp_ie::SUGGESTED_BUFFERING_PACKETS_COUNT, &[5]),
        ]);
        create.extend(ies(&[
            (pfcp_ie::CREATE_FAR, &n9),
            (pfcp_ie::CREATE_BAR, &bar),
        ]));
        let bar_id = ies(&[
            (pfcp_ie::FAR_ID, &2u32.to_be_bytes()),
            (pfcp_ie::BAR_ID, &[1]),
        ]);
        for body in [create, ies(&[(pfcp_ie::UPDATE_FAR, &bar_id)])] {
            let resp = exchange(&smf, addr, &modify(body)).await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            apply_next(&mut rx, &dp).await;
        }
        assert_eq!(far(2), (0x02, 0, tunnel(0x0A0A), Some(1)), "BAR ID alone");

        // BUFF with NOCP, then FORW, each with the Apply Action alone.
        let resp = exchange(&smf, addr, &modify(action_only(0x0C))).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(far(2), (0x0C, 0, tunnel(0x0A0A), Some(1)));
        assert_eq!(session.dl_buffer_capacity(Some(1)), 5);
        dp.dl_buffers.push(
            session.upf_seid,
            (2, None),
            &[0x45; 20],
            5,
            std::time::Instant::now(),
        );
        let resp = exchange(&smf, addr, &modify(action_only(0x02))).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(far(2), (0x02, 0, tunnel(0x0A0A), Some(1)));
        assert!(
            dp.dl_buffers.len(session.upf_seid) == 0,
            "the buffered packet is flushed on the kept tunnel"
        );

        // The tunnel alone keeps the Apply Action and the interface. On the N9 FAR it
        // does not move the session's downlink tunnel, though the update does not say
        // that the FAR is toward the Core.
        let before = server.sessions.read().await[&upf_seid].dl_teid;
        for (far_id, teid, interface, bar) in [(2, 0x0B0B, 0, Some(1)), (3, 0x0C0C, 1, None)] {
            let resp = exchange(&smf, addr, &modify(ohc_only(far_id, teid))).await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            apply_next(&mut rx, &dp).await;
            assert_eq!(far(far_id), (0x02, interface, tunnel(teid), bar));
            // #2744: and an Error Indication for the new tunnel finds the session.
            let peer = Ipv4Addr::LOCALHOST.into();
            let found = dp.sessions.find_by_remote_tunnel(peer, teid);
            assert_eq!(found.map(|s| s.upf_seid), Some(upf_seid));
        }
        assert_eq!(server.sessions.read().await[&upf_seid].dl_teid, before);
        assert_eq!(session.dl_teid(), before);

        // An Update BAR of the delay alone keeps the packet count; a null one removes it.
        for (ie, value, capacity) in [
            (
                pfcp_ie::DOWNLINK_DATA_NOTIFICATION_DELAY,
                &[9u8][..],
                Some(5),
            ),
            (pfcp_ie::SUGGESTED_BUFFERING_PACKETS_COUNT, &[][..], None),
        ] {
            let bar = ies(&[(pfcp_ie::BAR_ID, &[1]), (ie, value)]);
            let resp = exchange(&smf, addr, &modify(ies(&[(pfcp_ie::UPDATE_BAR, &bar)]))).await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            apply_next(&mut rx, &dp).await;
            let bars = session.bars.read().unwrap();
            assert_eq!(bars[&1].suggested_buffering_packets_count, capacity);
            assert_eq!(bars[&1].ddn_delay, Some(9), "kept, or set by the update");
        }

        // A null Outer Header Creation and a null BAR ID remove them; the Apply Action
        // cannot be removed.
        let ufp = ies(&[(pfcp_ie::OUTER_HEADER_CREATION, &[])]);
        let removal = ies(&[
            (pfcp_ie::FAR_ID, &2u32.to_be_bytes()),
            (pfcp_ie::UPDATE_FORWARDING_PARAMETERS, &ufp),
            (pfcp_ie::BAR_ID, &[]),
        ]);
        let resp = exchange(&smf, addr, &modify(ies(&[(pfcp_ie::UPDATE_FAR, &removal)]))).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(far(2), (0x02, 0, None, None));
        let null_action = ies(&[
            (pfcp_ie::FAR_ID, &2u32.to_be_bytes()),
            (pfcp_ie::APPLY_ACTION, &[]),
        ]);
        let resp = exchange(
            &smf,
            addr,
            &modify(ies(&[(pfcp_ie::UPDATE_FAR, &null_action)])),
        )
        .await;
        assert_eq!(
            cause_and_offending_1598(&resp),
            (
                PfcpCause::MandatoryIeIncorrect as u8,
                Some(pfcp_ie::UPDATE_FAR)
            )
        );
    }

    /// #619: a dedicated EPS bearer's downlink tunnel is its own.
    ///
    /// The PGW-C creates the bearer's downlink as a Core PDR with a FAR of its own
    /// toward the SGW's per-bearer S5/S8-U tunnel (TS 23.401 §5.4.1). That must not
    /// move the session's downlink tunnel (FAR 2); a later move of the session's
    /// tunnel must not overwrite it; and an Update FAR moving the dedicated tunnel
    /// moves it alone. Before #619 the first two did: the default bearer's downlink
    /// went into the dedicated bearer's tunnel, and then the dedicated bearer's into
    /// the default's.
    #[tokio::test]
    async fn a_second_downlink_tunnel_keeps_its_endpoint_across_a_move() {
        const DEFAULT: (u32, [u8; 4]) = (0x0000_0A0A, [127, 58, 3, 1]);
        const DEDICATED: (u32, [u8; 4]) = (0x0606_0606, [127, 58, 3, 6]);
        const MOVED: (u32, [u8; 4]) = (0x0000_0C0C, [127, 58, 3, 12]);
        const DEDICATED_MOVED: (u32, [u8; 4]) = (0x0707_0707, [127, 58, 3, 7]);
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let far = |id: u32| {
            dp.sessions
                .find_by_seid(upf_seid)
                .and_then(|s| s.fars.read().unwrap().get(&id).cloned())
                .map(|f| (f.ohc_teid, f.ohc_addr.map(|a| a.to_string())))
        };
        let at =
            |t: (u32, [u8; 4])| Some((Some(t.0), Some(std::net::Ipv4Addr::from(t.1).to_string())));
        let mut seq = 3;
        let mut modify = |body: Vec<u8>| {
            seq += 1;
            encode_pfcp(52, Some(upf_seid), seq, &body)
        };
        let update_far = |id: u32, ohc: Option<(u32, [u8; 4])>| {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(pfcp_ie::UPDATE_FAR, &forwarding_far(id, ohc, true));
            b.build()
        };
        let session_tunnel = || async { server.sessions.read().await[&upf_seid].dl_teid };

        // The default bearer's downlink, then the session's tunnel set by Update FAR
        // 2 -- what smfd's Create Session does.
        let resp = exchange(&smf, addr, &modify(downlink_rule(2, 2, None))).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let resp = exchange(&smf, addr, &modify(update_far(2, Some(DEFAULT)))).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(far(2), at(DEFAULT));

        // The dedicated bearer's downlink.
        let resp = exchange(
            &smf,
            addr,
            &modify(downlink_rule(0x81, 0x81, Some(DEDICATED))),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(
            far(2),
            at(DEFAULT),
            "the default bearer's downlink must stay on its own tunnel"
        );
        assert_eq!(far(0x81), at(DEDICATED));
        assert_eq!(
            session_tunnel().await,
            DEFAULT.0,
            "creating a second tunnel does not move the session's"
        );

        // The session's tunnel moves.
        let resp = exchange(&smf, addr, &modify(update_far(2, Some(MOVED)))).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(far(2), at(MOVED));
        assert_eq!(
            far(0x81),
            at(DEDICATED),
            "the move must not overwrite the dedicated bearer's tunnel"
        );

        // The dedicated tunnel moves alone.
        let resp = exchange(&smf, addr, &modify(update_far(0x81, Some(DEDICATED_MOVED)))).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(far(0x81), at(DEDICATED_MOVED));
        assert_eq!(
            far(2),
            at(MOVED),
            "moving the dedicated tunnel moves it alone"
        );
        assert_eq!(session_tunnel().await, MOVED.0);

        // The dedicated FAR buffers, by an update of the Apply Action alone, then the
        // session's tunnel moves back: the buffering FAR keeps its own endpoint
        // (#2743) and is not handed the default bearer's.
        let resp = exchange(&smf, addr, &modify(update_far(0x81, None))).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let resp = exchange(&smf, addr, &modify(update_far(2, Some(DEFAULT)))).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(far(2), at(DEFAULT));
        assert_eq!(
            far(0x81),
            at(DEDICATED_MOVED),
            "a buffering dedicated FAR keeps its own endpoint across the session's move"
        );
    }

    /// #2395: a FAR created with a tunnel in the message whose Update PDR moves a
    /// dedicated flow's downlink onto it is that flow's tunnel, as one created with a
    /// Create PDR is: smfd splits a PDU session over an additional NG-U tunnel that way
    /// (#582), since TS 29.244 §6.3.3.2 has it never remove and create one PDR id in a
    /// message. It does not move the session's downlink tunnel, and a later move of the
    /// session's tunnel leaves it where it points.
    #[tokio::test]
    async fn a_tunnel_an_update_pdr_moves_onto_is_its_own_2395() {
        const DEFAULT: (u32, [u8; 4]) = (0x0000_0A0A, [127, 58, 3, 1]);
        const SECONDARY: (u32, [u8; 4]) = (0x0000_B102, [127, 58, 3, 2]);
        const MOVED: (u32, [u8; 4]) = (0x0000_0C0C, [127, 58, 3, 12]);
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let far = |id: u32| {
            dp.sessions
                .find_by_seid(upf_seid)
                .and_then(|s| s.fars.read().unwrap().get(&id).cloned())
                .map(|f| (f.ohc_teid, f.ohc_addr.map(|a| a.to_string())))
        };
        let at =
            |t: (u32, [u8; 4])| Some((Some(t.0), Some(std::net::Ipv4Addr::from(t.1).to_string())));
        let session_tunnel = || async { server.sessions.read().await[&upf_seid].dl_teid };
        let update_far = |id: u32, ohc: (u32, [u8; 4])| {
            (pfcp_ie::UPDATE_FAR, forwarding_far(id, Some(ohc), true))
        };
        let flow = |far_id: u32| {
            sdf_pdr_2392(
                0x36,
                50,
                1,
                &[sdf_filter_2392(
                    "permit out 17 from 198.51.100.7 5004 to assigned",
                )],
                far_id,
            )
        };
        let mut seq = 60;
        let mut send = |ies: Vec<(u16, Vec<u8>)>| {
            seq += 1;
            let s = seq;
            let smf = &smf;
            async move { modify_2392(smf, addr, upf_seid, s, &ies).await }
        };

        // The default downlink (PDR 2, FAR 2 buffering), the session's tunnel set by
        // Update FAR 2, then the dedicated flow's PDR 0x36 on FAR 2 too: what smfd's
        // EPS→5GS execution leaves.
        let resp = send(vec![
            (pfcp_ie::CREATE_PDR, sdf_pdr_2392(2, 100, 1, &[], 2)),
            (pfcp_ie::CREATE_FAR, forwarding_far(2, None, false)),
        ])
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let resp = send(vec![update_far(2, DEFAULT)]).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let resp = send(vec![(pfcp_ie::CREATE_PDR, flow(2))]).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(session_tunnel().await, DEFAULT.0);

        // Split: FAR 0x71 toward the secondary node, PDR 0x36 updated onto it.
        let resp = send(vec![
            (
                pfcp_ie::CREATE_FAR,
                forwarding_far(0x71, Some(SECONDARY), false),
            ),
            (pfcp_ie::UPDATE_PDR, flow(0x71)),
        ])
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(
            session_tunnel().await,
            DEFAULT.0,
            "the secondary tunnel does not move the session's"
        );
        assert_eq!(far(0x71), at(SECONDARY));
        let ue = [10, 45, 0, 42];
        let packet = ipv4_packet_2392(17, [198, 51, 100, 7], 5004, ue, 7000);
        assert_eq!(dl_far_2392(&dp, upf_seid, &packet), Some(0x71));

        // The session's tunnel moves: FAR 0x71 stays on the secondary node.
        let resp = send(vec![update_far(2, MOVED)]).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(far(2), at(MOVED));
        assert_eq!(
            far(0x71),
            at(SECONDARY),
            "the move must not overwrite the secondary tunnel"
        );
    }

    /// #619 review: a session ESTABLISHED with a dedicated bearer's downlink already in it
    /// (a restoration, or an SMF that sends the whole rule set at once) keeps that
    /// tunnel's endpoint when the session's tunnel moves, as one a modification created
    /// does.
    #[tokio::test]
    async fn a_second_downlink_tunnel_in_the_establishment_keeps_its_endpoint() {
        // Either order on the wire (#1170 review: the dedicated FAR after FAR 2 used to
        // become the session's tunnel).
        for dedicated_first in [true, false] {
            establishment_with_a_second_downlink_tunnel(dedicated_first).await;
        }
    }

    async fn establishment_with_a_second_downlink_tunnel(dedicated_first: bool) {
        const DEFAULT: (u32, [u8; 4]) = (0x0000_0A0A, [127, 58, 4, 1]);
        const DEDICATED: (u32, [u8; 4]) = (0x0606_0606, [127, 58, 4, 6]);
        const MOVED: (u32, [u8; 4]) = (0x0000_0C0C, [127, 58, 4, 12]);
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x4343,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr_body(1, 100, 1, 1, 1));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 5));
        // #2395: the URR PDR 1 names.
        b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, None, Some(60), None));
        let mut body = b.build();
        if dedicated_first {
            body.extend(downlink_rule(0x81, 0x81, Some(DEDICATED)));
            body.extend(downlink_rule(2, 2, Some(DEFAULT)));
        } else {
            body.extend(downlink_rule(2, 2, Some(DEFAULT)));
            body.extend(downlink_rule(0x81, 0x81, Some(DEDICATED)));
        }
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 2, &body)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let upf_seid = server
            .sessions
            .read()
            .await
            .keys()
            .copied()
            .next()
            .expect("the session");
        apply_next(&mut rx, &dp).await;
        let far = |id: u32| {
            dp.sessions
                .find_by_seid(upf_seid)
                .and_then(|s| s.fars.read().unwrap().get(&id).cloned())
                .map(|f| (f.ohc_teid, f.ohc_addr.map(|a| a.to_string())))
        };
        let at = |t: (u32, [u8; 4])| Some((Some(t.0), Some(Ipv4Addr::from(t.1).to_string())));
        assert_eq!(far(0x81), at(DEDICATED));
        assert_eq!(
            server.sessions.read().await[&upf_seid].dl_teid,
            DEFAULT.0,
            "the session's tunnel is the catch-all downlink's (dedicated first: {dedicated_first})"
        );

        let mut m = crate::n4_build::PfcpMessageBuilder::new();
        m.add_tlv(pfcp_ie::UPDATE_FAR, &forwarding_far(2, Some(MOVED), true));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &m.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(far(2), at(MOVED));
        assert_eq!(
            far(0x81),
            at(DEDICATED),
            "the move must not overwrite the established dedicated tunnel"
        );
        assert_eq!(
            server.sessions.read().await[&upf_seid].dl_teid,
            MOVED.0,
            "the session's tunnel moved (dedicated first: {dedicated_first})"
        );
    }

    /// Criterion 1: provisioning charging mid-session is the normal way it is added,
    /// and before #306 the UPF answered `RequestAccepted` and measured nothing.
    #[tokio::test]
    async fn a_modification_creating_a_urr_provisions_measurement() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(
            pfcp_ie::CREATE_URR,
            &urr_body(7, Some(555), Some(11), Some(9)),
        );
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(resp[1], pfcp_type::SESSION_MODIFICATION_RESPONSE);
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        let urrs = session.urrs.read().unwrap();
        let urr = urrs.get(&7).expect("Create URR must install the rule");
        assert_eq!(urr.volume_threshold_total(), Some(555));
        assert_eq!(urr.time_threshold_secs(), Some(11));
        assert_eq!(
            urr.measurement_period_secs(),
            Some(9),
            "the Measurement Period must survive the wire: the PERIO trigger is \
             useless without it"
        );
    }

    /// Criterion 2, and the reason the thresholds are atomic: re-thresholding must
    /// not zero the volume the CP function is accounting on.
    #[tokio::test]
    async fn an_update_urr_rethresholds_without_resetting_the_measured_volume() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;

        // Measure something against URR 1 first.
        {
            let session = dp.sessions.find_by_seid(upf_seid).unwrap();
            let urrs = session.urrs.read().unwrap();
            let urr = urrs.get(&1).expect("the fixture installs URR 1");
            urr.record(4096, true);
            urr.record(2048, false);
            assert_eq!(urr.acc_total_bytes.load(Ordering::Relaxed), 6144);
        }

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::UPDATE_URR, &urr_body(1, Some(99), Some(5), None));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        let urrs = session.urrs.read().unwrap();
        let urr = urrs.get(&1).expect("Update URR must not remove the rule");
        assert_eq!(
            urr.volume_threshold_total(),
            Some(99),
            "the new threshold must be in force"
        );
        assert_eq!(
            urr.acc_total_bytes.load(Ordering::Relaxed),
            6144,
            "an Update URR must NOT reset the volume measured so far"
        );
        assert_eq!(urr.acc_ul_bytes.load(Ordering::Relaxed), 4096);
        // #842 review (TS 29.244 §7.5.4): an IE the Update URR does not carry is
        // UNCHANGED. This used to assert the period was withdrawn -- which is how a
        // quota top-up silently stopped periodic reporting.
        assert_eq!(
            urr.measurement_period_secs(),
            Some(30),
            "a period the update omits is kept"
        );
    }

    /// An Update URR body carrying ONLY a total Volume Quota (§8.2.50).
    fn quota_only_update(id: u32, quota: u64) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::URR_ID, id);
        let mut v = vec![0x01u8];
        v.extend_from_slice(&quota.to_be_bytes());
        b.add_tlv(crate::n4_build::pfcp_ie::VOLUME_QUOTA, &v);
        b.build()
    }

    /// #842 review MAJOR 3 (TS 29.244 §7.5.4): a THRESHOLD-only Update URR leaves the
    /// quota -- and an exhausted subscriber's latch -- alone; a QUOTA-only one leaves
    /// the thresholds and the Measurement Period alone (and re-grants). Before, both
    /// went through the Create setters, so each deleted what it did not carry.
    #[tokio::test]
    async fn an_update_urr_changes_only_the_ies_it_carries() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let urr = urr1(&dp, upf_seid);
        urr.set_quotas(Some(1000), None, None, None);
        assert_eq!(
            urr.record(1500, true),
            crate::data_plane::UrrOutcome::QuotaJustExhausted
        );

        // Threshold-only.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::UPDATE_URR, &{
            let mut u = crate::n4_build::PfcpMessageBuilder::new();
            u.add_u32(pfcp_ie::URR_ID, 1);
            let mut v = vec![0x01u8];
            v.extend_from_slice(&5_000_000u64.to_be_bytes());
            u.add_tlv(pfcp_ie::VOLUME_THRESHOLD, &v);
            u.build()
        });
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(urr.volume_threshold_total(), Some(5_000_000));
        assert_eq!(
            urr.volume_quota_total(),
            Some(1000),
            "the quota is unchanged"
        );
        assert!(urr.is_quota_exhausted(), "and the subscriber stays gated");
        assert_eq!(urr.measurement_period_secs(), Some(30));

        // Quota-only: a top-up.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::UPDATE_URR, &quota_only_update(1, 1_000_000));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 4, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(urr.volume_quota_total(), Some(1_000_000));
        assert!(!urr.is_quota_exhausted(), "a quota top-up re-grants");
        assert_eq!(
            urr.volume_threshold_total(),
            Some(5_000_000),
            "thresholds kept"
        );
        assert_eq!(urr.time_threshold_secs(), Some(60));
        assert_eq!(urr.measurement_period_secs(), Some(30), "period kept");
    }

    /// Criterion 3 plus the leak the issue names: a removed URR must report what it
    /// measured and then stop measuring.
    #[tokio::test]
    async fn a_removed_urr_reports_its_residual_volume_then_stops_measuring() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;

        let urr_arc = {
            let session = dp.sessions.find_by_seid(upf_seid).unwrap();
            let urrs = session.urrs.read().unwrap();
            let urr = urrs.get(&1).unwrap().clone();
            urr.record(1500, true);
            urr.record(500, false);
            urr
        };

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::REMOVE_URR, &remove_body_u32(pfcp_ie::URR_ID, 1));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);

        // The residual volume leaves in the RESPONSE, in IE 78. Dropping it would
        // lose measured traffic the CP function is billing on.
        assert_eq!(
            usage_reports_in(&resp),
            vec![(1, 2000)],
            "a removed URR must report its residual volume before being detached"
        );

        apply_next(&mut rx, &dp).await;
        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        assert!(
            !session.urrs.read().unwrap().contains_key(&1),
            "Remove URR must detach the rule"
        );
        // And the counters are unreachable from the data path: `urr_record`'s only
        // route to them is the map the rule was just removed from.
        assert_eq!(Arc::strong_count(&urr_arc), 1);
    }

    /// #1741: a REJECTED modification carrying a Remove URR takes nothing. The
    /// rejection here is an Update FAR naming a rule the session does not hold, which
    /// is judged inside the critical section, after the Remove URR was parsed.
    /// Before the fix the residual was taken (its counters reset) while the response
    /// carried no Usage Report, so the 2000 B were reported nowhere; and the URR's ID
    /// was dropped from the session's rule set although the request was refused.
    #[tokio::test]
    async fn a_rejected_remove_urr_keeps_its_counters_and_its_rule_1741() {
        let (server, smf, addr, _rx, dp, upf_seid) = established_session().await;
        {
            let session = dp.sessions.find_by_seid(upf_seid).unwrap();
            let urrs = session.urrs.read().unwrap();
            let urr = urrs.get(&1).unwrap();
            urr.record(1500, true);
            urr.record(500, false);
        }

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::REMOVE_URR, &remove_body_u32(pfcp_ie::URR_ID, 1));
        b.add_tlv(pfcp_ie::REMOVE_FAR, &remove_body_u32(pfcp_ie::FAR_ID, 1));
        b.add_tlv(pfcp_ie::UPDATE_FAR, &far_body(77, 0x02));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RuleCreationModificationFailure as u8
        );
        assert_eq!(
            usage_reports_in(&resp),
            vec![],
            "a rejection carries no report"
        );
        {
            let sessions = server.sessions.read().await;
            let rules = &sessions[&upf_seid].rules;
            assert!(
                rules.urr_ids.contains(&1) && rules.far_ids.contains(&1),
                "a rejected modification writes no rule ID (TS 29.244 §6.3.3)"
            );
        }

        // The full usage is still there for the next query.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, pfcpsmreq_flags::QAURR);
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 4, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            usage_reports_in(&resp),
            vec![(1, 2000)],
            "the rejected Remove URR must not have reset URR 1's counters"
        );
    }

    /// #1741: likewise a rejected QAURR resets nothing.
    #[tokio::test]
    async fn a_rejected_qaurr_keeps_the_counters_1741() {
        let (_server, smf, addr, _rx, dp, upf_seid) = established_session().await;
        {
            let session = dp.sessions.find_by_seid(upf_seid).unwrap();
            let urrs = session.urrs.read().unwrap();
            urrs.get(&1).unwrap().record(900, true);
        }

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, pfcpsmreq_flags::QAURR);
        b.add_tlv(pfcp_ie::UPDATE_FAR, &far_body(77, 0x02));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RuleCreationModificationFailure as u8
        );

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, pfcpsmreq_flags::QAURR);
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 4, &b.build())).await;
        assert_eq!(
            usage_reports_in(&resp),
            vec![(1, 900)],
            "the rejected QAURR must not have reset URR 1's counters"
        );
    }

    /// #1741: the "no such rule" checks see the rule set the message would leave, so
    /// an Update of a rule the same message creates is still accepted, and one the
    /// same message removes is still refused.
    #[tokio::test]
    async fn an_update_is_judged_against_the_message_own_removes_and_creates_1741() {
        let (server, smf, addr, _rx, _dp, upf_seid) = established_session().await;

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(5, 0x02));
        b.add_tlv(pfcp_ie::UPDATE_FAR, &far_body(5, 0x02));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert!(server.sessions.read().await[&upf_seid]
            .rules
            .far_ids
            .contains(&5));

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::REMOVE_FAR, &remove_body_u32(pfcp_ie::FAR_ID, 5));
        b.add_tlv(pfcp_ie::UPDATE_FAR, &far_body(5, 0x02));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 4, &b.build())).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RuleCreationModificationFailure as u8
        );
        assert!(
            server.sessions.read().await[&upf_seid]
                .rules
                .far_ids
                .contains(&5),
            "and the refused Remove FAR is not applied"
        );
    }

    /// Criterion 4: the other three removals.
    #[tokio::test]
    async fn removing_a_qer_a_pdr_and_a_far_detaches_each_of_them() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        {
            let session = dp.sessions.find_by_seid(upf_seid).unwrap();
            assert!(session.qers.read().unwrap().contains_key(&1));
            assert!(session.fars.read().unwrap().contains_key(&1));
            assert_eq!(session.pdrs.read().unwrap().len(), 1);
        }

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::REMOVE_QER, &remove_body_u32(pfcp_ie::QER_ID, 1));
        b.add_tlv(pfcp_ie::REMOVE_FAR, &remove_body_u32(pfcp_ie::FAR_ID, 1));
        b.add_tlv(pfcp_ie::REMOVE_PDR, &remove_body_u16(1));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        assert!(
            session.qers.read().unwrap().is_empty(),
            "Remove QER must remove the policing, not leave it installed"
        );
        assert!(session.fars.read().unwrap().is_empty());
        assert!(
            session.pdrs.read().unwrap().is_empty(),
            "Remove PDR must remove the detection rule"
        );
    }

    /// Criterion 5. An Update naming a rule the session does not hold has nowhere to
    /// land, so §7.5.5's "Rule creation/modification Failure" is the truthful answer --
    /// and NOTHING is applied, because a response that refused must not be followed by
    /// an event that applies.
    ///
    /// #1154: the response names the rule in a Failed Rule ID (TS 29.244 Table 7.5.5.1-1,
    /// §8.2.80: Rule ID Type in octet 5, then the rule's ID as its own IE codes it), and
    /// carries no Offending IE, which that table keeps for a missing or faulty IE.
    /// Golden bytes, one per rule type.
    #[tokio::test]
    async fn an_update_for_an_absent_rule_is_refused_with_its_failed_rule_id() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;

        #[rustfmt::skip]
        let cases: [(u16, Vec<u8>, &[u8]); 4] = [
            (pfcp_ie::UPDATE_URR, urr_body(4242, Some(1), None, None), &[0x03, 0x00, 0x00, 0x10, 0x92]),
            (pfcp_ie::UPDATE_QER, qer_body(0x0A0B_0C0D, 9), &[0x02, 0x0A, 0x0B, 0x0C, 0x0D]),
            (pfcp_ie::UPDATE_FAR, far_body(77, 0x02), &[0x01, 0x00, 0x00, 0x00, 0x4D]),
            (pfcp_ie::UPDATE_PDR, pdr_body(0x0123, 10, 1, 1, 1), &[0x00, 0x01, 0x23]),
        ];
        for (seq, (ie, body, rule)) in (3u32..).zip(cases) {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(ie, &body);
            let resp = exchange(
                &smf,
                addr,
                &encode_pfcp(52, Some(upf_seid), seq, &b.build()),
            )
            .await;
            let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
            // Cause (19): 73; Failed Rule ID (114).
            let mut expected = vec![0x00, 0x13, 0x00, 0x01, 73, 0x00, 0x72, 0x00];
            expected.push(rule.len() as u8);
            expected.extend_from_slice(rule);
            assert_eq!(body, expected.as_slice(), "Update IE {ie}");
        }
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv())
                .await
                .is_err(),
            "a refused modification must emit no apply event"
        );
        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        assert!(!session.urrs.read().unwrap().contains_key(&4242));
    }

    /// #1154: a Failed Rule ID of each type is coded as TS 29.244 §8.2.80 has it.
    #[test]
    fn a_failed_rule_id_is_section_8_2_80_on_the_wire() {
        use crate::n4_build::FailedRule;
        assert_eq!(FailedRule::Pdr(0x0102).encode_value(), [0x00, 0x01, 0x02]);
        assert_eq!(
            FailedRule::Far(0x0102_0304).encode_value(),
            [0x01, 0x01, 0x02, 0x03, 0x04]
        );
        assert_eq!(FailedRule::Qer(5).encode_value(), [0x02, 0, 0, 0, 5]);
        assert_eq!(FailedRule::Urr(6).encode_value(), [0x03, 0, 0, 0, 6]);
        assert_eq!(FailedRule::Bar(7).encode_value(), [0x04, 7]);
        assert_eq!(
            crate::n4_build::build_rule_failure_response(FailedRule::Pdr(0x60)),
            [0x00, 0x13, 0x00, 0x01, 73, 0x00, 0x72, 0x00, 0x03, 0x00, 0x00, 0x60]
        );
    }

    /// The other half of criterion 5's decision, stated so it is not mistaken for an
    /// oversight: a REMOVAL of something absent is idempotent success, because the
    /// end state is exactly what the CP function asked for.
    #[tokio::test]
    async fn a_removal_of_an_absent_rule_is_idempotent_success() {
        let (_server, smf, addr, _rx, _dp, upf_seid) = established_session().await;

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::REMOVE_URR, &remove_body_u32(pfcp_ie::URR_ID, 999));
        b.add_tlv(pfcp_ie::REMOVE_QER, &remove_body_u32(pfcp_ie::QER_ID, 999));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RequestAccepted as u8,
            "the rule is gone, which is what was asked -- failing would refuse a \
             modification that achieved its intent"
        );
    }

    /// A malformed rule body is reported rather than skipped: dropping it silently is
    /// this issue's defect one level down.
    #[tokio::test]
    async fn a_malformed_rule_body_is_reported_as_an_offending_ie() {
        let (_server, smf, addr, _rx, _dp, upf_seid) = established_session().await;

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        // A Create URR with no URR ID at all.
        let mut bad = crate::n4_build::PfcpMessageBuilder::new();
        bad.add_u32(pfcp_ie::TIME_THRESHOLD, 10);
        b.add_tlv(pfcp_ie::CREATE_URR, &bad.build());
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        // #1598: a missing URR ID in a Session Modification's (Conditional) Create
        // URR is "Conditional IE missing" naming the URR ID, not cause 69.
        assert_eq!(response_cause(&resp), PfcpCause::ConditionalIeMissing as u8);
        let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        let off = ParsedIe::find_ie(&ies, pfcp_ie::OFFENDING_IE).unwrap();
        assert_eq!(
            u16::from_be_bytes([off.value[0], off.value[1]]),
            pfcp_ie::URR_ID
        );
    }

    /// `body` with every IE of `ie_type` removed: a rule IE without its rule ID.
    fn without_ie_1598(body: &[u8], ie_type: u16) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        for ie in ParsedIe::parse_all(body) {
            if ie.ie_type != ie_type {
                b.add_tlv(ie.ie_type, &ie.value);
            }
        }
        b.build()
    }

    /// (Cause, Offending IE) of a response.
    fn cause_and_offending_1598(resp: &[u8]) -> (u8, Option<u16>) {
        let (_, body) = ParsedPfcpHeader::parse(resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        (
            response_cause(resp),
            ParsedIe::find_ie(&ies, pfcp_ie::OFFENDING_IE)
                .map(|ie| u16::from_be_bytes([ie.value[0], ie.value[1]])),
        )
    }

    /// **#1598, Session Modification.** Every rule IE of a Session Modification
    /// Request is Conditional (TS 29.244 Table 7.5.4.1-1), so a rule ID missing
    /// from a Create, Update, Remove or Query IE is viewed as a missing
    /// Conditional IE (§7.2.2.4.1, 29244-k00.txt:14248-14274) and answered cause
    /// 67 with the rule ID's own type as the Offending IE (§7.6.6). It used to be
    /// 69 (Create, Update) or 66 with the grouped IE (Remove, Query).
    #[tokio::test]
    async fn a_modification_rule_without_its_id_is_conditional_ie_missing_1598() {
        let (_server, smf, addr, _rx, _dp, upf_seid) = established_session().await;
        let cases: Vec<(u16, Vec<u8>, u16)> = vec![
            (
                pfcp_ie::CREATE_PDR,
                pdr_body(7, 50, 1, 1, 1),
                pfcp_ie::PDR_ID,
            ),
            (
                pfcp_ie::UPDATE_PDR,
                pdr_body(1, 50, 1, 1, 1),
                pfcp_ie::PDR_ID,
            ),
            (pfcp_ie::CREATE_FAR, far_body(7, 0x02), pfcp_ie::FAR_ID),
            (pfcp_ie::UPDATE_FAR, far_body(1, 0x02), pfcp_ie::FAR_ID),
            (
                pfcp_ie::CREATE_URR,
                urr_body(7, None, Some(10), None),
                pfcp_ie::URR_ID,
            ),
            (
                pfcp_ie::UPDATE_URR,
                urr_body(1, None, Some(10), None),
                pfcp_ie::URR_ID,
            ),
            (pfcp_ie::CREATE_QER, qer_body(7, 9), pfcp_ie::QER_ID),
            (pfcp_ie::UPDATE_QER, qer_body(1, 9), pfcp_ie::QER_ID),
            (pfcp_ie::REMOVE_PDR, remove_body_u16(1), pfcp_ie::PDR_ID),
            (
                pfcp_ie::REMOVE_FAR,
                remove_body_u32(pfcp_ie::FAR_ID, 1),
                pfcp_ie::FAR_ID,
            ),
            (
                pfcp_ie::REMOVE_URR,
                remove_body_u32(pfcp_ie::URR_ID, 1),
                pfcp_ie::URR_ID,
            ),
            (
                pfcp_ie::REMOVE_QER,
                remove_body_u32(pfcp_ie::QER_ID, 1),
                pfcp_ie::QER_ID,
            ),
            (
                pfcp_ie::QUERY_URR,
                remove_body_u32(pfcp_ie::URR_ID, 1),
                pfcp_ie::URR_ID,
            ),
            (pfcp_ie::REMOVE_BAR, vec![0, 88, 0, 1, 1], pfcp_ie::BAR_ID),
        ];
        for (seq, (grouped, valid, id)) in (10u32..).zip(cases) {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(grouped, &without_ie_1598(&valid, id));
            let resp = exchange(
                &smf,
                addr,
                &encode_pfcp(52, Some(upf_seid), seq, &b.build()),
            )
            .await;
            assert_eq!(
                cause_and_offending_1598(&resp),
                (PfcpCause::ConditionalIeMissing as u8, Some(id)),
                "IE {grouped} without IE {id}"
            );
        }
    }

    /// **#1598**: a Remove IE whose rule ID is present but too short is a
    /// semantically incorrect value, cause 69 with the Remove IE (§7.6.8), the
    /// same answer a short Create QER ID gets. Only an absent ID is cause 67.
    #[tokio::test]
    async fn a_short_remove_rule_id_is_mandatory_ie_incorrect_1598() {
        let (_server, smf, addr, _rx, _dp, upf_seid) = established_session().await;
        for (seq, (grouped, id, short)) in (10u32..).zip([
            (pfcp_ie::REMOVE_PDR, pfcp_ie::PDR_ID, vec![0u8]),
            (pfcp_ie::REMOVE_FAR, pfcp_ie::FAR_ID, vec![0u8, 1]),
            (pfcp_ie::REMOVE_URR, pfcp_ie::URR_ID, vec![0u8, 0, 1]),
            (pfcp_ie::REMOVE_QER, pfcp_ie::QER_ID, vec![1u8]),
            (pfcp_ie::QUERY_URR, pfcp_ie::URR_ID, vec![]),
            (pfcp_ie::REMOVE_BAR, pfcp_ie::BAR_ID, vec![]),
        ]) {
            let mut body = crate::n4_build::PfcpMessageBuilder::new();
            body.add_tlv(id, &short);
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(grouped, &body.build());
            let resp = exchange(
                &smf,
                addr,
                &encode_pfcp(52, Some(upf_seid), seq, &b.build()),
            )
            .await;
            assert_eq!(
                cause_and_offending_1598(&resp),
                (PfcpCause::MandatoryIeIncorrect as u8, Some(grouped)),
                "IE {grouped} with a {}-octet IE {id}",
                short.len()
            );
        }
    }

    /// A Session Establishment Request of PDR 1 (UL, TEID 0x1234), FAR 1 and
    /// `extra` rule IEs, with `pdr` and `far` as the Create PDR and FAR bodies,
    /// through the real handler (#1598). Returns the response.
    async fn establish_1598(
        smf: &UdpSocket,
        addr: SocketAddr,
        seid: u64,
        pdr: &[u8],
        far: &[u8],
        extra: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, pdr);
        b.add_tlv(pfcp_ie::CREATE_FAR, far);
        for (ie_type, body) in extra {
            b.add_tlv(*ie_type, body);
        }
        exchange(smf, addr, &encode_pfcp(50, Some(0), 2, &b.build())).await
    }

    /// **#1598, Session Establishment.** Create PDR and Create FAR are Mandatory
    /// in a Session Establishment Request and Create URR and Create QER
    /// Conditional (Table 7.5.2.1-1), so a missing PDR ID or FAR ID is cause 66
    /// and a missing URR ID or QER ID cause 67, each with the ID's own type as
    /// the Offending IE (§7.2.2.4.1, §7.6.6). No session is created.
    #[tokio::test]
    async fn an_establishment_rule_without_its_id_is_66_or_67_1598() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let pdr = pdr_body(1, 100, 1, 1, 1);
        let far = far_body(1, 0x02);
        let qer = qer_body(1, 9);
        let urr = urr_body(1, None, Some(10), None);
        let full = || {
            vec![
                (pfcp_ie::CREATE_QER, qer.clone()),
                (pfcp_ie::CREATE_URR, urr.clone()),
            ]
        };
        let strip = |extra: Vec<(u16, Vec<u8>)>, grouped: u16, id: u16| {
            extra
                .into_iter()
                .map(|(t, b)| {
                    if t == grouped {
                        (t, without_ie_1598(&b, id))
                    } else {
                        (t, b)
                    }
                })
                .collect::<Vec<_>>()
        };
        let cases = [
            (
                without_ie_1598(&pdr, pfcp_ie::PDR_ID),
                far.clone(),
                full(),
                PfcpCause::MandatoryIeMissing,
                pfcp_ie::PDR_ID,
            ),
            (
                pdr.clone(),
                without_ie_1598(&far, pfcp_ie::FAR_ID),
                full(),
                PfcpCause::MandatoryIeMissing,
                pfcp_ie::FAR_ID,
            ),
            (
                pdr.clone(),
                far.clone(),
                strip(full(), pfcp_ie::CREATE_URR, pfcp_ie::URR_ID),
                PfcpCause::ConditionalIeMissing,
                pfcp_ie::URR_ID,
            ),
            (
                pdr.clone(),
                far.clone(),
                strip(full(), pfcp_ie::CREATE_QER, pfcp_ie::QER_ID),
                PfcpCause::ConditionalIeMissing,
                pfcp_ie::QER_ID,
            ),
        ];
        for (seid, (pdr, far, extra, cause, id)) in (0x1598_0000u64..).zip(cases) {
            let resp = establish_1598(&smf, addr, seid, &pdr, &far, &extra).await;
            assert_eq!(
                cause_and_offending_1598(&resp),
                (cause as u8, Some(id)),
                "missing IE {id}"
            );
            assert!(
                server.sessions.read().await.is_empty(),
                "a rejected establishment creates no session (missing IE {id})"
            );
        }
        // The same message with every ID present is accepted.
        let resp = establish_1598(&smf, addr, 0x1598_ffff, &pdr, &far, &full()).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// `body` with its `id_ie` replaced by one whose value is `short` (#1605).
    fn with_short_id_1605(body: &[u8], id_ie: u16, short: &[u8]) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(id_ie, short);
        for ie in ParsedIe::parse_all(body) {
            if ie.ie_type != id_ie {
                b.add_tlv(ie.ie_type, &ie.value);
            }
        }
        b.build()
    }

    /// Every too-short value of a rule ID IE of `full` octets: 0 to `full - 1`
    /// octets, each a non-zero byte so a truncated read could not pass as id 0.
    fn short_ids_1605(full: usize) -> Vec<Vec<u8>> {
        (0..full).map(|n| vec![0x01; n]).collect()
    }

    /// **#1605, Session Establishment.** A Create PDR whose PDR ID is shorter
    /// than 2 octets (TS 29.244 §8.2.36), or a Create FAR or Create URR whose
    /// FAR ID or URR ID is shorter than 4 octets (§8.2.74, §8.2.54), carries a
    /// semantically invalid value: the request is refused with "Mandatory IE
    /// incorrect" and the grouped IE as the Offending IE (§7.6.8), as a short
    /// QER ID already is. It used to be accepted with the rule installed as
    /// rule 0. No session is created.
    #[tokio::test]
    async fn an_establishment_rule_with_a_short_id_is_mandatory_ie_incorrect_1605() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let pdr = pdr_body(1, 100, 1, 1, 1);
        let far = far_body(1, 0x02);
        let urr = urr_body(1, None, Some(10), None);
        let mut cases: Vec<(Vec<u8>, Vec<u8>, Vec<(u16, Vec<u8>)>, u16)> = Vec::new();
        for short in short_ids_1605(2) {
            cases.push((
                with_short_id_1605(&pdr, pfcp_ie::PDR_ID, &short),
                far.clone(),
                vec![(pfcp_ie::CREATE_URR, urr.clone())],
                pfcp_ie::CREATE_PDR,
            ));
        }
        for short in short_ids_1605(4) {
            cases.push((
                pdr.clone(),
                with_short_id_1605(&far, pfcp_ie::FAR_ID, &short),
                vec![(pfcp_ie::CREATE_URR, urr.clone())],
                pfcp_ie::CREATE_FAR,
            ));
            cases.push((
                pdr.clone(),
                far.clone(),
                vec![(
                    pfcp_ie::CREATE_URR,
                    with_short_id_1605(&urr, pfcp_ie::URR_ID, &short),
                )],
                pfcp_ie::CREATE_URR,
            ));
        }
        for (seid, (pdr, far, extra, grouped)) in (0x1605_0000u64..).zip(cases) {
            let resp = establish_1598(&smf, addr, seid, &pdr, &far, &extra).await;
            assert_eq!(
                cause_and_offending_1598(&resp),
                (PfcpCause::MandatoryIeIncorrect as u8, Some(grouped)),
                "IE {grouped} with a short rule ID (seid {seid:#x})"
            );
            assert!(
                server.sessions.read().await.is_empty(),
                "a rejected establishment creates no session (IE {grouped})"
            );
        }
        // The same message with full-length IDs is accepted.
        let resp = establish_1598(
            &smf,
            addr,
            0x1605_ffff,
            &pdr,
            &far,
            // #2395: with the QER PDR 1 names.
            &[
                (pfcp_ie::CREATE_URR, urr.clone()),
                (pfcp_ie::CREATE_QER, qer_body(1, 5)),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// **#1605, Session Modification.** A Create or Update PDR, FAR or URR with
    /// a too-short rule ID is refused with "Mandatory IE incorrect" naming the
    /// grouped IE (TS 29.244 §7.6.8), and the session gains no rule 0. It used
    /// to be accepted, the Create installing rule 0 and the Update rewriting
    /// whatever rule 0 was.
    #[tokio::test]
    async fn a_modification_rule_with_a_short_id_is_mandatory_ie_incorrect_1605() {
        let (server, smf, addr, _rx, _dp, upf_seid) = established_session().await;
        let mut cases: Vec<(u16, Vec<u8>)> = Vec::new();
        for short in short_ids_1605(2) {
            for grouped in [pfcp_ie::CREATE_PDR, pfcp_ie::UPDATE_PDR] {
                let body = pdr_body(7, 50, 1, 1, 1);
                cases.push((grouped, with_short_id_1605(&body, pfcp_ie::PDR_ID, &short)));
            }
        }
        for short in short_ids_1605(4) {
            for grouped in [pfcp_ie::CREATE_FAR, pfcp_ie::UPDATE_FAR] {
                let body = far_body(7, 0x02);
                cases.push((grouped, with_short_id_1605(&body, pfcp_ie::FAR_ID, &short)));
            }
            for grouped in [pfcp_ie::CREATE_URR, pfcp_ie::UPDATE_URR] {
                let body = urr_body(7, None, Some(10), None);
                cases.push((grouped, with_short_id_1605(&body, pfcp_ie::URR_ID, &short)));
            }
        }
        for (seq, (grouped, body)) in (10u32..).zip(cases) {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(grouped, &body);
            let resp = exchange(
                &smf,
                addr,
                &encode_pfcp(52, Some(upf_seid), seq, &b.build()),
            )
            .await;
            assert_eq!(
                cause_and_offending_1598(&resp),
                (PfcpCause::MandatoryIeIncorrect as u8, Some(grouped)),
                "IE {grouped} with a short rule ID (seq {seq})"
            );
            let sessions = server.sessions.read().await;
            let rules = &sessions.get(&upf_seid).expect("session kept").rules;
            assert_eq!(
                (
                    rules.pdr_ids.iter().copied().collect::<Vec<_>>(),
                    rules.far_ids.iter().copied().collect::<Vec<_>>(),
                    rules.urr_ids.iter().copied().collect::<Vec<_>>(),
                ),
                (vec![1], vec![1], vec![1]),
                "the refused IE {grouped} added or changed no rule"
            );
        }
    }

    /// Every way a Create/Update PDR body `body` can carry a too-short reference
    /// (#1616): its Precedence, FAR ID, URR ID or QER ID (each 4 octets, TS
    /// 29.244 §8.2.11, §8.2.74, §8.2.54, §8.2.75) cut to 0..3 octets, and a
    /// second URR ID or QER ID that is short after a full first one.
    fn short_pdr_references_1616(body: &[u8]) -> Vec<(&'static str, usize, Vec<u8>)> {
        let mut out = Vec::new();
        for short in short_ids_1605(4) {
            for (name, ie) in [
                ("Precedence", pfcp_ie::PRECEDENCE),
                ("FAR ID", pfcp_ie::FAR_ID),
                ("URR ID", pfcp_ie::URR_ID),
                ("QER ID", pfcp_ie::QER_ID),
            ] {
                out.push((name, short.len(), with_short_id_1605(body, ie, &short)));
            }
            for (name, ie) in [
                ("second URR ID", pfcp_ie::URR_ID),
                ("second QER ID", pfcp_ie::QER_ID),
            ] {
                let mut b = crate::n4_build::PfcpMessageBuilder::new();
                b.add_tlv(ie, &short);
                let mut v = body.to_vec();
                v.extend_from_slice(&b.build());
                out.push((name, short.len(), v));
            }
        }
        out
    }

    /// **#1616, Session Establishment.** A Create PDR whose Precedence, FAR ID,
    /// URR ID or QER ID is shorter than 4 octets carries a semantically invalid
    /// value: the request is refused with "Mandatory IE incorrect" and the
    /// Create PDR as the Offending IE (TS 29.244 §7.6.8), and no session is
    /// created. The short IE used to be skipped, so the PDR was installed with
    /// no FAR, without the URR or QER, or at precedence 0, and accepted.
    #[tokio::test]
    async fn an_establishment_pdr_with_a_short_reference_is_mandatory_ie_incorrect_1616() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let pdr = pdr_body(1, 100, 1, 1, 1);
        let far = far_body(1, 0x02);
        // #2395: the URR and QER PDR 1 names.
        let urr = vec![
            (pfcp_ie::CREATE_URR, urr_body(1, None, Some(10), None)),
            (pfcp_ie::CREATE_QER, qer_body(1, 5)),
        ];
        let cases = short_pdr_references_1616(&pdr);
        assert_eq!(cases.len(), 24);
        for (seid, (name, _, short_pdr)) in (0x1616_0000u64..).zip(cases) {
            let resp = establish_1598(&smf, addr, seid, &short_pdr, &far, &urr).await;
            assert_eq!(
                cause_and_offending_1598(&resp),
                (
                    PfcpCause::MandatoryIeIncorrect as u8,
                    Some(pfcp_ie::CREATE_PDR)
                ),
                "Create PDR with a short {name} (seid {seid:#x})"
            );
            assert!(
                server.sessions.read().await.is_empty(),
                "a rejected establishment creates no session (short {name})"
            );
        }
        // The same message with full-length references is accepted.
        let resp = establish_1598(&smf, addr, 0x1616_ffff, &pdr, &far, &urr).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// **#1673.** An Update PDR changes only the IEs it carries, and a
    /// null-length URR ID, QER ID or Outer Header Removal removes that IE (TS
    /// 29.244 §5.6.3, 29244-k00.txt:6060-6095; Table 7.5.4.2-1). A null FAR ID
    /// is refused instead (#1672): see `a_null_far_id_or_an_empty_pdi_in_an_update_pdr_is_refused_1672`. Each
    /// step goes through the real handler and the production event consumer,
    /// and the PDR the data plane then holds is asserted:
    /// - a precedence-only update keeps the FAR, URR, QER and PDI (it used to
    ///   replace the PDR with one holding only the new precedence);
    /// - an update without Precedence keeps it (it used to become 0);
    /// - a null QER ID, URR ID or Outer Header Removal clears it (#1656
    ///   answered these 69 Mandatory IE incorrect);
    /// - a null URR ID beside a full one leaves just the full one: the list is
    ///   "all the URR IDs to be associated";
    /// - a PDI replaces the stored one.
    #[tokio::test]
    async fn an_update_pdr_changes_only_what_it_carries_1673() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let pdr1 = || {
            dp.sessions
                .find_by_seid(upf_seid)
                .expect("session")
                .pdrs
                .read()
                .unwrap()
                .iter()
                .find(|p| p.pdr_id == 1)
                .cloned()
                .expect("PDR 1 kept")
        };
        let mut seq = 10u32;
        let mut update = |ies: &[(u16, Vec<u8>)]| {
            let mut body = crate::n4_build::PfcpMessageBuilder::new();
            body.add_pdr_id(1);
            for (t, v) in ies {
                body.add_tlv(*t, v);
            }
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(pfcp_ie::UPDATE_PDR, &body.build());
            seq += 1;
            encode_pfcp(52, Some(upf_seid), seq, &b.build())
        };
        let before = pdr1();
        assert_eq!(
            (
                before.precedence,
                before.far_id,
                before.qer_ids.to_vec(),
                before.urr_ids.clone()
            ),
            (100, Some(1), vec![1], vec![1])
        );

        let step = |what: &str, resp: Vec<u8>| {
            assert_eq!(
                response_cause(&resp),
                PfcpCause::RequestAccepted as u8,
                "{what}"
            );
        };
        let resp = exchange(
            &smf,
            addr,
            &update(&[(pfcp_ie::PRECEDENCE, 7u32.to_be_bytes().to_vec())]),
        )
        .await;
        step("precedence only", resp);
        apply_next(&mut rx, &dp).await;
        let p = pdr1();
        assert_eq!(
            (
                p.precedence,
                p.far_id,
                p.qer_ids.to_vec(),
                p.urr_ids.clone(),
                p.source_interface
            ),
            (7, Some(1), vec![1], vec![1], before.source_interface),
            "a precedence-only update keeps the rest"
        );

        let resp = exchange(
            &smf,
            addr,
            &update(&[(pfcp_ie::OUTER_HEADER_REMOVAL, vec![0])]),
        )
        .await;
        step("OHR set", resp);
        apply_next(&mut rx, &dp).await;
        assert_eq!(
            (pdr1().outer_header_removal, pdr1().precedence),
            (Some(0), 7)
        );

        for (what, ie) in [
            ("null QER ID", pfcp_ie::QER_ID),
            ("null URR ID", pfcp_ie::URR_ID),
            ("null OHR", pfcp_ie::OUTER_HEADER_REMOVAL),
        ] {
            let resp = exchange(&smf, addr, &update(&[(ie, Vec::new())])).await;
            step(what, resp);
            apply_next(&mut rx, &dp).await;
        }
        let p = pdr1();
        assert_eq!(
            (
                p.precedence,
                p.far_id,
                p.qer_ids.to_vec(),
                p.urr_ids.clone(),
                p.outer_header_removal
            ),
            (7, Some(1), Vec::new(), Vec::new(), None),
            "each null IE removed only itself"
        );

        let resp = exchange(
            &smf,
            addr,
            &update(&[
                (pfcp_ie::URR_ID, Vec::new()),
                (pfcp_ie::URR_ID, 1u32.to_be_bytes().to_vec()),
                (pfcp_ie::QER_ID, 1u32.to_be_bytes().to_vec()),
                (pfcp_ie::FAR_ID, 1u32.to_be_bytes().to_vec()),
            ]),
        )
        .await;
        step("re-associate", resp);
        apply_next(&mut rx, &dp).await;
        let p = pdr1();
        assert_eq!(
            (p.far_id, p.qer_ids.to_vec(), p.urr_ids.clone()),
            (Some(1), vec![1], vec![1])
        );

        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 1); // Core
        let resp = exchange(&smf, addr, &update(&[(pfcp_ie::PDI, pdi.build())])).await;
        step("PDI", resp);
        apply_next(&mut rx, &dp).await;
        let p = pdr1();
        assert_eq!(
            (p.source_interface, p.precedence, p.far_id),
            (1, 7, Some(1)),
            "the PDI is replaced, the rest kept"
        );
    }

    /// **#1672.** In an Update PDR, a null FAR ID and an empty PDI are refused
    /// with "Mandatory IE incorrect" naming the Update PDR, and the stored PDR
    /// keeps its FAR and PDI.
    ///
    /// TS 29.244 Table 7.5.2.2-1 makes the FAR ID mandatory in a PDR unless
    /// Activate Predefined Rules supplies a FAR or a MAR ID is present, and upfd
    /// supports neither. Removing it would leave a PDR the table does not allow,
    /// one with no forwarding rule, so the null value is semantically invalid
    /// (§7.6.8). §5.6.3's null-length removal names only the URR ID and QER ID
    /// of an Update PDR. An empty PDI has no Source Interface to match on.
    #[tokio::test]
    async fn a_null_far_id_or_an_empty_pdi_in_an_update_pdr_is_refused_1672() {
        let (_server, smf, addr, _rx, dp, upf_seid) = established_session().await;
        for (seq, (what, ie)) in (20u32..).zip([
            ("null FAR ID", pfcp_ie::FAR_ID),
            ("empty PDI", pfcp_ie::PDI),
        ]) {
            let mut body = crate::n4_build::PfcpMessageBuilder::new();
            body.add_pdr_id(1);
            body.add_tlv(ie, &[]);
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(pfcp_ie::UPDATE_PDR, &body.build());
            let resp = exchange(
                &smf,
                addr,
                &encode_pfcp(52, Some(upf_seid), seq, &b.build()),
            )
            .await;
            assert_eq!(
                cause_and_offending_1598(&resp),
                (
                    PfcpCause::MandatoryIeIncorrect as u8,
                    Some(pfcp_ie::UPDATE_PDR)
                ),
                "{what}"
            );
        }
        let session = dp.sessions.find_by_seid(upf_seid).expect("session");
        let pdrs = session.pdrs.read().unwrap();
        let p = pdrs.iter().find(|p| p.pdr_id == 1).expect("PDR 1");
        assert_eq!((p.far_id, p.source_interface), (Some(1), 0));
    }

    /// Establish, through the real N4 handler, the #1475 session (UL PDR 1 on
    /// TEID 0x1234, FAR 1 FORW) whose PDR lists `qer_ids` in that order, with
    /// the QERs `qers`; apply it to `dp` (#1672).
    async fn establish_with_qers_1672(
        smf: &UdpSocket,
        addr: SocketAddr,
        rx: &mut mpsc::Receiver<PfcpSessionEvent>,
        dp: &crate::data_plane::DataPlane,
        qer_ids: &[u32],
        qers: &[Vec<u8>],
    ) {
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 0);
        pdi.add_f_teid(&crate::n4_build::FTeid {
            teid: 0x1234,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 4)),
            ipv6: None,
            choose: false,
            choose_id: None,
        });
        pdi.add_ue_ip_address(
            &crate::n4_build::UeIpAddress {
                ipv4: Some(Ipv4Addr::new(10, 45, 0, 42)),
                ipv6: None,
                ipv6_prefix_len: 0,
            },
            false,
        );
        let mut pdr = crate::n4_build::PfcpMessageBuilder::new();
        pdr.add_pdr_id(1);
        pdr.add_u32(pfcp_ie::PRECEDENCE, 100);
        pdr.add_tlv(pfcp_ie::PDI, &pdi.build());
        pdr.add_u32(pfcp_ie::FAR_ID, 1);
        for id in qer_ids {
            pdr.add_u32(pfcp_ie::QER_ID, *id);
        }
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x1672,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr.build());
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        for q in qers {
            b.add_tlv(pfcp_ie::CREATE_QER, q);
        }
        let resp = exchange(smf, addr, &encode_pfcp(50, Some(0), 2, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(rx, dp).await;
    }

    /// **#1672, TS 29.244 Table 7.5.2.2-1 and §5.4.1.** A PDR lists a QoS
    /// flow's QER (QER 1: QFI 9, gates open, no MBR) and the session-AMBR QER
    /// (QER 2), in that order, and every QER is enforced on its traffic. upfd
    /// kept only the first QER ID, so the session-AMBR QER was never applied:
    /// - QER 2's UL gate CLOSED drops every uplink packet as qer_gate, and
    ///   opening it with an Update QER lets them through;
    /// - QER 2's 1 kbit/s UL MBR (a 6000 B bucket) passes the first 4 of 10
    ///   back-to-back 1400 B packets and drops the rest, where QER 1 alone would
    ///   pass all 10.
    #[tokio::test]
    async fn every_qer_of_a_pdr_is_enforced_session_ambr_and_flow_1672() {
        use crate::data_plane::DropReason;
        let (_server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let tun = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null stands in for the TUN");
        let flow = qer_body_1478(1, Some(0x00), None, None, Some(9));
        // Gate Status (§8.2.7): UL gate in bits 3-4, 1 = CLOSED.
        let ambr_closed = qer_body_1478(
            2,
            Some(0x04),
            Some(&rates_1478(1_000_000, 1_000_000)),
            None,
            None,
        );
        establish_with_qers_1672(&smf, addr, &mut rx, &dp, &[1, 2], &[flow, ambr_closed]).await;
        let session = dp.sessions.find_by_ul_teid(0x1234).expect("held");
        assert_eq!(
            session.pdrs.read().unwrap()[0].qer_ids.to_vec(),
            vec![1, 2],
            "the PDR keeps every QER ID, in order"
        );

        let (drops, _) = offer_ul_1475(&dp, &tun, 200, 5, Pace1475::Flat).await;
        assert_eq!(drops, 5, "the session-AMBR QER's closed UL gate drops all");

        let open = qer_body_1478(2, Some(0x00), None, None, None);
        let resp = update_qer_1478(&smf, addr, &mut rx, &dp, &open).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let (drops, _) = offer_ul_1475(&dp, &tun, 200, 5, Pace1475::Flat).await;
        assert_eq!(drops, 0, "both gates open: all pass");

        let slow = qer_body_1478(2, None, Some(&rates_1478(1, 1_000_000)), None, None);
        let resp = update_qer_1478(&smf, addr, &mut rx, &dp, &slow).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let (drops, _) = offer_ul_1475(&dp, &tun, 1400, 10, Pace1475::Flat).await;
        assert!(
            (5..=7).contains(&drops),
            "a 1 kbit/s session AMBR (6000 B bucket) passes about 4 of 10 x 1400 B: {drops} dropped"
        );
        assert_eq!(
            dp.stats
                .dropped_packets
                .load(std::sync::atomic::Ordering::Relaxed),
            dp.stats.drops(DropReason::QerGate),
            "every drop is qer_gate: {}",
            dp.stats.summary()
        );
    }

    /// **#1672.** An Update PDR's QER IDs replace the PDR's whole QER list
    /// (Table 7.5.4.2-1: "the list of all the QER IDs to be associated to the
    /// PDR"), and a null one clears it (§5.6.3).
    #[tokio::test]
    async fn an_update_pdr_replaces_the_qer_list_1672() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let qers = |dp: &crate::data_plane::DataPlane| {
            dp.sessions
                .find_by_seid(upf_seid)
                .expect("session")
                .pdrs
                .read()
                .unwrap()
                .iter()
                .find(|p| p.pdr_id == 1)
                .expect("PDR 1")
                .qer_ids
                .to_vec()
        };
        assert_eq!(qers(&dp), vec![1]);
        // #2395: QER 2, for PDR 1 to name.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(2, 5));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 30, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let mut seq = 30u32;
        for (ids, want) in [
            (vec![Some(1u32), Some(2)], vec![1, 2]),
            (vec![Some(2)], vec![2]),
            (vec![None], vec![]),
        ] {
            let mut body = crate::n4_build::PfcpMessageBuilder::new();
            body.add_pdr_id(1);
            for id in &ids {
                match id {
                    Some(id) => {
                        body.add_u32(pfcp_ie::QER_ID, *id);
                    }
                    None => {
                        body.add_tlv(pfcp_ie::QER_ID, &[]);
                    }
                }
            }
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(pfcp_ie::UPDATE_PDR, &body.build());
            seq += 1;
            let resp = exchange(
                &smf,
                addr,
                &encode_pfcp(52, Some(upf_seid), seq, &b.build()),
            )
            .await;
            assert_eq!(
                response_cause(&resp),
                PfcpCause::RequestAccepted as u8,
                "{ids:?}"
            );
            apply_next(&mut rx, &dp).await;
            assert_eq!(qers(&dp), want, "after {ids:?}");
        }
    }

    // ------------------------------------------------------------------
    // #1682: an Update PDR's PDI moves the PDR's F-TEID and the session's UE IP.
    // ------------------------------------------------------------------

    /// A G-PDU on `teid` carrying a 100-byte UDP packet from `src` (#1682).
    fn ul_gpdu_1682(teid: u32, src: Ipv4Addr) -> Vec<u8> {
        let len = 100usize;
        let mut ip = vec![0u8; len];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17; // UDP
        ip[12..16].copy_from_slice(&src.octets());
        ip[16..20].copy_from_slice(&[8, 8, 8, 8]);
        let csum = crate::data_plane::ipv4_header_checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        ip[20..22].copy_from_slice(&1234u16.to_be_bytes());
        ip[22..24].copy_from_slice(&53u16.to_be_bytes());
        ip[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
        crate::data_plane::encapsulate_dl_gpdu(&ip, teid, None)
    }

    /// A PDI body: Source Interface, then the F-TEID IE value `f_teid` (a CP-chosen
    /// TEID, or a CHOOSE request), then the UE IP address (#1682).
    fn pdi_1682(source: u8, f_teid: Option<Vec<u8>>, ue_ip: Option<Ipv4Addr>) -> Vec<u8> {
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, source);
        if let Some(v) = f_teid {
            pdi.add_tlv(pfcp_ie::F_TEID, &v);
        }
        if let Some(ip) = ue_ip {
            pdi.add_ue_ip_address(
                &crate::n4_build::UeIpAddress {
                    ipv4: Some(ip),
                    ipv6: None,
                    ipv6_prefix_len: 0,
                },
                source == 1,
            );
        }
        pdi.build()
    }

    /// The F-TEID IE value (§8.2.3) of a CP-chosen IPv4 F-TEID.
    fn f_teid_1682(teid: u32) -> Vec<u8> {
        let mut v = vec![0x01];
        v.extend_from_slice(&teid.to_be_bytes());
        v.extend_from_slice(&[127, 0, 0, 4]);
        v
    }

    /// Establish, through the real N4 handler, a session with an uplink PDR 1
    /// (Access, F-TEID `teid`, UE IP `ue`, FAR 1 FORW) and a downlink PDR 2 (Core,
    /// UE IP `ue`, FAR 2), apply it to `dp`, and return its UPF SEID (#1682).
    async fn establish_1682(
        smf: &UdpSocket,
        addr: SocketAddr,
        rx: &mut mpsc::Receiver<PfcpSessionEvent>,
        dp: &crate::data_plane::DataPlane,
        cp_seid: u64,
        teid: u32,
        ue: Ipv4Addr,
    ) -> u64 {
        let mut ul = crate::n4_build::PfcpMessageBuilder::new();
        ul.add_pdr_id(1);
        ul.add_u32(pfcp_ie::PRECEDENCE, 100);
        ul.add_tlv(
            pfcp_ie::PDI,
            &pdi_1682(0, Some(f_teid_1682(teid)), Some(ue)),
        );
        ul.add_u32(pfcp_ie::FAR_ID, 1);
        let mut dl = crate::n4_build::PfcpMessageBuilder::new();
        dl.add_pdr_id(2);
        dl.add_u32(pfcp_ie::PRECEDENCE, 200);
        dl.add_tlv(pfcp_ie::PDI, &pdi_1682(1, None, Some(ue)));
        dl.add_u32(pfcp_ie::FAR_ID, 2);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: cp_seid,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &ul.build());
        b.add_tlv(pfcp_ie::CREATE_PDR, &dl.build());
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(2, 0x02));
        let resp = exchange(smf, addr, &encode_pfcp(50, Some(0), 2, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(rx, dp).await;
        dp.sessions
            .find_by_ul_teid(teid)
            .expect("the establishment's TEID routes to the session")
            .upf_seid
    }

    /// A Session Modification carrying one Update PDR for PDR 1 with the PDI `pdi`.
    async fn update_pdi_1682(
        smf: &UdpSocket,
        addr: SocketAddr,
        upf_seid: u64,
        seq: u32,
        pdi: Vec<u8>,
    ) -> Vec<u8> {
        let mut body = crate::n4_build::PfcpMessageBuilder::new();
        body.add_pdr_id(1);
        body.add_tlv(pfcp_ie::PDI, &pdi);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::UPDATE_PDR, &body.build());
        exchange(smf, addr, &encode_pfcp(52, Some(upf_seid), seq, &b.build())).await
    }

    /// Offer one G-PDU; true when the session wrote it to the TUN.
    async fn forwarded_1682(
        dp: &crate::data_plane::DataPlane,
        tun: &std::fs::File,
        upf_seid: u64,
        teid: u32,
        src: Ipv4Addr,
    ) -> bool {
        let session = dp.sessions.find_by_seid(upf_seid).expect("session");
        let before = session.ul_packets.load(Ordering::Relaxed);
        let gnb: SocketAddr = "127.0.0.1:2152".parse().unwrap();
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(tun);
        dp.handle_uplink_packet(&ul_gpdu_1682(teid, src), gnb, fd)
            .await;
        session.ul_packets.load(Ordering::Relaxed) == before + 1
    }

    fn dev_null_tun() -> std::fs::File {
        std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null stands in for the TUN")
    }

    /// Establish, through the real N4 handler, a session with the uplink PDRs
    /// `uls` (PDR ID, F-TEID IE value), all Access with UE IP `ue` and FAR 1, and
    /// a downlink PDR 2 (Core, FAR 2). Applied to `dp`; returns the response.
    async fn establish_uls_2234(
        smf: &UdpSocket,
        addr: SocketAddr,
        rx: &mut mpsc::Receiver<PfcpSessionEvent>,
        dp: &crate::data_plane::DataPlane,
        (cp_seid, seq): (u64, u32),
        uls: &[(u16, Vec<u8>)],
        ue: Ipv4Addr,
    ) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: cp_seid,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        for (i, (id, f_teid)) in uls.iter().enumerate() {
            let mut ul = crate::n4_build::PfcpMessageBuilder::new();
            ul.add_pdr_id(*id);
            ul.add_u32(pfcp_ie::PRECEDENCE, 100 + i as u32);
            ul.add_tlv(pfcp_ie::PDI, &pdi_1682(0, Some(f_teid.clone()), Some(ue)));
            ul.add_u32(pfcp_ie::FAR_ID, 1);
            b.add_tlv(pfcp_ie::CREATE_PDR, &ul.build());
        }
        let mut dl = crate::n4_build::PfcpMessageBuilder::new();
        dl.add_pdr_id(2);
        dl.add_u32(pfcp_ie::PRECEDENCE, 200);
        dl.add_tlv(pfcp_ie::PDI, &pdi_1682(1, None, Some(ue)));
        dl.add_u32(pfcp_ie::FAR_ID, 2);
        b.add_tlv(pfcp_ie::CREATE_PDR, &dl.build());
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(2, 0x02));
        let resp = exchange(smf, addr, &encode_pfcp(50, Some(0), seq, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(rx, dp).await;
        resp
    }

    /// **#2234 (R47 M1 on #2257), TS 29.244 §5.2.1 and TS 29.281 §7.3.1.** A
    /// Session Establishment with two uplink PDRs, each on an F-TEID of its own,
    /// routes G-PDUs on both TEIDs to the session, whether the UP function chose
    /// the TEID (CHOOSE) or the SMF named it. Before, only the last uplink PDR's
    /// TEID was indexed and the UE-address fallback found the session for the
    /// other one; with the fallback gone, that TEID drew an Error Indication. A
    /// Remove PDR of the first stops its TEID routing (an unknown TEID again),
    /// the second keeps forwarding, and a Session Deletion unbinds both.
    ///
    /// REVERT-VERIFIED: with the establishment binding only Core PDRs' F-TEIDs,
    /// the first uplink PDR's TEID is an unknown TEID in both sessions.
    #[tokio::test]
    async fn every_uplink_pdr_of_an_establishment_routes_its_own_teid_2234() {
        use crate::data_plane::DropReason;
        let (_server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let tun = dev_null_tun();
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        // Session A: PDR 1 CHOOSE (chosen by the UPF), PDR 3 named 0x4703 (last).
        let ue_a = Ipv4Addr::new(10, 45, 22, 31);
        let resp = establish_uls_2234(
            &smf,
            addr,
            &mut rx,
            &dp,
            (0x0002_234a, 2),
            &[(1, vec![0x05]), (3, f_teid_1682(0x4703))],
            ue_a,
        )
        .await;
        let chosen = created_f_teid(&resp, 1).teid;
        assert_ne!(chosen, 0x4703);
        let seid_a = dp.sessions.find_by_ul_teid(0x4703).expect("A").upf_seid;
        // Session B: PDR 1 named 0x4711, PDR 3 CHOOSE (last).
        let ue_b = Ipv4Addr::new(10, 45, 22, 32);
        let resp = establish_uls_2234(
            &smf,
            addr,
            &mut rx,
            &dp,
            (0x0002_234b, 3),
            &[(1, f_teid_1682(0x4711)), (3, vec![0x05])],
            ue_b,
        )
        .await;
        let chosen_b = created_f_teid(&resp, 3).teid;
        let seid_b = dp.sessions.find_by_ul_teid(chosen_b).expect("B").upf_seid;

        for (seid, teid, ue) in [
            (seid_a, chosen, ue_a),
            (seid_a, 0x4703, ue_a),
            (seid_b, 0x4711, ue_b),
            (seid_b, chosen_b, ue_b),
        ] {
            assert_eq!(
                dp.sessions.find_by_ul_teid(teid).map(|s| s.upf_seid),
                Some(seid),
                "TEID {teid:#x} routes to its session"
            );
            assert!(
                forwarded_1682(&dp, &tun, seid, teid, ue).await,
                "a G-PDU on TEID {teid:#x} reaches N6"
            );
        }
        assert_eq!(
            dp.stats.drops(DropReason::UnknownTeid),
            0,
            "no Error Indication: {}",
            dp.stats.summary()
        );

        // Remove PDR 1 of session A: its TEID no longer routes; PDR 3's does.
        let mut m = crate::n4_build::PfcpMessageBuilder::new();
        m.add_tlv(pfcp_ie::REMOVE_PDR, &remove_body_u16(1));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(seid_a), 4, &m.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert!(dp.sessions.find_by_ul_teid(chosen).is_none(), "unbound");
        assert!(!forwarded_1682(&dp, &tun, seid_a, chosen, ue_a).await);
        assert_eq!(dp.stats.drops(DropReason::UnknownTeid), 1);
        assert!(forwarded_1682(&dp, &tun, seid_a, 0x4703, ue_a).await);

        // Deleting session B unbinds both its TEIDs.
        let resp = exchange(&smf, addr, &encode_pfcp(54, Some(seid_b), 5, &[])).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert!(
            dp.sessions.find_by_ul_teid(0x4711).is_none(),
            "B's PDR 1 TEID"
        );
        assert!(
            dp.sessions.find_by_ul_teid(chosen_b).is_none(),
            "B's PDR 3 TEID"
        );
    }

    /// **#2234 (R47 M1 on #2257), TS 29.244 §5.5.3.** At establishment, uplink
    /// PDRs that share a CHOOSE ID share the F-TEID the UP function chooses, and a
    /// CHOOSE without one gets a TEID of its own. Each forwards.
    ///
    /// REVERT-VERIFIED: with the establishment ignoring the CHOOSE ID, PDRs 1 and
    /// 3 are given different TEIDs ("one F-TEID for one CHOOSE ID").
    #[tokio::test]
    async fn uplink_pdrs_sharing_a_choose_id_share_its_teid_at_establishment_2234() {
        use crate::data_plane::DropReason;
        let (_server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let tun = dev_null_tun();
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let ue = Ipv4Addr::new(10, 45, 22, 33);
        // F-TEID flags (§8.2.3): V4 | CH | CHID = 0x0d, then the CHOOSE ID.
        let resp = establish_uls_2234(
            &smf,
            addr,
            &mut rx,
            &dp,
            (0x0002_234c, 2),
            &[(1, vec![0x0d, 7]), (3, vec![0x0d, 7]), (4, vec![0x05])],
            ue,
        )
        .await;
        let (t1, t3, t4) = (
            created_f_teid(&resp, 1).teid,
            created_f_teid(&resp, 3).teid,
            created_f_teid(&resp, 4).teid,
        );
        assert_eq!(t1, t3, "one F-TEID for one CHOOSE ID");
        assert_ne!(t1, t4, "a CHOOSE without an ID gets its own");
        let seid = dp.sessions.find_by_ul_teid(t4).expect("session").upf_seid;
        for teid in [t1, t4] {
            assert!(
                forwarded_1682(&dp, &tun, seid, teid, ue).await,
                "a G-PDU on TEID {teid:#x} reaches N6"
            );
        }
        assert_eq!(dp.stats.drops(DropReason::UnknownTeid), 0);
    }

    /// **#1682, TS 29.244 Table 7.5.4.2-1.** An Update PDR whose PDI names a new
    /// Local F-TEID moves the PDR onto it: G-PDUs on the new TEID are forwarded,
    /// G-PDUs on the old one are dropped as `unknown_teid`, because the old TEID
    /// no longer routes to the session (§5.5.3: freed once no PDR uses it), and
    /// #2234 removed the UE-IP fallback that used to find it anyway (TS 29.281
    /// §7.3.1). The session's other PDR, its FARs and its UE IP are untouched.
    /// upfd replaced the PDR's PDI fields and left the tunnel map alone, so the
    /// old TEID kept forwarding and the new one routed nowhere.
    #[tokio::test]
    async fn an_update_pdr_moves_the_uplink_pdr_to_its_new_f_teid_1682() {
        use crate::data_plane::DropReason;
        let (_server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let tun = dev_null_tun();
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let ue = Ipv4Addr::new(10, 45, 0, 42);
        let seid = establish_1682(&smf, addr, &mut rx, &dp, 0x1682, 0x1234, ue).await;
        assert!(
            forwarded_1682(&dp, &tun, seid, 0x1234, ue).await,
            "control: the establishment's tunnel forwards"
        );
        let pdr2_before = {
            let s = dp.sessions.find_by_seid(seid).unwrap();
            let p = s.pdrs.read().unwrap();
            let p2 = p.iter().find(|p| p.pdr_id == 2).cloned().unwrap();
            (p2.precedence, p2.far_id, p2.source_interface)
        };

        let resp = update_pdi_1682(
            &smf,
            addr,
            seid,
            10,
            pdi_1682(0, Some(f_teid_1682(0x5678)), Some(ue)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        assert_eq!(
            dp.sessions.find_by_ul_teid(0x5678).map(|s| s.upf_seid),
            Some(seid),
            "the new TEID routes to the session"
        );
        assert!(
            forwarded_1682(&dp, &tun, seid, 0x5678, ue).await,
            "a G-PDU on the new TEID is forwarded"
        );
        let no_match = dp.stats.drops(DropReason::NoPdrMatch);
        let unknown = dp.stats.drops(DropReason::UnknownTeid);
        assert!(
            !forwarded_1682(&dp, &tun, seid, 0x1234, ue).await,
            "a G-PDU on the old TEID is not forwarded"
        );
        assert_eq!(
            dp.stats.drops(DropReason::UnknownTeid),
            unknown + 1,
            "it is dropped as an unknown TEID, not found by its UE address (#2234): {}",
            dp.stats.summary()
        );
        assert_eq!(dp.stats.drops(DropReason::NoPdrMatch), no_match);
        assert!(
            dp.sessions
                .find_by_ul_teid(0x1234)
                .is_none_or(|s| s.upf_seid != seid),
            "the old TEID is released"
        );

        {
            let s = dp.sessions.find_by_seid(seid).unwrap();
            let pdrs = s.pdrs.read().unwrap();
            let p2 = pdrs.iter().find(|p| p.pdr_id == 2).expect("PDR 2 kept");
            assert_eq!(
                (p2.precedence, p2.far_id, p2.source_interface),
                pdr2_before,
                "the session's other PDR is untouched"
            );
            assert_eq!(pdrs.len(), 2);
            assert_eq!(s.ue_ipv4(), Some(ue));
            assert_eq!(
                dp.sessions.find_by_ue_ip(ue).map(|s| s.upf_seid),
                Some(seid)
            );
        }

        // A second move releases the tunnel the first one bound.
        let resp = update_pdi_1682(
            &smf,
            addr,
            seid,
            11,
            pdi_1682(0, Some(f_teid_1682(0x6789)), Some(ue)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert!(forwarded_1682(&dp, &tun, seid, 0x6789, ue).await);
        assert!(
            dp.sessions
                .find_by_ul_teid(0x5678)
                .is_none_or(|s| s.upf_seid != seid),
            "the first move's TEID is released by the second"
        );
    }

    /// **#1682, TS 29.244 §5.5.3 and Table 7.5.5.5-1.** An Update PDR whose PDI's
    /// Local F-TEID has CHOOSE set gets a fresh F-TEID: the response carries it in
    /// an Updated PDR (IE 256) naming the PDR, and the data plane detects on it.
    /// upfd allocated nothing and answered a bare acceptance.
    #[tokio::test]
    async fn an_update_pdr_with_choose_gets_an_f_teid_in_an_updated_pdr_1682() {
        let (_server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let tun = dev_null_tun();
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let ue = Ipv4Addr::new(10, 45, 0, 42);
        let seid = establish_1682(&smf, addr, &mut rx, &dp, 0x1682, 0x1234, ue).await;

        // CH | V6 with no IPv6 GTP-U socket cannot be met: refused, as for a
        // Create PDR (#985 review).
        let resp =
            update_pdi_1682(&smf, addr, seid, 9, pdi_1682(0, Some(vec![0x06]), Some(ue))).await;
        assert_eq!(
            (response_cause(&resp), failed_rule_id(&resp)),
            (
                PfcpCause::RuleCreationModificationFailure as u8,
                Some(vec![0x00, 0x00, 0x01])
            ),
            "CH with IPv6 only is refused"
        );

        // F-TEID flags: CH | V4, no TEID or address (§8.2.3).
        let resp = update_pdi_1682(
            &smf,
            addr,
            seid,
            10,
            pdi_1682(0, Some(vec![0x05]), Some(ue)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        assert_eq!(
            pfcp_ie::UPDATED_PDR,
            256,
            "TS 29.244 Table 8.1.2-1 (29244-k00.txt:27573)"
        );
        let updated = ParsedIe::find_ie(&ies, pfcp_ie::UPDATED_PDR)
            .expect("an Updated PDR carries the F-TEID the UPF chose");
        let inner = ParsedIe::parse_all(&updated.value);
        assert_eq!(
            ParsedIe::find_ie(&inner, pfcp_ie::PDR_ID).unwrap().value[..],
            [0x00, 0x01]
        );
        let fteid = crate::n4_build::ParsedFTeid::parse(
            &ParsedIe::find_ie(&inner, pfcp_ie::F_TEID).unwrap().value,
        )
        .unwrap();
        assert!(fteid.teid != 0 && fteid.teid != 0x1234 && !fteid.ch);
        assert!(fteid.ipv4.is_some(), "the UPF's GTP-U address");

        apply_next(&mut rx, &dp).await;
        assert_eq!(
            dp.sessions.find_by_ul_teid(fteid.teid).map(|s| s.upf_seid),
            Some(seid),
            "the allocated TEID routes to the session"
        );
        assert!(
            forwarded_1682(&dp, &tun, seid, fteid.teid, ue).await,
            "and the PDR detects on it"
        );
    }

    /// **#1682.** An Update PDR whose PDI's UE IP address is new moves the
    /// session's UE-IP binding: the downlink lookup finds the session on the new
    /// address and not the old, and uplink anti-spoofing (TS 23.501 §5.6.1) now
    /// expects the new source. upfd kept the old address on both.
    #[tokio::test]
    async fn an_update_pdr_moves_the_ue_ip_binding_1682() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let tun = dev_null_tun();
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let (old, new) = (Ipv4Addr::new(10, 45, 0, 42), Ipv4Addr::new(10, 45, 0, 43));
        let seid = establish_1682(&smf, addr, &mut rx, &dp, 0x1682, 0x1234, old).await;

        let resp = update_pdi_1682(
            &smf,
            addr,
            seid,
            10,
            pdi_1682(0, Some(f_teid_1682(0x1234)), Some(new)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        assert_eq!(
            dp.sessions.find_by_ue_ip(new).map(|s| s.upf_seid),
            Some(seid)
        );
        assert!(
            dp.sessions.find_by_ue_ip(old).is_none(),
            "the old binding is gone"
        );
        assert_eq!(server.sessions.read().await[&seid].ue_ipv4, Some(new));
        assert!(
            forwarded_1682(&dp, &tun, seid, 0x1234, new).await,
            "uplink from the new address is forwarded"
        );
        let spoofed = dp.stats.drops(crate::data_plane::DropReason::Spoofed);
        assert!(!forwarded_1682(&dp, &tun, seid, 0x1234, old).await);
        assert_eq!(
            dp.stats.drops(crate::data_plane::DropReason::Spoofed),
            spoofed + 1,
            "uplink from the old address is spoofed now"
        );
        assert_eq!(
            dp.sessions.find_by_ul_teid(0x1234).map(|s| s.upf_seid),
            Some(seid),
            "the same F-TEID keeps routing"
        );
    }

    /// **#1682.** An Update PDR naming another session's F-TEID or UE IP address is
    /// refused with Rule creation/modification Failure naming the PDR (§7.5.5), and
    /// neither session changes: the other session's keys still route to it. upfd
    /// accepted it, and the TEID or address would have taken the other session's
    /// traffic once the moves were applied.
    #[tokio::test]
    async fn an_update_pdr_taking_another_sessions_key_is_refused_1682() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let (ue_a, ue_b) = (Ipv4Addr::new(10, 45, 0, 42), Ipv4Addr::new(10, 45, 0, 43));
        let a = establish_1682(&smf, addr, &mut rx, &dp, 0xA, 0x1234, ue_a).await;
        let b = establish_1682(&smf, addr, &mut rx, &dp, 0xB, 0x2345, ue_b).await;

        for (seq, what, pdi) in [
            (
                10,
                "A's F-TEID",
                pdi_1682(0, Some(f_teid_1682(0x1234)), Some(ue_b)),
            ),
            (
                11,
                "A's UE IP",
                pdi_1682(0, Some(f_teid_1682(0x2345)), Some(ue_a)),
            ),
        ] {
            let resp = update_pdi_1682(&smf, addr, b, seq, pdi).await;
            assert_eq!(
                (response_cause(&resp), failed_rule_id(&resp)),
                (
                    PfcpCause::RuleCreationModificationFailure as u8,
                    Some(vec![0x00, 0x00, 0x01])
                ),
                "{what}: refused, naming PDR 1"
            );
            assert!(rx.try_recv().is_err(), "{what}: nothing applied");
        }
        assert_eq!(
            dp.sessions.find_by_ul_teid(0x1234).map(|s| s.upf_seid),
            Some(a)
        );
        assert_eq!(dp.sessions.find_by_ue_ip(ue_a).map(|s| s.upf_seid), Some(a));
        assert_eq!(
            dp.sessions.find_by_ul_teid(0x2345).map(|s| s.upf_seid),
            Some(b)
        );
        assert_eq!(dp.sessions.find_by_ue_ip(ue_b).map(|s| s.upf_seid), Some(b));

        {
            let sessions = server.sessions.read().await;
            assert_eq!(
                (
                    sessions[&b].ue_ipv4,
                    sessions[&b].rules.pdr_teids.get(&1).copied()
                ),
                (Some(ue_b), Some(0x2345)),
                "a refused modification records none of its keys"
            );
        }

        // Control: B's own keys, and a free TEID, are accepted.
        let resp = update_pdi_1682(
            &smf,
            addr,
            b,
            12,
            pdi_1682(0, Some(f_teid_1682(0x3456)), Some(ue_b)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// **#1682 review M1.** A colliding Update PDR refuses the WHOLE modification
    /// at the PFCP layer too (TS 29.244 §6.3.3): the Remove PDR 2, Create PDR 3,
    /// Remove FAR 2 and Update FAR 1 tunnel sent with it change none of B's rule
    /// IDs or its downlink tunnel, matching the data plane, which is untouched. So
    /// B's next Update PDR 2 is accepted, as the data plane still holds PDR 2.
    ///
    /// REVERT-VERIFIED: with the bookkeeping written before the collision is
    /// noted (as at 10b7a6ff), PDR 2 is gone from `rules.pdr_ids` while the data
    /// plane still holds it, and the follow-up Update PDR 2 is refused.
    #[tokio::test]
    async fn a_colliding_update_pdr_applies_nothing_at_the_pfcp_layer_1682() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let (ue_a, ue_b) = (Ipv4Addr::new(10, 45, 0, 42), Ipv4Addr::new(10, 45, 0, 43));
        let _a = establish_1682(&smf, addr, &mut rx, &dp, 0xA, 0x1234, ue_a).await;
        let b = establish_1682(&smf, addr, &mut rx, &dp, 0xB, 0x2345, ue_b).await;
        let before = {
            let s = server.sessions.read().await;
            let r = &s[&b].rules;
            (
                r.pdr_ids.clone(),
                r.far_ids.clone(),
                s[&b].dl_teid,
                s[&b].gnb_addr,
            )
        };

        let mut upd = crate::n4_build::PfcpMessageBuilder::new();
        upd.add_pdr_id(1);
        upd.add_tlv(
            pfcp_ie::PDI,
            &pdi_1682(0, Some(f_teid_1682(0x1234)), Some(ue_b)),
        );
        let mut pdr3 = crate::n4_build::PfcpMessageBuilder::new();
        pdr3.add_pdr_id(3);
        pdr3.add_u32(pfcp_ie::PRECEDENCE, 300);
        pdr3.add_tlv(pfcp_ie::PDI, &pdi_1682(1, None, Some(ue_b)));
        pdr3.add_u32(pfcp_ie::FAR_ID, 1);
        let mut m = crate::n4_build::PfcpMessageBuilder::new();
        m.add_tlv(pfcp_ie::REMOVE_PDR, &remove_body_u16(2));
        m.add_tlv(pfcp_ie::REMOVE_FAR, &remove_body_u32(pfcp_ie::FAR_ID, 2));
        m.add_tlv(pfcp_ie::CREATE_PDR, &pdr3.build());
        m.add_tlv(
            pfcp_ie::UPDATE_FAR,
            &forwarding_far(1, Some((0x7777, [127, 0, 0, 77])), true),
        );
        m.add_tlv(pfcp_ie::UPDATE_PDR, &upd.build());
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(b), 10, &m.build())).await;
        assert_eq!(
            (response_cause(&resp), failed_rule_id(&resp)),
            (
                PfcpCause::RuleCreationModificationFailure as u8,
                Some(vec![0x00, 0x00, 0x01])
            ),
            "refused, naming the colliding PDR 1"
        );
        assert!(rx.try_recv().is_err(), "nothing reaches the data plane");

        let after = {
            let s = server.sessions.read().await;
            let r = &s[&b].rules;
            (
                r.pdr_ids.clone(),
                r.far_ids.clone(),
                s[&b].dl_teid,
                s[&b].gnb_addr,
            )
        };
        assert_eq!(
            after, before,
            "B's PFCP rule IDs and downlink tunnel unchanged"
        );
        assert!(
            after.0.contains(&2) && !after.0.contains(&3),
            "PDR 2 still held and PDR 3 not created: {:?}",
            after.0
        );

        // The two layers agree, so B can still manage PDR 2.
        let mut upd2 = crate::n4_build::PfcpMessageBuilder::new();
        upd2.add_pdr_id(2);
        upd2.add_u32(pfcp_ie::PRECEDENCE, 210);
        let mut m = crate::n4_build::PfcpMessageBuilder::new();
        m.add_tlv(pfcp_ie::UPDATE_PDR, &upd2.build());
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(b), 11, &m.build())).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RequestAccepted as u8,
            "Update PDR 2 after the refused modification"
        );
    }

    /// **#1682.** The keys follow the move, in both layers: after session A moves
    /// PDR 1 onto TEID 0x5678 and UE IP .44, those are A's, so session C is refused
    /// them; A's old TEID and address are free, so C can be established on them;
    /// and deleting A then leaves C's keys routing to C. Before, deleting A removed
    /// the TEID index entry for A's establishment TEID whoever held it.
    #[tokio::test]
    async fn the_keys_an_update_pdr_frees_and_takes_follow_it_1682() {
        let (_server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let (ue_a, ue_a2) = (Ipv4Addr::new(10, 45, 0, 42), Ipv4Addr::new(10, 45, 0, 44));
        let a = establish_1682(&smf, addr, &mut rx, &dp, 0xA, 0x1234, ue_a).await;
        let resp = update_pdi_1682(
            &smf,
            addr,
            a,
            10,
            pdi_1682(0, Some(f_teid_1682(0x5678)), Some(ue_a2)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let c = establish_1682(&smf, addr, &mut rx, &dp, 0xC, 0x1234, ue_a).await;
        assert_ne!(a, c);
        for (seq, what, pdi) in [
            (
                11,
                "A's new F-TEID",
                pdi_1682(0, Some(f_teid_1682(0x5678)), Some(ue_a)),
            ),
            (
                12,
                "A's new UE IP",
                pdi_1682(0, Some(f_teid_1682(0x1234)), Some(ue_a2)),
            ),
        ] {
            let resp = update_pdi_1682(&smf, addr, c, seq, pdi).await;
            assert_eq!(
                response_cause(&resp),
                PfcpCause::RuleCreationModificationFailure as u8,
                "{what}"
            );
        }

        let resp = exchange(&smf, addr, &encode_pfcp(54, Some(a), 13, &[])).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert!(dp.sessions.find_by_seid(a).is_none(), "A is deleted");
        assert_eq!(
            dp.sessions.find_by_ul_teid(0x1234).map(|s| s.upf_seid),
            Some(c),
            "C's TEID survives A's deletion"
        );
        assert_eq!(dp.sessions.find_by_ue_ip(ue_a).map(|s| s.upf_seid), Some(c));
        assert!(
            dp.sessions.find_by_ue_ip(ue_a2).is_none(),
            "A's moved address went with A"
        );
    }

    /// **#1682.** The data plane's own guard: a move onto a TEID or UE IP another
    /// session holds changes nothing, even if the PFCP layer let it through.
    #[test]
    fn the_index_refuses_another_sessions_key_1682() {
        use crate::data_plane::{DataPlaneSession, SessionManager};
        let mgr = SessionManager::new();
        let gnb: SocketAddr = "127.0.0.1:2152".parse().unwrap();
        let (ue_a, ue_b) = (Ipv4Addr::new(10, 45, 0, 42), Ipv4Addr::new(10, 45, 0, 43));
        let a = mgr.add_session(DataPlaneSession::new_empty(
            1,
            1,
            Some(ue_a),
            0x10,
            0,
            gnb,
            None,
            None,
        ));
        let b = mgr.add_session(DataPlaneSession::new_empty(
            2,
            2,
            Some(ue_b),
            0x20,
            0,
            gnb,
            None,
            None,
        ));
        mgr.bind_ul_teid(0x11, 1);
        let pdrs = b.pdrs.read().unwrap().clone();
        assert!(
            !mgr.move_pdr_teid(&b, &pdrs, 1, Some(0x10)),
            "A's establishment TEID"
        );
        assert!(
            !mgr.move_pdr_teid(&b, &pdrs, 1, Some(0x11)),
            "A's modification TEID"
        );
        assert!(!mgr.rebind_ue_ip(&b, ue_a), "A's UE IP");
        assert_eq!(mgr.find_by_ul_teid(0x10).map(|s| s.upf_seid), Some(1));
        assert_eq!(mgr.find_by_ul_teid(0x11).map(|s| s.upf_seid), Some(1));
        assert_eq!(mgr.find_by_ue_ip(ue_a).map(|s| s.upf_seid), Some(1));
        assert_eq!(b.ue_ipv4(), Some(ue_b));
        assert!(b.pdr_teids.read().unwrap().is_empty());
        assert!(
            mgr.move_pdr_teid(&b, &pdrs, 1, Some(0x21)),
            "control: a free TEID"
        );
        let _ = a;
    }

    /// **#1616, Session Modification.** A Create PDR or an Update PDR with a
    /// too-short Precedence, FAR ID, URR ID or QER ID is refused with
    /// "Mandatory IE incorrect" naming the grouped IE (TS 29.244 §7.6.8), and
    /// the session's rules are unchanged. It used to be accepted, the Create
    /// installing a PDR with no FAR (or at precedence 0) and the Update
    /// rewriting PDR 1 the same way.
    ///
    /// In an Update PDR a null (0-octet) URR or QER ID is a removal, not a
    /// short value (TS 29.244 §5.6.3, #1673), so those cases are left out here;
    /// a null FAR ID is still refused (#1672).
    #[tokio::test]
    async fn a_modification_pdr_with_a_short_reference_is_mandatory_ie_incorrect_1616() {
        let (server, smf, addr, _rx, _dp, upf_seid) = established_session().await;
        let mut cases: Vec<(u16, &'static str, Vec<u8>)> = Vec::new();
        for (grouped, pdr_id) in [(pfcp_ie::CREATE_PDR, 7), (pfcp_ie::UPDATE_PDR, 1)] {
            for (name, len, body) in short_pdr_references_1616(&pdr_body(pdr_id, 50, 1, 1, 1)) {
                // #1673: in an Update PDR a null URR or QER ID removes it (TS
                // 29.244 §5.6.3); a null Precedence or FAR ID is still refused
                // (#1672).
                if grouped == pfcp_ie::UPDATE_PDR
                    && len == 0
                    && name != "Precedence"
                    && name != "FAR ID"
                {
                    continue;
                }
                cases.push((grouped, name, body));
            }
        }
        assert_eq!(cases.len(), 44);
        for (seq, (grouped, name, body)) in (10u32..).zip(cases) {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(grouped, &body);
            let resp = exchange(
                &smf,
                addr,
                &encode_pfcp(52, Some(upf_seid), seq, &b.build()),
            )
            .await;
            assert_eq!(
                cause_and_offending_1598(&resp),
                (PfcpCause::MandatoryIeIncorrect as u8, Some(grouped)),
                "IE {grouped} with a short {name} (seq {seq})"
            );
            let sessions = server.sessions.read().await;
            let rules = &sessions.get(&upf_seid).expect("session kept").rules;
            assert_eq!(
                rules.pdr_ids.iter().copied().collect::<Vec<_>>(),
                vec![1],
                "the refused IE {grouped} (short {name}) added no PDR"
            );
        }
        // The same Create PDR with full-length references is accepted.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr_body(7, 50, 1, 1, 1));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 99, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// The Usage Report Trigger octets carried by each Usage Report in a Session
    /// Report Request (#80, TS 29.244 §8.2.19).
    ///
    /// Decoded off the wire so the assertion is about the bytes the SMF receives, not
    /// about the Rust value that produced them.
    fn report_triggers_in(pkt: &[u8]) -> Vec<Vec<u8>> {
        let (_, body) = ParsedPfcpHeader::parse(pkt).unwrap();
        let ies = ParsedIe::parse_all(body);
        ParsedIe::find_all_ies(&ies, pfcp_ie::USAGE_REPORT_SRR)
            .into_iter()
            .filter_map(|ur| {
                let inner = ParsedIe::parse_all(&ur.value);
                ParsedIe::find_ie(&inner, pfcp_ie::USAGE_REPORT_TRIGGER).map(|t| t.value.clone())
            })
            .collect()
    }

    /// #80 criterion 6: a PERIODIC usage report is labelled PERIO on the wire, and a
    /// quota exhaustion is labelled VOLQU — neither is labelled VOLTH.
    ///
    /// `send_urr_report` hardcoded `volume_threshold = true` on every report it built,
    /// so a periodic report (reachable since #306 made the harvest fire) already went
    /// out mislabelled as a threshold report, and a quota exhaustion could not be
    /// expressed at all. A CP function reading the trigger to decide whether to top a
    /// subscriber up was being told the wrong thing.
    ///
    /// Driven through the real `send_urr_report` against a real SMF socket, asserting
    /// the decoded trigger octets. Positive assertions on specific bits — the paired
    /// `assert_eq!(.. & 0x02, 0)` for VOLTH is what makes "labelled PERIO" mean "and NOT
    /// labelled VOLTH", which is the actual defect.
    #[tokio::test]
    async fn a_periodic_report_is_labelled_perio_not_volth() {
        let (server, smf, addr, _rx, _dp, upf_seid) = established_session().await;
        let _ = addr;

        let entry =
            |trigger: crate::data_plane::UrrReportReason| crate::data_plane::UrrReportEntry {
                upf_seid,
                smf_seid: 0x4242,
                urr_id: 1,
                ur_seqn: 0,
                total_bytes: 1234,
                ul_bytes: 1000,
                dl_bytes: 234,
                total_pkts: 3,
                ul_pkts: 2,
                dl_pkts: 1,
                trigger,
                times: Default::default(),
                macs: Default::default(),
                volume: true,
            };

        // ---- PERIO ----
        server
            .send_urr_report(
                upf_seid,
                0x4242,
                vec![entry(crate::data_plane::UrrReportReason::Periodic)],
            )
            .await
            .expect("the report must be sent");
        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("a Session Report Request must arrive")
                .expect("recv");
        let triggers = report_triggers_in(&buf[..len]);
        assert_eq!(triggers.len(), 1, "one Usage Report");
        assert_eq!(
            triggers[0][0] & 0x01,
            0x01,
            "PERIO must be set on a periodic report (octet 1 bit 1)"
        );
        assert_eq!(
            triggers[0][0] & 0x02,
            0x00,
            "and VOLTH must NOT be: before #80 every report claimed volume_threshold, so \
             a periodic report was indistinguishable from a threshold one"
        );

        // ---- VOLQU ----
        server
            .send_urr_report(
                upf_seid,
                0x4242,
                vec![entry(crate::data_plane::UrrReportReason::VolumeQuota)],
            )
            .await
            .expect("sent");
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("arrives")
                .expect("recv");
        let triggers = report_triggers_in(&buf[..len]);
        assert_eq!(
            triggers[0][1] & 0x01,
            0x01,
            "VOLQU lives in octet 2 bit 1 and is what tells the CP function traffic is \
             being DROPPED rather than merely approaching a limit"
        );
        assert_eq!(triggers[0][0] & 0x02, 0x00, "and not VOLTH");

        // ---- TIMQU ----
        server
            .send_urr_report(
                upf_seid,
                0x4242,
                vec![entry(crate::data_plane::UrrReportReason::TimeQuota)],
            )
            .await
            .expect("sent");
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("arrives")
                .expect("recv");
        assert_eq!(report_triggers_in(&buf[..len])[0][1] & 0x02, 0x02, "TIMQU");

        // ---- TIMTH (#842 review: it used to go out as VOLTH) ----
        server
            .send_urr_report(
                upf_seid,
                0x4242,
                vec![entry(crate::data_plane::UrrReportReason::TimeThreshold)],
            )
            .await
            .expect("sent");
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("arrives")
                .expect("recv");
        let t = &report_triggers_in(&buf[..len])[0];
        assert_eq!(t[0] & 0x04, 0x04, "TIMTH");
        assert_eq!(t[0] & 0x02, 0x00, "and not VOLTH");
    }

    /// The IE types inside the first Usage Report of a Session Report Request.
    fn usage_report_ie_types(req: &[u8]) -> Vec<u16> {
        usage_report_ie_types_in(req, pfcp_ie::USAGE_REPORT_SRR)
    }

    /// The IE types inside the first Usage Report (carrier `ie`) of a PFCP message.
    fn usage_report_ie_types_in(msg: &[u8], ie: u16) -> Vec<u16> {
        let (_, body) = ParsedPfcpHeader::parse(msg).unwrap();
        let ies = ParsedIe::parse_all(body);
        let ur = ParsedIe::find_ie(&ies, ie).expect("a Usage Report");
        ParsedIe::parse_all(&ur.value)
            .iter()
            .map(|ie| ie.ie_type)
            .collect()
    }

    fn assert_time_ies(types: &[u16], what: &str) {
        for (ie, name) in [
            (crate::n4_build::pfcp_ie::START_TIME, "Start Time"),
            (crate::n4_build::pfcp_ie::END_TIME, "End Time"),
            (
                crate::n4_build::pfcp_ie::DURATION_MEASUREMENT,
                "Duration Measurement",
            ),
            (
                crate::n4_build::pfcp_ie::TIME_OF_FIRST_PACKET,
                "Time of First Packet",
            ),
            (
                crate::n4_build::pfcp_ie::TIME_OF_LAST_PACKET,
                "Time of Last Packet",
            ),
        ] {
            assert!(types.contains(&ie), "{what}: {name} missing: {types:?}");
        }
    }

    /// #953 review: the time IEs reach the wire on EVERY send path -- the TERMR in a
    /// Session Deletion Response (the final billing record), the IMMER in a QAURR
    /// Modification Response, and the quota-exhausted Session Report Request.
    #[tokio::test]
    async fn every_report_path_carries_the_time_ies() {
        // QAURR -> Modification Response (IMMER).
        let (_server, smf, addr, _rx, dp, upf_seid) = established_session().await;
        let urr = urr1(&dp, upf_seid);
        urr.set_measure_duration(true);
        urr.record(100, true);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, pfcpsmreq_flags::QAURR);
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 90, &b.build())).await;
        assert_time_ies(
            &usage_report_ie_types_in(&resp, pfcp_ie::USAGE_REPORT_SMR),
            "IMMER",
        );

        // Deletion -> Deletion Response (TERMR).
        urr.record(100, true);
        let resp = exchange(&smf, addr, &encode_pfcp(54, Some(upf_seid), 91, &[])).await;
        assert_time_ies(
            &usage_report_ie_types_in(&resp, crate::n4_build::pfcp_ie::USAGE_REPORT_SDR),
            "TERMR",
        );

        // Quota exhaustion -> Session Report Request (VOLQU).
        let (server, smf, _addr, _rx, dp, upf_seid) = established_session().await;
        let urr = urr1(&dp, upf_seid);
        urr.set_measure_duration(true);
        urr.set_quotas(Some(100), None, None, None);
        urr.record(500, true);
        server
            .send_quota_exhausted_report(upf_seid, 0x4242, 1)
            .await
            .expect("sent");
        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("arrives")
                .expect("recv");
        assert_time_ies(&usage_report_ie_types(&buf[..len]), "VOLQU");
    }

    /// #818 (Table 7.5.8.3-1) on the wire: a harvested report carries Start Time and End
    /// Time, a Duration Measurement (the fixture's URR measures DURAT), and Time of
    /// First / Last Packet.
    #[tokio::test]
    async fn a_usage_report_carries_its_time_ies_on_the_wire() {
        let (server, smf, _addr, _rx, dp, upf_seid) = established_session().await;
        let urr = urr1(&dp, upf_seid);
        urr.set_measure_duration(true);
        urr.set_reporting(Some(1), None, None, None, None);
        urr.record(300, true);
        assert_eq!(server.send_due_urr_reports(upf_seid, 0x4242).await, Ok(1));
        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("the report reaches the SMF")
                .expect("recv");
        let types = usage_report_ie_types(&buf[..len]);
        for (ie, name) in [
            (crate::n4_build::pfcp_ie::START_TIME, "Start Time"),
            (crate::n4_build::pfcp_ie::END_TIME, "End Time"),
            (
                crate::n4_build::pfcp_ie::DURATION_MEASUREMENT,
                "Duration Measurement",
            ),
            (
                crate::n4_build::pfcp_ie::TIME_OF_FIRST_PACKET,
                "Time of First Packet",
            ),
            (
                crate::n4_build::pfcp_ie::TIME_OF_LAST_PACKET,
                "Time of Last Packet",
            ),
        ] {
            assert!(types.contains(&ie), "{name} missing: {types:?}");
        }
    }

    /// #80 criterion 5 (wire half): the event-driven quota report reaches the SMF with
    /// the VOLQU trigger and the URR's live counters.
    ///
    /// This is the path `UpfReportEvent::QuotaExhausted` drives, i.e. the one that
    /// reports the instant a subscriber is cut off rather than at the next 10-second
    /// harvest (TS 29.244 §5.2.2.2.2).
    ///
    /// #821: it TAKES the URR's usage, as every usage report must (§5.2.2.3.1: "upon
    /// generating a usage report ... reset its ongoing measurement counts"). It used to
    /// read without resetting, so the next harvest re-sent the same 500 B -- asserted
    /// here: the counters are zero after the report and the following harvest has
    /// nothing to send, while the quota latch still gates traffic.
    #[tokio::test]
    async fn the_event_driven_quota_report_carries_volqu_and_takes_the_usage() {
        let (server, smf, addr, _rx, dp, upf_seid) = established_session().await;
        let _ = addr;

        // Provision a quota and exhaust it, so the URR's own state says VOLQU.
        {
            let session = dp.sessions.find_by_seid(upf_seid).unwrap();
            let urrs = session.urrs.read().unwrap();
            let urr = urrs.get(&1).unwrap();
            urr.set_quotas(Some(100), None, None, None);
            assert_eq!(
                urr.record(500, true),
                crate::data_plane::UrrOutcome::QuotaJustExhausted
            );
        }

        server
            .send_quota_exhausted_report(upf_seid, 0x4242, 1)
            .await
            .expect("the quota report must be sent");

        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("a Session Report Request must arrive")
                .expect("recv");
        let triggers = report_triggers_in(&buf[..len]);
        assert_eq!(
            triggers[0][1] & 0x01,
            0x01,
            "the event-driven report must carry VOLQU"
        );
        assert_eq!(
            usage_reports_in_report(&buf[..len]),
            vec![(1, 500)],
            "the quota report carries the measured 500 B"
        );
        // The usage was taken: the next harvest has nothing to re-report.
        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        let urr = session.urrs.read().unwrap().get(&1).cloned().unwrap();
        assert_eq!(urr.usage().total_bytes(), 0, "the report took the usage");
        assert!(
            dp.collect_urr_reports().is_empty(),
            "the 500 B must not be reported a second time by the harvest"
        );
        assert!(
            urr.is_quota_exhausted(),
            "reporting does not lift the quota"
        );
    }

    /// The report of a reached threshold goes out with the event, with VOLTH and the usage.
    #[tokio::test]
    async fn the_event_of_a_threshold_sends_the_report() {
        let (server, smf, _addr, _rx, dp, upf_seid) = established_session().await;
        let urr = urr1(&dp, upf_seid);
        urr.set_reporting(Some(800), None, None, None, None);
        urr.record(900, true);
        let (tx, rx) = mpsc::channel(8);
        dp.set_report_channel(tx);
        assert!(
            dp.send_report_event(crate::data_plane::UpfReportEvent::ThresholdReached {
                upf_seid,
                smf_seid: 0x4242,
            })
        );
        let task = tokio::spawn(async move { crate::runtime::run_reports(&dp, rx, &server).await });
        let report = recv_report(&smf).await;
        task.abort();
        assert_eq!(report_triggers_in(&report)[0][0] & 0x02, 0x02, "VOLTH");
        assert_eq!(usage_reports_in_report(&report), vec![(1, 900)]);
    }

    fn urr1(
        dp: &crate::data_plane::DataPlane,
        upf_seid: u64,
    ) -> Arc<crate::data_plane::DataPlaneUrr> {
        dp.sessions
            .find_by_seid(upf_seid)
            .unwrap()
            .urrs
            .read()
            .unwrap()
            .get(&1)
            .cloned()
            .unwrap()
    }

    /// #821: a harvest that finds the session already gone from the PFCP table (a
    /// Session Deletion ran first) takes NOTHING, so the deletion's TERMR carries the
    /// usage. Before, the harvest took the usage first and the send then failed with
    /// "session not found", losing it.
    #[tokio::test]
    async fn a_harvest_after_deletion_leaves_the_usage_for_the_termr() {
        let (server, _smf, _addr, _rx, dp, upf_seid) = established_session().await;
        let urr = urr1(&dp, upf_seid);
        urr.set_reporting(Some(1), None, None, None, None);
        urr.record(700, true);
        assert_eq!(dp.due_urr_sessions().len(), 1, "a report is due");

        // The deletion removes the PFCP session before it builds its final reports.
        server.sessions.write().await.remove(&upf_seid);
        assert_eq!(
            server.send_due_urr_reports(upf_seid, 0x4242).await,
            Ok(0),
            "no session, no take"
        );
        assert_eq!(urr.usage().ul_bytes, 700, "the usage is still there");
        let termr = server.collect_final_usage_reports(upf_seid);
        assert_eq!(
            termr
                .iter()
                .map(|r| r.volume_measurement.as_ref().unwrap().total_volume)
                .collect::<Vec<_>>(),
            vec![Some(700)],
            "the TERMR carries the usage the harvest did not take"
        );
        assert_eq!(urr.usage().total_bytes(), 0, "and a final report takes it");
    }

    /// #842 review MAJOR: the quota-exhausted report holds the session table from its
    /// lookup through the take AND the send, so a Session Deletion cannot run between
    /// the take and the send (its TERMR would miss the bytes, and the report would then
    /// go out for a session the SMF had deleted). Deterministic: the send is parked on
    /// the pending-report lock, and while it is parked the table must refuse a writer.
    /// The harvest's send path is checked the same way.
    #[tokio::test]
    async fn reports_hold_the_session_table_from_take_to_send() {
        let (server, smf, _addr, _rx, dp, upf_seid) = established_session().await;
        let urr = urr1(&dp, upf_seid);
        urr.set_quotas(Some(100), None, None, None);
        assert_eq!(
            urr.record(500, true),
            crate::data_plane::UrrOutcome::QuotaJustExhausted
        );

        for path in ["quota", "harvest"] {
            if path == "harvest" {
                urr.set_quotas(None, None, None, None);
                urr.set_reporting(Some(1), None, None, None, None);
                urr.record(300, true);
            }
            let parked = server.pending_reports.lock().await;
            let task = {
                let server = Arc::clone(&server);
                tokio::spawn(async move {
                    if path == "quota" {
                        server
                            .send_quota_exhausted_report(upf_seid, 0x4242, 1)
                            .await
                            .map(|_| 1)
                    } else {
                        server.send_due_urr_reports(upf_seid, 0x4242).await
                    }
                })
            };
            // Let the task run up to the parked send.
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            assert_eq!(urr.usage().total_bytes(), 0, "{path}: the usage was taken");
            assert!(
                server.sessions.try_write().is_err(),
                "{path}: a deletion must not get the table between the take and the send"
            );
            drop(parked);
            assert_eq!(task.await.unwrap(), Ok(1), "{path}: sent");
            let mut buf = vec![0u8; 4096];
            let _ =
                tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                    .await
                    .expect("the report reaches the SMF");
            assert!(
                server.sessions.try_write().is_ok(),
                "{path}: released after the send"
            );
        }
    }

    /// #842 review minor: a failed harvest send restores the usage while the session
    /// table is STILL HELD, so a Session Deletion waiting on the table cannot build its
    /// TERMR in between and miss the restored bytes. Deterministic: the test holds the
    /// table itself and checks the usage is back before it lets go.
    #[tokio::test]
    async fn a_failed_harvest_send_restores_before_the_table_is_released() {
        let (server, _smf, _addr, _rx, dp, upf_seid) = established_session().await;
        let urr = urr1(&dp, upf_seid);
        urr.set_reporting(Some(1), None, None, None, None);
        server
            .sessions
            .write()
            .await
            .get_mut(&upf_seid)
            .unwrap()
            .smf_addr = "[::1]:8805".parse().unwrap();
        urr.record(600, true);

        let table = server.sessions.read().await;
        assert!(server
            .send_due_urr_reports_held(&table, upf_seid, 0x4242)
            .await
            .is_err());
        assert_eq!(
            urr.usage().ul_bytes,
            600,
            "restored while the table is held, so a waiting deletion's TERMR sees it"
        );
        drop(table);
        let termr = server.collect_final_usage_reports(upf_seid);
        assert_eq!(
            termr
                .iter()
                .filter_map(|r| r.volume_measurement.as_ref()?.total_volume)
                .sum::<u64>(),
            600
        );
    }

    /// #821 + #780 re-review: the harvest's send path end to end. A due report is
    /// taken and sent to the SMF while the session is held; a report whose send FAILS
    /// hands its usage back and is counted in `upf_dataplane_urr_reports_restored_total`.
    #[tokio::test]
    async fn the_harvest_send_path_sends_or_restores_and_counts_it() {
        let (server, smf, _addr, _rx, dp, upf_seid) = established_session().await;
        let urr = urr1(&dp, upf_seid);
        urr.set_reporting(Some(1), None, None, None, None);

        urr.record(300, true);
        assert_eq!(server.send_due_urr_reports(upf_seid, 0x4242).await, Ok(1));
        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("the report reaches the SMF")
                .expect("recv");
        assert_eq!(usage_reports_in_report(&buf[..len]), vec![(1, 300)]);
        assert_eq!(urr.usage().total_bytes(), 0);

        // Make the next send fail outright: an IPv6 destination on the IPv4 socket.
        server
            .sessions
            .write()
            .await
            .get_mut(&upf_seid)
            .unwrap()
            .smf_addr = "[::1]:8805".parse().unwrap();
        urr.record(400, false);
        assert!(server.send_due_urr_reports(upf_seid, 0x4242).await.is_err());
        assert_eq!(
            urr.usage().dl_bytes,
            400,
            "a failed send restores the usage"
        );
        assert_eq!(
            dp.stats.urr_reports_restored.load(Ordering::Relaxed),
            1,
            "and is counted"
        );
        assert!(dp
            .stats
            .render_prometheus()
            .contains("upf_dataplane_urr_reports_restored_total 1"));
    }

    /// QAURR (§8.2.50) was a constant with no reader: an SMF asking for every URR to
    /// report got a bare acceptance and no reports.
    #[tokio::test]
    async fn qaurr_reports_every_urr_in_the_response() {
        let (_server, smf, addr, _rx, dp, upf_seid) = established_session().await;
        {
            let session = dp.sessions.find_by_seid(upf_seid).unwrap();
            let urrs = session.urrs.read().unwrap();
            urrs.get(&1).unwrap().record(777, true);
        }

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, pfcpsmreq_flags::QAURR);
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            usage_reports_in(&resp),
            vec![(1, 777)],
            "QAURR must produce a Usage Report per URR"
        );
    }

    /// `(urr_id, Query URR Reference)` of each Usage Report in a Session
    /// Modification Response (#1835).
    fn report_references_1835(resp: &[u8]) -> Vec<(u32, Option<u32>)> {
        let (_, body) = ParsedPfcpHeader::parse(resp).unwrap();
        let mut out: Vec<(u32, Option<u32>)> =
            ParsedIe::find_all_ies(&ParsedIe::parse_all(body), pfcp_ie::USAGE_REPORT_SMR)
                .iter()
                .map(|ur| {
                    let inner = ParsedIe::parse_all(&ur.value);
                    let u32_of = |t: u16| {
                        ParsedIe::find_ie(&inner, t)
                            .map(|ie| u32::from_be_bytes(ie.value[..4].try_into().unwrap()))
                    };
                    (
                        u32_of(pfcp_ie::URR_ID).unwrap(),
                        u32_of(pfcp_ie::QUERY_URR_REFERENCE),
                    )
                })
                .collect();
        out.sort_unstable();
        out
    }

    /// **#1835, TS 29.244 §5.2.2.3.1, Table 7.5.4.1-1 and Table 7.5.5.2-1.** A
    /// Query URR Reference in a Session Modification Request is echoed in every
    /// usage report sent in response to its query, Query URR or QAURR alike, and
    /// in no other: a URR removed by the same message and NOT queried reports TERMR
    /// without it (one the query covers carries it, #1852), and
    /// a query without a reference carries none. A reference too short for its
    /// value is discarded (§7.6.8). upfd never parsed the IE.
    #[tokio::test]
    async fn query_urr_reference_is_echoed_in_the_reports_it_triggers_1835() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        assert_eq!(
            pfcp_ie::QUERY_URR_REFERENCE,
            125,
            "TS 29.244 Table 8.1.2-1 (29244-k00.txt:27160)"
        );
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        for id in [2, 3] {
            b.add_tlv(
                pfcp_ie::CREATE_URR,
                &urr_body(id, Some(1_000_000), None, None),
            );
        }
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let modify = |seq: u32, build: &dyn Fn(&mut crate::n4_build::PfcpMessageBuilder)| {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            build(&mut b);
            encode_pfcp(52, Some(upf_seid), seq, &b.build())
        };

        // Query URR 2 with a reference, and remove URR 1 in the same message.
        let resp = exchange(
            &smf,
            addr,
            &modify(4, &|b| {
                b.add_tlv(pfcp_ie::QUERY_URR, &remove_body_u32(pfcp_ie::URR_ID, 2));
                b.add_tlv(pfcp_ie::REMOVE_URR, &remove_body_u32(pfcp_ie::URR_ID, 1));
                b.add_u32(pfcp_ie::QUERY_URR_REFERENCE, 0xCAFE_1835);
            }),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            report_references_1835(&resp),
            vec![(1, None), (2, Some(0xCAFE_1835))],
            "the queried URR echoes the reference; the removed one's TERMR does not"
        );
        apply_next(&mut rx, &dp).await;

        // QAURR with a reference: every report answers the query.
        let resp = exchange(
            &smf,
            addr,
            &modify(5, &|b| {
                b.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, pfcpsmreq_flags::QAURR);
                b.add_u32(pfcp_ie::QUERY_URR_REFERENCE, 7);
            }),
        )
        .await;
        assert_eq!(
            report_references_1835(&resp),
            vec![(2, Some(7)), (3, Some(7))]
        );

        // No reference, and a reference too short for its value: none echoed.
        for (seq, reference) in [(6, None), (7, Some(&[0x00, 0x01][..]))] {
            let resp = exchange(
                &smf,
                addr,
                &modify(seq, &|b| {
                    b.add_tlv(pfcp_ie::QUERY_URR, &remove_body_u32(pfcp_ie::URR_ID, 3));
                    if let Some(r) = reference {
                        b.add_tlv(pfcp_ie::QUERY_URR_REFERENCE, r);
                    }
                }),
            )
            .await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            assert_eq!(report_references_1835(&resp), vec![(3, None)], "seq {seq}");
        }
    }

    /// (URR ID, Query URR Reference, IMMER, TERMR) of every Usage Report in a
    /// Session Modification Response, sorted. IMMER is octet 5 bit 8 and TERMR
    /// octet 6 bit 4 of the Usage Report Trigger (TS 29.244 §8.2.41).
    fn report_triggers_1852(resp: &[u8]) -> Vec<(u32, Option<u32>, bool, bool)> {
        let (_, body) = ParsedPfcpHeader::parse(resp).unwrap();
        let mut out: Vec<_> =
            ParsedIe::find_all_ies(&ParsedIe::parse_all(body), pfcp_ie::USAGE_REPORT_SMR)
                .iter()
                .map(|ur| {
                    let inner = ParsedIe::parse_all(&ur.value);
                    let u32_of = |t: u16| {
                        ParsedIe::find_ie(&inner, t)
                            .map(|ie| u32::from_be_bytes(ie.value[..4].try_into().unwrap()))
                    };
                    let trigger = ParsedIe::find_ie(&inner, pfcp_ie::USAGE_REPORT_TRIGGER)
                        .expect("every usage report carries its trigger")
                        .value
                        .clone();
                    (
                        u32_of(pfcp_ie::URR_ID).unwrap(),
                        u32_of(pfcp_ie::QUERY_URR_REFERENCE),
                        trigger[0] & 0x80 != 0,
                        trigger[1] & 0x08 != 0,
                    )
                })
                .collect();
        out.sort_unstable();
        out
    }

    /// **#1852, TS 29.244 §5.2.2.3.1, Table 7.5.5.2-1, §8.2.41.** A URR removed by
    /// the same Session Modification whose query covers it -- QAURR, or a Query URR
    /// naming it -- reports once, and that final report also answers the query: it
    /// carries the Query URR Reference and IMMER beside TERMR. A removed URR the
    /// query does not cover reports TERMR alone (#1835's test covers that case).
    #[tokio::test]
    async fn a_removed_urr_s_final_report_answers_a_query_covering_it_1852() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        for id in [2, 3, 4] {
            b.add_tlv(
                pfcp_ie::CREATE_URR,
                &urr_body(id, Some(1_000_000), None, None),
            );
        }
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let modify = |seq: u32, build: &dyn Fn(&mut crate::n4_build::PfcpMessageBuilder)| {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            build(&mut b);
            encode_pfcp(52, Some(upf_seid), seq, &b.build())
        };

        // QAURR with a reference, and remove URR 1: every report answers the query,
        // the removed URR's final one included.
        let resp = exchange(
            &smf,
            addr,
            &modify(4, &|b| {
                b.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, pfcpsmreq_flags::QAURR);
                b.add_tlv(pfcp_ie::REMOVE_URR, &remove_body_u32(pfcp_ie::URR_ID, 1));
                b.add_u32(pfcp_ie::QUERY_URR_REFERENCE, 0x1852);
            }),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            report_triggers_1852(&resp),
            vec![
                (1, Some(0x1852), true, true),
                (2, Some(0x1852), true, false),
                (3, Some(0x1852), true, false),
                (4, Some(0x1852), true, false),
            ],
            "the removed URR reports once, with the reference, IMMER and TERMR"
        );
        apply_next(&mut rx, &dp).await;

        // A Query URR naming URR 2, which the same message removes, and naming 3;
        // URR 4 is removed but not queried.
        let resp = exchange(
            &smf,
            addr,
            &modify(5, &|b| {
                b.add_tlv(pfcp_ie::QUERY_URR, &remove_body_u32(pfcp_ie::URR_ID, 2));
                b.add_tlv(pfcp_ie::QUERY_URR, &remove_body_u32(pfcp_ie::URR_ID, 3));
                b.add_tlv(pfcp_ie::REMOVE_URR, &remove_body_u32(pfcp_ie::URR_ID, 2));
                b.add_tlv(pfcp_ie::REMOVE_URR, &remove_body_u32(pfcp_ie::URR_ID, 4));
                b.add_u32(pfcp_ie::QUERY_URR_REFERENCE, 0x1853);
            }),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            report_triggers_1852(&resp),
            vec![
                (2, Some(0x1853), true, true),
                (3, Some(0x1853), true, false),
                (4, None, false, true),
            ],
            "a named and removed URR answers both; a removed, unqueried one only the removal"
        );
    }

    /// Query URR (IE 77, TS 29.244 §7.5.4.10): report the URRs the SMF NAMED, and
    /// only those.
    ///
    /// QAURR has been honoured since #306 while this IE was ignored outright, so an
    /// SMF naming individual URRs got a bare acceptance and no reports. A second URR
    /// is installed so the filter has something to exclude -- with one URR in the
    /// session, "report the named one" and "report all" are indistinguishable and the
    /// test would pass against the QAURR path alone.
    #[tokio::test]
    async fn a_query_urr_ie_reports_only_the_named_urrs() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;

        // URR 2 alongside the fixture's URR 1.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(
            pfcp_ie::CREATE_URR,
            &urr_body(2, Some(1_000_000), None, None),
        );
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        // Distinct volumes, so a report cannot be attributed to the wrong URR.
        {
            let session = dp.sessions.find_by_seid(upf_seid).unwrap();
            let urrs = session.urrs.read().unwrap();
            urrs.get(&1).unwrap().record(111, true);
            urrs.get(&2).unwrap().record(222, true);
        }

        // Query URR 2 only.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::QUERY_URR, &remove_body_u32(pfcp_ie::URR_ID, 2));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            usage_reports_in(&resp),
            vec![(2, 222)],
            "a Query URR naming URR 2 must report URR 2 and NOT URR 1 -- the whole \
             point of the per-URR form over QAURR"
        );

        // #821: the query TOOK URR 2's usage (TS 29.244 §5.2.2.3.1: every usage
        // report resets the measurement), now as in sgwud. The old non-resetting read
        // left the 222 B for the harvest to send again, double-billing it; with the
        // take being atomic (#771) there is no volume the harvest "had not yet
        // reported" left to protect. So a following QAURR carries URR 1's untouched
        // 111 B and NOTHING more for URR 2.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, pfcpsmreq_flags::QAURR);
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        let mut reports = usage_reports_in(&resp);
        reports.sort_unstable();
        assert_eq!(
            reports,
            vec![(1, 111), (2, 0)],
            "URR 2's 222 B were taken by the first query and must not be reported \
             twice; URR 1 was not queried and keeps its 111 B"
        );
    }

    /// NOTE 3 (`29244-k00.txt:22672`) makes QAURR and the Query URR IE **exclusive**.
    ///
    /// **#1816.** A request carrying both is rejected, Mandatory IE incorrect with
    /// the PFCPSMReq-Flags as the offending IE (§7.6.8), and applies NOTHING
    /// (§6.3.3): its Create FAR is not stored, its Remove URR neither removes nor
    /// reports URR 1, and no counter is reset, so a well-formed retry still
    /// collects the usage. Before, it was answered Request accepted with no Usage
    /// Report, and its other rule changes were applied.
    #[tokio::test]
    async fn qaurr_beside_a_query_urr_is_rejected_and_applies_nothing_1816() {
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        {
            let session = dp.sessions.find_by_seid(upf_seid).unwrap();
            let urrs = session.urrs.read().unwrap();
            urrs.get(&1).unwrap().record(444, true);
        }

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, pfcpsmreq_flags::QAURR);
        b.add_tlv(pfcp_ie::QUERY_URR, &remove_body_u32(pfcp_ie::URR_ID, 1));
        b.add_tlv(pfcp_ie::REMOVE_URR, &remove_body_u32(pfcp_ie::URR_ID, 1));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(7, 0x02));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(
            (response_cause(&resp), offending_ie_1478(&resp)),
            (
                PfcpCause::MandatoryIeIncorrect as u8,
                Some(pfcp_ie::PFCPSMREQ_FLAGS)
            ),
            "QAURR beside a Query URR is rejected, naming the PFCPSMReq-Flags"
        );
        assert_eq!(pfcp_ie::PFCPSMREQ_FLAGS, 49, "TS 29.244 Table 8.1.2-1");
        assert!(
            usage_reports_in(&resp).is_empty(),
            "a rejected response carries no Usage Report"
        );
        {
            let sessions = server.sessions.read().await;
            let rules = &sessions.get(&upf_seid).unwrap().rules;
            assert!(!rules.far_ids.contains(&7), "the Create FAR is not applied");
            assert!(rules.urr_ids.contains(&1), "the Remove URR is not applied");
        }
        assert!(
            rx.try_recv().is_err(),
            "the data plane is told nothing of a rejected modification"
        );

        // NOTHING was reset, so a well-formed retry still collects the usage.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, pfcpsmreq_flags::QAURR);
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 4, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            usage_reports_in(&resp),
            vec![(1, 444)],
            "the refused request must not have consumed URR 1's counters"
        );
    }

    /// A create and a remove of the SAME id in one message must end holding the NEW
    /// rule: removals apply before creates (`held_after`), and getting that order wrong
    /// leaves the session with nothing.
    #[tokio::test]
    async fn a_remove_and_create_of_one_id_ends_with_the_new_rule() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::REMOVE_URR, &remove_body_u32(pfcp_ie::URR_ID, 1));
        b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, Some(4242), None, None));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        let urrs = session.urrs.read().unwrap();
        let urr = urrs
            .get(&1)
            .expect("the re-created rule must be the one that survives");
        assert_eq!(urr.volume_threshold_total(), Some(4242));
        assert_eq!(
            urr.acc_total_bytes.load(Ordering::Relaxed),
            0,
            "it is a NEW rule, so its counters start at zero -- unlike an update"
        );
    }

    /// #306 criterion 6's cost, guarded rather than accepted.
    ///
    /// This PR extends upfd's own `ParsedIe` walk instead of moving onto
    /// `nextgcore_pfcp::message::SessionModificationRequest` (see the spec for why).
    /// The argument against that choice is drift: two decoders for one message.
    ///
    /// So the two are pinned against each other. The message is built by the LIBRARY
    /// encoder and decoded by BOTH, and the rule ids and thresholds must agree. If
    /// the library's wire format moves and upfd's walk does not follow, this fails
    /// here rather than in a deployment -- which is the guarantee moving onto the
    /// library decoder would have given for free.
    #[test]
    fn the_library_decoder_and_upfds_walk_agree_on_one_modification() {
        use bytes::BytesMut;
        use nextgcore_pfcp::message::SessionModificationRequest;
        use nextgcore_pfcp::types::{RemoveQer, RemoveUrr, UpdateUrr, VolumeThreshold};

        let mut req = SessionModificationRequest::new();
        req.remove_urrs.push(RemoveUrr::new(11));
        req.remove_qers.push(RemoveQer::new(22));
        let mut update = UpdateUrr {
            urr_id: 33,
            ..Default::default()
        };
        update.measurement_period = Some(77);
        update.volume_threshold = Some(VolumeThreshold::new_total(8888));
        req.update_urrs.push(update);

        let mut buf = BytesMut::new();
        req.encode(&mut buf);
        let wire = buf.freeze();

        // Round trip through the library, so a change in ITS decoder is visible too.
        let via_library = SessionModificationRequest::decode(&mut wire.clone())
            .expect("the library must decode what it encoded");
        assert_eq!(
            via_library
                .remove_urrs
                .iter()
                .map(|r| r.urr_id)
                .collect::<Vec<_>>(),
            vec![11]
        );

        // And through upfd's walk, which is what the handler actually uses.
        let ies = ParsedIe::parse_all(&wire);
        let removed_urrs: Vec<u32> = ParsedIe::find_all_ies(&ies, pfcp_ie::REMOVE_URR)
            .iter()
            .filter_map(|ie| super::parse_rule_id_u32(&ie.value, pfcp_ie::URR_ID))
            .collect();
        let removed_qers: Vec<u32> = ParsedIe::find_all_ies(&ies, pfcp_ie::REMOVE_QER)
            .iter()
            .filter_map(|ie| super::parse_rule_id_u32(&ie.value, pfcp_ie::QER_ID))
            .collect();
        let mut failure = None;
        let updated_urrs = super::parse_rule_list(
            &ies,
            pfcp_ie::UPDATE_URR,
            RuleIdPresence::Conditional,
            crate::n4_build::parse_create_urr,
            &mut failure,
        );

        assert_eq!(removed_urrs, vec![11], "Remove URR must decode identically");
        assert_eq!(removed_qers, vec![22], "Remove QER must decode identically");
        assert!(
            failure.is_none(),
            "the library's Update URR must parse cleanly"
        );
        assert_eq!(updated_urrs.len(), 1);
        assert_eq!(updated_urrs[0].urr_id, 33);
        assert_eq!(
            updated_urrs[0].measurement_period_secs,
            Some(77),
            "the Measurement Period the library encodes is the one upfd reads"
        );
        assert_eq!(updated_urrs[0].volume_threshold_total, Some(8888));
    }

    // ------------------------------------------------------------------
    // 5GS TSC bridge configuration over N4 (#321)
    // ------------------------------------------------------------------

    /// Build a TSC Management Information IE payload (#321). Uses the library
    /// codec, which is the encoder a real SMF uses, so the test exercises the same
    /// bytes rather than a test-local approximation.
    fn tsc_ie(pmic: Option<(&[u8], u32)>, umic: Option<&[u8]>) -> Vec<u8> {
        let tsc = nextgcore_pfcp::types::TscManagementInformation {
            port_management_container: pmic.map(|(c, _)| c.to_vec()),
            nw_tt_port_number: pmic.map(|(_, p)| p),
            user_plane_node_management_container: umic.map(|c| c.to_vec()),
        };
        let mut buf = bytes::BytesMut::new();
        tsc.encode(&mut buf);
        buf.to_vec()
    }

    /// #284's criterion 4, which is what #321 exists to make satisfiable: a Session
    /// Modification carrying a PMIC/UMIC takes `tsn_bridge` from `None` to
    /// populated.
    ///
    /// Asserted from `PfcpServer::sessions` — the store the N4 wire path writes —
    /// and NOT from a log line, and not from a hand-built session either. The
    /// session here was established over the socket by the fixture.
    #[tokio::test]
    async fn test_tsc_management_information_populates_the_tsn_bridge() {
        let (server, smf, addr, _rx, _dp, upf_seid) = established_session().await;

        // The precondition #284's criterion 4 is stated against.
        assert!(
            server
                .sessions
                .read()
                .await
                .get(&upf_seid)
                .expect("session")
                .tsn_bridge
                .is_none(),
            "precondition: an established session has NO TSN bridge until the SMF \
             configures one"
        );

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(
            pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST,
            &tsc_ie(Some((&[0x11, 0x22, 0x33], 7)), None),
        );
        b.add_tlv(
            pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST,
            &tsc_ie(None, Some(&[0xAB, 0xCD])),
        );
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 9, &b.build())).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RequestAccepted as u8,
            "a well-formed TSC modification must be accepted"
        );

        let sessions = server.sessions.read().await;
        let bridge = sessions
            .get(&upf_seid)
            .expect("session")
            .tsn_bridge
            .as_ref()
            .expect("the TSN bridge must exist after a TSC modification");

        assert_eq!(
            bridge
                .port_management_containers
                .get(&7)
                .map(|c| c.as_slice()),
            Some(&[0x11, 0x22, 0x33][..]),
            "the PMIC must be stored against the NW-TT port number it arrived with, \
             byte-exact (it is an opaque TS 24.539 payload)"
        );
        assert_eq!(
            bridge.user_plane_node_management_container.as_deref(),
            Some(&[0xAB, 0xCD][..]),
            "the UMIC is bridge-level, so it is stored once and not per port"
        );
        assert_eq!(
            bridge.port_count(),
            1,
            "the PMIC's port must exist as a bridge port: naming it in a PMIC is how \
             the UPF learns the NW-TT side exists"
        );
        assert_eq!(
            bridge.ports.get(&7).map(|p| p.port_type),
            Some(crate::context::TsnPortType::NetworkSideTt),
            "a port learned from a TSC Management Information IE is network-side: the \
             IE carries an NW-TT Port Number and no DS-TT one"
        );
    }

    /// The response echoes what was applied (IE 200, TS 29.244 §7.5.5.3), so the
    /// SMF can tell an APPLIED modification from a merely accepted one.
    #[tokio::test]
    async fn test_tsc_modification_response_echoes_what_was_applied() {
        let (_server, smf, addr, _rx, _dp, upf_seid) = established_session().await;

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(
            pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST,
            &tsc_ie(Some((&[0x55], 3)), None),
        );
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 10, &b.build())).await;

        let (_h, payload) = ParsedPfcpHeader::parse(&resp).unwrap();
        let ies = ParsedIe::parse_all(payload);
        let echoed = ParsedIe::find_all_ies(
            &ies,
            pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_RESPONSE,
        );
        assert_eq!(
            echoed.len(),
            1,
            "the response must carry the applied TSC configuration under IE 200"
        );
        let mut data = bytes::Bytes::copy_from_slice(&echoed[0].value);
        let decoded = nextgcore_pfcp::types::TscManagementInformation::decode(&mut data).unwrap();
        assert_eq!(decoded.nw_tt_port_number, Some(3));
        assert_eq!(
            decoded.port_management_container.as_deref(),
            Some(&[0x55][..])
        );
    }

    /// A PMIC with no NW-TT Port Number is REJECTED with the conditional-IE cause,
    /// not accepted and dropped.
    ///
    /// This is the shape §7.5.4.18's conditional exists to forbid: port
    /// configuration with no port to attribute it to. Accepting it would report
    /// success for something the UPF cannot apply — the defect class #306 fixed for
    /// the rule IEs.
    #[tokio::test]
    async fn test_tsc_pmic_without_port_number_is_rejected() {
        let (server, smf, addr, _rx, _dp, upf_seid) = established_session().await;

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(
            pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST,
            // PMIC present, NW-TT Port Number absent.
            &tsc_ie_pmic_only(&[0x99]),
        );
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 11, &b.build())).await;

        assert_eq!(
            response_cause(&resp),
            PfcpCause::ConditionalIeMissing as u8,
            "a PMIC with no NW-TT Port Number must be refused, not silently dropped"
        );
        assert!(
            server
                .sessions
                .read()
                .await
                .get(&upf_seid)
                .expect("session")
                .tsn_bridge
                .is_none(),
            "a refused modification must apply NOTHING: a bridge created from a \
             rejected message is the divergence the Cause exists to prevent"
        );
    }

    /// A PMIC with no port number, built directly rather than through the codec's
    /// `port()` constructor (which requires one).
    fn tsc_ie_pmic_only(pmic: &[u8]) -> Vec<u8> {
        let tsc = nextgcore_pfcp::types::TscManagementInformation {
            port_management_container: Some(pmic.to_vec()),
            nw_tt_port_number: None,
            user_plane_node_management_container: None,
        };
        let mut buf = bytes::BytesMut::new();
        tsc.encode(&mut buf);
        buf.to_vec()
    }

    /// **#1822 item 1 (#1741, TS 29.244 §6.3.3).** A well-formed TSC Management
    /// Information in a modification REJECTED for another reason (Update FAR 99,
    /// which the session does not hold) is not applied: no bridge is created, an
    /// existing bridge gains no port, and the response echoes no TSC IE. The
    /// malformed-PMIC test above never reaches this gate, because a malformed IE
    /// is not collected at all.
    #[tokio::test]
    async fn a_rejected_modification_applies_no_tsc_management_information_1822() {
        let (server, smf, addr, _rx, _dp, upf_seid) = established_session().await;
        let bridge_ports = |server: &PfcpServer| {
            let sessions = server.sessions.try_read().expect("sessions");
            sessions
                .get(&upf_seid)
                .expect("session")
                .tsn_bridge
                .as_ref()
                .map(|b| {
                    let mut ports: Vec<u32> =
                        b.port_management_containers.keys().copied().collect();
                    ports.sort_unstable();
                    ports
                })
        };
        let rejected = |seq: u32, port: u32| {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(
                pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST,
                &tsc_ie(Some((&[0x77], port)), None),
            );
            b.add_tlv(pfcp_ie::UPDATE_FAR, &far_body(99, 0x02));
            encode_pfcp(52, Some(upf_seid), seq, &b.build())
        };

        let resp = exchange(&smf, addr, &rejected(20, 8)).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RuleCreationModificationFailure as u8
        );
        assert_eq!(
            bridge_ports(&server),
            None,
            "no bridge from a rejected message"
        );
        let (_h, payload) = ParsedPfcpHeader::parse(&resp).unwrap();
        assert!(
            ParsedIe::find_all_ies(
                &ParsedIe::parse_all(payload),
                pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_RESPONSE,
            )
            .is_empty(),
            "a rejected response echoes no TSC configuration"
        );

        // With a bridge in place, a rejected message adds no port to it.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(
            pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST,
            &tsc_ie(Some((&[0x55], 3)), None),
        );
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 21, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(bridge_ports(&server), Some(vec![3]), "control: applied");

        let resp = exchange(&smf, addr, &rejected(22, 9)).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RuleCreationModificationFailure as u8
        );
        assert_eq!(
            bridge_ports(&server),
            Some(vec![3]),
            "the rejected message's port 9 is not applied"
        );
    }

    /// A modification with no TSC IE leaves `tsn_bridge` alone, so no existing
    /// session acquires a bridge as a side effect of this feature.
    #[tokio::test]
    async fn test_non_tsc_modification_leaves_the_bridge_absent() {
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::UPDATE_QER, &qer_body(1, 6));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 12, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        assert!(
            server
                .sessions
                .read()
                .await
                .get(&upf_seid)
                .expect("session")
                .tsn_bridge
                .is_none(),
            "an ordinary modification must not create a TSN bridge"
        );

        let (_h, payload) = ParsedPfcpHeader::parse(&resp).unwrap();
        let ies = ParsedIe::parse_all(payload);
        assert!(
            ParsedIe::find_all_ies(
                &ies,
                pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_RESPONSE,
            )
            .is_empty(),
            "and its response must carry no TSC IE"
        );
    }

    #[tokio::test]
    async fn test_session_modification_unknown_seid_rejected() {
        let (_server, smf, addr, _rx) = spawn_test_server().await;
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(0xDEAD), 5, &[])).await;
        assert_eq!(resp[1], pfcp_type::SESSION_MODIFICATION_RESPONSE);
        assert_eq!(
            response_cause(&resp),
            PfcpCause::SessionContextNotFound as u8
        );
    }

    /// #325 criterion 3: the store the production load reader reads is the store the
    /// production N4 writer writes.
    ///
    /// A test cannot assert the *absence* of some future parallel session store, but
    /// it can assert that property — and its violation was the bug.
    /// `UpfContext::get_load` read `sess_list`, which only `mod tests` ever wrote, so
    /// the gauge was 0 in every deployment while a test that called `sess_add`
    /// directly proved 20% for 2-of-10 and passed.
    ///
    /// So nothing here touches a session store: the count is driven entirely by
    /// Association Setup / Session Establishment / Session Deletion over the socket,
    /// through the real handlers.
    // A `std::sync::Mutex` guard across awaits, deliberately: the lock's whole job is
    // to serialise this test against every sibling that touches the process-global
    // context, and the awaits are exactly the window a sibling could interleave in. A
    // second, `tokio` lock for the async half would recreate the split this lock
    // exists to prevent (#308).
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn the_load_gauge_follows_the_live_n4_session_store() {
        let _guard = crate::context::UPF_GLOBAL_TEST_LOCK.lock().unwrap();

        let (server, smf, addr, _rx) = spawn_test_server().await;
        crate::context::upf_self().set_session_gauge(server.session_count_handle());

        assert_eq!(
            crate::context::upf_self().sess_count(),
            0,
            "no session has been established yet"
        );

        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x325,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr_body(1, 100, 1, 1, 1));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        // #2395: the QER and URR PDR 1 names.
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 5));
        b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, None, Some(60), None));
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 2, &b.build())).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RequestAccepted as u8,
            "the establishment this assertion depends on must succeed"
        );

        let upf_seid = server
            .sessions
            .read()
            .await
            .keys()
            .copied()
            .next()
            .expect("the server must hold the session it just accepted");
        assert_eq!(
            crate::context::upf_self().sess_count(),
            1,
            "an established N4 session must be visible to the load gauge; 0 here is \
             the shipped defect, a UPF advertising load 0 while serving a session"
        );

        // A ceiling makes get_load report a percentage rather than a raw count.
        crate::context::upf_self().init(4);
        assert_eq!(
            crate::context::upf_self().get_load(),
            25,
            "1 of 4 sessions is 25%"
        );

        let resp = exchange(&smf, addr, &encode_pfcp(54, Some(upf_seid), 3, &[])).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RequestAccepted as u8,
            "the deletion this assertion depends on must succeed"
        );
        assert_eq!(
            crate::context::upf_self().sess_count(),
            0,
            "a deleted session must leave the gauge; a gauge that only ever counts up \
             would pass the establishment assertion above and still be wrong"
        );
    }

    /// #380: the sync-readable association gauge tracks the REAL wire path.
    ///
    /// This is what `upf_pfcp_associations` renders, and what the EPC bring-up readiness
    /// gate and the PGW-U container healthcheck poll. If the gauge did not follow
    /// Association Setup, a PGW-U whose Sxb association never came up would pass a gate
    /// asserting on a number that never moves — which is the defect class #380 exists to
    /// close, one step further down than the missing container itself.
    ///
    /// Driven entirely over the socket through the real handlers, never through a setter.
    #[tokio::test]
    async fn the_sync_association_gauge_follows_the_wire_association() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let gauge = server.association_count_handle();

        // Before Association Setup: honestly zero. A gate polling this fails here rather
        // than passing a UPF that cannot legally carry a session (TS 29.244 §6.2.6.2).
        assert_eq!(
            gauge.load(Ordering::Relaxed),
            0,
            "a fresh server must not report an association"
        );

        let assoc = build_association_setup_request_payload(Some(1));
        let resp = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RequestAccepted as u8,
            "the Association Setup this assertion depends on must succeed"
        );
        assert_eq!(
            gauge.load(Ordering::Relaxed),
            1,
            "the gauge must follow a real Association Setup Request"
        );
        // The async authority and its projection must agree.
        assert!(server.is_associated().await);

        // And it must come back DOWN. A gauge that only ever counts up would satisfy the
        // assertion above and still be wrong.
        let release = {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 1)));
            b.build()
        };
        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(pfcp_type::ASSOCIATION_RELEASE_REQUEST, None, 2, &release),
        )
        .await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RequestAccepted as u8,
            "the Association Release this assertion depends on must succeed"
        );
        assert_eq!(
            gauge.load(Ordering::Relaxed),
            0,
            "the gauge must clear when the peer releases the association"
        );
    }

    #[tokio::test]
    async fn test_session_deletion_unknown_seid_rejected() {
        let (_server, smf, addr, _rx) = spawn_test_server().await;
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        let resp = exchange(&smf, addr, &encode_pfcp(54, Some(0xBEEF), 6, &[])).await;
        assert_eq!(resp[1], pfcp_type::SESSION_DELETION_RESPONSE);
        assert_eq!(
            response_cause(&resp),
            PfcpCause::SessionContextNotFound as u8
        );
    }

    #[tokio::test]
    async fn test_heartbeat_roundtrip_and_restart_detection() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        // Associate with RTS=100
        let assoc = build_association_setup_request_payload(Some(100));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        assert!(server.is_associated().await);

        // Heartbeat with the same RTS → plain response, association kept
        let mut hb = crate::n4_build::PfcpMessageBuilder::new();
        hb.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, 100);
        let resp = exchange(&smf, addr, &encode_pfcp(1, None, 2, &hb.build())).await;
        assert_eq!(resp[1], pfcp_type::HEARTBEAT_RESPONSE);
        assert!(crate::n4_build::parse_recovery_time_stamp(
            ParsedPfcpHeader::parse(&resp).unwrap().1
        )
        .is_some());
        assert!(server.is_associated().await);

        // Heartbeat with a NEW RTS → peer restarted: association dropped and
        // a PeerFailure event raised so the data plane clears sessions
        let mut hb2 = crate::n4_build::PfcpMessageBuilder::new();
        hb2.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, 200);
        let _ = exchange(&smf, addr, &encode_pfcp(1, None, 3, &hb2.build())).await;
        assert!(!server.is_associated().await, "stale association must drop");
        let evt = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(evt, PfcpSessionEvent::PeerFailure { .. }));
    }

    /// A rolling SMF restart briefly runs two pods. The old one sends its
    /// Association Release on shutdown, AFTER the new one has associated.
    /// That Release must not touch the new peer's association -- otherwise
    /// every following Session Establishment is rejected with cause 72.
    #[tokio::test]
    async fn test_association_release_from_other_peer_is_ignored() {
        let (server, smf_a, addr, mut rx) = spawn_test_server().await;

        // Peer A associates and owns the association.
        let assoc = build_association_setup_request_payload(Some(100));
        let _ = exchange(&smf_a, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        assert!(server.is_associated().await);

        // Peer B (a different source address) releases ITS association.
        let smf_b = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let mut rel = crate::n4_build::PfcpMessageBuilder::new();
        rel.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        let resp = exchange(&smf_b, addr, &encode_pfcp(9, None, 2, &rel.build())).await;

        // B is answered with "No established PFCP Association" (TS 29.244 §8.2.1
        // cause 72: any message but Association Setup / Heartbeat from a peer with no
        // association) ...
        assert_eq!(resp[1], pfcp_type::ASSOCIATION_RELEASE_RESPONSE);
        assert_eq!(
            response_cause(&resp),
            PfcpCause::NoEstablishedPfcpAssociation as u8
        );
        // ... but A's association and sessions survive.
        assert!(
            server.is_associated().await,
            "a Release from a non-owning peer must not clear the association"
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv())
                .await
                .is_err(),
            "no PeerFailure may be raised for a peer that holds no association"
        );
    }

    /// The same guard for the heartbeat path: another peer's Recovery Time
    /// Stamp says nothing about whether THIS association's peer restarted.
    #[tokio::test]
    async fn test_recovery_timestamp_change_from_other_peer_is_ignored() {
        let (server, smf_a, addr, mut rx) = spawn_test_server().await;

        let assoc = build_association_setup_request_payload(Some(100));
        let _ = exchange(&smf_a, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        assert!(server.is_associated().await);

        // Peer B heartbeats with a DIFFERENT RTS.
        let smf_b = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let mut hb = crate::n4_build::PfcpMessageBuilder::new();
        hb.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, 200);
        let resp = exchange(&smf_b, addr, &encode_pfcp(1, None, 2, &hb.build())).await;
        assert_eq!(resp[1], pfcp_type::HEARTBEAT_RESPONSE);

        assert!(
            server.is_associated().await,
            "another peer's RTS must not declare failure for the associated peer"
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv())
                .await
                .is_err(),
            "no PeerFailure may be raised from a non-owning peer's heartbeat"
        );
    }

    #[tokio::test]
    async fn test_association_release_clears_state() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let assoc = build_association_setup_request_payload(Some(7));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        let mut rel = crate::n4_build::PfcpMessageBuilder::new();
        rel.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        let resp = exchange(&smf, addr, &encode_pfcp(9, None, 2, &rel.build())).await;
        assert_eq!(resp[1], pfcp_type::ASSOCIATION_RELEASE_RESPONSE);
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert!(!server.is_associated().await);
        let evt = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(evt, PfcpSessionEvent::PeerFailure { .. }));
    }

    // ── #718: the association is identified by the CP function's Node ID ──

    /// The Node ID every SMF incarnation in these tests advertises. On k8s smfd's
    /// Node ID comes from `SMF_PFCP_ADDR`, so it is the same across pod restarts
    /// while the pod IP is not.
    const SMF_NODE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 9);

    /// [`SMF_NODE`] as a Node ID IE value (§8.2.38): type 0, IPv4.
    const SMF_NODE_IE: [u8; 5] = [0, 127, 0, 0, 9];

    /// The CP SEID every incarnation hands its first session: smfd without durable
    /// state derives it from the SM context reference, which restarts at 1 in every
    /// process (`1 | 0x1000` before the #718 review, `1 << 48 | 1` since). The value
    /// is arbitrary here; what matters is that each incarnation reuses it.
    const FIRST_CP_SEID: u64 = 0x1001;

    /// An Association Setup Request body: Node ID, Recovery Time Stamp and, when
    /// `retain` is `Some`, a PFCP Session Retention Information IE listing those
    /// CP PFCP entities (empty = keep every session).
    fn association_setup(node: Ipv4Addr, rts: u32, retain: Option<&[Ipv4Addr]>) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(node));
        b.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, rts);
        if let Some(entities) = retain {
            let mut inner = crate::n4_build::PfcpMessageBuilder::new();
            for ip in entities {
                let mut v = vec![0x02]; // V4
                v.extend_from_slice(&ip.octets());
                inner.add_tlv(pfcp_ie::CP_PFCP_ENTITY_IP_ADDRESS, &v);
            }
            b.add_tlv(pfcp_ie::PFCP_SESSION_RETENTION_INFORMATION, &inner.build());
        }
        b.build()
    }

    /// Associate `smf` and return the Association Setup Response.
    async fn associate(
        smf: &UdpSocket,
        upf: SocketAddr,
        node: Ipv4Addr,
        rts: u32,
        retain: Option<&[Ipv4Addr]>,
    ) -> Vec<u8> {
        let resp = exchange(
            smf,
            upf,
            &encode_pfcp(5, None, rts, &association_setup(node, rts, retain)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        resp
    }

    /// #2424: a Session Establishment from the CP PFCP entity `cp` (its F-SEID
    /// address) with CP SEID `cp_seid`: PDR 1 (Access, CHOOSE F-TEID) names the
    /// UE IPv4 address `v4`, PDR 2 (Core) the UE IPv6 prefix `v6`, each when
    /// given, so a refusal's Failed Rule ID tells which address was refused.
    async fn establish_2424(
        smf: &UdpSocket,
        addr: SocketAddr,
        seq: u32,
        f_seid: (u64, Ipv4Addr),
        v4: Option<Ipv4Addr>,
        v6: Option<(&str, u8)>,
    ) -> Vec<u8> {
        establish_resti_2424(smf, addr, seq, f_seid, v4, v6, false).await
    }

    /// [`establish_2424`], with PFCPSEReq-Flags RESTI set when `resti`
    /// (TS 29.244 §8.2.136): the CP function restores a session.
    async fn establish_resti_2424(
        smf: &UdpSocket,
        addr: SocketAddr,
        seq: u32,
        (cp_seid, cp): (u64, Ipv4Addr),
        v4: Option<Ipv4Addr>,
        v6: Option<(&str, u8)>,
        resti: bool,
    ) -> Vec<u8> {
        let node = Ipv4Addr::new(127, 0, 0, 9);
        establish_from_2424(smf, addr, seq, (node, cp_seid, cp), v4, v6, resti).await
    }

    /// [`establish_resti_2424`] with the Node ID `node` of the sending CP function.
    async fn establish_from_2424(
        smf: &UdpSocket,
        addr: SocketAddr,
        seq: u32,
        (node, cp_seid, cp): (Ipv4Addr, u64, Ipv4Addr),
        v4: Option<Ipv4Addr>,
        v6: Option<(&str, u8)>,
        resti: bool,
    ) -> Vec<u8> {
        let pdr = |id: u16, src: u8, ue: Vec<u8>| {
            let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
            pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, src);
            if src == 0 {
                pdi.add_f_teid(&crate::n4_build::FTeid {
                    teid: 0,
                    ipv4: Some(Ipv4Addr::new(127, 0, 0, 4)),
                    ipv6: None,
                    choose: true,
                    choose_id: None,
                });
            }
            if !ue.is_empty() {
                pdi.add_tlv(pfcp_ie::UE_IP_ADDRESS, &ue);
            }
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_pdr_id(id);
            b.add_u32(pfcp_ie::PRECEDENCE, 100);
            b.add_tlv(pfcp_ie::PDI, &pdi.build());
            b.add_u32(pfcp_ie::FAR_ID, u32::from(id));
            b.build()
        };
        let ue4 = v4.map_or_else(Vec::new, |ip| [&[0x02][..], &ip.octets()].concat());
        let ue6 = v6.map_or_else(Vec::new, |(ip, len)| {
            let mut v = vec![0x01 | 0x04 | 0x40]; // V6, destination, IP6PL
            v.extend_from_slice(&ip.parse::<std::net::Ipv6Addr>().unwrap().octets());
            v.push(len);
            v
        });
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(node));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: cp_seid,
            ipv4: Some(cp),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr(1, 0, ue4));
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr(2, 1, ue6));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(2, 0x02));
        if resti {
            b.add_u8(pfcp_ie::PFCPSEREQ_FLAGS, 0x02); // RESTI
        }
        exchange(smf, addr, &encode_pfcp(50, Some(0), seq, &b.build())).await
    }

    /// The UPF SEID of the session the server holds with CP SEID `cp_seid`.
    async fn seid_of_2424(server: &PfcpServer, cp_seid: u64) -> Option<u64> {
        server
            .sessions
            .read()
            .await
            .values()
            .find(|s| s.smf_seid == cp_seid)
            .map(|s| s.upf_seid)
    }

    /// **#2424: a live session's UE address is not taken by an establishment.**
    /// Session A (CP SEID 0xA from 127.0.0.9) holds 10.45.24.1 and
    /// 2001:db8:24:1::/64. An establishment with another CP F-SEID naming the
    /// same IPv4 address, the same /64, a /48 holding it or a /65 inside it is
    /// refused with cause 73 naming the PDR that carries it, and nothing is
    /// created: no session, no data-plane event, A still routes both families.
    /// The other F-SEID is another SEID of the same PFCP entity, or A's SEID
    /// from another PFCP entity of the SMF set (TS 29.244 §5.22). Neither one
    /// is A's re-establishment. Addresses that overlap nothing are accepted, and
    /// so is the unspecified IPv4 address, which names no UE.
    /// Before, each one was accepted and took A's downlink over.
    #[tokio::test]
    async fn a_live_sessions_ue_address_is_not_taken_by_an_establishment_2424() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let _ = associate(&smf, addr, Ipv4Addr::new(127, 0, 0, 9), 1, None).await;
        let entity = Ipv4Addr::new(127, 0, 0, 9);
        let ue4 = Ipv4Addr::new(10, 45, 24, 1);
        let resp = establish_2424(
            &smf,
            addr,
            2,
            (0xA, entity),
            Some(ue4),
            Some(("2001:db8:24:1::1", 64)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let a = seid_of_2424(&server, 0xA).await.unwrap();
        let routes = |dp: &crate::data_plane::DataPlane| {
            (
                dp.sessions.find_by_ue_ip(ue4).map(|s| s.upf_seid),
                dp.sessions
                    .find_by_ue_ipv6("2001:db8:24:1::77".parse().unwrap())
                    .map(|s| s.upf_seid),
            )
        };
        assert_eq!(routes(&dp), (Some(a), Some(a)));

        let other_entity = Ipv4Addr::new(127, 0, 0, 10);
        for (seq, what, f_seid, v4, v6, pdr) in [
            (3, "A's IPv4 address", (0xB, entity), Some(ue4), None, 1u16),
            (
                4,
                "A's /64",
                (0xB, entity),
                None,
                Some(("2001:db8:24:1::99", 64)),
                2,
            ),
            (
                5,
                "a /48 holding A's /64",
                (0xB, entity),
                None,
                Some(("2001:db8:24::", 48)),
                2,
            ),
            (
                6,
                "a /65 inside A's /64",
                (0xB, entity),
                None,
                Some(("2001:db8:24:1:8000::", 65)),
                2,
            ),
            // Abuse: a /1 (the shortest; 0 is read as /64, §8.2.62) would take
            // half of every UE's downlink; a /128 inside A's /64 one UE's.
            (12, "a /1", (0xB, entity), None, Some(("2001:db8::1", 1)), 2),
            (
                13,
                "a /128 inside A's /64",
                (0xB, entity),
                None,
                Some(("2001:db8:24:1::5", 128)),
                2,
            ),
            (
                7,
                "A's CP SEID from another PFCP entity of the SMF set",
                (0xA, other_entity),
                Some(ue4),
                None,
                1,
            ),
        ] {
            let before = server.sessions.read().await.len();
            let teids = server.teids.in_use();
            let resp = establish_2424(&smf, addr, seq, f_seid, v4, v6).await;
            assert_eq!(
                (response_cause(&resp), failed_rule_id(&resp)),
                (
                    PfcpCause::RuleCreationModificationFailure as u8,
                    Some(crate::n4_build::FailedRule::Pdr(pdr).encode_value())
                ),
                "{what}: refused, naming PDR {pdr}"
            );
            assert_eq!(node_id_of(&resp), Some(own_node_id(&server)), "{what}");
            assert_eq!(
                server.sessions.read().await.len(),
                before,
                "{what}: no session"
            );
            assert_eq!(
                server.teids.in_use(),
                teids,
                "{what}: the TEID it chose went back"
            );
            assert!(rx.try_recv().is_err(), "{what}: nothing for the data plane");
            assert_eq!(
                routes(&dp),
                (Some(a), Some(a)),
                "{what}: A keeps its addresses"
            );
        }

        // A restoration (RESTI) is refused the same way, with 73: cause 86 is for
        // an address no longer available at the UPF, "not ... for scenarios
        // where the requested address would be available at the UPF but would
        // have been re-assigned to a different PFCP session" (TS 23.527 §4.3.2
        // NOTE; TS 29.244 Table 7.5.2.1-1 NOTE 4).
        let resp = establish_resti_2424(&smf, addr, 11, (0xB, entity), Some(ue4), None, true).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RuleCreationModificationFailure as u8,
            "RESTI: 73, not 86"
        );
        assert!(rx.try_recv().is_err());
        assert_eq!(routes(&dp), (Some(a), Some(a)));

        // Overlapping nothing: accepted, A unchanged.
        let resp = establish_2424(
            &smf,
            addr,
            8,
            (0xB, entity),
            Some(Ipv4Addr::new(10, 45, 24, 2)),
            Some(("2001:db8:24:2::1", 64)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(routes(&dp), (Some(a), Some(a)));
        // The unspecified IPv4 address names no UE: two sessions may carry it.
        for (seq, cp_seid, v6) in [(9, 0xC, "2001:db8:24:3::1"), (10, 0xD, "2001:db8:24:4::1")] {
            let resp = establish_2424(
                &smf,
                addr,
                seq,
                (cp_seid, entity),
                Some(Ipv4Addr::UNSPECIFIED),
                Some((v6, 64)),
            )
            .await;
            assert_eq!(
                response_cause(&resp),
                PfcpCause::RequestAccepted as u8,
                "0.0.0.0, CP SEID {cp_seid:#x}"
            );
            apply_next(&mut rx, &dp).await;
        }
    }

    /// **#2424: a session re-established with its CP F-SEID replaces the stale
    /// one.** A CP function sends each session "a new PFCP F-SEID" (TS 29.244
    /// §6.3.2.2). An establishment with the F-SEID of session A, here naming A's
    /// UE addresses, is the CP function re-establishing a session it has lost
    /// (TS 23.527 §4.3.2: "re-establishing a PFCP session", RESTI). A is
    /// stale. It is deleted here and in the data plane, its TEID goes back, and
    /// the new session takes both addresses. The data plane drops A before it
    /// installs the new one, so A's removal cannot unroute the new session.
    #[tokio::test]
    async fn a_session_re_established_with_its_cp_f_seid_replaces_the_stale_one_2424() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let _ = associate(&smf, addr, Ipv4Addr::new(127, 0, 0, 9), 1, None).await;
        let entity = Ipv4Addr::new(127, 0, 0, 9);
        let ue4 = Ipv4Addr::new(10, 45, 24, 5);
        let v6 = Some(("2001:db8:24:5::1", 64));
        let resp = establish_2424(&smf, addr, 2, (0xE, entity), Some(ue4), v6).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let old = seid_of_2424(&server, 0xE).await.unwrap();
        let old_teid = server.sessions.read().await[&old].ul_teid;
        let held = server.teids.in_use();

        let resp = establish_2424(&smf, addr, 3, (0xE, entity), Some(ue4), v6).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await; // A's deletion
        apply_next(&mut rx, &dp).await; // the new session
        let sessions = server.sessions.read().await.clone();
        assert!(!sessions.contains_key(&old), "the stale session is gone");
        assert_eq!(sessions.len(), 1);
        let new = *sessions.keys().next().unwrap();
        assert_ne!(new, old);
        assert!(
            dp.sessions.find_by_seid(old).is_none(),
            "and in the data plane"
        );
        assert_eq!(
            dp.sessions.find_by_ue_ip(ue4).map(|s| s.upf_seid),
            Some(new)
        );
        assert_eq!(
            dp.sessions
                .find_by_ue_ipv6("2001:db8:24:5::9".parse().unwrap())
                .map(|s| s.upf_seid),
            Some(new)
        );
        assert_eq!(
            server.teids.in_use(),
            held,
            "A's TEID went back, one for the new"
        );
        if old_teid != sessions[&new].ul_teid {
            assert!(
                dp.sessions.find_by_ul_teid(old_teid).is_none(),
                "A's TEID routes nothing"
            );
        }
    }

    /// **#2424: an establishment with a CP F-SEID a session holds replaces that
    /// session, whatever its addresses.** "An F-SEID shall be released after the
    /// PFCP session is released" (TS 29.244 §5.6.2) and each session gets "a new
    /// PFCP F-SEID" (§6.3.2.2), unique in the SMF set (§5.22.2): the CP function
    /// no longer has session A. A, on 10.45.24.11 and 2001:db8:24:11::/64, is
    /// deleted here and in the data plane, its TEID goes back and its addresses
    /// route nothing; the new session routes its own. The same SEID at another
    /// CP address, or from another CP function (Node ID), is another session and
    /// both are kept. Before, A stayed for good beside a second session on its
    /// F-SEID.
    #[tokio::test]
    async fn a_held_cp_f_seid_replaces_its_session_whatever_its_addresses_2424() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let node = Ipv4Addr::new(127, 0, 0, 9);
        let _ = associate(&smf, addr, node, 1, None).await;
        let v4 = |d: u8| Ipv4Addr::new(10, 45, 24, d);
        let at = |dp: &crate::data_plane::DataPlane, d: u8, v6: &str| {
            (
                dp.sessions.find_by_ue_ip(v4(d)).map(|s| s.upf_seid),
                dp.sessions
                    .find_by_ue_ipv6(v6.parse().unwrap())
                    .map(|s| s.upf_seid),
            )
        };
        let resp = establish_2424(
            &smf,
            addr,
            2,
            (0x51, node),
            Some(v4(11)),
            Some(("2001:db8:24:11::1", 64)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let a = seid_of_2424(&server, 0x51).await.unwrap();
        let held = server.teids.in_use();

        let resp = establish_2424(
            &smf,
            addr,
            3,
            (0x51, node),
            Some(v4(12)),
            Some(("2001:db8:24:12::1", 64)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await; // A's deletion
        apply_next(&mut rx, &dp).await; // the new session
        let sessions = server.sessions.read().await.clone();
        assert!(!sessions.contains_key(&a), "A is gone");
        assert_eq!(sessions.len(), 1, "one session on the F-SEID");
        let new = seid_of_2424(&server, 0x51).await.unwrap();
        assert!(
            dp.sessions.find_by_seid(a).is_none(),
            "and from the data plane"
        );
        assert_eq!(
            at(&dp, 11, "2001:db8:24:11::9"),
            (None, None),
            "A's addresses"
        );
        assert_eq!(at(&dp, 12, "2001:db8:24:12::9"), (Some(new), Some(new)));
        assert_eq!(server.teids.in_use(), held, "A's TEID went back");

        // The same SEID at another CP address, or from another CP function: other
        // sessions, kept beside it.
        for (seq, what, from, d, v6) in [
            (
                4,
                "another CP address",
                (node, 0x51, Ipv4Addr::new(127, 0, 0, 10)),
                13,
                "2001:db8:24:13::1",
            ),
            (
                5,
                "another Node ID",
                (Ipv4Addr::new(127, 0, 0, 11), 0x51, node),
                14,
                "2001:db8:24:14::1",
            ),
        ] {
            let before = server.sessions.read().await.len();
            let resp =
                establish_from_2424(&smf, addr, seq, from, Some(v4(d)), Some((v6, 64)), false)
                    .await;
            assert_eq!(
                response_cause(&resp),
                PfcpCause::RequestAccepted as u8,
                "{what}"
            );
            apply_next(&mut rx, &dp).await;
            assert_eq!(
                server.sessions.read().await.len(),
                before + 1,
                "{what}: both kept"
            );
            assert_eq!(
                at(&dp, 12, "2001:db8:24:12::9"),
                (Some(new), Some(new)),
                "{what}"
            );
        }
        assert!(rx.try_recv().is_err(), "nothing deleted");
    }

    /// **#2424: restoration after a CP function restart.** A restarted SMF sets
    /// the association up again with a new Recovery Time Stamp. Without
    /// session retention its sessions are deleted (TS 23.527 §4.4.2.1, §6.2.6),
    /// so it re-establishes a session with the same UE addresses, a new F-SEID
    /// and RESTI set (TS 23.527 §4.3.2), and that is accepted. An SMF of an SMF
    /// set that restarts asks for its sessions to be retained (§4.4.2.2). A
    /// retained session is live, so an establishment with another F-SEID naming
    /// its address is refused with 73.
    #[tokio::test]
    async fn after_a_cp_restart_the_ue_addresses_are_free_unless_retained_2424() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let node = Ipv4Addr::new(127, 0, 0, 9);
        let _ = associate(&smf, addr, node, 1, None).await;
        let ue4 = Ipv4Addr::new(10, 45, 24, 9);
        let v6 = Some(("2001:db8:24:9::1", 64));
        let resp = establish_2424(&smf, addr, 2, (0x1, node), Some(ue4), v6).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        // Restart, no retention: the sessions go.
        let _ = associate(&smf, addr, node, 2, None).await;
        apply_next(&mut rx, &dp).await; // PeerFailure: the data plane drops them
        assert!(server.sessions.read().await.is_empty());
        let resp = establish_resti_2424(&smf, addr, 3, (0x2, node), Some(ue4), v6, true).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RequestAccepted as u8,
            "the restored session takes its addresses again"
        );
        apply_next(&mut rx, &dp).await;
        let restored = seid_of_2424(&server, 0x2).await.unwrap();
        assert_eq!(
            dp.sessions.find_by_ue_ip(ue4).map(|s| s.upf_seid),
            Some(restored)
        );

        // Restart of an SMF of a set, retention asked for: the session is kept,
        // live, and its addresses are its own.
        let _ = associate(&smf, addr, node, 3, Some(&[])).await;
        assert_eq!(seid_of_2424(&server, 0x2).await, Some(restored), "retained");
        let resp = establish_2424(&smf, addr, 4, (0x3, node), Some(ue4), None).await;
        assert_eq!(
            (response_cause(&resp), failed_rule_id(&resp)),
            (
                PfcpCause::RuleCreationModificationFailure as u8,
                Some(crate::n4_build::FailedRule::Pdr(1).encode_value())
            ),
            "a retained session is live"
        );
        assert_eq!(
            dp.sessions.find_by_ue_ip(ue4).map(|s| s.upf_seid),
            Some(restored)
        );
    }

    /// Whether an Association Setup Response sets PSREI (TS 29.244 §8.2.134).
    fn psrei(resp: &[u8]) -> bool {
        let (_, body) = ParsedPfcpHeader::parse(resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        ParsedIe::find_ie(&ies, pfcp_ie::PFCPASRSP_FLAGS)
            .and_then(|ie| ie.value.first().copied())
            .is_some_and(|f| f & 0x01 != 0)
    }

    /// Establish one session with CP F-SEID `cp_seid` from `smf`; returns its UPF SEID.
    async fn establish(server: &PfcpServer, smf: &UdpSocket, upf: SocketAddr, cp_seid: u64) -> u64 {
        let before: std::collections::HashSet<u64> =
            server.sessions.read().await.keys().copied().collect();
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(SMF_NODE));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: cp_seid,
            ipv4: Some(SMF_NODE),
            ipv6: None,
        });
        // #1834: each session on its own SMF-named TEID.
        b.add_tlv(
            pfcp_ie::CREATE_PDR,
            &pdr_body_on(1, 100, 1, 1, 1, 0x2000 + cp_seid as u32),
        );
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        // #2395: the QER and URR PDR 1 names.
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 5));
        b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, None, Some(60), None));
        let resp = exchange(smf, upf, &encode_pfcp(50, Some(0), 50, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let after = server.sessions.read().await;
        *after
            .keys()
            .find(|k| !before.contains(k))
            .expect("the accepted establishment must be held")
    }

    /// SECURITY: only the associated CP function may modify, delete or establish
    /// sessions, or release the association. A host that is NOT the associated SMF --
    /// here one that guesses a live SEID -- gets "No established PFCP Association"
    /// (cause 72, §5.8.3) and NOTHING is executed; the attempt is counted. Before, a
    /// Session Modification from any source re-pointed a UE's downlink tunnel and a
    /// Deletion tore the session down.
    #[tokio::test]
    async fn session_messages_from_a_host_that_is_not_the_associated_smf_are_refused() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let assoc = build_association_setup_request_payload(Some(100));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let upf_seid = establish(&server, &smf, addr, 0x5ec).await;
        let dl_before = server.sessions.read().await[&upf_seid].dl_teid;
        let before = PFCP_UNAUTHORIZED.load(Ordering::Relaxed);

        let attacker = UdpSocket::bind("127.0.0.66:0").await.unwrap();
        // Modification re-pointing the downlink tunnel.
        let mut far = crate::n4_build::PfcpMessageBuilder::new();
        far.add_u32(pfcp_ie::FAR_ID, 1);
        far.add_u8(pfcp_ie::APPLY_ACTION, 0x02);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::UPDATE_FAR, &far.build());
        let resp = exchange(
            &attacker,
            addr,
            &encode_pfcp(52, Some(upf_seid), 60, &b.build()),
        )
        .await;
        assert_eq!(resp[1], pfcp_type::SESSION_MODIFICATION_RESPONSE);
        assert_eq!(
            response_cause(&resp),
            PfcpCause::NoEstablishedPfcpAssociation as u8
        );
        assert_eq!(server.sessions.read().await[&upf_seid].dl_teid, dl_before);

        // Deletion: the session survives.
        let resp = exchange(&attacker, addr, &encode_pfcp(54, Some(upf_seid), 61, &[])).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::NoEstablishedPfcpAssociation as u8
        );
        assert!(
            server.sessions.read().await.contains_key(&upf_seid),
            "not deleted"
        );

        // Establishment: no session is created for it.
        let n = server.sessions.read().await.len();
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(SMF_NODE));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0xbad,
            ipv4: Some(SMF_NODE),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr_body(1, 100, 1, 1, 1));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        let resp = exchange(&attacker, addr, &encode_pfcp(50, Some(0), 62, &b.build())).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::NoEstablishedPfcpAssociation as u8
        );
        assert_eq!(server.sessions.read().await.len(), n, "no session created");

        assert!(
            server.is_associated().await,
            "the real association is untouched"
        );
        assert!(
            PFCP_UNAUTHORIZED.load(Ordering::Relaxed) >= before + 3,
            "counted"
        );

        // The associated SMF itself is still served.
        let resp = exchange(&smf, addr, &encode_pfcp(54, Some(upf_seid), 63, &[])).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// SECURITY: a response from a host that is not where our request went is dropped:
    /// it can neither acknowledge our Session Report (so it keeps retransmitting) nor
    /// keep a dead peer looking alive with a Heartbeat Response.
    #[tokio::test]
    async fn responses_from_the_wrong_host_are_dropped() {
        let (server, smf, upf_seid, smf_seid) = server_with_session().await;
        server
            .send_downlink_data_report(upf_seid, smf_seid, 2, (2, Some(9)))
            .await
            .unwrap();
        let (hdr, _) = {
            let mut buf = vec![0u8; 2048];
            let (len, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            let (h, _) = ParsedPfcpHeader::parse(&buf[..len]).unwrap();
            (h.sequence_number, ())
        };
        let mut ok = crate::n4_build::PfcpMessageBuilder::new();
        ok.add_u8(pfcp_ie::CAUSE, PfcpCause::RequestAccepted as u8);
        let resp = encode_pfcp(
            pfcp_type::SESSION_REPORT_RESPONSE,
            Some(smf_seid),
            hdr,
            &ok.build(),
        );
        let attacker: SocketAddr = "127.0.0.66:8805".parse().unwrap();
        server.handle_message(&resp, attacker).await.unwrap();
        assert_eq!(
            server.pending_report_count().await,
            1,
            "still waiting for the SMF"
        );

        // The real SMF's answer does clear it.
        server
            .handle_message(&resp, smf.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(server.pending_report_count().await, 0);
    }

    /// Send an Association Setup Request from `sock` and return the response cause.
    async fn setup_cause(sock: &UdpSocket, upf: SocketAddr, node: Ipv4Addr, rts: u32) -> u8 {
        let resp = exchange(
            sock,
            upf,
            &encode_pfcp(5, None, rts, &association_setup(node, rts, None)),
        )
        .await;
        assert_eq!(resp[1], pfcp_type::ASSOCIATION_SETUP_RESPONSE);
        response_cause(&resp)
    }

    /// SECURITY (#968 review, BLOCKER 1): with an allowlist configured, a host that is
    /// not on it cannot associate -- with its own Node ID or with the real SMF's -- and
    /// a refused Setup touches nothing: the association, its sessions and the real
    /// SMF's control of them all survive. Before, one Setup from any host was accepted
    /// (cause 1), replaced the association, deleted every session and left the real
    /// SMF answered with cause 72.
    #[tokio::test]
    async fn with_an_allowlist_a_stranger_cannot_associate_or_take_anything() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        server.set_allowed_peers(PeerAllowlist::parse("127.0.0.1").unwrap());
        let stranger = UdpSocket::bind("127.0.0.66:0").await.unwrap();
        // With no association up, the stranger still cannot be the first to associate.
        assert_eq!(
            setup_cause(&stranger, upf, SMF_NODE, 6).await,
            PfcpCause::RequestRejected as u8
        );
        assert!(!server.is_associated().await);

        associate(&smf, upf, SMF_NODE, 100, None).await;
        let x = establish(&server, &smf, upf, FIRST_CP_SEID).await;
        let before = PFCP_UNAUTHORIZED.load(Ordering::Relaxed);

        for node in [Ipv4Addr::new(127, 0, 0, 66), SMF_NODE] {
            assert_eq!(
                setup_cause(&stranger, upf, node, 7).await,
                PfcpCause::RequestRejected as u8,
                "Node ID {node}: refused with cause 64"
            );
        }
        let smf_addr = smf.local_addr().unwrap();
        assert_eq!(held(&server).await, vec![(x, FIRST_CP_SEID, smf_addr)]);
        assert_eq!(
            server.test_association().peer_addr,
            smf_addr,
            "the association is still the real SMF's"
        );
        assert!(PFCP_UNAUTHORIZED.load(Ordering::Relaxed) >= before + 2);

        // The stranger is still refused session messages; the real SMF is served.
        let resp = exchange(&stranger, upf, &encode_pfcp(54, Some(x), 9, &[])).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::NoEstablishedPfcpAssociation as u8
        );
        let resp = exchange(&smf, upf, &encode_pfcp(54, Some(x), 10, &[])).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// #1112: a CP function named by host name whose address the last resolution
    /// predates -- an SMF pod that just restarted -- is admitted on its FIRST Setup:
    /// the Setup is held while the names are re-resolved, off the receive task, and
    /// judged against the fresh answer.
    ///
    /// REVERT-VERIFIED: without the hold the SMF's first Setup is refused with cause
    /// 64 (the name was never resolved here, as on a pod the periodic refresh has not
    /// caught up with).
    #[tokio::test]
    async fn an_unresolved_cp_name_is_re_resolved_before_its_setup_is_refused() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        // `localhost` -> 127.0.0.1, the stand-in SMF's address. Never resolved:
        // no `spawn_host_refresh`.
        let allowed = PeerAllowlist::parse("localhost").unwrap();
        assert!(!allowed.permits(smf.local_addr().unwrap().ip()));
        server.set_allowed_peers(allowed);
        assert_eq!(
            setup_cause(&smf, upf, SMF_NODE, 6).await,
            PfcpCause::RequestAccepted as u8,
            "admitted on its first Setup"
        );
        assert!(server.is_associated().await);

        // A stranger right after: the resolution the SMF's Setup started is fresh, so
        // it is judged by it, without a lookup of its own, and refused.
        let stranger = UdpSocket::bind("127.0.0.66:0").await.unwrap();
        assert_eq!(
            setup_cause(&stranger, upf, Ipv4Addr::new(127, 0, 0, 66), 7).await,
            PfcpCause::RequestRejected as u8,
            "fail-closed: judged by the fresh resolution, and refused"
        );
        assert_eq!(
            server.test_association().peer_addr,
            smf.local_addr().unwrap()
        );
    }

    /// #1112, fail closed: a stranger whose Setup itself starts the re-resolution is
    /// held for it and refused once the fresh answer does not list it.
    #[tokio::test]
    async fn a_stranger_held_for_a_re_resolution_is_refused_after_it() {
        let (server, _smf, upf, _rx) = spawn_test_server().await;
        server.set_allowed_peers(PeerAllowlist::parse("localhost").unwrap());
        let stranger = UdpSocket::bind("127.0.0.66:0").await.unwrap();
        assert_eq!(
            setup_cause(&stranger, upf, Ipv4Addr::new(127, 0, 0, 66), 7).await,
            PfcpCause::RequestRejected as u8
        );
        assert!(!server.is_associated().await);
        assert!(
            server
                .admission
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .held
                .is_empty(),
            "nothing left held"
        );
    }

    /// A resolver as slow as a DNS outage: longer than the hold's bound
    /// ([`ADMISSION_LOOKUP_MAX`]) and the resolution slot's interval.
    fn slow_resolver(list: &PeerAllowlist) {
        std::thread::sleep(std::time::Duration::from_secs(3));
        list.resolve_hosts();
    }

    /// #1115 review n2: a Setup held for a resolution slower than the hold's bound is
    /// judged without it, and refused once: being judged again, it is not held again.
    ///
    /// REVERT-VERIFIED: without the `rejudging` guard the Setup is held again, and
    /// again, and never answered.
    #[tokio::test]
    async fn a_setup_held_past_a_slow_resolution_is_refused_not_held_again() {
        let (server, _smf, upf, _rx) = spawn_test_server().await;
        server.set_allowed_peers(PeerAllowlist::parse("localhost").unwrap());
        server.set_resolver_for_test(slow_resolver);
        let stranger = UdpSocket::bind("127.0.0.66:0").await.unwrap();
        stranger
            .send_to(
                &encode_pfcp(
                    5,
                    None,
                    7,
                    &association_setup(Ipv4Addr::new(127, 0, 0, 66), 7, None),
                ),
                upf,
            )
            .await
            .unwrap();
        // Answered once the hold's bound passes, before the slow lookup ends.
        let mut buf = vec![0u8; 2048];
        let (len, _) = tokio::time::timeout(
            ADMISSION_LOOKUP_MAX + std::time::Duration::from_millis(900),
            stranger.recv_from(&mut buf),
        )
        .await
        .expect("answered, not held again")
        .unwrap();
        assert_eq!(
            response_cause(&buf[..len]),
            PfcpCause::RequestRejected as u8
        );
    }

    /// #1115 review n2, n3: at most [`ADMISSION_MAX_HELD`] Setups are held, one per
    /// source. A host retransmitting, or re-sending under new sequence numbers, holds
    /// one place and is answered once; past the cap a Setup is refused at once.
    ///
    /// REVERT-VERIFIED: without the cap the 65th is held too; deduplicating by
    /// (source, sequence) lets one host take many places.
    #[tokio::test]
    async fn held_setups_are_capped_and_one_per_source() {
        let (server, _smf, upf, _rx) = spawn_test_server().await;
        server.set_allowed_peers(PeerAllowlist::parse("localhost").unwrap());
        server.set_resolver_for_test(slow_resolver);
        // One host, three Setups (a retransmission and a new sequence number).
        let repeat = UdpSocket::bind("127.0.0.70:0").await.unwrap();
        for seq in [1, 1, 2] {
            repeat
                .send_to(
                    &encode_pfcp(
                        5,
                        None,
                        seq,
                        &association_setup(Ipv4Addr::new(127, 0, 0, 70), seq, None),
                    ),
                    upf,
                )
                .await
                .unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(server.admission.lock().unwrap().held.len(), 1, "one place");
        // 63 more sources fill the queue.
        let mut fillers = Vec::new();
        for host in 2u8..65 {
            let sock = UdpSocket::bind((Ipv4Addr::new(127, 0, 1, host), 0))
                .await
                .unwrap();
            sock.send_to(
                &encode_pfcp(
                    5,
                    None,
                    9,
                    &association_setup(Ipv4Addr::new(127, 0, 1, host), 9, None),
                ),
                upf,
            )
            .await
            .unwrap();
            fillers.push(sock);
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(
            server.admission.lock().unwrap().held.len(),
            ADMISSION_MAX_HELD
        );
        // The next source is past the cap: refused at once, not held.
        let late = UdpSocket::bind("127.0.0.71:0").await.unwrap();
        let started = std::time::Instant::now();
        assert_eq!(
            setup_cause(&late, upf, Ipv4Addr::new(127, 0, 0, 71), 3).await,
            PfcpCause::RequestRejected as u8
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "at once"
        );
        // The repeating host is answered exactly once.
        let mut buf = vec![0u8; 2048];
        let first = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            repeat.recv_from(&mut buf),
        )
        .await
        .expect("answered");
        assert!(first.is_ok());
        let second = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            repeat.recv_from(&mut buf),
        )
        .await;
        assert!(second.is_err(), "once");
    }

    /// SECURITY (#968 re-review, fail closed): with NO allowlist configured, no host
    /// can associate -- not the first one to ask, which used to win and then lock the
    /// real SMF out -- and so nothing else is served either. `0.0.0.0/0` is the
    /// explicit lab opt-out.
    #[tokio::test]
    async fn without_an_allowlist_no_host_can_associate() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        server.set_allowed_peers(PeerAllowlist::default());
        let other = UdpSocket::bind("127.0.0.66:0").await.unwrap();
        for sock in [&smf, &other] {
            assert_eq!(
                setup_cause(sock, upf, SMF_NODE, 7).await,
                PfcpCause::RequestRejected as u8
            );
        }
        assert!(!server.is_associated().await);

        server.set_allowed_peers(PeerAllowlist::parse("0.0.0.0/0").unwrap());
        assert_eq!(
            setup_cause(&other, upf, Ipv4Addr::new(127, 0, 0, 66), 8).await,
            PfcpCause::RequestAccepted as u8,
            "the explicit any-host opt-out"
        );
    }

    /// #968 round 3: a listed host may move a LIVE association only as the same CP
    /// function, the same Node ID (the #718 new-pod-IP case). #2760: a DIFFERENT CP
    /// function gets an association of its own and moves nothing.
    #[tokio::test]
    async fn a_listed_host_moves_a_live_association_only_as_the_same_cp_function() {
        let (server, smf_a, upf, _rx) = spawn_test_server().await;
        server.set_allowed_peers(PeerAllowlist::parse("127.0.0.1, 127.0.0.2, 127.0.0.3").unwrap());
        associate(&smf_a, upf, SMF_NODE, 100, None).await;
        let x = establish(&server, &smf_a, upf, FIRST_CP_SEID).await;
        let peers = || -> Vec<SocketAddr> {
            let all = server.test_associations();
            all.iter().map(|a| a.peer_addr).collect()
        };

        let other_cp = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        associate(&other_cp, upf, Ipv4Addr::new(127, 0, 0, 2), 5, None).await;
        let (a, b) = (smf_a.local_addr().unwrap(), other_cp.local_addr().unwrap());
        assert_eq!(held(&server).await.len(), 1, "{x:#x} survives");
        assert_eq!(peers(), vec![a, b]);

        // The same CP function (same Node ID) at a new listed address moves its own.
        let moved = UdpSocket::bind("127.0.0.3:0").await.unwrap();
        associate(&moved, upf, SMF_NODE, 6, None).await;
        assert_eq!(peers(), vec![moved.local_addr().unwrap(), b]);
    }

    /// #968 review, MAJOR 3: the association is the CP function's, not one UDP
    /// 4-tuple. Session messages from the SMF's host on ANOTHER source port, and from
    /// the address its IPv4 Node ID names, are served.
    #[tokio::test]
    async fn the_associated_smf_is_served_from_another_port_and_its_node_id_address() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        associate(&smf, upf, SMF_NODE, 100, None).await;
        let x = establish(&server, &smf, upf, FIRST_CP_SEID).await;
        let y = establish(&server, &smf, upf, FIRST_CP_SEID + 1).await;

        let other_port = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resp = exchange(&other_port, upf, &encode_pfcp(54, Some(x), 20, &[])).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);

        let node_id_addr = UdpSocket::bind(SocketAddr::from((SMF_NODE, 0)))
            .await
            .unwrap();
        let resp = exchange(&node_id_addr, upf, &encode_pfcp(54, Some(y), 21, &[])).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// An FQDN Node ID (§8.2.38 type 2) decodes from its label encoding, and its
    /// resolved addresses join the association: an SMF named `localhost` that set up
    /// from 127.0.0.2 is served from 127.0.0.1.
    #[tokio::test]
    async fn an_fqdn_node_id_adds_the_addresses_it_resolves_to() {
        assert_eq!(
            node_id_fqdn(b"\x02\x03smf\x04core\x03lab").as_deref(),
            Some("smf.core.lab")
        );
        assert_eq!(node_id_fqdn(b"\x02\x05sm"), None, "truncated label");
        assert_eq!(node_id_fqdn(&[0, 127, 0, 0, 1]), None, "not an FQDN");

        let (server, _smf, upf, _rx) = spawn_test_server().await;
        server.set_allowed_peers(PeerAllowlist::parse("127.0.0.1, 127.0.0.2").unwrap());
        let smf = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::NODE_ID, b"\x02\x09localhost");
        b.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, 1);
        let resp = exchange(&smf, upf, &encode_pfcp(5, None, 1, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let assoc = server.test_association();
        assert!(
            assoc.owns(IpAddr::from([127, 0, 0, 1])),
            "{:?}",
            assoc.addrs
        );
        assert!(assoc.owns(IpAddr::from([127, 0, 0, 2])));
        assert!(!assoc.owns(IpAddr::from([127, 0, 0, 3])));
    }

    /// #968 review, MAJOR 2: a message of an unknown type is ignored (TS 29.244 §7.6),
    /// not answered with type `t + 1` -- for type 255 that addition overflowed and
    /// panicked the receive task in debug builds. The server keeps serving.
    #[tokio::test]
    async fn a_message_of_unknown_type_is_ignored_and_the_server_keeps_serving() {
        let (_server, smf, upf, _rx) = spawn_test_server().await;
        let stranger = UdpSocket::bind("127.0.0.66:0").await.unwrap();
        for t in [255u8, 99, 18] {
            stranger
                .send_to(&encode_pfcp(t, None, 3, &[]), upf)
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(200),
                    stranger.recv_from(&mut buf)
                )
                .await
                .is_err(),
                "type {t} must not be answered"
            );
        }
        let mut hb = crate::n4_build::PfcpMessageBuilder::new();
        hb.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, 1);
        let resp = exchange(&smf, upf, &encode_pfcp(1, None, 4, &hb.build())).await;
        assert_eq!(resp[1], pfcp_type::HEARTBEAT_RESPONSE, "still serving");
    }

    /// #995: the UPF's own Recovery Time Stamp is NTP-era seconds (TS 29.244
    /// §8.2.65), and a received stamp is stored as sent (#1033): a Unix-seconds
    /// stamp (a 0.1.x SMF) is not re-read as NTP.
    #[tokio::test]
    async fn recovery_time_stamps_are_ntp_seconds() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let now = nextgcore_pfcp::recovery_time::now();
        assert!(now.wrapping_sub(server.recovery_time_stamp) < 60);
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 3600;
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, unix as u32);
        assert_eq!(
            crate::n4_build::parse_recovery_time_stamp(&b.build()),
            Some(unix as u32),
            "the parser returns the wire value"
        );
        // ... and the association stores it as sent.
        let assoc = build_association_setup_request_payload(Some(unix as u32));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        assert_eq!(
            server.test_association().recovery_time_stamp,
            unix as u32,
            "as sent, not normalised"
        );
    }

    /// The UPF's sessions as (UPF SEID, CP SEID, address it reports to).
    async fn held(server: &PfcpServer) -> Vec<(u64, u64, SocketAddr)> {
        let mut v: Vec<_> = server
            .sessions
            .read()
            .await
            .values()
            .map(|s| (s.upf_seid, s.smf_seid, s.smf_addr))
            .collect();
        v.sort();
        v
    }

    /// The first Session Report Request that reaches `smf`, as (CP SEID in the
    /// header, PDR ID in its Downlink Data Report).
    async fn first_report(smf: &UdpSocket) -> (u64, u16) {
        let pkt = recv_report(smf).await;
        let (header, body) = ParsedPfcpHeader::parse(&pkt).unwrap();
        assert_eq!(header.msg_type, pfcp_type::SESSION_REPORT_REQUEST);
        let ies = ParsedIe::parse_all(body);
        let dldr = ParsedIe::find_ie(&ies, 83).expect("Downlink Data Report (IE 83)");
        let inner = ParsedIe::parse_all(&dldr.value);
        let pdr = ParsedIe::find_ie(&inner, pfcp_ie::PDR_ID).expect("PDR ID");
        (
            header.seid,
            u16::from_be_bytes([pdr.value[0], pdr.value[1]]),
        )
    }

    /// #718: the cross-UE Session Report. Three SMF incarnations with one Node ID:
    /// the first at address A, the second at a new pod IP B, the third back at A
    /// (pod IPs are recycled). Each one starts from an empty context, so each gives
    /// its first UE the same CP SEID.
    ///
    /// On main, upfd keyed the association by source address, so neither
    /// re-association deleted anything. Incarnation 1's session survived, still
    /// reporting to A, and its Session Reports reached incarnation 3 carrying
    /// incarnation 3's own UE's CP SEID. Incarnation 3 then pages, or charges, the
    /// wrong subscriber. TS 29.244 §6.2.6.2.2: an Association Setup Request from a
    /// Node ID that already has an association overwrites it "regardless of the
    /// Recovery Timestamp" and deletes the existing association's sessions.
    #[tokio::test]
    async fn a_restarted_smf_at_a_new_address_does_not_inherit_its_predecessors_sessions() {
        let (server, smf_a, upf, mut rx) = spawn_test_server().await;
        let smf_b = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        // A new pod IP: accepted because the deployment allowlists its CP range (#968).
        server.set_allowed_peers(PeerAllowlist::parse("127.0.0.0/8").unwrap());
        let (a, b) = (smf_a.local_addr().unwrap(), smf_b.local_addr().unwrap());

        // Incarnation 1 at A: UE X.
        let resp = associate(&smf_a, upf, SMF_NODE, 100, None).await;
        assert!(!psrei(&resp), "nothing to retain on a first association");
        let x = establish(&server, &smf_a, upf, FIRST_CP_SEID).await;

        // Incarnation 2 at B: the restarted pod, empty context, UE Y.
        associate(&smf_b, upf, SMF_NODE, 200, None).await;
        let y = establish(&server, &smf_b, upf, FIRST_CP_SEID).await;

        // Incarnation 3, back at A: UE Z.
        associate(&smf_a, upf, SMF_NODE, 300, None).await;
        let z = establish(&server, &smf_a, upf, FIRST_CP_SEID).await;

        // Every session the UPF still holds reports downlink data: Z's with PDR 7,
        // any survivor with PDR 1. Survivors go first, so the first report A receives
        // is a survivor's whenever one reports to A.
        for (seid, cp_seid, _) in held(&server).await {
            if seid != z {
                server
                    .send_downlink_data_report(seid, cp_seid, 1, (2, None))
                    .await
                    .unwrap();
            }
        }
        server
            .send_downlink_data_report(z, FIRST_CP_SEID, 7, (2, None))
            .await
            .unwrap();
        assert_eq!(
            first_report(&smf_a).await,
            (FIRST_CP_SEID, 7),
            "incarnation 3 must receive only its own UE's report; a PDR 1 report under its UE's \
             CP SEID is incarnation 1's session (UPF SEID {x:#x}) reaching the wrong subscriber"
        );
        // And the UPF holds exactly the sessions the live SMF knows about.
        assert_eq!(
            held(&server).await,
            vec![(z, FIRST_CP_SEID, a)],
            "the sessions of incarnations 1 ({x:#x}) and 2 ({y:#x}, at {b}) must be gone"
        );
        // The data plane was told about each deletion.
        let mut failures = 0;
        while let Ok(evt) = rx.try_recv() {
            if matches!(evt, PfcpSessionEvent::PeerFailure { .. }) {
                failures += 1;
            }
        }
        assert_eq!(failures, 2, "one data-plane flush per replaced association");
    }

    /// #718: a CP function that restored its sessions (durable state) asks for them
    /// to be kept with a PFCP Session Retention Information IE. With no CP PFCP
    /// Entity IP Address in it, every session is kept (TS 29.244 Table 7.4.4.1-2) and
    /// PSREI says so. The kept session now reports to the new address, because the
    /// old pod IP is dead.
    #[tokio::test]
    async fn a_retention_request_from_the_same_node_keeps_the_sessions_and_says_so() {
        let (server, smf_a, upf, _rx) = spawn_test_server().await;
        let smf_b = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        // A new pod IP: accepted because the deployment allowlists its CP range (#968).
        server.set_allowed_peers(PeerAllowlist::parse("127.0.0.0/8").unwrap());
        associate(&smf_a, upf, SMF_NODE, 100, None).await;
        let x = establish(&server, &smf_a, upf, FIRST_CP_SEID).await;

        let resp = associate(&smf_b, upf, SMF_NODE, 200, Some(&[])).await;
        assert!(psrei(&resp), "PSREI: the requested sessions were retained");
        assert_eq!(
            held(&server).await,
            vec![(x, FIRST_CP_SEID, smf_b.local_addr().unwrap())]
        );
        server
            .send_downlink_data_report(x, FIRST_CP_SEID, 1, (2, None))
            .await
            .unwrap();
        assert_eq!(first_report(&smf_b).await, (FIRST_CP_SEID, 1));
    }

    /// #1513: drive the N3 path to `gnb` in the data plane's path table to FAILED.
    fn fail_path(dp: &crate::data_plane::DataPlane, gnb: SocketAddr) {
        let mut pt = dp.path_table.write().unwrap();
        pt.sync_peers(&std::collections::HashSet::from([gnb]));
        pt.miss_threshold = 1;
        pt.tick();
        let (_, failed) = pt.tick();
        assert_eq!(failed, vec![gnb]);
    }

    /// #1513: the failed path to `gnb` answers an Echo Request: it RECOVERED.
    fn recover_path(dp: &crate::data_plane::DataPlane, gnb: SocketAddr) {
        let mut pt = dp.path_table.write().unwrap();
        let seq = pt.tick().0[0].1;
        assert_eq!(
            pt.on_echo_response(gnb, Some(seq)),
            crate::data_plane::EchoResponse::Answered { recovered: true }
        );
    }

    /// #1513: the next datagram `smf` receives, which must be a path Node Report:
    /// (sequence number, failure, the Remote GTP-U Peers it names).
    async fn next_path_report(smf: &UdpSocket) -> (u32, bool, Vec<IpAddr>) {
        let mut buf = vec![0u8; 2048];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("a path Node Report arrives")
                .expect("recv");
        assert_eq!(buf[1], pfcp_type::NODE_REPORT_REQUEST);
        let (hdr, body) = ParsedPfcpHeader::parse(&buf[..len]).unwrap();
        let ies = ParsedIe::parse_all(body);
        let nrt = ParsedIe::find_ie(&ies, crate::n4_build::pfcp_ie::NODE_REPORT_TYPE).unwrap();
        let failure = match nrt.value[0] {
            0x01 => true,
            0x02 => false,
            other => panic!("not a path report: Node Report Type {other:#x}"),
        };
        let ie = if failure {
            crate::n4_build::pfcp_ie::USER_PLANE_PATH_FAILURE_REPORT
        } else {
            crate::n4_build::pfcp_ie::USER_PLANE_PATH_RECOVERY_REPORT
        };
        let report = ParsedIe::find_ie(&ies, ie).expect("the path report IE");
        let peers = ParsedIe::parse_all(&report.value)
            .iter()
            .filter(|p| p.ie_type == crate::n4_build::pfcp_ie::REMOTE_GTP_U_PEER)
            .map(|p| {
                assert_eq!(p.value[0], 0x02, "V4");
                IpAddr::V4(Ipv4Addr::new(
                    p.value[1], p.value[2], p.value[3], p.value[4],
                ))
            })
            .collect();
        (hdr.sequence_number, failure, peers)
    }

    /// #1513: answer the Node Report `seq` with `cause`.
    async fn answer_node_report(smf: &UdpSocket, upf: SocketAddr, seq: u32, cause: u8) {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(SMF_NODE));
        b.add_u8(pfcp_ie::CAUSE, cause);
        smf.send_to(
            &encode_pfcp(pfcp_type::NODE_REPORT_RESPONSE, None, seq, &b.build()),
            upf,
        )
        .await
        .unwrap();
    }

    /// #1513: wait until the server has scheduled a path state re-report, and make it
    /// due now.
    async fn resend_now(server: &PfcpServer) {
        for _ in 0..200 {
            if server.test_path_resend_now() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("no path state re-report was scheduled");
    }

    /// #1513: wait until every path report sent has had its response processed.
    async fn settled(server: &PfcpServer) {
        for _ in 0..200 {
            if server.test_path_in_flight() == 0 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("path reports still in flight");
    }

    /// A model of the SMF's path handling as smfd implements it (#994, #1505): a
    /// report from a UPF it has marked down is refused with cause 72 and changes
    /// nothing; otherwise failed peers are held and recovered ones forgotten.
    #[derive(Default)]
    struct SmfPaths {
        associated: bool,
        failed: std::collections::HashSet<IpAddr>,
        /// Refuse this many more reports with 72 even when associated: smfd marks the
        /// association up only after it handled the Setup Response, so the first
        /// re-report after a re-association can race into a 72.
        refuse: u32,
        /// Refuse every recovery report (a third-party SMF's policy).
        refuse_recoveries: bool,
    }

    impl SmfPaths {
        fn on_report(&mut self, failure: bool, peers: &[IpAddr]) -> u8 {
            if !self.associated || self.refuse > 0 {
                self.refuse = self.refuse.saturating_sub(1);
                return PfcpCause::NoEstablishedPfcpAssociation as u8;
            }
            if !failure && self.refuse_recoveries {
                return PfcpCause::RequestRejected as u8;
            }
            for ip in peers {
                if failure {
                    self.failed.insert(*ip);
                } else {
                    self.failed.remove(ip);
                }
            }
            PfcpCause::RequestAccepted as u8
        }

        /// The SMF's next path report and its answer.
        async fn serve(&mut self, smf: &UdpSocket, upf: SocketAddr) -> (bool, Vec<IpAddr>, u8) {
            let (seq, failure, peers) = next_path_report(smf).await;
            let cause = self.on_report(failure, &peers);
            answer_node_report(smf, upf, seq, cause).await;
            (failure, peers, cause)
        }
    }

    /// #1513, the issue's scenario (TS 29.244 §6.2.9.2: only a "success" response
    /// delivers a Node Report). A path recovery refused with cause 72 by an SMF that
    /// marked this UPF down was dropped as delivered, so the SMF still held the path
    /// failed after re-associating and released the sessions on the healthy gNB when
    /// its hold expired. Now the refusal is not delivery: the recovery is re-reported,
    /// and once the SMF re-associates and keeps the sessions it learns the path is up.
    #[tokio::test]
    async fn a_path_recovery_refused_while_marked_down_reaches_the_smf_after_reassociation() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let gnb: SocketAddr = "10.1.1.1:2152".parse().unwrap();
        let mut smf_paths = SmfPaths {
            associated: true,
            ..Default::default()
        };
        associate(&smf, upf, SMF_NODE, 100, None).await;
        let x = establish(&server, &smf, upf, FIRST_CP_SEID).await;

        // 1. The gNB path fails; the SMF accepts the failure report (and holds it).
        fail_path(&dp, gnb);
        server.send_node_report(true, &[gnb.ip()]).await.unwrap();
        assert_eq!(
            smf_paths.serve(&smf, upf).await,
            (true, vec![gnb.ip()], PfcpCause::RequestAccepted as u8)
        );
        settled(&server).await;
        assert_eq!(
            server.test_told_failed(),
            vec![gnb.ip()],
            "an accepted failure stands"
        );

        // 2. A one-way heartbeat loss marks the UPF down on the SMF.
        smf_paths.associated = false;

        // 3. The path recovers; the SMF refuses the recovery report with cause 72.
        recover_path(&dp, gnb);
        server.send_node_report(false, &[gnb.ip()]).await.unwrap();
        assert_eq!(
            smf_paths.serve(&smf, upf).await,
            (
                false,
                vec![gnb.ip()],
                PfcpCause::NoEstablishedPfcpAssociation as u8
            )
        );
        settled(&server).await;
        // Not delivered: re-reported after T1, refused again while still marked down.
        resend_now(&server).await;
        assert_eq!(
            smf_paths.serve(&smf, upf).await,
            (
                false,
                vec![gnb.ip()],
                PfcpCause::NoEstablishedPfcpAssociation as u8
            )
        );
        assert_eq!(server.test_told_failed(), vec![gnb.ip()]);

        // 4. The SMF re-associates and the UPF retains the sessions; the UPF re-reports
        //    the current path state, and the SMF accepts the recovery.
        smf_paths.associated = true;
        let resp = associate(&smf, upf, SMF_NODE, 100, Some(&[])).await;
        assert!(psrei(&resp), "the sessions are retained");
        assert_eq!(
            smf_paths.serve(&smf, upf).await,
            (false, vec![gnb.ip()], PfcpCause::RequestAccepted as u8)
        );

        // 5. The hold expires: the SMF holds no failed path, so it releases nothing,
        //    and the UPF still holds the session.
        assert!(smf_paths.failed.is_empty(), "{:?}", smf_paths.failed);
        for _ in 0..200 {
            if server.test_told_failed().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(server.test_told_failed().is_empty());
        assert_eq!(
            held(&server).await,
            vec![(x, FIRST_CP_SEID, smf.local_addr().unwrap())]
        );
    }

    /// #1513: "a failure report sent in the same window is lost the same way". A path
    /// failure refused with cause 72 is re-reported once the SMF re-associates and
    /// keeps the sessions, so its hold is armed then.
    #[tokio::test]
    async fn a_path_failure_refused_while_marked_down_reaches_the_smf_after_reassociation() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let gnb: SocketAddr = "10.1.1.2:2152".parse().unwrap();
        let mut smf_paths = SmfPaths::default();
        associate(&smf, upf, SMF_NODE, 100, None).await;
        establish(&server, &smf, upf, FIRST_CP_SEID).await;

        fail_path(&dp, gnb);
        server.send_node_report(true, &[gnb.ip()]).await.unwrap();
        assert_eq!(
            smf_paths.serve(&smf, upf).await.2,
            PfcpCause::NoEstablishedPfcpAssociation as u8
        );

        smf_paths.associated = true;
        assert!(psrei(&associate(&smf, upf, SMF_NODE, 100, Some(&[])).await));
        assert_eq!(
            smf_paths.serve(&smf, upf).await,
            (true, vec![gnb.ip()], PfcpCause::RequestAccepted as u8)
        );
        assert_eq!(
            smf_paths.failed,
            std::collections::HashSet::from([gnb.ip()])
        );
    }

    /// #1513: a refused re-report is retried after T1, at most N1 times in a row; then
    /// the state waits for the next re-association. A path report abandoned after N1
    /// unanswered transmissions is not delivered either, and is re-reported.
    #[tokio::test]
    async fn path_state_re_reports_are_bounded_and_follow_an_abandoned_report() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let gnb: SocketAddr = "10.1.1.3:2152".parse().unwrap();
        associate(&smf, upf, SMF_NODE, 100, None).await;

        // Abandoned after N1: the original and N1 retransmissions go unanswered.
        fail_path(&dp, gnb);
        server.send_node_report(true, &[gnb.ip()]).await.unwrap();
        for _ in 0..=PFCP_N1_MAX_RETRANSMIT {
            let (_, failure, _) = next_path_report(&smf).await;
            assert!(failure);
            server.test_expire_pending_t1().await;
            server.retransmit_pending_reports().await;
        }
        assert_eq!(server.pending_report_count().await, 0, "abandoned");

        // Re-reported; each refusal schedules one more, N1 in all.
        for _ in 0..PFCP_N1_MAX_RETRANSMIT {
            resend_now(&server).await;
            let (seq, failure, peers) = next_path_report(&smf).await;
            assert_eq!((failure, peers), (true, vec![gnb.ip()]));
            answer_node_report(
                &smf,
                upf,
                seq,
                PfcpCause::NoEstablishedPfcpAssociation as u8,
            )
            .await;
            for _ in 0..200 {
                if server.test_path_in_flight() == 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(server.test_path_in_flight(), 0, "the refusal is processed");
        }
        assert!(
            !server.test_path_resend_now(),
            "after N1 refused re-reports, the state waits for a re-association"
        );
    }

    /// #1513: an Association Setup that does not retain the sessions starts afresh:
    /// what the previous CP function was told is forgotten and nothing is re-reported.
    #[tokio::test]
    async fn a_reassociation_without_retention_forgets_the_path_reports() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let gnb: SocketAddr = "10.1.1.4:2152".parse().unwrap();
        associate(&smf, upf, SMF_NODE, 100, None).await;
        fail_path(&dp, gnb);
        server.send_node_report(true, &[gnb.ip()]).await.unwrap();
        let (seq, _, _) = next_path_report(&smf).await;
        answer_node_report(
            &smf,
            upf,
            seq,
            PfcpCause::NoEstablishedPfcpAssociation as u8,
        )
        .await;
        resend_now(&server).await;
        let _ = next_path_report(&smf).await;
        assert_eq!(server.test_told_failed(), vec![gnb.ip()]);

        assert!(!psrei(&associate(&smf, upf, SMF_NODE, 200, None).await));
        assert!(server.test_told_failed().is_empty());
        assert!(!server.test_path_resend_now(), "nothing is re-reported");
    }

    /// A data plane attached to `server`, for the #1513 tests.
    fn attach_dp_1513(server: &PfcpServer) -> Arc<crate::data_plane::DataPlane> {
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        dp
    }

    fn set_path(dp: &crate::data_plane::DataPlane, gnb: SocketAddr, failed: bool) {
        dp.path_table
            .write()
            .unwrap()
            .set_path_state_for_test(gnb, failed);
    }

    /// #1531 review M-1: a transition that happens after a re-report round read the
    /// path table is reported AFTER the round, so the SMF ends with the newer state.
    /// The round reads gNB A as FAILED and is held there; A then recovers and its live
    /// recovery report is sent concurrently. Without the ordering the live recovery
    /// went first and the stale failure after it: the SMF held A failed while it was
    /// up, and its hold would release A's sessions with #39.
    #[tokio::test]
    async fn a_transition_after_a_re_report_read_the_table_is_reported_after_it() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        let dp = attach_dp_1513(&server);
        let a: SocketAddr = "10.1.2.1:2152".parse().unwrap();
        let mut smf_paths = SmfPaths::default();
        associate(&smf, upf, SMF_NODE, 100, None).await;
        establish(&server, &smf, upf, FIRST_CP_SEID).await;

        // A fails while the SMF has the UPF marked down: refused.
        set_path(&dp, a, true);
        server.send_node_report(true, &[a.ip()]).await.unwrap();
        assert_eq!(
            smf_paths.serve(&smf, upf).await.2,
            PfcpCause::NoEstablishedPfcpAssociation as u8
        );
        settled(&server).await;

        // The retained re-association starts a round; hold it after its table read.
        let (reached, proceed) = (
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
        );
        *server.resend_hold.lock().unwrap() = Some((reached.clone(), proceed.clone()));
        smf_paths.associated = true;
        assert!(psrei(&associate(&smf, upf, SMF_NODE, 100, Some(&[])).await));
        tokio::time::timeout(std::time::Duration::from_secs(2), reached.notified())
            .await
            .expect("the round read the path table");
        *server.resend_hold.lock().unwrap() = None;

        // A recovers now, after the read: its live recovery report is sent.
        set_path(&dp, a, false);
        let live = {
            let server = server.clone();
            tokio::spawn(async move { server.send_node_report(false, &[a.ip()]).await })
        };
        // Give the live report every chance to overtake (it must not).
        let mut peek = [0u8; 16];
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            smf.peek_from(&mut peek),
        )
        .await;
        proceed.notify_one();

        // The SMF sees the round's (stale) failure first, then the newer recovery.
        assert_eq!(
            smf_paths.serve(&smf, upf).await,
            (true, vec![a.ip()], PfcpCause::RequestAccepted as u8),
            "the round's report goes first"
        );
        assert_eq!(
            smf_paths.serve(&smf, upf).await,
            (false, vec![a.ip()], PfcpCause::RequestAccepted as u8),
            "the newer transition goes last"
        );
        live.await.unwrap().unwrap();
        settled(&server).await;
        assert!(smf_paths.failed.is_empty(), "the SMF ends with A up");
        assert!(server.test_told_failed().is_empty());
    }

    /// #1531 review M-2: a retained Setup restarts the re-report rounds. The
    /// refusals while the SMF had the UPF marked down used up every round; the first
    /// re-report after the re-association is refused with 72 too (smfd marks the
    /// association up only after the Setup Response), and it is still retried.
    #[tokio::test]
    async fn a_retained_setup_restarts_the_re_report_rounds() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        let dp = attach_dp_1513(&server);
        let a: SocketAddr = "10.1.2.2:2152".parse().unwrap();
        let mut smf_paths = SmfPaths::default();
        associate(&smf, upf, SMF_NODE, 100, None).await;
        establish(&server, &smf, upf, FIRST_CP_SEID).await;

        set_path(&dp, a, true);
        server.send_node_report(true, &[a.ip()]).await.unwrap();
        smf_paths.serve(&smf, upf).await;
        settled(&server).await;
        for _ in 0..PFCP_N1_MAX_RETRANSMIT {
            resend_now(&server).await;
            assert_eq!(
                smf_paths.serve(&smf, upf).await.2,
                PfcpCause::NoEstablishedPfcpAssociation as u8
            );
            settled(&server).await;
        }
        assert!(!server.test_path_resend_now(), "every round is used up");

        smf_paths.associated = true;
        smf_paths.refuse = 1;
        assert!(psrei(&associate(&smf, upf, SMF_NODE, 100, Some(&[])).await));
        assert_eq!(
            smf_paths.serve(&smf, upf).await,
            (
                true,
                vec![a.ip()],
                PfcpCause::NoEstablishedPfcpAssociation as u8
            ),
            "the first re-report races into a 72"
        );
        resend_now(&server).await;
        assert_eq!(
            smf_paths.serve(&smf, upf).await,
            (true, vec![a.ip()], PfcpCause::RequestAccepted as u8),
            "and is retried"
        );
        assert_eq!(smf_paths.failed, std::collections::HashSet::from([a.ip()]));
    }

    /// #1531 review MINOR 2: the rounds are counted, not the refusals. A CP function
    /// that accepts every failure but refuses a recovery gets PFCP_N1_MAX_RETRANSMIT
    /// rounds and no more, although one report of every round is accepted. Before,
    /// each accepted failure reset the count and a round followed every T1 forever.
    #[tokio::test]
    async fn re_report_rounds_stay_bounded_when_one_report_of_each_round_is_accepted() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        let dp = attach_dp_1513(&server);
        let a: SocketAddr = "10.1.2.3:2152".parse().unwrap();
        let b: SocketAddr = "10.1.2.4:2152".parse().unwrap();
        let mut smf_paths = SmfPaths {
            associated: true,
            refuse_recoveries: true,
            ..Default::default()
        };
        associate(&smf, upf, SMF_NODE, 100, None).await;

        set_path(&dp, a, true);
        server.send_node_report(true, &[a.ip()]).await.unwrap();
        smf_paths.serve(&smf, upf).await;
        set_path(&dp, a, false);
        set_path(&dp, b, true);
        server.send_node_report(false, &[a.ip()]).await.unwrap();
        assert_eq!(
            smf_paths.serve(&smf, upf).await.2,
            PfcpCause::RequestRejected as u8
        );
        settled(&server).await;

        for _ in 0..PFCP_N1_MAX_RETRANSMIT {
            resend_now(&server).await;
            assert_eq!(
                smf_paths.serve(&smf, upf).await,
                (true, vec![b.ip()], PfcpCause::RequestAccepted as u8)
            );
            assert_eq!(
                smf_paths.serve(&smf, upf).await,
                (false, vec![a.ip()], PfcpCause::RequestRejected as u8)
            );
            settled(&server).await;
        }
        assert!(
            !server.test_path_resend_now(),
            "no round after PFCP_N1_MAX_RETRANSMIT rounds"
        );
    }

    /// #1531 review MINOR 3: a re-report says "recovered" only of a path known to be
    /// up. A path the SMF may hold failed whose state is unknown (no longer tracked:
    /// its sessions went) is not reported recovered; one that answered is.
    #[tokio::test]
    async fn a_re_report_recovers_only_paths_known_to_be_up() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        let dp = attach_dp_1513(&server);
        let a: SocketAddr = "10.1.2.5:2152".parse().unwrap();
        let b: SocketAddr = "10.1.2.6:2152".parse().unwrap();
        let mut smf_paths = SmfPaths {
            associated: true,
            ..Default::default()
        };
        associate(&smf, upf, SMF_NODE, 100, None).await;
        establish(&server, &smf, upf, FIRST_CP_SEID).await;
        set_path(&dp, a, true);
        set_path(&dp, b, true);
        server
            .send_node_report(true, &[a.ip(), b.ip()])
            .await
            .unwrap();
        smf_paths.serve(&smf, upf).await;
        settled(&server).await;

        // A is no longer tracked (unknown); B answered (up).
        dp.path_table.write().unwrap().remove_peer(&a);
        set_path(&dp, b, false);
        assert!(psrei(&associate(&smf, upf, SMF_NODE, 100, Some(&[])).await));
        assert_eq!(
            smf_paths.serve(&smf, upf).await,
            (false, vec![b.ip()], PfcpCause::RequestAccepted as u8),
            "only B is reported recovered"
        );
        settled(&server).await;
        assert_eq!(
            server.test_told_failed(),
            vec![a.ip()],
            "A may still be failed"
        );
    }

    /// #1531 review MINOR 3: a path report that cannot be sent is not delivered: it
    /// schedules a re-report, and nothing stays in flight.
    #[tokio::test]
    async fn a_path_report_that_cannot_be_sent_schedules_a_re_report() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        associate(&smf, upf, SMF_NODE, 100, None).await;
        // An IPv6 destination from the IPv4 socket: the send fails.
        Arc::get_mut(&mut server.associations.write().await[0])
            .expect("nothing else holds it")
            .peer_addr = "[::1]:8805".parse().unwrap();
        assert!(server
            .send_node_report(true, &["10.1.2.7".parse().unwrap()])
            .await
            .is_err());
        assert_eq!(server.test_path_in_flight(), 0);
        assert!(server.test_path_resend_now(), "a re-report is scheduled");
    }

    /// #1531 review MINOR 3: a heartbeat teardown deletes the sessions, and with them
    /// what the CP function was told: nothing stays to re-report.
    #[tokio::test]
    async fn a_heartbeat_teardown_clears_the_path_reports() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        associate(&smf, upf, SMF_NODE, 100, None).await;
        let ip: IpAddr = "10.1.2.8".parse().unwrap();
        server.send_node_report(true, &[ip]).await.unwrap();
        let (seq, _, _) = next_path_report(&smf).await;
        answer_node_report(
            &smf,
            upf,
            seq,
            PfcpCause::NoEstablishedPfcpAssociation as u8,
        )
        .await;
        resend_now(&server).await;
        assert_eq!(server.test_told_failed(), vec![ip]);

        for _ in 0..HEARTBEAT_MAX_MISSES {
            assert_eq!(server.send_heartbeat_requests().await, 1);
            server.close_heartbeat_round().await;
        }
        assert!(!server.is_associated().await, "torn down");
        assert!(server.test_told_failed().is_empty());
        assert!(!server.test_path_resend_now(), "nothing is re-reported");
        assert_eq!(server.test_path_in_flight(), 0);
    }

    /// The next UPF-initiated Heartbeat Request the test SMF receives: its PFCP
    /// sequence number and its bytes.
    #[cfg(feature = "compute-aware-upf")]
    async fn next_heartbeat_476(smf: &UdpSocket) -> (u32, Vec<u8>) {
        let mut buf = vec![0u8; 2048];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("a Heartbeat Request arrives")
                .expect("recv");
        assert_eq!(buf[1], pfcp_type::HEARTBEAT_REQUEST);
        let (hdr, _) = ParsedPfcpHeader::parse(&buf[..len]).unwrap();
        (hdr.sequence_number, buf[..len].to_vec())
    }

    /// The Load Control Information of a Heartbeat Request: its sequence number
    /// and its metric.
    #[cfg(feature = "compute-aware-upf")]
    fn heartbeat_lci_476(bytes: &[u8]) -> (u32, u8) {
        let (_, body) = ParsedPfcpHeader::parse(bytes).unwrap();
        let ies = ParsedIe::parse_all(body);
        let lci = ParsedIe::find_ie(&ies, pfcp_ie::LOAD_CONTROL_INFORMATION).expect("an LCI");
        let children = ParsedIe::parse_all(&lci.value);
        let seq = ParsedIe::find_ie(&children, pfcp_ie::SEQUENCE_NUMBER).unwrap();
        let metric = ParsedIe::find_ie(&children, pfcp_ie::METRIC).unwrap();
        (
            u32::from_be_bytes(seq.value[..4].try_into().unwrap()),
            metric.value[0],
        )
    }

    /// nextgsim#476, the key off test: with the d443f demo built and its block
    /// off, the Heartbeat Request is the `compute-aware-upf` one, byte for
    /// byte: the LCI reuses the PFCP sequence number and carries `get_load()`.
    /// The same test runs in a `compute-aware-upf`-only build, so both builds
    /// are pinned to one encoding.
    // A `std::sync::Mutex` guard across awaits, as in
    // `the_load_gauge_follows_the_live_n4_session_store` (#308): the locks
    // serialise this test against every sibling that touches the process-global
    // context and the demo state.
    #[cfg(feature = "compute-aware-upf")]
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn with_the_demo_off_the_heartbeat_is_the_compute_aware_one_476() {
        let _ctx = crate::context::UPF_GLOBAL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        #[cfg(feature = "demo-d443f-compute-upf")]
        let _demo = crate::demo_d443f::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (server, smf, upf, _rx) = spawn_test_server().await;
        associate(&smf, upf, SMF_NODE, 100, None).await;
        for _ in 0..2 {
            assert_eq!(server.send_heartbeat_requests().await, 1);
            let (seq, bytes) = next_heartbeat_476(&smf).await;
            let payload = crate::n4_build::build_heartbeat_request_with_load(
                server.recovery_time_stamp,
                seq,
                crate::context::upf_self().get_load(),
            );
            assert_eq!(
                bytes,
                server.build_response(pfcp_type::HEARTBEAT_REQUEST, 0, seq, &payload, false),
                "the compute-aware-upf heartbeat"
            );
            assert_eq!(
                heartbeat_lci_476(&bytes).0,
                seq,
                "the LCI reuses the PFCP seq"
            );
        }
    }

    /// nextgsim#476: with the d443f demo on, the LCI carries its dedicated
    /// sequence number (TS 29.244 §6.2.3.3.2.1), not the heartbeat's PFCP one:
    /// a second heartbeat with the metric unchanged keeps it.
    #[cfg(feature = "demo-d443f-compute-upf")]
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn with_the_demo_on_the_lci_has_its_own_sequence_476() {
        let _ctx = crate::context::UPF_GLOBAL_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _demo = crate::demo_d443f::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _on = crate::demo_d443f::Installed::new(
            crate::demo_d443f::Mode::Sessions,
            10,
            Default::default(),
        );
        let (server, smf, upf, _rx) = spawn_test_server().await;
        associate(&smf, upf, SMF_NODE, 100, None).await;
        assert_eq!(server.send_heartbeat_requests().await, 1);
        let (seq1, first) = next_heartbeat_476(&smf).await;
        assert_eq!(server.send_heartbeat_requests().await, 1);
        let (seq2, second) = next_heartbeat_476(&smf).await;
        assert_ne!(seq1, seq2, "two PFCP requests");
        let (lci1, lci2) = (heartbeat_lci_476(&first), heartbeat_lci_476(&second));
        assert_eq!(lci1, lci2, "the metric is unchanged, so is the LCI seq");
        assert_ne!(lci1.0, seq1, "not the PFCP seq");
        assert_eq!(lci1.1, crate::context::upf_self().get_load());
    }

    /// #1513: the ledger. A late acceptance of an older recovery does not clear a
    /// newer failure of the same peer; an accepted recovery that is the peer's latest
    /// report does. A response that is not to a path report is not one.
    #[test]
    fn the_path_report_ledger_applies_only_the_latest_report_per_peer() {
        let ip: IpAddr = "10.1.1.5".parse().unwrap();
        let mut l = PathReportLedger::default();
        l.sent(1, true, &[ip], false);
        assert!(l.answered(1, true));
        assert!(l.told_failed.contains(&ip), "an accepted failure stands");
        l.sent(2, false, &[ip], false);
        l.sent(3, true, &[ip], false);
        assert!(l.answered(2, true), "the recovery was a path report");
        assert!(l.told_failed.contains(&ip), "the newer failure stands");
        l.sent(4, false, &[ip], false);
        assert!(l.answered(4, true));
        assert!(
            !l.told_failed.contains(&ip),
            "the latest recovery was accepted"
        );
        assert!(!l.answered(99, true), "not a path report");
        assert!(!l.answered(4, true), "answered once");
    }

    /// #718: a retention request naming CP PFCP entities keeps only those
    /// entities' sessions. This session's CP F-SEID is 127.0.0.9, which the
    /// request does not list.
    #[tokio::test]
    async fn a_retention_request_keeps_only_the_listed_cp_entities_sessions() {
        let (server, smf_a, upf, _rx) = spawn_test_server().await;
        associate(&smf_a, upf, SMF_NODE, 100, None).await;
        let x = establish(&server, &smf_a, upf, FIRST_CP_SEID).await;

        let resp = associate(
            &smf_a,
            upf,
            SMF_NODE,
            100,
            Some(&[Ipv4Addr::new(10, 9, 9, 9)]),
        )
        .await;
        assert!(
            psrei(&resp),
            "the request was honoured, for the entities it named"
        );
        assert!(held(&server).await.is_empty(), "{x:#x} was not requested");

        let y = establish(&server, &smf_a, upf, FIRST_CP_SEID).await;
        let resp = associate(&smf_a, upf, SMF_NODE, 100, Some(&[SMF_NODE])).await;
        assert!(psrei(&resp));
        assert_eq!(
            held(&server).await,
            vec![(y, FIRST_CP_SEID, smf_a.local_addr().unwrap())],
            "the listed entity's session is kept"
        );
    }

    /// #718 / #968 round 3: retention is defined for the SAME Node ID only. A DIFFERENT
    /// CP function that asks for it can neither adopt nor delete the sessions of the
    /// first one, which keeps its association (#2760).
    #[tokio::test]
    async fn a_different_cp_function_cannot_retain_the_previous_ones_sessions() {
        let (server, smf_a, upf, _rx) = spawn_test_server().await;
        let smf_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        associate(&smf_a, upf, SMF_NODE, 100, None).await;
        let x = establish(&server, &smf_a, upf, FIRST_CP_SEID).await;

        let resp = associate(&smf_b, upf, OTHER_NODE, 100, Some(&[])).await;
        assert!(
            !psrei(&resp),
            "nothing was retained for a different Node ID"
        );
        assert_eq!(
            held(&server).await,
            vec![(x, FIRST_CP_SEID, smf_a.local_addr().unwrap())],
            "and nothing was deleted or moved"
        );
    }

    // ── #2760: several CP functions ──

    /// The Node ID of a second CP function.
    const OTHER_NODE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 10);

    /// Two CP functions, `a` (SMF_NODE) and `b` (OTHER_NODE), each with one session
    /// under the SAME CP SEID and rule IDs and its own UE address, installed in the
    /// data plane.
    struct TwoCps {
        server: Arc<PfcpServer>,
        upf: SocketAddr,
        dp: Arc<crate::data_plane::DataPlane>,
        rx: mpsc::Receiver<PfcpSessionEvent>,
        a: UdpSocket,
        b: UdpSocket,
        /// The UPF SEIDs of a's and b's session.
        x: u64,
        y: u64,
    }

    /// The Recovery Time Stamp both associate with.
    const RTS_2760: u32 = 100;

    async fn two_cps(b_host: &str) -> TwoCps {
        let (server, a, upf, mut rx) = spawn_test_server().await;
        // The hosts of both, and a's Node ID address.
        let hosts = "127.0.0.1, 127.0.0.2, 127.0.0.9";
        server.set_allowed_peers(PeerAllowlist::parse(hosts).unwrap());
        let b = UdpSocket::bind((b_host, 0)).await.unwrap();
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let mut seids = Vec::new();
        for (i, (sock, node)) in [(&a, SMF_NODE), (&b, OTHER_NODE)].into_iter().enumerate() {
            associate(sock, upf, node, RTS_2760, None).await;
            let before: Vec<u64> = held(&server).await.iter().map(|s| s.0).collect();
            let resp = establish_from_2424(
                sock,
                upf,
                2,
                (node, FIRST_CP_SEID, node),
                Some(Ipv4Addr::new(10, 45, 27, 60 + i as u8)),
                None,
                false,
            )
            .await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            apply_next(&mut rx, &dp).await;
            let new = held(&server).await;
            seids.push(new.iter().find(|s| !before.contains(&s.0)).unwrap().0);
        }
        TwoCps {
            server,
            upf,
            dp,
            rx,
            a,
            b,
            x: seids[0],
            y: seids[1],
        }
    }

    impl TwoCps {
        /// Whether a's and b's sessions are there, in the server and the data plane.
        async fn there(&mut self) -> (bool, bool) {
            while let Ok(evt) = self.rx.try_recv() {
                crate::handle_pfcp_session_event(&self.dp, evt).await;
            }
            let held = held(&self.server).await;
            let mut there = Vec::new();
            for seid in [self.x, self.y] {
                let in_server = held.iter().any(|s| s.0 == seid);
                let in_dp = self.dp.sessions.find_by_seid(seid).is_some();
                assert_eq!(in_server, in_dp, "{seid:#x}: server and data plane agree");
                there.push(in_dp);
            }
            (there[0], there[1])
        }

        /// Make b's association that of another host, whose address is returned, where
        /// this one has no second loopback address: the server is then handed b's
        /// datagrams with that source.
        async fn move_b_to_another_host(&self) -> SocketAddr {
            let b_addr: SocketAddr = "192.0.2.10:8805".parse().unwrap();
            let mut all = self.server.associations.write().await;
            let b = Arc::get_mut(&mut all[1]).expect("nothing else holds it");
            (b.peer_addr, b.addrs) = (b_addr, vec![b_addr.ip()]);
            b_addr
        }

        /// The cause a Session Deletion Request for `seid` from `sock` gets.
        async fn delete(&self, sock: &UdpSocket, seid: u64, seq: u32) -> u8 {
            response_cause(&exchange(sock, self.upf, &encode_pfcp(54, Some(seid), seq, &[])).await)
        }
    }

    /// An Association Release Request body from the Node ID `node`.
    fn release_2760(node: Ipv4Addr) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(node));
        b.build()
    }

    /// #2760 (TS 29.244 §5.8.1, §5.2.1): two CP functions are associated at once, with
    /// the same CP SEID and rule IDs. One releases its association: its session goes,
    /// the other's stays and is still served.
    #[tokio::test]
    async fn a_released_cp_function_takes_only_its_own_sessions_2760() {
        let mut t = two_cps("127.0.0.1").await;
        let gauge = t.server.association_count_handle();
        assert_eq!(gauge.load(Ordering::Relaxed), 2);
        assert_eq!(t.there().await, (true, true));

        let release = encode_pfcp(9, None, 3, &release_2760(OTHER_NODE));
        let resp = exchange(&t.b, t.upf, &release).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(gauge.load(Ordering::Relaxed), 1);
        assert_eq!(t.there().await, (true, false));
        assert_eq!(
            t.server.test_association().peer_addr,
            t.a.local_addr().unwrap()
        );
        assert_eq!(
            t.delete(&t.a, t.x, 4).await,
            PfcpCause::RequestAccepted as u8
        );
    }

    /// #2760 (TS 23.527 §4.2): one CP function restarts, seen in the Recovery Time Stamp
    /// of its Heartbeat Request, then in that of its new Association Setup. Only its
    /// own sessions go, both times.
    #[tokio::test]
    async fn a_restarted_cp_function_takes_only_its_own_sessions_2760() {
        let mut t = two_cps("127.0.0.1").await;
        let mut hb = crate::n4_build::PfcpMessageBuilder::new();
        hb.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, RTS_2760 + 1);
        let hb = hb.build();
        let _ = exchange(&t.b, t.upf, &encode_pfcp(1, None, 3, &hb)).await;
        assert_eq!(t.there().await, (true, false));

        let mut t = two_cps("127.0.0.1").await;
        associate(&t.b, t.upf, OTHER_NODE, RTS_2760 + 1, None).await;
        assert_eq!(t.there().await, (true, false));
        assert_eq!(t.server.test_associations().len(), 2, "b is back");
    }

    /// #2760 (TS 23.007 §19A): one CP function stops answering heartbeats. It is
    /// declared down; the one that answers keeps its association and its session.
    #[tokio::test]
    async fn a_silent_cp_function_takes_only_its_own_sessions_2760() {
        let mut t = two_cps("127.0.0.1").await;
        for round in 1..=HEARTBEAT_MAX_MISSES {
            assert_eq!(t.server.send_heartbeat_requests().await, 2);
            let mut buf = [0u8; 256];
            let (n, _) =
                tokio::time::timeout(std::time::Duration::from_secs(2), t.a.recv_from(&mut buf))
                    .await
                    .expect("a gets a heartbeat of its own")
                    .unwrap();
            let (hdr, _) = ParsedPfcpHeader::parse(&buf[..n]).unwrap();
            assert_eq!(hdr.msg_type, pfcp_type::HEARTBEAT_REQUEST);
            let seq = hdr.sequence_number;
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, RTS_2760);
            t.a.send_to(&encode_pfcp(2, None, seq, &b.build()), t.upf)
                .await
                .unwrap();
            let first = t.server.test_associations()[0].clone();
            for _ in 0..200 {
                if first.heartbeat.lock().unwrap().outstanding.is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            assert_eq!(t.server.close_heartbeat_round().await, round, "b's misses");
        }
        assert_eq!(t.there().await, (true, false));
        assert_eq!(
            t.server.test_association().peer_addr,
            t.a.local_addr().unwrap()
        );
    }

    /// SECURITY (#2760): an associated CP function reaches nothing of another one. Its
    /// Session Modification and Deletion for the other's SEID are answered as for an
    /// unknown SEID (cause 65), and naming the other's Node ID in a Release, an Update
    /// or a Session Establishment gets cause 72. Everything stays as it was.
    ///
    /// The two are on different hosts: CP functions that share one address cannot be
    /// told apart by their session messages.
    #[tokio::test]
    async fn a_cp_function_cannot_touch_the_sessions_of_another_2760() {
        let mut t = two_cps("127.0.0.2").await;
        let not_found = PfcpCause::SessionContextNotFound as u8;
        let no_association = PfcpCause::NoEstablishedPfcpAssociation as u8;
        assert_eq!(t.delete(&t.b, t.x, 10).await, not_found);
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::REMOVE_FAR, &{
            let mut inner = crate::n4_build::PfcpMessageBuilder::new();
            inner.add_u32(pfcp_ie::FAR_ID, 2);
            inner.build()
        });
        let modify = encode_pfcp(52, Some(t.x), 11, &b.build());
        let resp = exchange(&t.b, t.upf, &modify).await;
        assert_eq!(resp[1], pfcp_type::SESSION_MODIFICATION_RESPONSE);
        assert_eq!(response_cause(&resp), not_found);
        for (msg_type, seq) in [(9, 12), (7, 13)] {
            let request = encode_pfcp(msg_type, None, seq, &release_2760(SMF_NODE));
            let resp = exchange(&t.b, t.upf, &request).await;
            assert_eq!(resp[1], msg_type + 1);
            assert_eq!(response_cause(&resp), no_association, "type {msg_type}");
        }
        let resp = establish_from_2424(
            &t.b,
            t.upf,
            14,
            (SMF_NODE, FIRST_CP_SEID, SMF_NODE),
            Some(Ipv4Addr::new(10, 45, 27, 70)),
            None,
            false,
        )
        .await;
        assert_eq!(response_cause(&resp), no_association);

        assert_eq!(t.there().await, (true, true));
        assert_eq!(t.server.test_associations().len(), 2);
        assert_eq!(
            t.delete(&t.a, t.x, 15).await,
            PfcpCause::RequestAccepted as u8
        );
    }

    /// SECURITY (#2760): [`a_cp_function_cannot_touch_the_sessions_of_another_2760`]
    /// where the host has no second loopback address: the server is handed the
    /// datagrams with b's source address, and what counts is what they changed.
    #[tokio::test]
    async fn requests_from_another_cp_functions_host_change_nothing_2760() {
        let mut t = two_cps("127.0.0.1").await;
        let b_addr = t.move_b_to_another_host().await;
        let release = release_2760(SMF_NODE);
        for request in [
            encode_pfcp(54, Some(t.x), 10, &[]),
            encode_pfcp(9, None, 11, &release),
        ] {
            // The answer goes to an address nobody has; whether it can be sent is not
            // the question.
            let _ = t.server.handle_message(&request, b_addr).await;
        }
        assert_eq!(t.there().await, (true, true));
        assert_eq!(t.server.test_associations().len(), 2);
        // Its own it can delete.
        let own = encode_pfcp(54, Some(t.y), 12, &[]);
        let _ = t.server.handle_message(&own, b_addr).await;
        assert_eq!(t.there().await, (true, false));
    }

    /// SECURITY (#2760): the answer to a report counts only from the CP function it was
    /// sent to. Another one's changes nothing: the session, the waiting report and what
    /// a was told about the paths stay, whatever the cause. a may answer from another of
    /// its own addresses.
    #[tokio::test]
    async fn another_cp_function_cannot_answer_a_report_2760() {
        let t = two_cps("127.0.0.1").await;
        let server = &t.server;
        let a_addr = t.a.local_addr().unwrap();
        let a_node_addr = SocketAddr::from((SMF_NODE, 40_000));
        let accepted = PfcpCause::RequestAccepted as u8;
        let not_found = PfcpCause::SessionContextNotFound as u8;

        let gnb: SocketAddr = "10.1.2.9:2152".parse().unwrap();
        fail_path(&t.dp, gnb);
        server.send_node_report(true, &[gnb.ip()]).await.unwrap();
        let (node_seq, ..) = next_path_report(&t.a).await;
        let send = || server.send_downlink_data_report(t.x, FIRST_CP_SEID, 2, (2, Some(9)));
        send().await.unwrap();
        let session_seq = || async {
            let pending = server.pending_reports.lock().await;
            let mut of_x = pending.iter().filter(|(_, p)| p.upf_seid == t.x);
            of_x.next().map(|(seq, _)| *seq)
        };
        let seq = session_seq().await.expect("the report waits");
        // Old enough for a's cause 65 to delete it.
        let settled = std::time::Instant::now() - ESTABLISHMENT_SETTLED;
        let mut sessions = server.sessions.write().await;
        sessions.get_mut(&t.x).unwrap().established_at = settled;
        drop(sessions);
        let b_addr = t.move_b_to_another_host().await;

        let (session, node) = (
            pfcp_type::SESSION_REPORT_RESPONSE,
            pfcp_type::NODE_REPORT_RESPONSE,
        );
        let answer = |kind: u8, seq: u32, cause: u8, from: SocketAddr| async move {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_u8(pfcp_ie::CAUSE, cause);
            let seid = (kind == session).then_some(t.x);
            let message = encode_pfcp(kind, seid, seq, &b.build());
            server.handle_message(&message, from).await.unwrap();
        };
        let node_waits = || async {
            let pending = server.pending_reports.lock().await.contains_key(&node_seq);
            let a = server.test_associations()[0].clone();
            let told = a.path_ledger.lock().unwrap();
            assert_eq!(told.in_flight.contains_key(&node_seq), pending);
            pending
        };
        let has_x = || async { server.sessions.read().await.contains_key(&t.x) };

        let before = PFCP_UNAUTHORIZED.load(Ordering::Relaxed);
        for cause in [not_found, accepted] {
            // Of either type: they share the sequence numbers.
            for kind in [session, node] {
                answer(kind, seq, cause, b_addr).await;
                answer(kind, node_seq, cause, b_addr).await;
            }
            assert!(has_x().await, "cause {cause}");
            assert_eq!(session_seq().await, Some(seq), "cause {cause}");
            assert!(node_waits().await, "cause {cause}");
        }
        assert!(PFCP_UNAUTHORIZED.load(Ordering::Relaxed) >= before + 8);

        answer(node, node_seq, accepted, a_node_addr).await;
        assert!(!node_waits().await, "a's own answer");
        answer(session, seq, accepted, a_node_addr).await;
        assert_eq!(session_seq().await, None, "from its Node ID's address");
        assert!(has_x().await);
        send().await.unwrap();
        let seq = session_seq().await.expect("the next report waits");
        answer(session, seq, not_found, a_addr).await;
        assert!(!has_x().await, "a does not have the session");
    }

    /// #2760: a request for a SEID this UPF does not hold gets cause 65 and is not
    /// counted as unauthorized: it touches nobody's session.
    #[tokio::test]
    async fn an_unknown_seid_is_not_unauthorized_2760() {
        let t = two_cps("127.0.0.1").await;
        // Tests that run beside this one raise the same counter, so one request of
        // many that leaves it alone is enough.
        let mut left_alone = false;
        for seq in 100..200 {
            let before = PFCP_UNAUTHORIZED.load(Ordering::Relaxed);
            let cause = t.delete(&t.a, 0xDEAD, seq).await;
            assert_eq!(cause, PfcpCause::SessionContextNotFound as u8);
            left_alone |= PFCP_UNAUTHORIZED.load(Ordering::Relaxed) == before;
        }
        assert!(left_alone);
    }

    /// #2760, #1513: a path failure is reported to every CP function, and re-reported
    /// only to the one that refused it.
    #[tokio::test]
    async fn a_path_failure_is_reported_to_every_cp_function_2760() {
        let t = two_cps("127.0.0.1").await;
        let gnb: SocketAddr = "10.1.2.9:2152".parse().unwrap();
        fail_path(&t.dp, gnb);
        t.server.send_node_report(true, &[gnb.ip()]).await.unwrap();
        let accepted = PfcpCause::RequestAccepted as u8;
        for (sock, cause) in [(&t.a, accepted), (&t.b, PfcpCause::RequestRejected as u8)] {
            let (seq, failure, peers) = next_path_report(sock).await;
            assert_eq!((failure, peers), (true, vec![gnb.ip()]));
            answer_node_report(sock, t.upf, seq, cause).await;
        }
        settled(&t.server).await;
        resend_now(&t.server).await;
        let (seq, failure, peers) = next_path_report(&t.b).await;
        assert_eq!((failure, peers), (true, vec![gnb.ip()]));
        answer_node_report(&t.b, t.upf, seq, accepted).await;
        let mut buf = [0u8; 64];
        let more = std::time::Duration::from_millis(300);
        assert!(
            tokio::time::timeout(more, t.a.recv_from(&mut buf))
                .await
                .is_err(),
            "a accepted the first one"
        );
    }

    /// #3242: a re-report round names every failed path, in as many Node Reports as it
    /// takes. This is what follows a path report that was refused or could not be sent.
    #[tokio::test]
    async fn a_re_report_of_many_paths_is_several_reports_3242() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        associate(&smf, upf, SMF_NODE, 1, None).await;
        let max = PATHS_PER_NODE_REPORT as u8;
        let gnbs: Vec<IpAddr> = (0..max + 10).map(|n| [10, 1, 2, n].into()).collect();
        for gnb in &gnbs {
            let mut table = dp.path_table.write().unwrap();
            table.set_path_state_for_test((*gnb, 2152).into(), true);
        }
        server.send_node_report(true, &gnbs[..1]).await.unwrap();
        let (seq, ..) = next_path_report(&smf).await;
        answer_node_report(&smf, upf, seq, PfcpCause::RequestRejected as u8).await;
        settled(&server).await;
        resend_now(&server).await;
        let (_, failure, mut named) = next_path_report(&smf).await;
        assert_eq!((failure, named.len()), (true, PATHS_PER_NODE_REPORT));
        named.extend(next_path_report(&smf).await.2);
        assert_eq!(named, gnbs);
    }

    /// **#3242** (TS 23.527 §5.3.2.1, §5.4.1). A path that failed, one that recovered and
    /// a tunnel its peer does not have are reported although the report queue was full
    /// when they were found.
    #[tokio::test]
    async fn path_and_tunnel_states_outlast_a_full_report_queue_3242() {
        use crate::data_plane::UpfReportEvent;
        let t = two_cps("127.0.0.1").await;
        let peer = |last: u8| SocketAddr::from(([10, 1, 2, last], 2152));
        let (tx, rx) = mpsc::channel(1);
        t.dp.set_report_channel(tx);
        let other = || UpfReportEvent::QuotaExhausted {
            upf_seid: 0xDEAD,
            smf_seid: 0,
            urr_id: 1,
        };
        assert!(t.dp.send_report_event(other()));
        assert!(!t.dp.send_report_event(other()), "the queue is full");

        // The path to 9 fails, the one to 8 recovers, and 7 lost the tunnel x sends to.
        t.dp.on_paths_failed(&[peer(9), peer(8)], 3);
        let echo = {
            let mut table = t.dp.path_table.write().unwrap();
            table.set_path_state_for_test(peer(9), true);
            table.set_path_state_for_test(peer(8), true);
            let (to_send, _) = table.tick();
            to_send.iter().find(|(p, _)| *p == peer(8)).unwrap().1
        };
        let answer = crate::data_plane::build_gtpu_echo_response(Some(echo));
        t.dp.handle_uplink_packet(&answer, peer(8), -1).await;
        let session = t.dp.sessions.find_by_seid(t.x).unwrap();
        for far in session.fars.write().unwrap().values_mut() {
            (far.ohc_teid, far.ohc_addr) = (Some(0x3242), Some(peer(7).ip()));
        }
        t.dp.sessions.index_remote_tunnels(&session);
        let lost = crate::data_plane::build_gtpu_error_indication(0x3242, peer(7).ip());
        for _ in 0..3 {
            t.dp.handle_uplink_packet(&lost, peer(7), -1).await;
        }

        let (dp, server) = (t.dp.clone(), t.server.clone());
        let task = tokio::spawn(async move {
            crate::runtime::run_reports(&dp, rx, &server).await;
        });
        let (_, failure, peers) = next_path_report(&t.a).await;
        assert_eq!((failure, peers), (true, vec![peer(9).ip()]));
        let (_, failure, peers) = next_path_report(&t.a).await;
        assert_eq!((failure, peers), (false, vec![peer(8).ip()]));
        let report = recv_report(&t.a).await;
        let (header, body) = ParsedPfcpHeader::parse(&report).unwrap();
        assert_eq!(header.msg_type, pfcp_type::SESSION_REPORT_REQUEST);
        let ies = ParsedIe::parse_all(body);
        assert!(
            ParsedIe::find_ie(&ies, 99).is_some(),
            "Error Indication Report"
        );
        let mut buf = [0u8; 64];
        let more = std::time::Duration::from_millis(300);
        let more = tokio::time::timeout(more, t.a.recv_from(&mut buf)).await;
        assert!(more.is_err(), "one report for the three Error Indications");
        task.abort();
    }

    /// #2760, #1389: what one CP function provisioned for GTP-U path QoS monitoring is
    /// not cleared by another one's Setup or Release, and its reports go to it alone.
    #[tokio::test]
    async fn path_qos_monitoring_is_the_provisioning_cp_functions_2760() {
        let (server, a, upf, _rx) = spawn_test_server().await;
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        server.set_path_qos_monitoring(true);
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let mut setup = association_setup(SMF_NODE, 1, None);
        setup.extend_from_slice(&path_qos_control_ie());
        let resp = exchange(&a, upf, &encode_pfcp(5, None, 1, &setup)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let active = || {
            let mut all = dp.path_qos.lock().unwrap();
            all.of(&SMF_NODE_IE).is_active()
        };
        associate(&b, upf, OTHER_NODE, 1, None).await;
        assert!(active(), "after b's Setup");
        let release = encode_pfcp(9, None, 2, &release_2760(OTHER_NODE));
        let _ = exchange(&b, upf, &release).await;
        assert!(active(), "after b's Release");
        let report = nextgcore_pfcp::qos_monitoring::GtpUPathQosReport::default();
        assert!(
            server
                .send_gtpu_path_qos_report(&[0, 127, 0, 0, 10], std::slice::from_ref(&report))
                .await
                .is_err(),
            "b is gone, and a does not get its report"
        );
    }

    /// #2760: a CP function that comes back at the same address and port under another
    /// Node ID replaces the one that was there; more than [`MAX_ASSOCIATIONS`] are not
    /// accepted, and a refused one changes nothing.
    #[tokio::test]
    async fn an_endpoint_has_one_association_and_their_number_is_bounded_2760() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        associate(&smf, upf, SMF_NODE, 1, None).await;
        establish(&server, &smf, upf, FIRST_CP_SEID).await;
        associate(&smf, upf, OTHER_NODE, 2, None).await;
        assert!(
            held(&server).await.is_empty(),
            "the replaced one's sessions"
        );
        assert_eq!(server.test_association().node_id, [0, 127, 0, 0, 10]);

        let mut socks = Vec::new();
        for i in 1..=MAX_ASSOCIATIONS as u8 {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let cause = setup_cause(&sock, upf, Ipv4Addr::new(192, 0, 2, i), 3).await;
            let wanted = if usize::from(i) < MAX_ASSOCIATIONS {
                PfcpCause::RequestAccepted
            } else {
                PfcpCause::RequestRejected
            };
            assert_eq!(cause, wanted as u8, "number {i} beside the first");
            socks.push(sock);
        }
        assert_eq!(server.test_associations().len(), MAX_ASSOCIATIONS);
        // One that is there may still set up again.
        associate(&smf, upf, OTHER_NODE, 4, None).await;
    }

    #[test]
    fn test_parse_create_bar_roundtrip() {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::BAR_ID, 3);
        b.add_u8(pfcp_ie::SUGGESTED_BUFFERING_PACKETS_COUNT, 16);
        b.add_u8(pfcp_ie::DOWNLINK_DATA_NOTIFICATION_DELAY, 2);
        let bar = parse_create_bar(&b.build()).unwrap();
        assert_eq!(bar.bar_id, 3);
        assert_eq!(bar.suggested_buffering_packets_count, Some(16));
        assert_eq!(bar.ddn_delay, Some(2));

        // BAR without BAR ID must be rejected (mandatory IE)
        let mut b2 = crate::n4_build::PfcpMessageBuilder::new();
        b2.add_u8(pfcp_ie::SUGGESTED_BUFFERING_PACKETS_COUNT, 16);
        assert!(parse_create_bar(&b2.build()).is_err());
    }

    /// #2761 (TS 29.244 Table 7.5.4.3-2): SNDEM in an Update FAR asks for that FAR's
    /// End Marker. At the message level, as smfd sent it before, it stands for every
    /// FAR the message gives an Outer Header Creation.
    #[tokio::test]
    async fn sndem_is_read_in_the_update_far_and_at_the_message_level_2761() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let mut create = downlink_rule(2, 2, Some((0x0A, [127, 0, 0, 1])));
        create.extend(downlink_rule(3, 3, Some((0x0B, [127, 0, 0, 1]))));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 10, &create)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let update_far = |id: u32, ohc: Option<u32>, flags: Option<u8>| {
            let mut ufp = crate::n4_build::PfcpMessageBuilder::new();
            if let Some(teid) = ohc {
                let mut v = vec![0x01, 0x00];
                v.extend_from_slice(&teid.to_be_bytes());
                v.extend_from_slice(&[127, 0, 0, 1]);
                ufp.add_tlv(pfcp_ie::OUTER_HEADER_CREATION, &v);
            }
            if let Some(flags) = flags {
                ufp.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, flags);
            }
            let mut far = crate::n4_build::PfcpMessageBuilder::new();
            far.add_u32(pfcp_ie::FAR_ID, id);
            far.add_tlv(pfcp_ie::UPDATE_FORWARDING_PARAMETERS, &ufp.build());
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(pfcp_ie::UPDATE_FAR, &far.build());
            b.build()
        };
        let mut message_level = crate::n4_build::PfcpMessageBuilder::new();
        message_level.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, pfcpsmreq_flags::SNDEM);
        let cases = [
            (
                [
                    update_far(2, Some(0x1A), Some(pfcpsmreq_flags::SNDEM)),
                    update_far(3, Some(0x1B), Some(0)),
                ]
                .concat(),
                [true, false],
            ),
            (
                [
                    message_level.build(),
                    update_far(2, Some(0x2A), None),
                    update_far(3, None, None),
                ]
                .concat(),
                [true, false],
            ),
        ];
        for (i, (body, expected)) in cases.into_iter().enumerate() {
            let msg = encode_pfcp(52, Some(upf_seid), 11 + i as u32, &body);
            let resp = exchange(&smf, addr, &msg).await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            let Some(PfcpSessionEvent::SessionModified { updated_fars, .. }) = rx.recv().await
            else {
                panic!("no modification");
            };
            let asked: Vec<bool> = updated_fars.iter().map(|f| f.send_end_marker).collect();
            assert_eq!(asked, expected, "case {i}");
        }
    }

    #[test]
    fn test_parse_pfcpsmreq_flags() {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::PFCPSMREQ_FLAGS, pfcpsmreq_flags::SNDEM);
        assert_eq!(
            parse_pfcpsmreq_flags(&b.build()),
            Some(pfcpsmreq_flags::SNDEM)
        );
        assert_eq!(parse_pfcpsmreq_flags(&[]), None);
    }

    #[test]
    fn test_pfcp_header_new() {
        let header = PfcpHeader::new(51, 0x1234, 1);
        assert_eq!(header.version, 1);
        assert_eq!(header.msg_type, 51);
        assert_eq!(header.seid, 0x1234);
        assert_eq!(header.sequence_number, 1);
    }

    #[test]
    fn test_pfcp_header_encode() {
        let header = PfcpHeader::new(51, 0x1234, 1);
        let encoded = header.encode(10);
        assert_eq!(encoded[0], 0x21); // version=1, SEID present
        assert_eq!(encoded[1], 51); // msg_type
                                    // length = 12 + 10 = 22
        assert_eq!(&encoded[2..4], &22u16.to_be_bytes());
    }

    #[test]
    fn test_pfcp_xact_local_create() {
        let xact = PfcpXact::local_create(1, 0x1234);
        assert_eq!(xact.sequence_number, 1);
        assert_eq!(xact.seid, 0x1234);
        assert!(xact.local);
        assert_eq!(xact.state, XactState::Initial);
    }

    #[test]
    fn test_pfcp_xact_remote_create() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8805);
        let xact = PfcpXact::remote_create(1, 0x1234, addr);
        assert!(!xact.local);
        assert_eq!(xact.remote_addr, Some(addr));
    }

    #[test]
    fn test_pfcp_xact_update_tx_and_commit() {
        let mut xact = PfcpXact::local_create(1, 0x1234);
        let header = PfcpHeader::new(56, 0x1234, 1);
        xact.update_tx(&header, vec![1, 2, 3]);
        assert_eq!(xact.state, XactState::Pending);

        let msg = xact.commit().unwrap();
        assert!(!msg.is_empty());
        assert_eq!(xact.state, XactState::Complete);
    }

    #[test]
    fn test_pfcp_path_context_new() {
        let ctx = PfcpPathContext::new();
        assert_eq!(ctx.next_sequence, 1);
        assert!(ctx.transactions.is_empty());
    }

    #[test]
    fn test_pfcp_path_context_next_seq() {
        let mut ctx = PfcpPathContext::new();
        assert_eq!(ctx.next_seq(), 1);
        assert_eq!(ctx.next_seq(), 2);
        assert_eq!(ctx.next_seq(), 3);
    }

    #[test]
    fn test_pfcp_path_context_create_local_xact() {
        let mut ctx = PfcpPathContext::new();
        let seq = ctx.create_local_xact(0x1234);
        assert_eq!(seq, 1);
        assert!(ctx.transactions.contains_key(&1));
    }

    #[test]
    fn test_pfcp_path_context_find_xact() {
        let mut ctx = PfcpPathContext::new();
        let seq = ctx.create_local_xact(0x1234);
        let xact = ctx.find_xact(seq);
        assert!(xact.is_some());
        assert_eq!(xact.unwrap().seid, 0x1234);
    }

    #[test]
    fn test_pfcp_path_context_remove_xact() {
        let mut ctx = PfcpPathContext::new();
        let seq = ctx.create_local_xact(0x1234);
        let xact = ctx.remove_xact(seq);
        assert!(xact.is_some());
        assert!(ctx.transactions.is_empty());
    }

    #[test]
    fn test_pfcp_open() {
        let mut ctx = PfcpPathContext::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8805);
        let result = pfcp_open(&mut ctx, addr);
        assert!(result.is_ok());
        assert_eq!(ctx.local_addr, Some(addr));
        assert!(ctx.recovery_time_stamp > 0);
    }

    #[test]
    fn test_pfcp_close() {
        let mut ctx = PfcpPathContext::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8805);
        pfcp_open(&mut ctx, addr).unwrap();
        ctx.create_local_xact(0x1234);

        pfcp_close(&mut ctx);

        assert!(ctx.local_addr.is_none());
        assert!(ctx.transactions.is_empty());
    }

    #[test]
    fn test_send_session_establishment_response() {
        let mut ctx = PfcpPathContext::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8805);
        pfcp_open(&mut ctx, addr).unwrap();

        let seq = ctx.create_local_xact(0x1234);
        // Set up the xact first
        {
            let xact = ctx.find_xact(seq).unwrap();
            xact.local = false;
        }

        let created_pdrs = vec![CreatedPdr {
            pdr_id: 1,
            local_f_teid: None,
            ue_ip_address: None,
        }];

        // Now get xact again and call the function
        let xact = ctx.transactions.get_mut(&seq).unwrap();
        let node_id = ctx.local_node_id.clone();

        let f_seid = FSeid {
            seid: 0x5678,
            ipv4: match &node_id {
                NodeId::Ipv4(addr) => Some(*addr),
                _ => None,
            },
            ipv6: None,
        };

        let payload = build_session_establishment_response(
            crate::n4_build::pfcp_type::SESSION_ESTABLISHMENT_RESPONSE,
            0x5678,
            &node_id,
            &f_seid,
            &created_pdrs,
        );

        let header = PfcpHeader::new(
            crate::n4_build::pfcp_type::SESSION_ESTABLISHMENT_RESPONSE,
            0x1234,
            xact.sequence_number,
        );

        xact.update_tx(&header, payload);
        let result = xact.commit();

        assert!(result.is_ok());
    }

    #[test]
    fn test_send_session_modification_response() {
        let mut ctx = PfcpPathContext::new();
        let seq = ctx.create_local_xact(0x1234);
        {
            let xact = ctx.find_xact(seq).unwrap();
            xact.local = false;
        }

        let xact = ctx.transactions.get_mut(&seq).unwrap();
        let payload = build_session_modification_response(
            crate::n4_build::pfcp_type::SESSION_MODIFICATION_RESPONSE,
            &[],
        );
        let header = PfcpHeader::new(
            crate::n4_build::pfcp_type::SESSION_MODIFICATION_RESPONSE,
            0x1234,
            xact.sequence_number,
        );
        xact.update_tx(&header, payload);
        let result = xact.commit();

        assert!(result.is_ok());
    }

    #[test]
    fn test_send_session_deletion_response() {
        let mut ctx = PfcpPathContext::new();
        let seq = ctx.create_local_xact(0x1234);
        {
            let xact = ctx.find_xact(seq).unwrap();
            xact.local = false;
        }

        let xact = ctx.transactions.get_mut(&seq).unwrap();
        let payload = build_session_deletion_response(
            crate::n4_build::pfcp_type::SESSION_DELETION_RESPONSE,
            &[],
        );
        let header = PfcpHeader::new(
            crate::n4_build::pfcp_type::SESSION_DELETION_RESPONSE,
            0x1234,
            xact.sequence_number,
        );
        xact.update_tx(&header, payload);
        let result = xact.commit();

        assert!(result.is_ok());
    }

    #[test]
    fn test_send_session_report_request() {
        let mut ctx = PfcpPathContext::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8805);
        pfcp_open(&mut ctx, addr).unwrap();

        let report = UserPlaneReport::default();
        let result = send_session_report_request(&mut ctx, 0x1234, &report);

        assert!(result.is_ok());
        let (seq, msg) = result.unwrap();
        assert_eq!(seq, 1);
        assert!(!msg.is_empty());
    }

    // ------------------------------------------------------------------
    // T1/N1 retransmission of Session Report Requests (TS 29.244 §7.2.2.3)
    // ------------------------------------------------------------------

    /// Build a standalone PfcpServer (no run loop) plus a fake SMF socket, and
    /// register one session pointing at the SMF.
    async fn server_with_session() -> (Arc<PfcpServer>, UdpSocket, u64, u64) {
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::channel(32);
        let server = Arc::new(
            PfcpServer::new("127.0.0.1:0".parse().unwrap(), shutdown, tx)
                .await
                .unwrap(),
        );
        server.set_n3_ipv4(Some(Ipv4Addr::LOCALHOST));
        let smf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let smf_addr = smf.local_addr().unwrap();
        let (upf_seid, smf_seid) = (0x77u64, 0x1077u64);
        server
            .test_insert_session(PfcpSessionInfo {
                smf_seid,
                ..session_info_2760(upf_seid, smf_addr)
            })
            .await;
        (server, smf, upf_seid, smf_seid)
    }

    /// A session `upf_seid` as the server holds it, reporting to `smf_addr`.
    fn session_info_2760(upf_seid: u64, smf_addr: SocketAddr) -> PfcpSessionInfo {
        PfcpSessionInfo {
            upf_seid,
            smf_seid: 0x1077,
            smf_addr,
            cp_f_seid_ipv4: None,
            cp_f_seid_ipv6: None,
            cp_node_id: Vec::new(),
            owner: Vec::new(),
            ue_ipv4: Some(Ipv4Addr::new(10, 45, 0, 7)),
            ue_ipv6: None,
            ul_teid: 0x100,
            dl_teid: 0x200,
            gnb_addr: Some(Ipv4Addr::new(127, 0, 0, 1)),
            rules: SessionRuleIds::default(),
            tsn_bridge: None,
            established_at: std::time::Instant::now(),
        }
    }

    async fn recv_report(smf: &UdpSocket) -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        let (len, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("a Session Report Request must arrive")
                .unwrap();
        buf.truncate(len);
        buf
    }

    /// A Session Report Request (Downlink Data Report) is tracked pending, and
    /// cleared when the SMF returns a Session Report Response with the same seq
    /// — no retransmission then occurs.
    #[tokio::test]
    async fn test_ddn_cleared_on_response_no_retransmit() {
        let (server, smf, upf_seid, smf_seid) = server_with_session().await;

        server
            .send_downlink_data_report(upf_seid, smf_seid, 2, (2, Some(9)))
            .await
            .unwrap();

        // Original transmission received and one request is pending.
        let original = recv_report(&smf).await;
        assert_eq!(original[1], pfcp_type::SESSION_REPORT_REQUEST);
        assert_eq!(server.pending_report_count().await, 1);
        let seq = server.test_only_pending_seq().await;

        // SMF acknowledges with a Session Report Response carrying that seq.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::CAUSE, PfcpCause::RequestAccepted as u8);
        let resp = encode_pfcp(
            pfcp_type::SESSION_REPORT_RESPONSE,
            Some(smf_seid),
            seq,
            &b.build(),
        );
        // Drive the response through the message handler directly (no run loop).
        server
            .handle_message(&resp, smf.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(
            server.pending_report_count().await,
            0,
            "response must clear the pending request"
        );

        // After expiring T1, no retransmission happens (nothing pending).
        server.test_expire_pending_t1().await;
        server.retransmit_pending_reports().await;
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(200),
                smf.recv_from(&mut [0u8; 64])
            )
            .await
            .is_err(),
            "no retransmission after acknowledgement"
        );
    }

    /// #780 review m2: a harvested URR report abandoned after N1 hands its usage back
    /// to the URR, so the next report carries it instead of it vanishing.
    #[tokio::test]
    async fn an_abandoned_urr_report_returns_its_usage_to_the_urr() {
        let (server, smf, upf_seid, smf_seid) = server_with_session().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            std::sync::atomic::AtomicBool::new(false),
        )));
        dp.add_session_from_pfcp(
            upf_seid,
            smf_seid,
            std::net::Ipv4Addr::new(10, 45, 7, 80),
            0x7801,
            0x7802,
            "127.0.0.1:2152".parse().unwrap(),
            Some(5),
            Some(9),
        );
        let urr = Arc::new(crate::data_plane::DataPlaneUrr::new(1));
        urr.set_reporting(Some(1), None, None, None, None);
        dp.sessions
            .find_by_seid(upf_seid)
            .unwrap()
            .urrs
            .write()
            .unwrap()
            .insert(1, Arc::clone(&urr));
        server.set_data_plane(Arc::clone(&dp));

        urr.record(1234, true);
        let reports = dp.collect_urr_reports();
        assert_eq!(reports.len(), 1);
        assert_eq!(urr.usage().total_bytes(), 0, "taken by the harvest");
        server
            .send_urr_report(upf_seid, smf_seid, reports)
            .await
            .unwrap();
        let _ = recv_report(&smf).await;
        for _ in 0..=PFCP_N1_MAX_RETRANSMIT {
            server.test_expire_pending_t1().await;
            server.retransmit_pending_reports().await;
        }
        assert_eq!(server.pending_report_count().await, 0, "abandoned after N1");
        assert_eq!(
            urr.usage().ul_bytes,
            1234,
            "the abandoned report's usage is back on the URR for the next report"
        );
    }

    /// #2763: a refused report gives its usage back, so the next one carries it. After
    /// cause 65 a session the CP function does not have is deleted, but not one that was
    /// established a moment ago: its answer may not have arrived there yet.
    #[tokio::test]
    async fn a_refused_urr_report_is_not_delivered_2763() {
        let (server, smf, upf_seid, smf_seid) = server_with_session().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            std::sync::atomic::AtomicBool::new(false),
        )));
        dp.add_session_from_pfcp(
            upf_seid,
            smf_seid,
            std::net::Ipv4Addr::new(10, 45, 27, 63),
            0x2763,
            0x2764,
            "127.0.0.1:2152".parse().unwrap(),
            Some(5),
            Some(9),
        );
        let urr = Arc::new(crate::data_plane::DataPlaneUrr::new(1));
        urr.set_reporting(Some(1), None, None, None, None);
        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        session.urrs.write().unwrap().insert(1, Arc::clone(&urr));
        server.set_data_plane(Arc::clone(&dp));

        // Report what is due, have it answered with `cause`, and return its volume.
        let report_answered = |cause: PfcpCause| {
            let (server, smf) = (&server, &smf);
            async move {
                let sent = server.send_due_urr_reports(upf_seid, smf_seid).await;
                assert_eq!(sent, Ok(1));
                let _ = recv_report(smf).await;
                let seq = server.test_only_pending_seq().await;
                let bytes = server.pending_reports.lock().await[&seq].content.usage[0].total_bytes;
                let mut b = crate::n4_build::PfcpMessageBuilder::new();
                b.add_u8(pfcp_ie::CAUSE, cause as u8);
                let kind = pfcp_type::SESSION_REPORT_RESPONSE;
                let answer = encode_pfcp(kind, Some(0), seq, &b.build());
                let from = smf.local_addr().unwrap();
                server.handle_message(&answer, from).await.unwrap();
                assert_eq!(server.pending_report_count().await, 0);
                bytes
            }
        };

        urr.record(1000, true);
        let first = report_answered(PfcpCause::PfcpEntityInCongestion).await;
        assert_eq!((first, urr.usage().ul_bytes), (1000, 1000), "refused: kept");
        urr.record(10, true);
        let second = report_answered(PfcpCause::RequestAccepted).await;
        assert_eq!((second, urr.usage().ul_bytes), (1010, 0), "both, once");

        urr.record(20, true);
        report_answered(PfcpCause::SessionContextNotFound).await;
        assert_eq!(server.sessions.read().await.len(), 1, "just established");
        assert_eq!(urr.usage().ul_bytes, 20);

        let settled = std::time::Instant::now() - ESTABLISHMENT_SETTLED;
        let mut sessions = server.sessions.write().await;
        sessions.get_mut(&upf_seid).unwrap().established_at = settled;
        drop(sessions);
        urr.record(30, true);
        let deleted = UNKNOWN_SESSIONS_DELETED.load(Ordering::Relaxed);
        let last = report_answered(PfcpCause::SessionContextNotFound).await;
        assert_eq!(last, 50);
        assert_eq!(
            server.sessions.read().await.len(),
            0,
            "unknown to the CP function"
        );
        assert_eq!(
            UNKNOWN_SESSIONS_DELETED.load(Ordering::Relaxed),
            deleted + 1
        );
    }

    /// **#3241** (TS 29.244 §5.2.4.2). The extended buffering that a CP function asks for in
    /// an Update BAR, of a Session Report Response and of a Session Modification Request.
    #[tokio::test]
    async fn a_bar_extends_the_buffering_3241() {
        use std::time::{Duration, Instant};
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let ies = |list: &[(u16, &[u8])]| {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            for (ie, value) in list {
                b.add_tlv(*ie, value);
            }
            b.build()
        };
        let seq = std::cell::Cell::new(10);
        let modify = |body: Vec<u8>| {
            seq.set(seq.get() + 1);
            let kind = pfcp_type::SESSION_MODIFICATION_REQUEST;
            encode_pfcp(kind, Some(upf_seid), seq.get(), &body)
        };
        let far = |ie: u16, action: u8| {
            let far = ies(&[
                (pfcp_ie::FAR_ID, &2u32.to_be_bytes()),
                (pfcp_ie::APPLY_ACTION, &[action, 0]),
                (pfcp_ie::BAR_ID, &[1]),
            ]);
            ies(&[(ie, &far)])
        };
        let action = |action: u8| far(pfcp_ie::UPDATE_FAR, action);
        let bar = |more: &[(u16, &[u8])]| ies(&[&[(pfcp_ie::BAR_ID, &[1u8][..])], more].concat());
        let create = ies(&[(pfcp_ie::CREATE_BAR, &bar(&[]))]);
        const DURATION: u16 = pfcp_ie::DL_BUFFERING_DURATION;
        const COUNT: u16 = pfcp_ie::DL_BUFFERING_SUGGESTED_PACKET_COUNT;
        let update = |more: &[(u16, &[u8])]| ies(&[(pfcp_ie::UPDATE_BAR, &bar(more))]);
        let remove = |id: u8| {
            let bar = ies(&[(pfcp_ie::BAR_ID, &[id])]);
            ies(&[(pfcp_ie::REMOVE_BAR, &bar)])
        };
        // The time left of the extension, in seconds, and the packet count.
        let extension = || {
            let extension = dp.dl_buffers.extension(upf_seid)?;
            let left = extension.until.map(|until| {
                let left = until.saturating_duration_since(Instant::now());
                left.as_secs_f32().round() as u64
            });
            Some((left, extension.count))
        };
        let push = || {
            let now = Instant::now();
            dp.dl_buffers.push(upf_seid, (2, Some(9)), &[1], 8, now)
        };
        let minutes = Duration::from_secs(5 * 60);

        for (body, expected) in [
            ([create, far(pfcp_ie::CREATE_FAR, 0x0c)].concat(), None),
            // 5 minutes and 300 packets, then the count alone.
            (
                update(&[(DURATION, &[0x25]), (COUNT, &[1, 44])]),
                Some((Some(300), Some(300))),
            ),
            (update(&[(COUNT, &[7])]), Some((Some(300), Some(7)))),
            (update(&[(DURATION, &[0xe0])]), Some((None, Some(7)))),
            (update(&[(DURATION, &[0])]), None),
            // No time runs.
            (update(&[(COUNT, &[7])]), None),
            (update(&[(DURATION, &[0x45])]), Some((Some(3000), None))),
            // Forwarded: it ends, and does not come back.
            (action(0x02), None),
            (action(0x0c), None),
            // Another BAR goes, then this one, while the FAR still names it.
            (update(&[(DURATION, &[0xe0])]), Some((None, None))),
            (remove(2), Some((None, None))),
            (remove(1), None),
            // Removed and created again, in one message.
            (update(&[(DURATION, &[0xe0])]), Some((None, None))),
            ([update(&[(COUNT, &[9])]), remove(1)].concat(), None),
        ] {
            let resp = exchange(&smf, addr, &modify(body.clone())).await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            apply_next(&mut rx, &dp).await;
            assert_eq!(extension(), expected, "{body:02x?}");
        }

        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        let bars = || session.bars.read().unwrap().len();
        assert_eq!(bars(), 1);
        let _ = exchange(&smf, addr, &modify(remove(1))).await;
        apply_next(&mut rx, &dp).await;
        assert_eq!(bars(), 0);

        // The answer to a report.
        push();
        assert!(dp.dl_buffers.claim_report(upf_seid, (2, Some(9)), 2));
        let sent = server.send_downlink_data_report(upf_seid, 0x3241, 2, (2, Some(9)));
        sent.await.unwrap();
        let _ = recv_report(&smf).await;
        let seq = server.test_only_pending_seq().await;
        let accepted = [PfcpCause::RequestAccepted as u8];
        let answer = ies(&[
            (pfcp_ie::CAUSE, &accepted),
            (
                pfcp_ie::UPDATE_BAR_IN_REPORT_RESPONSE,
                &bar(&[(DURATION, &[0x25]), (COUNT, &[3])]),
            ),
        ]);
        let kind = pfcp_type::SESSION_REPORT_RESPONSE;
        let answer = encode_pfcp(kind, Some(upf_seid), seq, &answer);
        let from = smf.local_addr().unwrap();
        server.handle_message(&answer, from).await.unwrap();
        assert_eq!(extension(), Some((Some(300), Some(3))));
        dp.expire_buffered_dl(Instant::now() + minutes / 2);
        assert_eq!(dp.dl_buffers.len(upf_seid), 1, "older than the usual limit");
        dp.expire_buffered_dl(Instant::now() + minutes);
        assert_eq!(dp.dl_buffers.len(upf_seid), 0);
        let reason = crate::data_plane::DropReason::BufferExpired;
        assert_eq!(dp.stats.drops(reason), 1);
        assert_eq!(extension(), None);
        push();
        assert!(dp.dl_buffers.claim_report(upf_seid, (2, Some(9)), 2));

        // DROBU ends it, and so does the end of the session.
        for last in [true, false] {
            let resp = exchange(&smf, addr, &modify(update(&[(DURATION, &[0x25])]))).await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            apply_next(&mut rx, &dp).await;
            assert!(extension().is_some());
            if last {
                let drobu = ies(&[(pfcp_ie::PFCPSMREQ_FLAGS, &[1])]);
                let _ = exchange(&smf, addr, &modify(drobu)).await;
                apply_next(&mut rx, &dp).await;
            } else {
                dp.remove_session_from_pfcp(upf_seid);
            }
            assert_eq!(extension(), None);
        }
    }

    /// The units of TS 29.244 Table 8.2.29.1, and the lengths of §8.2.30.
    #[test]
    fn the_buffering_parameters_are_read_3241() {
        use crate::n4_build::{parse_update_bar, BufferingDuration};
        let parse = |ie: u8, value: &[u8]| {
            let bar = [&[0, 88, 0, 1, 1, 0, ie, 0, value.len() as u8][..], value];
            parse_update_bar(&bar.concat())
        };
        for (octet, secs) in [
            (0x01, 2),
            (0x1f, 62),
            (0x23, 180),
            (0x43, 1800),
            (0x63, 10_800),
            (0x83, 108_000),
            (0xa3, 180),
            (0xc3, 180),
        ] {
            let expected = BufferingDuration::For(std::time::Duration::from_secs(secs));
            let bar = parse(47, &[octet]).unwrap();
            assert_eq!(bar.buffering_duration, Some(expected), "{octet:#x}");
        }
        for (value, expected) in [
            (&[0xe0u8][..], BufferingDuration::Infinite),
            (&[0xff], BufferingDuration::Infinite),
            (&[0], BufferingDuration::Stopped),
            (&[], BufferingDuration::Stopped),
        ] {
            let bar = parse(47, value).unwrap();
            assert_eq!(bar.buffering_duration, Some(expected), "{value:x?}");
        }
        assert_eq!(parse(48, &[1, 0]).unwrap().extended_count, Some(256));
        assert_eq!(parse(48, &[9]).unwrap().extended_count, Some(9));
        assert!(parse(48, &[0, 1, 0]).is_err());
    }

    /// **#2749** (TS 29.244 §5.2.3.1). A Downlink Data Report that the CP function
    /// refuses for the moment, or does not answer, is raised again while its packet is
    /// buffered; one it accepted, or whose message it finds faulty, is not.
    #[tokio::test]
    async fn an_undelivered_downlink_report_is_raised_again_2749() {
        let (server, smf, upf_seid, smf_seid) = server_with_session().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            std::sync::atomic::AtomicBool::new(false),
        )));
        server.set_data_plane(Arc::clone(&dp));
        let flow = (2, Some(9));
        dp.dl_buffers
            .push(upf_seid, flow, &[1], 8, std::time::Instant::now());
        assert!(dp.dl_buffers.claim_report(upf_seid, flow, 2));
        let due = || {
            let later = std::time::Instant::now() + std::time::Duration::from_secs(60);
            !dp.dl_buffers.claim_lost_reports(later).is_empty()
        };
        let send = || server.send_downlink_data_report(upf_seid, smf_seid, 2, flow);

        for (cause, again) in [
            (PfcpCause::PfcpEntityInCongestion, true),
            (PfcpCause::SessionContextNotFound, true), // established a moment ago
            (PfcpCause::MandatoryIeIncorrect, false),
            (PfcpCause::RequestAccepted, false),
        ] {
            send().await.unwrap();
            let _ = recv_report(&smf).await;
            let seq = server.test_only_pending_seq().await;
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_u8(pfcp_ie::CAUSE, cause as u8);
            let kind = pfcp_type::SESSION_REPORT_RESPONSE;
            let answer = encode_pfcp(kind, Some(0), seq, &b.build());
            let from = smf.local_addr().unwrap();
            server.handle_message(&answer, from).await.unwrap();
            assert_eq!(due(), again, "{cause:?}");
        }

        send().await.unwrap();
        for _ in 0..=PFCP_N1_MAX_RETRANSMIT {
            assert!(!due(), "still retransmitted");
            server.test_expire_pending_t1().await;
            server.retransmit_pending_reports().await;
        }
        assert!(due(), "not answered");
        let gone = server.send_downlink_data_report(0xDEAD, smf_seid, 2, flow);
        assert!(gone.await.is_err());
    }

    /// With no response, a Session Report Request is retransmitted on each T1
    /// expiry up to N1 times, then abandoned (TS 29.244 §7.2.2.3).
    #[tokio::test]
    async fn test_ddn_retransmits_then_gives_up() {
        let (server, smf, upf_seid, smf_seid) = server_with_session().await;

        server
            .send_downlink_data_report(upf_seid, smf_seid, 2, (2, Some(9)))
            .await
            .unwrap();
        let _original = recv_report(&smf).await; // attempt 0 (original)
        assert_eq!(server.pending_report_count().await, 1);

        // N1 retransmissions: each T1 expiry resends the same request.
        for n in 1..=PFCP_N1_MAX_RETRANSMIT {
            server.test_expire_pending_t1().await;
            server.retransmit_pending_reports().await;
            let retx = recv_report(&smf).await;
            assert_eq!(
                retx[1],
                pfcp_type::SESSION_REPORT_REQUEST,
                "retransmission {n} must be a Session Report Request"
            );
            assert_eq!(
                server.pending_report_count().await,
                1,
                "still pending after retransmission {n}"
            );
        }

        // One more T1 expiry: N1 is now exhausted → abandon the request.
        server.test_expire_pending_t1().await;
        server.retransmit_pending_reports().await;
        assert_eq!(
            server.pending_report_count().await,
            0,
            "request abandoned after N1 retransmissions"
        );
        // And no further packet is sent on the give-up pass.
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(200),
                smf.recv_from(&mut [0u8; 64])
            )
            .await
            .is_err(),
            "no send on the give-up pass"
        );
    }

    // ================================================================
    // nextgcore #61: PFCP heartbeat peer-failure detection (TS 23.007 19A)
    // ================================================================

    /// A heartbeat that is sent but not TRACKED can never reveal peer silence.
    /// Before this, sending one recorded nothing, so a dead CP function kept its
    /// association and every session indefinitely.
    #[tokio::test]
    async fn heartbeat_rounds_count_misses_and_reset_on_any_response() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        // No association: no round can miss.
        assert_eq!(server.close_heartbeat_round().await, 0);

        associate(&smf, upf, SMF_NODE, 100, None).await;
        let a = server.test_association();
        let src = smf.local_addr().unwrap();
        assert_eq!(server.close_heartbeat_round().await, 0, "none was sent");
        // Two sent-but-unanswered rounds.
        for round in 1..=2u32 {
            a.heartbeat.lock().unwrap().outstanding.insert(round);
            let misses = server.close_heartbeat_round().await;
            assert_eq!(misses, round, "round {round} must count as a miss");
        }
        // Any response resets the counter, even one answering an older round:
        // a response proves liveness whichever round it belongs to.
        a.heartbeat.lock().unwrap().outstanding.insert(99);
        assert!(server.note_heartbeat_response(1, src).await.is_some());
        assert_eq!(a.heartbeat.lock().unwrap().consecutive_misses, 0);
        server.note_heartbeat_response(99, src).await;
        assert!(a.heartbeat.lock().unwrap().outstanding.is_empty());
        assert_eq!(server.close_heartbeat_round().await, 0, "answered: no miss");
        assert!(server.is_associated().await);
    }

    /// The outstanding set must not grow without bound: each closed round drops
    /// its stale sequence numbers, since the next round issues its own.
    #[tokio::test]
    async fn closing_a_round_drops_stale_outstanding_sequences() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        associate(&smf, upf, SMF_NODE, 100, None).await;
        let a = server.test_association();
        a.heartbeat.lock().unwrap().outstanding.extend(1..=5u32);
        server.close_heartbeat_round().await;
        assert!(
            a.heartbeat.lock().unwrap().outstanding.is_empty(),
            "stale sequences are cleared, not accumulated"
        );
    }

    /// An out-of-order or duplicated response must not leave the peer marked as
    /// missing, and must not panic on an unknown sequence number or sender.
    #[tokio::test]
    async fn unknown_or_duplicate_heartbeat_response_is_harmless() {
        let (server, smf, upf, _rx) = spawn_test_server().await;
        let src = smf.local_addr().unwrap();
        assert!(server.note_heartbeat_response(4242, src).await.is_none());
        associate(&smf, upf, SMF_NODE, 100, None).await;
        server.note_heartbeat_response(4242, src).await;
        server.note_heartbeat_response(4242, src).await;
        assert_eq!(server.close_heartbeat_round().await, 0);
    }

    /// The miss threshold is what turns silence into a declared failure.
    #[test]
    fn heartbeat_miss_threshold_is_three_rounds() {
        assert_eq!(
            HEARTBEAT_MAX_MISSES, 3,
            "three rounds at the ~10s cadence is ~30s of silence"
        );
    }

    // ---- #1389 part 3: per QoS flow per UE QoS monitoring (QFQM) over N4 ----

    /// A Create/Update SRR value: SRR ID, then one IE 242 for `qfis` (DL+UL
    /// packet delay, Event Triggered at 1 ms, no Minimum Wait Time).
    fn srr_body(srr_id: u8, qfis: &[u8]) -> Vec<u8> {
        use nextgcore_pfcp::qos_monitoring::{
            PacketDelayThresholds, QosMonitoringPerQosFlowControlInformation, ReportingFrequency,
            RequestedQosMonitoring, TypedIe,
        };
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::SRR_ID, srr_id);
        let mut v = b.build();
        let mut ie = bytes::BytesMut::new();
        QosMonitoringPerQosFlowControlInformation {
            qfis: qfis.to_vec(),
            requested_qos_monitoring: RequestedQosMonitoring {
                dlpd: true,
                ulpd: true,
                ..Default::default()
            },
            reporting_frequency: ReportingFrequency {
                evett: true,
                perio: false,
            },
            packet_delay_thresholds: Some(PacketDelayThresholds {
                downlink: Some(1),
                ..Default::default()
            }),
            minimum_wait_time: Some(0),
            measurement_period: None,
            extra: Vec::new(),
        }
        .encode_ie(&mut ie);
        v.extend_from_slice(&ie);
        v
    }

    fn srr_id_body(srr_id: u8) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u8(pfcp_ie::SRR_ID, srr_id);
        b.build()
    }

    async fn modify(
        smf: &UdpSocket,
        addr: SocketAddr,
        seid: u64,
        seq: u32,
        ies: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        for (t, v) in ies {
            b.add_tlv(*t, v);
        }
        exchange(smf, addr, &encode_pfcp(52, Some(seid), seq, &b.build())).await
    }

    /// Give the monitor one answered probe of `qfi` on `seid` (10 ms N3 each way).
    fn measure_once(dp: &crate::data_plane::DataPlane, seid: u64, qfi: u8) {
        let now = std::time::Instant::now();
        let wall = std::time::SystemTime::now();
        dp.with_qos_flow_monitor(|m| {
            let r = m.round(now, wall);
            let p = r
                .dummies
                .iter()
                .find(|p| p.upf_seid == seid && p.qfi == qfi)
                .unwrap();
            let ms = (1u64 << 32) / 1000;
            let answer = crate::qos_flow_mon::QmpAnswer {
                t1: p.t1,
                t2: p.t1 + 10 * ms,
                t3: p.t1 + 11 * ms,
                t4: p.t1 + 21 * ms,
                dl_ran_ms: None,
                ul_ran_ms: None,
            };
            m.on_answer(seid, &answer, now, wall)
                .expect("answers the probe");
        });
    }

    #[tokio::test]
    async fn qfqm_is_advertised_only_with_qos_flow_monitoring() {
        for on in [false, true] {
            let (server, smf, addr, _rx) = spawn_test_server().await;
            server.set_qos_flow_monitoring(on);
            let payload = build_association_setup_request_payload(Some(1));
            let resp = exchange(&smf, addr, &encode_pfcp(5, None, 1, &payload)).await;
            let f = up_features(&resp);
            assert_eq!(f.len(), 8, "QFQM is octet 9: the IE does not grow");
            assert_eq!(f[4] & 0x02 != 0, on, "QFQM, octet 9 bit 2 (§8.2.25)");
        }
    }

    #[tokio::test]
    async fn an_srr_is_not_acted_on_without_qos_flow_monitoring() {
        let (_server, smf, addr, _rx, dp, upf_seid) = established_session().await;
        let resp = modify(
            &smf,
            addr,
            upf_seid,
            3,
            &[(pfcp_ie::CREATE_SRR, srr_body(1, &[5]))],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert!(
            !dp.with_qos_flow_monitor(|m| m.is_active()),
            "nothing monitored"
        );
    }

    #[tokio::test]
    async fn create_update_and_remove_srr_drive_monitoring_and_the_stop_report_reaches_the_smf() {
        use nextgcore_pfcp::qos_monitoring::{QosMonitoringReport, TypedIe};
        let (server, smf, addr, _rx, dp, upf_seid) = established_session().await;
        server.set_qos_flow_monitoring(true);

        let resp = modify(
            &smf,
            addr,
            upf_seid,
            3,
            &[(pfcp_ie::CREATE_SRR, srr_body(3, &[5]))],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            dp.with_qos_flow_monitor(|m| m.monitored_qfis(upf_seid)),
            vec![5]
        );
        measure_once(&dp, upf_seid, 5);

        // Update SRR: QFI 6 replaces QFI 5, so QFI 5's monitoring stops and what
        // it measured is reported after the response (§5.24.4.3).
        let resp = modify(
            &smf,
            addr,
            upf_seid,
            4,
            &[(pfcp_ie::UPDATE_SRR, srr_body(3, &[6]))],
        )
        .await;
        assert_eq!(resp[1], pfcp_type::SESSION_MODIFICATION_RESPONSE);
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            dp.with_qos_flow_monitor(|m| m.monitored_qfis(upf_seid)),
            vec![6]
        );
        let mut buf = vec![0u8; 2048];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), smf.recv_from(&mut buf))
                .await
                .expect("a Session Report Request")
                .unwrap();
        assert_eq!(buf[1], pfcp_type::SESSION_REPORT_REQUEST);
        let (hdr, body) = ParsedPfcpHeader::parse(&buf[..n]).unwrap();
        assert_eq!(hdr.seid, 0x4242, "the SMF's SEID");
        let ies = ParsedIe::parse_all(body);
        assert_eq!(
            ParsedIe::find_ie(&ies, pfcp_ie::REPORT_TYPE).unwrap().value,
            vec![0x20],
            "SESR only (§8.2.21 bit 6)"
        );
        let sr = ParsedIe::find_ie(&ies, pfcp_ie::SESSION_REPORT).expect("Session Report IE 214");
        let members = ParsedIe::parse_all(&sr.value);
        assert_eq!(
            ParsedIe::find_ie(&members, pfcp_ie::SRR_ID).unwrap().value,
            vec![3]
        );
        let qmr = ParsedIe::find_ie(&members, 247).expect("QoS Monitoring Report IE 247");
        let rep = QosMonitoringReport::decode_value(&qmr.value).unwrap();
        assert_eq!(rep.qfi, 5);
        assert_eq!(
            rep.qos_monitoring_measurement.downlink_packet_delay,
            Some(10)
        );
        assert_eq!(rep.qos_monitoring_measurement.uplink_packet_delay, Some(10));
        assert_eq!(server.pending_report_count().await, 1, "tracked for T1/N1");

        // Remove SRR: monitoring ends. Nothing was measured on QFI 6, so there is
        // nothing to report.
        let resp = modify(
            &smf,
            addr,
            upf_seid,
            5,
            &[(pfcp_ie::REMOVE_SRR, srr_id_body(3))],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert!(!dp.with_qos_flow_monitor(|m| m.is_active()));
    }

    #[tokio::test]
    async fn an_update_of_an_srr_the_session_does_not_hold_is_refused_with_its_failed_rule_id() {
        let (server, smf, addr, _rx, dp, upf_seid) = established_session().await;
        server.set_qos_flow_monitoring(true);
        let resp = modify(
            &smf,
            addr,
            upf_seid,
            3,
            &[(pfcp_ie::UPDATE_SRR, srr_body(9, &[5]))],
        )
        .await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RuleCreationModificationFailure as u8
        );
        assert_eq!(
            failed_rule_id(&resp),
            Some(vec![6, 9]),
            "Rule ID Type 6 = SRR (§8.2.80)"
        );
        assert!(
            !dp.with_qos_flow_monitor(|m| m.is_active()),
            "a refused modification applies nothing"
        );
        // A Create SRR with no SRR ID is refused, not accepted: "Conditional IE
        // missing" naming the SRR ID (#1598, Create SRR is C in a modification).
        let mut no_id = srr_body(1, &[5]);
        no_id.drain(..5);
        let resp = modify(&smf, addr, upf_seid, 4, &[(pfcp_ie::CREATE_SRR, no_id)]).await;
        assert_eq!(response_cause(&resp), PfcpCause::ConditionalIeMissing as u8);
        assert_eq!(offending_ie_1478(&resp), Some(pfcp_ie::SRR_ID));
        assert!(!dp.with_qos_flow_monitor(|m| m.is_active()));
    }

    #[tokio::test]
    async fn an_establishment_s_create_srr_provisions_monitoring_and_deletion_ends_it() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        server.set_qos_flow_monitoring(true);
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x4343,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr_body(1, 100, 1, 1, 1));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 5));
        // #2395: the URR PDR 1 names.
        b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, None, Some(60), None));
        b.add_tlv(pfcp_ie::CREATE_SRR, &srr_body(2, &[5, 7]));
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 2, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let upf_seid = *server.sessions.read().await.keys().next().unwrap();
        assert_eq!(
            dp.with_qos_flow_monitor(|m| m.monitored_qfis(upf_seid)),
            vec![5, 7]
        );
        assert_eq!(dp.with_qos_flow_monitor(|m| m.srr_ids(upf_seid)), vec![2]);
        let evt = rx.recv().await.unwrap();
        crate::handle_pfcp_session_event(&dp, evt).await;

        let resp = exchange(&smf, addr, &encode_pfcp(54, Some(upf_seid), 3, &[])).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert!(
            !dp.with_qos_flow_monitor(|m| m.is_active()),
            "the session is gone"
        );
    }

    #[test]
    fn a_qos_monitoring_session_report_groups_its_reports_by_srr() {
        use nextgcore_pfcp::qos_monitoring::{QosMonitoringMeasurement, QosMonitoringReport};
        let rep = |qfi| QosMonitoringReport {
            qfi,
            qos_monitoring_measurement: QosMonitoringMeasurement {
                round_trip_packet_delay: Some(40),
                ..Default::default()
            },
            time_stamp: 0xe8a0_0001,
            start_time: None,
            extra: Vec::new(),
        };
        let body = crate::n4_build::build_qos_monitoring_session_report(&[
            (1, rep(5)),
            (2, rep(6)),
            (1, rep(7)),
        ]);
        let ies = ParsedIe::parse_all(&body);
        assert_eq!(ies[0].ie_type, pfcp_ie::REPORT_TYPE);
        let srs = ParsedIe::find_all_ies(&ies, pfcp_ie::SESSION_REPORT);
        assert_eq!(srs.len(), 2);
        let first = ParsedIe::parse_all(&srs[0].value);
        assert_eq!(
            first[0].ie_type,
            pfcp_ie::SRR_ID,
            "SRR ID first (Table 7.5.8.6-1)"
        );
        assert_eq!(first[0].value, vec![1]);
        assert_eq!(ParsedIe::find_all_ies(&first, 247).len(), 2, "QFIs 5 and 7");
        // Golden bytes of one QoS Monitoring Report IE: QFI 5, RPPD 40 ms, Time Stamp.
        assert_eq!(
            first[1].value,
            vec![
                0x00, 0x7c, 0x00, 0x01, 0x05, // QFI
                0x00, 0xf8, 0x00, 0x05, 0x04, 0x00, 0x00, 0x00, 0x28, // IE 248: RPPD, 40
                0x00, 0x9c, 0x00, 0x04, 0xe8, 0xa0, 0x00, 0x01, // Time Stamp (156)
            ]
        );
    }

    #[tokio::test]
    async fn an_establishment_s_create_srr_is_not_acted_on_without_qos_flow_monitoring() {
        // #1451 review m4: the establishment twin of the modification gate.
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x4444,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr_body(1, 100, 1, 1, 1));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        // #2395: the QER and URR PDR 1 names.
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 5));
        b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, None, Some(60), None));
        b.add_tlv(pfcp_ie::CREATE_SRR, &srr_body(2, &[5]));
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 2, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let upf_seid = *server.sessions.read().await.keys().next().unwrap();
        assert!(server.sessions.read().await[&upf_seid]
            .rules
            .srr_ids
            .is_empty());
        assert!(
            !dp.with_qos_flow_monitor(|m| m.is_active()),
            "nothing monitored"
        );
    }

    #[tokio::test]
    async fn losing_the_association_ends_monitoring_with_no_data_plane_session() {
        // #1451 review m5: a monitored SEID whose data-plane install never
        // happened is still cleared when the association goes.
        let (server, smf, addr, _rx) = spawn_test_server().await;
        server.set_qos_flow_monitoring(true);
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let assoc = build_association_setup_request_payload(Some(100));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        server
            .test_insert_session(PfcpSessionInfo {
                owner: SMF_NODE_IE.to_vec(),
                ..session_info_2760(0x77, smf.local_addr().unwrap())
            })
            .await;
        let srr = crate::n4_build::parse_srr(&srr_body(1, &[5])).unwrap();
        server.apply_srrs(0x77, &[], &[srr], &[]);
        assert!(dp.with_qos_flow_monitor(|m| m.is_active()));
        // #1450: and a PDR's Transport Delay Reporting, likewise.
        dp.with_transport_delay(|m| {
            m.set_pdr(
                0x77,
                1,
                Some(crate::transport_delay::TransportDelayPdr {
                    peer: "10.45.0.7".parse().unwrap(),
                    dscp: None,
                }),
            )
        });
        assert!(
            dp.sessions.find_by_seid(0x77).is_none(),
            "no data-plane session"
        );
        // A heartbeat with a new Recovery Time Stamp: the peer restarted.
        let mut hb = crate::n4_build::PfcpMessageBuilder::new();
        hb.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, 200);
        let _ = exchange(&smf, addr, &encode_pfcp(1, None, 2, &hb.build())).await;
        for _ in 0..50 {
            if !dp.with_qos_flow_monitor(|m| m.is_active())
                && !dp.with_transport_delay(|m| m.is_active())
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("the monitor outlived the association");
    }

    #[tokio::test]
    async fn a_report_for_a_session_gone_from_the_pfcp_table_ends_its_monitoring() {
        let (server, _smf, _addr, _rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let srr = crate::n4_build::parse_srr(&srr_body(1, &[5])).unwrap();
        server.apply_srrs(0x78, &[], &[srr], &[]);
        let rep = nextgcore_pfcp::qos_monitoring::QosMonitoringReport::default();
        assert!(server
            .send_qos_monitoring_report(0x78, &[(1, rep)])
            .await
            .is_err());
        assert!(!dp.with_qos_flow_monitor(|m| m.is_active()));
    }

    // ------------------------------------------------------------------
    // #1851, TS 29.244 §6.4: a retransmitted request is answered with the
    // response its original got and is not executed again.
    // ------------------------------------------------------------------

    /// An establishment whose one PDR asks the UPF to CHOOSE its F-TEID, so a
    /// second execution would show as a second TEID and a second session.
    fn choosing_establishment_1851() -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x1851,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &create_pdr_1815(1, &[0x05]));
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.build()
    }

    /// **#1851.** A retransmitted Session Establishment Request (same Sequence
    /// Number, same content, same peer) gets the original response byte for byte
    /// -- the same UP F-SEID and chosen F-TEID -- and creates nothing: one session,
    /// one TEID, one SessionEstablished event.
    #[tokio::test]
    async fn a_retransmitted_establishment_gets_the_original_response_1851() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        let request = encode_pfcp(50, Some(0), 2, &choosing_establishment_1851());
        let first = exchange(&smf, addr, &request).await;
        assert_eq!(response_cause(&first), PfcpCause::RequestAccepted as u8);
        let again = exchange(&smf, addr, &request).await;
        assert_eq!(
            again, first,
            "a retransmission must be answered with the original response"
        );
        assert_eq!(
            server.sessions.read().await.len(),
            1,
            "one session, not two"
        );
        assert_eq!(server.teids.in_use(), 1, "the retransmission chose no TEID");
        assert!(matches!(
            rx.recv().await,
            Some(PfcpSessionEvent::SessionEstablished { .. })
        ));
        assert!(
            rx.try_recv().is_err(),
            "the retransmission must not reach the data plane"
        );
    }

    /// **#1851.** A retransmitted Session Modification Request is answered with
    /// the original response and not applied twice. A DIFFERENT modification
    /// reusing the Sequence Number is a new request and is executed (§6.4 matches
    /// a retransmission by its content, not only by its number).
    #[tokio::test]
    async fn a_retransmitted_modification_is_not_applied_twice_1851() {
        let (server, smf, addr, mut rx, _dp, upf_seid) = established_session().await;
        // Relative to what the establishment holds (an SMF-named TEID is reserved
        // too once #1834 lands), so the count is the modification's alone.
        let base = server.teids.in_use();
        let request = encode_pfcp(52, Some(upf_seid), 3, &choosing_modification_1815(false));
        let first = exchange(&smf, addr, &request).await;
        assert_eq!(response_cause(&first), PfcpCause::RequestAccepted as u8);
        assert_eq!(server.teids.in_use(), base + 2);
        assert!(
            rx.recv().await.is_some(),
            "the modification reaches the data plane"
        );

        let again = exchange(&smf, addr, &request).await;
        assert_eq!(again, first, "answered with the original response");
        assert_eq!(
            server.teids.in_use(),
            base + 2,
            "and not applied a second time"
        );
        assert!(rx.try_recv().is_err(), "nothing new reaches the data plane");

        // Same Sequence Number, new content: executed.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::CREATE_PDR, &create_pdr_1815(0x74, &[0x05]));
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(server.teids.in_use(), base + 3, "a new request is executed");
    }

    /// **#1851.** A retransmitted Association Release Request gets its success
    /// again, not the cause 72 the release it repeats has since made true: the
    /// replay is checked before the association gate.
    #[tokio::test]
    async fn a_retransmitted_release_gets_its_success_again_1851() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let mut rel = crate::n4_build::PfcpMessageBuilder::new();
        rel.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        let request = encode_pfcp(9, None, 2, &rel.build());
        let first = exchange(&smf, addr, &request).await;
        assert_eq!(response_cause(&first), PfcpCause::RequestAccepted as u8);
        assert!(!server.is_associated().await);
        let again = exchange(&smf, addr, &request).await;
        assert_eq!(
            response_cause(&again),
            PfcpCause::RequestAccepted as u8,
            "the retransmitted release must not be refused with cause 72"
        );
        assert_eq!(again, first);
    }

    /// **#1851.** Only the associated CP function's responses are kept: a
    /// heartbeat from a host with no association is answered but not cached (its
    /// answer needs no state to repeat), while an accepted Setup -- whose source
    /// owns the association only BECAUSE of it -- is kept.
    #[tokio::test]
    async fn only_the_associated_cp_function_s_responses_are_kept_1851() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let mut hb = crate::n4_build::PfcpMessageBuilder::new();
        hb.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, 1);
        let resp = exchange(&smf, addr, &encode_pfcp(1, None, 1, &hb.build())).await;
        assert_eq!(resp[1], pfcp_type::HEARTBEAT_RESPONSE);
        assert_eq!(
            server.replies.lock().unwrap().len(),
            0,
            "a stranger's is not kept"
        );

        let assoc = build_association_setup_request_payload(Some(1));
        let resp = exchange(&smf, addr, &encode_pfcp(5, None, 2, &assoc)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(
            server.replies.lock().unwrap().len(),
            1,
            "the accepted Setup's is"
        );
    }

    /// **#1851.** A peer restart detected from a heartbeat's new Recovery Time
    /// Stamp forgets the responses its previous incarnation was given: the same
    /// establishment bytes under the same Sequence Number are now the restarted
    /// peer's request and are judged afresh (no association: cause 72), not
    /// answered with the session the old incarnation got.
    #[tokio::test]
    async fn a_detected_peer_restart_forgets_the_old_responses_1851() {
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let request = encode_pfcp(50, Some(0), 2, &choosing_establishment_1851());
        let first = exchange(&smf, addr, &request).await;
        assert_eq!(response_cause(&first), PfcpCause::RequestAccepted as u8);

        let mut hb = crate::n4_build::PfcpMessageBuilder::new();
        hb.add_u32(pfcp_ie::RECOVERY_TIME_STAMP, 2);
        let _ = exchange(&smf, addr, &encode_pfcp(1, None, 3, &hb.build())).await;
        assert!(!server.is_associated().await, "the restart was detected");

        let again = exchange(&smf, addr, &request).await;
        assert_eq!(
            response_cause(&again),
            PfcpCause::NoEstablishedPfcpAssociation as u8,
            "the old incarnation's response must not be replayed to the new one"
        );
    }

    /// **#1898.** The F-TEID collision refusal #1843 added is a response like any
    /// other, so it is cached: its retransmission is replayed (TS 29.244 §6.4),
    /// not executed again. It went out through `socket.send_to`, so the cache
    /// never saw it.
    #[tokio::test]
    async fn a_teid_collision_refusal_is_kept_for_its_retransmission_1898() {
        let (server, smf, addr, _rx, _dp, _a_seid) = established_session().await;
        let request = encode_pfcp(
            50,
            Some(0),
            20,
            &establishment_1834(0xB, &[None, Some(0x1234)]),
        );
        let resp = exchange(&smf, addr, &request).await;
        assert_eq!(
            response_cause(&resp),
            PfcpCause::RuleCreationModificationFailure as u8,
            "PDR 2 names the established session's TEID"
        );
        let kept = server.replies.lock().unwrap().replay(
            smf.local_addr().unwrap(),
            20,
            &request,
            std::time::Instant::now(),
        );
        assert_eq!(
            kept,
            Some(crate::pfcp_dup::Replay::Response(resp.clone())),
            "the refusal must be kept for a retransmission"
        );
        assert_eq!(exchange(&smf, addr, &request).await, resp);
    }

    /// #1450: Transport Delay Reporting (IE 271, Table 7.5.2.2-6) for a Preceding
    /// UL GTP-U Peer 10.45.0.7 with no DSCP, by hand:
    /// - 01 0f: IE Type 271; 00 09: Length 9;
    /// - 00 67 00 05: Remote GTP-U Peer (IE 103, §8.2.70), Length 5;
    /// - 02: octet 5 flags, bit 2 V4 (Figure 8.2.70-1); 0a 2d 00 07: the IPv4 address.
    const TDR_271: [u8; 13] = [
        0x01, 0x0f, 0x00, 0x09, 0x00, 0x67, 0x00, 0x05, 0x02, 10, 45, 0, 7,
    ];

    /// #1450: an I-UPF's establishment (TS 23.502 §4.3.2.2.1 step 10): UL PDR 1
    /// (Access, CHOOSE, Transport Delay Reporting) -> FAR 1 FORW toward the Core
    /// with the PSA's N9 tunnel (TEID 0x1404 at 127.0.0.5); DL PDR 2 (Core,
    /// CHOOSE: the I-UPF's N9 F-TEID) LAST -> FAR 2 buffering until the AN tunnel
    /// is known.
    fn i_upf_establishment_1450() -> Vec<u8> {
        let pdr = |id: u16, source: u8, far: u32, tdr: bool| {
            let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
            pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, source);
            pdi.add_tlv(pfcp_ie::F_TEID, &[0x05]); // CH | V4
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_pdr_id(id);
            b.add_u32(pfcp_ie::PRECEDENCE, 10);
            b.add_tlv(pfcp_ie::PDI, &pdi.build());
            b.add_u32(pfcp_ie::FAR_ID, far);
            let mut v = b.build();
            if tdr {
                v.extend_from_slice(&TDR_271);
            }
            v
        };
        let mut fp = crate::n4_build::PfcpMessageBuilder::new();
        fp.add_u8(pfcp_ie::DESTINATION_INTERFACE, 1); // Core
        fp.add_tlv(
            pfcp_ie::OUTER_HEADER_CREATION,
            &[0x01, 0x00, 0, 0, 0x14, 0x04, 127, 0, 0, 5],
        );
        let mut ul_far = crate::n4_build::PfcpMessageBuilder::new();
        ul_far.add_u32(pfcp_ie::FAR_ID, 1);
        ul_far.add_u16(pfcp_ie::APPLY_ACTION, 0x02);
        ul_far.add_tlv(pfcp_ie::FORWARDING_PARAMETERS, &fp.build());
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x1450,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr(1, 0, 1, true));
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr(2, 1, 2, false));
        b.add_tlv(pfcp_ie::CREATE_FAR, &ul_far.build());
        b.add_tlv(pfcp_ie::CREATE_FAR, &forwarding_far(2, None, false));
        b.build()
    }

    /// **#1450.** The PFCP layer's half of the I-UPF role and of Transport Delay
    /// Reporting: the session's uplink TEID is the Access PDR's even with the Core
    /// PDR's F-TEID chosen after it; the Core PDR's chosen N9 TEID is written into
    /// its PDI for the data plane; the FAR toward the PSA is not taken as the
    /// session's downlink tunnel; and IE 271 reaches the data plane only with GPQM.
    ///
    /// REVERT-VERIFIED: with a Core PDR's TEID taken as `ul_teid`, or the Core FAR's
    /// OHC taken as the downlink tunnel, or IE 271 passed on without GPQM, this fails.
    #[tokio::test]
    async fn an_i_upf_establishment_keeps_its_tunnels_apart_and_gates_ie_271_1450() {
        for gpqm in [false, true] {
            let (server, smf, addr, mut rx) = spawn_test_server().await;
            server.set_path_qos_monitoring(gpqm);
            let assoc = build_association_setup_request_payload(Some(1));
            let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
            let resp = exchange(
                &smf,
                addr,
                &encode_pfcp(50, Some(0), 2, &i_upf_establishment_1450()),
            )
            .await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            let n3 = created_teid_1834(&resp, 1).expect("PDR 1's F-TEID");
            let n9 = created_teid_1834(&resp, 2).expect("PDR 2's F-TEID");
            assert_ne!(n3, n9);
            let event = loop {
                match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                    .await
                    .expect("a session event")
                    .expect("open")
                {
                    e @ PfcpSessionEvent::SessionEstablished { .. } => break e,
                    _ => continue,
                }
            };
            let PfcpSessionEvent::SessionEstablished {
                ul_teid,
                gnb_addr,
                pdrs,
                ..
            } = event
            else {
                unreachable!()
            };
            assert_eq!(ul_teid, n3, "the N3 uplink TEID, not the N9 one");
            assert_eq!(gnb_addr, None, "the PSA is not the gNB");
            let f = pdrs[1].pdi.local_f_teid.as_ref().unwrap();
            assert_eq!(
                (f.teid, f.ch),
                (n9, false),
                "the N9 F-TEID, for the data plane"
            );
            assert_eq!(
                pdrs[0].transport_delay_reporting.as_deref(),
                gpqm.then_some(&TDR_271[4..]),
                "IE 271 only with GPQM"
            );
            // A modification: Update PDR 1 deactivating it (null IE 271, §5.6.3),
            // and a Create PDR 3 carrying it.
            let upf_seid = *server.sessions.read().await.keys().next().unwrap();
            let mut upd = crate::n4_build::PfcpMessageBuilder::new();
            upd.add_pdr_id(1);
            upd.add_tlv(pfcp_ie::TRANSPORT_DELAY_REPORTING, &[]);
            let mut create = crate::n4_build::PfcpMessageBuilder::new();
            create.add_pdr_id(3);
            create.add_u32(pfcp_ie::PRECEDENCE, 20);
            let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
            pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 0);
            create.add_tlv(pfcp_ie::PDI, &pdi.build());
            create.add_u32(pfcp_ie::FAR_ID, 1);
            let mut create = create.build();
            create.extend_from_slice(&TDR_271);
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(pfcp_ie::UPDATE_PDR, &upd.build());
            b.add_tlv(pfcp_ie::CREATE_PDR, &create);
            let resp = exchange(&smf, addr, &encode_pfcp(52, Some(upf_seid), 3, &b.build())).await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            let event = loop {
                match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                    .await
                    .expect("a session event")
                    .expect("open")
                {
                    e @ PfcpSessionEvent::SessionModified { .. } => break e,
                    _ => continue,
                }
            };
            let PfcpSessionEvent::SessionModified {
                created_pdrs,
                updated_pdrs,
                ..
            } = event
            else {
                unreachable!()
            };
            assert_eq!(
                created_pdrs[0].transport_delay_reporting.as_deref(),
                gpqm.then_some(&TDR_271[4..]),
                "a Create PDR's IE 271 only with GPQM"
            );
            assert_eq!(
                updated_pdrs[0].transport_delay_reporting,
                gpqm.then_some(None),
                "an Update PDR's null IE 271 deactivates, only with GPQM"
            );
        }
    }

    /// **#1898, source guard.** Every PFCP datagram this server sends goes out
    /// through one of three helpers: [`PfcpServer::reply`] (a response, recorded
    /// for retransmissions), [`PfcpServer::resend_cached`] (a recorded response sent
    /// again) or [`PfcpServer::send_request`] (a request this UPF originates). A
    /// direct `send_to` anywhere else is how #1843's collision refusal escaped the
    /// duplicate-request cache, so this fails on the next one.
    #[test]
    fn every_pfcp_send_goes_through_one_of_three_helpers_1898() {
        let src = include_str!("pfcp_path.rs");
        let production = &src[..src
            .find("\n#[cfg(test)]\nmod tests {")
            .expect("the tests module")];
        let mut senders: Vec<&str> = production
            .match_indices(".send_to(")
            .map(|(at, _)| {
                let before = &production[..at];
                let fn_at = before.rfind("fn ").expect("inside a fn") + 3;
                let name = &before[fn_at..];
                &name[..name.find(['(', '<']).unwrap()]
            })
            .collect();
        senders.sort_unstable();
        assert_eq!(
            senders,
            vec!["reply", "resend_cached", "send_request"],
            "a PFCP send outside the three helpers: route a response through reply()"
        );
    }

    // ================================================================
    // #2392-#2396: the SDF filters of a PDI, on real PFCP bytes and real packets
    // ================================================================

    /// An SDF Filter IE value carrying the Flow Description `fd` (TS 29.244 §8.2.5:
    /// FD, a spare octet, the 2-octet length, the description).
    fn sdf_filter_2392(fd: &str) -> Vec<u8> {
        let mut v = vec![0x01, 0x00];
        v.extend_from_slice(&(fd.len() as u16).to_be_bytes());
        v.extend_from_slice(fd.as_bytes());
        v
    }

    /// A Create PDR body: PDR `pdr_id` at `precedence` on `source_interface`
    /// (Access on `pdr_body`'s F-TEID 0x1234, as smfd's UL SDF PDRs share PDR 1's),
    /// UE 10.45.0.42, one SDF Filter IE per entry of `filters`, toward FAR `far_id`.
    fn sdf_pdr_2392(
        pdr_id: u16,
        precedence: u32,
        source_interface: u8,
        filters: &[Vec<u8>],
        far_id: u32,
    ) -> Vec<u8> {
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, source_interface);
        if source_interface == crate::data_plane::SRC_INTF_ACCESS {
            pdi.add_f_teid(&crate::n4_build::FTeid {
                teid: 0x1234,
                ipv4: Some(Ipv4Addr::new(127, 0, 0, 4)),
                ipv6: None,
                choose: false,
                choose_id: None,
            });
        }
        pdi.add_ue_ip_address(
            &crate::n4_build::UeIpAddress {
                ipv4: Some(Ipv4Addr::new(10, 45, 0, 42)),
                ipv6: None,
                ipv6_prefix_len: 0,
            },
            source_interface == crate::data_plane::SRC_INTF_ACCESS,
        );
        for f in filters {
            pdi.add_tlv(pfcp_ie::SDF_FILTER, f);
        }
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_pdr_id(pdr_id);
        b.add_u32(pfcp_ie::PRECEDENCE, precedence);
        b.add_tlv(pfcp_ie::PDI, &pdi.build());
        b.add_u32(pfcp_ie::FAR_ID, far_id);
        b.build()
    }

    /// A Session Modification of `upf_seid` carrying the `(IE type, body)` pairs.
    async fn modify_2392(
        smf: &UdpSocket,
        addr: SocketAddr,
        upf_seid: u64,
        seq: u32,
        ies: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        for (t, body) in ies {
            b.add_tlv(*t, body);
        }
        exchange(smf, addr, &encode_pfcp(52, Some(upf_seid), seq, &b.build())).await
    }

    /// A real IPv4 packet, protocol `proto` (6 or 17), `src`:`sport` to `dst`:`dport`.
    fn ipv4_packet_2392(proto: u8, src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let mut ip = vec![0u8; 40];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&40u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = proto;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        let csum = crate::data_plane::ipv4_header_checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        ip[20..22].copy_from_slice(&sport.to_be_bytes());
        ip[22..24].copy_from_slice(&dport.to_be_bytes());
        ip
    }

    /// The FAR of the PDR a downlink `packet` matches in the data plane's session
    /// `upf_seid`, by the downlink path's own match (`handle_downlink_packet`).
    fn dl_far_2392(dp: &crate::data_plane::DataPlane, upf_seid: u64, packet: &[u8]) -> Option<u32> {
        let session = dp.sessions.find_by_seid(upf_seid).expect("the session");
        let tuple = crate::data_plane::PacketTuple::from_ip_packet(packet);
        session
            .match_pdr_with_packet(crate::data_plane::SRC_INTF_CORE, tuple.as_ref(), None)
            .and_then(|(far_id, ..)| far_id)
    }

    /// The PDR an uplink `packet` on TEID 0x1234 matches in session `upf_seid`, by
    /// the uplink path's own match (`handle_uplink_packet`).
    fn ul_pdr_2392(dp: &crate::data_plane::DataPlane, upf_seid: u64, packet: &[u8]) -> Option<u16> {
        let session = dp.sessions.find_by_seid(upf_seid).expect("the session");
        let tuple = crate::data_plane::PacketTuple::from_ip_packet(packet);
        session
            .match_tunnel_pdr(0x1234, tuple.as_ref(), None)
            .map(|m| m.pdr_id)
    }

    /// **#2392.** A PDR with several SDF Filters matches a packet matching any of
    /// them (TS 29.244 Table 7.5.2.2-2 NOTE 4), here the second: a dedicated bearer's
    /// downlink PDR carries one filter per TFT component (smfd `downlink_rules`).
    /// Before, only the first filter was read and such a packet fell through to the
    /// session's default downlink, escaping the PDR's FAR, QER and URR.
    #[tokio::test]
    async fn a_packet_matching_the_second_sdf_filter_matches_the_pdr_2392() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let filters = [
            sdf_filter_2392("permit out 17 from 198.51.100.1 5000 to assigned"),
            sdf_filter_2392("permit out 6 from 203.0.113.9 443 to assigned"),
        ];
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            10,
            &[
                (pfcp_ie::CREATE_FAR, far_body(0x20, 0x02)),
                (pfcp_ie::CREATE_FAR, far_body(0x21, 0x02)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x20, 50, 1, &filters, 0x20),
                ),
                // The session's default downlink, below it.
                (pfcp_ie::CREATE_PDR, sdf_pdr_2392(2, 200, 1, &[], 0x21)),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let ue = [10, 45, 0, 42];
        let second = ipv4_packet_2392(6, [203, 0, 113, 9], 443, ue, 40000);
        assert_eq!(
            dl_far_2392(&dp, upf_seid, &second),
            Some(0x20),
            "a packet matching the second filter takes the PDR's FAR"
        );
        let first = ipv4_packet_2392(17, [198, 51, 100, 1], 5000, ue, 40000);
        assert_eq!(
            dl_far_2392(&dp, upf_seid, &first),
            Some(0x20),
            "and the first"
        );
        let neither = ipv4_packet_2392(6, [198, 51, 100, 1], 5000, ue, 40000);
        assert_eq!(
            dl_far_2392(&dp, upf_seid, &neither),
            Some(0x21),
            "a packet matching neither takes the default downlink"
        );
    }

    /// **#2393.** An uplink PDR's SDF filter is swapped (TS 29.244 §5.2.1A.2A): the
    /// flow description "permit out 17 from 198.51.100.1 5000 to assigned" is the
    /// downlink form (TS 29.212 §5.4.2), so on an ACCESS PDR it matches the UE's
    /// packets TO 198.51.100.1:5000, and nothing else. Before, it was compared as
    /// received and matched only packets FROM 198.51.100.1:5000, which a UE does
    /// not send: the uplink SDF PDR never matched its traffic.
    #[tokio::test]
    async fn an_uplink_sdf_filter_is_swapped_2393() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let filter = sdf_filter_2392("permit out 17 from 198.51.100.1 5000 to assigned");
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            10,
            &[
                (pfcp_ie::CREATE_FAR, far_body(0x22, 0x02)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x22, 50, 0, &[filter], 0x22),
                ),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let ue = [10, 45, 0, 42];
        let remote = [198, 51, 100, 1];
        let to_remote = ipv4_packet_2392(17, ue, 40000, remote, 5000);
        assert_eq!(
            ul_pdr_2392(&dp, upf_seid, &to_remote),
            Some(0x22),
            "the UE's packet to 198.51.100.1:5000 matches the uplink SDF PDR"
        );
        for (what, pkt) in [
            (
                "another port",
                ipv4_packet_2392(17, ue, 40000, remote, 5001),
            ),
            (
                "another host",
                ipv4_packet_2392(17, ue, 40000, [198, 51, 100, 2], 5000),
            ),
            ("TCP", ipv4_packet_2392(6, ue, 40000, remote, 5000)),
            (
                "the filter as received (from the remote end)",
                ipv4_packet_2392(17, remote, 5000, ue, 40000),
            ),
        ] {
            assert_eq!(
                ul_pdr_2392(&dp, upf_seid, &pkt),
                Some(1),
                "{what}: the session's default uplink PDR 1"
            );
        }
    }

    /// **#2393.** A downlink (CORE) PDR's filter is applied as is (§5.2.1A.2A): the
    /// same flow description matches packets from 198.51.100.1:5000 to the UE.
    #[tokio::test]
    async fn a_downlink_sdf_filter_is_applied_as_is_2393() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let filter = sdf_filter_2392("permit out 17 from 198.51.100.1 5000 to assigned");
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            10,
            &[
                (pfcp_ie::CREATE_FAR, far_body(0x23, 0x02)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x23, 50, 1, &[filter], 0x23),
                ),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let ue = [10, 45, 0, 42];
        let remote = [198, 51, 100, 1];
        let from_remote = ipv4_packet_2392(17, remote, 5000, ue, 40000);
        assert_eq!(dl_far_2392(&dp, upf_seid, &from_remote), Some(0x23));
        let swapped = ipv4_packet_2392(17, ue, 40000, remote, 5000);
        assert_eq!(dl_far_2392(&dp, upf_seid, &swapped), None, "not swapped");
    }

    /// **#2392's class, for the QFI.** A PDI carrying several QFI IEs provisions a list
    /// of QFIs (TS 29.244 Table 7.5.2.2-2: "Several IEs with the same IE type may be
    /// present to provision a list of QFIs"), and an uplink G-PDU carrying any of them
    /// matches the PDR. Before, only the first QFI was read, so a packet on the second
    /// fell through to the session's other uplink PDR, its QER and URR.
    #[tokio::test]
    async fn a_packet_on_the_second_qfi_of_a_pdi_matches_the_pdr_2392() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(
            pfcp_ie::SOURCE_INTERFACE,
            crate::data_plane::SRC_INTF_ACCESS,
        );
        pdi.add_f_teid(&crate::n4_build::FTeid {
            teid: 0x1234,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 4)),
            ipv6: None,
            choose: false,
            choose_id: None,
        });
        pdi.add_u8(pfcp_ie::QFI, 5);
        pdi.add_u8(pfcp_ie::QFI, 6);
        let mut pdr = crate::n4_build::PfcpMessageBuilder::new();
        pdr.add_pdr_id(0x40);
        pdr.add_u32(pfcp_ie::PRECEDENCE, 50);
        pdr.add_tlv(pfcp_ie::PDI, &pdi.build());
        pdr.add_u32(pfcp_ie::FAR_ID, 1);
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            30,
            &[(pfcp_ie::CREATE_PDR, pdr.build())],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let session = dp.sessions.find_by_seid(upf_seid).expect("the session");
        let packet = ipv4_packet_2392(17, [10, 45, 0, 42], 40000, [198, 51, 100, 1], 5000);
        let tuple = crate::data_plane::PacketTuple::from_ipv4_packet(&packet);
        let pdr_on = |qfi: u8| {
            session
                .match_tunnel_pdr(0x1234, tuple.as_ref(), Some(qfi))
                .map(|m| m.pdr_id)
        };
        assert_eq!(pdr_on(5), Some(0x40), "the first QFI");
        assert_eq!(pdr_on(6), Some(0x40), "the second QFI");
        assert_eq!(pdr_on(7), Some(1), "another QFI takes PDR 1");
    }

    /// A bidirectional SDF Filter IE value (TS 29.244 §8.2.5, BID): with `fd`, its
    /// definition under SDF Filter ID `id`; without, a reference to it by `id`
    /// alone (§5.2.1A.3).
    fn bid_filter_2392(id: u32, fd: Option<&str>) -> Vec<u8> {
        let mut v = match fd {
            Some(fd) => {
                let mut v = sdf_filter_2392(fd);
                v[0] |= 0x10;
                v
            }
            None => vec![0x10, 0x00],
        };
        v.extend_from_slice(&id.to_be_bytes());
        v
    }

    /// **#2392's class: a bidirectional SDF filter (TS 29.244 §5.2.1A.3).** The
    /// CP function defines it once, with its Flow Description and SDF Filter ID 7,
    /// in a downlink PDR, and an uplink PDR names it by ID 7 alone (here ahead of
    /// the definition in the message). Each applies it by its own Source
    /// Interface (§5.2.1A.2A): as is downlink, swapped uplink. Redefined by an
    /// Update PDR of the downlink PDR, the uplink PDR the message does not touch
    /// applies the new one ("shall apply any modification ... to all PDRs ...
    /// making use of this SDF Filter"); with the defining PDR removed, the uplink
    /// PDR keeps it and a new PDR can still name it. Before, a reference by ID was
    /// refused (#2394), and before #2394 it was installed matching every packet.
    #[tokio::test]
    async fn a_bidirectional_sdf_filter_named_by_its_id_applies_in_both_directions_2392() {
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let at_5000 = "permit out 17 from 198.51.100.1 5000 to assigned";
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            10,
            &[
                (pfcp_ie::CREATE_FAR, far_body(0x30, 0x02)),
                (pfcp_ie::CREATE_FAR, far_body(0x31, 0x02)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x31, 50, 0, &[bid_filter_2392(7, None)], 0x31),
                ),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x30, 50, 1, &[bid_filter_2392(7, Some(at_5000))], 0x30),
                ),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let ue = [10, 45, 0, 42];
        let remote = [198, 51, 100, 1];
        let dl = |port| ipv4_packet_2392(17, remote, port, ue, 40000);
        let ul = |port| ipv4_packet_2392(17, ue, 40000, remote, port);
        assert_eq!(
            dl_far_2392(&dp, upf_seid, &dl(5000)),
            Some(0x30),
            "downlink, as is"
        );
        assert_eq!(
            ul_pdr_2392(&dp, upf_seid, &ul(5000)),
            Some(0x31),
            "uplink, swapped"
        );
        assert_eq!(
            ul_pdr_2392(&dp, upf_seid, &ul(5001)),
            Some(1),
            "not another port"
        );

        // Redefined by an Update PDR of the downlink PDR.
        let created = sdf_pdr_2392(
            0x30,
            50,
            1,
            &[bid_filter_2392(
                7,
                Some("permit out 17 from 198.51.100.1 6000 to assigned"),
            )],
            0x30,
        );
        let mut update = crate::n4_build::PfcpMessageBuilder::new();
        update.add_pdr_id(0x30);
        update.add_tlv(
            pfcp_ie::PDI,
            &ParsedIe::find_ie(&ParsedIe::parse_all(&created), pfcp_ie::PDI)
                .unwrap()
                .value,
        );
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            11,
            &[(pfcp_ie::UPDATE_PDR, update.build())],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(dl_far_2392(&dp, upf_seid, &dl(6000)), Some(0x30));
        assert_eq!(
            ul_pdr_2392(&dp, upf_seid, &ul(6000)),
            Some(0x31),
            "the uplink PDR applies the new definition"
        );
        assert_eq!(
            ul_pdr_2392(&dp, upf_seid, &ul(5000)),
            Some(1),
            "and no longer the old one"
        );

        // The defining PDR removed: the uplink PDR keeps the filter, and a new PDR
        // names it.
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            12,
            &[
                (pfcp_ie::REMOVE_PDR, remove_body_u16(0x30)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x32, 50, 1, &[bid_filter_2392(7, None)], 0x30),
                ),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(ul_pdr_2392(&dp, upf_seid, &ul(6000)), Some(0x31));
        assert_eq!(
            dl_far_2392(&dp, upf_seid, &dl(6000)),
            Some(0x30),
            "PDR 0x32"
        );
        assert_eq!(dl_far_2392(&dp, upf_seid, &dl(5000)), None);
        assert!(server.sessions.read().await[&upf_seid]
            .rules
            .pdr_ids
            .contains(&0x32));
    }

    /// **TS 29.244 §5.2.1A.3, a redefinition reaches the PDR that defined the
    /// filter first.** PDR 0x30 (downlink) defines SDF Filter ID 7 itself; a later
    /// modification has PDR 0x31 (uplink) define ID 7 anew. "The UP function shall
    /// apply any modification of a bidirectional SDF Filter to all PDRs of the
    /// PFCP/N4 session making use of this SDF Filter": PDR 0x30 moves to the new
    /// definition too. Before (PR review), a PDR that carried its own definition
    /// kept it, so the one filter had two definitions in one session.
    #[tokio::test]
    async fn a_pdr_with_its_own_definition_follows_a_redefinition_2392() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let at = |port: u16| format!("permit out 17 from 198.51.100.1 {port} to assigned");
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            10,
            &[
                (pfcp_ie::CREATE_FAR, far_body(0x30, 0x02)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x30, 50, 1, &[bid_filter_2392(7, Some(&at(5000)))], 0x30),
                ),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let ue = [10, 45, 0, 42];
        let remote = [198, 51, 100, 1];
        let dl = |port| ipv4_packet_2392(17, remote, port, ue, 40000);
        let ul = |port| ipv4_packet_2392(17, ue, 40000, remote, port);
        assert_eq!(dl_far_2392(&dp, upf_seid, &dl(5000)), Some(0x30));

        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            11,
            &[
                (pfcp_ie::CREATE_FAR, far_body(0x31, 0x02)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x31, 50, 0, &[bid_filter_2392(7, Some(&at(6000)))], 0x31),
                ),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(
            ul_pdr_2392(&dp, upf_seid, &ul(6000)),
            Some(0x31),
            "uplink, new"
        );
        assert_eq!(
            dl_far_2392(&dp, upf_seid, &dl(6000)),
            Some(0x30),
            "PDR 0x30 follows the redefinition"
        );
        assert_eq!(
            dl_far_2392(&dp, upf_seid, &dl(5000)),
            None,
            "and no longer applies its own first definition"
        );
    }

    /// **TS 29.244 §5.2.1A.3, one ID defined twice in one message.** Two PDRs of
    /// one modification giving SDF Filter ID 8 different Flow Descriptions ask for
    /// one filter with two definitions: refused with "Rule creation/modification
    /// Failure" naming the second, nothing applied. The same definition twice is
    /// one filter, and accepted.
    #[tokio::test]
    async fn one_sdf_filter_id_defined_two_ways_in_a_message_is_refused_2392() {
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let at_5000 = "permit out 17 from 198.51.100.1 5000 to assigned";
        let at_6000 = "permit out 17 from 198.51.100.1 6000 to assigned";
        let message = |second: &str| {
            vec![
                (pfcp_ie::CREATE_FAR, far_body(0x32, 0x02)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x32, 50, 1, &[bid_filter_2392(8, Some(at_5000))], 0x32),
                ),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x33, 50, 0, &[bid_filter_2392(8, Some(second))], 0x32),
                ),
            ]
        };
        let resp = modify_2392(&smf, addr, upf_seid, 10, &message(at_6000)).await;
        assert_eq!(
            (response_cause(&resp), failed_rule_id(&resp)),
            (
                PfcpCause::RuleCreationModificationFailure as u8,
                Some(crate::n4_build::FailedRule::Pdr(0x33).encode_value())
            )
        );
        let rules = server.sessions.read().await[&upf_seid].rules.clone();
        assert!(!rules.pdr_ids.contains(&0x32) && !rules.far_ids.contains(&0x32));
        assert!(rx.try_recv().is_err(), "nothing for the data plane");

        let resp = modify_2392(&smf, addr, upf_seid, 11, &message(at_5000)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let packet = ipv4_packet_2392(17, [198, 51, 100, 1], 5000, [10, 45, 0, 42], 40000);
        assert_eq!(dl_far_2392(&dp, upf_seid, &packet), Some(0x32));
    }

    /// **TS 29.244 §5.2.1A.3, an unknown SDF Filter ID.** A PDR naming an SDF Filter
    /// ID the session (or the request) does not define is refused with "Rule
    /// creation/modification Failure" naming the PDR, and nothing is applied
    /// (§6.3.2.3, §6.3.3.3). An ID defined by an establishment is the session's
    /// for later modifications; one no PDR names any more is forgotten.
    #[tokio::test]
    async fn an_unknown_sdf_filter_id_is_refused_2392() {
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let rule_failure = |pdr: u16| {
            (
                PfcpCause::RuleCreationModificationFailure as u8,
                Some(crate::n4_build::FailedRule::Pdr(pdr).encode_value()),
            )
        };
        let at_5000 = "permit out 17 from 198.51.100.1 5000 to assigned";
        let establishment = |filters: Vec<Vec<u8>>| {
            vec![
                (pfcp_ie::CREATE_PDR, pdr_body_on(1, 100, 1, 1, 1, 0x2392)),
                (
                    pfcp_ie::CREATE_PDR,
                    with_ue_2424(sdf_pdr_2392(0x24, 50, 1, &filters, 1), ue_of_teid(0x2392)),
                ),
                (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
                (pfcp_ie::CREATE_QER, qer_body(1, 5)),
                (
                    pfcp_ie::CREATE_URR,
                    urr_body(1, Some(1_000_000), None, None),
                ),
            ]
        };
        // An establishment naming ID 9, which none of its PDRs defines.
        let resp = establish_2394(
            &smf,
            addr,
            20,
            0x2392_0001,
            &establishment(vec![bid_filter_2392(9, None)]),
        )
        .await;
        assert_eq!(
            (response_cause(&resp), failed_rule_id(&resp)),
            rule_failure(0x24)
        );
        assert_eq!(node_id_of(&resp), Some(own_node_id(&server)), "the Node ID");
        assert_eq!(server.sessions.read().await.len(), 1, "no session created");
        assert!(rx.try_recv().is_err(), "nothing for the data plane");

        // One defining ID 7: a later modification names it.
        let resp = establish_2394(
            &smf,
            addr,
            21,
            0x2392_0002,
            &establishment(vec![bid_filter_2392(7, Some(at_5000))]),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let _ = rx.recv().await;
        let other = *server
            .sessions
            .read()
            .await
            .iter()
            .find(|(_, s)| s.smf_seid == 0x2392_0002)
            .expect("the session")
            .0;
        let resp = modify_2392(
            &smf,
            addr,
            other,
            22,
            &[(
                pfcp_ie::CREATE_PDR,
                sdf_pdr_2392(0x26, 60, 1, &[bid_filter_2392(7, None)], 1),
            )],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let _ = rx.recv().await;

        // A modification naming ID 9: refused, nothing applied.
        let to_remote = ipv4_packet_2392(17, [10, 45, 0, 42], 40000, [198, 51, 100, 1], 5000);
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            23,
            &[
                (pfcp_ie::CREATE_FAR, far_body(0x25, 0x02)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x25, 50, 0, &[bid_filter_2392(9, None)], 0x25),
                ),
            ],
        )
        .await;
        assert_eq!(
            (response_cause(&resp), failed_rule_id(&resp)),
            rule_failure(0x25)
        );
        let rules = server.sessions.read().await[&upf_seid].rules.clone();
        assert!(!rules.pdr_ids.contains(&0x25) && !rules.far_ids.contains(&0x25));
        assert!(rx.try_recv().is_err(), "nothing for the data plane");
        assert_eq!(ul_pdr_2392(&dp, upf_seid, &to_remote), Some(1));

        // A definition in a refused modification (its PDR names FAR 0x99, which
        // the session does not hold, #2395) is not kept.
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            30,
            &[(
                pfcp_ie::CREATE_PDR,
                sdf_pdr_2392(0x29, 50, 1, &[bid_filter_2392(5, Some(at_5000))], 0x99),
            )],
        )
        .await;
        assert_eq!(
            (response_cause(&resp), failed_rule_id(&resp)),
            rule_failure(0x29)
        );
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            31,
            &[(
                pfcp_ie::CREATE_PDR,
                sdf_pdr_2392(0x2A, 50, 1, &[bid_filter_2392(5, None)], 1),
            )],
        )
        .await;
        assert_eq!(
            (response_cause(&resp), failed_rule_id(&resp)),
            rule_failure(0x2A)
        );
        assert!(rx.try_recv().is_err(), "nothing for the data plane");

        // ID 7 of a removed PDR no other PDR names is forgotten.
        for (seq, ies) in [
            (
                24,
                vec![(
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x27, 50, 1, &[bid_filter_2392(7, Some(at_5000))], 1),
                )],
            ),
            (25, vec![(pfcp_ie::REMOVE_PDR, remove_body_u16(0x27))]),
        ] {
            let resp = modify_2392(&smf, addr, upf_seid, seq, &ies).await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            apply_next(&mut rx, &dp).await;
        }
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            26,
            &[(
                pfcp_ie::CREATE_PDR,
                sdf_pdr_2392(0x28, 50, 1, &[bid_filter_2392(7, None)], 1),
            )],
        )
        .await;
        assert_eq!(
            (response_cause(&resp), failed_rule_id(&resp)),
            rule_failure(0x28)
        );
    }

    /// The Node ID IE value of a PFCP response, if it carries one.
    fn node_id_of(resp: &[u8]) -> Option<Vec<u8>> {
        let (_, body) = ParsedPfcpHeader::parse(resp).ok()?;
        ParsedIe::find_ie(&ParsedIe::parse_all(body), pfcp_ie::NODE_ID).map(|ie| ie.value.to_vec())
    }

    /// The Node ID IE value `server` answers with (TS 29.244 §8.2.38).
    fn own_node_id(server: &PfcpServer) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&server.local_node_id);
        ParsedIe::find_ie(&ParsedIe::parse_all(&b.build()), pfcp_ie::NODE_ID)
            .expect("a Node ID")
            .value
            .to_vec()
    }

    /// **PR review R1, MINOR 3.** Every Session Establishment Response carries the
    /// Node ID, a refusal too: Table 7.5.3.1-1 makes it mandatory ("M") with no
    /// condition. Refusals for a missing mandatory IE, a malformed CP F-SEID, a
    /// Create PDR with no PDR ID, an SDF filter that cannot be applied (#2394) and a
    /// PDR naming an undefined rule (#2395) each carry the UP function's Node ID;
    /// before, none did.
    #[tokio::test]
    async fn every_establishment_refusal_carries_the_node_id() {
        let (server, smf, addr, _rx, _dp, _upf_seid) = established_session().await;
        let node_id = own_node_id(&server);
        let mut no_f_seid = crate::n4_build::PfcpMessageBuilder::new();
        no_f_seid.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(50, Some(0), 40, &no_f_seid.build()),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::MandatoryIeMissing as u8);
        assert_eq!(
            node_id_of(&resp),
            Some(node_id.clone()),
            "a missing CP F-SEID"
        );

        let mut bad_f_seid = crate::n4_build::PfcpMessageBuilder::new();
        bad_f_seid.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        bad_f_seid.add_tlv(pfcp_ie::F_SEID, &[0x02, 0, 0]);
        bad_f_seid.add_tlv(pfcp_ie::CREATE_PDR, &pdr_body_on(1, 100, 1, 1, 1, 0x2397));
        bad_f_seid.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        let resp = exchange(
            &smf,
            addr,
            &encode_pfcp(50, Some(0), 41, &bad_f_seid.build()),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::MandatoryIeIncorrect as u8);
        assert_eq!(
            node_id_of(&resp),
            Some(node_id.clone()),
            "a malformed CP F-SEID"
        );

        let rules = |pdr: Vec<u8>| {
            vec![
                (pfcp_ie::CREATE_PDR, pdr_body_on(1, 100, 1, 1, 1, 0x2397)),
                (pfcp_ie::CREATE_PDR, with_ue_2424(pdr, ue_of_teid(0x2397))),
                (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
                (pfcp_ie::CREATE_QER, qer_body(1, 5)),
                (
                    pfcp_ie::CREATE_URR,
                    urr_body(1, Some(1_000_000), None, None),
                ),
            ]
        };
        let mut no_pdr_id = crate::n4_build::PfcpMessageBuilder::new();
        no_pdr_id.add_u32(pfcp_ie::PRECEDENCE, 50);
        for (n, (what, pdr, cause)) in [
            (
                "a Create PDR with no PDR ID",
                no_pdr_id.build(),
                PfcpCause::MandatoryIeMissing,
            ),
            (
                "an SDF filter that cannot be applied (#2394)",
                sdf_pdr_2392(
                    0x24,
                    50,
                    1,
                    &[sdf_filter_2392(
                        "permit out 17 frm 198.51.100.1 to assigned",
                    )],
                    1,
                ),
                PfcpCause::RuleCreationModificationFailure,
            ),
            (
                "an undefined QER (#2395)",
                referencing_pdr_2395(0x200, 1, 0x200, 1),
                PfcpCause::RuleCreationModificationFailure,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let resp = establish_2394(
                &smf,
                addr,
                42 + n as u32,
                0x2397_0000 + n as u64,
                &rules(pdr),
            )
            .await;
            assert_eq!(response_cause(&resp), cause as u8, "{what}");
            assert_eq!(node_id_of(&resp), Some(node_id.clone()), "{what}");
        }
        let resp = establish_2394(
            &smf,
            addr,
            50,
            0x2397_1000,
            &rules(sdf_pdr_2392(0x24, 50, 1, &[], 1)),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(node_id_of(&resp), Some(node_id), "and the accepted one");
    }

    /// Source guard for the above: a Session Establishment Response is built in two
    /// places only, the accepted one's and `establishment_refusal`'s, so a new
    /// refusal cannot send one without the Node ID.
    #[test]
    fn establishment_responses_are_built_in_two_places() {
        let src = include_str!("pfcp_path.rs");
        let production = &src[..src
            .find("\n#[cfg(test)]\nmod tests {")
            .expect("the tests module")];
        let built = production.matches("self.build_response(\n").count();
        assert!(built > 2, "the guard reads the source it means to");
        let establishment = production
            .split("self.build_response(")
            .skip(1)
            .filter(|call| {
                call.trim_start()
                    .starts_with("pfcp_type::SESSION_ESTABLISHMENT_RESPONSE")
            })
            .count();
        assert_eq!(
            establishment, 2,
            "a Session Establishment Response built outside establishment_refusal: \
             a refusal must carry the Node ID (TS 29.244 Table 7.5.3.1-1)"
        );
    }

    /// A Session Establishment from CP SEID `cp_seid` carrying the `(IE type, body)`
    /// pairs after its Node ID and CP F-SEID; returns the response.
    async fn establish_2394(
        smf: &UdpSocket,
        addr: SocketAddr,
        seq: u32,
        cp_seid: u64,
        ies: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: cp_seid,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        for (t, body) in ies {
            b.add_tlv(*t, body);
        }
        exchange(smf, addr, &encode_pfcp(50, Some(0), seq, &b.build())).await
    }

    /// SDF Filter IE values this UP function cannot apply (#2394), each with what
    /// is wrong with it.
    fn unappliable_filters_2394() -> Vec<(&'static str, Vec<u8>)> {
        let mut truncated = sdf_filter_2392("permit out 17 from 198.51.100.1 to assigned");
        truncated.truncate(truncated.len() - 3);
        let mut with_ttc = sdf_filter_2392("permit out 17 from 198.51.100.1 to assigned");
        with_ttc[0] |= 0x02; // TTC
        with_ttc.extend_from_slice(&[0xb8, 0xfc]); // ToS Traffic Class
        vec![
            (
                "a Flow Description that does not compile",
                sdf_filter_2392("permit out 17 frm 198.51.100.1 to assigned"),
            ),
            (
                "'to' before 'from' (compiling it panicked)",
                sdf_filter_2392("permit out 17 to assigned from 198.51.100.1"),
            ),
            (
                "an option (TS 29.212 §5.4.2: none), which was ignored",
                sdf_filter_2392("permit out 6 from 198.51.100.1 to assigned established"),
            ),
            (
                "a port list (TS 29.212 §5.4.2: a port number or a port range)",
                sdf_filter_2392("permit out 17 from 198.51.100.1 5000,6000-6010 to assigned"),
            ),
            (
                "an IPv4 and an IPv6 address (a rule matching nothing)",
                sdf_filter_2392("permit out 17 from 2001:db8::1 to 10.45.0.42"),
            ),
            (
                "port 0 (it was read as any port)",
                sdf_filter_2392("permit out 17 from 198.51.100.1 0 to assigned"),
            ),
            ("no Flow Description (FD clear)", vec![0x00, 0x00]),
            ("a Flow Description past the IE's end", truncated),
            ("a ToS Traffic Class to match", with_ttc),
        ]
    }

    /// **#2394.** An establishment with a Create PDR whose SDF filter cannot be
    /// applied is refused with "Rule creation/modification Failure" naming the PDR
    /// (TS 29.244 §6.3.2.3: "discard all the received rules and not create any
    /// PFCP session context"): no session, nothing for the data plane, its TEID
    /// free. Before, the PDR was installed with the filter left out and matched
    /// every downlink packet of the session at its precedence.
    #[tokio::test]
    async fn an_establishment_with_an_unappliable_sdf_filter_is_refused_2394() {
        let (server, smf, addr, mut rx, _dp, _upf_seid) = established_session().await;
        let good = sdf_filter_2392("permit out 17 from 198.51.100.1 5000 to assigned");
        for (n, (what, bad)) in unappliable_filters_2394().into_iter().enumerate() {
            let seq = 20 + n as u32;
            let resp = establish_2394(
                &smf,
                addr,
                seq,
                0x2394_0000 + n as u64,
                &[
                    (pfcp_ie::CREATE_PDR, pdr_body_on(1, 100, 1, 1, 1, 0x2394)),
                    (
                        pfcp_ie::CREATE_PDR,
                        with_ue_2424(
                            sdf_pdr_2392(0x24, 50, 1, &[good.clone(), bad], 1),
                            ue_of_teid(0x2394),
                        ),
                    ),
                    (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
                    (pfcp_ie::CREATE_QER, qer_body(1, 5)),
                    (
                        pfcp_ie::CREATE_URR,
                        urr_body(1, Some(1_000_000), None, None),
                    ),
                ],
            )
            .await;
            assert_eq!(
                (response_cause(&resp), failed_rule_id(&resp)),
                (
                    PfcpCause::RuleCreationModificationFailure as u8,
                    Some(crate::n4_build::FailedRule::Pdr(0x24).encode_value())
                ),
                "{what}"
            );
            assert_eq!(
                node_id_of(&resp),
                Some(own_node_id(&server)),
                "{what}: the Node ID (Table 7.5.3.1-1)"
            );
            assert_eq!(
                server.sessions.read().await.len(),
                1,
                "{what}: no session created, the fixture's only"
            );
            assert!(rx.try_recv().is_err(), "{what}: nothing for the data plane");
        }
        // Its TEID went back: the same establishment with good filters takes it.
        let resp = establish_2394(
            &smf,
            addr,
            40,
            0x2394_1000,
            &[
                (pfcp_ie::CREATE_PDR, pdr_body_on(1, 100, 1, 1, 1, 0x2394)),
                (
                    pfcp_ie::CREATE_PDR,
                    with_ue_2424(sdf_pdr_2392(0x24, 50, 1, &[good], 1), ue_of_teid(0x2394)),
                ),
                (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
                (pfcp_ie::CREATE_QER, qer_body(1, 5)),
                (
                    pfcp_ie::CREATE_URR,
                    urr_body(1, Some(1_000_000), None, None),
                ),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// A socket on GTP-U port 2152 of a free loopback address, `127.59.x.1` where the
    /// host has them (Linux), else `127.0.0.1`.
    async fn gtpu_peer_2759() -> (UdpSocket, Ipv4Addr) {
        let addresses = (1..=254u8).map(|x| Ipv4Addr::new(127, 59, x, 1));
        for ip in addresses.chain([Ipv4Addr::LOCALHOST]) {
            if let Ok(s) = UdpSocket::bind((ip, crate::data_plane::GTPU_PORT)).await {
                return (s, ip);
            }
        }
        panic!("no free loopback address on port 2152");
    }

    /// **#2759.** The session an MB-SMF establishes over N4mb (the message as
    /// `nextgcore-mbsmfd`'s `build_establishment_request` builds it): one PDR on
    /// an F-TEID, Access to Access, with no UE address. It is installed and its
    /// G-PDUs are sent on. Before, it was answered success, nothing was installed
    /// and every G-PDU got an Error Indication.
    #[tokio::test]
    async fn a_relay_session_without_a_ue_address_forwards_2759() {
        use nextgcore_pfcp::message::{PfcpMessage, SessionEstablishmentRequest};
        use nextgcore_pfcp::types as pt;
        let (server, smf, addr, mut rx, _dp, _seid) = established_session().await;
        let (peer, peer_ip) = gtpu_peer_2759().await;
        let mut dp = crate::data_plane::DataPlane::new(Arc::new(AtomicBool::new(false)));
        let gtpu = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        dp.gtpu_socket = Some(Arc::new(gtpu));

        let mut pdi = pt::Pdi::new(pt::SourceInterface::Access);
        pdi.local_f_teid = Some(pt::FTeid::new_ipv4(0x2759, [127, 0, 0, 4]));
        let mut pdr = pt::CreatePdr::new(1, 100, pdi);
        pdr.far_id = Some(1);
        let mut far = pt::CreateFar::new(1, pt::ApplyAction::forward());
        let mut fp = pt::ForwardingParameters::new(pt::DestinationInterface::Access);
        fp.outer_header_creation = Some(pt::OuterHeaderCreation::new_gtpu_ipv4(
            0xc7e1d,
            peer_ip.octets(),
        ));
        far.forwarding_parameters = Some(fp);
        let mut req = SessionEstablishmentRequest::new(
            pt::NodeId::new_ipv4([127, 0, 0, 9]),
            pt::FSeid::new_ipv4(0x2759, [127, 0, 0, 9]),
        );
        req.create_pdrs.push(pdr);
        req.create_fars.push(far);
        let mut body = bytes::BytesMut::new();
        PfcpMessage::SessionEstablishmentRequest(req).encode_body(&mut body);

        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 30, &body)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert_eq!(server.sessions.read().await.len(), 2);
        let event = rx.recv().await.expect("SessionEstablished");
        crate::handle_pfcp_session_event(&dp, event).await;
        assert!(dp.sessions.find_by_ul_teid(0x2759).is_some(), "installed");

        // One G-PDU with an IPv4 packet to the group.
        let inner = ipv4_packet_2392(17, [10, 9, 8, 7], 4000, [239, 1, 2, 3], 5000);
        let mut gpdu = vec![0x30, 0xff];
        gpdu.extend_from_slice(&(inner.len() as u16).to_be_bytes());
        gpdu.extend_from_slice(&0x2759u32.to_be_bytes());
        gpdu.extend_from_slice(&inner);
        let from = "127.0.0.1:9".parse().unwrap();
        dp.handle_uplink_packet(&gpdu, from, -1).await;
        let mut buf = [0u8; 2048];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .expect("the G-PDU is sent on")
                .unwrap();
        assert_eq!(buf[1], 0xff, "a G-PDU");
        assert_eq!(buf[4..8], 0xc7e1du32.to_be_bytes(), "on the FAR's TEID");
        assert!(buf[..n].ends_with(&inner), "the packet unchanged");
        assert_eq!(dp.stats.dl_packets.load(Ordering::Relaxed), 1);

        // The relay obeys the PDR's QER: with the downlink gate closed, nothing goes on.
        let session = dp.sessions.find_by_ul_teid(0x2759).unwrap();
        let mut qer = crate::data_plane::DataPlaneQer::new(9);
        qer.dl_gate_open = false;
        session.qers.write().unwrap().insert(9, qer);
        session.pdrs.write().unwrap()[0].qer_ids = vec![9].into();
        dp.handle_uplink_packet(&gpdu, from, -1).await;
        assert_eq!(dp.stats.dl_packets.load(Ordering::Relaxed), 1, "gated");
    }

    /// **#2759.** An establishment with no UE address and a PDR with no F-TEID: no
    /// packet could match the PDR, so it is refused naming it (TS 29.244 §6.3.2.3).
    #[tokio::test]
    async fn a_pdr_no_packet_can_be_found_for_is_refused_2759() {
        let (server, smf, addr, mut rx, _dp, _seid) = established_session().await;
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 1); // Core
        let mut pdr = crate::n4_build::PfcpMessageBuilder::new();
        pdr.add_pdr_id(0x24);
        pdr.add_u32(pfcp_ie::PRECEDENCE, 50);
        pdr.add_tlv(pfcp_ie::PDI, &pdi.build());
        pdr.add_u32(pfcp_ie::FAR_ID, 1);
        let resp = establish_2394(
            &smf,
            addr,
            30,
            0x2759_0001,
            &[
                (pfcp_ie::CREATE_PDR, pdr.build()),
                (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
            ],
        )
        .await;
        assert_eq!(
            (response_cause(&resp), failed_rule_id(&resp)),
            (
                PfcpCause::RuleCreationModificationFailure as u8,
                Some(crate::n4_build::FailedRule::Pdr(0x24).encode_value())
            )
        );
        assert_eq!(server.sessions.read().await.len(), 1, "no session");
        assert!(rx.try_recv().is_err(), "nothing for the data plane");
    }

    /// The rule IE body `rule` with the IE `extra` added, inside its grouped IE
    /// `inner` if one is named (which is added when `rule` has none).
    fn with_ie_2756(rule: &[u8], inner: Option<u16>, extra: u16) -> Vec<u8> {
        // An empty IE of the type 0x0102, for the grouped ones of which the content is read.
        const EXTRA: [u8; 4] = [1, 2, 0, 0];
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        let mut done = false;
        for ie in ParsedIe::parse_all(rule) {
            let mut value = ie.value.clone();
            if inner == Some(ie.ie_type) {
                let mut e = crate::n4_build::PfcpMessageBuilder::new();
                e.add_tlv(extra, &EXTRA);
                value.extend_from_slice(&e.build());
                done = true;
            }
            b.add_tlv(ie.ie_type, &value);
        }
        if !done {
            let mut e = crate::n4_build::PfcpMessageBuilder::new();
            if inner == Some(pfcp_ie::PDI) {
                e.add_u8(pfcp_ie::SOURCE_INTERFACE, 1);
            }
            e.add_tlv(extra, &EXTRA);
            match inner {
                Some(inner) => b.add_tlv(inner, &e.build()),
                None => b.add_tlv(extra, &EXTRA),
            };
        }
        b.build()
    }

    /// **#2756.** Each IE of a Create PDR, FAR or URR that this UP function does
    /// not apply refuses the establishment with cause 73 naming the rule (TS
    /// 29.244 §6.3.2.3), and creates nothing. Before, it was passed over: a PDR
    /// with an Application ID matched all traffic, and the CP function was told
    /// the rule is applied.
    #[tokio::test]
    async fn an_establishment_with_an_unapplied_ie_is_refused_2756() {
        use crate::n4_build::FailedRule;
        let (server, smf, addr, mut rx, _dp, _upf_seid) = established_session().await;
        let rules = |bad: Option<(u16, Option<u16>, u16)>| -> Vec<(u16, Vec<u8>)> {
            let ue = with_ue_2424(sdf_pdr_2392(0x24, 50, 1, &[], 1), ue_of_teid(0x2756));
            [
                (pfcp_ie::CREATE_PDR, ue),
                (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
                (pfcp_ie::CREATE_QER, qer_body(1, 5)),
                (
                    pfcp_ie::CREATE_URR,
                    urr_body(1, Some(1_000_000), None, None),
                ),
            ]
            .into_iter()
            .map(|(t, body)| match bad {
                Some((rule, inner, extra)) if rule == t => (t, with_ie_2756(&body, inner, extra)),
                _ => (t, body),
            })
            .collect()
        };
        let mut seq = 20;
        for (create, _, inner, extra, name) in crate::unapplied_ie::refused_for_test() {
            seq += 1;
            let failed = match create {
                pfcp_ie::CREATE_PDR => FailedRule::Pdr(0x24),
                pfcp_ie::CREATE_FAR => FailedRule::Far(1),
                _ => FailedRule::Urr(1),
            };
            let resp = establish_2394(
                &smf,
                addr,
                seq,
                0x2756_0000 + u64::from(seq),
                &rules(Some((create, inner.map(|i| i.0), extra))),
            )
            .await;
            assert_eq!(
                (response_cause(&resp), failed_rule_id(&resp)),
                (
                    PfcpCause::RuleCreationModificationFailure as u8,
                    Some(failed.encode_value())
                ),
                "{name} in IE {create}"
            );
            assert_eq!(server.sessions.read().await.len(), 1, "{name}: no session");
            assert!(rx.try_recv().is_err(), "{name}: nothing for the data plane");
        }
        // RAT Type (275) in the PDR is not applied either, but changes no packet.
        let resp = establish_2394(
            &smf,
            addr,
            seq + 1,
            0x2756_1000,
            &rules(Some((pfcp_ie::CREATE_PDR, None, 275))),
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// **#2756.** The same for a modification, creating or updating the rule: it
    /// is refused and changes nothing (TS 29.244 §6.3.3.3).
    #[tokio::test]
    async fn a_modification_with_an_unapplied_ie_changes_nothing_2756() {
        use crate::n4_build::FailedRule;
        let (server, smf, addr, mut rx, _dp, upf_seid) = established_session().await;
        let mut held_pdr = crate::n4_build::PfcpMessageBuilder::new();
        held_pdr.add_pdr_id(1);
        let held_pdr = held_pdr.build();
        let mut seq = 20;
        for (create, update, inner, extra, name) in crate::unapplied_ie::refused_for_test() {
            let (new, held, new_id, held_id) = match create {
                pfcp_ie::CREATE_PDR => (
                    sdf_pdr_2392(0x25, 50, 1, &[], 1),
                    held_pdr.clone(),
                    FailedRule::Pdr(0x25),
                    FailedRule::Pdr(1),
                ),
                pfcp_ie::CREATE_FAR => (
                    far_body(0x25, 0x02),
                    far_body(1, 0x02),
                    FailedRule::Far(0x25),
                    FailedRule::Far(1),
                ),
                _ => (
                    urr_body(0x25, Some(1_000_000), None, None),
                    urr_body(1, Some(1_000_000), None, None),
                    FailedRule::Urr(0x25),
                    FailedRule::Urr(1),
                ),
            };
            for (rule, body, inner, failed) in [
                (create, new, inner.map(|i| i.0), new_id),
                (update, held, inner.map(|i| i.1), held_id),
            ] {
                seq += 1;
                let ies = [(rule, with_ie_2756(&body, inner, extra))];
                let resp = modify_2392(&smf, addr, upf_seid, seq, &ies).await;
                // Deactivate Predefined Rules, Update Duplicating Parameters and the
                // like belong to one of the two only; both are refused alike.
                assert_eq!(
                    (response_cause(&resp), failed_rule_id(&resp)),
                    (
                        PfcpCause::RuleCreationModificationFailure as u8,
                        Some(failed.encode_value())
                    ),
                    "{name} in IE {rule}"
                );
                assert!(rx.try_recv().is_err(), "{name}: nothing for the data plane");
            }
            let sessions = server.sessions.read().await;
            let rules = &sessions[&upf_seid].rules;
            assert!(!rules.pdr_ids.contains(&0x25), "{name}: PDR not created");
            assert!(!rules.far_ids.contains(&0x25), "{name}: FAR not created");
            assert!(!rules.urr_ids.contains(&0x25), "{name}: URR not created");
        }
    }

    /// A Create or Update URR body with URR `id` and `ies`.
    fn urr_with_3626(id: u32, ies: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::URR_ID, id);
        for (t, value) in ies {
            b.add_tlv(*t, value);
        }
        b.build()
    }

    fn volume_quota_3626(bytes: u64) -> (u16, Vec<u8>) {
        let value = [&[1][..], &bytes.to_be_bytes()].concat();
        (pfcp_ie::VOLUME_QUOTA, value)
    }

    /// **#3626** (TS 29.244 Tables 7.5.2.4-1 and 7.5.4.4-1). The FAR ID and the Exempted SDF
    /// Filters for Quota Action over N4: an Update URR changes those that it carries, the filters
    /// all at once, and a quota alone leaves them.
    #[tokio::test]
    async fn the_quota_action_comes_over_n4_3626() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let tun = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap();
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(&tun);
        let flow = |ip: &str| {
            let filter = sdf_filter_2392(&format!("permit out 17 from {ip} to assigned"));
            (pfcp_ie::SDF_FILTER, filter)
        };
        let far = |id: u32| (pfcp_ie::FAR_ID, id.to_be_bytes().to_vec());
        // What becomes of an uplink packet to each of the three: `None` when it is forwarded.
        let fates = || async {
            let mut fates = Vec::new();
            for last in [1, 2, 3] {
                let ip = ipv4_packet_2392(17, [10, 45, 0, 42], 1, [198, 51, 100, last], 2);
                let gpdu = crate::data_plane::encapsulate_dl_gpdu(&ip, 0x1234, None);
                let dropped = |r| dp.stats.drops(r);
                use crate::data_plane::DropReason::{FarDrop, QuotaExhausted};
                let before = (dropped(FarDrop), dropped(QuotaExhausted));
                dp.handle_uplink_packet(&gpdu, addr, fd).await;
                let after = (dropped(FarDrop), dropped(QuotaExhausted));
                fates.push(match (after.0 - before.0, after.1 - before.1) {
                    (1, 0) => Some(FarDrop),
                    (0, 1) => Some(QuotaExhausted),
                    _ => None,
                });
            }
            fates
        };
        use crate::data_plane::DropReason::{FarDrop, QuotaExhausted};
        let steps = [
            (
                "a FAR that the session does not hold",
                vec![],
                vec![volume_quota_3626(0), far(20), flow("198.51.100.1")],
                [None, Some(QuotaExhausted), Some(QuotaExhausted)],
            ),
            (
                "the FAR is created",
                vec![(pfcp_ie::CREATE_FAR, far_body(20, 0x01))],
                vec![],
                [None, Some(FarDrop), Some(FarDrop)],
            ),
            (
                "other filters",
                vec![],
                vec![flow("198.51.100.2"), flow("198.51.100.3")],
                [Some(FarDrop), None, None],
            ),
            ("a quota", vec![], vec![volume_quota_3626(9999)], [None; 3]),
            (
                "none again",
                vec![],
                vec![volume_quota_3626(0)],
                [Some(FarDrop), None, None],
            ),
        ];
        for (n, (what, mut ies, urr, expected)) in steps.into_iter().enumerate() {
            ies.push((pfcp_ie::UPDATE_URR, urr_with_3626(1, &urr)));
            let resp = modify_2392(&smf, addr, upf_seid, 20 + n as u32, &ies).await;
            assert_eq!(
                response_cause(&resp),
                PfcpCause::RequestAccepted as u8,
                "{what}"
            );
            apply_next(&mut rx, &dp).await;
            assert_eq!(fates().await, expected, "{what}");
        }

        // A FAR that buffers: the message with the quota lets the packet go.
        let buffer = (pfcp_ie::UPDATE_FAR, far_body(20, 0x04));
        let quota = urr_with_3626(1, &[volume_quota_3626(9999)]);
        let quota = (pfcp_ie::UPDATE_URR, quota);
        let forwarded = || dp.stats.ul_packets.load(Ordering::Relaxed);
        for (seq, ie, buffered) in [(30, buffer, 1), (31, quota, 0)] {
            let before = forwarded();
            let resp = modify_2392(&smf, addr, upf_seid, seq, &[ie]).await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            apply_next(&mut rx, &dp).await;
            if buffered == 1 {
                fates().await;
                assert_eq!(forwarded(), before + 2);
            } else {
                assert_eq!(forwarded(), before + 1);
            }
            assert_eq!(dp.dl_buffers.len(upf_seid), buffered);
        }
    }

    /// A Create or Update FAR body with `parameters` in its (Update) Forwarding Parameters.
    fn far_with_3626(id: u32, grouped: u16, parameters: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut inner = crate::n4_build::PfcpMessageBuilder::new();
        for (t, value) in parameters {
            inner.add_tlv(*t, value);
        }
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_u32(pfcp_ie::FAR_ID, id);
        if grouped == pfcp_ie::FORWARDING_PARAMETERS {
            b.add_tlv(pfcp_ie::APPLY_ACTION, &[0x02]);
        }
        b.add_tlv(grouped, &inner.build());
        b.build()
    }

    /// **#3626** (TS 29.244 Tables 7.5.2.3-2 and 7.5.4.3-2, §8.2.20). The URL comes in a Create
    /// FAR, of an establishment and of a modification. An Update FAR changes it, leaves it, or
    /// takes it away.
    #[tokio::test]
    async fn the_redirect_information_comes_over_n4_3626() {
        use crate::redirect::tests::information;
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let to_access = || (pfcp_ie::DESTINATION_INTERFACE, vec![0]);
        let url = |url: &str| {
            (
                pfcp_ie::REDIRECT_INFORMATION,
                information(2, url.as_bytes()),
            )
        };
        let created = |id, u| {
            let far = far_with_3626(id, pfcp_ie::FORWARDING_PARAMETERS, &[to_access(), url(u)]);
            (pfcp_ie::CREATE_FAR, far)
        };
        let updated = |ies: &[(u16, Vec<u8>)]| {
            let far = far_with_3626(20, pfcp_ie::UPDATE_FORWARDING_PARAMETERS, ies);
            (pfcp_ie::UPDATE_FAR, far)
        };
        let gone = || (pfcp_ie::REDIRECT_INFORMATION, Vec::new());
        for (n, (ie, expected)) in [
            (created(20, "http://a/"), Some("http://a/")),
            (updated(&[to_access()]), Some("http://a/")),
            (updated(&[url("https://b/")]), Some("https://b/")),
            (updated(&[gone()]), None),
            (updated(&[url("http://c/")]), Some("http://c/")),
        ]
        .into_iter()
        .enumerate()
        {
            let resp = modify_2392(&smf, addr, upf_seid, 20 + n as u32, &[ie]).await;
            assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
            apply_next(&mut rx, &dp).await;
            let session = dp.sessions.find_by_seid(upf_seid).unwrap();
            let fars = session.fars.read().unwrap();
            assert_eq!(fars[&20].redirect.as_deref(), expected, "step {n}");
            assert_eq!(fars[&20].destination_interface, 0);
        }
        let rules = [
            (pfcp_ie::CREATE_PDR, pdr_body_on(1, 100, 1, 1, 7, 0x3626)),
            created(1, "http://a/"),
            (pfcp_ie::CREATE_QER, qer_body(1, 5)),
            (
                pfcp_ie::CREATE_URR,
                urr_with_3626(7, &[volume_quota_3626(0)]),
            ),
        ];
        let resp = establish_2394(&smf, addr, 40, 0x3626, &rules).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let session = dp.sessions.find_by_ul_teid(0x3626).unwrap();
        let far = session.fars.read().unwrap()[&1].clone();
        assert_eq!(far.redirect.as_deref(), Some("http://a/"));
    }

    /// **#3626** (TS 29.244 §6.3.2.3, §6.3.3.3). A destination that this UPF cannot redirect to
    /// refuses the message and names the FAR; nothing of it is applied.
    #[tokio::test]
    async fn a_redirection_that_cannot_be_applied_is_refused_3626() {
        use crate::redirect::tests::information;
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let mut seq = 20;
        for bad in [
            information(0, b"192.0.2.1"),
            information(3, b"sip:a@b"),
            information(2, b"http://a/\r\nX: y"),
            vec![2, 0, 9],
        ] {
            for (ie, grouped, id) in [
                (pfcp_ie::CREATE_FAR, pfcp_ie::FORWARDING_PARAMETERS, 20),
                (
                    pfcp_ie::UPDATE_FAR,
                    pfcp_ie::UPDATE_FORWARDING_PARAMETERS,
                    1,
                ),
            ] {
                seq += 1;
                let ies = [(pfcp_ie::REDIRECT_INFORMATION, bad.clone())];
                let far = [(ie, far_with_3626(id, grouped, &ies))];
                let resp = modify_2392(&smf, addr, upf_seid, seq, &far).await;
                assert_eq!(
                    (response_cause(&resp), failed_rule_id(&resp)),
                    (
                        PfcpCause::RuleCreationModificationFailure as u8,
                        Some(crate::n4_build::FailedRule::Far(id).encode_value())
                    ),
                    "{bad:?}"
                );
            }
        }
        // An Update FAR takes it away with an empty IE, a Create FAR has nothing to take away.
        let empty = [(pfcp_ie::REDIRECT_INFORMATION, Vec::new())];
        let far = far_with_3626(20, pfcp_ie::FORWARDING_PARAMETERS, &empty);
        let far = [(pfcp_ie::CREATE_FAR, far)];
        let resp = modify_2392(&smf, addr, upf_seid, seq + 1, &far).await;
        assert_ne!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert!(rx.try_recv().is_err(), "nothing for the data plane");
        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        let fars = session.fars.read().unwrap();
        assert!(!fars.contains_key(&20) && fars[&1].redirect.is_none());
    }

    /// **#3626**. The same in a Create URR, of an establishment and of a modification.
    #[tokio::test]
    async fn a_new_urr_has_its_quota_action_3626() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let filter = sdf_filter_2392("permit out 17 from 198.51.100.1 to assigned");
        let ies = [
            volume_quota_3626(0),
            (pfcp_ie::FAR_ID, vec![0, 0, 0, 20]),
            (pfcp_ie::SDF_FILTER, filter),
        ];
        let urr = (pfcp_ie::CREATE_URR, urr_with_3626(7, &ies));
        let resp = modify_2392(&smf, addr, upf_seid, 20, std::slice::from_ref(&urr)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let resp = establish_2394(
            &smf,
            addr,
            21,
            0x3626,
            &[
                (pfcp_ie::CREATE_PDR, pdr_body_on(1, 100, 1, 1, 7, 0x3626)),
                (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
                (pfcp_ie::CREATE_QER, qer_body(1, 5)),
                urr,
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let established = dp.sessions.find_by_ul_teid(0x3626).unwrap();
        let modified = dp.sessions.find_by_seid(upf_seid).unwrap();
        for session in [established, modified] {
            assert_eq!(session.missing_quota_fars(), [(7, 20)]);
            let shown = format!("{:?}", session.urrs.read().unwrap()[&7]);
            assert_eq!(shown.matches("IpfwRule {").count(), 2, "{shown}");
        }
    }

    /// **#3626** (TS 29.244 §6.3.2.3, §6.3.3.3). An Exempted SDF Filter that cannot be applied
    /// refuses the message and names the URR, and so does a FAR ID that is too short.
    #[tokio::test]
    async fn a_quota_action_that_cannot_be_applied_is_refused_3626() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let mut seq = 20;
        for (what, bad) in unappliable_filters_2394() {
            let ies = [volume_quota_3626(0), (pfcp_ie::SDF_FILTER, bad)];
            for (ie, id) in [(pfcp_ie::CREATE_URR, 7), (pfcp_ie::UPDATE_URR, 1)] {
                seq += 1;
                let urr = [(ie, urr_with_3626(id, &ies))];
                let resp = modify_2392(&smf, addr, upf_seid, seq, &urr).await;
                assert_eq!(
                    (response_cause(&resp), failed_rule_id(&resp)),
                    (
                        PfcpCause::RuleCreationModificationFailure as u8,
                        Some(crate::n4_build::FailedRule::Urr(id).encode_value())
                    ),
                    "{what}"
                );
            }
            seq += 1;
            let rules = [
                (pfcp_ie::CREATE_PDR, pdr_body_on(1, 100, 1, 1, 7, 0x3626)),
                (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
                (pfcp_ie::CREATE_QER, qer_body(1, 5)),
                (pfcp_ie::CREATE_URR, urr_with_3626(7, &ies)),
            ];
            let resp = establish_2394(&smf, addr, seq, 0x3626, &rules).await;
            assert_eq!(
                (response_cause(&resp), failed_rule_id(&resp)),
                (
                    PfcpCause::RuleCreationModificationFailure as u8,
                    Some(crate::n4_build::FailedRule::Urr(7).encode_value())
                ),
                "{what}"
            );
        }
        let short = [volume_quota_3626(0), (pfcp_ie::FAR_ID, vec![0, 20])];
        let urr = [(pfcp_ie::UPDATE_URR, urr_with_3626(1, &short))];
        let resp = modify_2392(&smf, addr, upf_seid, seq + 1, &urr).await;
        assert_ne!(response_cause(&resp), PfcpCause::RequestAccepted as u8);

        assert!(rx.try_recv().is_err(), "nothing for the data plane");
        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        let urrs = session.urrs.read().unwrap();
        assert_eq!(urrs.len(), 1);
        assert_eq!(urrs[&1].volume_quota_total(), None);
    }

    /// **#2394.** A modification creating, or updating with a new PDI, a PDR whose
    /// SDF filter cannot be applied is refused naming the PDR, and changes
    /// nothing (§6.3.3.3): the session's rules and its data plane are as before.
    #[tokio::test]
    async fn a_modification_with_an_unappliable_sdf_filter_changes_nothing_2394() {
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let ue = [10, 45, 0, 42];
        let to_remote = ipv4_packet_2392(17, ue, 40000, [198, 51, 100, 1], 5000);
        let mut seq = 20;
        for (what, bad) in unappliable_filters_2394() {
            // A Create PDR (with the FAR it uses, which must not be created either).
            seq += 1;
            let resp = modify_2392(
                &smf,
                addr,
                upf_seid,
                seq,
                &[
                    (pfcp_ie::CREATE_FAR, far_body(0x25, 0x02)),
                    (
                        pfcp_ie::CREATE_PDR,
                        sdf_pdr_2392(0x25, 50, 1, std::slice::from_ref(&bad), 0x25),
                    ),
                ],
            )
            .await;
            assert_eq!(
                (response_cause(&resp), failed_rule_id(&resp)),
                (
                    PfcpCause::RuleCreationModificationFailure as u8,
                    Some(crate::n4_build::FailedRule::Pdr(0x25).encode_value())
                ),
                "Create PDR, {what}"
            );
            // An Update PDR replacing PDR 1's PDI with one carrying the filter.
            let mut update = crate::n4_build::PfcpMessageBuilder::new();
            let created = sdf_pdr_2392(1, 100, 0, &[bad], 1);
            let ies = ParsedIe::parse_all(&created);
            update.add_pdr_id(1);
            update.add_tlv(
                pfcp_ie::PDI,
                &ParsedIe::find_ie(&ies, pfcp_ie::PDI).unwrap().value,
            );
            seq += 1;
            let resp = modify_2392(
                &smf,
                addr,
                upf_seid,
                seq,
                &[(pfcp_ie::UPDATE_PDR, update.build())],
            )
            .await;
            assert_eq!(
                (response_cause(&resp), failed_rule_id(&resp)),
                (
                    PfcpCause::RuleCreationModificationFailure as u8,
                    Some(crate::n4_build::FailedRule::Pdr(1).encode_value())
                ),
                "Update PDR, {what}"
            );

            let sessions = server.sessions.read().await;
            let rules = &sessions[&upf_seid].rules;
            assert!(!rules.pdr_ids.contains(&0x25), "{what}: PDR not created");
            assert!(!rules.far_ids.contains(&0x25), "{what}: nor its FAR");
            drop(sessions);
            assert!(rx.try_recv().is_err(), "{what}: nothing for the data plane");
            assert_eq!(
                ul_pdr_2392(&dp, upf_seid, &to_remote),
                Some(1),
                "{what}: PDR 1 unchanged, still matching the UE's uplink"
            );
        }
    }

    /// A Create PDR body: Core PDR `pdr_id` at precedence 101 toward the UE, on an
    /// SDF filter, naming FAR `far_id`, QER `qer_id` and URR `urr_id` (#2395, the
    /// shape of smfd's PCC rule PDR 0x200).
    /// A Create PDR body `pdr` with the UE IPv4 address of its PDI made `ue`:
    /// a test's second session names its own (#2424).
    fn with_ue_2424(pdr: Vec<u8>, ue: Ipv4Addr) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        for ie in ParsedIe::parse_all(&pdr) {
            if ie.ie_type != pfcp_ie::PDI {
                b.add_tlv(ie.ie_type, &ie.value);
                continue;
            }
            let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
            for inner in ParsedIe::parse_all(&ie.value) {
                if inner.ie_type == pfcp_ie::UE_IP_ADDRESS {
                    assert_eq!(inner.value.len(), 5, "an IPv4-only UE IP Address");
                    pdi.add_tlv(
                        inner.ie_type,
                        &[&inner.value[..1], &ue.octets()[..]].concat(),
                    );
                } else {
                    pdi.add_tlv(inner.ie_type, &inner.value);
                }
            }
            b.add_tlv(pfcp_ie::PDI, &pdi.build());
        }
        b.build()
    }

    fn referencing_pdr_2395(pdr_id: u16, far_id: u32, qer_id: u32, urr_id: u32) -> Vec<u8> {
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        for ie in ParsedIe::parse_all(&sdf_pdr_2392(
            pdr_id,
            101,
            1,
            &[sdf_filter_2392(
                "permit out 17 from 198.51.100.1 5000 to assigned",
            )],
            far_id,
        )) {
            b.add_tlv(ie.ie_type, &ie.value);
        }
        b.add_u32(pfcp_ie::QER_ID, qer_id);
        b.add_u32(pfcp_ie::URR_ID, urr_id);
        b.build()
    }

    /// **#2395.** An establishment whose Create PDR names a QER (or FAR, or URR)
    /// that no Create QER (FAR, URR) of the request defines is refused with "Rule
    /// creation/modification Failure" naming the PDR, and creates no session
    /// (TS 29.244 §6.3.2.3). Before, the PDR was installed and ran unpoliced:
    /// `check_qer_gates` skips a QER ID the session does not hold.
    #[tokio::test]
    async fn an_establishment_naming_an_undefined_rule_is_refused_2395() {
        let (server, smf, addr, mut rx, _dp, _upf_seid) = established_session().await;
        let base = |pdr: Vec<u8>| {
            vec![
                (pfcp_ie::CREATE_PDR, pdr_body_on(1, 100, 1, 1, 1, 0x2395)),
                (pfcp_ie::CREATE_PDR, with_ue_2424(pdr, ue_of_teid(0x2395))),
                (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
                (pfcp_ie::CREATE_QER, qer_body(1, 5)),
                (
                    pfcp_ie::CREATE_URR,
                    urr_body(1, Some(1_000_000), None, None),
                ),
            ]
        };
        for (n, (what, pdr)) in [
            ("an undefined QER", referencing_pdr_2395(0x200, 1, 0x200, 1)),
            ("an undefined FAR", referencing_pdr_2395(0x200, 0x200, 1, 1)),
            ("an undefined URR", referencing_pdr_2395(0x200, 1, 1, 0x200)),
        ]
        .into_iter()
        .enumerate()
        {
            let resp = establish_2394(
                &smf,
                addr,
                20 + n as u32,
                0x2395_0000 + n as u64,
                &base(pdr),
            )
            .await;
            assert_eq!(
                (response_cause(&resp), failed_rule_id(&resp)),
                (
                    PfcpCause::RuleCreationModificationFailure as u8,
                    Some(crate::n4_build::FailedRule::Pdr(0x200).encode_value())
                ),
                "{what}"
            );
            assert_eq!(
                node_id_of(&resp),
                Some(own_node_id(&server)),
                "{what}: the Node ID (Table 7.5.3.1-1)"
            );
            assert_eq!(server.sessions.read().await.len(), 1, "{what}: no session");
            assert!(rx.try_recv().is_err(), "{what}: nothing for the data plane");
        }
        // With its Create QER the same request is accepted, and its TEID was free.
        let mut ies = base(referencing_pdr_2395(0x200, 1, 0x200, 1));
        ies.push((pfcp_ie::CREATE_QER, qer_body(0x200, 5)));
        let resp = establish_2394(&smf, addr, 30, 0x2395_1000, &ies).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// **#2395.** In a modification, a Create PDR or an Update PDR must name rules
    /// the session holds once the message is applied: held before and not removed
    /// by it, or created by it (§6.3.3.3). One naming another is refused naming the
    /// PDR, and nothing of the message is applied.
    #[tokio::test]
    async fn a_modification_naming_an_undefined_rule_changes_nothing_2395() {
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let update_qer = |qer_id: u32| {
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_pdr_id(1);
            b.add_u32(pfcp_ie::QER_ID, qer_id);
            b.build()
        };
        let refused: [(&str, Vec<(u16, Vec<u8>)>, u16); 5] = [
            (
                "a Create PDR naming a QER the session does not hold",
                vec![(
                    pfcp_ie::CREATE_PDR,
                    referencing_pdr_2395(0x200, 1, 0x200, 1),
                )],
                0x200,
            ),
            (
                "a Create PDR naming a FAR the session does not hold",
                vec![(
                    pfcp_ie::CREATE_PDR,
                    referencing_pdr_2395(0x200, 0x200, 1, 1),
                )],
                0x200,
            ),
            (
                "a Create PDR naming a URR the session does not hold",
                vec![(
                    pfcp_ie::CREATE_PDR,
                    referencing_pdr_2395(0x200, 1, 1, 0x200),
                )],
                0x200,
            ),
            (
                "an Update PDR naming a QER the session does not hold",
                vec![(pfcp_ie::UPDATE_PDR, update_qer(0x200))],
                1,
            ),
            (
                "a Create PDR naming a QER the same message removes",
                vec![
                    (pfcp_ie::REMOVE_QER, remove_body_u32(pfcp_ie::QER_ID, 1)),
                    (pfcp_ie::CREATE_PDR, referencing_pdr_2395(0x200, 1, 1, 1)),
                ],
                0x200,
            ),
        ];
        let mut seq = 20;
        for (what, ies, pdr_id) in refused {
            seq += 1;
            let resp = modify_2392(&smf, addr, upf_seid, seq, &ies).await;
            assert_eq!(
                (response_cause(&resp), failed_rule_id(&resp)),
                (
                    PfcpCause::RuleCreationModificationFailure as u8,
                    Some(crate::n4_build::FailedRule::Pdr(pdr_id).encode_value())
                ),
                "{what}"
            );
            let sessions = server.sessions.read().await;
            let rules = &sessions[&upf_seid].rules;
            assert!(!rules.pdr_ids.contains(&0x200), "{what}: PDR not created");
            assert!(rules.qer_ids.contains(&1), "{what}: QER 1 not removed");
            drop(sessions);
            assert!(rx.try_recv().is_err(), "{what}: nothing for the data plane");
            let session = dp.sessions.find_by_seid(upf_seid).unwrap();
            let pdrs = session.pdrs.read().unwrap();
            assert_eq!(pdrs.len(), 1, "{what}: the data plane holds PDR 1 only");
            assert_eq!(&pdrs[0].qer_ids[..], &[1], "{what}: PDR 1 unchanged");
        }
        // The same Create PDR with its Create QER in the message is accepted, and so
        // is an Update PDR naming that QER afterwards.
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            40,
            &[
                (pfcp_ie::CREATE_QER, qer_body(0x200, 5)),
                (
                    pfcp_ie::CREATE_PDR,
                    referencing_pdr_2395(0x200, 1, 0x200, 1),
                ),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            41,
            &[(pfcp_ie::UPDATE_PDR, update_qer(0x200))],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
    }

    /// **#2395.** A modification that removes a FAR and a PDR and creates each again
    /// under the same id, the PDR naming the FAR, is accepted and leaves the NEW rules:
    /// this UP function applies a message's removals before its creates, so the
    /// re-created PDR names a FAR the session holds once the message is applied.
    /// TS 29.244 §7.5.4 sets no order, and §6.3.3.2 has the CP function never send
    /// this ("shall not include multiple updates ... for the same rule identified by
    /// the Rule ID"); a CP function that does still gets the only reading that makes
    /// sense of it, rather than a refusal or a session left on the old tunnel.
    #[tokio::test]
    async fn a_rule_removed_and_created_again_in_one_modification_is_the_new_one_2395() {
        let (server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let pdr = |fd: &str| sdf_pdr_2392(0x31, 101, 1, &[sdf_filter_2392(fd)], 0x71);
        let old_fd = "permit out 17 from 198.51.100.1 5000 to assigned";
        let new_fd = "permit out 17 from 198.51.100.2 6000 to assigned";
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            50,
            &[
                (
                    pfcp_ie::CREATE_FAR,
                    forwarding_far(0x71, Some((0xa, [192, 0, 2, 1])), false),
                ),
                (pfcp_ie::CREATE_PDR, pdr(old_fd)),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            51,
            &[
                (pfcp_ie::REMOVE_PDR, remove_body_u16(0x31)),
                (pfcp_ie::REMOVE_FAR, remove_body_u32(pfcp_ie::FAR_ID, 0x71)),
                (
                    pfcp_ie::CREATE_FAR,
                    forwarding_far(0x71, Some((0xb, [192, 0, 2, 2])), false),
                ),
                (pfcp_ie::CREATE_PDR, pdr(new_fd)),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let sessions = server.sessions.read().await;
        let rules = &sessions[&upf_seid].rules;
        assert!(rules.pdr_ids.contains(&0x31), "PDR 0x31 held");
        assert!(rules.far_ids.contains(&0x71), "FAR 0x71 held");
        drop(sessions);
        apply_next(&mut rx, &dp).await;

        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        let far = session.fars.read().unwrap().get(&0x71).cloned();
        assert_eq!(
            far.map(|f| (f.ohc_teid, f.ohc_addr)),
            Some((Some(0xb), Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))))),
            "FAR 0x71 is the re-created one"
        );
        drop(session);
        let ue = [10, 45, 0, 42];
        let new = ipv4_packet_2392(17, [198, 51, 100, 2], 6000, ue, 7000);
        let old = ipv4_packet_2392(17, [198, 51, 100, 1], 5000, ue, 7000);
        assert_eq!(dl_far_2392(&dp, upf_seid, &new), Some(0x71), "new filter");
        assert_eq!(dl_far_2392(&dp, upf_seid, &old), None, "old filter gone");
    }

    /// **#2396.** An SDF filter naming only IPv6 addresses never matches an IPv4
    /// packet: such a downlink packet takes the session's default downlink. Before,
    /// the filter's IPv6 members were never compared and its IPv4 members are
    /// unset, so "permit out ip from 2001:db8::1 to assigned" matched every IPv4
    /// packet (the review of #2315 saw 192.0.2.2 take the rule's QER).
    #[tokio::test]
    async fn an_ipv6_sdf_filter_matches_no_ipv4_packet_2396() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            10,
            &[
                (pfcp_ie::CREATE_FAR, far_body(0x26, 0x02)),
                (pfcp_ie::CREATE_FAR, far_body(0x27, 0x02)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(
                        0x26,
                        50,
                        1,
                        &[
                            sdf_filter_2392("permit out ip from 2001:db8::1 to assigned"),
                            sdf_filter_2392("permit out 17 from 2001:db8::/32 5000 to assigned"),
                        ],
                        0x26,
                    ),
                ),
                (pfcp_ie::CREATE_PDR, sdf_pdr_2392(2, 200, 1, &[], 0x27)),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let ue = [10, 45, 0, 42];
        for (what, pkt) in [
            ("UDP", ipv4_packet_2392(17, [192, 0, 2, 2], 5000, ue, 40000)),
            ("TCP", ipv4_packet_2392(6, [192, 0, 2, 2], 443, ue, 40000)),
        ] {
            assert_eq!(
                dl_far_2392(&dp, upf_seid, &pkt),
                Some(0x27),
                "{what} from 192.0.2.2: the default downlink, not the IPv6 rule's"
            );
        }
    }

    /// **#2396, the reverse.** An IPv4 SDF filter never matches an IPv6 packet: the
    /// IPv6 packet's 5-tuple is an IPv6 one, which no IPv4 rule matches, so it takes
    /// the session's PDR without an SDF filter. Before, an IPv6 packet was
    /// read as IPv4: its source address octets 8 to 11 became the destination, so
    /// an uplink packet from 2001:db8::c633:6401:0:0 matched the (swapped) filter
    /// "permit out ip from 198.51.100.0/24 to assigned".
    #[tokio::test]
    async fn an_ipv4_sdf_filter_matches_no_ipv6_packet_2396() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let filter = sdf_filter_2392("permit out ip from 198.51.100.0/24 to assigned");
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            10,
            &[
                (pfcp_ie::CREATE_FAR, far_body(0x28, 0x02)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x28, 50, 0, &[filter], 0x28),
                ),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let ue = [10, 45, 0, 42];
        let v4 = ipv4_packet_2392(17, ue, 40000, [198, 51, 100, 7], 53);
        assert_eq!(ul_pdr_2392(&dp, upf_seid, &v4), Some(0x28), "IPv4 matches");

        // IPv6/UDP 2001:db8::c633:6401:0:0 -> 2001:db8::53, real header bytes.
        let src: std::net::Ipv6Addr = "2001:db8::c633:6401:0:0".parse().unwrap();
        let dst: std::net::Ipv6Addr = "2001:db8::53".parse().unwrap();
        let mut v6 = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        v6.extend_from_slice(&src.octets());
        v6.extend_from_slice(&dst.octets());
        v6.extend_from_slice(&40000u16.to_be_bytes());
        v6.extend_from_slice(&53u16.to_be_bytes());
        v6.extend_from_slice(&8u16.to_be_bytes());
        v6.extend_from_slice(&[0, 0]);
        assert_eq!(
            ul_pdr_2392(&dp, upf_seid, &v6),
            Some(1),
            "the IPv6 packet takes PDR 1, which has no SDF filter"
        );
    }

    /// A real IPv6 packet, next header `proto` (6 or 17) after the `ext` extension
    /// header octets (each starting with its own next header), `src`:`sport` to
    /// `dst`:`dport`.
    fn ipv6_packet_2396(
        proto: u8,
        ext: &[u8],
        src: &str,
        sport: u16,
        dst: &str,
        dport: u16,
    ) -> Vec<u8> {
        let first = if ext.is_empty() { proto } else { 0 };
        let mut ip = vec![0x60, 0, 0, 0];
        ip.extend_from_slice(&((ext.len() + 8) as u16).to_be_bytes());
        ip.extend_from_slice(&[first, 64]);
        ip.extend_from_slice(&src.parse::<std::net::Ipv6Addr>().unwrap().octets());
        ip.extend_from_slice(&dst.parse::<std::net::Ipv6Addr>().unwrap().octets());
        ip.extend_from_slice(ext);
        ip.extend_from_slice(&sport.to_be_bytes());
        ip.extend_from_slice(&dport.to_be_bytes());
        ip.extend_from_slice(&[0, 8, 0, 0]);
        ip
    }

    /// **R2 MINOR 5 (#2396): fragments and short headers against SDF filters.**
    /// PDR 0x40 takes "permit out 17 from 198.51.100.1 5000 to assigned" and PDR
    /// 0x41 "permit out 17 from 2001:db8::/32 to assigned"; PDR 2 takes the rest.
    /// An IPv4 first fragment from port 5000 is PDR 0x40's; a later fragment
    /// whose payload starts with the same octets is not (it has no ports), nor is
    /// a packet with IHL 4, whose "ports" were read from its destination address.
    /// A later IPv6 fragment whose Fragment header names Destination Options is
    /// not PDR 0x41's: its payload, read as a header naming UDP, made it one.
    #[tokio::test]
    async fn fragments_and_short_headers_match_no_sdf_filter_by_port_2396() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            10,
            &[
                (pfcp_ie::CREATE_FAR, far_body(0x40, 0x02)),
                (pfcp_ie::CREATE_FAR, far_body(0x41, 0x02)),
                (pfcp_ie::CREATE_FAR, far_body(0x42, 0x02)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(
                        0x40,
                        50,
                        1,
                        &[sdf_filter_2392(
                            "permit out 17 from 198.51.100.1 5000 to assigned",
                        )],
                        0x40,
                    ),
                ),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(
                        0x41,
                        50,
                        1,
                        &[sdf_filter_2392(
                            "permit out 17 from 2001:db8::/32 to assigned",
                        )],
                        0x41,
                    ),
                ),
                (pfcp_ie::CREATE_PDR, sdf_pdr_2392(2, 200, 1, &[], 0x42)),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let v4 = |b0: u8, frag: [u8; 2], dst: [u8; 4]| {
            let mut p = ipv4_packet_2392(17, [198, 51, 100, 1], 5000, dst, 40000);
            p[0] = b0;
            p[6..8].copy_from_slice(&frag);
            p
        };
        let ue = [10, 45, 0, 42];
        assert_eq!(
            dl_far_2392(&dp, upf_seid, &v4(0x45, [0x20, 0], ue)),
            Some(0x40)
        );
        assert_eq!(
            dl_far_2392(&dp, upf_seid, &v4(0x45, [0x00, 0x01], ue)),
            Some(0x42),
            "a later fragment has no ports"
        );
        // IHL 4: the "ports" at octet 16 are the destination 19.136.0.1, read as
        // 5000 -> 1.
        assert_eq!(
            dl_far_2392(&dp, upf_seid, &v4(0x44, [0, 0], [0x13, 0x88, 0, 1])),
            Some(0x42),
            "IHL 4 is no header"
        );

        let later_fragment = [60, 0, 0x00, 0x08, 0, 0, 0, 1, 17, 0, 1, 4, 0, 0, 0, 0];
        let mut v6 = ipv6_packet_2396(44, &later_fragment, "2001:db8::9", 5000, "fd00::42", 40000);
        v6[6] = 44;
        assert_eq!(
            dl_far_2392(&dp, upf_seid, &v6),
            Some(0x42),
            "a later IPv6 fragment is not walked into"
        );
    }

    /// **#2396: an IPv6-only session's uplink source is checked.** Installing
    /// IPv6-only sessions in the data plane let their uplink flow; the source
    /// check (TS 23.501 §5.6.1 in the IPv4 check) covered IPv4 only. G-PDUs on
    /// the session's TEID through `handle_uplink_packet`: a source in the UE's
    /// prefix 2001:db8:7:1::/64 (any interface identifier), link-local or
    /// unspecified is forwarded; one in another prefix, an IPv4 packet, a
    /// truncated IPv6 header and another version are dropped as spoofed. After
    /// an Update PDR moves the UE to 2001:db8:7:9::/64, the old prefix is refused
    /// and the new one forwarded.
    #[tokio::test]
    async fn an_ipv6_sessions_uplink_from_outside_its_prefix_is_dropped_2396() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        let access_pdi = |ue: &str| {
            let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
            pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 0);
            pdi.add_f_teid(&crate::n4_build::FTeid {
                teid: 0x5398,
                ipv4: Some(Ipv4Addr::new(127, 0, 0, 4)),
                ipv6: None,
                choose: false,
                choose_id: None,
            });
            let mut ue_ip = vec![0x01]; // V6, S/D = source
            ue_ip.extend_from_slice(&ue.parse::<std::net::Ipv6Addr>().unwrap().octets());
            pdi.add_tlv(pfcp_ie::UE_IP_ADDRESS, &ue_ip);
            pdi.build()
        };
        let mut pdr = crate::n4_build::PfcpMessageBuilder::new();
        pdr.add_pdr_id(1);
        pdr.add_u32(pfcp_ie::PRECEDENCE, 100);
        pdr.add_tlv(pfcp_ie::PDI, &access_pdi("2001:db8:7:1::1"));
        pdr.add_u32(pfcp_ie::FAR_ID, 1);
        let resp = establish_2394(
            &smf,
            addr,
            2,
            0x2398,
            &[
                (pfcp_ie::CREATE_PDR, pdr.build()),
                (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let upf_seid = *server.sessions.read().await.keys().next().unwrap();

        let sink = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null");
        let tun_fd = std::os::unix::io::AsRawFd::as_raw_fd(&sink);
        let gnb: SocketAddr = "127.0.0.4:2152".parse().unwrap();
        // (forwarded, dropped as spoofed) for one inner packet.
        let send = |inner: Vec<u8>| {
            let dp = &dp;
            async move {
                let mut g = vec![0x30, 0xFF];
                g.extend_from_slice(&(inner.len() as u16).to_be_bytes());
                g.extend_from_slice(&0x5398u32.to_be_bytes());
                g.extend_from_slice(&inner);
                let session = dp.sessions.find_by_seid(upf_seid).unwrap();
                let spoofed = crate::data_plane::DropReason::Spoofed;
                let before = (
                    session
                        .ul_packets
                        .load(std::sync::atomic::Ordering::Relaxed),
                    dp.stats.drops(spoofed),
                );
                dp.handle_uplink_packet(&g, gnb, tun_fd).await;
                (
                    session
                        .ul_packets
                        .load(std::sync::atomic::Ordering::Relaxed)
                        - before.0,
                    dp.stats.drops(spoofed) - before.1,
                )
            }
        };
        let from = |src: &str| ipv6_packet_2396(17, &[], src, 40000, "2001:db8:ff::9", 5000);
        const FORWARDED: (u64, u64) = (1, 0);
        const SPOOFED: (u64, u64) = (0, 1);
        // #2668: such a packet is for the UE's own link, and no rule sends it to the SMF.
        const LINK_ONLY: (u64, u64) = (0, 0);
        for (what, pkt, want) in [
            ("the UE's address", from("2001:db8:7:1::1"), FORWARDED),
            (
                "another interface identifier",
                from("2001:db8:7:1::beef"),
                FORWARDED,
            ),
            (
                "link-local (a Router Solicitation)",
                from("fe80::1"),
                LINK_ONLY,
            ),
            ("unspecified", from("::"), LINK_ONLY),
            ("another prefix", from("2001:db8:7:2::1"), SPOOFED),
            (
                "a global address elsewhere",
                from("2001:db8:ff::66"),
                SPOOFED,
            ),
            (
                "IPv4, the session has no IPv4 address",
                ipv4_packet_2392(17, [10, 45, 0, 42], 40000, [198, 51, 100, 1], 5000),
                SPOOFED,
            ),
            (
                "a truncated IPv6 header",
                from("2001:db8:7:1::1")[..39].to_vec(),
                SPOOFED,
            ),
            ("IP version 5", vec![0x50; 48], SPOOFED),
        ] {
            assert_eq!(send(pkt).await, want, "{what}");
        }

        let mut update = crate::n4_build::PfcpMessageBuilder::new();
        update.add_pdr_id(1);
        update.add_tlv(pfcp_ie::PDI, &access_pdi("2001:db8:7:9::1"));
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            3,
            &[(pfcp_ie::UPDATE_PDR, update.build())],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(send(from("2001:db8:7:9::5")).await, FORWARDED, "new prefix");
        assert_eq!(send(from("2001:db8:7:1::1")).await, SPOOFED, "old prefix");
    }

    /// **#2396: an IPv6 PDU session's downlink, end to end.** An establishment
    /// for a UE with the IPv6 prefix 2001:db8:1:2::/64 and no IPv4 address (UE IP
    /// Address IE, TS 29.244 §8.2.62): Core PDR 0x60 with the SDF filter "permit
    /// out 17 from 2001:db8:ff::/48 5000 to assigned" on FAR 0x60 (TEID 0x600),
    /// Core PDR 0x61 without one on FAR 0x61 (TEID 0x610). IPv6 packets from the
    /// TUN go through `handle_downlink_packet` and come out at the gNB as G-PDUs:
    /// to any address of the prefix, from the filter's prefix and port, on TEID
    /// 0x600; from another port on 0x610; to another prefix nowhere. An Update PDR
    /// moving the UE to 2001:db8:1:9::/64 moves the lookup with it; another
    /// session's Update PDR may not take that prefix or one holding it (refused,
    /// as #1682 refuses another session's UE IPv4 address); the deletion takes
    /// it away. Before, the downlink lookup was IPv4-only and an
    /// IPv6-only session was not installed in the data plane at all, so no IPv6
    /// packet reached a session and every downlink IPv6 SDF filter was dead.
    #[tokio::test]
    async fn an_ipv6_session_downlink_is_found_by_its_prefix_and_filtered_2396() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let dp = Arc::new(crate::data_plane::DataPlane::new(Arc::new(
            AtomicBool::new(false),
        )));
        server.set_data_plane(dp.clone());
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;

        let gnb = tokio::net::UdpSocket::bind("127.0.23.96:2152")
            .await
            .unwrap();
        let gtpu = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // UE IP Address, V6 (0x01), S/D = destination (0x04) on a Core PDR; with
        // IP6PL (0x40) and the length when it is not the default /64.
        let ue_ip_len = |source_interface: u8, ue: &str, len: u8| {
            let sd = if source_interface == 1 { 0x04 } else { 0 };
            let mut v = vec![0x01 | sd | if len == 64 { 0 } else { 0x40 }];
            v.extend_from_slice(&ue.parse::<std::net::Ipv6Addr>().unwrap().octets());
            if len != 64 {
                v.push(len);
            }
            v
        };
        let ue_ip = |source_interface: u8, ue: &str| ue_ip_len(source_interface, ue, 64);
        let pdr_of = |id: u16, src: u8, teid: u32, ue: &str| {
            let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
            pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, src);
            if src == 0 {
                pdi.add_f_teid(&crate::n4_build::FTeid {
                    teid,
                    ipv4: Some(Ipv4Addr::new(127, 0, 0, 4)),
                    ipv6: None,
                    choose: false,
                    choose_id: None,
                });
            }
            pdi.add_tlv(pfcp_ie::UE_IP_ADDRESS, &ue_ip(src, ue));
            (id, pdi)
        };
        let pdr = |id: u16, prec: u32, src: u8, filter: Option<&str>, far: u32| {
            let (id, mut pdi) = pdr_of(id, src, 0x5396, "2001:db8:1:2::1");
            if let Some(f) = filter {
                pdi.add_tlv(pfcp_ie::SDF_FILTER, &sdf_filter_2392(f));
            }
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_pdr_id(id);
            b.add_u32(pfcp_ie::PRECEDENCE, prec);
            b.add_tlv(pfcp_ie::PDI, &pdi.build());
            b.add_u32(pfcp_ie::FAR_ID, far);
            b.build()
        };
        let dl_far = |id: u32, teid: u32| {
            let mut ohc = vec![0x01, 0x00];
            ohc.extend_from_slice(&teid.to_be_bytes());
            ohc.extend_from_slice(&[127, 0, 23, 96]);
            let mut fp = crate::n4_build::PfcpMessageBuilder::new();
            fp.add_u8(pfcp_ie::DESTINATION_INTERFACE, 0); // Access
            fp.add_tlv(pfcp_ie::OUTER_HEADER_CREATION, &ohc);
            let mut far = crate::n4_build::PfcpMessageBuilder::new();
            far.add_u32(pfcp_ie::FAR_ID, id);
            far.add_tlv(pfcp_ie::APPLY_ACTION, &[0x02, 0x00]);
            far.add_tlv(pfcp_ie::FORWARDING_PARAMETERS, &fp.build());
            far.build()
        };
        let resp = establish_2394(
            &smf,
            addr,
            2,
            0x2396,
            &[
                (pfcp_ie::CREATE_PDR, pdr(1, 100, 0, None, 1)),
                (
                    pfcp_ie::CREATE_PDR,
                    pdr(
                        0x60,
                        50,
                        1,
                        Some("permit out 17 from 2001:db8:ff::/48 5000 to assigned"),
                        0x60,
                    ),
                ),
                (pfcp_ie::CREATE_PDR, pdr(0x61, 200, 1, None, 0x61)),
                (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
                (pfcp_ie::CREATE_FAR, dl_far(0x60, 0x600)),
                (pfcp_ie::CREATE_FAR, dl_far(0x61, 0x610)),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let upf_seid = *server.sessions.read().await.keys().next().unwrap();
        assert!(
            dp.sessions.find_by_seid(upf_seid).is_some(),
            "an IPv6-only session is installed in the data plane"
        );

        // The TEID of the G-PDU `pkt` comes out on at the gNB, or None.
        let downlink = |pkt: Vec<u8>| {
            let (dp, gnb, gtpu) = (&dp, &gnb, &gtpu);
            async move {
                dp.handle_downlink_packet(&pkt, gtpu).await;
                let mut buf = [0u8; 2048];
                let got = tokio::time::timeout(
                    std::time::Duration::from_millis(300),
                    gnb.recv_from(&mut buf),
                )
                .await
                .ok()
                .map(|r| r.unwrap().0)?;
                assert!(
                    buf[..got].ends_with(&pkt),
                    "the inner packet, carried intact"
                );
                Some(u32::from_be_bytes(buf[4..8].try_into().unwrap()))
            }
        };
        let from =
            |sport: u16, ue: &str| ipv6_packet_2396(17, &[], "2001:db8:ff::9", sport, ue, 40000);
        assert_eq!(
            downlink(from(5000, "2001:db8:1:2::abcd")).await,
            Some(0x600),
            "any address of the UE's prefix, the filter's flow: PDR 0x60"
        );
        assert_eq!(
            downlink(from(5001, "2001:db8:1:2::abcd")).await,
            Some(0x610),
            "another port: PDR 0x61"
        );
        let unrouted = dp.stats.drops(crate::data_plane::DropReason::DlIpv6);
        assert_eq!(
            downlink(from(5000, "2001:db8:1:3::1")).await,
            None,
            "another prefix"
        );
        assert_eq!(
            dp.stats.drops(crate::data_plane::DropReason::DlIpv6),
            unrouted + 1
        );

        // An Update PDR moves the UE to 2001:db8:1:9::/64.
        let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
        pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 1);
        pdi.add_tlv(pfcp_ie::UE_IP_ADDRESS, &ue_ip(1, "2001:db8:1:9::1"));
        let mut update = crate::n4_build::PfcpMessageBuilder::new();
        update.add_pdr_id(0x61);
        update.add_tlv(pfcp_ie::PDI, &pdi.build());
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            3,
            &[(pfcp_ie::UPDATE_PDR, update.build())],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(downlink(from(5001, "2001:db8:1:9::5")).await, Some(0x610));
        assert_eq!(
            downlink(from(5001, "2001:db8:1:2::abcd")).await,
            None,
            "the old prefix routes nothing"
        );

        // A second session, on 2001:db8:1:5::/64, may not take the first one's
        // prefix, nor a /48 holding it: that would take its downlink.
        let (_, b_pdi) = pdr_of(1, 0, 0x5397, "2001:db8:1:5::1");
        let mut b_pdr = crate::n4_build::PfcpMessageBuilder::new();
        b_pdr.add_pdr_id(1);
        b_pdr.add_u32(pfcp_ie::PRECEDENCE, 100);
        b_pdr.add_tlv(pfcp_ie::PDI, &b_pdi.build());
        b_pdr.add_u32(pfcp_ie::FAR_ID, 1);
        let resp = establish_2394(
            &smf,
            addr,
            4,
            0x2397,
            &[
                (pfcp_ie::CREATE_PDR, b_pdr.build()),
                (pfcp_ie::CREATE_FAR, far_body(1, 0x02)),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        let b_seid = *server
            .sessions
            .read()
            .await
            .keys()
            .find(|k| **k != upf_seid)
            .unwrap();
        for (seq, what, ue, len) in [
            (5, "the first session's /64", "2001:db8:1:9::7", 64),
            (6, "a /48 holding it", "2001:db8:1::", 48),
        ] {
            let mut pdi = crate::n4_build::PfcpMessageBuilder::new();
            pdi.add_u8(pfcp_ie::SOURCE_INTERFACE, 0);
            pdi.add_tlv(pfcp_ie::UE_IP_ADDRESS, &ue_ip_len(0, ue, len));
            let mut update = crate::n4_build::PfcpMessageBuilder::new();
            update.add_pdr_id(1);
            update.add_tlv(pfcp_ie::PDI, &pdi.build());
            let resp = modify_2392(
                &smf,
                addr,
                b_seid,
                seq,
                &[(pfcp_ie::UPDATE_PDR, update.build())],
            )
            .await;
            assert_eq!(
                (response_cause(&resp), failed_rule_id(&resp)),
                (
                    PfcpCause::RuleCreationModificationFailure as u8,
                    Some(crate::n4_build::FailedRule::Pdr(1).encode_value())
                ),
                "{what}: refused"
            );
            assert!(rx.try_recv().is_err(), "{what}: nothing applied");
        }
        assert_eq!(downlink(from(5001, "2001:db8:1:9::5")).await, Some(0x610));

        let resp = exchange(&smf, addr, &encode_pfcp(54, Some(upf_seid), 7, &[])).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;
        assert_eq!(
            downlink(from(5001, "2001:db8:1:9::5")).await,
            None,
            "a deleted session routes nothing"
        );
    }

    /// **#2396: IPv6 SDF filters match IPv6 packets.** "Apply every SDF filter of a
    /// PDI" for an IPv6 PDU session: a downlink PDR's filter "permit out 17 from
    /// 2001:db8::/32 5000 to assigned" takes the IPv6 packets from that prefix and
    /// port and no others, and the same filter on an uplink PDR (swapped, §5.2.1A.2A)
    /// the UE's packets to it, also behind a Hop-by-Hop Options header. An IPv4
    /// packet from 198.51.100.1:5000 matches neither. Before, upfd read no IPv6
    /// packet into a 5-tuple, so an IPv6 packet matched no SDF filter at all and
    /// took the session's PDR without one.
    #[tokio::test]
    async fn an_ipv6_sdf_filter_matches_ipv6_packets_in_both_directions_2396() {
        let (_server, smf, addr, mut rx, dp, upf_seid) = established_session().await;
        let filter = sdf_filter_2392("permit out 17 from 2001:db8::/32 5000 to assigned");
        let resp = modify_2392(
            &smf,
            addr,
            upf_seid,
            10,
            &[
                (pfcp_ie::CREATE_FAR, far_body(0x2D, 0x02)),
                (pfcp_ie::CREATE_FAR, far_body(0x2E, 0x02)),
                (pfcp_ie::CREATE_FAR, far_body(0x2F, 0x02)),
                (
                    pfcp_ie::CREATE_PDR,
                    sdf_pdr_2392(0x2D, 50, 1, std::slice::from_ref(&filter), 0x2D),
                ),
                (pfcp_ie::CREATE_PDR, sdf_pdr_2392(2, 200, 1, &[], 0x2E)),
                (
                    pfcp_ie::CREATE_URR,
                    urr_body(0x2F, Some(1_000_000), None, None),
                ),
                (pfcp_ie::CREATE_PDR, {
                    let mut pdr = sdf_pdr_2392(0x2F, 50, 0, &[filter], 0x2F);
                    let mut urr = crate::n4_build::PfcpMessageBuilder::new();
                    urr.add_u32(pfcp_ie::URR_ID, 0x2F);
                    pdr.extend_from_slice(&urr.build());
                    pdr
                }),
            ],
        )
        .await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        apply_next(&mut rx, &dp).await;

        let ue = "fd00::42";
        for (what, pkt, far) in [
            (
                "from the prefix and port",
                ipv6_packet_2396(17, &[], "2001:db8::9", 5000, ue, 40000),
                0x2D,
            ),
            (
                "another prefix",
                ipv6_packet_2396(17, &[], "2001:db9::9", 5000, ue, 40000),
                0x2E,
            ),
            (
                "another port",
                ipv6_packet_2396(17, &[], "2001:db8::9", 5001, ue, 40000),
                0x2E,
            ),
            (
                "TCP",
                ipv6_packet_2396(6, &[], "2001:db8::9", 5000, ue, 40000),
                0x2E,
            ),
            (
                "IPv4 from 198.51.100.1:5000",
                ipv4_packet_2392(17, [198, 51, 100, 1], 5000, [10, 45, 0, 42], 40000),
                0x2E,
            ),
        ] {
            assert_eq!(
                dl_far_2392(&dp, upf_seid, &pkt),
                Some(far),
                "downlink, {what}"
            );
        }

        // A Hop-by-Hop Options header (next header UDP, 8 octets of PadN).
        let hop_by_hop = [17, 0, 1, 4, 0, 0, 0, 0];
        for (what, pkt, pdr) in [
            (
                "to the prefix and port",
                ipv6_packet_2396(17, &[], ue, 40000, "2001:db8::9", 5000),
                0x2F,
            ),
            (
                "behind a Hop-by-Hop Options header",
                ipv6_packet_2396(17, &hop_by_hop, ue, 40000, "2001:db8::9", 5000),
                0x2F,
            ),
            (
                "to another prefix",
                ipv6_packet_2396(17, &[], ue, 40000, "2001:db9::9", 5000),
                1,
            ),
            (
                "as received (from the prefix)",
                ipv6_packet_2396(17, &[], "2001:db8::9", 5000, ue, 40000),
                1,
            ),
        ] {
            assert_eq!(
                ul_pdr_2392(&dp, upf_seid, &pkt),
                Some(pdr),
                "uplink, {what}"
            );
        }

        // The same, as G-PDUs on TEID 0x1234 through the uplink data path: the
        // packet to the prefix and port is counted by PDR 0x2F's URR, the one to
        // another prefix is not.
        let sink = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null");
        let tun_fd = std::os::unix::io::AsRawFd::as_raw_fd(&sink);
        let gpdu = |inner: &[u8]| {
            let mut g = vec![0x30, 0xFF];
            g.extend_from_slice(&(inner.len() as u16).to_be_bytes());
            g.extend_from_slice(&0x1234u32.to_be_bytes());
            g.extend_from_slice(inner);
            g
        };
        let counted = || {
            dp.sessions
                .find_by_seid(upf_seid)
                .unwrap()
                .urrs
                .read()
                .unwrap()[&0x2F]
                .acc_ul_pkts
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let gnb: SocketAddr = "127.0.0.4:2152".parse().unwrap();
        let prefix = crate::data_plane::UeIpv6Prefix::new(ue.parse().unwrap(), 64);
        let session = dp.sessions.find_by_seid(upf_seid).unwrap();
        assert!(dp.sessions.rebind_ue_ipv6(&session, prefix));
        let to_prefix = ipv6_packet_2396(17, &hop_by_hop, ue, 40000, "2001:db8::9", 5000);
        dp.handle_uplink_packet(&gpdu(&to_prefix), gnb, tun_fd)
            .await;
        assert_eq!(
            counted(),
            1,
            "the G-PDU to the prefix and port takes PDR 0x2F"
        );
        let elsewhere = ipv6_packet_2396(17, &[], ue, 40000, "2001:db9::9", 5000);
        dp.handle_uplink_packet(&gpdu(&elsewhere), gnb, tun_fd)
            .await;
        assert_eq!(counted(), 1, "the one to another prefix does not");
    }

    // ------------------------------------------------------------------
    // Messages with a fault that the sender is told of.

    /// The type, the SEID, the sequence number, the Cause and the Offending IE of a response.
    fn answer(resp: &[u8]) -> (u8, u64, u32, u8, Option<u16>) {
        let (header, _) = ParsedPfcpHeader::parse(resp).unwrap();
        let sequence = header.sequence_number;
        let (cause, offending) = (response_cause(resp), offending_ie_1478(resp));
        (header.msg_type, header.seid, sequence, cause, offending)
    }

    /// **#2753.** An establishment of which the last octets are missing is answered with
    /// "Invalid length" and holds no session: with the lengths of the whole message the one in
    /// the header does not fit (TS 29.244 §7.6.3), with that one corrected that of the last IE
    /// (§7.6.7), and with that corrected too the one in it. It was accepted without its last
    /// rule. The answer goes to the CP function's SEID.
    #[tokio::test]
    async fn an_establishment_that_was_cut_is_refused_2753() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let assoc = build_association_setup_request_payload(Some(1));
        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 1, &assoc)).await;
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_node_id(&NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 9)));
        b.add_f_seid(&crate::n4_build::FSeid {
            seid: 0x2753,
            ipv4: Some(Ipv4Addr::new(127, 0, 0, 9)),
            ipv6: None,
        });
        b.add_tlv(pfcp_ie::CREATE_FAR, &far_body(1, 0x02));
        b.add_tlv(pfcp_ie::CREATE_QER, &qer_body(1, 9));
        b.add_tlv(pfcp_ie::CREATE_URR, &urr_body(1, None, Some(60), None));
        let pdr = pdr_body(1, 100, 1, 1, 1);
        b.add_tlv(pfcp_ie::CREATE_PDR, &pdr);
        let body = b.build();
        let refused = |seq, ie| (51, 0x2753, seq, PfcpCause::InvalidLength as u8, ie);

        // The last IE of the Create PDR is a URR ID.
        let mut cut = encode_pfcp(50, Some(0), 2, &body);
        cut.truncate(cut.len() - 3);
        let resp = exchange(&smf, addr, &cut).await;
        assert_eq!(answer(&resp), refused(2, None), "the header's");

        let shorter = &body[..body.len() - 3];
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 3, shorter)).await;
        let create_pdr = Some(pfcp_ie::CREATE_PDR);
        assert_eq!(answer(&resp), refused(3, create_pdr), "the Create PDR's");

        let mut shorter = shorter.to_vec();
        let at = body.len() - pdr.len() - 2;
        shorter[at..at + 2].copy_from_slice(&(pdr.len() as u16 - 3).to_be_bytes());
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 4, &shorter)).await;
        let urr_id = Some(pfcp_ie::URR_ID);
        assert_eq!(answer(&resp), refused(4, urr_id), "one in the Create PDR");

        let mut longer = encode_pfcp(50, Some(0), 5, &body);
        longer.push(0);
        let resp = exchange(&smf, addr, &longer).await;
        assert_eq!(answer(&resp), refused(5, None), "an octet more");

        assert!(server.sessions.read().await.is_empty(), "no session");
        assert!(rx.try_recv().is_err(), "nothing installed");
        let resp = exchange(&smf, addr, &encode_pfcp(50, Some(0), 6, &body)).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        assert!(rx.try_recv().is_ok());
    }

    /// **#2753.** The other requests: a cut Modification changes nothing, a cut Deletion
    /// deletes nothing, an association is not set up, changed or released, and a Heartbeat
    /// Request, whose response has no Cause, is answered as before.
    #[tokio::test]
    async fn the_other_requests_that_were_cut_are_refused_2753() {
        let (server, smf, addr, mut rx) = spawn_test_server().await;
        let invalid = PfcpCause::InvalidLength as u8;
        let assoc = build_association_setup_request_payload(Some(1));
        let cut = &assoc[..assoc.len() - 1];
        let resp = exchange(&smf, addr, &encode_pfcp(5, None, 1, cut)).await;
        let rts = Some(pfcp_ie::RECOVERY_TIME_STAMP);
        assert_eq!(answer(&resp), (6, 0, 1, invalid, rts));
        assert!(server.associations.read().await.is_empty(), "not set up");

        let _ = exchange(&smf, addr, &encode_pfcp(5, None, 2, &assoc)).await;
        let seid = establish(&server, &smf, addr, 0x2753).await;
        let _ = rx.recv().await;
        for (kind, name) in [(7, "Update"), (9, "Release")] {
            let mut wrong = encode_pfcp(kind, None, 60 + u32::from(kind), &assoc);
            wrong[3] += 1;
            let resp = exchange(&smf, addr, &wrong).await;
            let want = (kind + 1, 0, 60 + u32::from(kind), invalid, None);
            assert_eq!(answer(&resp), want, "{name}");
            let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
            let ies = ParsedIe::parse_all(body);
            assert!(ParsedIe::find_ie(&ies, pfcp_ie::NODE_ID).is_some());
        }
        let mut wrong = encode_pfcp(54, Some(seid), 70, &[]);
        wrong[3] += 1;
        let resp = exchange(&smf, addr, &wrong).await;
        assert_eq!(answer(&resp), (55, 0x2753, 70, invalid, None));

        // A whole Remove URR, and an Update FAR that says it is longer.
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(
            pfcp_ie::REMOVE_URR,
            &grouped_1532(&[(pfcp_ie::URR_ID, &[0, 0, 0, 1])]),
        );
        b.add_tlv(pfcp_ie::UPDATE_FAR, &far_body(1, 0x01));
        let mut body = b.build();
        body.truncate(body.len() - 1);
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(seid), 71, &body)).await;
        let update_far = Some(pfcp_ie::UPDATE_FAR);
        assert_eq!(answer(&resp), (53, 0x2753, 71, invalid, update_far));
        assert!(rx.try_recv().is_err(), "nothing changed");
        assert_eq!(server.sessions.read().await.len(), 1);
        assert_eq!(server.associations.read().await.len(), 1);

        let mut wrong = encode_pfcp(1, None, 72, &assoc[assoc.len() - 8..]);
        wrong[3] += 1;
        let resp = exchange(&smf, addr, &wrong).await;
        assert_eq!(resp[1], pfcp_type::HEARTBEAT_RESPONSE);
    }

    /// **#2754.** A message of PFCP version 2 is answered with a Version Not Supported Response
    /// (TS 29.244 §7.6.2), from anybody, but not each of many; one of version 1 still is. The
    /// sender is not counted as a stranger.
    #[tokio::test]
    async fn another_version_is_answered_at_a_limited_rate_2754() {
        let (_server, smf, addr, _rx) = spawn_test_server().await;
        let assoc = build_association_setup_request_payload(Some(1));
        let mut other = encode_pfcp(5, None, 0x2754, &assoc);
        other[0] = 0x40;
        let resp = exchange(&smf, addr, &other).await;
        assert_eq!(resp, [0x20, 11, 0, 4, 0, 0x27, 0x54, 0]);

        for _ in 0..100 {
            smf.send_to(&other, addr).await.unwrap();
        }
        let resp = encode_pfcp(1, None, 9, &assoc[assoc.len() - 8..]);
        smf.send_to(&resp, addr).await.unwrap();
        let mut answers = 0;
        loop {
            let mut buf = [0u8; 256];
            let wait = std::time::Duration::from_secs(2);
            let got = tokio::time::timeout(wait, smf.recv_from(&mut buf)).await;
            got.expect("the Heartbeat Request is answered").unwrap();
            if buf[1] == pfcp_type::HEARTBEAT_RESPONSE {
                break;
            }
            answers += 1;
        }
        assert!((19..60).contains(&answers), "{answers} of 100 answered");
    }

    /// **#2755.** A rule without one of its mandatory IEs is refused with that IE named, as
    /// "Mandatory IE missing" where the rule is mandatory itself, else as "Conditional IE
    /// missing" (TS 29.244 §7.2.2.4.1, §7.6.6); one with an empty IE as incorrect (§7.6.8). A
    /// PDR without a PDI matched every packet from the access side. The same IEs are named in a
    /// Modification, which changes nothing.
    #[tokio::test]
    async fn a_rule_without_a_mandatory_ie_is_refused_2755() {
        let id = 2u32.to_be_bytes();
        let pdr = |precedence: Option<&[u8]>, pdi: Option<&[u8]>| {
            let mut ies: Vec<(u16, &[u8])> = vec![(pfcp_ie::PDR_ID, &[0, 2])];
            ies.extend(precedence.map(|p| (pfcp_ie::PRECEDENCE, p)));
            ies.extend(pdi.map(|p| (pfcp_ie::PDI, p)));
            ies.push((pfcp_ie::FAR_ID, &[0, 0, 0, 1]));
            grouped_1532(&ies)
        };
        let access = grouped_1532(&[(pfcp_ie::SOURCE_INTERFACE, &[0])]);
        let empty_interface = grouped_1532(&[(pfcp_ie::SOURCE_INTERFACE, &[])]);
        let instance = grouped_1532(&[(pfcp_ie::NETWORK_INSTANCE, b"internet")]);
        let far = |action: &[u8]| {
            grouped_1532(&[(pfcp_ie::FAR_ID, &id), (pfcp_ie::APPLY_ACTION, action)])
        };
        let (missing, conditional, incorrect) = (
            PfcpCause::MandatoryIeMissing,
            PfcpCause::ConditionalIeMissing,
            PfcpCause::MandatoryIeIncorrect,
        );
        let (create_pdr, create_far) = (pfcp_ie::CREATE_PDR, pfcp_ie::CREATE_FAR);
        let far_id_only = grouped_1532(&[(pfcp_ie::FAR_ID, &id)]);
        let no_bar_id = grouped_1532(&[(pfcp_ie::DOWNLINK_DATA_NOTIFICATION_DELAY, &[1])]);
        // The IE and its value, the cause at establishment and the IE named.
        let cases = [
            (
                create_pdr,
                pdr(None, Some(&access)),
                missing,
                pfcp_ie::PRECEDENCE,
            ),
            (create_pdr, pdr(Some(&id), None), missing, pfcp_ie::PDI),
            (
                create_pdr,
                pdr(Some(&id), Some(&instance)),
                missing,
                pfcp_ie::SOURCE_INTERFACE,
            ),
            (
                create_pdr,
                pdr(Some(&id), Some(&empty_interface)),
                incorrect,
                create_pdr,
            ),
            (create_pdr, pdr(Some(&id), Some(&[])), incorrect, create_pdr),
            (create_far, far_id_only, missing, pfcp_ie::APPLY_ACTION),
            (create_far, far(&[]), incorrect, create_far),
            (
                pfcp_ie::CREATE_BAR,
                no_bar_id.clone(),
                conditional,
                pfcp_ie::BAR_ID,
            ),
        ];
        for (n, (ie_type, body, cause, named)) in cases.into_iter().enumerate() {
            let (server, smf, addr, mut rx) = spawn_test_server().await;
            let rule = [(ie_type, body.clone())];
            let resp = establish_1532(&smf, addr, 1, &rule).await;
            let got = (response_cause(&resp), offending_ie_1478(&resp));
            assert_eq!(got, (cause as u8, Some(named)), "establishment, case {n}");
            assert!(server.sessions.read().await.is_empty(), "case {n}");

            let seid = establish(&server, &smf, addr, 0x2755).await;
            let _ = rx.recv().await;
            let mut b = crate::n4_build::PfcpMessageBuilder::new();
            b.add_tlv(ie_type, &body);
            let resp = exchange(&smf, addr, &encode_pfcp(52, Some(seid), 9, &b.build())).await;
            let cause = if cause == missing { conditional } else { cause };
            let got = (response_cause(&resp), offending_ie_1478(&resp));
            assert_eq!(got, (cause as u8, Some(named)), "modification, case {n}");
            assert!(rx.try_recv().is_err(), "case {n}: nothing changed");
        }

        // An Update BAR without its BAR ID, which only a Modification has.
        let (server, smf, addr, _rx) = spawn_test_server().await;
        let rule = [(create_pdr, pdr(Some(&id), Some(&access)))];
        let resp = establish_1532(&smf, addr, 1, &rule).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let seid = *server.sessions.read().await.keys().next().unwrap();
        let mut b = crate::n4_build::PfcpMessageBuilder::new();
        b.add_tlv(pfcp_ie::UPDATE_BAR, &no_bar_id);
        let resp = exchange(&smf, addr, &encode_pfcp(52, Some(seid), 9, &b.build())).await;
        let got = (response_cause(&resp), offending_ie_1478(&resp));
        assert_eq!(got, (conditional as u8, Some(pfcp_ie::BAR_ID)));
    }

    /// **#2765.** Over IPv6 the UP F-SEID has the IPv6 address of this UP function; it had
    /// neither address (TS 29.244 §8.2.37 wants at least one).
    #[tokio::test]
    async fn the_up_f_seid_has_the_ipv6_address_2765() {
        let (tx, _rx) = mpsc::channel(32);
        let shutdown = Arc::new(AtomicBool::new(false));
        let local = "[::1]:0".parse().unwrap();
        let server = Arc::new(PfcpServer::new(local, shutdown, tx).await.unwrap());
        server.set_n3_ipv4(Some(Ipv4Addr::LOCALHOST));
        server.set_allowed_peers(PeerAllowlist::parse("::1, 127.0.0.9").unwrap());
        let addr = server.socket.local_addr().unwrap();
        let smf = UdpSocket::bind("[::1]:0").await.unwrap();
        tokio::spawn(async move { server.run().await });

        let resp = establish_1532(&smf, addr, 1, &[]).await;
        assert_eq!(response_cause(&resp), PfcpCause::RequestAccepted as u8);
        let (_, body) = ParsedPfcpHeader::parse(&resp).unwrap();
        let ies = ParsedIe::parse_all(body);
        let f_seid = &ParsedIe::find_ie(&ies, pfcp_ie::F_SEID).unwrap().value;
        // V6 alone, the SEID, and the address.
        assert_eq!((f_seid[0], f_seid.len()), (0x01, 1 + 8 + 16));
        assert_eq!(f_seid[9..], std::net::Ipv6Addr::LOCALHOST.octets());
    }

    mod framed_routes;
}
