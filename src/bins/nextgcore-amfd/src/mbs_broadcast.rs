//! Broadcast MBS session contexts and the N2 Broadcast Session procedures they
//! drive (#1796).
//!
//! The MB-SMF creates a broadcast MBS session context with
//! Namf_MBSBroadcast_ContextCreate (TS 29.518 §5.6.2.2) and the AMF sends a
//! BROADCAST SESSION SETUP REQUEST to every NG-RAN node of the MBS service area
//! (TS 23.247 §7.3.1 step 3, TS 38.413 §8.17.1). ContextRelease (§5.6.2.4) sends
//! a BROADCAST SESSION RELEASE REQUEST to the nodes that were set up (TS 23.247
//! §7.3.2 step 4, TS 38.413 §8.17.3).
//!
//! The split of work:
//! - the SBI handler (`namf_server`) validates the request and calls
//!   [`NgapMcastContext::broadcast_create`] / [`NgapMcastContext::broadcast_delete`].
//!   It never touches SCTP.
//! - the NGAP task (`ngap_path::mbs_broadcast`) resolves the target nodes against
//!   its live associations and sends what [`NgapMcastContext::broadcast_plan`]
//!   returns, then feeds the nodes' answers back through
//!   [`NgapMcastContext::broadcast_setup_outcome`] and
//!   [`NgapMcastContext::broadcast_release_outcome`].
//! - a node that starts to serve the area later, or starts again, is set up like the
//!   first ones, with the last container of the MB-SMF (TS 23.527 §8.3.2.2, #3235).
//! - ContextUpdate ([`NgapMcastContext::broadcast_update`], TS 29.518 §5.6.2.3) changes
//!   the area or the container: the NGAP task sends BROADCAST SESSION MODIFICATION
//!   REQUESTs to the nodes that stay, and sets up and releases the others.
//! - a node that asks for it ([`NgapMcastContext::broadcast_release_required`], TS 23.247
//!   §7.3.6) is released alone, and the MB-SMF told so (#3253).
//! - everything the AMF must tell the MB-SMF after the ContextCreate response is
//!   a [`BroadcastNotify`] (Namf_MBSBroadcast_ContextStatusNotify, §5.6.2.5),
//!   sent in order per context by [`dispatch_notifies`].
//!
//! When the ContextCreate is answered (TS 29.518 §5.6.2.2 step 2a, TS 23.247
//! §7.3.1 step 7): on the FIRST successful node response, with the response
//! containers received so far and, when every node has answered, the completion
//! indication; with a failure when every node failed (or none serves the area);
//! and, so the MB-SMF's request does not time out, after
//! [`CREATE_ANSWER_WAIT`] with whatever arrived by then. Every later node answer
//! is reported with a ContextStatusNotify, the last one carrying the completion
//! indication.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nextgcore_ngap_gen::generated as ngap_gen;
use serde_json::{json, Value};
use tokio::sync::oneshot;

use crate::context::PlmnId;
use crate::ngap_mcast::{NgapMcastContext, Tmgi};

/// The most broadcast MBS session contexts the AMF holds (#1856). A ContextCreate
/// past it (other than a retry of a held context) is refused, 500
/// INSUFFICIENT_RESOURCES, before anything is stored.
pub const MAX_BROADCAST_CONTEXTS: usize = 4096;

/// The most released contexts whose NG-RAN Release Responses are still awaited.
/// Past it the oldest stops being tracked: its nodes were already sent the
/// Release, only their Release Response Transfers would go unreported.
const MAX_RELEASING: usize = 1024;

/// The most concurrent ContextCreate requests waiting on one context's first
/// NG-RAN answer (a retry while the first is still waiting is one of them).
const MAX_WAITERS: usize = 8;

/// `n2MbsSmInfoList` is `maxItems: 10` in ContextCreateRspData and
/// ContextStatusNotification (`TS29518_Namf_MBSBroadcast.yaml`).
pub const N2_MBS_SM_INFO_LIST_MAX: usize = 10;

/// `maxnoofTAIforMBS` (`ngap-17.9.asn:11413`), the bound on `MBS-ServiceAreaTAIList`.
pub const MAX_SERVICE_AREA_TAIS: usize = 1024;

/// `maxnoofCellsforMBS` (`ngap-17.9.asn:11362`), the bound on `MBS-ServiceAreaCellList`.
pub const MAX_SERVICE_AREA_CELLS: usize = 8192;

/// How often the NGAP task re-checks the contexts when nothing changed: node
/// loss and the MB-SMF's `maxResponseTime` are time- not event-driven.
const SCAN_INTERVAL: Duration = Duration::from_secs(1);

/// How long a ContextCreate waits for the first NG-RAN answer before it is
/// answered with what arrived (the MB-SMF's own request times out at 3 s).
#[cfg(not(test))]
pub const CREATE_ANSWER_WAIT: Duration = Duration::from_secs(2);
#[cfg(test)]
pub const CREATE_ANSWER_WAIT: Duration = Duration::from_millis(300);

/// How long a release waits for its NG-RAN Release Responses before it is over
/// and the unanswered nodes are reported (TS 29.518 §5.6.2.4).
#[cfg(not(test))]
pub const RELEASE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
pub const RELEASE_RESPONSE_TIMEOUT: Duration = Duration::from_millis(400);

/// How long a ContextRelease waits for the NG-RAN Release Responses before it
/// answers (TS 23.247 §7.3.2 steps 7-8: the AMF answers after the NG-RAN).
#[cfg(not(test))]
pub const DELETE_ANSWER_WAIT: Duration = Duration::from_secs(1);
#[cfg(test)]
pub const DELETE_ANSWER_WAIT: Duration = Duration::from_millis(300);

/// `NgapIeType` values (TS 29.518 §6.5.6.3.4).
pub mod ngap_ie_type {
    /// MBS Session Setup or Modification Request Transfer.
    pub const MBS_SES_REQ: &str = "MBS_SES_REQ";
    /// MBS Session Setup or Modification Response Transfer.
    pub const MBS_SES_RSP: &str = "MBS_SES_RSP";
    /// MBS Session Setup or Modification Failure Transfer.
    pub const MBS_SES_FAIL: &str = "MBS_SES_FAIL";
    /// MBS Session Release Response Transfer.
    pub const MBS_SES_REL_RSP: &str = "MBS_SES_REL_RSP";
}

/// An NG-RAN node as the MB-SMF is told about it (`GlobalRanNodeId`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RanNode {
    pub plmn: PlmnId,
    pub gnb_id: u32,
    pub gnb_id_len: u8,
}

impl RanNode {
    pub(crate) fn json(&self) -> Value {
        crate::namf_server::global_ran_node_id_json(&self.plmn, self.gnb_id, self.gnb_id_len)
    }
}

/// A connected NG-RAN node, as the NGAP task sees it after NG Setup.
#[derive(Debug, Clone)]
pub struct LiveGnb {
    pub association_id: u64,
    pub node: RanNode,
    /// Every (broadcast PLMN, TAC) of its Supported TA List.
    pub tais: Vec<(PlmnId, u32)>,
}

/// A cell of the MBS service area (`NcgiTai`: the cell and the TAI it is in).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastCell {
    pub tai: (PlmnId, u32),
    pub plmn: PlmnId,
    /// The 36-bit NR Cell Identity.
    pub nci: u64,
}

/// A location-independent MBS service area (TS 29.571 `MbsServiceArea`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BroadcastServiceArea {
    pub tais: Vec<(PlmnId, u32)>,
    pub cells: Vec<BroadcastCell>,
}

impl BroadcastServiceArea {
    /// Whether `gnb` serves this area: it supports one of its TAIs, or it owns
    /// one of its cells (the gNB ID is the NCI's leftmost `gnb_id_len` bits,
    /// TS 38.413 §9.3.1.7) in a TA it supports.
    pub fn served_by(&self, gnb: &LiveGnb) -> bool {
        let (tais, cells) = self.part_of(gnb);
        !tais.is_empty() || !cells.is_empty()
    }

    /// The TAIs and cells of this area that `gnb` serves.
    fn part_of(&self, gnb: &LiveGnb) -> (Vec<&(PlmnId, u32)>, Vec<&BroadcastCell>) {
        let tais = self.tais.iter().filter(|t| gnb.tais.contains(t));
        let cells = self.cells.iter().filter(|c| {
            gnb.tais.contains(&c.tai) && c.plmn == gnb.node.plmn && cell_of_gnb(c.nci, &gnb.node)
        });
        (tais.collect(), cells.collect())
    }

    /// Whether `gnb` serves the same part of this area and of `other`.
    fn same_for(&self, other: &Self, gnb: &LiveGnb) -> bool {
        let ((tais, cells), (other_tais, other_cells)) = (self.part_of(gnb), other.part_of(gnb));
        tais.len() == other_tais.len()
            && cells.len() == other_cells.len()
            && tais.iter().all(|t| other_tais.contains(t))
            && cells.iter().all(|c| other_cells.contains(c))
    }
}

fn cell_of_gnb(nci: u64, node: &RanNode) -> bool {
    let len = u32::from(node.gnb_id_len.clamp(22, 32));
    (nci >> (36 - len)) as u32 == node.gnb_id
}

/// A validated ContextCreate.
#[derive(Debug, Clone)]
pub struct BroadcastCreate {
    pub tmgi: Tmgi,
    /// The request's `mbsSessionId`, echoed in the response and notifications.
    pub mbs_session_id: Value,
    pub sst: u8,
    pub sd: Option<u32>,
    pub area: BroadcastServiceArea,
    /// The last MBS Session Setup or Modification Request Transfer of the MB-SMF.
    pub setup_transfer: Vec<u8>,
    pub notify_uri: String,
    pub max_response_time: Option<Duration>,
    /// The ContextCreate's `mbsmfId`: a repeat from the same MB-SMF for the TMGI
    /// is a retry of the same context (#1818).
    pub mbsmf_id: Option<String>,
}

/// A validated ContextUpdate: what it changes.
#[derive(Debug, Clone, Default)]
pub struct BroadcastUpdate {
    pub area: Option<BroadcastServiceArea>,
    /// The new MBS Session Setup or Modification Request Transfer.
    pub setup_transfer: Option<Vec<u8>>,
    /// `n2MbsInfoChangeInd` is false: the transfer says what the nodes know already.
    pub same_transfer: bool,
    /// `ranIdList`: the session is to be started at these nodes, whatever the AMF
    /// knows of them (TS 23.527 §8.3.2.3 step 7).
    pub nodes: Vec<RanNode>,
    pub notify_uri: Option<String>,
    pub max_response_time: Option<Duration>,
    /// `noNgapSignallingInd`: only what the AMF stores is changed.
    pub no_ngap: bool,
}

/// Where one NG-RAN node stands in a broadcast MBS session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastGnbState {
    /// Sent the Setup Request, no answer yet.
    SetupSent,
    /// Answered with a Setup Response.
    Established,
    /// Has the session, and was sent a Modification Request that it has not answered.
    Updating,
    /// Answered with a Setup Failure.
    Failed,
    /// Has the session, and is to release it: it asked for that, or does not serve
    /// the area any more.
    Releasing,
    /// Released it.
    Released,
    /// Its association went away (or the send failed) before or after setup.
    Lost,
}

/// An N2 MBS SM container for the MB-SMF, with the node that generated it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct N2MbsSmContainer {
    pub ngap_ie_type: &'static str,
    pub data: Vec<u8>,
    pub ran_node: RanNode,
}

/// Why a ContextCreate failed after it was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateFailure {
    /// No connected NG-RAN node serves the MBS service area.
    NoNgRan,
    /// Every NG-RAN node of the area failed the setup.
    AllRefused,
    /// A ContextRelease removed the context before any node answered.
    Deleted,
}

/// The ContextCreate answer.
#[derive(Debug, Clone, PartialEq)]
pub enum CreateAnswer {
    Created {
        /// The context's own `mbsContextRef` (#1818).
        context_ref: u64,
        mbs_session_id: Value,
        containers: Vec<N2MbsSmContainer>,
        /// Every NG-RAN node has answered (`MBS_SESSION_START_COMPLETE`).
        complete: bool,
    },
    Failed(CreateFailure),
}

impl CreateAnswer {
    /// The same answer, for the waiter of context `context_ref`.
    fn for_member(&self, member: &Member) -> Self {
        match self {
            Self::Created {
                containers,
                complete,
                ..
            } => Self::Created {
                context_ref: member.context_ref,
                mbs_session_id: member.mbs_session_id.clone(),
                containers: containers.clone(),
                complete: *complete,
            },
            Self::Failed(f) => Self::Failed(*f),
        }
    }
}

/// What [`NgapMcastContext::broadcast_create`] did.
#[derive(Debug)]
pub enum CreateStart {
    /// The context already existed and was answered: this is its state.
    Answered(CreateAnswer),
    /// Wait on `rx` for the answer (then [`NgapMcastContext::broadcast_answer_on_timeout`]).
    Wait {
        context_ref: u64,
        rx: oneshot::Receiver<CreateAnswer>,
    },
    /// [`MAX_BROADCAST_CONTEXTS`] reached: nothing was stored.
    Full,
}

/// What [`NgapMcastContext::broadcast_delete`] did.
#[derive(Debug)]
pub enum DeleteStart {
    NotFound,
    /// Removed, and no NG-RAN node is to be released: none holds the session,
    /// or another broadcast context still rides on it (#1818).
    Released,
    /// Removed; the Release goes to the nodes set up. Wait on `rx` for their
    /// Release Response Transfers (then [`NgapMcastContext::broadcast_release_answer_on_timeout`]).
    Wait {
        release_id: u64,
        rx: oneshot::Receiver<Vec<N2MbsSmContainer>>,
        notify_uri: String,
        mbs_session_id: Value,
    },
}

/// One Namf_MBSBroadcast_ContextStatusNotify request (TS 29.518 §5.6.2.5).
#[derive(Debug, Clone, PartialEq)]
pub struct BroadcastNotify {
    /// The context (`mbsContextRef`) it is for; one context's notifications are
    /// delivered in order.
    pub context_ref: u64,
    /// The MB-SMF's `notifyUri`, a callback URI: log it only redacted.
    pub callback_uri: String,
    pub body: Value,
    /// `(content id, NGAP octets)` for each `n2MbsSmInfoList` entry.
    pub parts: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastProcedure {
    Setup,
    Modification,
    /// The release of a session whose context is deleted.
    Release,
    /// The release at one node of a session that goes on.
    NodeRelease,
}

/// One NGAP PDU for the NGAP task to send on `associations`. `id` is the release id for
/// a Release and the MBS session id for the others.
#[derive(Debug, Clone)]
pub struct BroadcastSend {
    pub id: u64,
    pub tmgi: Tmgi,
    pub procedure: BroadcastProcedure,
    pub pdu: Vec<u8>,
    pub associations: Vec<u64>,
}

/// What the NGAP task must do now. Every Release precedes every Setup, so a
/// released session is gone at a gNB before a new one for the same TMGI is set
/// up on the same (ordered) association.
#[derive(Debug, Default)]
pub struct BroadcastPlan {
    pub sends: Vec<BroadcastSend>,
    pub notifies: Vec<BroadcastNotify>,
}

/// #1818: one Namf_MBSBroadcast context (`mbsContextRef`), as it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastContext {
    /// The MBS session (by TMGI) the context rides on.
    pub session_id: u64,
    /// The ContextCreate's `mbsmfId`, if it sent one.
    pub mbsmf_id: Option<String>,
}

#[derive(Debug)]
struct Gnb {
    association_id: u64,
    node: RanNode,
    state: BroadcastGnbState,
    /// Its last transfer that says how it takes the session, or why it does not.
    container: Option<N2MbsSmContainer>,
    /// The transfer that the MB-SMF has not been told of.
    unreported: Option<N2MbsSmContainer>,
    /// What a Modification Request has to tell it, once it has the session.
    due: Option<Change>,
    /// Of a node that is `Releasing` or `Released`.
    release: NodeRelease,
}

/// What of a session a Modification Request is about.
#[derive(Debug, Clone, Copy)]
struct Change {
    area: bool,
    transfer: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct NodeRelease {
    /// The node asked for it (BROADCAST SESSION RELEASE REQUIRED).
    required: bool,
    /// When the Release Request was sent.
    sent: Option<Instant>,
}

/// The node could not be reached, or did not answer (`NgranFailureIndication`).
pub(crate) const NG_RAN_NOT_REACHABLE: &str = "NG_RAN_NOT_REACHABLE";
/// The node asked for the release of the session.
const NG_RAN_REQUIRED_RELEASE: &str = "NG_RAN_REQUIRED_RELEASE";

/// The `ngranFailureIndication`s that the MB-SMF has not been told of.
type Events = Vec<(RanNode, &'static str)>;

impl Gnb {
    /// Whether it has the session, as far as the AMF knows.
    fn holds(&self) -> bool {
        use BroadcastGnbState::{Established, Releasing, Updating};
        matches!(self.state, Established | Updating | Releasing)
    }

    fn pending(&self) -> bool {
        use BroadcastGnbState::{Releasing, SetupSent, Updating};
        self.due.is_some() || matches!(self.state, SetupSent | Updating | Releasing)
    }

    /// Its association is gone, or cannot be sent on.
    fn lost(&mut self, events: &mut Events) {
        self.due = None;
        if self.state == BroadcastGnbState::Releasing {
            return self.release_unanswered(events);
        }
        self.state = BroadcastGnbState::Lost;
        event(events, &self.node, NG_RAN_NOT_REACHABLE);
    }

    fn start_release(&mut self, required: bool) {
        self.state = BroadcastGnbState::Releasing;
        self.due = None;
        self.release = NodeRelease {
            required,
            sent: None,
        };
    }

    /// It has released the session, with its optional Release Response Transfer.
    fn released(&mut self, transfer: Option<Vec<u8>>, events: &mut Events) {
        self.state = BroadcastGnbState::Released;
        self.container = None;
        self.unreported = transfer.map(|data| N2MbsSmContainer {
            ngap_ie_type: ngap_ie_type::MBS_SES_REL_RSP,
            data,
            ran_node: self.node.clone(),
        });
        if self.release.required {
            event(events, &self.node, NG_RAN_REQUIRED_RELEASE);
        }
    }

    fn release_unanswered(&mut self, events: &mut Events) {
        self.released(None, events);
        if !self.release.required {
            event(events, &self.node, NG_RAN_NOT_REACHABLE);
        }
    }
}

fn event(events: &mut Events, node: &RanNode, indication: &'static str) {
    let event = (node.clone(), indication);
    if !events.contains(&event) {
        events.push(event);
    }
}

/// A ContextUpdate that the NGAP task has not carried out yet.
#[derive(Debug)]
struct PendingUpdate {
    /// The area that the nodes know.
    old_area: BroadcastServiceArea,
    area_changed: bool,
    transfer_changed: bool,
    nodes: Vec<RanNode>,
}

/// #1818: one ContextCreate resource riding on a broadcast session: whom it is
/// for and where its notifications go.
#[derive(Debug)]
struct Member {
    context_ref: u64,
    mbsmf_id: Option<String>,
    notify_uri: String,
    mbs_session_id: Value,
    waiters: Vec<oneshot::Sender<CreateAnswer>>,
}

/// A broadcast MBS session at the NG-RAN (one per TMGI), with the contexts on it.
#[derive(Debug)]
struct Ctx {
    session_id: u64,
    /// #1818: whether a ContextCreate created the MBS session (rather than
    /// joining one another path holds), so only then is it removed with the
    /// last context.
    owned: bool,
    req: BroadcastCreate,
    received_at: Instant,
    dispatched: bool,
    gnbs: Vec<Gnb>,
    answered: bool,
    complete_reported: bool,
    incomplete_reported: bool,
    /// Whether the operation under way, or the last one, is a ContextUpdate.
    updated: bool,
    update: Option<PendingUpdate>,
    events: Events,
    members: Vec<Member>,
}

#[derive(Debug)]
struct ReleaseTarget {
    association_id: u64,
    node: RanNode,
    /// It was sent the Release Request before the context was deleted.
    sent: bool,
}

#[derive(Debug)]
struct Releasing {
    /// The context whose release this is.
    context_ref: u64,
    tmgi: Tmgi,
    mbs_session_id: Value,
    notify_uri: String,
    targets: Vec<ReleaseTarget>,
    started: Instant,
    dispatched: bool,
    containers: Vec<N2MbsSmContainer>,
    answered: bool,
    waiters: Vec<oneshot::Sender<Vec<N2MbsSmContainer>>>,
}

#[derive(Debug, Default)]
struct Inner {
    contexts: HashMap<u64, Ctx>,
    /// By release id, ascending: the oldest outstanding release of a TMGI on a
    /// gNB is the one its Release Response answers.
    releasing: BTreeMap<u64, Releasing>,
    next_ref: u64,
    next_release: u64,
    last_scan: Option<Instant>,
}

impl Inner {
    fn member_count(&self) -> usize {
        self.contexts.values().map(|c| c.members.len()).sum()
    }

    /// The session of `tmgi`, and its node on `association_id` when that one `is` so.
    fn node_of(
        &mut self,
        tmgi: &Tmgi,
        association_id: u64,
        is: impl Fn(&Gnb) -> bool,
    ) -> Option<(&mut Ctx, usize)> {
        let ctx = self.contexts.values_mut().find(|c| c.req.tmgi == *tmgi)?;
        let i = ctx
            .gnbs
            .iter()
            .position(|g| g.association_id == association_id && is(g))?;
        Some((ctx, i))
    }

    fn ctx_of_ref(&mut self, context_ref: u64) -> Option<&mut Ctx> {
        self.contexts
            .values_mut()
            .find(|c| c.members.iter().any(|m| m.context_ref == context_ref))
    }
}

/// The broadcast half of [`NgapMcastContext`].
#[derive(Debug)]
pub struct BroadcastState {
    inner: Mutex<Inner>,
    dirty: AtomicBool,
    capacity: usize,
}

impl BroadcastState {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            dirty: AtomicBool::new(false),
            capacity,
        }
    }
}

impl Default for BroadcastState {
    fn default() -> Self {
        Self::new(MAX_BROADCAST_CONTEXTS)
    }
}

impl Ctx {
    /// Whether a node still has to answer, or to be asked.
    fn pending(&self) -> bool {
        self.update.is_some() || self.gnbs.iter().any(Gnb::pending)
    }

    /// Whether no node has the session, or is expected to have it again. A lost one is:
    /// the session is started there when it connects again (TS 23.527 §8.3.2.2).
    fn over(&self) -> bool {
        if self.gnbs.is_empty() {
            return !self.updated && !self.complete_reported;
        }
        self.gnbs.iter().all(|g| match g.state {
            BroadcastGnbState::Failed => true,
            BroadcastGnbState::Released => g.release.required,
            _ => false,
        })
    }

    /// Every node response container, for an answer to a repeated or joining
    /// ContextCreate.
    fn snapshot(&self, member: &Member) -> CreateAnswer {
        CreateAnswer::Created {
            context_ref: member.context_ref,
            mbs_session_id: member.mbs_session_id.clone(),
            containers: self
                .gnbs
                .iter()
                .filter_map(|g| g.container.clone())
                .take(N2_MBS_SM_INFO_LIST_MAX)
                .collect(),
            complete: self.complete_reported,
        }
    }

    /// The containers not yet reported to the MB-SMF, at most `max`; they are now.
    fn take_unreported(&mut self, max: usize) -> Vec<N2MbsSmContainer> {
        let unreported = self.gnbs.iter_mut().filter_map(|g| g.unreported.take());
        unreported.take(max).collect()
    }

    fn answer_waiters(&mut self, answer: &CreateAnswer) {
        for m in self.members.iter_mut() {
            let mine = answer.for_member(m);
            for w in m.waiters.drain(..) {
                let _ = w.send(mine.clone());
            }
        }
    }

    /// One notification per context on the session, each to its own notifyUri.
    fn notify(&self, containers: &[N2MbsSmContainer]) -> Vec<BroadcastNotify> {
        self.members
            .iter()
            .map(|m| {
                status_notify(
                    m.context_ref,
                    &m.notify_uri,
                    &m.mbs_session_id,
                    containers.to_vec(),
                )
            })
            .collect()
    }

    /// Bring the MB-SMF up to date after a change: answer the ContextCreate when
    /// TS 29.518 §5.6.2.2 says so, otherwise notify what it has not been told.
    /// Returns whether the session is over and must be removed.
    fn settle(&mut self, notifies: &mut Vec<BroadcastNotify>) -> bool {
        if !self.dispatched {
            return false;
        }
        let responded = !self.pending();
        if !self.answered {
            if self.gnbs.iter().any(Gnb::holds) {
                self.answered = true;
                let containers = self.take_unreported(N2_MBS_SM_INFO_LIST_MAX);
                let leftovers = self.gnbs.iter().any(|g| g.unreported.is_some());
                let complete = responded && !leftovers;
                self.complete_reported = complete;
                let answer = CreateAnswer::Created {
                    context_ref: 0,
                    mbs_session_id: Value::Null,
                    containers,
                    complete,
                };
                self.answer_waiters(&answer);
            } else if responded {
                // TS 23.247 §7.3.1 step 7: "if all NG-RAN(s) report failure, the
                // AMF should respond failure" -- and nothing is kept.
                let failure = if self.gnbs.is_empty() {
                    CreateFailure::NoNgRan
                } else {
                    CreateFailure::AllRefused
                };
                self.answer_waiters(&CreateAnswer::Failed(failure));
                return true;
            } else {
                return false;
            }
        }

        // Answered: what the MB-SMF has not been told goes in notifications.
        let mut batches: Vec<Vec<N2MbsSmContainer>> = Vec::new();
        loop {
            let containers = self.take_unreported(N2_MBS_SM_INFO_LIST_MAX);
            if containers.is_empty() {
                break;
            }
            batches.push(containers);
        }
        let events: Vec<Value> = std::mem::take(&mut self.events)
            .iter()
            .map(|(node, indication)| ng_ran_event(node, indication))
            .collect();
        let complete_now = responded && !self.complete_reported;
        let released = responded && self.over();
        if (complete_now || !events.is_empty() || released) && batches.is_empty() {
            batches.push(Vec::new());
        }
        let last = batches.len().saturating_sub(1);
        for (i, batch) in batches.iter().enumerate() {
            for mut n in self.notify(batch) {
                if i == last {
                    if complete_now {
                        n.body["operationStatus"] = json!(self.status("COMPLETE"));
                    }
                    if !events.is_empty() {
                        n.body["operationEvents"] = ng_ran_events(&events);
                    }
                    if released {
                        // No NG-RAN node holds the session any more: it is released
                        // and the MB-SMF told so (TS 29.518 §5.6.2.5, releasedInd).
                        n.body["releasedInd"] = json!(true);
                    }
                }
                notifies.push(n);
            }
        }
        if complete_now {
            self.complete_reported = true;
        }
        released
    }

    /// The `OperationStatus` of the operation under way.
    fn status(&self, end: &str) -> String {
        let operation = if self.updated { "UPDATE" } else { "START" };
        format!("MBS_SESSION_{operation}_{end}")
    }

    fn live<'a>(gnb: &Gnb, live: &'a [LiveGnb]) -> Option<&'a LiveGnb> {
        live.iter()
            .find(|l| l.association_id == gnb.association_id && l.node == gnb.node)
    }

    /// Bring the NG-RAN nodes up to date with the session: `sends` gets what each of
    /// them has to be sent now.
    fn advance(&mut self, live: &[LiveGnb], now: Instant, sends: &mut Vec<BroadcastSend>) {
        let first = !self.dispatched;
        self.dispatched = true;
        // Outside the area, and the MB-SMF told of the release: nothing to do with it.
        self.gnbs.retain(|g| {
            g.state != BroadcastGnbState::Released || g.release.required || g.unreported.is_some()
        });
        for g in self.gnbs.iter_mut() {
            if (g.holds() || g.state == BroadcastGnbState::SetupSent)
                && Self::live(g, live).is_none()
            {
                log::warn!(
                    "Broadcast MBS session {}: NG-RAN node {:#x} (association {}) is gone ({:?})",
                    self.session_id,
                    g.node.gnb_id,
                    g.association_id,
                    g.state
                );
                g.lost(&mut self.events);
            }
        }
        if let Some(update) = self.update.take() {
            self.apply_update(&update, live);
        }
        self.set_up_new_nodes(live, first, sends);
        self.release_and_modify(now, sends);
    }

    fn apply_update(&mut self, update: &PendingUpdate, live: &[LiveGnb]) {
        use BroadcastGnbState::{Established, Failed, Releasing, SetupSent, Updating};
        for node in &update.nodes {
            match live.iter().find(|l| l.node == *node) {
                None => event(&mut self.events, node, NG_RAN_NOT_REACHABLE),
                Some(l) if !self.req.area.served_by(l) => log::warn!(
                    "Broadcast MBS session {}: NG-RAN node {:#x} does not serve the area; not \
                     started there",
                    self.session_id,
                    node.gnb_id
                ),
                // Forgotten, so it is set up like a new one. One Setup under way is enough.
                Some(l) => self
                    .gnbs
                    .retain(|g| g.association_id != l.association_id || g.state == SetupSent),
            }
        }
        if !update.area_changed && !update.transfer_changed {
            return;
        }
        let area = &self.req.area;
        self.gnbs.retain_mut(|g| {
            let Some(l) = Self::live(g, live) else {
                return true;
            };
            let has_it = matches!(g.state, SetupSent | Established | Updating);
            if !area.served_by(l) {
                if has_it {
                    g.start_release(false);
                }
                return has_it || g.state == Releasing || g.unreported.is_some();
            }
            let area_changed = update.area_changed && !area.same_for(&update.old_area, l);
            if has_it && (area_changed || update.transfer_changed) {
                let before = g.due.take();
                g.due = Some(Change {
                    area: area_changed || before.is_some_and(|c| c.area),
                    transfer: update.transfer_changed || before.is_some_and(|c| c.transfer),
                });
            }
            // One that refused the session may accept what it is now.
            !(g.state == Failed && update.transfer_changed && g.unreported.is_none())
        });
    }

    /// Set the session up at the connected nodes of the area that were not sent it on
    /// their present association: all at first, then each that starts or restarts.
    fn set_up_new_nodes(&mut self, live: &[LiveGnb], first: bool, sends: &mut Vec<BroadcastSend>) {
        let new: Vec<&LiveGnb> = live
            .iter()
            .filter(|l| {
                self.req.area.served_by(l)
                    && !self
                        .gnbs
                        .iter()
                        .any(|g| g.association_id == l.association_id)
            })
            .collect();
        if new.is_empty() {
            if first {
                log::warn!(
                    "Broadcast MBS session {}: no connected NG-RAN node serves its MBS service \
                     area",
                    self.session_id
                );
            }
            return;
        }
        let Some(pdu) = build_broadcast_session_setup_request(&self.req) else {
            log::error!(
                "BroadcastSessionSetupRequest for MBS session {} could not be encoded; no \
                 NG-RAN node was sent it",
                self.session_id
            );
            return;
        };
        self.gnbs.retain(|g| !new.iter().any(|l| l.node == g.node));
        self.gnbs.extend(new.iter().map(|l| Gnb {
            association_id: l.association_id,
            node: l.node.clone(),
            state: BroadcastGnbState::SetupSent,
            container: None,
            unreported: None,
            due: None,
            release: NodeRelease::default(),
        }));
        sends.push(BroadcastSend {
            id: self.session_id,
            tmgi: self.req.tmgi.clone(),
            procedure: BroadcastProcedure::Setup,
            pdu,
            associations: new.iter().map(|l| l.association_id).collect(),
        });
    }

    /// Send the Release Requests and Modification Requests that are due, and end the
    /// releases that a node did not answer.
    fn release_and_modify(&mut self, now: Instant, sends: &mut Vec<BroadcastSend>) {
        let (session_id, req) = (self.session_id, &self.req);
        let send = |procedure, pdu, association_id| BroadcastSend {
            id: session_id,
            tmgi: req.tmgi.clone(),
            procedure,
            pdu,
            associations: vec![association_id],
        };
        for g in self.gnbs.iter_mut() {
            match (g.state, g.release.sent) {
                (BroadcastGnbState::Releasing, None) => {
                    match build_broadcast_session_release_request(&req.tmgi) {
                        Some(pdu) => {
                            g.release.sent = Some(now);
                            let procedure = BroadcastProcedure::NodeRelease;
                            sends.push(send(procedure, pdu, g.association_id));
                        }
                        None => g.release_unanswered(&mut self.events),
                    }
                }
                (BroadcastGnbState::Releasing, Some(sent))
                    if now.saturating_duration_since(sent) >= RELEASE_RESPONSE_TIMEOUT =>
                {
                    log::warn!(
                        "Broadcast MBS session {session_id}: NG-RAN node {:#x} did not answer \
                         the Release within {RELEASE_RESPONSE_TIMEOUT:?}",
                        g.node.gnb_id
                    );
                    g.release_unanswered(&mut self.events);
                }
                (BroadcastGnbState::Established, _) => {
                    let Some(change) = g.due.take() else {
                        continue;
                    };
                    match build_broadcast_session_modification_request(
                        req,
                        change.area,
                        change.transfer,
                    ) {
                        Some(pdu) => {
                            g.state = BroadcastGnbState::Updating;
                            let procedure = BroadcastProcedure::Modification;
                            sends.push(send(procedure, pdu, g.association_id));
                        }
                        None => log::error!(
                            "Broadcast MBS session {session_id}: NG-RAN node {:#x} keeps the \
                             session as it was",
                            g.node.gnb_id
                        ),
                    }
                }
                _ => {}
            }
        }
    }
}

fn ng_ran_event(node: &RanNode, indication: &str) -> Value {
    json!({
        "ngranId": node.json(),
        "ngranFailureIndication": indication,
    })
}

/// `operationEvents` reporting `list` NG-RAN failures (TS 29.518 §5.6.2.4/5.6.2.5).
fn ng_ran_events(list: &[Value]) -> Value {
    json!([{ "opEventType": "NG_RAN_EVENT", "ngranFailureEventList": list }])
}

impl Releasing {
    /// Returns whether the release is over and must be forgotten.
    fn settle(&mut self, notifies: &mut Vec<BroadcastNotify>) -> bool {
        if !self.dispatched {
            return false;
        }
        let done = self.targets.is_empty();
        if !self.answered {
            if done {
                self.answered = true;
                let containers = std::mem::take(&mut self.containers);
                for w in self.waiters.drain(..) {
                    let _ = w.send(containers.clone());
                }
            }
        } else {
            while !self.containers.is_empty() {
                let n = self.containers.len().min(N2_MBS_SM_INFO_LIST_MAX);
                let chunk: Vec<_> = self.containers.drain(..n).collect();
                notifies.push(status_notify(
                    self.context_ref,
                    &self.notify_uri,
                    &self.mbs_session_id,
                    chunk,
                ));
            }
        }
        done
    }
}

/// A ContextStatusNotification carrying `containers` in `n2MbsSmInfoList`, each
/// with the `ranId` of the node that generated it (TS 29.518 §5.6.2.5 step 1).
pub(crate) fn status_notify(
    context_ref: u64,
    callback_uri: &str,
    mbs_session_id: &Value,
    containers: Vec<N2MbsSmContainer>,
) -> BroadcastNotify {
    let mut body = json!({ "mbsSessionId": mbs_session_id });
    let (list, parts) = n2_mbs_sm_info_list(containers);
    if !list.is_empty() {
        body["n2MbsSmInfoList"] = Value::Array(list);
    }
    BroadcastNotify {
        context_ref,
        callback_uri: callback_uri.to_string(),
        body,
        parts,
    }
}

/// `n2MbsSmInfoList` entries and their binary parts (`n2-1`, `n2-2`, ...).
pub fn n2_mbs_sm_info_list(
    containers: Vec<N2MbsSmContainer>,
) -> (Vec<Value>, Vec<(String, Vec<u8>)>) {
    containers
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            let cid = format!("n2-{}", i + 1);
            (
                json!({
                    "ngapIeType": c.ngap_ie_type,
                    "ngapData": { "contentId": cid },
                    "ranId": c.ran_node.json(),
                }),
                (cid, c.data),
            )
        })
        .unzip()
}

impl NgapMcastContext {
    fn broadcast_inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.broadcast
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Remove the broadcast session `session_id` (every context on it gone, or
    /// its setup failed): the MBS session goes with it only when a ContextCreate
    /// created it (#1818).
    fn drop_broadcast_session(&self, inner: &mut Inner, session_id: u64) {
        if let Some(ctx) = inner.contexts.remove(&session_id) {
            if ctx.owned {
                self.session_remove(session_id);
            }
        }
    }

    /// ContextCreate (TS 29.518 §5.6.2.2). Each ContextCreate gets a context of
    /// its own (#1818) on the TMGI's broadcast session; a repeat from the same
    /// `mbsmfId` is a retry and gets the same context. Only the first context on a
    /// TMGI sends a Setup (from the NGAP task); a later one rides on the session
    /// the NG-RAN already holds. A new context is stored only below the cap.
    pub fn broadcast_create(&self, req: BroadcastCreate, now: Instant) -> CreateStart {
        let mbsmf_id = req.mbsmf_id.clone();
        let mut inner = self.broadcast_inner();
        let total = inner.member_count();
        let capacity = self.broadcast.capacity;
        let next_ref = inner.next_ref + 1;
        let joined = inner
            .contexts
            .iter()
            .find(|(_, c)| c.req.tmgi == req.tmgi)
            .map(|(sid, c)| (*sid, c.members.iter().position(|m| m.mbsmf_id == mbsmf_id)));
        if let Some((sid, existing)) = joined {
            let idx = match existing {
                Some(i) => i,
                None => {
                    if total >= capacity {
                        return CreateStart::Full;
                    }
                    inner.next_ref = next_ref;
                    let ctx = inner.contexts.get_mut(&sid).expect("found above");
                    ctx.members.push(Member {
                        context_ref: next_ref,
                        mbsmf_id,
                        notify_uri: req.notify_uri.clone(),
                        mbs_session_id: req.mbs_session_id.clone(),
                        waiters: Vec::new(),
                    });
                    ctx.members.len() - 1
                }
            };
            return join(inner.contexts.get_mut(&sid).expect("found above"), idx);
        }
        if total >= capacity {
            log::warn!(
                "Namf_MBSBroadcast ContextCreate refused: {total} broadcast MBS contexts held"
            );
            return CreateStart::Full;
        }
        // #1818: join the MBS session another path holds for the TMGI, or create one.
        let (session, owned) = match self.session_find_by_tmgi(&req.tmgi) {
            Some(s) => (s, false),
            None => {
                let area_tacs = req.area.tais.iter().map(|(_, tac)| *tac).collect();
                match self.session_create(req.tmgi.clone(), req.sst, req.sd, area_tacs) {
                    Some(s) => (s, true),
                    None => return CreateStart::Full,
                }
            }
        };
        inner.next_ref = next_ref;
        let (tx, rx) = oneshot::channel();
        let session_id = session.mbs_session_id;
        let member = Member {
            context_ref: next_ref,
            mbsmf_id,
            notify_uri: req.notify_uri.clone(),
            mbs_session_id: req.mbs_session_id.clone(),
            waiters: vec![tx],
        };
        inner.contexts.insert(
            session_id,
            Ctx {
                session_id,
                owned,
                req,
                received_at: now,
                dispatched: false,
                gnbs: Vec::new(),
                answered: false,
                complete_reported: false,
                incomplete_reported: false,
                updated: false,
                update: None,
                events: Vec::new(),
                members: vec![member],
            },
        );
        self.broadcast.dirty.store(true, Ordering::SeqCst);
        CreateStart::Wait {
            context_ref: next_ref,
            rx,
        }
    }

    /// The ContextCreate answer when [`CREATE_ANSWER_WAIT`] ran out before the
    /// first NG-RAN success: the context exists, its setup is in progress, and
    /// what arrives later is notified. `None` when it was already answered (the
    /// waiter has the answer) or is gone.
    pub fn broadcast_answer_on_timeout(&self, context_ref: u64) -> Option<CreateAnswer> {
        let mut inner = self.broadcast_inner();
        let ctx = inner.ctx_of_ref(context_ref)?;
        if ctx.answered {
            return None;
        }
        ctx.answered = true;
        let answer = CreateAnswer::Created {
            context_ref: 0,
            mbs_session_id: Value::Null,
            containers: ctx.take_unreported(N2_MBS_SM_INFO_LIST_MAX),
            complete: false,
        };
        let mine = ctx
            .members
            .iter()
            .find(|m| m.context_ref == context_ref)
            .map(|m| answer.for_member(m));
        ctx.answer_waiters(&answer);
        // Anything past the 10 the answer carried is notified on the next scan.
        self.broadcast.dirty.store(true, Ordering::SeqCst);
        mine
    }

    /// ContextRelease (TS 29.518 §5.6.2.4) of context `context_ref` (#1818: only
    /// that context). While another context rides on the broadcast session, the
    /// NG-RAN keeps it. When this was the last one, the session is removed at once
    /// (so a new ContextCreate for the TMGI starts afresh) and the Release goes to
    /// every node that was sent the Setup and did not fail it.
    pub fn broadcast_delete(&self, context_ref: u64) -> DeleteStart {
        let mut inner = self.broadcast_inner();
        let Some(ctx) = inner.ctx_of_ref(context_ref) else {
            return DeleteStart::NotFound;
        };
        let pos = ctx
            .members
            .iter()
            .position(|m| m.context_ref == context_ref)
            .expect("found above");
        let mut member = ctx.members.remove(pos);
        for w in member.waiters.drain(..) {
            let _ = w.send(CreateAnswer::Failed(CreateFailure::Deleted));
        }
        if !ctx.members.is_empty() {
            return DeleteStart::Released;
        }
        let session_id = ctx.session_id;
        let targets: Vec<ReleaseTarget> = ctx
            .gnbs
            .iter()
            .filter(|g| g.holds() || g.state == BroadcastGnbState::SetupSent)
            .map(|g| ReleaseTarget {
                association_id: g.association_id,
                node: g.node.clone(),
                sent: g.state == BroadcastGnbState::Releasing && g.release.sent.is_some(),
            })
            .collect();
        let tmgi = ctx.req.tmgi.clone();
        self.drop_broadcast_session(&mut inner, session_id);
        if targets.is_empty() {
            return DeleteStart::Released;
        }
        if inner.releasing.len() >= MAX_RELEASING {
            if let Some((oldest, _)) = inner.releasing.pop_first() {
                log::warn!(
                    "{MAX_RELEASING} broadcast MBS releases awaiting NG-RAN responses; no longer \
                     tracking release {oldest}"
                );
            }
        }
        inner.next_release += 1;
        let release_id = inner.next_release;
        let (tx, rx) = oneshot::channel();
        inner.releasing.insert(
            release_id,
            Releasing {
                context_ref,
                tmgi,
                mbs_session_id: member.mbs_session_id.clone(),
                notify_uri: member.notify_uri.clone(),
                targets,
                started: Instant::now(),
                dispatched: false,
                containers: Vec::new(),
                answered: false,
                waiters: vec![tx],
            },
        );
        self.broadcast.dirty.store(true, Ordering::SeqCst);
        DeleteStart::Wait {
            release_id,
            rx,
            notify_uri: member.notify_uri,
            mbs_session_id: member.mbs_session_id,
        }
    }

    /// The Release Response Transfers received so far, when
    /// [`DELETE_ANSWER_WAIT`] ran out; later ones are notified.
    pub fn broadcast_release_answer_on_timeout(&self, release_id: u64) -> Vec<N2MbsSmContainer> {
        let mut inner = self.broadcast_inner();
        let Some(r) = inner.releasing.get_mut(&release_id) else {
            return Vec::new();
        };
        if r.answered {
            return Vec::new();
        }
        r.answered = true;
        r.waiters.clear();
        std::mem::take(&mut r.containers)
    }

    /// Whether the NGAP task has broadcast work: a change since the last plan, or
    /// a periodic re-check of held contexts. Claims the work when it returns true.
    pub fn broadcast_has_work(&self, now: Instant) -> bool {
        let mut inner = self.broadcast_inner();
        if inner.contexts.is_empty() && inner.releasing.is_empty() {
            return false;
        }
        let dirty = self.broadcast.dirty.swap(false, Ordering::SeqCst);
        let due = inner
            .last_scan
            .is_none_or(|t| now.saturating_duration_since(t) >= SCAN_INTERVAL);
        if dirty || due {
            inner.last_scan = Some(now);
            return true;
        }
        false
    }

    /// The NGAP task's step: send the Release Request of every released session
    /// and then the Setup Request of every new one (so a gNB drops an old session
    /// before it sets up a new one for the same TMGI), mark nodes whose association
    /// is gone as lost, report a passed `maxResponseTime`, end a release no gNB
    /// answered within [`RELEASE_RESPONSE_TIMEOUT`], and answer / notify the MB-SMF.
    pub fn broadcast_plan(&self, live: &[LiveGnb], now: Instant) -> BroadcastPlan {
        let mut plan = BroadcastPlan::default();
        let mut inner = self.broadcast_inner();

        let mut done = Vec::new();
        for (id, r) in inner.releasing.iter_mut() {
            r.targets.retain(|t| {
                live.iter()
                    .any(|l| l.association_id == t.association_id && l.node == t.node)
            });
            if !r.dispatched {
                r.dispatched = true;
                let unsent: Vec<u64> = r
                    .targets
                    .iter()
                    .filter(|t| !t.sent)
                    .map(|t| t.association_id)
                    .collect();
                if !unsent.is_empty() {
                    match build_broadcast_session_release_request(&r.tmgi) {
                        Some(pdu) => plan.sends.push(BroadcastSend {
                            id: *id,
                            tmgi: r.tmgi.clone(),
                            procedure: BroadcastProcedure::Release,
                            pdu,
                            associations: unsent,
                        }),
                        None => {
                            log::error!(
                                "BroadcastSessionReleaseRequest for release {id} could not be \
                                 encoded"
                            );
                            r.targets.clear();
                        }
                    }
                }
            } else if !r.targets.is_empty()
                && now.saturating_duration_since(r.started) >= RELEASE_RESPONSE_TIMEOUT
            {
                // TS 29.518 §5.6.2.4: the AMF may report the NG-RANs it failed to
                // reach. The release is over either way: nothing is kept for them.
                let unanswered: Vec<Value> = r
                    .targets
                    .drain(..)
                    .map(|t| ng_ran_event(&t.node, NG_RAN_NOT_REACHABLE))
                    .collect();
                log::warn!(
                    "Broadcast MBS release {id}: {} NG-RAN node(s) did not answer the Release \
                     within {RELEASE_RESPONSE_TIMEOUT:?}",
                    unanswered.len()
                );
                let mut n =
                    status_notify(r.context_ref, &r.notify_uri, &r.mbs_session_id, Vec::new());
                n.body["operationEvents"] = ng_ran_events(&unanswered);
                // The containers already received go first.
                r.settle(&mut plan.notifies);
                plan.notifies.push(n);
            }
            if r.settle(&mut plan.notifies) {
                done.push(*id);
            }
        }
        for id in done {
            inner.releasing.remove(&id);
        }

        let mut over = Vec::new();
        for ctx in inner.contexts.values_mut() {
            ctx.advance(live, now, &mut plan.sends);
            if let Some(max) = ctx.req.max_response_time {
                if ctx.answered
                    && !ctx.complete_reported
                    && !ctx.incomplete_reported
                    && ctx.pending()
                    && now.saturating_duration_since(ctx.received_at) >= max
                {
                    // TS 29.518 §5.6.2.2 step 2a: one notification of the
                    // incompletion once maxResponseTime has elapsed.
                    ctx.incomplete_reported = true;
                    for mut n in ctx.notify(&[]) {
                        n.body["operationStatus"] = json!(ctx.status("INCOMPLETE"));
                        plan.notifies.push(n);
                    }
                }
            }
            if ctx.settle(&mut plan.notifies) {
                over.push(ctx.session_id);
            }
        }
        for id in over {
            self.drop_broadcast_session(&mut inner, id);
        }
        plan
    }

    /// The NGAP task could not send `procedure` to `association_id`: the node is
    /// treated as gone for that session (`id` as in [`BroadcastSend`]).
    pub fn broadcast_send_failed(
        &self,
        id: u64,
        procedure: BroadcastProcedure,
        association_id: u64,
    ) -> Vec<BroadcastNotify> {
        let mut notifies = Vec::new();
        let mut inner = self.broadcast_inner();
        match procedure {
            BroadcastProcedure::Setup
            | BroadcastProcedure::Modification
            | BroadcastProcedure::NodeRelease => {
                let Some(ctx) = inner.contexts.get_mut(&id) else {
                    return notifies;
                };
                for g in ctx.gnbs.iter_mut() {
                    if g.association_id == association_id && g.pending() {
                        g.lost(&mut ctx.events);
                    }
                }
                if ctx.settle(&mut notifies) {
                    self.drop_broadcast_session(&mut inner, id);
                }
            }
            BroadcastProcedure::Release => {
                let Some(r) = inner.releasing.get_mut(&id) else {
                    return notifies;
                };
                r.targets.retain(|t| t.association_id != association_id);
                if r.settle(&mut notifies) {
                    inner.releasing.remove(&id);
                }
            }
        }
        notifies
    }

    /// A BROADCAST SESSION SETUP RESPONSE (`success`) or FAILURE from
    /// `association_id` for `tmgi`, with its optional transfer. Only the first
    /// answer of a node the Setup was sent to counts; anything else changes nothing.
    pub fn broadcast_setup_outcome(
        &self,
        tmgi: &Tmgi,
        association_id: u64,
        success: bool,
        transfer: Option<Vec<u8>>,
    ) -> Vec<BroadcastNotify> {
        let mut notifies = Vec::new();
        let mut inner = self.broadcast_inner();
        let Some(ctx) = inner.contexts.values_mut().find(|c| c.req.tmgi == *tmgi) else {
            log::warn!(
                "Broadcast Session Setup outcome for tmgi_svc={:#x} from association \
                 {association_id}: the AMF holds no such broadcast MBS session",
                tmgi.service_id_u32()
            );
            return notifies;
        };
        let Some(g) = ctx.gnbs.iter_mut().find(|g| {
            g.association_id == association_id && g.state == BroadcastGnbState::SetupSent
        }) else {
            log::warn!(
                "Broadcast Session Setup outcome for MBS session {} from association \
                 {association_id}, which has no Setup outstanding; ignored",
                ctx.session_id
            );
            return notifies;
        };
        g.state = if success {
            BroadcastGnbState::Established
        } else {
            BroadcastGnbState::Failed
        };
        g.unreported = answer_container(&g.node, success, transfer);
        g.container = g.unreported.clone();
        if !success {
            g.due = None;
        } else if g.due.is_some() {
            self.broadcast.dirty.store(true, Ordering::SeqCst);
        }
        log::info!(
            "Broadcast MBS session {}: NG-RAN node {:#x} {}",
            ctx.session_id,
            g.node.gnb_id,
            if success {
                "set up the session"
            } else {
                "failed the setup"
            }
        );
        let session_id = ctx.session_id;
        if ctx.settle(&mut notifies) {
            self.drop_broadcast_session(&mut inner, session_id);
        }
        notifies
    }

    /// A BROADCAST SESSION MODIFICATION RESPONSE (`success`) or FAILURE from
    /// `association_id` for `tmgi`. The node has the session either way: after a failure
    /// as it was before (TS 38.413 §8.17.2).
    pub fn broadcast_modification_outcome(
        &self,
        tmgi: &Tmgi,
        association_id: u64,
        success: bool,
        transfer: Option<Vec<u8>>,
    ) -> Vec<BroadcastNotify> {
        let mut notifies = Vec::new();
        let mut inner = self.broadcast_inner();
        let Some((ctx, i)) = inner.node_of(tmgi, association_id, |g| {
            g.state == BroadcastGnbState::Updating
        }) else {
            log::warn!(
                "Broadcast Session Modification outcome for tmgi_svc={:#x} from association \
                 {association_id}, which has no Modification outstanding; ignored",
                tmgi.service_id_u32()
            );
            return notifies;
        };
        let g = &mut ctx.gnbs[i];
        g.state = BroadcastGnbState::Established;
        // Without a tunnel in it, the one of its Setup Response stays.
        let new_tunnel = success && transfer.as_deref().is_some_and(names_tunnel);
        g.unreported = answer_container(&g.node, success, transfer);
        if new_tunnel {
            g.container = g.unreported.clone();
        }
        if g.due.is_some() {
            self.broadcast.dirty.store(true, Ordering::SeqCst);
        }
        log::info!(
            "Broadcast MBS session {}: NG-RAN node {:#x} {} the modification",
            ctx.session_id,
            ctx.gnbs[i].node.gnb_id,
            if success { "made" } else { "failed" }
        );
        // The session goes on: the node has it.
        ctx.settle(&mut notifies);
        notifies
    }

    /// A BROADCAST SESSION RELEASE REQUIRED from `association_id` for `tmgi` (TS 23.247
    /// §7.3.6, #3253): the NGAP task releases the session at this node only. The MB-SMF
    /// is told when the node has answered that. Returns whether the node has the session;
    /// nothing changes when it does not.
    pub fn broadcast_release_required(&self, tmgi: &Tmgi, association_id: u64) -> bool {
        let mut inner = self.broadcast_inner();
        let Some((ctx, i)) = inner.node_of(tmgi, association_id, |g| {
            use BroadcastGnbState::{Established, Updating};
            matches!(g.state, Established | Updating)
        }) else {
            return false;
        };
        ctx.gnbs[i].start_release(true);
        self.broadcast.dirty.store(true, Ordering::SeqCst);
        true
    }

    /// ContextUpdate (TS 29.518 §5.6.2.3) of the session that context `context_ref` rides
    /// on. The NGAP task carries it out, and the MB-SMF is told the nodes' answers.
    /// Returns whether the context is held.
    pub fn broadcast_update(
        &self,
        context_ref: u64,
        update: BroadcastUpdate,
        now: Instant,
    ) -> bool {
        let mut inner = self.broadcast_inner();
        let Some(ctx) = inner.ctx_of_ref(context_ref) else {
            return false;
        };
        if let Some(uri) = update.notify_uri {
            for m in ctx.members.iter_mut() {
                if m.context_ref == context_ref {
                    m.notify_uri.clone_from(&uri);
                }
            }
        }
        let transfer_changed =
            update.setup_transfer.is_some() && !update.same_transfer && update.nodes.is_empty();
        if let Some(transfer) = update.setup_transfer {
            ctx.req.setup_transfer = transfer;
        }
        let area_changed = update.area.is_some();
        let old_area = match update.area {
            Some(area) => std::mem::replace(&mut ctx.req.area, area),
            None => ctx.req.area.clone(),
        };
        if update.no_ngap || !(area_changed || transfer_changed || !update.nodes.is_empty()) {
            return true;
        }
        // One that is not carried out yet goes together with this one.
        let pending = ctx.update.get_or_insert(PendingUpdate {
            old_area,
            area_changed: false,
            transfer_changed: false,
            nodes: Vec::new(),
        });
        pending.area_changed |= area_changed;
        pending.transfer_changed |= transfer_changed;
        pending.nodes.extend(update.nodes);
        ctx.updated = true;
        ctx.complete_reported = false;
        ctx.incomplete_reported = false;
        ctx.received_at = now;
        ctx.req.max_response_time = update.max_response_time;
        self.broadcast.dirty.store(true, Ordering::SeqCst);
        true
    }

    /// The node on `association_id` has completed an NG Setup: it has none of the
    /// sessions that were set up there before (TS 38.413 §8.7.1.1), and gets those of its
    /// area at once (#3235).
    pub fn broadcast_node_started(&self, association_id: u64) {
        let mut inner = self.broadcast_inner();
        for ctx in inner.contexts.values_mut() {
            ctx.gnbs.retain(|g| g.association_id != association_id);
        }
        self.broadcast.dirty.store(true, Ordering::SeqCst);
    }

    /// A BROADCAST SESSION RELEASE RESPONSE from `association_id` for `tmgi`. Its
    /// Release Response Transfer goes to the MB-SMF (TS 38.413 §8.17.3.2). When
    /// two releases of the TMGI are outstanding at the gNB, it answers the oldest:
    /// the gNB answers Release Requests in the order the association carried them.
    pub fn broadcast_release_outcome(
        &self,
        tmgi: &Tmgi,
        association_id: u64,
        transfer: Option<Vec<u8>>,
    ) -> Vec<BroadcastNotify> {
        let mut notifies = Vec::new();
        let mut inner = self.broadcast_inner();
        let deleted = inner.releasing.iter_mut().find(|(_, r)| {
            r.dispatched
                && r.tmgi == *tmgi
                && r.targets.iter().any(|t| t.association_id == association_id)
        });
        let Some((&id, r)) = deleted else {
            // Not of a deleted context: of one node of a session that goes on.
            if let Some((ctx, i)) = inner.node_of(tmgi, association_id, |g| {
                g.state == BroadcastGnbState::Releasing && g.release.sent.is_some()
            }) {
                ctx.gnbs[i].released(transfer, &mut ctx.events);
                let session_id = ctx.session_id;
                if ctx.settle(&mut notifies) {
                    self.drop_broadcast_session(&mut inner, session_id);
                }
                return notifies;
            }
            log::warn!(
                "Broadcast Session Release Response for tmgi_svc={:#x} from association \
                 {association_id}, which has no Release outstanding; ignored",
                tmgi.service_id_u32()
            );
            return notifies;
        };
        let pos = r
            .targets
            .iter()
            .position(|t| t.association_id == association_id)
            .expect("found above");
        let node = r.targets.remove(pos).node;
        if let Some(data) = transfer {
            r.containers.push(N2MbsSmContainer {
                ngap_ie_type: ngap_ie_type::MBS_SES_REL_RSP,
                data,
                ran_node: node,
            });
        }
        if r.settle(&mut notifies) {
            inner.releasing.remove(&id);
        }
        notifies
    }

    /// Each node of the broadcast session context `context_ref` rides on, and
    /// where it stands.
    pub fn broadcast_gnb_states(&self, context_ref: u64) -> Option<Vec<(u64, BroadcastGnbState)>> {
        let mut inner = self.broadcast_inner();
        let ctx = inner.ctx_of_ref(context_ref)?;
        Some(
            ctx.gnbs
                .iter()
                .map(|g| (g.association_id, g.state))
                .collect(),
        )
    }

    /// #1818: the broadcast context `context_ref`, if held.
    pub fn broadcast_context_find(&self, context_ref: u64) -> Option<BroadcastContext> {
        let mut inner = self.broadcast_inner();
        let ctx = inner.ctx_of_ref(context_ref)?;
        let session_id = ctx.session_id;
        ctx.members
            .iter()
            .find(|m| m.context_ref == context_ref)
            .map(|m| BroadcastContext {
                session_id,
                mbsmf_id: m.mbsmf_id.clone(),
            })
    }

    /// The contexts held on `tmgi`'s broadcast session.
    pub fn broadcast_refs_of(&self, tmgi: &Tmgi) -> Vec<u64> {
        let inner = self.broadcast_inner();
        inner
            .contexts
            .values()
            .filter(|c| c.req.tmgi == *tmgi)
            .flat_map(|c| c.members.iter().map(|m| m.context_ref))
            .collect()
    }

    /// The contexts of the session `tmgi`, when the gNB of the association has it.
    pub(crate) fn broadcast_contexts_at(
        &self,
        tmgi: &Tmgi,
        association_id: u64,
    ) -> Vec<crate::mbs_broadcast_transport::MbSmfContext> {
        use BroadcastGnbState::{Established, Updating};
        let mut inner = self.broadcast_inner();
        let has_it = |g: &Gnb| matches!(g.state, Established | Updating);
        let Some((ctx, _)) = inner.node_of(tmgi, association_id, has_it) else {
            return Vec::new();
        };
        let of = |m: &Member| {
            (
                m.context_ref,
                m.notify_uri.clone(),
                m.mbs_session_id.clone(),
            )
        };
        ctx.members.iter().map(of).collect()
    }

    /// Whether the release of context `context_ref` still awaits NG-RAN Release
    /// Responses.
    pub fn broadcast_releasing(&self, context_ref: u64) -> bool {
        self.broadcast_inner()
            .releasing
            .values()
            .any(|r| r.context_ref == context_ref)
    }

    /// Have the next [`Self::broadcast_has_work`] re-check every context now
    /// rather than at the next periodic scan.
    pub fn broadcast_rescan(&self) {
        self.broadcast.dirty.store(true, Ordering::SeqCst);
    }

    /// The contexts are process-global: a test starts without those of the others.
    #[cfg(test)]
    pub(crate) fn broadcast_forget_all(&self) {
        let mut inner = self.broadcast_inner();
        let held: Vec<u64> = inner.contexts.keys().copied().collect();
        for session_id in held {
            self.drop_broadcast_session(&mut inner, session_id);
        }
        inner.releasing.clear();
    }

    /// How many broadcast MBS contexts are held.
    pub fn broadcast_count(&self) -> usize {
        self.broadcast_inner().member_count()
    }
}

fn answer_container(
    node: &RanNode,
    success: bool,
    transfer: Option<Vec<u8>>,
) -> Option<N2MbsSmContainer> {
    Some(N2MbsSmContainer {
        ngap_ie_type: if success {
            ngap_ie_type::MBS_SES_RSP
        } else {
            ngap_ie_type::MBS_SES_FAIL
        },
        data: transfer?,
        ran_node: node.clone(),
    })
}

/// Whether an MBS Session Setup or Modification Response Transfer names a tunnel.
fn names_tunnel(transfer: &[u8]) -> bool {
    nextgcore_ngap_gen::decode_contained::<ngap_gen::MBSSessionSetupOrModResponseTransfer>(transfer)
        .is_ok_and(|t| t.mbs_session_tnl_info_ngran.is_some())
}

/// A repeated or joining ContextCreate on `ctx` for member `idx`: answered with
/// the session's state, or waiting on its first NG-RAN answer.
fn join(ctx: &mut Ctx, idx: usize) -> CreateStart {
    if ctx.answered {
        return CreateStart::Answered(ctx.snapshot(&ctx.members[idx]));
    }
    let member = &mut ctx.members[idx];
    member.waiters.retain(|w| !w.is_closed());
    if member.waiters.len() >= MAX_WAITERS {
        let answer = CreateAnswer::Created {
            context_ref: member.context_ref,
            mbs_session_id: member.mbs_session_id.clone(),
            containers: Vec::new(),
            complete: false,
        };
        return CreateStart::Answered(answer);
    }
    let (tx, rx) = oneshot::channel();
    member.waiters.push(tx);
    CreateStart::Wait {
        context_ref: member.context_ref,
        rx,
    }
}

// ============================================================================
// NGAP builders (generated codec)
// ============================================================================

fn bits(value: u64, n: usize) -> bitvec::vec::BitVec<u8, bitvec::order::Msb0> {
    (0..n).rev().map(|i| (value >> i) & 1 == 1).collect()
}

fn plmn_identity(plmn: &PlmnId) -> ngap_gen::PLMNIdentity {
    ngap_gen::PLMNIdentity(crate::n26_build::encode_plmn_bcd(plmn).to_vec())
}

fn tai(plmn: &PlmnId, tac: u32) -> ngap_gen::TAI {
    ngap_gen::TAI {
        plmn_identity: plmn_identity(plmn),
        tac: ngap_gen::TAC(tac.to_be_bytes()[1..].to_vec()),
        ie_extensions: None,
    }
}

/// The generated `MBS-ServiceArea`: location independent, with the cell and/or
/// TAI lists of the MB-SMF's service area (TS 23.247 §7.3.1 step 3: "The AMF
/// includes the MBS service area").
fn mbs_service_area(area: &BroadcastServiceArea) -> ngap_gen::MBS_ServiceArea {
    ngap_gen::MBS_ServiceArea::Locationindependent(ngap_gen::MBS_ServiceAreaInformation {
        mbs_service_area_cell_list: (!area.cells.is_empty()).then(|| {
            ngap_gen::MBS_ServiceAreaCellList(
                area.cells
                    .iter()
                    .map(|c| ngap_gen::NR_CGI {
                        plmn_identity: plmn_identity(&c.plmn),
                        nr_cell_identity: ngap_gen::NRCellIdentity(bits(c.nci, 36)),
                        ie_extensions: None,
                    })
                    .collect(),
            )
        }),
        mbs_service_area_tai_list: (!area.tais.is_empty()).then(|| {
            ngap_gen::MBS_ServiceAreaTAIList(
                area.tais
                    .iter()
                    .map(|(plmn, tac)| tai(plmn, *tac))
                    .collect(),
            )
        }),
        ie_extensions: None,
    })
}

/// BROADCAST SESSION SETUP REQUEST (TS 38.413 §9.2.15.1, `ngap-17.9.asn:3740`):
/// MBS Session ID, S-NSSAI, MBS Service Area and the MB-SMF's MBS Session Setup
/// Request Transfer, all mandatory and criticality reject; the procedure is
/// criticality reject.
pub fn build_broadcast_session_setup_request(req: &BroadcastCreate) -> Option<Vec<u8>> {
    use ngap_gen::{
        BroadcastSessionSetupRequestProtocolIEs_Entry as Entry,
        BroadcastSessionSetupRequestProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };
    let reject = || ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
    let s_nssai = ngap_gen::S_NSSAI {
        sst: ngap_gen::SST(vec![req.sst]),
        sd: req
            .sd
            .map(|sd| ngap_gen::SD(sd.to_be_bytes()[1..].to_vec())),
        ie_extensions: None,
    };
    crate::ngap_mcast::encode_initiating(
        ngap_gen::ID_BROADCAST_SESSION_SETUP,
        ngap_gen::Criticality::REJECT,
        ngap_gen::InitiatingMessageValue::Id_BroadcastSessionSetup(
            ngap_gen::BroadcastSessionSetupRequest {
                protocol_i_es: ngap_gen::BroadcastSessionSetupRequestProtocolIEs(vec![
                    Entry {
                        id: ProtocolIE_ID(ngap_gen::ID_MBS_SESSION_ID),
                        criticality: reject(),
                        value: Ie::Id_MBS_SessionID(crate::ngap_mcast::generated_mbs_session_id(
                            &req.tmgi,
                        )),
                    },
                    Entry {
                        id: ProtocolIE_ID(ngap_gen::ID_S_NSSAI),
                        criticality: reject(),
                        value: Ie::Id_S_NSSAI(s_nssai),
                    },
                    Entry {
                        id: ProtocolIE_ID(ngap_gen::ID_MBS_SERVICE_AREA),
                        criticality: reject(),
                        value: Ie::Id_MBS_ServiceArea(mbs_service_area(&req.area)),
                    },
                    Entry {
                        id: ProtocolIE_ID(ngap_gen::ID_MBS_SESSION_SETUP_REQUEST_TRANSFER),
                        criticality: reject(),
                        value: Ie::Id_MBSSessionSetupRequestTransfer(
                            ngap_gen::Id_MBSSessionSetupRequestTransfer(req.setup_transfer.clone()),
                        ),
                    },
                ]),
            },
        ),
        "BroadcastSessionSetupRequest",
    )
}

/// BROADCAST SESSION MODIFICATION REQUEST (TS 38.413 §9.2.15.4): MBS Session ID, and of
/// the MBS Service Area and the MBS Session Modification Request Transfer what has
/// changed.
fn build_broadcast_session_modification_request(
    req: &BroadcastCreate,
    area: bool,
    transfer: bool,
) -> Option<Vec<u8>> {
    use ngap_gen::{
        BroadcastSessionModificationRequestProtocolIEs_Entry as Entry,
        BroadcastSessionModificationRequestProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };
    let entry = |id, value| Entry {
        id: ProtocolIE_ID(id),
        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
        value,
    };
    let session = crate::ngap_mcast::generated_mbs_session_id(&req.tmgi);
    let mut ies = vec![entry(
        ngap_gen::ID_MBS_SESSION_ID,
        Ie::Id_MBS_SessionID(session),
    )];
    if area {
        ies.push(entry(
            ngap_gen::ID_MBS_SERVICE_AREA,
            Ie::Id_MBS_ServiceArea(mbs_service_area(&req.area)),
        ));
    }
    if transfer {
        let transfer =
            ngap_gen::Id_MBSSessionModificationRequestTransfer(req.setup_transfer.clone());
        ies.push(entry(
            ngap_gen::ID_MBS_SESSION_MODIFICATION_REQUEST_TRANSFER,
            Ie::Id_MBSSessionModificationRequestTransfer(transfer),
        ));
    }
    crate::ngap_mcast::encode_initiating(
        ngap_gen::ID_BROADCAST_SESSION_MODIFICATION,
        ngap_gen::Criticality::REJECT,
        ngap_gen::InitiatingMessageValue::Id_BroadcastSessionModification(
            ngap_gen::BroadcastSessionModificationRequest {
                protocol_i_es: ngap_gen::BroadcastSessionModificationRequestProtocolIEs(ies),
            },
        ),
        "BroadcastSessionModificationRequest",
    )
}

/// BROADCAST SESSION RELEASE REQUEST (TS 38.413 §9.2.15.7, `ngap-17.9.asn:3863`):
/// MBS Session ID (reject) and Cause (ignore). The cause is NAS normal-release:
/// the MB-SMF ended the session, at least at this node, or the node asked for it.
pub fn build_broadcast_session_release_request(tmgi: &Tmgi) -> Option<Vec<u8>> {
    use ngap_gen::{
        BroadcastSessionReleaseRequestProtocolIEs_Entry as Entry,
        BroadcastSessionReleaseRequestProtocolIEs_EntryValue as Ie, ProtocolIE_ID,
    };
    crate::ngap_mcast::encode_initiating(
        ngap_gen::ID_BROADCAST_SESSION_RELEASE,
        ngap_gen::Criticality::REJECT,
        ngap_gen::InitiatingMessageValue::Id_BroadcastSessionRelease(
            ngap_gen::BroadcastSessionReleaseRequest {
                protocol_i_es: ngap_gen::BroadcastSessionReleaseRequestProtocolIEs(vec![
                    Entry {
                        id: ProtocolIE_ID(ngap_gen::ID_MBS_SESSION_ID),
                        criticality: ngap_gen::Criticality(ngap_gen::Criticality::REJECT),
                        value: Ie::Id_MBS_SessionID(crate::ngap_mcast::generated_mbs_session_id(
                            tmgi,
                        )),
                    },
                    Entry {
                        id: ProtocolIE_ID(ngap_gen::ID_CAUSE),
                        criticality: ngap_gen::Criticality(ngap_gen::Criticality::IGNORE),
                        value: Ie::Id_Cause(ngap_gen::Cause::Nas(ngap_gen::CauseNas(
                            ngap_gen::CauseNas::NORMAL_RELEASE,
                        ))),
                    },
                ]),
            },
        ),
        "BroadcastSessionReleaseRequest",
    )
}

/// What a gNB sends of the Broadcast Session procedures, decoded (TS 38.413 §9.2.15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BroadcastOutcome {
    /// BROADCAST SESSION SETUP RESPONSE, with its optional Setup Response Transfer.
    SetupResponse {
        tmgi: Tmgi,
        transfer: Option<Vec<u8>>,
    },
    /// BROADCAST SESSION SETUP FAILURE, with its optional Setup Failure Transfer.
    SetupFailure {
        tmgi: Tmgi,
        transfer: Option<Vec<u8>>,
    },
    /// BROADCAST SESSION MODIFICATION RESPONSE or FAILURE, with its optional transfer.
    Modification {
        tmgi: Tmgi,
        success: bool,
        transfer: Option<Vec<u8>>,
    },
    /// BROADCAST SESSION RELEASE RESPONSE, with its optional Release Response Transfer.
    ReleaseResponse {
        tmgi: Tmgi,
        transfer: Option<Vec<u8>>,
    },
    /// BROADCAST SESSION RELEASE REQUIRED.
    ReleaseRequired { tmgi: Tmgi },
}

/// Decode a gNB's answer to a Broadcast Session procedure, or its Release Required.
/// `None` for anything else, or one without a usable MBS Session ID.
pub fn decode_broadcast_outcome(data: &[u8]) -> Option<BroadcastOutcome> {
    macro_rules! find {
        ($msg:expr, $ie:ident, $variant:ident) => {
            $msg.protocol_i_es.0.iter().find_map(|e| match &e.value {
                ngap_gen::$ie::$variant(v) => Some(v.clone()),
                _ => None,
            })
        };
    }
    let (pdu, _) = nextgcore_ngap_gen::decode_with_unknown_ies(data)
        .map_err(|e| log::warn!("Failed to decode a Broadcast Session outcome: {e:?}"))
        .ok()?;
    match pdu {
        ngap_gen::NGAP_PDU::SuccessfulOutcome(m) => match m.value {
            ngap_gen::SuccessfulOutcomeValue::Id_BroadcastSessionSetup(r) => {
                let id = find!(
                    r,
                    BroadcastSessionSetupResponseProtocolIEs_EntryValue,
                    Id_MBS_SessionID
                )?;
                Some(BroadcastOutcome::SetupResponse {
                    tmgi: crate::ngap_mcast::tmgi_from_generated(&id)?,
                    transfer: find!(
                        r,
                        BroadcastSessionSetupResponseProtocolIEs_EntryValue,
                        Id_MBSSessionSetupResponseTransfer
                    )
                    .map(|t| t.0),
                })
            }
            ngap_gen::SuccessfulOutcomeValue::Id_BroadcastSessionModification(r) => {
                let id = find!(
                    r,
                    BroadcastSessionModificationResponseProtocolIEs_EntryValue,
                    Id_MBS_SessionID
                )?;
                Some(BroadcastOutcome::Modification {
                    tmgi: crate::ngap_mcast::tmgi_from_generated(&id)?,
                    success: true,
                    transfer: find!(
                        r,
                        BroadcastSessionModificationResponseProtocolIEs_EntryValue,
                        Id_MBSSessionModificationResponseTransfer
                    )
                    .map(|t| t.0),
                })
            }
            ngap_gen::SuccessfulOutcomeValue::Id_BroadcastSessionRelease(r) => {
                let id = find!(
                    r,
                    BroadcastSessionReleaseResponseProtocolIEs_EntryValue,
                    Id_MBS_SessionID
                )?;
                Some(BroadcastOutcome::ReleaseResponse {
                    tmgi: crate::ngap_mcast::tmgi_from_generated(&id)?,
                    transfer: find!(
                        r,
                        BroadcastSessionReleaseResponseProtocolIEs_EntryValue,
                        Id_MBSSessionReleaseResponseTransfer
                    )
                    .map(|t| t.0),
                })
            }
            _ => None,
        },
        ngap_gen::NGAP_PDU::UnsuccessfulOutcome(m) => match m.value {
            ngap_gen::UnsuccessfulOutcomeValue::Id_BroadcastSessionSetup(f) => {
                let id = find!(
                    f,
                    BroadcastSessionSetupFailureProtocolIEs_EntryValue,
                    Id_MBS_SessionID
                )?;
                Some(BroadcastOutcome::SetupFailure {
                    tmgi: crate::ngap_mcast::tmgi_from_generated(&id)?,
                    transfer: find!(
                        f,
                        BroadcastSessionSetupFailureProtocolIEs_EntryValue,
                        Id_MBSSessionSetupFailureTransfer
                    )
                    .map(|t| t.0),
                })
            }
            ngap_gen::UnsuccessfulOutcomeValue::Id_BroadcastSessionModification(f) => {
                let id = find!(
                    f,
                    BroadcastSessionModificationFailureProtocolIEs_EntryValue,
                    Id_MBS_SessionID
                )?;
                Some(BroadcastOutcome::Modification {
                    tmgi: crate::ngap_mcast::tmgi_from_generated(&id)?,
                    success: false,
                    transfer: find!(
                        f,
                        BroadcastSessionModificationFailureProtocolIEs_EntryValue,
                        Id_MBSSessionModificationFailureTransfer
                    )
                    .map(|t| t.0),
                })
            }
            _ => None,
        },
        ngap_gen::NGAP_PDU::InitiatingMessage(m) => match m.value {
            ngap_gen::InitiatingMessageValue::Id_BroadcastSessionReleaseRequired(r) => {
                let id = find!(
                    r,
                    BroadcastSessionReleaseRequiredProtocolIEs_EntryValue,
                    Id_MBS_SessionID
                )?;
                Some(BroadcastOutcome::ReleaseRequired {
                    tmgi: crate::ngap_mcast::tmgi_from_generated(&id)?,
                })
            }
            _ => None,
        },
    }
}

// ============================================================================
// ContextStatusNotify egress, in order per context
// ============================================================================

/// The most notifications queued for one context; past it the oldest is dropped.
const MAX_QUEUED_NOTIFIES: usize = 64;

/// Per-context notification queues. A context's key is present while its sender
/// task runs, so notifications for one context are delivered in the order they
/// were produced.
static NOTIFY_QUEUES: Mutex<Option<HashMap<u64, VecDeque<BroadcastNotify>>>> = Mutex::new(None);

/// Queue `notifies` for delivery, each context's in order on its own task.
pub fn dispatch_notifies(notifies: Vec<BroadcastNotify>) {
    for n in notifies {
        let session_id = n.context_ref;
        let start = {
            let mut guard = NOTIFY_QUEUES
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let queues = guard.get_or_insert_with(HashMap::new);
            match queues.get_mut(&session_id) {
                Some(q) => {
                    if q.len() >= MAX_QUEUED_NOTIFIES {
                        q.pop_front();
                        log::warn!(
                            "Broadcast MBS context {session_id}: ContextStatusNotify backlog \
                             full; dropped the oldest"
                        );
                    }
                    q.push_back(n);
                    false
                }
                None => {
                    queues.insert(session_id, VecDeque::from([n]));
                    true
                }
            }
        };
        if start {
            match tokio::runtime::Handle::try_current() {
                Ok(handle) => {
                    handle.spawn(notify_worker(session_id));
                }
                Err(_) => {
                    log::warn!("ContextStatusNotify not sent (no tokio runtime)");
                    if let Some(q) = NOTIFY_QUEUES
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .as_mut()
                    {
                        q.remove(&session_id);
                    }
                }
            }
        }
    }
}

async fn notify_worker(session_id: u64) {
    loop {
        let next = {
            let mut guard = NOTIFY_QUEUES
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(queues) = guard.as_mut() else {
                return;
            };
            match queues.get_mut(&session_id).and_then(VecDeque::pop_front) {
                Some(n) => n,
                None => {
                    queues.remove(&session_id);
                    return;
                }
            }
        };
        send_notify(&next).await;
    }
}

/// POST one ContextStatusNotification (TS 29.518 §5.6.2.5) to the MB-SMF's
/// `notifyUri`: JSON, or multipart/related when it carries N2 containers.
/// Returns the HTTP status, or `None` when it was not delivered.
pub async fn send_notify(n: &BroadcastNotify) -> Option<u16> {
    let what = format!(
        "ContextStatusNotify for broadcast MBS context {}",
        n.context_ref
    );
    post_callback(
        nextgcore_sbi::callback::Callback::NAMF_MBS_BROADCAST_CONTEXT_STATUS,
        &n.callback_uri,
        &n.body,
        &n.parts,
        &what,
    )
    .await
}

/// POST `body` with its binary `parts` to a callback URI of the MB-SMF.
pub(crate) async fn post_callback(
    callback: nextgcore_sbi::callback::Callback,
    callback_uri: &str,
    body: &Value,
    parts: &[(String, Vec<u8>)],
    what: &str,
) -> Option<u16> {
    let answer = send_callback(callback, callback_uri, body, parts, what).await;
    answer.map(|r| r.status)
}

/// [`post_callback`], with the whole answer.
pub(crate) async fn send_callback(
    callback: nextgcore_sbi::callback::Callback,
    callback_uri: &str,
    body: &Value,
    parts: &[(String, Vec<u8>)],
    what: &str,
) -> Option<nextgcore_sbi::message::SbiResponse> {
    use nextgcore_sbi::message::SbiPart;
    let redacted = nextgcore_sbi::log_redact::redact_last_segment(callback_uri);
    let to = match nextgcore_sbi::callback::CallbackUri::new(callback_uri) {
        Ok(to) => to,
        Err(why) => {
            log::warn!("{what}: invalid notifyUri {redacted}: {why}");
            return None;
        }
    };
    let mut request = match callback.request(to.path()).with_json_body(body) {
        Ok(r) => r,
        Err(e) => {
            log::warn!("{what}: body build failed: {e}");
            return None;
        }
    };
    for (cid, data) in parts {
        request = request.with_part(SbiPart::with_content(
            cid,
            nextgcore_sbi::constants::content_type::APPLICATION_NGAP,
            bytes::Bytes::copy_from_slice(data),
        ));
    }
    match crate::namf_server::notify_client(&to)
        .send_request(request)
        .await
    {
        Ok(resp) => {
            if resp.is_success() {
                log::info!("{what} delivered to {redacted}");
            } else {
                log::warn!("{what} to {redacted} returned {}", resp.status);
            }
            Some(resp)
        }
        Err(e) => {
            log::warn!("{what} to {redacted} failed: {e}");
            None
        }
    }
}
