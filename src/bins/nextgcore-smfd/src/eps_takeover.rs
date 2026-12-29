//! A PDU session that its UE takes to EPS without N26 (#3707, TS 23.502 §4.11.2.2): the UE attaches
//! or asks for a PDN connection with the request type "handover" and the ID of the PDU session, and
//! the MME sets the Handover Indication.
//!
//! The Create Session Request changes nothing in 5GS: the SGW gets the session as it is, and this
//! SMF+PGW-C keeps who asked ([`Prepared`]). The downlink moves with the Modify Bearer Request that
//! has the indication too, once the UE has its bearer. Only then does 5GS lose the session (step
//! 14). A UE that does not get that far still has its session there.
//!
//! Some sessions cannot go (#3818, [`may_leave`]). Their UE is told that there is none, so that it
//! asks for a new connection, and the session in 5GS ends when it has that one ([`end_replaced`]).
//! Where a new connection would be refused too, the UE is told to stop asking.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::context::{smf_self, PduSessionType, PolicyBinding, SmfBearer, SmfSess, UpCnxState};
use crate::eps_to_5gs::ended_flows;
use crate::gtp_build::{FTeid, Gtp2Cause};
use crate::gtp_handler::{CreateSessionRequest, ModifyBearerRequest};
use crate::qos_in_eps::AtMme;
use crate::session_modification::DefaultQos;
use crate::{eps_iwk, eps_to_5gs, gsm_build, n2_transfer, unknown_downlink, up_security};

/// How long the UE has between the two requests. No specification gives a value; it is longer than
/// the MME repeats the ATTACH ACCEPT (T3450, 5 times 6 s, TS 24.301 Table 10.2.2).
const LIMIT: Duration = Duration::from_secs(60);

/// PDN types of TS 29.274 Table 8.34-1.
const PDN_TYPE_IPV4: u8 = 1;
const PDN_TYPE_IPV4V6: u8 = 3;

/// Where the takeover of a session is. Not in the state file: after a restart it counts as never
/// asked for, and the SGW gets "Context Not Found".
#[derive(Debug, Clone, Default)]
pub enum Takeover {
    #[default]
    No,
    /// An SGW has the session's data. The session is in 5GS.
    Prepared(Box<Prepared>),
    /// The UPF is asked to send the downlink to the SGW.
    Switching,
    /// It is in EPS, and the AMF has no SM context for it any more.
    Done,
    /// It cannot go. The UE has been told that there is no such session, and has not used it in 5GS
    /// since.
    Refused,
}

/// The PDN connection that a Create Session Request has asked for.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub(crate) at: Instant,
    sgw: SocketAddr,
    /// Its S5/S8 endpoints.
    control: FTeid,
    user: (u32, Ipv4Addr),
    ebi: u8,
    /// The session as the SGW knows it.
    view: SmfSess,
    /// #3799: the QoS that the MME gets with it.
    qos: AtMme,
}

impl Prepared {
    fn is_valid(&self) -> bool {
        self.at.elapsed() < LIMIT
    }

    /// Whether `req` of `peer` is for this connection.
    fn is_meant_by(&self, req: &ModifyBearerRequest, peer: SocketAddr) -> bool {
        let same = |f: &FTeid| f.teid == self.control.teid && f.ipv4_addr == self.control.ipv4_addr;
        self.sgw.ip() == peer.ip()
            && req.sender_f_teid.as_ref().is_none_or(same)
            && req.bearer_contexts.iter().all(|b| b.ebi == self.ebi)
    }
}

impl Takeover {
    /// Whether an SGW has asked for it and 5GS still has it.
    pub(crate) fn is_open(&self) -> bool {
        matches!(self, Self::Prepared(_) | Self::Switching)
    }

    /// The control TEID of the SGW that has asked for it.
    pub(crate) fn sgw_teid(&self) -> Option<u32> {
        match self {
            Self::Prepared(p) => Some(p.control.teid),
            _ => None,
        }
    }

    /// Whether the session can leave 5GS at any moment, for no longer than `limit`.
    pub(crate) fn is_moving(&self, limit: Duration) -> bool {
        match self {
            Self::Prepared(p) => p.is_valid() && p.at.elapsed() < limit,
            Self::Switching => true,
            Self::No | Self::Done | Self::Refused => false,
        }
    }
}

/// Why a session is not given to the SGW. What the UE does with it (TS 29.274 Table C.1, TS 24.301
/// §6.5.1.4.3): with [`Gtp2Cause::ContextNotFound`] it gets the ESM cause #54 and asks for a new
/// connection; with [`Gtp2Cause::ServiceNotSupported`] it gets #32 and does not ask for the APN for
/// some time; with another one it may ask for the handover again.
pub(crate) type Refusal = (Gtp2Cause, &'static str);

const NOT_FOUND: Refusal = (
    Gtp2Cause::ContextNotFound,
    "the UE has no such PDU session in 5GS",
);

/// What the answer to the SGW says.
#[derive(Debug)]
pub(crate) struct Offer {
    pub(crate) view: SmfSess,
    pub(crate) bearer: SmfBearer,
    pub(crate) cause: Gtp2Cause,
    prepared: Prepared,
}

/// The PDU session that `req` of the SGW at `sgw` asks for. Changes nothing, but for the note that
/// a session cannot go and is to be replaced.
pub(crate) async fn offer(req: &CreateSessionRequest, sgw: SocketAddr) -> Result<Offer, Refusal> {
    // Without it, the IMSI is only what the UE has said.
    if req.unauthenticated {
        let why = "the UE is not authenticated";
        return Err((Gtp2Cause::UserAuthenticationFailed, why));
    }
    let imsi = crate::gtp_handler::buffer_to_bcd(&req.imsi);
    let apn = req.apn.as_deref().unwrap_or_default();
    let psi = eps_iwk::pdu_session_id_from_pco(req.pco.as_deref(), req.epco.as_deref());
    let (sess, binding, uplink) = psi
        .and_then(|psi| find(&format!("imsi-{imsi}"), psi))
        .filter(|(_, b, _)| crate::event_exposure::same_dnn(&b.dnn, apn))
        .ok_or(NOT_FOUND)?;
    let qci = may_leave(&sess, &binding).inspect_err(|(cause, _)| {
        if *cause == Gtp2Cause::ContextNotFound {
            if let Ok(ctx) = smf_self().read() {
                ctx.sess_modify(sess.id, |s| s.takeover = Takeover::Refused);
            }
        }
    })?;
    let cause = match req.pdn_type {
        PDN_TYPE_IPV4 => Gtp2Cause::RequestAccepted,
        PDN_TYPE_IPV4V6 => Gtp2Cause::NewPdnTypeDueToNetworkPreference,
        _ => {
            let why = "the UE asks for another PDN type";
            return Err((Gtp2Cause::PreferredPdnTypeNotSupported, why));
        }
    };
    if crate::secondary_auth::refuses_pdn_connection(&imsi, apn).await {
        let why = "the APN needs a secondary authentication, which EPS does not have";
        return Err((Gtp2Cause::UserAuthenticationFailed, why));
    }

    let mut view = sess;
    view.gtp_rat_type = req.rat_type;
    view.extended_options = crate::gtp_handler::answers_extended(req);
    // Its record of the UE stays as it is.
    let mut ue = user_of(&view).ok_or(NOT_FOUND)?;
    use crate::gtp_handler::{handle_create_session_request, CreateSessionResult};
    if let CreateSessionResult::Rejected(cause) =
        handle_create_session_request(&mut view, &mut ue, req, true, true)
    {
        return Err((cause, "the request is not complete"));
    }
    // The session keeps what the policy gave it, whatever the MME has from the HSS.
    view.session_ambr.uplink = binding.ambr_ul_bps;
    view.session_ambr.downlink = binding.ambr_dl_bps;
    let arp = n2_transfer::Arp::default_flow(binding.arp_priority_level);
    let asked = &req.bearer_contexts[0];
    if !(5..=15).contains(&asked.ebi) {
        let why = "the EPS bearer identity is reserved";
        return Err((Gtp2Cause::MandatoryIeIncorrect, why));
    }
    let mut bearer = SmfBearer {
        ebi: asked.ebi,
        qfi: binding.qfi,
        pgw_s5u_teid: uplink.0,
        pgw_s5u_addr: Some(uplink.1.into()),
        ..Default::default()
    };
    bearer.qos.index = qci;
    bearer.qos.arp_priority_level = arp.priority_level;
    // They are disable flags (TS 29.274 §8.15).
    bearer.qos.arp_preempt_cap = !arp.may_trigger_pre_emption;
    bearer.qos.arp_preempt_vuln = !arp.pre_emptable;
    view.session_qos = bearer.qos.clone();

    let user = asked.s5u_sgw_f_teid.as_ref();
    let user = user.and_then(|f| Some((f.teid, f.ipv4_addr.filter(|a| !a.is_unspecified())?)));
    let (Some(control), Some(user)) = (req.sender_f_teid.clone(), user) else {
        let why = "the SGW has no IPv4 endpoint for the downlink";
        return Err((Gtp2Cause::MandatoryIeIncorrect, why));
    };
    let prepared = Prepared {
        at: Instant::now(),
        sgw,
        control,
        user,
        ebi: asked.ebi,
        view: view.clone(),
        qos: AtMme::of(&DefaultQos::of(&binding)),
    };
    Ok(Offer {
        view,
        bearer,
        cause,
        prepared,
    })
}

fn user_of(sess: &SmfSess) -> Option<crate::context::SmfUe> {
    smf_self().read().ok()?.ue_find_by_id(sess.smf_ue_id)
}

/// The live PDU session `psi` of `supi` in 5GS, with the UPF's tunnel for its uplink.
fn find(supi: &str, psi: u8) -> Option<(SmfSess, PolicyBinding, (u32, [u8; 4]))> {
    let ctx = smf_self();
    let ctx = ctx.read().ok()?;
    let (reference, binding) = {
        let bindings = ctx.policy_bindings.read().ok()?;
        let is_it = |b: &PolicyBinding| {
            b.supi == supi && b.psi == psi && !b.emergency && b.release_command.is_none()
        };
        let (reference, binding) = bindings.iter().find(|(_, b)| is_it(b))?;
        (reference.clone(), binding.clone())
    };
    let sess = ctx.sess_find_by_sm_context_ref(&reference)?;
    let uplink = ctx.upf_ul_endpoints.read().ok()?.get(&reference).copied()?;
    (!sess.in_eps() && !matches!(sess.takeover, Takeover::Switching))
        .then_some((sess, binding, uplink))
}

/// The QCI of the default bearer, if the session can be a PDN connection (TS 23.501 §5.17.2). With
/// "Context Not Found" the UE can have a new one instead.
fn may_leave(sess: &SmfSess, binding: &PolicyBinding) -> Result<u8, Refusal> {
    // First: a new connection would be without the protection as well (TS 23.501 §5.10.3).
    if up_security::integrity_required(binding.up_security) {
        let why = "its user plane needs integrity protection";
        return Err((Gtp2Cause::ServiceNotSupported, why));
    }
    let replace = |why| Err((Gtp2Cause::ContextNotFound, why));
    if sess.session_type != PduSessionType::Ipv4 || sess.ipv4_addr.is_none() {
        return replace("it is not an IPv4 one");
    }
    // TS 23.502 §4.11.2.1: the address is kept with SSC mode 1.
    if binding.ssc_mode != 1 {
        return replace("it has not SSC mode 1");
    }
    (binding.unless_gbr_default_flow(Some(5)))
        .and_then(|_| gsm_build::qci_for_5qi(binding.five_qi))
        .map_or_else(|| replace("its default QoS flow has no EPS bearer"), Ok)
}

impl Offer {
    /// Keep it until the Modify Bearer Request comes. `false` when the session is gone or has moved
    /// meanwhile. One for the same bearer of the UE, or for the same session, is replaced, so a UE
    /// has no more of them than EPS bearer identities.
    pub(crate) fn keep(&self) -> bool {
        let ctx = smf_self();
        let Ok(ctx) = ctx.read() else {
            return false;
        };
        let ebi = self.prepared.ebi;
        let is_replaced = |t: &Takeover| matches!(t, Takeover::Prepared(p) if p.ebi == ebi);
        let of_ue = |s: &SmfSess| s.smf_ue_id == self.view.smf_ue_id && is_replaced(&s.takeover);
        for other in ctx.sess_find_all_by(of_ue) {
            ctx.sess_modify(other.id, |s| {
                if is_replaced(&s.takeover) {
                    s.takeover = Takeover::No;
                }
            });
        }
        ctx.sess_modify(self.view.id, |s| {
            let is_here = !s.in_eps() && !matches!(s.takeover, Takeover::Switching);
            if is_here {
                s.takeover = Takeover::Prepared(Box::new(self.prepared.clone()));
            }
            is_here
        })
        .unwrap_or(false)
    }
}

/// The SGW at `peer` ends the connection before the UE has used it. `None` when it has none.
pub(crate) fn withdraw(sess_id: u64, peer: SocketAddr) -> Option<SmfSess> {
    let ctx = smf_self();
    let ctx = ctx.read().ok()?;
    ctx.sess_modify(sess_id, |s| match &s.takeover {
        Takeover::Prepared(p) if p.sgw.ip() == peer.ip() => {
            let view = p.view.clone();
            s.takeover = Takeover::No;
            Some(view)
        }
        _ => None,
    })?
}

/// The UE that `req` names has a new PDN connection: its sessions to the same DNN that could not
/// go end in 5GS (TS 23.502 §4.3.4.2), and not only when the AMF finds the UE gone. The UE has
/// released them locally (TS 24.501 §6.1.4.2). One that it uses in 5GS again stays.
pub(crate) fn end_replaced(req: &CreateSessionRequest) {
    // Without it, the IMSI is only what the UE has said.
    if req.unauthenticated {
        return;
    }
    let supi = format!("imsi-{}", crate::gtp_handler::buffer_to_bcd(&req.imsi));
    let apn = req.apn.as_deref().unwrap_or_default();
    let of_ue: Vec<(String, PolicyBinding)> = {
        let ctx = smf_self();
        let Ok(ctx) = ctx.read() else { return };
        let Ok(bindings) = ctx.policy_bindings.read() else {
            return;
        };
        let is_it =
            |b: &PolicyBinding| b.supi == supi && crate::event_exposure::same_dnn(&b.dnn, apn);
        let of_ue = bindings.iter().filter(|(_, b)| is_it(b));
        of_ue.map(|(r, b)| (r.clone(), b.clone())).collect()
    };
    for (reference, binding) in of_ue {
        let sess = {
            let ctx = smf_self();
            let ctx = ctx.read().ok();
            ctx.and_then(|ctx| ctx.sess_find_by_sm_context_ref(&reference))
        };
        if sess.is_some_and(|s| matches!(s.takeover, Takeover::Refused)) {
            let cause = crate::policy::gsm_cause::REGULAR_DEACTIVATION;
            let why = "the UE has a new connection in EPS instead";
            crate::start_network_release(&reference, &binding, cause, why);
        }
    }
}

/// The UE is in 5GS: what an SGW has asked for does not count any more.
pub(crate) fn is_in_5gs(sess: &mut SmfSess) {
    sess.takeover = Takeover::No;
}

/// Whether 5GS has lost the session of `sm_context_ref`, or is losing it now. An answer of the
/// NG-RAN that is late must not take the downlink back.
pub(crate) fn has_left_5gs(sm_context_ref: &str) -> bool {
    let ctx = smf_self();
    let sess = ctx.read().ok();
    sess.and_then(|ctx| ctx.sess_find_by_sm_context_ref(sm_context_ref))
        .is_some_and(|s| matches!(s.takeover, Takeover::Switching | Takeover::Done))
}

/// The Modify Bearer Request `req` of `peer` for the session `sess`: its downlink goes to the SGW,
/// and 5GS loses it. When it fails, the session is in 5GS as before.
pub(crate) async fn switch(
    sess: &SmfSess,
    req: &ModifyBearerRequest,
    peer: SocketAddr,
) -> Result<SmfSess, Refusal> {
    let reference = sess.sm_context_ref.as_deref().ok_or(NOT_FOUND)?;
    let binding = crate::lookup_policy_binding(reference)
        .filter(|b| b.release_command.is_none())
        .ok_or(NOT_FOUND)?;
    let upf_seid = crate::lookup_upf_seid(reference).ok_or(NOT_FOUND)?;
    let modify = |change: &mut dyn FnMut(&mut SmfSess)| {
        let ctx = smf_self();
        let done = ctx.read().ok().map(|ctx| ctx.sess_modify(sess.id, change));
        done.flatten()
    };

    let mut taken = None;
    modify(&mut |s| {
        if let Takeover::Prepared(p) = &s.takeover {
            if req.handover && p.is_valid() && p.is_meant_by(req, peer) {
                taken = Some(p.clone());
                s.takeover = Takeover::Switching;
            }
        }
    });
    let prepared = taken.ok_or((
        Gtp2Cause::ContextNotFound,
        "no Create Session Request with the Handover Indication goes with it",
    ))?;
    let user = (req.bearer_contexts.first())
        .and_then(|b| b.s4u_sgsn_f_teid.as_ref())
        .and_then(|f| Some((f.teid, f.ipv4_addr?)))
        .unwrap_or(prepared.user);

    let was_active = crate::up_connection_active(reference);
    let (teid, address) = (user.0, user.1.octets());
    let seid = sess.smf_n4_seid;
    let before = unknown_downlink::begin(reference);
    let moved = crate::pfcp_session_modify(seid, upf_seid, teid, address, was_active, None).await;
    if let Err(e) = moved {
        log::error!("ref={reference}: the UPF did not take the downlink to the SGW ({e})");
        unknown_downlink::failed(reference, &e, before);
        modify(&mut |s| {
            if matches!(s.takeover, Takeover::Switching) {
                s.takeover = Takeover::Prepared(prepared.clone());
            }
        });
        return Err((
            Gtp2Cause::SystemFailure,
            "the UPF did not take the downlink",
        ));
    }

    crate::context::interleave("eps_takeover");
    let mut in_eps = None;
    let mut is_active = was_active;
    modify(&mut |s| {
        // The UE has come back to 5GS meanwhile.
        if !matches!(s.takeover, Takeover::Switching) {
            return;
        }
        is_active |= s.up_cnx_state != UpCnxState::Deactivated;
        let view = &prepared.view;
        s.takeover = Takeover::Done;
        s.moved_to_eps = true;
        s.asked_for_eps_at = None;
        s.up_cnx_state = UpCnxState::Deactivated;
        s.up_cnx_restored = false;
        s.upf_n4_seid = upf_seid;
        s.sm_context_status_uri = None;
        s.gtp_rat_type = view.gtp_rat_type;
        s.extended_options = view.extended_options;
        s.sgw_s5c_teid = view.sgw_s5c_teid;
        s.sgw_s5c_interface_type = view.sgw_s5c_interface_type;
        s.sgw_s5c_ip = view.sgw_s5c_ip.clone();
        s.sgw_restart_counter = view.sgw_restart_counter;
        s.sgw_attached_at = view.sgw_attached_at;
        s.qos_changes.at_mme = Some(prepared.qos.clone());
        in_eps = Some(s.clone());
    });
    let Some(in_eps) = in_eps else {
        return Err((
            Gtp2Cause::ContextNotFound,
            "the UE is back in 5GS, or the session has ended",
        ));
    };
    // The other bearers had their identities from the AMF, which does not know them any more.
    ended_flows::end(&in_eps, |_| true);
    set_default_bearer(&in_eps, &binding, prepared.ebi, user);

    crate::session_modification::ended_by_takeover(reference);
    crate::ue_reachability::clear(reference, "the UE has taken the session to EPS");
    crate::session_modification::update_binding(reference, |b| {
        b.sm_context_status_uri = None;
        b.mapped_eps_bearer_id = Some(prepared.ebi);
        // Those of the other flows were the AMF's.
        b.qos_flows.iter_mut().for_each(|f| f.ebi = None);
        b.network_paging = None;
        b.dl_data_pending = false;
    });
    log::info!("ref={reference}: the UE has taken the session to EPS, without N26");
    leave_5gs(binding, is_active);
    Ok(in_eps)
}

/// The MME gives the bearer identities in EPS: the default bearer gets `ebi`.
fn set_default_bearer(sess: &SmfSess, binding: &PolicyBinding, ebi: u8, user: (u32, Ipv4Addr)) {
    let default = eps_to_5gs::session_bearers(sess).first().map(|b| b.id);
    let default = default.or_else(|| {
        let (qfi, five_qi, arp) = (binding.qfi, binding.five_qi, binding.arp_priority_level);
        eps_iwk::record_mapped_eps_bearer(sess.id, ebi, qfi, five_qi, arp, &binding.supi)
    });
    let Some(id) = default else { return };
    let ctx = smf_self();
    let Ok(ctx) = ctx.read() else { return };
    ctx.bearer_modify(id, |b| {
        b.ebi = ebi;
        b.is_ebi_revoked = false;
        b.sgw_s5u_teid = user.0;
        b.sgw_s5u_ip.ipv4 = Some(user.1);
    });
}

/// Step 14: the NG-RAN releases its resources, if it has any, and no N1 message goes to the UE.
/// The AMF is told that the SM context is released "due to handover to EPS" (step 11, TS 29.502
/// §5.2.2.5.1).
fn leave_5gs(binding: PolicyBinding, is_active: bool) {
    let Some(amf_uri) = binding.sm_context_status_uri else {
        return;
    };
    let running = crate::SideEffectsRunning::begin();
    tokio::spawn(async move {
        let _running = running;
        if is_active {
            let n2 = crate::build_release_command_transfer();
            crate::send_n2_release_transfer(&amf_uri, &binding.supi, binding.psi, &n2).await;
        }
        let cause = Some("PDU_SESSION_HANDED_OVER");
        crate::send_sm_context_status_notification(Some(&amf_uri), "RELEASED", cause).await;
    });
}

/// The mapped 5GS parameters for the UE (TS 23.502 §4.11.1.1), those that the session has.
pub(crate) fn mapped_containers(
    view: &SmfSess,
    bearer: &SmfBearer,
    plmn: [u8; 3],
) -> Vec<eps_iwk::Container> {
    let ambr = &view.session_ambr;
    eps_iwk::mapped_5gs_containers(&view.s_nssai, plmn, ambr.downlink, ambr.uplink, bearer)
}
