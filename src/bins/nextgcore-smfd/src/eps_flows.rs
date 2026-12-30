//! The EPS bearers of the QoS flows besides the default one (#3801).
//!
//! In 5GS the AMF assigns an EPS bearer identity to each QoS flow that can go to EPS (TS 23.502
//! §4.11.1.4.1). The UE gets it with the mapped EPS bearer context, the NG-RAN as the E-RAB ID,
//! and the MME as a dedicated bearer of the PDN connection. In EPS the downlink packets of the
//! flow's PCC rules go to the bearer's own S5/S8-U tunnel; their PDRs and QERs stay.
//!
//! A flow without such a bearer has none in EPS: "traffic flows corresponding to GBR QoS Flow for
//! which no EBI has been assigned will continue flowing on the default EPS bearer" (TS 23.502
//! §4.11.1.2.1). The gates and the MBR of its rules still apply.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, Ordering};

use nextgcore_gtp::v2::ProtocolOptions;
use serde_json::{json, Value};

use crate::context::{self, FlowDirection, PolicyBinding, SmfBearer, SmfContext, SmfSess};
use crate::eps_bearer::{self, assign_precedences, DISALLOW_UPLINK};
use crate::eps_flow_changes::{self, AtUe, Wanted};
use crate::eps_tft::{self, PacketFilter};
use crate::gtp_build::build_create_bearer_request;
use crate::gtp_path::S5S8Server;
use crate::n4_build::{apply_action, FarParams, SessionModificationParams};
use crate::pcc_sdf::{SdfRule, SdfUpdate};
use crate::qos_flow::{is_gbr, QosFlow};
use crate::{eps_iwk, gsm_build, SmContextLock, DL_FAR_ID};

/// The EPS bearers of a session, the default one included, without
/// `smf.policy.eps_bearers_per_session`. A UE has 11 for all its sessions.
pub(crate) const DEFAULT_PER_SESSION: u8 = 4;
static PER_SESSION: AtomicU8 = AtomicU8::new(DEFAULT_PER_SESSION);

/// The FAR of a bearer's downlink is this and its identity.
const FAR_BASE: u32 = 0xA0;

/// `smf_eps_flows_without_bearer_total{reason}`: `no_equivalent` for a flow that EPS cannot
/// have, `limit` for one over the limit of the session, `amf` for one that the AMF gave no
/// identity, `mme` for one whose bearer the MME did not take, `revoked` for one whose identity the
/// AMF took back.
static WITHOUT_BEARER: nextgcore_metrics::nf::CounterFamily =
    nextgcore_metrics::nf::CounterFamily::new(
        "smf_eps_flows_without_bearer_total",
        "QoS flows that got no EPS bearer of their own",
        &["reason"],
    );

pub(crate) fn render_metrics(out: &mut String) {
    WITHOUT_BEARER.render(out);
}

#[cfg(test)]
pub(crate) fn per_session() -> u8 {
    PER_SESSION.load(Ordering::Relaxed)
}

/// Check `smf.policy.eps_bearers_per_session`.
pub(crate) fn checked(per_session: u8) -> anyhow::Result<u8> {
    if !(1..=11).contains(&per_session) {
        anyhow::bail!("smf.policy.eps_bearers_per_session is {per_session}, not 1 to 11");
    }
    Ok(per_session)
}

pub(crate) fn configure(per_session: u8) {
    PER_SESSION.store(per_session, Ordering::Relaxed);
}

/// A QoS flow as an EPS bearer.
pub(crate) struct Bearer<'a> {
    pub flow: &'a QosFlow,
    pub qci: u8,
    pub filters: Vec<PacketFilter>,
}

impl Bearer<'_> {
    /// The QoS of the bearer (TS 23.502 Annex C), in bit/s.
    pub(crate) fn qos(&self) -> context::Qos {
        let rates = self.flow.rates.unwrap_or_default();
        let arp = self.flow.setup().arp;
        context::Qos {
            index: self.qci,
            arp_priority_level: arp.priority_level.clamp(1, 15),
            // Disable flags (TS 29.274 §8.15).
            arp_preempt_cap: !arp.may_trigger_pre_emption,
            arp_preempt_vuln: !arp.pre_emptable,
            mbr_uplink: rates.mfbr_ul,
            mbr_downlink: rates.mfbr_dl,
            gbr_uplink: rates.gfbr_ul,
            gbr_downlink: rates.gfbr_dl,
        }
    }

    /// `None` when it is too long for its IE.
    pub(crate) fn tft(&self) -> Option<Vec<u8>> {
        let tft = eps_tft::encode(eps_tft::op::CREATE_NEW_TFT, &self.filters).ok()?;
        (tft.len() <= usize::from(u8::MAX)).then_some(tft)
    }
}

/// Those of `flows` that EPS can have as a dedicated bearer. The packet filters are those that
/// the UE has of the `rules`, in the order of the rules' precedence; no two of the session have
/// the same one (TS 24.501 §6.3.2.4 b) 4) ii)).
pub(crate) fn bearers<'a>(rules: &[SdfRule], flows: &'a [QosFlow]) -> Vec<Bearer<'a>> {
    bearers_beside(rules, flows, &[])
}

/// [`bearers`] that do not use the precedences `taken` by packet filters of other bearers.
pub(crate) fn bearers_beside<'a>(
    rules: &[SdfRule],
    flows: &'a [QosFlow],
    taken: &[u8],
) -> Vec<Bearer<'a>> {
    let mut rules: Vec<&SdfRule> = rules.iter().filter(|r| r.flow.is_some()).collect();
    rules.sort_by_key(|r| (r.precedence, &r.rule_id));
    let (mut qfis, mut filters) = (Vec::new(), Vec::new());
    for rule in rules {
        for f in rule.ue.iter().flat_map(|ue| &ue.filters) {
            qfis.extend(rule.flow.map(|flow| flow.qfi));
            filters.push(PacketFilter {
                direction: match (f.uplink, f.downlink) {
                    (true, true) => FlowDirection::Bidirectional,
                    (true, false) => FlowDirection::UplinkOnly,
                    _ => FlowDirection::DownlinkOnly,
                },
                identifier: 0,
                precedence: u8::try_from(rule.precedence).unwrap_or(u8::MAX),
                flow_description: f.flow.clone(),
            });
        }
    }
    if assign_precedences(&mut filters, taken).is_err() {
        // Too many at the end of the range. Their order is what counts.
        let free = (0..=u8::MAX).filter(|p| !taken.contains(p));
        for (precedence, f) in free.zip(&mut filters) {
            f.precedence = precedence;
        }
    }
    let of_rules = filters.iter().map(|f| f.precedence);
    let taken: Vec<u8> = of_rules.chain(taken.iter().copied()).collect();
    let mut free = (0..=u8::MAX).rev().filter(|p| !taken.contains(p));
    let bearer = |flow: &'a QosFlow| {
        let qci = gsm_build::qci_for_5qi(flow.binding.five_qi)?;
        let of_flow = qfis.iter().zip(&filters).filter(|(q, _)| **q == flow.qfi);
        let mut filters: Vec<PacketFilter> = of_flow.map(|(_, f)| f.clone()).collect();
        if filters.is_empty() {
            // The UE has no uplink for it, but the TFT of a dedicated bearer needs one.
            filters.push(PacketFilter {
                direction: FlowDirection::UplinkOnly,
                identifier: 0,
                precedence: free.next()?,
                flow_description: DISALLOW_UPLINK.into(),
            });
        }
        for (identifier, f) in (0..).zip(&mut filters) {
            f.identifier = identifier;
        }
        let bearer = Bearer { flow, qci, filters };
        bearer.tft().is_some().then_some(bearer)
    };
    flows.iter().filter_map(bearer).collect()
}

/// The mapped EPS bearer contexts of the flows that have an identity, by it.
pub(crate) fn contexts(rules: &[SdfRule], flows: &[QosFlow]) -> BTreeMap<u8, Vec<u8>> {
    let with = |b: Bearer| {
        let ebi = b.flow.ebi?;
        let context = gsm_build::encode_mapped_dedicated_bearer(ebi, &b.qos(), &b.filters)?;
        Some((ebi, context))
    };
    let all = bearers(rules, flows).into_iter();
    all.filter_map(with).collect()
}

/// The flows that get an identity, the most important first: a GBR flow before the others, then
/// by the priority level of the ARP. Of equal ones, that which has an identity keeps it.
pub(crate) fn chosen(bearers: &[Bearer]) -> Vec<u8> {
    let mut by_rank: Vec<&QosFlow> = bearers.iter().map(|b| b.flow).collect();
    by_rank.sort_by_key(|f| {
        let level = f.binding.arp.priority_level;
        (f.rates.is_none(), level, f.ebi.is_none())
    });
    by_rank.iter().take(limit()).map(|f| f.qfi).collect()
}

/// How many flows of a session can have a bearer besides the default flow.
pub(crate) fn limit() -> usize {
    usize::from(PER_SESSION.load(Ordering::Relaxed)).saturating_sub(1)
}

/// The session for which the AMF is asked.
#[derive(Debug, Clone, Default)]
pub(crate) struct Asking {
    pub amf_uri: Option<String>,
    pub supi: String,
    pub psi: u8,
}

/// Identities that the AMF has just assigned. They go back to it unless the session [`keep`]s
/// them: it can have ended while the AMF was asked.
///
/// [`keep`]: Self::keep
#[derive(Debug, Default)]
pub(crate) struct Assigned {
    of: Asking,
    ebis: Vec<u8>,
}

impl Assigned {
    pub(crate) fn keep(&mut self) {
        self.ebis.clear();
    }
}

impl Drop for Assigned {
    fn drop(&mut self) {
        let ebis = std::mem::take(&mut self.ebis);
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if ebis.is_empty() {
            return;
        }
        let of = std::mem::take(&mut self.of);
        runtime.spawn(async move {
            eps_iwk::release_ebis(of.amf_uri.as_deref(), &of.supi, of.psi, &ebis).await;
        });
    }
}

/// Ask for the identities of a new session: that of its default flow with the priority level
/// `default_level`, which is returned, and those of `flows`, which get them. Without the first
/// one the session cannot move to EPS, so the others get none either.
pub(crate) async fn at_establishment(
    of: Asking,
    (default_five_qi, default_level): (u8, u8),
    rules: &[SdfRule],
    flows: &mut [QosFlow],
) -> (Option<u8>, Assigned) {
    let default_arp = eps_iwk::default_flow_arp(default_level);
    ask(of, Some(default_arp), default_five_qi, rules, flows, None).await
}

/// The PCC rules of the session with `binding` are now `rules`, on `flows`: ask for what the new
/// ones need, and give back what the others had. For a session in EPS the MME has the identities,
/// and is asked once the rules are in force ([`crate::eps_flow_changes`]).
pub(crate) async fn follow(
    sm_context_ref: &str,
    binding: &PolicyBinding,
    default_five_qi: u8,
    rules: &[SdfRule],
    flows: &mut [QosFlow],
) -> Assigned {
    let sess = context::smf_self()
        .read()
        .ok()
        .and_then(|ctx| ctx.sess_find_by_sm_context_ref(sm_context_ref));
    if let Some(sess) = sess.filter(SmfSess::in_eps) {
        // The answer of the MME finds no flow for these.
        let is_gone = |b: &SmfBearer| !flows.iter().any(|f| f.qfi == b.qfi);
        remove_bearers(&sess, |b| b.ebi == 0 && is_gone(b));
        return Assigned::default();
    }
    if !eps_iwk::enabled() || binding.mapped_eps_bearer_id.is_none() {
        return Assigned::default();
    }
    let of = Asking {
        amf_uri: binding.sm_context_status_uri.clone(),
        supi: binding.supi.clone(),
        psi: binding.psi,
    };
    ask(of, None, default_five_qi, rules, flows, Some(binding))
        .await
        .1
}

/// One Namf_Communication_EBIAssignment for all that changes. `binding` is that of a
/// session that there is already, with the flows that it had.
async fn ask(
    of: Asking,
    default_arp: Option<Value>,
    default_five_qi: u8,
    rules: &[SdfRule],
    flows: &mut [QosFlow],
    binding: Option<&PolicyBinding>,
) -> (Option<u8>, Assigned) {
    let before = binding.map_or(&[][..], |b| &b.qos_flows);
    let of_default = binding.and_then(|b| b.mapped_eps_bearer_id);
    // Without a default bearer no other one goes to EPS.
    let moves =
        gsm_build::qci_for_5qi(default_five_qi).is_some() && is_gbr(default_five_qi) != Some(true);
    let (possible, chosen) = {
        let bearers = bearers(rules, flows);
        let possible: Vec<u8> = bearers.iter().map(|b| b.flow.qfi).collect();
        (possible, if moves { chosen(&bearers) } else { Vec::new() })
    };
    for f in flows.iter_mut().filter(|f| !chosen.contains(&f.qfi)) {
        f.ebi = None;
    }
    let held = |ebi: u8| of_default == Some(ebi) || flows.iter().any(|f| f.ebi == Some(ebi));
    let mut released: Vec<u8> = before.iter().filter_map(|f| f.ebi).collect();
    released.retain(|ebi| !held(*ebi));
    let with_new_arp = flows.iter().filter(|f| {
        let mut before = before.iter();
        f.ebi.is_some() && before.any(|b| b.ebi == f.ebi && b.binding.arp != f.binding.arp)
    });
    let modified: Vec<Value> = with_new_arp
        .map(|f| json!({ "epsBearerId": f.ebi, "arp": arp_of(f) }))
        .collect();
    let without = |qfi: &u8| flows.iter().find(|f| f.qfi == *qfi && f.ebi.is_none());
    let new: Vec<(u8, Value)> = (chosen.iter().filter_map(without))
        .map(|f| (f.qfi, arp_of(f)))
        .collect();
    let mut wanted: Vec<Value> = default_arp.iter().cloned().collect();
    wanted.extend(new.iter().map(|(_, arp)| arp.clone()));

    let mut given = request(&of, &wanted, &released, &modified).await;
    given.retain(|(ebi, _)| !held(*ebi));
    let has_default = default_arp.is_none();
    let default = default_arp.and_then(|arp| take(&mut given, &arp));
    let mut assigned: Vec<u8> = default.into_iter().collect();
    if has_default || default.is_some() {
        for (qfi, arp) in &new {
            let ebi = take(&mut given, arp);
            assigned.extend(ebi);
            for f in flows.iter_mut().filter(|f| f.qfi == *qfi) {
                f.ebi = ebi;
            }
        }
        if moves {
            note_left_out(&of, flows, before, &possible, &chosen);
        }
    }
    // What is left was not asked for, or the session has no use for it.
    drop(Assigned {
        of: of.clone(),
        ebis: given.into_iter().map(|(ebi, _)| ebi).collect(),
    });
    let assigned = Assigned { of, ebis: assigned };
    (default, assigned)
}

fn arp_of(flow: &QosFlow) -> Value {
    flow.setup().arp.to_sbi_json()
}

/// Take the first identity that the AMF assigned for `arp`: flows with the same one are equal.
fn take(given: &mut Vec<(u8, Value)>, arp: &Value) -> Option<u8> {
    let at = given.iter().position(|(_, of)| of.is_null() || of == arp)?;
    Some(given.remove(at).0)
}

/// Send the request, if there is something to ask: the identities assigned, with their ARPs.
async fn request(
    of: &Asking,
    wanted: &[Value],
    released: &[u8],
    modified: &[Value],
) -> Vec<(u8, Value)> {
    let mut body = json!({ "pduSessionId": of.psi });
    let mut lists = 0;
    for (name, list) in [
        ("arpList", json!(wanted)),
        ("releasedEbiList", json!(released)),
        ("modifiedEbiList", json!(modified)),
    ] {
        if list.as_array().is_some_and(|l| !l.is_empty()) {
            body[name] = list;
            lists += 1;
        }
    }
    if lists == 0 {
        return Vec::new();
    }
    let amf_uri = of.amf_uri.as_deref();
    let asked = eps_iwk::post_assign_ebi(amf_uri, &of.supi, of.psi, &body, "assignment");
    let answer = asked.await;
    let ue = context::log_ue(&of.supi);
    if let Some(answer) = answer.as_ref().filter(|a| a.status == 200) {
        return eps_iwk::assigned_ebis(answer.http.content.as_deref().unwrap_or_default());
    }
    if let Some(answer) = &answer {
        log::warn!(
            "[{ue}] PSI {}: the AMF assigns no EPS bearer identity (status {})",
            of.psi,
            answer.status
        );
    }
    // It refused the whole request (TS 29.518 §5.2.2.6.1).
    drop(Assigned {
        of: of.clone(),
        ebis: released.to_vec(),
    });
    Vec::new()
}

/// Log and count, once, each flow that has no EPS bearer.
fn note_left_out(
    of: &Asking,
    flows: &[QosFlow],
    before: &[QosFlow],
    possible: &[u8],
    chosen: &[u8],
) {
    let known = |f: &QosFlow| before.iter().any(|b| b.qfi == f.qfi && b.ebi.is_none());
    for f in flows.iter().filter(|f| f.ebi.is_none() && !known(f)) {
        let (reason, why) = match () {
            _ if !possible.contains(&f.qfi) => ("no_equivalent", "EPS has no such bearer"),
            _ if !chosen.contains(&f.qfi) => ("limit", "smf.policy.eps_bearers_per_session"),
            _ => ("amf", "the AMF assigned no identity"),
        };
        left_out(&of.supi, of.psi, f.qfi, reason, why);
    }
}

/// The AMF has revoked the identity of QoS flow `qfi`.
pub(crate) fn revoked(supi: &str, psi: u8, qfi: u8) {
    left_out(supi, psi, qfi, "revoked", "the AMF revoked its identity");
}

/// Give the identities `ebis` of the session with `binding` back to the AMF.
pub(crate) fn give_back(binding: &PolicyBinding, ebis: Vec<u8>) {
    let of = Asking {
        amf_uri: binding.sm_context_status_uri.clone(),
        supi: binding.supi.clone(),
        psi: binding.psi,
    };
    drop(Assigned { of, ebis });
}

pub(crate) fn left_out(supi: &str, psi: u8, qfi: u8, reason: &'static str, why: &str) {
    log::warn!(
        "[{}] PSI {psi}: QoS flow {qfi} has no EPS bearer ({why}); in EPS its packets go over \
         the default bearer",
        context::log_ue(supi)
    );
    WITHOUT_BEARER.inc(&[reason]);
}

impl PolicyBinding {
    /// The EPS bearer identities of the session.
    pub(crate) fn eps_bearer_ids(&self) -> Vec<u8> {
        let flows = self.qos_flows.iter().filter_map(|f| f.ebi);
        self.mapped_eps_bearer_id.into_iter().chain(flows).collect()
    }

    /// Forget those of its identities that are also in `others`.
    pub(crate) fn drop_eps_bearer_ids(&mut self, others: &[u8]) {
        let flows = self.qos_flows.iter_mut().map(|f| &mut f.ebi);
        for ebi in flows.chain([&mut self.mapped_eps_bearer_id]) {
            ebi.take_if(|e| others.contains(e));
        }
    }
}

/// The FAR that the downlink of `flow` has at the UPF, when it is not that of the session.
pub(crate) fn own_far(flow: &QosFlow) -> Option<u32> {
    let ebi = flow.ebi.filter(|_| flow.has_own_far)?;
    Some(FAR_BASE + u32::from(ebi))
}

/// Add to `params`, which make the `update` of the PCC rules, what the bearers of a session in
/// EPS need: the new downlink PDRs of a flow go through its FAR, and that of a flow of `before`
/// that has ended goes. Nothing for a session in 5GS.
pub(crate) fn complete(
    params: &mut SessionModificationParams,
    before: &[QosFlow],
    update: &SdfUpdate,
) {
    for (flow, far) in update.flows.iter().filter_map(|f| Some((f, own_far(f)?))) {
        let of_flow = |r: &&SdfRule| r.flow.is_some_and(|on| on.qfi == flow.qfi);
        let rules = update.create_dl_pdrs.iter().filter(of_flow);
        let pdrs: Vec<u16> = rules.flat_map(|r| r.dl_pdr_ids.iter().copied()).collect();
        for pdr in params.create_pdrs.iter_mut() {
            if pdrs.contains(&pdr.pdr_id) {
                pdr.far_id = Some(far);
            }
        }
    }
    let now: Vec<u32> = update.flows.iter().filter_map(own_far).collect();
    let ended = before.iter().filter_map(own_far);
    params
        .remove_far_ids
        .extend(ended.filter(|far| !now.contains(far)));
}

fn downlink_pdrs(binding: &PolicyBinding, qfi: u8) -> impl Iterator<Item = u16> + '_ {
    let of_flow = move |r: &&SdfRule| r.flow.is_some_and(|f| f.qfi == qfi);
    let rules = binding.pcc_sdf.iter().filter(of_flow);
    rules.flat_map(|r| r.dl_pdr_ids.iter().copied())
}

/// The packets of `flow` go through the FAR of the session again. After a move that the UPF did not
/// answer they may go through one of their own, which the UPF has or not: so it is not removed, and
/// the next move sets it.
fn to_session_far(binding: &PolicyBinding, flow: &QosFlow, params: &mut SessionModificationParams) {
    let far = own_far(flow);
    if far.is_some() || binding.downlink_unknown {
        let pdrs = downlink_pdrs(binding, flow.qfi).map(|pdr| (pdr, DL_FAR_ID));
        params.update_pdr_fars.extend(pdrs);
        params.remove_far_ids.extend(far);
    }
}

/// Remove the bearers of QoS flows that `which` names from the session's list.
fn remove_bearers(sess: &SmfSess, which: impl Fn(&SmfBearer) -> bool) {
    if let Ok(ctx) = context::smf_self().read() {
        for id in &sess.bearer_ids {
            let bearer = ctx.bearer_find_by_id(*id);
            if bearer.is_some_and(|b| b.is_of_qos_flow && which(&b)) {
                ctx.bearer_remove(*id);
            }
        }
    }
}

fn change_flows(sm_context_ref: &str, change: impl Fn(&mut QosFlow)) {
    crate::session_modification::update_binding(sm_context_ref, |b| {
        b.qos_flows.iter_mut().for_each(change);
    });
}

async fn applying(sm_context_ref: &str) -> SmContextLock {
    SmContextLock::acquire(crate::policy_apply_locks(), sm_context_ref).await
}

/// A Modify Bearer Request for a session with QoS flows that have an EPS bearer. No PCC rule
/// changes while it lives. When it ends without [`done`], the session is as before.
///
/// [`done`]: Self::done
pub(crate) struct Downlinks {
    reference: String,
    binding: PolicyBinding,
    /// The flows as the MME was given them, if the session is on its way.
    given: Vec<Wanted>,
    /// The bearers that the SGW-C names for the first time.
    added: Vec<u64>,
    /// The identities whose flows get a FAR of their own.
    new_fars: Vec<u8>,
    _applying: SmContextLock,
}

/// Add the bearer of `flow` to the list of the session. `ebi` is 0 as long as the MME has assigned
/// none.
fn store(ctx: &SmfContext, sess_id: u64, flow: &Wanted, ebi: u8) -> Option<SmfBearer> {
    let id = ctx.bearer_add(sess_id)?.id;
    let form = &flow.form;
    let added = ctx.bearer_modify(id, |new| {
        (new.ebi, new.qfi, new.qos) = (ebi, form.qfi, form.qos.clone());
        new.is_of_qos_flow = true;
        new.at_ue = flow.at_ue.clone();
        new.clone()
    })?;
    // So that no bearer activated in EPS gets a precedence of these.
    eps_bearer::set_filters(ctx, &added, &form.filters);
    ctx.bearer_find_by_id(id)
}

/// Take the `asked` bearers of the session's flows into its list, as the MME was given them.
pub(crate) async fn downlinks(sess: &SmfSess, asked: &[u8]) -> Option<Downlinks> {
    let reference = sess.sm_context_ref.clone()?;
    let given = |binding: &PolicyBinding| {
        if sess.in_eps() {
            return Vec::new();
        }
        let given = sess.qos_changes.flows.given.clone();
        given.unwrap_or_else(|| eps_flow_changes::wanted_bearers(binding, &[]))
    };
    let has_some = |b: &PolicyBinding| match sess.in_eps() {
        true => b.qos_flows.iter().any(|f| f.ebi.is_some()),
        false => !(b.qos_flows.is_empty() && given(b).is_empty()),
    };
    crate::lookup_policy_binding(&reference).filter(has_some)?;
    let _applying = applying(&reference).await;
    let binding = crate::lookup_policy_binding(&reference).filter(has_some)?;
    let given = given(&binding);
    let mut added = Vec::new();
    if let Ok(ctx) = context::smf_self().read() {
        for flow in &given {
            let ebi = flow.ebi.filter(|e| asked.contains(e));
            let ebi = ebi.filter(|e| ctx.bearer_find_by_ebi(sess.id, *e).is_none());
            let bearer = ebi.and_then(|ebi| store(&ctx, sess.id, flow, ebi));
            added.extend(bearer.map(|b| b.id));
        }
    }
    Some(Downlinks {
        reference,
        binding,
        given,
        added,
        new_fars: Vec::new(),
        _applying,
    })
}

impl Downlinks {
    /// What the UPF is to change for the `modified` bearers: each has a FAR of its own toward
    /// its tunnel at the SGW-U, and the downlink PDRs of its flow's rules go through it.
    pub(crate) fn change<'b>(
        &mut self,
        modified: impl Iterator<Item = &'b SmfBearer>,
        end_marker: bool,
    ) -> SessionModificationParams {
        let mut params = SessionModificationParams::default();
        for bearer in modified.filter(|b| b.is_of_qos_flow) {
            let mut flows = self.binding.qos_flows.iter();
            let flow = flows.find(|f| f.ebi == Some(bearer.ebi));
            let tunnel = eps_bearer::sgw_outer_header(bearer);
            let Some((flow, (ohc, v4, v6))) = flow.zip(tunnel) else {
                continue;
            };
            let to = Some((ohc, bearer.sgw_s5u_teid, v4, v6));
            let access = 0;
            if let Some(far) = own_far(flow) {
                params
                    .update_fars_activate
                    .push((far, access, to, end_marker));
                continue;
            }
            let far_id = FAR_BASE + u32::from(bearer.ebi);
            params.create_fars.push(FarParams {
                far_id,
                apply_action: apply_action::FORW,
                destination_interface: Some(access),
                outer_header_creation: to,
                network_instance: None,
                proxying: 0,
                redirect: None,
            });
            let pdrs = downlink_pdrs(&self.binding, flow.qfi).map(|pdr| (pdr, far_id));
            params.update_pdr_fars.extend(pdrs);
            self.new_fars.push(bearer.ebi);
        }
        params
    }

    /// The UPF has made the change. With `is_move` the session has just come to EPS: a bearer
    /// that is not one of `asked` did not come with it, so its flow has none any more.
    pub(crate) fn done(mut self, is_move: bool, asked: &[u8]) {
        self.added.clear();
        let is_gone = |f: &QosFlow| is_move && f.ebi.is_some_and(|e| !asked.contains(&e));
        // One that the AMF has assigned meanwhile has no meaning in EPS.
        let was_given = |f: &QosFlow| {
            let mut given = self.given.iter();
            given.any(|w| w.form.qfi == f.qfi && w.binding == f.binding)
        };
        for f in self.binding.qos_flows.iter().filter(|f| is_gone(f)) {
            if was_given(f) {
                let why = "the MME did not take it";
                left_out(&self.binding.supi, self.binding.psi, f.qfi, "mme", why);
            }
        }
        change_flows(&self.reference, |f| {
            f.has_own_far |= f.ebi.is_some_and(|e| self.new_fars.contains(&e));
            if is_gone(f) {
                f.ebi = None;
            }
        });
        if is_move {
            let ctx = context::smf_self();
            let ctx = ctx.read().ok();
            let sess = ctx.and_then(|ctx| ctx.sess_find_by_sm_context_ref(&self.reference));
            let binding = crate::lookup_policy_binding(&self.reference);
            if let Some((sess, binding)) = sess.zip(binding) {
                let given = std::mem::take(&mut self.given);
                eps_flow_changes::arrived(sess.id, given, asked, &binding.qos_flows);
            }
        }
    }
}

impl Drop for Downlinks {
    fn drop(&mut self) {
        if let Ok(ctx) = context::smf_self().read() {
            for id in &self.added {
                ctx.bearer_remove(*id);
            }
        }
    }
}

/// The session of `sm_context_ref`, if it is in EPS and its flow `wanted` has no bearer there.
fn waits_for_bearer(sm_context_ref: &str, wanted: &Wanted) -> Option<(SmfSess, PolicyBinding)> {
    let ctx = context::smf_self();
    let sess = ctx.read().ok()?.sess_find_by_sm_context_ref(sm_context_ref);
    let sess = sess.filter(|s| s.in_eps() && !s.handover.eps_to_5gs)?;
    let binding = crate::lookup_policy_binding(sm_context_ref)?;
    // Another flow can have its QFI by now.
    let is_it = |f: &QosFlow| f.qfi == wanted.form.qfi && f.binding == wanted.binding;
    let waits = |f: &QosFlow| is_it(f) && f.ebi.is_none();
    (binding.release_command.is_none() && binding.qos_flows.iter().any(waits))
        .then_some((sess, binding))
}

/// Why a flow has got no bearer.
pub(crate) struct NotActivated {
    pub(crate) why: String,
    pub(crate) is_temporary: bool,
}

impl NotActivated {
    pub(crate) fn new(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            is_temporary: false,
        }
    }
}

/// The dedicated bearer activation of TS 23.401 §5.4.1 for a flow of the session of
/// `sm_context_ref`. The UPF needs nothing new for the uplink, since all bearers have the session's
/// tunnel. `Ok(None)` when the flow or the session needs none any more, `Err` when it gets none.
pub(crate) async fn activate_flow(
    server: &S5S8Server,
    sm_context_ref: &str,
    wanted: &Wanted,
    options: Option<&ProtocolOptions>,
) -> Result<Option<u8>, NotActivated> {
    let qfi = wanted.form.qfi;
    let Some((sess, _)) = waits_for_bearer(sm_context_ref, wanted) else {
        return Ok(None);
    };
    let uplink = crate::lookup_upf_ul_endpoint(sm_context_ref);
    let ends = uplink.zip(eps_bearer::sgw_of(&sess));
    let (uplink, peer) = ends.ok_or_else(|| NotActivated::new("it has no tunnel"))?;
    let asked = {
        let ctx = context::smf_self();
        let ctx = ctx.read().map_err(|_| NotActivated::new("no context"))?;
        let linked_ebi = eps_bearer::default_ebi(&ctx, &sess);
        let tft = eps_tft::encode(eps_tft::op::CREATE_NEW_TFT, &wanted.form.filters).ok();
        linked_ebi.zip(tft).and_then(|(linked_ebi, tft)| {
            let mut stored = store(&ctx, sess.id, wanted, 0)?;
            stored.pgw_s5u_teid = uplink.0;
            stored.pgw_s5u_addr = Some(uplink.1.into());
            let request =
                build_create_bearer_request(&sess, &stored, linked_ebi, &tft, None, options);
            Some((stored, linked_ebi, request))
        })
    };
    let (mut bearer, linked_ebi, request) =
        asked.ok_or_else(|| NotActivated::new("the bearer table is full"))?;
    let id = bearer.id;
    let remove = || {
        if let Ok(ctx) = context::smf_self().read() {
            ctx.bearer_remove(id);
        }
    };
    let to = (peer, request, None);
    let created = eps_bearer::create_there(server, &sess, &mut bearer, linked_ebi, to).await;
    let is_taken_by_ue = match created {
        Ok(is_taken) => is_taken,
        Err(refused) => {
            remove();
            let is_temporary = refused.is_temporary;
            let why = refused.end(server, &sess, linked_ebi, peer).await;
            return Err(NotActivated { why, is_temporary });
        }
    };

    // The rules can have changed, and the UE can have left, while the MME asked it.
    let applying = applying(sm_context_ref).await;
    let is_same = |s: &SmfSess| s.id == sess.id && s.sgw_s5c_teid == sess.sgw_s5c_teid;
    let now = waits_for_bearer(sm_context_ref, wanted).filter(|(s, _)| is_same(s));
    let Some((_, mut binding)) = now else {
        remove();
        let why = "the QoS flow or the session has gone";
        eps_bearer::delete_there(server, &sess, bearer.ebi, linked_ebi, peer, why).await;
        return Ok(None);
    };
    let give = |f: &mut QosFlow| {
        if f.qfi == qfi {
            f.ebi = Some(bearer.ebi);
        }
    };
    binding.qos_flows.iter_mut().for_each(give);
    let mut downlinks = Downlinks {
        reference: sm_context_ref.to_string(),
        binding,
        given: Vec::new(),
        added: vec![id],
        new_fars: Vec::new(),
        _applying: applying,
    };
    let params = downlinks.change([&bearer].into_iter(), false);
    if let Err(e) = crate::pfcp_modify_with(sess.smf_n4_seid, sess.upf_n4_seid, &params).await {
        drop(downlinks);
        let why = "the UPF did not take its downlink";
        eps_bearer::delete_there(server, &sess, bearer.ebi, linked_ebi, peer, why).await;
        return Err(NotActivated::new(format!("{why}: {e}")));
    }
    if let Ok(ctx) = context::smf_self().read() {
        ctx.bearer_modify(id, |b| {
            b.ebi = bearer.ebi;
            b.sgw_s5u_teid = bearer.sgw_s5u_teid;
            b.sgw_s5u_ip = bearer.sgw_s5u_ip.clone();
            if !is_taken_by_ue {
                b.at_ue = AtUe::default();
            }
        });
    }
    change_flows(sm_context_ref, give);
    downlinks.done(false, &[]);
    Ok(Some(bearer.ebi))
}

/// The downlink of a session goes to the NG-RAN, or into the buffer, with a PFCP message. Until it
/// is [`done`], the session has the bearers of its flows.
///
/// [`done`]: Self::done
pub(crate) struct Back {
    reference: String,
    _applying: SmContextLock,
}

/// Add to `params`, which set the downlink of the session in 5GS, that all its flows go the same
/// way. `None` when they do already.
pub(crate) async fn back(
    sm_context_ref: &str,
    params: &mut SessionModificationParams,
) -> Option<Back> {
    let in_eps = |b: &PolicyBinding| {
        let mut flows = b.qos_flows.iter();
        flows.any(|f| f.has_own_far || b.downlink_unknown)
    };
    crate::lookup_policy_binding(sm_context_ref).filter(in_eps)?;
    let _applying = applying(sm_context_ref).await;
    let binding = crate::lookup_policy_binding(sm_context_ref)?;
    for flow in &binding.qos_flows {
        to_session_far(&binding, flow, params);
    }
    Some(Back {
        reference: sm_context_ref.to_string(),
        _applying,
    })
}

impl Back {
    pub(crate) fn done(self) {
        change_flows(&self.reference, |f| f.has_own_far = false);
        let ctx = context::smf_self();
        let sess = ctx
            .read()
            .ok()
            .and_then(|ctx| ctx.sess_find_by_sm_context_ref(&self.reference));
        if let Some(sess) = sess {
            remove_bearers(&sess, |_| true);
        }
    }
}

/// The dedicated bearer `bearer` of a QoS flow has ended in EPS (TS 23.401 §5.4.4.2). The rules
/// stay, and their packets go over the default bearer.
pub(crate) async fn bearer_ended(sess: &SmfSess, bearer: &SmfBearer) {
    let reference = sess.sm_context_ref.clone().unwrap_or_default();
    let _applying = applying(&reference).await;
    if let Some(binding) = crate::lookup_policy_binding(&reference) {
        let mut flows = binding.qos_flows.iter();
        if let Some(flow) = flows.find(|f| f.ebi == Some(bearer.ebi)) {
            // It gets no other one until it changes.
            eps_flow_changes::has_lost(sess, &binding, flow.qfi);
            let mut params = SessionModificationParams::default();
            to_session_far(&binding, flow, &mut params);
            let done = crate::pfcp_modify_with(sess.smf_n4_seid, sess.upf_n4_seid, &params).await;
            match done {
                Ok(_) => change_flows(&reference, |f| {
                    if f.ebi == Some(bearer.ebi) {
                        (f.ebi, f.has_own_far) = (None, false);
                    }
                }),
                // They stay on the FAR, which goes with the next change or with the session.
                Err(e) => log::warn!(
                    "ref={reference}: the downlink of EPS bearer {} is not moved: {e}",
                    bearer.ebi
                ),
            }
        }
    }
    remove_bearers(sess, |b| b.id == bearer.id);
}

/// The flow of the EPS bearer `ebi` loses it: its packets go over the default bearer from now on.
/// Nothing to do when it has gone itself.
pub(crate) async fn to_default_bearer(sess: &SmfSess, ebi: u8) -> anyhow::Result<()> {
    let reference = sess.sm_context_ref.clone().unwrap_or_default();
    let _applying = applying(&reference).await;
    let Some(binding) = crate::lookup_policy_binding(&reference) else {
        return Ok(());
    };
    if let Some(flow) = binding.qos_flows.iter().find(|f| f.ebi == Some(ebi)) {
        let mut params = SessionModificationParams::default();
        to_session_far(&binding, flow, &mut params);
        if !params.remove_far_ids.is_empty() {
            crate::pfcp_modify_with(sess.smf_n4_seid, sess.upf_n4_seid, &params).await?;
        }
        change_flows(&reference, |f| {
            if f.ebi == Some(ebi) {
                (f.ebi, f.has_own_far) = (None, false);
            }
        });
    }
    Ok(())
}
