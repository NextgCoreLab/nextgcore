//! The PCC rules of a session change while it is in EPS (#3805).
//!
//! The UPF has the change already. The MME, and through it the eNB and the UE, get it with the
//! dedicated bearers of the QoS flows: a new flow gets one (TS 23.401 §5.4.1), one with other bit
//! rates or packet filters is updated (§5.4.2.1, §5.4.3), and that of a flow that has gone is
//! deleted (§5.4.4.1). The bearers of a session that has come without N26 are made here too.
//!
//! [`next_step`] compares what the rules want with the stored bearers, which are what the MME has, and
//! gives the first difference. The task of [`crate::qos_in_eps`] asks for one after the other, and
//! looks again after each answer, so of many changes in a short time only the last state goes out.
//! What an SGW-C refuses is asked for again when something else is wanted, or by another SGW-C.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;

use nextgcore_gtp::v2::ProtocolOptions;

use crate::context::{smf_self, FlowDirection, IpAddr, PolicyBinding, Qos, SmfBearer};
use crate::context::{SmfContext, SmfSess};
use crate::eps_bearer::{self, being_deleted, BearerProcedures, PrecedenceReservation};
use crate::eps_flows::{self, bearers_beside, chosen};
use crate::eps_rules::options;
use crate::eps_tft::{self, op, PacketFilter};
use crate::gsm_build::{encode_qos_flow_descriptions, encode_qos_rules};
use crate::gtp_build::{build_update_bearer_request, BearerQos, Gtp2Cause};
use crate::gtp_path::S5S8Server;
use crate::qos_flow::{deleted_rule, is_gbr, rules_on, Binding, QosFlow};
use crate::qos_in_eps::{leaves, modify, request_update, Outcome};

/// What a UE in EPS has of a QoS flow for its time in 5GS (TS 23.502 §4.11.1.5.4.3), encoded.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AtUe {
    description: Vec<u8>,
    /// By their identifiers.
    rules: BTreeMap<u8, Vec<u8>>,
}

/// A QoS flow as an EPS bearer.
#[derive(Debug, Clone)]
pub(crate) struct Form {
    pub qfi: u8,
    pub qos: Qos,
    pub filters: Vec<PacketFilter>,
}

fn is_same_qos(a: &Qos, b: &Qos) -> bool {
    // GTP has kbit/s.
    BearerQos::from_qos(a) == BearerQos::from_qos(b)
}

impl PartialEq for Form {
    fn eq(&self, other: &Self) -> bool {
        self.qfi == other.qfi && is_same_qos(&self.qos, &other.qos) && self.filters == other.filters
    }
}

/// A QoS flow that EPS can have, with the identity of its bearer.
#[derive(Debug, Clone)]
pub(crate) struct Wanted {
    pub form: Form,
    pub at_ue: AtUe,
    pub ebi: Option<u8>,
    pub binding: Binding,
}

/// The flows of `binding` that EPS can have. `taken` are the precedences of packet filters of the
/// PDN connection's other bearers.
pub(crate) fn wanted_bearers(binding: &PolicyBinding, taken: &[u8]) -> Vec<Wanted> {
    let rules = &binding.pcc_sdf;
    let all = bearers_beside(rules, &binding.qos_flows, taken).into_iter();
    all.map(|b| Wanted {
        at_ue: AtUe {
            description: encode_qos_flow_descriptions(&[b.flow.description()]),
            rules: rules_on(rules, b.flow.qfi),
        },
        ebi: b.flow.ebi,
        binding: b.flow.binding.clone(),
        form: Form {
            qfi: b.flow.qfi,
            qos: b.qos(),
            filters: b.filters,
        },
    })
    .collect()
}

/// Something that the MME can be asked for.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Asked {
    Create(Form),
    Update(u8, Form),
    Delete(u8),
}

/// What a session keeps of the bearers of its flows, besides the bearers.
#[derive(Debug, Clone, Default)]
pub(crate) struct Kept {
    /// The flows as the MME was given them over N26, until the session has arrived.
    pub(crate) given: Option<Vec<Wanted>>,
    /// The SGW-C that has refused, by its F-TEID on S5/S8-C, and what.
    refused_by: (u32, IpAddr),
    refused: Vec<Asked>,
    /// The QFIs of the flows without a bearer that have been counted.
    left_out: BTreeSet<u8>,
}

fn serving_sgw(sess: &SmfSess) -> (u32, IpAddr) {
    (sess.sgw_s5c_teid, sess.sgw_s5c_ip.clone())
}

/// Do not ask the SGW-C of session `id` again for `asked`.
fn remember(id: u64, asked: Vec<Asked>) {
    modify(id, |s| {
        let by = serving_sgw(s);
        let kept = &mut s.qos_changes.flows;
        if kept.refused_by != by {
            (kept.refused_by, kept.refused) = (by, Vec::new());
        }
        kept.refused.extend(asked);
    });
}

/// The session has arrived in EPS over N26 with the bearers `moved` of those that were `given`. The
/// packets of the other flows go over the default bearer until they change (TS 23.502 Annex C).
pub(crate) fn arrived(id: u64, given: Vec<Wanted>, moved: &[u8], flows: &[QosFlow]) {
    let is_without = |w: &Wanted| w.ebi.is_none_or(|ebi| !moved.contains(&ebi));
    let without = given.into_iter().filter(is_without);
    remember(id, without.map(|w| Asked::Create(w.form)).collect());
    let left_out = flows.iter().filter(|f| f.ebi.is_none()).map(|f| f.qfi);
    modify(id, |s| {
        s.qos_changes.flows.given = None;
        s.qos_changes.flows.left_out = left_out.collect();
    });
}

/// The bearer of the flow `qfi` ends, not by a wish of this PGW-C.
pub(crate) fn has_lost(sess: &SmfSess, binding: &PolicyBinding, qfi: u8) {
    let taken = (smf_self().read()).map_or_else(|_| Vec::new(), |ctx| of_others(&ctx, sess));
    let mut all = wanted_bearers(binding, &taken).into_iter();
    if let Some(lost) = all.find(|w| w.form.qfi == qfi) {
        remember(sess.id, vec![Asked::Create(lost.form)]);
    }
}

/// The precedences of the packet filters of the bearers that are of no QoS flow.
fn of_others(ctx: &SmfContext, sess: &SmfSess) -> Vec<u8> {
    let bearers = (sess.bearer_ids.iter()).filter_map(|id| ctx.bearer_find_by_id(*id));
    let filters = (bearers.filter(|b| !b.is_of_qos_flow)).flat_map(|b| b.pf_ids);
    let filters = filters.filter_map(|id| ctx.pf_find_by_id(id));
    filters.map(|pf| pf.precedence).collect()
}

/// A change of a TFT, and the packet filters after it.
#[derive(Debug, PartialEq)]
struct TftChange {
    tft: Vec<u8>,
    filters: Vec<PacketFilter>,
}

/// The first request that brings the packet filters `had` to `wanted`, if they differ. A filter
/// that stays keeps its identifier, and a new one takes that of one that goes. "Create new TFT"
/// would be no change: the UE deletes the old filters with the same precedence, and has the network
/// delete them too (TS 24.301 §6.4.3.4 d) 2)).
fn tft_change(had: &[PacketFilter], wanted: &[PacketFilter]) -> Option<TftChange> {
    let is_uplink = |f: &PacketFilter| f.direction != FlowDirection::DownlinkOnly;
    let mut old: Vec<&PacketFilter> = had.iter().collect();
    let mut new: Vec<PacketFilter> = wanted.to_vec();
    let mut has_identifier = vec![false; new.len()];
    let mut changed = Vec::new();
    // Those that are the same, then those with another precedence.
    for with_precedence in [true, false] {
        for (f, done) in new
            .iter_mut()
            .zip(&mut has_identifier)
            .filter(|(_, d)| !**d)
        {
            let same = |o: &&PacketFilter| {
                (o.direction, &o.flow_description) == (f.direction, &f.flow_description)
                    && (!with_precedence || o.precedence == f.precedence)
            };
            if let Some(at) = old.iter().position(same) {
                f.identifier = old.remove(at).identifier;
                *done = true;
                if !with_precedence {
                    changed.push(f.clone());
                }
            }
        }
    }
    // One for the uplink stays all the time, or the UE refuses the change (c) 2)).
    old.sort_by_key(|f| !is_uplink(f));
    let mut old = old.into_iter();
    let mut taken: Vec<u8> = had.iter().map(|f| f.identifier).collect();
    for (f, _) in new.iter_mut().zip(has_identifier).filter(|(_, d)| !d) {
        f.identifier = match old.next() {
            Some(gone) => gone.identifier,
            None => (0..=15).find(|i| !taken.contains(i))?,
        };
        taken.push(f.identifier);
        changed.push(f.clone());
    }
    let gone: Vec<u8> = old.map(|f| f.identifier).collect();
    if !gone.is_empty() {
        let left = had.iter().filter(|f| !gone.contains(&f.identifier));
        return Some(TftChange {
            tft: eps_tft::encode_delete(&gone).ok()?,
            filters: left.cloned().collect(),
        });
    }
    if changed.is_empty() {
        return None;
    }
    Some(TftChange {
        tft: eps_tft::encode(op::REPLACE_PACKET_FILTERS, &changed).ok()?,
        filters: new,
    })
}

/// The change of a bearer.
pub(crate) struct ToUpdate {
    bearer: SmfBearer,
    to: Wanted,
    has_qos: bool,
    tft: Option<Vec<u8>>,
    filters: Vec<PacketFilter>,
    options: Option<ProtocolOptions>,
    at_ue: AtUe,
}

/// The first difference between what the rules want and what the MME has.
pub(crate) enum Step {
    Delete(Box<SmfBearer>),
    /// No other bearer gets the precedences meanwhile.
    Update(Box<ToUpdate>, PrecedenceReservation),
    Create(Box<Wanted>, Option<ProtocolOptions>),
}

/// The mapped 5GS parameters that change for a UE that `had` some, and what it has then. The rules
/// `gone` are on no flow any more. Without room for the new rules it at least loses the old ones.
fn for_ue(sess: &SmfSess, had: &AtUe, to: &AtUe, gone: &[u8]) -> (Option<ProtocolOptions>, AtUe) {
    let description = (had.description != to.description).then(|| to.description.clone());
    let deleted = |qris: &[u8]| {
        let rules: Vec<_> = qris.iter().map(|qri| deleted_rule(*qri)).collect();
        encode_qos_rules(&rules)
    };
    let is_new = |(qri, rule): &(&u8, &Vec<u8>)| had.rules.get(qri) != Some(rule);
    let new: Vec<_> = to.rules.iter().filter(is_new).collect();
    let mut rules = deleted(gone);
    rules.extend(new.iter().flat_map(|(_, rule)| *rule));
    if rules.is_empty() {
        return (options(sess, description, None), to.clone());
    }
    if let Some(all) = options(sess, description.clone(), Some(rules)) {
        return (Some(all), to.clone());
    }
    log::info!("session {}: no room for the QoS rules of a flow", sess.id);
    let mut at_ue = to.clone();
    at_ue
        .rules
        .retain(|qri, rule| had.rules.get(qri) == Some(rule));
    let old = new.iter().map(|(qri, _)| **qri);
    let mut old: Vec<u8> = old.filter(|qri| had.rules.contains_key(qri)).collect();
    old.extend(gone);
    let rules = (!old.is_empty()).then(|| deleted(&old));
    let some = options(sess, description.clone(), rules);
    (some.or_else(|| options(sess, description, None)), at_ue)
}

/// The next request for session `id`, which is in EPS.
pub(crate) fn next_step(id: u64) -> Option<Step> {
    let handle = smf_self();
    let reference = handle.read().ok()?.sess_find_by_id(id)?.sm_context_ref?;
    let binding = crate::lookup_policy_binding(&reference)?;
    if binding.release_command.is_some() {
        return None;
    }
    let mut look = Look::default();
    let mut found = None;
    let reserved = {
        let ctx = handle.read().ok()?;
        let sess = ctx.sess_find_by_id(id)?;
        let done = eps_bearer::allocate_precedences(&ctx, id, |ctx, held| {
            found = look.first_difference(ctx, &sess, &binding, held);
            let of_step = match &found {
                Some(Found::Update(to)) => to.filters.iter().map(|f| f.precedence).collect(),
                _ => Vec::new(),
            };
            Ok::<_, Infallible>(((), of_step))
        });
        match done {
            Ok((_, reserved)) => reserved,
            Err(never) => match never {},
        }
    };
    let Look { kept, new } = look;
    for (qfi, reason, why) in new {
        eps_flows::left_out(&binding.supi, binding.psi, qfi, reason, why);
    }
    modify(id, |s| {
        // Another one can have been refused meanwhile.
        let flows = &mut s.qos_changes.flows;
        flows.refused.retain(|asked| !kept.dropped.contains(asked));
        flows.left_out = kept.left_out;
    });
    Some(match found? {
        Found::Delete(bearer) => Step::Delete(bearer),
        Found::Update(to) => Step::Update(to, reserved),
        Found::Create(wanted, options) => Step::Create(wanted, options),
    })
}

enum Found {
    Delete(Box<SmfBearer>),
    Update(Box<ToUpdate>),
    Create(Box<Wanted>, Option<ProtocolOptions>),
}

#[derive(Default)]
struct ToKeep {
    /// What was refused and is not wanted any more.
    dropped: Vec<Asked>,
    left_out: BTreeSet<u8>,
}

/// One comparison.
#[derive(Default)]
struct Look {
    kept: ToKeep,
    /// The flows that have been left out since the last one.
    new: Vec<(u8, &'static str, &'static str)>,
}

impl Look {
    fn first_difference(
        &mut self,
        ctx: &SmfContext,
        sess: &SmfSess,
        binding: &PolicyBinding,
        held: &[u8],
    ) -> Option<Found> {
        let mut taken = of_others(ctx, sess);
        taken.extend_from_slice(held);
        let all = wanted_bearers(binding, &taken);
        let flows = &binding.qos_flows;
        let chosen = chosen(&bearers_beside(&binding.pcc_sdf, flows, &taken));
        let bearers = (sess.bearer_ids.iter()).filter_map(|id| ctx.bearer_find_by_id(*id));
        let bearers = bearers.filter(|b| b.is_of_qos_flow && b.assigned_ebi().is_some());
        let bearers: Vec<(SmfBearer, Vec<PacketFilter>)> = bearers
            .map(|b| {
                let filters = eps_bearer::filters_of(ctx, &b);
                (b, filters)
            })
            .collect();

        for f in flows.iter().filter(|f| f.ebi.is_none()) {
            let (reason, why) = match all.iter().any(|w| w.form.qfi == f.qfi) {
                false => ("no_equivalent", "EPS has no such bearer"),
                true if chosen.contains(&f.qfi) => continue,
                true => ("limit", "smf.policy.eps_bearers_per_session"),
            };
            self.kept.left_out.insert(f.qfi);
            if !sess.qos_changes.flows.left_out.contains(&f.qfi) {
                self.new.push((f.qfi, reason, why));
            }
        }
        let memory = &sess.qos_changes.flows;
        let is_wanted = |asked: &Asked| match asked {
            Asked::Create(form) | Asked::Update(_, form) => all.iter().any(|w| w.form == *form),
            Asked::Delete(ebi) => bearers.iter().any(|(b, _)| b.ebi == *ebi),
        };
        let is_current =
            |asked: &&Asked| memory.refused_by == serving_sgw(sess) && is_wanted(asked);
        let (refused, dropped) = memory.refused.iter().partition::<Vec<_>, _>(is_current);
        self.kept.dropped = dropped.into_iter().cloned().collect();
        let is_refused = |asked: &Asked| refused.contains(&asked);

        // An EPS bearer does not change between GBR and non-GBR (TS 23.401 §5.4.2.1).
        let of_bearer = |b: &SmfBearer| {
            let flow = flows.iter().find(|f| f.ebi == Some(b.ebi))?;
            let wanted = all.iter().find(|w| w.form.qfi == flow.qfi)?;
            let is_kept =
                chosen.contains(&flow.qfi) && is_gbr(b.qos.index) == is_gbr(wanted.form.qos.index);
            is_kept.then_some(wanted)
        };
        let is_over = |b: &SmfBearer| of_bearer(b).is_none() && !is_refused(&Asked::Delete(b.ebi));
        if let Some((bearer, _)) = bearers.iter().find(|(b, _)| is_over(b)) {
            return Some(Found::Delete(bearer.clone().into()));
        }

        let mut updates = Vec::new();
        for (bearer, had) in &bearers {
            let Some(to) = of_bearer(bearer) else {
                continue;
            };
            let tft = tft_change(had, &to.form.filters);
            let has_qos = !is_same_qos(&bearer.qos, &to.form.qos);
            let is_new = tft.is_some() || has_qos;
            if is_new && !is_refused(&Asked::Update(bearer.ebi, to.form.clone())) {
                updates.push((bearer, had, to, tft, has_qos));
            }
        }
        // That one first whose new precedences no other bearer has. In a circle there is none: the
        // UE deletes the other filter then, and gets it again with the change of its bearer.
        let is_free = |ebi: u8, tft: &Option<TftChange>| {
            let mut others = bearers.iter().filter(|(b, _)| b.ebi != ebi);
            let filters = tft.iter().flat_map(|t| &t.filters);
            let new: Vec<u8> = filters.map(|f| f.precedence).collect();
            !others.any(|(_, had)| had.iter().any(|f| new.contains(&f.precedence)))
        };
        let first = updates.iter().position(|(b, _, _, t, _)| is_free(b.ebi, t));
        if !updates.is_empty() {
            let (bearer, had, to, tft, has_qos) = updates.swap_remove(first.unwrap_or(0));
            let (tft, filters) = match tft {
                Some(change) => (Some(change.tft), change.filters),
                None => (None, had.clone()),
            };
            let is_last = filters.len() == to.form.filters.len()
                && tft_change(&filters, &to.form.filters).is_none();
            let is_on_none = |qri: &&u8| !all.iter().any(|w| w.at_ue.rules.contains_key(*qri));
            let gone = bearer.at_ue.rules.keys().filter(is_on_none).copied();
            let gone: Vec<u8> = gone.collect();
            let (options, at_ue) = match is_last {
                true => for_ue(sess, &bearer.at_ue, &to.at_ue, &gone),
                false => (None, bearer.at_ue.clone()),
            };
            return Some(Found::Update(Box::new(ToUpdate {
                bearer: bearer.clone(),
                to: to.clone(),
                has_qos,
                tft,
                filters,
                options,
                at_ue,
            })));
        }

        // One that the UPF does not let go counts.
        if bearers.len() >= eps_flows::limit() {
            return None;
        }
        let waits = |qfi: &u8| {
            let w = all.iter().find(|w| w.form.qfi == *qfi && w.ebi.is_none())?;
            (!is_refused(&Asked::Create(w.form.clone()))).then_some(w)
        };
        let mut new = chosen.iter().find_map(waits)?.clone();
        let (options, at_ue) = for_ue(sess, &AtUe::default(), &new.at_ue, &[]);
        new.at_ue = at_ue;
        Some(Found::Create(new.into(), options))
    }
}

/// The result of `work`, unless session `id` leaves EPS before. `work` goes on to its end then:
/// the SGW-C can still accept what it was asked for.
async fn while_there<T: Send + 'static>(
    id: u64,
    work: impl Future<Output = T> + Send + 'static,
) -> Option<T> {
    let mut work = tokio::spawn(work);
    tokio::select! {
        done = &mut work => done.ok(),
        () = leaves(id) => None,
    }
}

impl Step {
    /// Ask the SGW-C of `sess` for it.
    pub(crate) async fn ask_sgw(self, sess: &SmfSess) -> Outcome {
        let id = sess.id;
        let server = crate::gtp_path::bearer_server();
        match self {
            Self::Delete(bearer) => {
                let work = end_bearer(server, sess.clone(), *bearer);
                while_there(id, work).await.unwrap_or(Outcome::Busy)
            }
            Self::Update(to, _reserved) => change_bearer(sess, *to).await,
            Self::Create(wanted, options) => {
                let work = make_bearer(server, sess.clone(), *wanted, options);
                while_there(id, work).await.unwrap_or(Outcome::Busy)
            }
        }
    }
}

async fn end_bearer(server: Option<Arc<S5S8Server>>, sess: SmfSess, bearer: SmfBearer) -> Outcome {
    let (id, ebi) = (sess.id, bearer.ebi);
    if being_deleted(id, ebi) {
        return Outcome::Busy;
    }
    // The flow can go on without it.
    if let Err(e) = eps_flows::to_default_bearer(&sess, ebi).await {
        log::warn!("session {id}: the downlink of EPS bearer {ebi} is not moved, it stays: {e}");
        remember(id, vec![Asked::Delete(ebi)]);
        return Outcome::Refused;
    }
    let ctx = smf_self();
    let linked_ebi = (ctx.read().ok()).and_then(|ctx| eps_bearer::default_ebi(&ctx, &sess));
    let peer = eps_bearer::sgw_peer(&sess);
    if let (Some(server), Some(linked_ebi), Some(peer)) = (server, linked_ebi, peer) {
        log::info!("session {id}: EPS bearer {ebi} has no QoS flow any more");
        let bearers = [bearer.clone()];
        let deleted =
            eps_bearer::delete_bearers(&server, &sess, linked_ebi, &bearers, peer, None, None);
        match deleted.await {
            Ok(()) => return Outcome::Accepted,
            Err(refused) if refused.is_temporary => return Outcome::Later,
            // The removal of a rule does not fail (TS 29.512 §4.2.4.15).
            Err(refused) => log::warn!("session {id}: {}; it ends here", refused.why),
        }
    }
    if let Ok(ctx) = ctx.read() {
        ctx.bearer_remove(bearer.id);
    }
    Outcome::Refused
}

async fn change_bearer(sess: &SmfSess, to: ToUpdate) -> Outcome {
    let (id, ebi) = (sess.id, to.bearer.ebi);
    let (_procedure, is_free) = BearerProcedures::try_take(id, &[ebi]);
    if !is_free || being_deleted(id, ebi) {
        return Outcome::Busy;
    }
    let mut bearer = to.bearer.clone();
    bearer.qos = to.to.form.qos.clone();
    let mut as_wanted = sess.clone();
    crate::qos_in_eps::set_wanted_ambr(&mut as_wanted);
    let (tft, options) = (to.tft.as_deref(), to.options.as_ref());
    let request = build_update_bearer_request(&as_wanted, &bearer, None, tft, to.has_qos, options);
    let what = match (to.has_qos, tft.is_some()) {
        (true, true) => "the bit rates and the packet filters",
        (true, false) => "the bit rates",
        _ => "the packet filters",
    };
    log::info!("session {id}: S5/S8 Update Bearer Request, EBI {ebi}: {what} of its QoS flow");
    let answer = request_update(sess, ebi, request).await;
    match answer.outcome {
        // Without an answer the MME may have it.
        Outcome::Accepted | Outcome::Unknown => store_change(sess, &to, answer.is_taken_by_ue),
        Outcome::Refused if answer.of_bearer == Some(Gtp2Cause::ContextNotFound) => {
            eps_flows::bearer_ended(sess, &to.bearer).await;
        }
        Outcome::Refused => remember(id, vec![Asked::Update(ebi, to.to.form)]),
        Outcome::Later | Outcome::Busy => {}
    }
    answer.outcome
}

/// The MME has the change.
fn store_change(sess: &SmfSess, to: &ToUpdate, is_taken_by_ue: bool) {
    let handle = smf_self();
    let Ok(ctx) = handle.read() else { return };
    // It can have ended meanwhile.
    let Some(now) = ctx.bearer_find_by_id(to.bearer.id) else {
        return;
    };
    if being_deleted(sess.id, now.ebi) {
        return;
    }
    if to.tft.is_some() {
        // The UE has deleted those of the other bearers with the same precedences.
        let new: Vec<u8> = to.filters.iter().map(|f| f.precedence).collect();
        let others = sess.bearer_ids.iter().filter(|other| **other != now.id);
        for other in others.filter_map(|other| ctx.bearer_find_by_id(*other)) {
            for pf in other.pf_ids.iter().filter_map(|pf| ctx.pf_find_by_id(*pf)) {
                if other.is_of_qos_flow && new.contains(&pf.precedence) {
                    ctx.pf_remove(pf.id);
                }
            }
        }
        eps_bearer::set_filters(&ctx, &now, &to.filters);
    }
    ctx.bearer_modify(now.id, |b| {
        (b.qfi, b.qos) = (to.to.form.qfi, to.to.form.qos.clone());
        if is_taken_by_ue {
            b.at_ue = to.at_ue.clone();
        }
    });
}

async fn make_bearer(
    server: Option<Arc<S5S8Server>>,
    sess: SmfSess,
    wanted: Wanted,
    options: Option<ProtocolOptions>,
) -> Outcome {
    let reference = sess.sm_context_ref.clone().unwrap_or_default();
    let form = wanted.form.clone();
    let created = match server {
        Some(server) => {
            eps_flows::activate_flow(&server, &reference, &wanted, options.as_ref()).await
        }
        None => Err(eps_flows::NotActivated::new("there is no S5/S8 interface")),
    };
    match created {
        Ok(Some(ebi)) => {
            log::info!(
                "ref={reference}: QoS flow {} has the EPS bearer {ebi}",
                form.qfi
            );
            Outcome::Accepted
        }
        // What it was for has changed.
        Ok(None) => Outcome::Busy,
        Err(refused) if refused.is_temporary => Outcome::Later,
        Err(refused) => {
            if let Some(b) = crate::lookup_policy_binding(&reference) {
                eps_flows::left_out(&b.supi, b.psi, form.qfi, "mme", &refused.why);
            }
            remember(sess.id, vec![Asked::Create(form)]);
            Outcome::Refused
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use FlowDirection::{Bidirectional, DownlinkOnly, UplinkOnly};

    fn filter(direction: FlowDirection, identifier: u8, precedence: u8, port: u16) -> PacketFilter {
        PacketFilter {
            direction,
            identifier,
            precedence,
            flow_description: format!("permit out 17 from 192.0.2.1 {port} to assigned"),
        }
    }

    fn change(had: &[PacketFilter], wanted: &[PacketFilter]) -> Option<(u8, Vec<u8>)> {
        let change = tft_change(had, wanted)?;
        let tft = eps_tft::decode(&change.tft).unwrap();
        let identifiers = tft.filters.iter().map(|f| f.identifier).collect();
        Some((tft.operation, identifiers))
    }

    /// The identifiers in `wanted` have no meaning.
    #[test]
    fn a_filter_keeps_its_identifier_3805() {
        let had = [
            filter(Bidirectional, 3, 10, 1),
            filter(DownlinkOnly, 5, 11, 2),
            filter(DownlinkOnly, 7, 12, 3),
        ];
        let same = [2, 0, 1].map(|n| PacketFilter {
            identifier: 9,
            ..had[n].clone()
        });
        assert_eq!(tft_change(&had, &same), None);
        // The precedence of one, another one, and one more.
        let mut other = had.clone();
        other[1].precedence = 20;
        assert_eq!(
            change(&had, &other),
            Some((op::REPLACE_PACKET_FILTERS, vec![5]))
        );
        let other = [had[0].clone(), had[2].clone(), filter(UplinkOnly, 0, 30, 4)];
        assert_eq!(
            change(&had, &other),
            Some((op::REPLACE_PACKET_FILTERS, vec![5]))
        );
        let mut more = had.to_vec();
        more.push(filter(UplinkOnly, 0, 30, 4));
        assert_eq!(
            change(&had, &more),
            Some((op::REPLACE_PACKET_FILTERS, vec![0]))
        );
        // One fewer.
        assert_eq!(
            change(&had, &had[..2]),
            Some((op::DELETE_PACKET_FILTERS, vec![7]))
        );
        // The only one for the uplink is the last to go.
        let new = [filter(Bidirectional, 0, 10, 9)];
        let first = tft_change(&had, &new).unwrap();
        assert_eq!(first.filters, had[..1]);
        assert_eq!(
            change(&first.filters, &new),
            Some((op::REPLACE_PACKET_FILTERS, vec![3]))
        );
    }

    #[test]
    fn the_bit_rates_are_compared_as_they_are_sent_3805() {
        let form = |rate: u64| Form {
            qfi: 1,
            qos: Qos {
                index: 1,
                gbr_uplink: rate,
                ..Default::default()
            },
            filters: Vec::new(),
        };
        assert_eq!(form(63_001), form(64_000));
        assert_ne!(form(64_000), form(64_001));
    }
}
