//! The QoS flow that a dedicated EPS bearer is in 5GS, for a UE in EPS (#3811).
//!
//! TS 23.502 §4.11.1.5.4.3: the PCO of a Create or an Update Bearer Request has the mapped 5GS
//! parameters of the bearer. They are one QoS rule with the packet filters of the TFT, and the
//! description of the flow. The identifier of the rule is the QFI. The UE uses them when it goes to
//! 5GS, and deletes them with the bearer (TS 24.501 §6.1.4.1). A bearer without a rule there has
//! its uplink on the default flow.

use nextgcore_gtp::v2::{Gtp2Message, ProtocolOptions};

use crate::context::{FlowDirection, PolicyBinding, SmfBearer, SmfContext, SmfSess};
use crate::eps_iwk::{self, build_options, pco_container as container};
use crate::eps_tft::PacketFilter;
use crate::gsm_build::{
    encode_qos_flow_descriptions, encode_qos_rules, qos_flow_description_code, QosFlowDescription,
    QosRule,
};
use crate::qos_flow::{
    deleted_rule, description_params, ebi_param, qos_rule, UeFilter, MAX_UE_FILTERS,
};

/// The precedence of the default QoS rule. Those from 70 to 99 are for reflective QoS (TS 24.501
/// §6.2.5.1.1.3).
const DEFAULT_RULE: u8 = 255;
const REFLECTIVE: std::ops::RangeInclusive<u8> = 70..=99;

/// The QoS rule that the UE has for a dedicated bearer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleOfUe {
    pub precedence: u8,
    pub filters: usize,
}

/// The rules of the dedicated bearers of `sess` but `except`, with those that are on their way to
/// the UE.
pub(crate) fn of_bearers(ctx: &SmfContext, sess: &SmfSess, except: Option<u64>) -> Vec<RuleOfUe> {
    let others = sess.bearer_ids.iter().filter(|id| Some(**id) != except);
    others
        .filter_map(|id| ctx.bearer_find_by_id(*id))
        .flat_map(|b| {
            // The UE has one of the two.
            let filters = |r: Option<RuleOfUe>| r.map_or(0, |r| r.filters);
            let (now, next) = (b.rule_of_ue, b.next_rule_of_ue);
            let of_next = filters(next).saturating_sub(filters(now));
            let next = next.map(|r| RuleOfUe {
                filters: of_next,
                ..r
            });
            now.into_iter().chain(next)
        })
        .collect()
}

/// [`of_bearers`] of the session `reference` in 5GS.
pub(crate) fn of_session(reference: &str) -> Vec<RuleOfUe> {
    let handle = crate::context::smf_self();
    let Ok(ctx) = handle.read() else {
        return Vec::new();
    };
    let sess = ctx.sess_find_by_sm_context_ref(reference);
    sess.map_or_else(Vec::new, |sess| of_bearers(&ctx, &sess, None))
}

/// Holds the `next_rule_of_ue` of a bearer until its procedure has ended.
pub(crate) struct Reserved(u64);

impl Reserved {
    /// With the lock in which the precedence is chosen.
    pub(crate) fn new(ctx: &SmfContext, bearer_id: u64, rule: Option<RuleOfUe>) -> Self {
        ctx.bearer_modify(bearer_id, |b| b.next_rule_of_ue = rule);
        Self(bearer_id)
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        if let Ok(ctx) = crate::context::smf_self().read() {
            ctx.bearer_modify(self.0, |b| b.next_rule_of_ue = None);
        }
    }
}

/// What a request for a bearer has for the UE, and the rule that the UE has after it.
pub(crate) struct ForUe {
    pub options: Option<ProtocolOptions>,
    pub rule: Option<RuleOfUe>,
}

/// The encoded `description`s of QoS flows and QoS `rules` for the UE of `sess`. `None` when the
/// rules have no room, or there is nothing.
pub(crate) fn options(
    sess: &SmfSess,
    description: Option<Vec<u8>>,
    rules: Option<Vec<u8>>,
) -> Option<ProtocolOptions> {
    let has_rules = rules.is_some();
    let description = description.map(|d| (container::NW_QOS_FLOW_DESCRIPTIONS, d));
    let rules = rules.map(|r| (container::NW_QOS_RULES, r));
    let all: Vec<_> = description.into_iter().chain(rules).collect();
    let extended = sess.extended_options;
    let contents = build_options(&all, extended)?;
    if has_rules {
        eps_iwk::pco_container(&contents, container::NW_QOS_RULES)?;
    }
    ProtocolOptions::new(extended, &contents)
}

/// For `bearer` as it is to be. `filters` are those of its TFT, if the UE gets a new one. `binding`
/// is that of a session that was in 5GS.
pub(crate) fn of(
    ctx: &SmfContext,
    sess: &SmfSess,
    binding: Option<&PolicyBinding>,
    bearer: &SmfBearer,
    filters: Option<&[PacketFilter]>,
) -> ForUe {
    let had = bearer.rule_of_ue;
    if sess.eps_psi.is_none() && sess.sm_context_ref.is_none() {
        return ForUe {
            options: None,
            rule: had,
        };
    }
    let mut params =
        description_params(bearer.qos.index, crate::bearer_gbr(bearer).map(Into::into));
    params.extend(bearer.assigned_ebi().map(ebi_param));
    let description = encode_qos_flow_descriptions(&[QosFlowDescription {
        identifier: bearer.qfi,
        code: qos_flow_description_code::CREATE_NEW_QOS_FLOW_DESCRIPTION,
        e_bit: true,
        params,
    }]);
    let with = |rule: &QosRule| {
        let rule = encode_qos_rules(std::slice::from_ref(rule));
        options(sess, Some(description.clone()), Some(rule))
    };
    let alone = || options(sess, Some(description.clone()), None);
    let Some(filters) = filters else {
        return ForUe {
            options: alone(),
            rule: had,
        };
    };
    let new = new_rule(ctx, sess, binding, bearer, filters);
    if let Some((options, rule)) = new.and_then(|(rule, of_ue)| Some((with(&rule)?, of_ue))) {
        return ForUe {
            options: Some(options),
            rule: Some(rule),
        };
    }
    log::info!(
        "session {}: no QoS rule for the UE can have the packet filters of the bearer with QFI {}",
        sess.id,
        bearer.qfi
    );
    // The old one does not match the TFT any more.
    let delete = had.map(|_| deleted_rule(bearer.qfi));
    ForUe {
        options: delete.and_then(|rule| with(&rule)).or_else(alone),
        rule: None,
    }
}

/// `None` when no rule can have the `filters`, or the UE has as many as it can.
fn new_rule(
    ctx: &SmfContext,
    sess: &SmfSess,
    binding: Option<&PolicyBinding>,
    bearer: &SmfBearer,
    filters: &[PacketFilter],
) -> Option<(QosRule, RuleOfUe)> {
    let mut taken = vec![DEFAULT_RULE];
    let mut count = filters.len();
    for other in of_bearers(ctx, sess, Some(bearer.id)) {
        taken.push(other.precedence);
        count += other.filters;
    }
    for rule in binding.iter().flat_map(|b| &b.pcc_sdf) {
        if let Some(ue) = &rule.ue {
            taken.extend(rule.precedence_at_ue());
            count += ue.filters.len();
        }
    }
    if count > MAX_UE_FILTERS {
        return None;
    }
    // No two rules of the session have the same one. It keeps its own, and starts at the place of
    // the first filter among those of the other bearers.
    let first = filters.iter().map(|f| f.precedence).min()?;
    let own = bearer.rule_of_ue.map(|rule| rule.precedence);
    let precedence = (own
        .into_iter()
        .chain(first..=u8::MAX)
        .chain((0..first).rev()))
    .find(|p| !taken.contains(p) && !REFLECTIVE.contains(p))?;
    let of_ue = RuleOfUe {
        precedence,
        filters: filters.len(),
    };
    let filters: Vec<UeFilter> = (filters.iter())
        .map(|f| UeFilter {
            flow: f.flow_description.clone(),
            uplink: f.direction != FlowDirection::DownlinkOnly,
            downlink: f.direction != FlowDirection::UplinkOnly,
        })
        .collect();
    Some((
        qos_rule(bearer.qfi, bearer.qfi, precedence, &filters)?,
        of_ue,
    ))
}

/// Whether the UE refuses the mapped 5GS parameters of a request for bearer `ebi`, though it takes
/// the bearer (#3827): then `answer` has a 5GSM cause. The UE has discarded the parameters (TS
/// 24.501 §6.1.4.1).
pub(crate) fn refused_by_ue(answer: &[u8], sess_id: u64, ebi: u8) -> bool {
    let cause = cause_of_ue(answer);
    if let Some(cause) = cause {
        log::warn!(
            "session {sess_id}: the UE refuses the 5GS parameters for the bearer with EBI {ebi}: \
             5GSM cause {cause}"
        );
    }
    cause.is_some()
}

/// The options of the UE are in the answer of the SGW-C, those of the Bearer Context first (TS
/// 29.274 Tables 7.2.4-1, 7.2.4-2, 7.2.16-1 and 7.2.16-2).
fn cause_of_ue(answer: &[u8]) -> Option<u8> {
    let msg = Gtp2Message::decode(&mut bytes::Bytes::copy_from_slice(answer)).ok()?;
    let bearer = msg.bearer_context(0).ok().flatten();
    let of_bearer = bearer.and_then(|b| ProtocolOptions::of_bearer(&b));
    let levels = [of_bearer, ProtocolOptions::of(&msg)];
    let mut causes = levels.iter().flatten().filter_map(|options| {
        let cause = eps_iwk::pco_container(options.contents(), container::MS_5GSM_CAUSE)?;
        cause.first().copied()
    });
    causes.next()
}
