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
    encode_qos_flow_descriptions, encode_qos_rules, qos_flow_description_code, qos_rule_code,
    QosFlowDescription, QosRule,
};
use crate::qos_flow::{description_params, ebi_param, qos_rule, UeFilter, MAX_UE_FILTERS};

/// The precedence of the default QoS rule. Those from 70 to 99 are for reflective QoS (TS 24.501
/// §6.2.5.1.1.3).
const DEFAULT_RULE: u8 = 255;
const REFLECTIVE: std::ops::RangeInclusive<u8> = 70..=99;

/// The QoS rule that the UE has for a dedicated bearer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleOfUe {
    precedence: u8,
    filters: usize,
}

/// What a request for a bearer has for the UE, and the rule that the UE has after it.
pub(crate) struct ForUe {
    pub options: Option<ProtocolOptions>,
    pub rule: Option<RuleOfUe>,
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
    let description = (container::NW_QOS_FLOW_DESCRIPTIONS, description);
    let extended = sess.extended_options;
    // `None` when `rule` has no room.
    let with = |rule: &QosRule| {
        let rule = encode_qos_rules(std::slice::from_ref(rule));
        let all = [description.clone(), (container::NW_QOS_RULES, rule)];
        let contents = build_options(&all, extended)?;
        eps_iwk::pco_container(&contents, container::NW_QOS_RULES)?;
        ProtocolOptions::new(extended, &contents)
    };
    let alone =
        || ProtocolOptions::new(extended, &build_options(&[description.clone()], extended)?);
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
    let delete = had.map(|_| QosRule {
        identifier: bearer.qfi,
        code: qos_rule_code::DELETE_EXISTING_QOS_RULE,
        ..Default::default()
    });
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
    let others = (sess.bearer_ids.iter().filter(|id| **id != bearer.id))
        .filter_map(|id| ctx.bearer_find_by_id(*id)?.rule_of_ue);
    let mut taken = vec![DEFAULT_RULE];
    let mut count = filters.len();
    for other in others {
        taken.push(other.precedence);
        count += other.filters;
    }
    for rule in binding.iter().flat_map(|b| &b.pcc_sdf) {
        if let Some(ue) = &rule.ue {
            taken.extend(u8::try_from(rule.precedence));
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
