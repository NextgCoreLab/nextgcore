//! QoS flows from an earlier time in EPS that end when their session goes to EPS again (#3807).
//!
//! A QoS flow without an EPS bearer does not go to EPS with the UE (TS 24.501 §6.1.4.1). The rules
//! of these flows have the bearer identity in their IDs, and in EPS the MME can give it to a new
//! bearer. The UPF removes them once the downlink is at the SGW. If it does not answer, they go
//! before the session comes back ([`remove_rules`]). They are not in the request that moves the downlink:
//! without an answer to that one the session is in 5GS, with these flows.

use super::{dedicated_dl_pdr_id, session_bearers, DEDICATED_RULE_BASE};
use crate::context::{smf_self, SmfBearer, SmfSess};
use crate::n4_build::SessionModificationParams;
use crate::pfcp_path::PfcpRequestError;
use crate::{policy_apply_locks, SmContextLock};

/// The session has arrived in EPS: end the flows of those bearers that `is_over` names, but the
/// default one.
pub(crate) fn end(sess: &SmfSess, is_over: impl Fn(&SmfBearer) -> bool) {
    let others = session_bearers(sess).into_iter().skip(1);
    let ended: Vec<_> = others.filter(is_over).collect();
    let ctx = smf_self();
    let Ok(ctx) = ctx.read() else { return };
    for bearer in &ended {
        ctx.bearer_remove(bearer.id);
    }
    ctx.sess_modify(sess.id, |s| {
        for ebi in ended.iter().map(|b| b.ebi) {
            let has_downlink = s.dedicated_dl_ebis.contains(&ebi);
            s.dedicated_dl_ebis.retain(|e| *e != ebi);
            s.rules_of_ended_flows.push((ebi, has_downlink));
        }
    });
}

/// Have the UPF remove the rules of the ended flows of the session `sm_context_ref`, if it still
/// has some. A UPF that refuses it is not asked again; an error is one that has not answered. The
/// caller does not hold the lock of the session's policy.
pub(crate) async fn remove_rules(sm_context_ref: &str) -> anyhow::Result<()> {
    let find = || {
        let ctx = smf_self();
        let sess = ctx.read().ok()?.sess_find_by_sm_context_ref(sm_context_ref);
        sess.filter(|s| !s.rules_of_ended_flows.is_empty())
    };
    if find().is_none() {
        return Ok(());
    }
    // One at a time: a removal that is late must not take new rules.
    let _applying = SmContextLock::acquire(policy_apply_locks(), sm_context_ref).await;
    let Some((sess, upf_seid)) = find().zip(crate::lookup_upf_seid(sm_context_ref)) else {
        return Ok(());
    };
    let mut params = SessionModificationParams::default();
    for (ebi, has_downlink) in &sess.rules_of_ended_flows {
        let id = DEDICATED_RULE_BASE + ebi;
        params.remove_pdr_ids.push(id.into());
        params.remove_qer_ids.push(id.into());
        if *has_downlink {
            params.remove_pdr_ids.push(dedicated_dl_pdr_id(*ebi));
        }
    }
    if let Err(e) = crate::pfcp_modify_with(sess.smf_n4_seid, upf_seid, &params).await {
        let is_refused = matches!(e.downcast_ref(), Some(PfcpRequestError::Rejected { .. }));
        if !is_refused {
            return Err(e);
        }
        log::warn!("ref={sm_context_ref}: the UPF does not remove the rules of ended flows: {e}");
    }
    if let Ok(ctx) = smf_self().read() {
        ctx.sess_modify(sess.id, |s| s.rules_of_ended_flows.clear());
    }
    Ok(())
}
