//! The AMF takes EPS bearer identities back (#3807, TS 23.502 §4.11.1.4.1 steps 3 to 6): it
//! needs them for a more important QoS flow of another PDU session of the UE. The QoS flows stay.

use std::time::Duration;

use nextgcore_sbi::message::SbiResponse;
use serde_json::Value;

use crate::context::{smf_self, PolicyBinding, SmfBearer, SmfSess};
use crate::eps_to_5gs::{session_bearers, sm_context_error};
use crate::session_modification::{update_binding, DefaultQos};
use crate::{eps_flows, lookup_policy_binding, policy_apply_locks, release_in_eps, SmContextLock};

/// How long a change of the session's policy can hold the revocation. Such a change can wait for
/// this AMF, which waits here, for 2 s if it is amfd.
const LOCK_LIMIT: Duration = Duration::from_secs(1);

/// The `revokeEbiList` of an `SmContextUpdateData` (TS 29.502 §6.1.6.2.4), empty without one.
/// `None` for one that is not `array(EpsBearerId)`, 1..N.
pub(crate) fn asked(body: &Value) -> Option<Vec<u8>> {
    let list = &body["revokeEbiList"];
    if list.is_null() {
        return Some(Vec::new());
    }
    let ebi = |e: &Value| {
        let ebi = e.as_u64().and_then(|e| u8::try_from(e).ok());
        ebi.filter(|e| *e <= 15)
    };
    let ebis: Option<Vec<u8>> = list.as_array().and_then(|l| l.iter().map(ebi).collect());
    ebis.filter(|l| !l.is_empty())
}

/// Take the `asked` identities from the session, and tell the UE and the NG-RAN. Those that it
/// does not have are ignored: the AMF may repeat itself. `Err` with the answer when the session
/// keeps all that it has.
pub(crate) async fn revoke(sm_context_ref: &str, asked: &[u8]) -> Result<(), SbiResponse> {
    let lock = SmContextLock::acquire(policy_apply_locks(), sm_context_ref);
    let Ok(applying) = tokio::time::timeout(LOCK_LIMIT, lock).await else {
        log::warn!("ref={sm_context_ref}: the AMF revokes EPS bearer identities during a change");
        let detail = "the policy of the session is being changed";
        return Err(sm_context_error(503, "NF_CONGESTION", detail));
    };
    let sess = smf_self()
        .read()
        .ok()
        .and_then(|ctx| ctx.sess_find_by_sm_context_ref(sm_context_ref));
    // The identities are the MME's then.
    if (sess.as_ref()).is_some_and(|s| s.in_eps() || release_in_eps::is_moving(s)) {
        let detail = "the PDU session is in EPS or on its way";
        return Err(sm_context_error(403, "HO_TAU_IN_PROGRESS", detail));
    }
    let Some(before) = lookup_policy_binding(sm_context_ref) else {
        return Ok(());
    };
    let listed = sess.as_ref().map(listed).unwrap_or_default();
    let mut held = before.eps_bearer_ids();
    held.extend(listed.iter().map(|b| b.ebi));
    held.sort_unstable();
    held.dedup();
    let of_default = before.mapped_eps_bearer_id;
    // Step 4: without the default bearer no other one goes to EPS.
    let is_default = of_default.is_some_and(|ebi| asked.contains(&ebi));
    let (revoked, others): (Vec<u8>, Vec<u8>) = held.iter().partition(|e| asked.contains(e));
    if revoked.is_empty() {
        log::info!("ref={sm_context_ref}: it has none of the EPS bearer identities {asked:?}");
        return Ok(());
    }
    let gone = if is_default { &held } else { &revoked };
    let changed = update_binding(sm_context_ref, |b| {
        b.drop_eps_bearer_ids(gone);
        let flows = (&b.pcc_sdf[..], &b.qos_flows[..]);
        (b.qos_unsynced).note((&before.pcc_sdf, &before.qos_flows), flows);
        b.qos_unsynced.ue_ebis.extend(gone);
        b.qos_unsynced.ue_default_flow |= is_default;
    });
    if changed.is_none() {
        return Ok(());
    }
    forget(listed.iter().filter(|b| gone.contains(&b.ebi)));
    if is_default {
        log::warn!(
            "ref={sm_context_ref}: the AMF revoked the EPS bearer identity of the default QoS \
             flow; the session does not move to EPS any more"
        );
        eps_flows::give_back(&before, others);
    } else {
        note(&before, &listed, gone);
    }
    let before = DefaultQos::of(&before);
    let told = crate::signal_modification(sm_context_ref, &before, false);
    drop(applying);
    // The AMF gives the identities to another session after the answer. A UE that hears of that
    // first refuses them there (TS 24.501 §6.3.2.3, 5GSM cause #85).
    if let Some(told) = told {
        let _ = told.await;
    }
    Ok(())
}

/// The bearers in the session's own list: the default one, and those that it brought from EPS,
/// which are QoS flows without a PCC rule here.
fn listed(sess: &SmfSess) -> Vec<SmfBearer> {
    let mut bearers = session_bearers(sess);
    bearers.retain(|b| b.assigned_ebi().is_some());
    bearers
}

/// These bearers have no identity any more.
fn forget<'a>(bearers: impl Iterator<Item = &'a SmfBearer>) {
    let ctx = smf_self();
    let Ok(ctx) = ctx.read() else { return };
    for bearer in bearers {
        ctx.bearer_modify(bearer.id, |b| b.is_ebi_revoked = true);
    }
}

fn note(binding: &PolicyBinding, listed: &[SmfBearer], gone: &[u8]) {
    let flows = binding
        .qos_flows
        .iter()
        .filter_map(|f| Some((f.ebi?, f.qfi)));
    let listed = listed.iter().map(|b| match b.qfi {
        0 => (b.ebi, b.ebi),
        qfi => (b.ebi, qfi),
    });
    for (_, qfi) in flows.chain(listed).filter(|(ebi, _)| gone.contains(ebi)) {
        eps_flows::revoked(&binding.supi, binding.psi, qfi);
    }
}
