//! The revocation of EPS bearer identities (TS 23.502 §4.11.1.4.1 steps 3 to 6, #3807).
//!
//! A UE has eleven of them. When a QoS flow needs one and none is free, the AMF may take that of
//! a less important flow, by their ARPs. It asks the SMF of that flow's session first
//! (`revokeEbiList`), and gives the identity away only after that SMF has said yes, or that it
//! does not have the session any more.
//!
//! Off by default ([`ENV_VAR`]): an SMF that ignores `revokeEbiList` would go on using the
//! identity.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::context::{amf_self, AmfSess, AssignedEbi, EbiArp, EBI_ASSIGNABLE};
use crate::emergency::EMERGENCY_DNN;
use crate::n26_moved::EpsMove;
use crate::namf_server::EbiRequest;
use crate::ngap_path::named_smf;

/// The environment variable that turns it on.
const ENV_VAR: &str = "AMF_EBI_REVOCATION";

/// How long a request waits for the SMFs. The SMF that asks waits as well. An answer that comes
/// later still frees the identity.
const WAIT: Duration = Duration::from_secs(2);

static ENABLED: AtomicBool = AtomicBool::new(false);

pub(crate) fn init_from_env() {
    let on = std::env::var(ENV_VAR).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    ENABLED.store(on, Ordering::SeqCst);
    let is = if on { "on" } else { "off" };
    log::info!("Revocation of EPS bearer identities ({ENV_VAR}): {is}");
}

pub(crate) fn enabled() -> bool {
    ENABLED.load(Ordering::SeqCst)
}

/// For a test that holds `CONTEXT_GUARD`: on until it is dropped.
#[cfg(test)]
pub(crate) struct OnForTest;

#[cfg(test)]
impl OnForTest {
    pub(crate) fn new() -> Self {
        ENABLED.store(true, Ordering::SeqCst);
        Self
    }
}

#[cfg(test)]
impl Drop for OnForTest {
    fn drop(&mut self) {
        ENABLED.store(false, Ordering::SeqCst);
    }
}

/// What is to be done so that more of a request can be met.
#[derive(Debug, Default, PartialEq, Eq)]
struct Plan {
    /// The EBIs to revoke, by the PDU session that has them.
    revoked: BTreeMap<u8, Vec<u8>>,
    /// The ARPs of the request in the order in which they get an EBI: first those that need no
    /// revocation, then those that one is done for, then the rest.
    order: Vec<EbiArp>,
}

/// Whether a flow with the ARP `asking` may take the EBI of one with the ARP `held` (TS 23.501
/// §5.7.2.2). A level of 1 is the highest priority.
fn may_take(asking: &EbiArp, held: &EbiArp) -> bool {
    asking.preempt_cap == "MAY_PREEMPT"
        && held.preempt_vuln == "PREEMPTABLE"
        && held.priority_level > asking.priority_level
}

/// Which of the EBIs `current` to revoke for `asked`. `None` when that is not needed, or would
/// help none of its flows. `may_lose` says which other PDU sessions can be asked.
///
/// "Revokes EBIs with a higher value of the ARP priority level first." Of equal ones, that which
/// was assigned last: the first one of a session is that of its default QoS flow, without which
/// it has none at all. The session that asks keeps that one in any case.
fn plan(
    current: &[AssignedEbi],
    asked: &EbiRequest,
    may_lose: impl Fn(u8) -> bool,
) -> Option<Plan> {
    let own = |e: &AssignedEbi| e.pdu_session_id == asked.pdu_session_id;
    let mut held: Vec<AssignedEbi> = (current.iter())
        .filter(|e| !own(e) || !asked.released.contains(&e.ebi))
        .cloned()
        .collect();
    for (ebi, arp) in &asked.to_modify {
        let mut modified = held.iter_mut().filter(|e| own(e) && e.ebi == *ebi);
        modified.next()?.arp = arp.clone();
    }
    let free = EBI_ASSIGNABLE.count().saturating_sub(held.len());
    let (met, unmet) = asked.wanted.split_at_checked(free)?;

    if let Some(default) = held.iter().position(own) {
        held.remove(default);
    }
    held.retain(|e| own(e) || may_lose(e.pdu_session_id));

    let mut plan = Plan {
        order: met.to_vec(),
        ..Default::default()
    };
    let mut rest = Vec::new();
    for arp in unmet {
        let victim = (held.iter().enumerate())
            .filter(|(_, e)| may_take(arp, &e.arp))
            .max_by_key(|(at, e)| (e.arp.priority_level, *at));
        let Some((at, _)) = victim else {
            rest.push(arp.clone());
            continue;
        };
        let taken = held.remove(at);
        let of_session = plan.revoked.entry(taken.pdu_session_id).or_default();
        of_session.push(taken.ebi);
        plan.order.push(arp.clone());
    }
    plan.order.append(&mut rest);
    (!plan.revoked.is_empty()).then_some(plan)
}

/// Whether the SMF of `sess` can be asked, and the session can do without EPS bearers.
fn may_lose_ebis(sess: &AmfSess) -> bool {
    sess.eps_move == EpsMove::No
        && sess.dnn.as_deref() != Some(EMERGENCY_DNN)
        && named_smf(sess).is_some()
}

/// Revoke EBIs of UE `ue_id` where `asked` needs more than are free. The caller assigns what is
/// free then. An EBI of the PDU session that asks is added to those that `asked` releases, by
/// which its SMF is told (`releasedEbiList` of `AssignedEbiData`, TS 29.518 §6.1.6.2.6).
pub(crate) async fn make_room(ue_id: u64, asked: &mut EbiRequest) {
    let (plan, sessions) = {
        let ctx = amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let mut sessions = ctx.sess_list_for_ue(ue_id);
        sessions.retain(may_lose_ebis);
        let may_lose = |psi| sessions.iter().any(|s| s.psi == psi);
        let plan = ctx.amf_ue_with_mut(ue_id, |ue| plan(&ue.assigned_ebis, asked, may_lose));
        let Some(plan) = plan.flatten() else {
            return;
        };
        (plan, sessions)
    };
    asked.wanted = plan.order;
    let mut asking = Vec::new();
    for (psi, ebis) in plan.revoked {
        if psi == asked.pdu_session_id {
            asked.released.extend(ebis);
        } else if let Some(sess) = sessions.iter().find(|s| s.psi == psi) {
            // On its own, so that a late answer counts too.
            asking.push(tokio::spawn(revoke(ue_id, sess.clone(), ebis)));
        }
    }
    let answers = async {
        for answer in asking {
            let _ = answer.await;
        }
    };
    if tokio::time::timeout(WAIT, answers).await.is_err() {
        log::warn!("UE {ue_id}: an SMF has not answered the revocation of EPS bearer identities");
    }
}

/// Have the SMF of `sess` take `ebis` off its QoS flows, and free them then.
async fn revoke(ue_id: u64, sess: AmfSess, ebis: Vec<u8>) {
    let (Some(smf), Some(sm_context_ref)) = (named_smf(&sess), &sess.sm_context_ref) else {
        return;
    };
    let psi = sess.psi;
    let at = smf.dial_checked().await;
    if let Err(e) = crate::sbi_path::call_smf_revoke_ebis(&at, sm_context_ref, &ebis).await {
        if !crate::sbi_path::sm_context_lost_at(&e, &at) {
            log::warn!("UE {ue_id}: PSI={psi} keeps its EPS bearer identities {ebis:?}: {e}");
            return;
        }
    }
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.amf_ue_with_mut(ue_id, |ue| {
        (ue.assigned_ebis).retain(|e| e.pdu_session_id != psi || !ebis.contains(&e.ebi));
    });
    log::info!("UE {ue_id}: the EPS bearer identities {ebis:?} of PSI={psi} are revoked");
}

#[cfg(test)]
#[path = "ebi_revocation_tests.rs"]
mod tests;
