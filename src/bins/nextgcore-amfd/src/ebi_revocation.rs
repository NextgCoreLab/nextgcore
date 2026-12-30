//! The revocation of EPS bearer identities (TS 23.502 §4.11.1.4.1 steps 3 to 6, #3807).
//!
//! A UE has eleven of them. When a QoS flow needs one and none is free, the AMF may take that of
//! a less important flow, by their ARPs. It asks the SMF of that flow's session first
//! (`revokeEbiList`), and gives the identity away only after that SMF has said yes, or that it
//! does not have the session any more.
//!
//! On by default ([`ENV_VAR`]). An SMF that knows no `revokeEbiList` must not pass for one that
//! has agreed, see [`crate::sbi_path::call_smf_revoke_ebis`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use nextgcore_sbi::constants::content_type;
use nextgcore_sbi::message::{SbiPart, SbiRequest};
use serde_json::json;

use crate::context::{amf_self, AmfSess, AssignedEbi, EbiArp, EBI_ASSIGNABLE};
use crate::emergency::is_emergency_dnn;
use crate::n26_moved::EpsMove;
use crate::namf_server::EbiRequest;
use crate::ngap_path::named_smf;
use crate::sbi_path::SmContextUpdateResponse;

/// The environment variable that turns it off.
const ENV_VAR: &str = "AMF_EBI_REVOCATION";

/// How long a request waits for the SMFs. The SMF that asks waits as well. An answer that comes
/// later still frees the identity.
const WAIT: Duration = Duration::from_secs(2);

static ENABLED: AtomicBool = AtomicBool::new(true);

/// The last [`AssignedEbi::revocation`].
static LAST: AtomicU64 = AtomicU64::new(0);

pub(crate) fn init_from_env() {
    let on = is_on(std::env::var(ENV_VAR).ok().as_deref());
    ENABLED.store(on, Ordering::SeqCst);
    let is = if on { "on" } else { "off" };
    log::info!("Revocation of EPS bearer identities ({ENV_VAR}): {is}");
}

/// What the value of [`ENV_VAR`] says.
fn is_on(value: Option<&str>) -> bool {
    let value = value.unwrap_or_default().trim().to_ascii_lowercase();
    !matches!(value.as_str(), "0" | "false" | "no" | "off")
}

pub(crate) fn enabled() -> bool {
    ENABLED.load(Ordering::SeqCst)
}

/// For a test that holds `CONTEXT_GUARD`: off until it is dropped.
#[cfg(test)]
struct OffForTest;

#[cfg(test)]
impl OffForTest {
    fn new() -> Self {
        ENABLED.store(false, Ordering::SeqCst);
        Self
    }
}

#[cfg(test)]
impl Drop for OffForTest {
    fn drop(&mut self) {
        ENABLED.store(true, Ordering::SeqCst);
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
/// help none of its flows. `may_lose` says which EBIs can be asked for; the PDU session that asks
/// loses none (§4.11.1.4.3: "revoke EBI(s) for another PDU Session").
///
/// "Revokes EBIs with a higher value of the ARP priority level first." Of equal ones, that which
/// was assigned last: the first one of a session is that of its default QoS flow, without which
/// it has none at all.
fn plan(
    current: &[AssignedEbi],
    asked: &EbiRequest,
    may_lose: impl Fn(&AssignedEbi) -> bool,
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

    held.retain(|e| !own(e) && may_lose(e));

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
pub(crate) fn may_lose_ebis(sess: &AmfSess) -> bool {
    sess.eps_move == EpsMove::No
        && !is_emergency_dnn(sess.dnn.as_deref())
        && named_smf(sess).is_some()
}

/// Revoke EBIs of UE `ue_id` where `asked` needs more than are free. The caller assigns what is
/// free then.
pub(crate) async fn make_room(ue_id: u64, asked: &mut EbiRequest) {
    let (plan, sessions) = {
        let ctx = amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        let mut sessions = ctx.sess_list_for_ue(ue_id);
        sessions.retain(may_lose_ebis);
        // Not one that an SMF is being asked for already.
        let may_lose = |e: &AssignedEbi| {
            e.revocation.is_none() && sessions.iter().any(|s| s.psi == e.pdu_session_id)
        };
        let plan = ctx.amf_ue_with_mut(ue_id, |ue| {
            let plan = plan(&ue.assigned_ebis, asked, may_lose)?;
            let mut revoked = Vec::new();
            for (psi, ebis) in &plan.revoked {
                let id = LAST.fetch_add(1, Ordering::Relaxed) + 1;
                for e in &mut ue.assigned_ebis {
                    if e.pdu_session_id == *psi && ebis.contains(&e.ebi) {
                        e.revocation = Some(id);
                    }
                }
                revoked.push((*psi, id, ebis.clone()));
            }
            Some((plan.order, revoked))
        });
        let Some(plan) = plan.flatten() else {
            return;
        };
        (plan, sessions)
    };
    let (order, revoked) = plan;
    asked.wanted = order;
    let mut asking = Vec::new();
    for (psi, id, ebis) in revoked {
        if let Some(sess) = sessions.iter().find(|s| s.psi == psi) {
            // On its own, so that a late answer counts too.
            asking.push(tokio::spawn(revoke(ue_id, sess.clone(), id, ebis)));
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

/// Have the SMF of `sess` take `ebis` off its QoS flows, and free them then: those that are still
/// of the same assignment, which the revocation `id` marks.
async fn revoke(ue_id: u64, sess: AmfSess, id: u64, ebis: Vec<u8>) {
    let psi = sess.psi;
    let agreed = agrees(ue_id, &sess, &ebis).await;
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.amf_ue_with_mut(ue_id, |ue| {
        if agreed {
            ue.assigned_ebis.retain(|e| e.revocation != Some(id));
        }
        for e in &mut ue.assigned_ebis {
            e.revocation.take_if(|of| *of == id);
        }
    });
    if agreed {
        log::info!("UE {ue_id}: the EPS bearer identities {ebis:?} of PSI={psi} are revoked");
    }
}

/// Whether the SMF of `sess` does not use `ebis` any more. The UE is told by then.
async fn agrees(ue_id: u64, sess: &AmfSess, ebis: &[u8]) -> bool {
    let (Some(smf), Some(sm_context_ref)) = (named_smf(sess), &sess.sm_context_ref) else {
        return false;
    };
    let psi = sess.psi;
    let at = smf.dial_checked().await;
    match crate::sbi_path::call_smf_revoke_ebis(&at, sm_context_ref, ebis).await {
        // Before the EBI goes to another session: a UE that still has it here would refuse it
        // there (TS 24.501 §6.3.2.3, 5GSM cause #85).
        Ok(answer) => tell_ue(ue_id, psi, answer),
        Err(e) if crate::sbi_path::sm_context_lost_at(&e, &at) => {}
        Err(e) => {
            log::warn!("UE {ue_id}: PSI={psi} keeps its EPS bearer identities {ebis:?}: {e}");
            return false;
        }
    }
    true
}

/// Send the UE and the NG-RAN what the SMF of session `psi` has put into its answer (TS 29.502
/// §5.2.2.3.1 step 2a), as if it had sent an N1N2MessageTransfer. smfd does that instead.
fn tell_ue(ue_id: u64, psi: u8, answer: SmContextUpdateResponse) {
    let (n1, n2) = (answer.n1_sm_msg, answer.n2_sm_info);
    if n1.is_empty() && n2.is_empty() {
        return;
    }
    let supi = {
        let ctx = amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.amf_ue_with_mut(ue_id, |ue| ue.supi.clone()).flatten()
    };
    let Some(supi) = supi else {
        return;
    };
    let mut body = json!({ "pduSessionId": psi });
    let mut parts = Vec::new();
    if !n1.is_empty() {
        body["n1MessageContainer"] = json!({
            "n1MessageClass": "SM", "n1MessageContent": { "contentId": "n1" },
        });
        let kind = content_type::APPLICATION_5GNAS;
        parts.push(SbiPart::with_content("n1", kind, Bytes::from(n1)));
    }
    if !n2.is_empty() {
        let content = json!({
            "ngapIeType": answer.n2_sm_info_type, "ngapData": { "contentId": "n2" },
        });
        body["n2InfoContainer"] = json!({
            "n2InformationClass": "SM",
            "smInfo": { "pduSessionId": psi, "n2InfoContent": content },
        });
        let kind = content_type::APPLICATION_NGAP;
        parts.push(SbiPart::with_content("n2", kind, Bytes::from(n2)));
    }
    let request = SbiRequest::post("/").with_body(body.to_string(), content_type::APPLICATION_JSON);
    let request = parts.into_iter().fold(request, SbiRequest::with_part);
    let status = crate::namf_server::handle_n1_n2_message_transfer_request(&supi, &request).status;
    if status >= 300 {
        log::warn!(
            "UE {ue_id}: PSI={psi}: the end of its EPS bearers is not sent to the UE ({status})"
        );
    }
}

#[cfg(test)]
#[path = "ebi_revocation_tests.rs"]
mod tests;
