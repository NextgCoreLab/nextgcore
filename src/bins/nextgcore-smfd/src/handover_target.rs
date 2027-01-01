//! The target AMF of an N2 handover (TS 29.502 §5.2.2.3.4). It asks for the handover while another
//! AMF still serves the SM context: it names itself in `targetServingNfId` with `PREPARING`, and
//! what it may ask for after that is the rest of the same handover. With `COMPLETED` it sends
//! `servingNfId`, which is the AMF change.

use std::time::Duration;

use nextgcore_sbi::owner_binding::same_nf_instance_id;
use serde_json::Value;

/// How long after its PREPARING a target AMF is known, when nothing ends the handover before. The
/// source NG-RAN gives up long before that (TNGRELOCprep and TNGRELOCoverall, TS 38.413 §8.4.1).
const LASTS: Duration = Duration::from_secs(60);

/// The target AMF from which the handover step `body` has to come when the serving AMF did not
/// send it. `None` when `body` is not such a step, or has more in it than that.
pub(crate) fn of_step(sm_context_ref: &str, body: &Value) -> Option<String> {
    // What the handler would act on besides the step.
    const OTHER: [&str; 7] = [
        "n1SmMsg",
        "upCnxState",
        "release",
        "revokeEbiList",
        "amfResynchedInd",
        "servingNfId",
        "smContextStatusUri",
    ];
    if OTHER.iter().any(|name| !body[*name].is_null()) {
        return None;
    }
    let info = body["n2SmInfoType"].as_str().unwrap_or_default();
    match (body["hoState"].as_str()?, info) {
        // While a handover to another AMF is prepared, it is that one's.
        ("PREPARING", "HANDOVER_REQUIRED") => {
            let asks = body["targetServingNfId"].as_str()?;
            let is_free = stored(sm_context_ref).is_none_or(|t| same_nf_instance_id(&t, asks));
            is_free.then(|| asks.to_string())
        }
        ("PREPARED", "HANDOVER_REQ_ACK" | "HANDOVER_RES_ALLOC_FAIL") | ("CANCELLED", "") => {
            stored(sm_context_ref)
        }
        _ => None,
    }
}

/// The target AMF of the handover that is prepared for `sm_context_ref`.
fn stored(sm_context_ref: &str) -> Option<String> {
    let ctx = crate::smf_self();
    let ctx = ctx.read().ok()?;
    let session = ctx.sess_find_by_sm_context_ref(sm_context_ref)?;
    let (target, since) = session.handover.target_serving_nf?;
    (since.elapsed() < LASTS).then_some(target)
}

/// The handover is over: there is no target AMF any more.
pub(crate) fn forget(sm_context_ref: &str) {
    if let Ok(ctx) = crate::smf_self().read() {
        ctx.sess_modify_by_sm_context_ref(sm_context_ref, |session| {
            session.handover.target_serving_nf = None;
        });
    }
}
