//! A PDU session that its UE takes from 5GS to EPS without N26 (#3707, TS 23.502 §4.11.2.2): the
//! UE attaches, or asks for a further PDN connection, with the request type "handover" and the ID
//! of the PDU session in its protocol configuration options.
//!
//! The SMF+PGW-C finds the session by that ID, so this MME only says that it is a handover: with
//! the Handover Indication of the Create Session Request, and again of the Modify Bearer Request
//! that follows once the UE has its bearer (TS 23.401 §5.3.2.1 steps 12 and 23, §5.10.2 steps 2
//! and 13). The downlink moves with the second one. When that is refused, the UE would have a
//! connection without downlink, while 5GS still has the session: the connection ends, and the UE
//! can ask again.

use std::collections::HashMap;
use std::sync::Mutex;

use nextgcore_gtp::v2::{Gtp2IndicationIe, Gtp2Message};

use crate::context::{MmeBearer, MmeContext, MmeSess};
use crate::esm_build::EsmCause;
use crate::s11_build::{GtpCause, GtpCreateAction};
use crate::s11_handler::ModifyBearerResponseData;

/// TS 24.301 Table 9.9.4.14.1.
const REQUEST_TYPE_HANDOVER: u8 = 2;

/// The PDN connections of a UE that a Modify Bearer Request hands over: the UE, and the session
/// and EBI of each.
type HandedOver = (u64, Vec<(u64, u8)>);

/// Those of the requests without an answer, by sequence number.
static WAITING: Mutex<Option<HashMap<u32, HandedOver>>> = Mutex::new(None);

fn waiting<R>(f: impl FnOnce(&mut HashMap<u32, HandedOver>) -> R) -> R {
    let mut map = WAITING.lock().unwrap_or_else(|e| e.into_inner());
    f(map.get_or_insert_with(HashMap::new))
}

/// Whether the UE has asked for `sess` with the request type "handover".
fn is_handover(sess: &MmeSess) -> bool {
    sess.ue_request_type == REQUEST_TYPE_HANDOVER
}

/// The Handover Indication of the Create Session Request for `sess`: only one that answers the
/// UE's request has it.
pub(crate) fn indicated_at_create(sess: &MmeSess, action: GtpCreateAction) -> bool {
    use GtpCreateAction::{AttachRequest, UplinkNasTransport};
    is_handover(sess) && matches!(action, AttachRequest | UplinkNasTransport)
}

/// The ESM cause for the UE when the Serving GW or the PDN GW refused `sess` with `gtp_cause`.
/// "Context not found" says that there is no session to hand over (TS 24.301 §6.5.1.6 b, #54). A
/// new connection has no bearer yet that could be wrong, so #30 then (TS 29.274 Table C.1).
pub(crate) fn esm_cause(sess: &MmeSess, gtp_cause: u8) -> EsmCause {
    match gtp_cause == GtpCause::ContextNotFound as u8 {
        true if is_handover(sess) => EsmCause::PdnConnectionDoesNotExist,
        true => EsmCause::RequestRejectedByGw,
        false => crate::bearer_resource::esm_cause_for(gtp_cause),
    }
}

/// Add the Handover Indication to the first Modify Bearer Request `msg` of a PDN connection that
/// the UE hands over, and wait for its answer.
pub(crate) fn indicate(
    ctx: &MmeContext,
    mme_ue_id: u64,
    bearers: &[MmeBearer],
    seq: u32,
    msg: &mut Gtp2Message,
) {
    let handed_over: Vec<(u64, u8)> = crate::s11_handler::sessions_of_ue(ctx, mme_ue_id)
        .into_iter()
        .filter_map(|id| ctx.sess_find_by_id(id))
        .filter(is_handover)
        .filter_map(|sess| Some((sess.id, ctx.default_ebi(&sess)?)))
        .filter(|(_, ebi)| bearers.iter().any(|b| b.ebi == *ebi))
        .collect();
    if handed_over.is_empty() {
        return;
    }
    let indication = Gtp2IndicationIe {
        hi: true,
        ..Default::default()
    };
    msg.add_ie(indication.to_ie(0));
    waiting(|map| map.insert(seq, (mme_ue_id, handed_over)));
}

/// The Modify Bearer Request `seq` did not go out, or nobody answers it.
pub(crate) fn forget(seq: u32) {
    waiting(|map| map.remove(&seq));
}

/// The Modify Bearer Response to `seq`: a connection that was not switched ends.
pub(crate) fn answered(ctx: &MmeContext, seq: u32, data: &ModifyBearerResponseData) {
    use nextgcore_gtp::v2::cause::{REQUEST_ACCEPTED, REQUEST_ACCEPTED_PARTIALLY};
    let Some((mme_ue_id, handed_over)) = waiting(|map| map.remove(&seq)) else {
        return;
    };
    let is_switched = |ebi: u8| {
        let own = data.bearer_contexts.iter().find(|b| b.ebi == ebi);
        [REQUEST_ACCEPTED, REQUEST_ACCEPTED_PARTIALLY].contains(&data.cause)
            && !data.bearers_marked_for_removal.contains(&ebi)
            && own
                .and_then(|b| b.cause)
                .is_none_or(|cause| cause == REQUEST_ACCEPTED)
    };
    for (sess_id, ebi) in handed_over {
        let is_here = (ctx.sess_find_by_id(sess_id)).is_some_and(|s| s.mme_ue_id == mme_ue_id);
        if is_switched(ebi) || !is_here {
            continue;
        }
        log::warn!(
            "UE {mme_ue_id}: the PDN connection with EBI {ebi} was not handed over from 5GS \
             (cause {})",
            data.cause
        );
        let others = crate::gtp_path::bearers_of_ue(ctx, mme_ue_id);
        let has_another = others
            .iter()
            .any(|b| b.sess_id != sess_id && b.sgw_s1u_teid != 0);
        if has_another {
            crate::pdn_connection::undo(ctx, mme_ue_id, sess_id, ebi);
        } else {
            // It was the UE's only one: TS 23.401 §5.3.8.3, as after a failed handover.
            let why = "a refused handover from 5GS";
            crate::handover_switch::detach_after_failed_handover(ctx, mme_ue_id, why);
        }
    }
}
