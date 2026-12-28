//! The PDU sessions that went to the EPS with their UE (#3746).
//!
//! The AMF keeps the context of a UE that moved over N26, with the SM context references. The
//! SM contexts are the PDN connections' now, and a release of one would end its PDN connection.
//! So the end of the UE's registration here releases the ones that are "not expected to be
//! transferred to EPC" only (TS 23.502 §4.11.1.3.2 step 15).

use crate::context::amf_self;

/// Whether a PDU session went to the EPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EpsMove {
    /// It is used in the 5GS.
    #[default]
    No,
    /// The MME was given it, and has not said that it has it.
    Offered,
    /// The MME has it.
    Moved,
}

/// Whether the registration at the UDM is the one of the UE (#3753). When the UE is in the EPS,
/// the UDM ends it, and says so whenever it can.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EpsStay {
    /// It is.
    #[default]
    No,
    /// An MME was given the UE.
    There,
    /// The UE is back, and is registered again with its next registration.
    Back,
}

impl EpsStay {
    fn end(&mut self) {
        if *self == Self::There {
            *self = Self::Back;
        }
    }
}

/// The MME is given the sessions `psis` of the UE, and no other one.
pub(crate) fn offer(ue_id: u64, psis: &[u8]) {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.amf_ue_with_mut(ue_id, |ue| ue.eps_stay = EpsStay::There);
    ctx.sess_for_ue_with_mut(ue_id, |sess| {
        sess.eps_move = if psis.contains(&sess.psi) {
            EpsMove::Offered
        } else {
            EpsMove::No
        };
    });
}

/// The MME has the UE: with the default bearers `admitted` of its sessions, or with all that it
/// was given.
pub(crate) fn has_moved(ue_id: u64, admitted: Option<&[u8]>) {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    // The sessions that have one of these bearers.
    let admitted = admitted.map(|admitted| {
        let of_bearers = |ue: &mut crate::context::AmfUe| -> Vec<u8> {
            let ebis = ue.assigned_ebis.iter();
            let ebis = ebis.filter(|e| admitted.contains(&e.ebi));
            ebis.map(|e| e.pdu_session_id).collect()
        };
        ctx.amf_ue_with_mut(ue_id, of_bearers).unwrap_or_default()
    });
    let mut moved = Vec::new();
    ctx.sess_for_ue_with_mut(ue_id, |sess| {
        let is_admitted = admitted.as_ref().is_none_or(|a| a.contains(&sess.psi));
        if sess.eps_move == EpsMove::Offered && is_admitted {
            sess.eps_move = EpsMove::Moved;
            moved.push(sess.psi);
        }
    });
    log::info!("UE {ue_id}: PDU sessions {moved:?} are in the EPS now");
}

/// The UE is served in the 5GS by this AMF, so its sessions are this AMF's to release again.
pub(crate) fn is_in_5gs(ue_id: u64) {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.sess_for_ue_with_mut(ue_id, |sess| sess.eps_move = EpsMove::No);
    ctx.amf_ue_with_mut(ue_id, |ue| ue.eps_stay.end());
}

/// The UE `new` came from the EPS with these sessions of the UE `old`, also if the MME did not say
/// that it had them.
pub(crate) fn came_along(old: u64, new: u64) {
    let ctx = amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let here = ctx.sess_list_for_ue(new);
    ctx.sess_for_ue_with_mut(old, |sess| {
        let is_it = |s: &crate::context::AmfSess| {
            s.psi == sess.psi && s.sm_context_ref == sess.sm_context_ref
        };
        if here.iter().any(is_it) {
            sess.eps_move = EpsMove::Moved;
        }
    });
}
