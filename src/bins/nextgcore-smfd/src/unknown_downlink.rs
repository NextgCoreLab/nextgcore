//! A session in 5GS whose downlink may be at an SGW (#3817). The UPF did not answer the request
//! that moves it there, with N26 or without, and may have taken it all the same.
//!
//! It is recorded with the policy binding before the request is sent, and until the UPF has
//! confirmed where the downlink goes. Each of these requests, and each change of the record, is made
//! with the `dl_far_locks` entry of the session held.
//!
//! After such a silence the PFCP association counts as down. Once it is up again with its sessions,
//! the user plane connection is deactivated (TS 23.502 §4.3.7): the UPF buffers and reports the
//! downlink data of all QoS flows, and the NG-RAN releases its resources. The next data of either
//! side then sets it up anew.

use std::sync::Arc;

use crate::context::{smf_self, UpCnxState};
use crate::n4_build::{
    apply_action::{BUFF, NOCP},
    SessionModificationParams,
};
use crate::pfcp_path::{self, PfcpClient, PfcpRequestError};
use crate::session_modification::update_binding;
use crate::{eps_flows, eps_takeover, lookup_policy_binding};

/// The UPF is asked to send the downlink of `sm_context_ref` to an SGW. Whether it was not known
/// before that either.
pub(crate) fn begin(sm_context_ref: &str) -> bool {
    let mut before = false;
    update_binding(sm_context_ref, |b| {
        before = std::mem::replace(&mut b.downlink_unknown, true);
    });
    before
}

/// `error` is the outcome of that request, and `before` what [`begin`] said.
pub(crate) fn failed(sm_context_ref: &str, error: &PfcpRequestError, before: bool) {
    // Refused or not sent.
    let has_changed_nothing = matches!(
        error,
        PfcpRequestError::Rejected { .. } | PfcpRequestError::NotAssociated
    );
    if has_changed_nothing {
        update_binding(sm_context_ref, |b| b.downlink_unknown = before);
    } else {
        log::warn!(
            "ref={sm_context_ref}: the downlink may be at the SGW; it is set anew once the UPF \
             answers"
        );
    }
}

/// The UPF has confirmed the downlink of `sm_context_ref`.
pub(crate) fn confirmed(sm_context_ref: &str) {
    if lookup_policy_binding(sm_context_ref).is_some_and(|b| b.downlink_unknown) {
        update_binding(sm_context_ref, |b| b.downlink_unknown = false);
    }
}

/// Settle the sessions at the UPF of `client`, if it is associated.
pub(crate) fn spawn_retry(client: &PfcpClient) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let unknown: Vec<String> = {
        let ctx = smf_self();
        let Ok(ctx) = ctx.read() else { return };
        let Ok(bindings) = ctx.policy_bindings.read() else {
            return;
        };
        let unknown = bindings.iter().filter(|(_, b)| b.downlink_unknown);
        unknown.map(|(reference, _)| reference.clone()).collect()
    };
    if unknown.is_empty() || !client.is_associated_sync() {
        return;
    }
    let key = client.recovery_time_stamp_key();
    let is_there = move |c: Arc<PfcpClient>| c.recovery_time_stamp_key() == key;
    runtime.spawn(async move {
        for reference in unknown {
            let seid = crate::smf_n4_seid_for(&reference);
            if pfcp_path::client_for_session(seid).is_some_and(&is_there) {
                settle(&reference, seid).await;
            }
        }
    });
}

async fn settle(sm_context_ref: &str, smf_seid: u64) {
    let was_active = {
        let mut params = SessionModificationParams::default();
        let back = eps_flows::back(sm_context_ref, &mut params).await;
        let _far =
            crate::SmContextLock::acquire(crate::dl_far_locks(), &smf_seid.to_string()).await;
        // Confirmed, moved or released meanwhile.
        let Some(binding) = lookup_policy_binding(sm_context_ref)
            .filter(|b| b.downlink_unknown && b.release_command.is_none())
            .filter(|_| !eps_takeover::has_left_5gs(sm_context_ref))
        else {
            return;
        };
        let Some(upf_seid) = crate::lookup_upf_seid(sm_context_ref) else {
            return;
        };
        // That of a UE that cannot be reached is put back.
        let of_unreachable = binding.ue_unreachable.and_then(|u| u.upf_action);
        let action = of_unreachable.unwrap_or(BUFF | NOCP);
        params.update_fars_apply_action = vec![(crate::DL_FAR_ID, action)];
        if let Err(e) = crate::pfcp_modify_with(smf_seid, upf_seid, &params).await {
            log::warn!("ref={sm_context_ref}: the downlink is still not known ({e})");
            return;
        }
        confirmed(sm_context_ref);
        if let Some(back) = back {
            back.done();
        }
        let ctx = smf_self();
        let Ok(ctx) = ctx.read() else { return };
        let deactivated = ctx.sess_modify_by_sm_context_ref(sm_context_ref, |s| {
            // One that is being activated goes on: the NG-RAN's answer sets the downlink.
            let was_active = s.up_cnx_restored || s.up_cnx_state == UpCnxState::Activated;
            if was_active {
                s.up_cnx_state = UpCnxState::Deactivated;
                s.up_cnx_restored = false;
            }
            was_active
        });
        deactivated.unwrap_or(false)
    };
    log::info!("ref={sm_context_ref}: the UPF buffers the downlink, which may have been at an SGW");
    let binding = lookup_policy_binding(sm_context_ref).filter(|_| was_active);
    if let Some((binding, amf)) = binding.and_then(|b| {
        let amf = b.sm_context_status_uri.clone()?;
        Some((b, amf))
    }) {
        let n2 = crate::build_release_command_transfer();
        crate::send_n2_release_transfer(&amf, &binding.supi, binding.psi, &n2).await;
    }
}
