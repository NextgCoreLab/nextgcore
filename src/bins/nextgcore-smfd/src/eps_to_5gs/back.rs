//! The way back of a PDU session that moved from 5GS to EPS (#3698, TS 23.502 §4.11.1.2.2).
//!
//! It has its SM context still, so the AMF gets that one: with its PDU session ID, its address, its
//! policy association and its registration at the UDM. The S5/S8-U uplink tunnel is the one it had on
//! N3, so the target NG-RAN gets it too, and nothing changes at the UPF before the execution.
//! Only a bearer that was activated in EPS needs rules for its QoS flow.
//!
//! A QoS flow without an EPS bearer did not go to EPS with the UE (TS 24.501 §6.1.4.1). It is not
//! offered to the target, and ends at the execution.

use super::{
    dedicated_dl_pdr_id, pfcp_create_dedicated_uplinks, pfcp_undo_preparation, preparing,
    remove_dedicated_uplinks, session_bearers, sm_context_error, supersede_forwarding,
    DEDICATED_RULE_BASE,
};
use crate::context::{self, smf_self, AmfBefore, HandoverInfo, Qos, SmfBearer, SmfSess};
use crate::eps_iwk;
use crate::n2_transfer::{setup_request_transfer, QosFlowSetup, SetupRequest};
use crate::n4_build::SessionModificationParams;
use nextgcore_sbi::message::SbiResponse;
use serde_json::Value;

/// Answer the create of a session that has the SM context `reference`. The caller has its lock.
pub(super) async fn prepare(
    reference: String,
    sess: SmfSess,
    body: &Value,
    forwarding: eps_iwk::DataForwarding,
) -> SbiResponse {
    let found = (
        crate::lookup_policy_binding(&reference),
        crate::lookup_upf_seid(&reference),
        crate::lookup_upf_ul_endpoint(&reference),
    );
    let (Some(binding), Some(upf_seid), Some(uplink)) = found else {
        log::warn!("ref={reference}: no user plane or binding, so it cannot go back to 5GS");
        return sm_context_error(500, "SYSTEM_FAILURE", "the session has no user plane");
    };
    let mut flows = crate::session_setup_flows(&reference, &binding);
    flows.retain(|f| f.e_rab_id.is_some());
    let transfer = setup_request_transfer(&SetupRequest {
        pdu_session_type: binding.pdu_session_type,
        ambr: crate::session_ambr_for(&flows, binding.ambr_dl_bps, binding.ambr_ul_bps),
        ul_tunnel: uplink,
        data_forwarding_not_possible: forwarding.not_possible(),
        direct_forwarding_path_availability: forwarding.direct,
        security: binding.up_security,
        flows: flows.clone(),
    });
    let n2 = match transfer {
        Ok(n2) => n2,
        Err(e) => {
            log::error!("ref={reference}: PDUSessionResourceSetupRequestTransfer: {e:?}");
            return sm_context_error(500, "SYSTEM_FAILURE", "N2 SM information encoding failed");
        }
    };

    // A repeated preparation (TS 29.502 §5.2.2.2.3 NOTE 2) keeps what the first one has.
    let is_new = !sess.handover.eps_to_5gs;
    let mut dedicated_ebis = Vec::new();
    if is_new {
        let from_eps = |b: &SmfBearer| {
            let same = |f: &QosFlowSetup| f.e_rab_id == Some(b.ebi) && f.qfi == b.ebi;
            b.eps_rule_index != 0 && flows.iter().any(same)
        };
        let mut bearers = session_bearers(&sess);
        bearers.retain(from_eps);
        dedicated_ebis = bearers.iter().map(|b| b.ebi).collect();
        if !bearers.is_empty() {
            let seid = sess.smf_n4_seid;
            let created = pfcp_create_dedicated_uplinks(seid, upf_seid, uplink, &bearers).await;
            if let Err(e) = created {
                log::error!("ref={reference}: no QoS flows for {dedicated_ebis:?}: {e}");
                // Some can be there.
                remove_dedicated_uplinks(seid, upf_seid, &dedicated_ebis).await;
                return sm_context_error(
                    504,
                    "UPF_NOT_RESPONDING",
                    "the UPF did not install the dedicated bearers' QoS flows",
                );
            }
        }
        supersede_forwarding(&reference, &sess);
    }

    let status_uri = body["smContextStatusUri"].as_str().map(str::to_string);
    if let Ok(ctx) = smf_self().read() {
        ctx.sess_modify(sess.id, |s| {
            if is_new {
                s.handover = HandoverInfo {
                    eps_to_5gs: true,
                    dedicated_ebis,
                    amf_before: Some(AmfBefore {
                        serving_amf: binding.serving_amf.clone(),
                        status_uri: binding.sm_context_status_uri.clone(),
                    }),
                    ..Default::default()
                };
            }
            s.handover.data_forwarding_not_possible = forwarding.not_possible();
            s.handover.indirect_data_forwarding = forwarding.indirect;
            s.handover.direct_data_forwarding = forwarding.direct;
            if status_uri.is_some() {
                s.sm_context_status_uri = status_uri.clone();
            }
        });
        if let (Ok(mut bindings), Some(uri)) = (ctx.policy_bindings.write(), status_uri) {
            if let Some(b) = bindings.get_mut(&reference) {
                b.sm_context_status_uri = Some(uri);
            }
        }
        ctx.persist();
    }
    log::info!(
        "ref={reference}: goes back to 5GS as PDU session {}, QoS flows {:?}",
        sess.psi,
        flows
            .iter()
            .map(|f| (f.e_rab_id, f.qfi))
            .collect::<Vec<_>>()
    );
    let allocated: Vec<_> = (flows.iter())
        .filter_map(|f| Some(eps_iwk::ebi_arp_mapping(f.e_rab_id?, &arp_of(f))))
        .collect();
    preparing(&reference, &sess, body, &allocated, n2)
}

/// The flows of `sess` from an earlier time in EPS whose identity the AMF has revoked since
/// (#3807) have ended: they go, with their rules at the UPF.
pub(super) async fn end_revoked(sess: &SmfSess, upf_seid: u64) {
    let mut bearers = session_bearers(sess);
    bearers.retain(|b| b.is_ebi_revoked);
    if bearers.is_empty() {
        return;
    }
    let mut params = SessionModificationParams::default();
    for ebi in bearers.iter().map(|b| b.ebi) {
        let id = DEDICATED_RULE_BASE + ebi;
        params.remove_pdr_ids.push(id.into());
        params.remove_qer_ids.push(id.into());
        if sess.dedicated_dl_ebis.contains(&ebi) {
            params.remove_pdr_ids.push(dedicated_dl_pdr_id(ebi));
        }
    }
    if let Err(e) = crate::pfcp_modify_with(sess.smf_n4_seid, upf_seid, &params).await {
        log::warn!("The UPF keeps the rules of QoS flows that did not come back: {e}");
    }
    if let Ok(ctx) = smf_self().read() {
        for bearer in &bearers {
            ctx.bearer_remove(bearer.id);
        }
        ctx.sess_modify(sess.id, |s| {
            (s.dedicated_dl_ebis).retain(|e| !bearers.iter().any(|b| b.ebi == *e));
        });
    }
}

fn arp_of(flow: &QosFlowSetup) -> Qos {
    Qos {
        arp_priority_level: flow.arp.priority_level,
        // Disable flags (TS 29.274 §8.15).
        arp_preempt_cap: !flow.arp.may_trigger_pre_emption,
        arp_preempt_vuln: !flow.arp.pre_emptable,
        ..Default::default()
    }
}

/// The session stays in EPS: what the preparation did at the UPF goes, and the SM context is again
/// the one of the AMF from `before`.
pub(super) async fn cancel(reference: &str, sess: &SmfSess, before: &AmfBefore) {
    let handover = &sess.handover;
    let is_untouched = handover.dedicated_ebis.is_empty() && handover.forwarding_ids.is_empty();
    if let Some(upf_seid) = crate::lookup_upf_seid(reference).filter(|_| !is_untouched) {
        let undone = pfcp_undo_preparation(
            crate::smf_n4_seid_for(reference),
            upf_seid,
            &[],
            &handover.dedicated_ebis,
            &handover.forwarding_ids,
        );
        if let Err(e) = undone.await {
            log::warn!("ref={reference}: the UPF keeps rules of a cancelled move: {e}");
        }
    }
    if let Ok(ctx) = context::smf_self().read() {
        if let Ok(mut bindings) = ctx.policy_bindings.write() {
            if let Some(b) = bindings.get_mut(reference) {
                b.serving_amf = before.serving_amf.clone();
                b.sm_context_status_uri = before.status_uri.clone();
            }
        }
        ctx.persist();
    }
    log::info!("ref={reference}: the move back to 5GS is cancelled; the session stays in EPS");
}
