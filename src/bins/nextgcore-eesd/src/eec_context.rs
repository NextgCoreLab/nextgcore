//! The EEC context of an EEC registered here (TS 24.558 §5.2.2.2.2 c) 3), #3042).
//!
//! Each registration gets its own `eecCntxId`, never the one the EEC sent, which names
//! the context at its source EES. The context is made from the registration when a peer
//! EES pulls it, so it follows every update and ends with the registration. It is not in
//! the store of the contexts that came from other EESs, whose presence is evidence of a
//! relocation to this EES (`EesContext::acr_status_update`).
//!
//! When the registration ends during an ACR of its UE, its context is kept for the
//! T-EES that has not pulled it yet, for the lifetime of a relocation.

use uuid::Uuid;

use crate::acr::AcrStatus;
use crate::context::{EesContext, Owned};
use crate::eec::EecRegistration;
use crate::services::{EECContext, EECSrvContinuitySupport};
use crate::types::{is_expired, now_epoch};

/// Give a new registration its context ID. Of a relocation it remembers the context at
/// the source EES.
pub fn assign_id(reg: &mut EecRegistration) {
    reg.relocated_cntx_id = reg.relocation_source().map(|(id, _)| id.to_string());
    reg.eec_cntx_id = Some(Uuid::new_v4().to_string());
}

/// An update of `stored` does not change its context ID.
pub fn keep_id(updated: &mut EecRegistration, stored: &EecRegistration) {
    updated.eec_cntx_id = stored.eec_cntx_id.clone();
    updated.relocated_cntx_id = stored.relocated_cntx_id.clone();
}

impl EesContext {
    /// The context `cntx_id` of an EEC registered here, or kept for a relocation.
    pub fn own_eec_context(&self, cntx_id: &str) -> Option<EECContext> {
        let registered = self
            .live_eec()
            .into_iter()
            .find(|r| r.eec_cntx_id.as_deref() == Some(cntx_id));
        match registered {
            Some(reg) => self.context_of(&reg),
            None => self.left_eec_contexts().get(cntx_id).cloned(),
        }
    }

    /// The registration as an `EECContext`, with the sessions of the context relocated
    /// for it and the EDGE-1 subscriptions its consumer made for the EEC.
    fn context_of(&self, reg: &EecRegistration) -> Option<EECContext> {
        let owner = reg
            .registration_id
            .as_deref()
            .and_then(|id| self.owner_of(Owned::EecRegistration, id));
        let mut subs = self.eec_subscriptions(&reg.eec_id);
        subs.retain(|(kind, id)| self.owner_of(*kind, id) == owner);
        let mut e1_subs: Vec<String> = subs.into_iter().map(|(_, id)| id).collect();
        e1_subs.sort();
        let relocated = reg
            .relocated_cntx_id
            .as_deref()
            .and_then(|id| self.relocated_eec_context(id))
            .filter(|c| c.eec_id == reg.eec_id);
        let ac_profs: Vec<_> = reg
            .ac_profs
            .iter()
            .flatten()
            .filter_map(|p| serde_json::to_value(p).ok())
            .collect();
        Some(EECContext {
            eec_id: reg.eec_id.clone(),
            cntx_id: reg.eec_cntx_id.clone()?,
            ue_id: reg.ue_id.clone(),
            e1_subs: (!e1_subs.is_empty()).then_some(e1_subs),
            ac_profs: (!ac_profs.is_empty()).then_some(ac_profs),
            sess_cntxs: relocated.and_then(|c| c.sess_cntxs),
            eec_srv_cont_supp: reg
                .eec_svc_cont_supp
                .as_ref()
                .map(|acrs| EECSrvContinuitySupport {
                    srv_cont_supp: !acrs.is_empty(),
                    acr_scenarios: (!acrs.is_empty()).then(|| acrs.clone()),
                }),
            ue_mob_supp_ind: reg.ue_mobility_req,
            seen_at: now_epoch(),
            ..Default::default()
        })
    }

    /// Before `reg` ends: keep its context when an ACR of its UE has no result yet. When
    /// the store is full, the oldest one goes.
    pub fn keep_context_for_acr(&self, reg: &EecRegistration) {
        let Some(ue) = reg.ue_id.as_deref() else {
            return;
        };
        let of_ue = self.acr_states_where(|st| {
            st.ue_id.as_deref() == Some(ue)
                && st.status.as_ref().is_some_and(AcrStatus::in_progress)
        });
        if of_ue.is_empty() {
            return;
        }
        let Some(ctx) = self.context_of(reg) else {
            return;
        };
        let most = self.relocation_limits().eec_contexts.max(1);
        let mut left = self.left_eec_contexts();
        while left.len() >= most {
            let oldest = left.values().min_by_key(|c| c.seen_at);
            let Some(id) = oldest.map(|c| c.cntx_id.clone()) else {
                break;
            };
            left.remove(&id);
        }
        left.insert(ctx.cntx_id.clone(), ctx);
    }

    /// Drop the kept contexts whose time is over.
    pub fn sweep_left_contexts(&self, now: i64) -> usize {
        let lifetime = self.relocation_limits().lifetime_secs;
        let mut left = self.left_eec_contexts();
        let before = left.len();
        left.retain(|_, c| now.saturating_sub(c.seen_at) < lifetime);
        before - left.len()
    }

    /// The registrations that `now` ends, whose contexts may have to be kept.
    pub fn lapsed_eec(&self, now: i64) -> Vec<EecRegistration> {
        let mut regs = self.eec_list();
        regs.retain(|r| is_expired(r.exp_time.as_deref(), now));
        regs
    }
}
