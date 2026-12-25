//! The EEC context relocation that an ACR Initiate asks for with `eecCtxtReloc`
//! (TS 24.558 §5.5.2.3.2 c) 3), #3036).
//!
//! With another EES as the T-EES, this EES pushes the context to it (TS 29.558 §5.11).
//! With an S-EES, it pulls the context from there (§5.10). Both only with an EES of
//! `ees.peer_ees`, and only a context of the EEC or UE the request is for: the context ID
//! is chosen by the requestor. `eecCtxtReloc` without an EES asks for nothing.

use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::server::send_error;

use crate::acr::AcrInitReq;
use crate::context::{ees_self, ContextStoreError};
use crate::relocation::{self, PullOutcome, PullRequest, PEER_EES_KEY};
use crate::services::{EECContext, EECContextPush};
use crate::types::cause;

/// Why the context is not relocated. The ACR is then not initiated: the EEC would go on
/// to a T-EES that does not know it.
#[derive(Debug, PartialEq, Eq)]
pub enum NotRelocated {
    /// The EES in the request is not one this EES relocates contexts with.
    UnknownEes,
    /// No such context, or not one of the EEC or UE of the request.
    NoContext,
    /// The other EES did not answer as it should, or its context cannot be stored.
    Failed,
}

impl NotRelocated {
    pub fn response(&self) -> SbiResponse {
        match self {
            Self::UnknownEes => send_error(
                400,
                "Bad Request",
                "eecCtxtReloc names an EES that this EES does not relocate contexts with",
                Some("OPTIONAL_IE_INCORRECT"),
            ),
            Self::NoContext => send_error(
                404,
                "Not Found",
                "No such EEC context of the EEC or UE of the request",
                Some(cause::RESOURCE_NOT_FOUND),
            ),
            Self::Failed => send_error(
                502,
                "Bad Gateway",
                "The EEC context could not be relocated; the ACR is not initiated",
                None,
            ),
        }
    }
}

/// Relocate the context that `req`, an authorised request for `ues`, asks for.
pub async fn relocate_context(req: &AcrInitReq, ues: &[&str]) -> Result<(), NotRelocated> {
    let Some(asked) = &req.eec_ctxt_reloc else {
        return Ok(());
    };
    let concerned = |ctx: &EECContext| match ctx.ue_id.as_deref() {
        Some(ue) => ues.contains(&ue),
        None => ctx.eec_id == req.requestor_id,
    };
    let here = relocation::self_ees_id();
    if asked.t_ees_id.is_some() || asked.t_eec_endpoint.is_some() {
        if asked.t_ees_id.as_deref() == Some(here.as_str()) {
            return Ok(());
        }
        let peer = relocation::peer_of(asked.t_ees_id.as_deref(), asked.t_eec_endpoint.as_ref())
            .ok_or_else(unknown)?;
        let eec_cntx = ees_self()
            .read()
            .ok()
            .and_then(|c| c.eec_context_pull(&asked.eec_ctxt_id))
            .filter(concerned)
            .ok_or(NotRelocated::NoContext)?;
        let push = EECContextPush {
            ees_id: here,
            eec_cntx,
            tgt_eas: Some(req.t_eas_endpoint.clone()),
            acr_scenarios_sel_req: None,
            eec_cntxs: None,
        };
        return relocation::push_eec_context(&peer, &push)
            .await
            .map(|()| log::info!("EEC context pushed to EES {:?}", peer.ees_id))
            .map_err(|why| {
                log::warn!("EEC context push to EES {:?} failed: {why}", peer.ees_id);
                NotRelocated::Failed
            });
    }
    if asked.s_ees_id.is_none() && asked.s_eec_endpoint.is_none() {
        return Ok(());
    }
    if asked.s_ees_id.as_deref() == Some(here.as_str()) {
        return Ok(());
    }
    let peer = relocation::peer_of(asked.s_ees_id.as_deref(), asked.s_eec_endpoint.as_ref())
        .ok_or_else(unknown)?;
    let outcome = relocation::pull_eec_context(PullRequest {
        src_ees_id: peer.ees_id.clone(),
        eec_cntx_id: asked.eec_ctxt_id.clone(),
        eec_id: req.requestor_id.clone(),
        self_ees_id: here,
    })
    .await;
    let ctx = match outcome {
        PullOutcome::Retrieved(ctx) if concerned(&ctx) => *ctx,
        PullOutcome::Retrieved(_) | PullOutcome::Mismatch | PullOutcome::NotFound => {
            return Err(NotRelocated::NoContext)
        }
        PullOutcome::UnknownSource => return Err(NotRelocated::UnknownEes),
        PullOutcome::Failed(why) => {
            log::warn!("EEC context pull from EES {:?} failed: {why}", peer.ees_id);
            return Err(NotRelocated::Failed);
        }
    };
    let stored = match ees_self().read() {
        Ok(c) => c.eec_contexts_push(vec![ctx], Some(&peer.ees_id)),
        Err(_) => Err(ContextStoreError::Internal),
    };
    stored.map_err(|e| {
        log::warn!("EEC context of EES {:?} is not stored: {e}", peer.ees_id);
        NotRelocated::Failed
    })
}

fn unknown() -> NotRelocated {
    log::warn!("ACR Initiate names an EES that is not one of ees.{PEER_EES_KEY}");
    NotRelocated::UnknownEes
}
