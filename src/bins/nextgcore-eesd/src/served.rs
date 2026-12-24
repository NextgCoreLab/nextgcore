//! Who may act for a UE, or for an EAS, at this EES.
//!
//! The token's scope says which API a consumer may call, not whose client or
//! server it speaks for: `requestorId`, `eecId`, `easId` and `ueId` are what the
//! request says. This module compares them with the registrations the caller
//! made (`nextgcore_sbi::owner_binding`), for every route that acts on a UE or
//! reports on one.
//!
//! # The rules
//! * An **EEC** speaks for the UE its own registration names ([`own_eec`]).
//! * An **EAS** speaks for a UE it serves ([`serves`]): the ACR in progress for
//!   the UE names it as the S-EAS, or, with no such record, an EEC registration
//!   of the UE has an AC profile naming it, or an EEC context held here has a
//!   session with it. A registration made by the caller itself is no such tie.
//!
//! [`own_eec`]: EesContext::own_eec
//! [`serves`]: EesContext::serves

use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::owner_binding::{
    identity_required, non_owner_refusal_with, same_nf_instance_id, verified_consumer_id_with,
};

use crate::acr::{AcrDecReq, AcrState, AcrStatus};
use crate::acrevents::ACREventsSubscription;
use crate::context::{EesContext, Owned};
use crate::eec::{AcProfile, EecRegistration};
use crate::services::ACRParamsInfo;
use crate::types::EndPoint;

/// The consumer whose registrations count.
pub struct Actor<'a> {
    id: Option<String>,
    /// `None` for the recorded owner of a subscription, which has no request.
    request: Option<&'a SbiRequest>,
    /// [`identity_required`]: the `production` profile.
    required: bool,
}

impl<'a> Actor<'a> {
    /// The caller of `request`.
    pub fn of(request: &'a SbiRequest) -> Self {
        Self::of_with(request, identity_required())
    }

    /// [`Self::of`] with an explicit `required`.
    pub fn of_with(request: &'a SbiRequest, required: bool) -> Self {
        Self {
            id: verified_consumer_id_with(request, required).ok().flatten(),
            request: Some(request),
            required,
        }
    }

    /// The recorded owner of a subscription.
    pub fn owner(id: Option<String>) -> Self {
        Self {
            id,
            request: None,
            required: identity_required(),
        }
    }

    /// Whether a resource bound to `owner` is this consumer's: the rule of
    /// `owner_binding`, so an ownerless one is anyone's under `dev` and nobody's
    /// under `production`.
    fn owns(&self, owner: Option<&str>) -> bool {
        match self.request {
            Some(request) => non_owner_refusal_with(owner, request, self.required).is_none(),
            None if owner.is_none() => !self.required,
            None => self.is(owner),
        }
    }

    /// Whether `owner` is known to be this consumer.
    fn is(&self, owner: Option<&str>) -> bool {
        matches!((owner, self.id.as_deref()), (Some(o), Some(id)) if same_nf_instance_id(o, id))
    }
}

/// Whether an AC profile names the EAS `eas_id`.
pub fn names_eas(profile: &AcProfile, eas_id: &str) -> bool {
    profile
        .eass
        .as_ref()
        .is_some_and(|eass| eass.iter().any(|e| e.eas_id == eas_id))
}

fn of_subscribed_ue(sub: &ACREventsSubscription, reg: &EecRegistration) -> bool {
    sub.ue_id.is_none() || sub.ue_id == reg.ue_id
}

fn at_any(at: &[EndPoint], end_pt: &EndPoint) -> bool {
    at.iter().any(|a| a.shares_address(end_pt))
}

impl EesContext {
    /// The EASes `actor` has registered: all of them, or those of `eas_id`. The
    /// EASes of one application share their `easId` (TS 23.558 §7.2.4), so the ID
    /// alone does not say which EAS is calling.
    pub fn own_eas(&self, actor: &Actor, eas_id: Option<&str>) -> Vec<(String, EndPoint)> {
        self.live_eas()
            .into_iter()
            .filter(|(_, id, _)| eas_id.is_none_or(|wanted| wanted == id))
            .filter(|(reg, _, _)| actor.owns(self.owner_of(Owned::EasRegistration, reg).as_deref()))
            .map(|(_, id, at)| (id, at))
            .collect()
    }

    pub fn own_endpoints(&self, actor: &Actor, eas_id: &str) -> Vec<EndPoint> {
        self.own_eas(actor, Some(eas_id))
            .into_iter()
            .map(|(_, at)| at)
            .collect()
    }

    /// #2634: the endpoints at which the caller of a status update has `eas_id`
    /// registered. `None` when it is registered here, but not by the caller.
    pub fn reporting_eas(&self, eas_id: &str, actor: &Actor) -> Option<Vec<EndPoint>> {
        let own = self.own_endpoints(actor, eas_id);
        let registered = || self.live_eas().iter().any(|(_, id, _)| id == eas_id);
        (!own.is_empty() || !registered()).then_some(own)
    }

    /// The registrations `actor` made for the EEC `eec_id`.
    pub fn own_eec(&self, actor: &Actor, eec_id: &str) -> Vec<EecRegistration> {
        self.live_eec()
            .into_iter()
            .filter(|r| r.eec_id == eec_id)
            .filter(|r| actor.owns(self.eec_owner(r).as_deref()))
            .collect()
    }

    fn eec_owner(&self, reg: &EecRegistration) -> Option<String> {
        self.owner_of(Owned::EecRegistration, reg.registration_id.as_deref()?)
    }

    /// Whether `actor` is the EEC `eec_id`, and the client of each of `ues`.
    pub fn is_eec_of(&self, actor: &Actor, eec_id: &str, ues: &[&str]) -> bool {
        let own = self.own_eec(actor, eec_id);
        !own.is_empty()
            && ues
                .iter()
                .all(|ue| own.iter().any(|r| r.ue_id.as_deref() == Some(ue)))
    }

    /// Whether `actor` may subscribe to the ACR events of `sub`: it is the EEC
    /// `eecId`, and `ueId`, if given, is the UE of that registration.
    pub fn may_subscribe(&self, actor: &Actor, sub: &ACREventsSubscription) -> bool {
        self.own_eec(actor, &sub.eec_id)
            .iter()
            .any(|r| of_subscribed_ue(sub, r))
    }

    /// Whether an ACR of `ue_id` is the subscriber's: `actor` still holds the EEC
    /// registration, and it is of that UE. Where either names no UE, `eec_id` is
    /// the EEC of the ACR, if that is known.
    pub fn concerns_subscriber(
        &self,
        actor: &Actor,
        sub: &ACREventsSubscription,
        eec_id: Option<&str>,
        ue_id: Option<&str>,
    ) -> bool {
        self.own_eec(actor, &sub.eec_id)
            .iter()
            .filter(|r| of_subscribed_ue(sub, r))
            .any(|r| match (r.ue_id.as_deref(), ue_id) {
                (Some(ours), Some(ue)) => ours == ue,
                _ => eec_id == Some(sub.eec_id.as_str()),
            })
    }

    /// Whether `actor` registered the EAS `eas_id`, at `s_eas` where the request
    /// says where, and it serves each of `ues` (at least one).
    pub fn is_s_eas_of(
        &self,
        actor: &Actor,
        eas_id: &str,
        s_eas: Option<&EndPoint>,
        ues: &[&str],
    ) -> bool {
        let at = self.own_endpoints(actor, eas_id);
        !at.is_empty()
            && s_eas.is_none_or(|s| at_any(&at, s))
            && !ues.is_empty()
            && ues.iter().all(|ue| self.serves(actor, eas_id, &at, ue))
    }

    /// Whether the EAS `eas_id` at `at` serves `ue`. The ACR in progress for the
    /// UE decides, where one names the S-EAS of this application; else the UE
    /// must be [tied](Self::is_client_of) to the EAS.
    fn serves(&self, actor: &Actor, eas_id: &str, at: &[EndPoint], ue: &str) -> bool {
        let recorded = self.s_ees_acrs(ue);
        let names_us = |st: &AcrState| st.s_eas_endpoint.as_ref().is_some_and(|s| at_any(at, s));
        let of_this_application =
            |st: &&AcrState| st.eas_id.as_deref() == Some(eas_id) && st.s_eas_endpoint.is_some();
        if recorded
            .iter()
            .any(|st| st.eas_id.as_deref().is_none_or(|id| id == eas_id) && names_us(st))
        {
            return true;
        }
        !recorded.iter().any(|st| of_this_application(&st))
            && self.is_client_of(actor, eas_id, at, ue)
    }

    /// Whether `ue` is tied to the EAS `eas_id` at `at`: an EEC registration of the
    /// UE, made by another consumer than `actor`, has an AC profile naming the EAS,
    /// or an EEC context of the UE has a session with it.
    pub fn is_client_of(&self, actor: &Actor, eas_id: &str, at: &[EndPoint], ue: &str) -> bool {
        let registered = self.live_eec().iter().any(|r| {
            r.ue_id.as_deref() == Some(ue)
                && r.ac_profs.iter().flatten().any(|p| names_eas(p, eas_id))
                && !actor.is(self.eec_owner(r).as_deref())
        });
        registered
            || self.eec_context_any(|c| {
                c.ue_id.as_deref() == Some(ue)
                    && c.sess_cntxs
                        .iter()
                        .flat_map(|s| &s.sess_cntxs)
                        .any(|s| s.eas_id == eas_id && at_any(at, &s.end_pt))
            })
    }

    /// Whether `actor` may declare the T-EAS of `req`: it is the S-EAS of the UE.
    /// Without `requestorId` only the ACR in progress can say which EAS that is.
    pub fn may_declare(&self, actor: &Actor, req: &AcrDecReq) -> bool {
        let mut ues = vec![req.ue_id.as_str()];
        ues.extend(req.app_grp_ue_ids.iter().flatten().map(String::as_str));
        if let Some(eas_id) = req.requestor_id.as_deref() {
            return self.is_s_eas_of(actor, eas_id, None, &ues);
        }
        ues.iter().all(|ue| {
            self.s_ees_acrs(ue).iter().any(|st| {
                let own = self.own_eas(actor, st.eas_id.as_deref());
                st.s_eas_endpoint
                    .as_ref()
                    .is_some_and(|s| own.iter().any(|(_, at)| at.shares_address(s)))
            })
        })
    }

    /// Whether `actor` may ask for an EEL-managed ACR of `ue`: it is an EAS that
    /// serves the UE. The request names no EAS.
    pub fn may_request_eel_acr(&self, actor: &Actor, ue: &str) -> bool {
        self.own_eas(actor, None)
            .iter()
            .any(|(eas_id, _)| self.is_s_eas_of(actor, eas_id, None, &[ue]))
    }

    /// Whether `actor` may send the ACR parameters of `info` as the S-EAS: it
    /// registered the EAS at `sAsEndPoint`, and that serves the UE of `eecId`.
    pub fn may_send_acr_params(&self, actor: &Actor, info: &ACRParamsInfo) -> bool {
        let ues: Vec<String> = self
            .live_eec()
            .into_iter()
            .filter(|r| r.eec_id == info.eec_id)
            .filter_map(|r| r.ue_id)
            .collect();
        let ues: Vec<&str> = ues.iter().map(String::as_str).collect();
        self.own_eas(actor, None)
            .iter()
            .any(|(eas_id, _)| self.is_s_eas_of(actor, eas_id, Some(&info.s_as_end_point), &ues))
    }

    /// The ACRs in progress this EES runs for `ue` as its S-EES.
    fn s_ees_acrs(&self, ue: &str) -> Vec<AcrState> {
        self.acr_states_where(|st| {
            st.ue_id.as_deref() == Some(ue)
                && st.transferred_cntx_ids.is_none()
                && st.status.as_ref().is_some_and(AcrStatus::in_progress)
        })
    }
}
