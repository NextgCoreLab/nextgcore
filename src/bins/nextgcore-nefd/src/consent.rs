//! #3600: the consent of a user to the retrieval of the location of the UE by an AF.
//!
//! With `nef.user_consent.required: true` the NEF is the consent enforcement entity of
//! TS 29.522 §4.4.2 and TS 33.501 Annex V for T8 `LOCATION_REPORTING`:
//!
//! - A create needs an AF with the feature UserConsentRevocation and a `revocationNotifUri`,
//!   and a user who agreed to [`PURPOSE`], as [`nextgcore_sbi::user_consent`] reads it from
//!   the UDM.
//! - A report goes to the AF only while the consent is known to be there.
//! - When a user takes the consent back, the subscription at the producer ends, the AF gets a
//!   `ConsentRevocNotif`, and the UE is taken out of the T8 subscription. That stays without
//!   a UE until the AF deletes it or it expires.

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_bad_request, send_not_found, OAuth2CallbackExemption};
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::user_consent::{Consumer, UserConsents};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::context::{nef_self, AfTarget, NefMonitoringSubscription};
use crate::{
    af_delivery, remove_and_tell_af, remove_lapsed_leg, southbound_reconcile,
    southbound_unsubscribe, spawn_detached, t8_features, NorthboundApi,
};

/// The TS 29.503 `UcPurpose`.
pub(crate) const PURPOSE: &str = "EDGEAPP_UE_LOCATION";

/// The path segment before the token of the callback URI, one of
/// `nextgcore_sbi::log_redact::CALLBACK_TOKEN_SEGMENTS`.
pub(crate) const CALLBACK_SEGMENT: &str = "sdm-notify";

const LOCATION_REPORTING: &str = "LOCATION_REPORTING";

/// How often the consents are looked at that are too old.
const REFRESH: Duration = Duration::from_secs(30);

/// Set when consent is required.
static CONSENTS: RwLock<Option<Arc<UserConsents>>> = RwLock::new(None);

/// What a subscription has to do with the consent of its user.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Consent {
    /// Nothing: it was not required.
    #[default]
    NotChecked,
    /// The user `supi` agreed, and the AF is told at `notify` when that ends.
    Given { supi: String, notify: String },
    /// The user took it back. Nothing is reported any more.
    Revoked,
}

/// `nef.user_consent.required`: false when absent.
pub(crate) fn required(config: &serde_yaml::Value) -> Result<bool, String> {
    let section = match config.get("nef").and_then(|nef| nef.get("user_consent")) {
        None | Some(serde_yaml::Value::Null) => return Ok(false),
        Some(serde_yaml::Value::Mapping(section)) => section,
        Some(_) => return Err("nef.user_consent must be a map".to_string()),
    };
    match section.get("required") {
        None | Some(serde_yaml::Value::Null) => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| "nef.user_consent.required must be true or false".to_string()),
    }
}

/// What the operator is told at start-up when an option names the UDM: the consent is not read
/// there.
pub(crate) fn unused_option(udm_sdm_uri: Option<&str>, udm_uri: Option<&str>) -> Option<String> {
    let option = match (udm_sdm_uri, udm_uri) {
        (Some(_), _) => "--udm-sdm-uri",
        (None, Some(_)) => "--udm-uri",
        (None, None) => return None,
    };
    Some(format!(
        "nef.user_consent.required: the consent is read from a UDM that the NRF lists or the SCP \
         finds, not from the address of {option}. Without such a UDM each location request of an \
         AF gets 403"
    ))
}

/// Require the consent from now on.
pub(crate) fn require(nrf_uri: &str, notify_base: &str, nf_instance_id: &str) {
    let consumer = Consumer {
        nrf_uri: nrf_uri.to_string(),
        nf_type: NfType::Nef,
        nf_instance_id: nf_instance_id.to_string(),
        callback: format!("{notify_base}/nnef-eventexposure/v1/notify/{CALLBACK_SEGMENT}"),
        oauth2: crate::oauth2_client(),
    };
    let revoked = |supi: &str, purposes: &BTreeSet<String>| {
        if purposes.contains(PURPOSE) {
            revoke(supi);
        }
    };
    set(Some(Arc::new(UserConsents::new(
        consumer,
        Box::new(revoked),
    ))));
}

fn set(consents: Option<Arc<UserConsents>>) {
    *CONSENTS.write().unwrap_or_else(|e| e.into_inner()) = consents;
}

fn consents() -> Option<Arc<UserConsents>> {
    let consents = CONSENTS.read().unwrap_or_else(|e| e.into_inner());
    consents.clone()
}

pub(crate) fn is_required() -> bool {
    consents().is_some()
}

/// What a create for `LOCATION_REPORTING` asks about the consent.
pub(crate) struct Question {
    consents: Arc<UserConsents>,
    notify: String,
}

/// What the AF has to do with the consent before its request is served: `None` when no
/// consent is needed for it. `offered` is the body as the AF sent it, and `target` how it
/// names the UE.
pub(crate) fn question(
    api: NorthboundApi,
    monitoring_type: &str,
    offered: &Value,
    target: Option<&AfTarget>,
) -> Result<Option<Question>, Box<SbiResponse>> {
    let Some(consents) = consents()
        .filter(|_| api == NorthboundApi::T8MonitoringEvent)
        .filter(|_| monitoring_type == LOCATION_REPORTING)
    else {
        return Ok(None);
    };
    let common = t8_features::common(offered, t8_features::USER_CONSENT_REVOCATION);
    if !matches!(common, Ok(Some(features)) if features != 0) {
        return Err(Box::new(nextgcore_sbi::server::send_forbidden(
            "User consent is required, and supportedFeatures has not UserConsentRevocation",
            Some("CONSENT_REVOCATION_NOT_SUPPORTED"),
        )));
    }
    let refused = |detail: &str, cause: &str| Err(Box::new(send_bad_request(detail, Some(cause))));
    let notify = match offered.get("revocationNotifUri").and_then(Value::as_str) {
        Some(uri) if !uri.is_empty() => uri.to_string(),
        _ => {
            return refused(
                "revocationNotifUri is needed, as user consent is required",
                "MANDATORY_IE_MISSING",
            )
        }
    };
    let af_notify = nef_self().read().map(|c| c.af_notify()).unwrap_or_default();
    if crate::parse_http_uri(&notify).is_none() || !af_notify.admits(&notify) {
        return refused(
            "revocationNotifUri is not a URI at which this NEF calls an AF",
            "MANDATORY_IE_INCORRECT",
        );
    }
    if target.is_none() {
        // A `ConsentRevoked` names the user by one of them.
        return refused(
            "msisdn or externalId is needed, as user consent is required",
            "MANDATORY_IE_MISSING",
        );
    }
    Ok(Some(Question { consents, notify }))
}

impl Question {
    /// Ask the UDM about the user `supi`.
    pub(crate) async fn ask(self, supi: &str) -> Result<Consent, Box<SbiResponse>> {
        if !self.consents.granted(supi, PURPOSE).await {
            return Err(Box::new(not_granted()));
        }
        Ok(Consent::Given {
            supi: supi.to_string(),
            notify: self.notify,
        })
    }
}

pub(crate) fn not_granted() -> SbiResponse {
    nextgcore_sbi::server::send_forbidden(
        "The user has not agreed to this",
        Some("USER_CONSENT_NOT_GRANTED"),
    )
}

/// Whether `consent` is known to be gone. One that was taken back before the subscription was
/// stored has not reached it.
pub(crate) fn is_gone(consent: &Consent) -> bool {
    match (consent, consents()) {
        (Consent::Given { supi, .. }, Some(consents)) => {
            consents.known(supi, PURPOSE) == Some(false)
        }
        _ => false,
    }
}

/// Whether a report of `sub` may go to the AF now. The UDM is asked when the answer is too
/// old, and after a restart; without an answer nothing goes out.
pub(crate) async fn admits_report(sub: &NefMonitoringSubscription) -> bool {
    let supi = match &sub.consent {
        Consent::NotChecked => return true,
        Consent::Revoked => return false,
        Consent::Given { supi, .. } => supi,
    };
    let Some(consents) = consents() else {
        return true;
    };
    match consents.answer(supi, PURPOSE).await {
        Some(true) => true,
        Some(false) => {
            revoke(supi);
            false
        }
        None => {
            log::warn!(
                "monitoring subscription {}: a report is dropped, the user consent cannot be read",
                sub.id
            );
            false
        }
    }
}

/// The user `supi` has taken the consent back: end the reports, and tell the AFs.
fn revoke(supi: &str) {
    let of_the_user = |sub: &NefMonitoringSubscription| matches!(&sub.consent, Consent::Given { supi: of, .. } if of == supi);
    let subs = match nef_self().read() {
        Ok(c) => c.subscriptions_where(of_the_user),
        Err(_) => return,
    };
    for sub in subs {
        // #2086: owed before the change is persisted, in the same snapshot.
        if let Some(leg) = &sub.southbound {
            southbound_reconcile::owe(leg.clone());
        }
        let before = nef_self()
            .read()
            .ok()
            .and_then(|c| c.subscription_revoke_consent(&sub.id));
        let Some(before) = before else {
            continue;
        };
        log::info!(
            "monitoring subscription {}: the user consent was taken back, no more reports",
            before.id
        );
        if let Some(leg) = before.southbound {
            drop(spawn_detached(southbound_unsubscribe(leg)));
        }
        // What waits for the AF is data of the user as well.
        af_delivery::forget(&before.id);
        if before.establishing {
            // The AF gets it as the answer to its create.
            continue;
        }
        if let (Consent::Given { notify, .. }, Some(target)) = (before.consent, before.af_target) {
            let mut user = json!({ "ucPurpose": PURPOSE });
            user[target.member()] = json!(target.value());
            let notification = json!({"subscriptionId": before.id, "consentsRevoked": [user]});
            // In a queue of its own, as nothing more goes through the other one.
            let queue = format!("{} (consent)", before.id);
            af_delivery::send(
                &queue,
                NorthboundApi::T8MonitoringEvent,
                notify,
                notification,
            );
        }
    }
}

/// At start-up, with consent required: end the location subscriptions of a state file from
/// before that. How many they are.
pub(crate) fn end_unchecked() -> usize {
    let unchecked = |sub: &NefMonitoringSubscription| {
        sub.northbound_api == NorthboundApi::T8MonitoringEvent
            && sub.monitoring_type == LOCATION_REPORTING
            && sub.consent == Consent::NotChecked
    };
    let subs = match nef_self().read() {
        Ok(c) => c.subscriptions_where(unchecked),
        Err(_) => return 0,
    };
    for sub in &subs {
        match &sub.southbound {
            Some(leg) => remove_lapsed_leg(&sub.id, leg),
            None => remove_and_tell_af(&sub.id),
        }
    }
    subs.len()
}

pub(crate) async fn refresh_forever() {
    loop {
        refresh().await;
        tokio::time::sleep(REFRESH).await;
    }
}

/// Look at the consents again that are too old, and at those of the subscriptions from before
/// a restart. A round ends when the UDM does not answer; no subscription ends for that.
pub(crate) async fn refresh() {
    let Some(consents) = consents() else {
        return;
    };
    let given = |sub: &NefMonitoringSubscription| matches!(sub.consent, Consent::Given { .. });
    let subs = match nef_self().read() {
        Ok(c) => c.subscriptions_where(given),
        Err(_) => return,
    };
    let users: BTreeSet<String> = subs
        .into_iter()
        .filter_map(|sub| match sub.consent {
            Consent::Given { supi, .. } => Some(supi),
            _ => None,
        })
        .collect();
    consents.refresh(|supi| users.contains(supi)).await;
    for supi in &users {
        match consents.answer(supi, PURPOSE).await {
            Some(true) => {}
            Some(false) => revoke(supi),
            None => return,
        }
    }
}

/// `POST …/notify/sdm-notify/{token}`: Nudm_SDM_Notification of a changed consent. The answer
/// does not wait for the UDM.
pub(crate) fn handle_change(token: &str, request: &SbiRequest) -> SbiResponse {
    let Some(consents) = consents().filter(|c| c.holds_callback_token(token)) else {
        return send_not_found("no such subscription callback", None);
    };
    let body = request.http.content.as_deref().unwrap_or_default();
    match serde_json::from_str::<Value>(body) {
        Ok(notification) if notification["notifyItems"].is_array() => {
            drop(spawn_detached(async move {
                consents.changed(&notification).await
            }));
            SbiResponse::no_content()
        }
        _ => send_bad_request(
            "a ModificationNotification with notifyItems is required",
            Some("MANDATORY_IE_MISSING"),
        ),
    }
}

/// The UDM's notification carries no access token (TS 33.501 §13.4.1). What the UDM is asked
/// again for after it is the UDM's own answer.
pub(crate) fn oauth2_callback_exemption() -> OAuth2CallbackExemption {
    OAuth2CallbackExemption::new(
        "POST",
        format!("/nnef-eventexposure/v1/notify/{CALLBACK_SEGMENT}/{{token}}"),
        |cb| consents().is_some_and(|c| c.holds_callback_token(cb.token)),
    )
}

#[cfg(test)]
#[path = "consent_tests.rs"]
mod tests;
