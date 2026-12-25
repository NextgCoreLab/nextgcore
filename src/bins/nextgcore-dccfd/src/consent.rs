//! User consent for the collection of data about a user (#2906).
//!
//! With `dccf.user_consent.required: true` a request that names users is served only when they
//! agreed to its purposes (TS 23.288 §6.2.6.3.2, TS 29.574 §4.2.2.2), as
//! [`nextgcore_sbi::user_consent`] reads it from the UDM:
//!
//! - An NWDAF that says that it has checked the consent is believed.
//! - A user in a list who did not agree is left out, and so is an event subscription whose
//!   target has no other user. If none is left, the answer is 403 `USER_CONSENT_NOT_GRANTED`.
//! - An AMF or SMF does not look at the consent, so a request at one of them is only served
//!   when its target is a SUPI or GPSI and nothing else. An NWDAF looks at it itself.
//! - A subscription ends when one of its users takes the consent back.

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding::nf_type_refusal;
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::user_consent::{Consumer, UserConsents, ANALYTICS};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::context::{dccf_context_subscriptions, dccf_context_take_where, DccfSubscription};
use crate::coordination::{CoordinationConfig, Refusal};
use crate::data_mgmt::{data_specification, DataManagementSubsc, DataSource};
use crate::{end_subscriptions, spawn_detached};

/// The path segment before the token of the callback URI, one of
/// `nextgcore_sbi::log_redact::CALLBACK_TOKEN_SEGMENTS`.
pub const CALLBACK_SEGMENT: &str = "sdm-notify";

/// How often the consents are looked at that are too old.
const REFRESH: Duration = Duration::from_secs(30);

/// Questions to the UDM at the same time, for one request.
const PARALLEL: usize = 16;

/// Set when consent is required.
static CONSENTS: RwLock<Option<Arc<UserConsents>>> = RwLock::new(None);

/// How the consent of a subscription was checked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Checked {
    /// Not at all: it was not required.
    #[default]
    No,
    /// By the consumer, an NWDAF.
    ByConsumer,
    /// By this DCCF: these users, as SUPIs, agreed to all of these purposes, as the consumer
    /// names them.
    Here {
        users: BTreeSet<String>,
        purposes: Vec<String>,
    },
}

/// `dccf.user_consent.required`: false when absent.
pub fn required(config: &serde_yaml::Value) -> Result<bool, String> {
    let section = config.get("dccf").and_then(|d| d.get("user_consent"));
    match section.and_then(|c| c.get("required")) {
        None | Some(serde_yaml::Value::Null) => Ok(false),
        Some(value) => value.as_bool().ok_or_else(|| {
            format!("dccf.user_consent.required must be true or false, got {value:?}")
        }),
    }
}

/// Require the consent from now on.
pub fn require(config: &CoordinationConfig) {
    let consumer = Consumer {
        nrf_uri: config.nrf_uri.clone(),
        nf_type: NfType::Dccf,
        nf_instance_id: config.nf_instance_id.clone(),
        callback: format!(
            "{}/ndccf-datamanagement/v1/notify/{CALLBACK_SEGMENT}",
            config.own_api_root
        ),
        oauth2: crate::oauth2_client(),
    };
    let revoked = |supi: &str, revoked: &BTreeSet<String>| {
        end_where(|users, purpose| users.contains(supi) && revoked.contains(at_the_udm(purpose)));
    };
    set(Some(Arc::new(UserConsents::new(
        consumer,
        Box::new(revoked),
    ))));
}

fn set(consents: Option<Arc<UserConsents>>) {
    *CONSENTS.write().unwrap_or_else(|e| e.into_inner()) = consents;
}

/// Test-only: no consent is required.
#[cfg(test)]
pub fn forget() {
    set(None);
}

/// Test-only: every consent is to be read again.
#[cfg(test)]
pub fn age() {
    consents().expect("required").age();
}

fn consents() -> Option<Arc<UserConsents>> {
    let consents = CONSENTS.read().unwrap_or_else(|e| e.into_inner());
    consents.clone()
}

/// Whether `token` is the one in the callback URI that the UDM was given.
pub fn holds_callback_token(token: &str) -> bool {
    consents().is_some_and(|c| c.holds_callback_token(token))
}

/// The TS 29.503 `UcPurpose` of a TS 29.574 `DataCollectionPurpose`.
fn at_the_udm(purpose: &str) -> &str {
    match purpose {
        "ANALYTICS_GENERATION" => ANALYTICS,
        other => other,
    }
}

/// Check the consent for the request `sub` that came as `req`. Users of a list who did not
/// agree are taken out of it.
pub async fn check(
    req: &SbiRequest,
    sub: &mut DataManagementSubsc,
) -> Result<Checked, Box<SbiResponse>> {
    let Some(consents) = consents() else {
        return Ok(Checked::No);
    };
    if sub.others.get("checkedConsentInd") == Some(&Value::Bool(true)) {
        let refusal = nf_type_refusal(req, NfType::Nwdaf, "a consent checked by the consumer");
        if refusal.await.is_none() {
            return Ok(Checked::ByConsumer);
        }
        log::info!(
            "[DCCF] the consumer is not a verified NWDAF, its check of the consent does not count"
        );
    }
    if let Ok((source @ (DataSource::Amf | DataSource::Smf), spec)) = data_specification(sub) {
        if !is_for_named_users(source, &spec) {
            return Err(Box::new(
                Refusal::Unsupported(
                    "consent is required, and it can only be checked for a SUPI or GPSI".into(),
                )
                .response(),
            ));
        }
    }
    let mut named = Vec::new();
    users_in(&sub.spec, &mut named);
    if named.is_empty() {
        return Ok(Checked::Here {
            users: BTreeSet::new(),
            purposes: Vec::new(),
        });
    }
    let purposes = purposes_of(sub)?;
    let agreed = agreed(&consents, &named, &purposes).await;
    let refused: Vec<&str> = named
        .iter()
        .zip(&agreed)
        .filter(|(_, supi)| supi.is_none())
        .map(|(user, _)| user.as_str())
        .collect();
    let users: BTreeSet<String> = agreed.iter().flatten().cloned().collect();
    if users.is_empty() || !leave_out(&mut sub.spec, &refused) {
        return Err(Box::new(not_granted()));
    }
    Ok(Checked::Here { users, purposes })
}

pub fn not_granted() -> SbiResponse {
    nextgcore_sbi::server::send_error(
        403,
        "Forbidden",
        "The user consent for this data collection is not granted",
        Some("USER_CONSENT_NOT_GRANTED"),
    )
}

/// Whether the consents of a stored subscription are still there, as far as is known. One
/// that was taken back before the subscription was stored did not end it.
pub fn still_there(checked: &Checked) -> bool {
    let (Checked::Here { users, purposes }, Some(consents)) = (checked, consents()) else {
        return true;
    };
    users.iter().all(|supi| {
        let mut known = purposes
            .iter()
            .map(|purpose| consents.known(supi, at_the_udm(purpose)));
        known.all(|known| known != Some(false))
    })
}

/// `dataCollectPurposes`, which the DCCF needs to check the consent.
fn purposes_of(sub: &DataManagementSubsc) -> Result<Vec<String>, Box<SbiResponse>> {
    let refused = |detail: &str, cause: &str| Box::new(crate::bad_request(detail, cause));
    let Some(given) = sub.others.get("dataCollectPurposes") else {
        return Err(refused(
            "dataCollectPurposes is needed to check the user consent",
            "MANDATORY_IE_MISSING",
        ));
    };
    let texts = given.as_array().into_iter().flatten();
    let purposes: Vec<String> = texts.filter_map(|p| Some(p.as_str()?.into())).collect();
    if purposes.is_empty() || given.as_array().is_some_and(|a| a.len() != purposes.len()) {
        return Err(refused(
            "dataCollectPurposes is incorrect",
            "OPTIONAL_IE_INCORRECT",
        ));
    }
    Ok(purposes)
}

/// For each of the users `named`, the SUPI if the user agreed to all `purposes`.
async fn agreed(
    consents: &Arc<UserConsents>,
    named: &[String],
    purposes: &[String],
) -> Vec<Option<String>> {
    let limit = Arc::new(tokio::sync::Semaphore::new(PARALLEL));
    let purposes: Arc<Vec<String>> = Arc::new(purposes.to_vec());
    let tasks: Vec<_> = named
        .iter()
        .map(|user| {
            let (consents, limit) = (consents.clone(), limit.clone());
            let (user, purposes) = (user.clone(), purposes.clone());
            spawn_detached(async move {
                let _permit = limit.acquire().await;
                let supi = if is_gpsi(&user) {
                    match consents.supi_of(&user).await {
                        Ok(supi) => supi?,
                        Err(why) => {
                            log::warn!("[DCCF] user consent: a GPSI has no SUPI: {why}");
                            return None;
                        }
                    }
                } else {
                    user
                };
                for purpose in purposes.iter() {
                    if !consents.granted(&supi, at_the_udm(purpose)).await {
                        return None;
                    }
                }
                Some(supi)
            })
        })
        .collect();
    let mut agreed = Vec::new();
    for task in tasks {
        agreed.push(task.await.ok().flatten());
    }
    agreed
}

/// TS 29.571 `Gpsi`: an MSISDN or an external identifier.
fn is_gpsi(user: &str) -> bool {
    user.starts_with("msisdn-") || user.starts_with("extid-")
}

/// The SUPIs and GPSIs in a data specification. Each source has them at a place of its own.
fn users_in(spec: &Value, users: &mut Vec<String>) {
    match spec {
        Value::Object(map) => {
            for (name, value) in map {
                match (name.as_str(), value) {
                    ("supi" | "gpsi", Value::String(user)) => users.push(user.clone()),
                    ("supis" | "gpsis", Value::Array(list)) => {
                        let list = list.iter().filter_map(Value::as_str);
                        users.extend(list.map(str::to_string));
                    }
                    _ => users_in(value, users),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| users_in(item, users)),
        _ => {}
    }
}

/// Whether the subscription `spec` at an AMF or SMF is for the users that it names with `supi`
/// and `gpsi`, and for nobody else. A member that is not known here may select UEs, so it is
/// not accepted either.
fn is_for_named_users(source: DataSource, spec: &Value) -> bool {
    let Some(members) = spec.as_object() else {
        return false;
    };
    let is_set = |value: &Value| !matches!(value, Value::Null | Value::Bool(false));
    let mut members = members.iter().filter(|(_, value)| is_set(value));
    let named = ["supi", "gpsi"].iter().any(|n| spec[*n].is_string());
    named
        && members.all(|(name, value)| match name.as_str() {
            "supi" | "gpsi" => value.is_string(),
            name => without_target(source).contains(&name) && !selects_ues(value),
        })
}

/// The attributes of TS 29.518 `AmfEventSubscription` and TS 29.508 `NsmfEventExposure` that
/// say nothing about the UEs. Those that the DCCF does not pass on are not here.
fn without_target(source: DataSource) -> &'static [&'static str] {
    match source {
        DataSource::Amf => &["eventList", "options", "sourceNfType", "termNotifyInd"],
        DataSource::Smf => &[
            "pduSeId",
            "dnn",
            "snssai",
            "dnai",
            "ssId",
            "bssId",
            "upfId",
            "eventSubs",
            "ImmeRep",
            "notifMethod",
            "maxReportNbr",
            "expiry",
            "repPeriod",
            "guami",
            "serviveName",
            "supportedFeatures",
            "sampRatio",
            "partitionCriteria",
            "grpRepTime",
            "notifFlag",
            "notifFlagInstruct",
            "mutingSetting",
            "defQosSupp",
        ],
        DataSource::Nwdaf => &[],
    }
}

/// Whether a member at any depth of `value` has the name of one that selects UEs.
fn selects_ues(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(name, value)| {
            let name = name.to_lowercase();
            let of_ues = ["supi", "gpsi", "anyue", "group"];
            name == "pei" || of_ues.iter().any(|n| name.contains(n)) || selects_ues(value)
        }),
        Value::Array(items) => items.iter().any(selects_ues),
        _ => false,
    }
}

/// Take the users `refused` out of `spec`: out of the lists, and an event subscription whose
/// target has no other user as a whole. `false` when nothing is left to ask for: a target is
/// never sent without its users, which could mean any UE.
fn leave_out(spec: &mut Value, refused: &[&str]) -> bool {
    if let Some(Value::Array(events)) = spec.get_mut("eventSubscriptions") {
        events.retain_mut(|event| leave_out_of_target(event, refused));
        if events.is_empty() {
            return false;
        }
    }
    leave_out_of_target(spec, refused)
}

/// `false` when `spec` has a target of which no user is left.
fn leave_out_of_target(spec: &mut Value, refused: &[&str]) -> bool {
    let is_refused = |user: &Value| user.as_str().is_some_and(|u| refused.contains(&u));
    match spec {
        Value::Object(map) => {
            if ["supi", "gpsi"]
                .iter()
                .any(|n| map.get(*n).is_some_and(is_refused))
            {
                return false;
            }
            let (mut lists, mut left) = (0, 0);
            for name in ["supis", "gpsis"] {
                let Some(Value::Array(list)) = map.get_mut(name) else {
                    continue;
                };
                list.retain(|user| !is_refused(user));
                lists += 1;
                left += list.len();
                if list.is_empty() {
                    map.remove(name);
                }
            }
            (lists == 0 || left > 0)
                && map
                    .values_mut()
                    .all(|value| leave_out_of_target(value, refused))
        }
        Value::Array(items) => items
            .iter_mut()
            .all(|item| leave_out_of_target(item, refused)),
        _ => true,
    }
}

/// `POST …/notify/sdm-notify/{token}`: Nudm_SDM_Notification of a changed consent. The answer
/// does not wait for the UDM.
pub fn handle_change(token: &str, req: &SbiRequest) -> SbiResponse {
    let Some(consents) = consents().filter(|c| c.holds_callback_token(token)) else {
        return nextgcore_sbi::server::send_not_found("no such subscription callback", None);
    };
    let body = req.http.content.as_deref().unwrap_or_default();
    match serde_json::from_str::<Value>(body) {
        Ok(notification) if notification["notifyItems"].is_array() => {
            spawn_detached(async move { consents.changed(&notification).await });
            SbiResponse::no_content()
        }
        _ => crate::bad_request(
            "a ModificationNotification with notifyItems is required",
            "MANDATORY_IE_MISSING",
        ),
    }
}

/// End the subscriptions this DCCF checked for which `gone(users, purpose)` holds for a
/// purpose.
fn end_where(gone: impl Fn(&BTreeSet<String>, &str) -> bool) {
    let revoked = |sub: &DccfSubscription| match &sub.consent {
        Checked::Here { users, purposes } => {
            let gone = purposes.iter().filter(|purpose| gone(users, purpose));
            gone.cloned().collect()
        }
        _ => Vec::new(),
    };
    let ended = dccf_context_take_where(|sub| !revoked(sub).is_empty());
    if ended.is_empty() {
        return;
    }
    log::info!(
        "[DCCF] a user consent was taken back: {} subscription(s) end",
        ended.len()
    );
    end_subscriptions(ended, revoked);
}

pub async fn refresh_forever() {
    loop {
        refresh().await;
        tokio::time::sleep(REFRESH).await;
    }
}

/// Look at the consents again that are too old, and at those of the subscriptions from before
/// a restart. A round ends when the UDM does not answer; no subscription ends for that.
pub async fn refresh() {
    let Some(consents) = consents() else {
        return;
    };
    // From a state file of a time when no consent was required.
    let unchecked = dccf_context_take_where(|sub| sub.consent == Checked::No);
    if !unchecked.is_empty() {
        log::info!(
            "[DCCF] {} subscription(s) without a consent check end",
            unchecked.len()
        );
        end_subscriptions(unchecked, |_| Vec::new());
    }
    let mut asked = BTreeSet::new();
    for sub in dccf_context_subscriptions() {
        if let Checked::Here { users, purposes } = sub.consent {
            for supi in users {
                asked.extend(purposes.iter().map(|p| (supi.clone(), p.clone())));
            }
        }
    }
    let in_use: BTreeSet<&str> = asked.iter().map(|(supi, _)| supi.as_str()).collect();
    consents.refresh(|supi| in_use.contains(supi)).await;
    for (supi, purpose) in &asked {
        match consents.answer(supi, at_the_udm(purpose)).await {
            Some(true) => {}
            Some(false) => end_where(|users, p| users.contains(supi) && p == purpose),
            None => return,
        }
    }
}
