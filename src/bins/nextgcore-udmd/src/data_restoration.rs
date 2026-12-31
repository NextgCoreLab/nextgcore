//! The UDR says that it may have lost data (TS 29.504 §5.2.2.9, TS 23.527 §6.7.2, #2979).
//!
//! The UDM asks for this with a default notification subscription in its NRF profile. On the
//! notification it audits its subscriptions at the UDR at once, which makes the lost ones
//! again, and tells its own consumers that ask for it (TS 29.503 §5.3.2.12): the NEF after
//! the others ([`event_exposure`]).
//!
//! The SMSF is told as well. Its registration is taken with `udrRestartInd` as that of an AMF
//! or SMF is.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::Duration;

use nextgcore_sbi::callback::Callback;
use nextgcore_sbi::callback_auth::CallbackToken;
use nextgcore_sbi::data_restoration::{default_subscription, Tell};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_bad_request, send_error, send_not_found};
use nextgcore_sbi::types::NfType;
use serde_json::{Map, Value};

use crate::sdm_udr::Refreshed;

pub(crate) mod event_exposure;

/// `POST /nudm-callback/v1/udr-data-restoration/{token}`.
pub const SEGMENT: &str = "udr-data-restoration";

/// TS 23.527 §6.7.1: the consumers of the UDM that restore their data, but the NEF.
const CONSUMERS: &[NfType] = &[NfType::Amf, NfType::Smf, NfType::Smsf, NfType::Ausf];

/// The consumers that restore subscriptions to events.
const EVENT_EXPOSURE: &[NfType] = &[NfType::Nef];

/// The attributes that TS 29.503 §6.2.6.2.25 has too, with the same meaning.
const FORWARDED: [&str; 8] = [
    "supiRanges",
    "gpsiRanges",
    "resetIds",
    "sNssaiList",
    "dnnList",
    "lastReplicationTime",
    "recoveryTime",
    "anyUeInd",
];

/// The most notifications that wait: one for each UDR that lost data at the same time.
const MAX_WAITING: usize = 16;

/// How often a consumer that does not answer is told, and a subscription at the UDR without an
/// answer checked, and the time between.
const TRIES: usize = 3;
const AGAIN_AFTER: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 5000 });

/// The token of the callback URI, for the life of the process: the profile is registered
/// anew at each start.
static TOKEN: LazyLock<CallbackToken> = LazyLock::new(CallbackToken::mint);

/// The notifications that are worked off, the first one now. Empty when no task runs.
static WAITING: Mutex<VecDeque<Value>> = Mutex::new(VecDeque::new());

/// Tests: until every notification is worked off.
#[cfg(test)]
pub(crate) async fn settled() {
    while !waiting().is_empty() || event_exposure::is_held() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn waiting() -> MutexGuard<'static, VecDeque<Value>> {
    WAITING.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn token_matches(token: &str) -> bool {
    TOKEN.matches(token)
}

/// `profile` with the default subscription. Unchanged when this UDM has no address that a
/// UDR can reach.
pub(crate) fn subscribed(mut profile: Value) -> Value {
    if let Some(base) = crate::ee_amf::notify_base() {
        let uri = format!("{base}/nudm-callback/v1/{SEGMENT}/{}", TOKEN.as_str());
        profile["defaultNotificationSubscriptions"] = vec![default_subscription(&uri)].into();
    }
    profile
}

/// The notification. Answered 204 at once; the restoration follows.
pub(crate) fn handle(token: &str, request: &SbiRequest) -> SbiResponse {
    if !token_matches(token) {
        return send_not_found("No such callback", None);
    }
    let body = request.http.content.as_deref().unwrap_or_default();
    let Ok(Value::Object(lost)) = serde_json::from_str(body) else {
        return send_bad_request(
            "The DataRestorationNotification is not a JSON object",
            Some("INVALID_MSG_FORMAT"),
        );
    };
    let mut queue = waiting();
    let lost = Value::Object(lost);
    // The first one is worked on already: the same loss again may be a new one.
    if !queue.iter().skip(1).any(|other| *other == lost) {
        if queue.len() >= MAX_WAITING {
            let why = "Too many data restorations are waiting";
            return send_error(503, "Service Unavailable", why, None);
        }
        queue.push_back(lost);
        if queue.len() == 1 {
            tokio::spawn(work_off());
        }
    }
    SbiResponse::with_status(204)
}

/// Restore after each notification that waits, one after the other.
async fn work_off() {
    loop {
        let Some(lost) = waiting().front().cloned() else {
            return;
        };
        restore(&lost).await;
        let mut queue = waiting();
        queue.pop_front();
        if queue.is_empty() {
            return;
        }
    }
}

async fn restore(lost: &Value) {
    // Subscribers moved to another UDR, and no data was lost (TS 29.504 §6.1.5a.2.2).
    if lost["noResynchronizationRequired"] == true {
        return;
    }
    log::warn!("A UDR may have lost data: the subscriptions at the UDR are checked now");
    // The consumers do not wait for the checks, which take long when a UDR is gone.
    tokio::join!(check_subscriptions(), tell_consumers(lost));
}

/// Tell the consumers of the UDM of the data loss `lost`.
async fn tell_consumers(lost: &Value) {
    let Some(nrf_uri) = nextgcore_sbi::context::global_context().get_nrf_uri().await else {
        return;
    };
    let member = |name: &str, of_the_udr: &str| {
        let value = lost.get(of_the_udr)?.clone();
        Some((name.to_string(), value))
    };
    let members = FORWARDED
        .iter()
        .filter_map(|name| member(name, name))
        .chain(member("dataToResync", "udmDataToResync"));
    let body = Value::Object(members.collect::<Map<_, _>>());
    match event_exposure::hold(&body) {
        Some(hold) => {
            let later = event_exposure::tell_later(hold, nrf_uri.clone(), body.clone());
            tokio::spawn(later);
            tell(&nrf_uri, CONSUMERS, body, TRIES).await;
        }
        None => {
            tell(&nrf_uri, CONSUMERS, body.clone(), TRIES).await;
            tell(&nrf_uri, EVENT_EXPOSURE, body, TRIES).await;
        }
    }
}

/// Refresh the subscriptions at the UDR. Those without an answer are tried again soon (#3984):
/// the first call can go to the address that the UDR had before, and all can fail so.
async fn check_subscriptions() {
    let mut legs = crate::sdm_udr::refresh_legs().await;
    let answered = legs.iter().filter(|(_, of)| *of != Refreshed::Failed);
    log::info!(
        "{} of {} subscriptions at the UDR checked",
        answered.count(),
        legs.len()
    );
    for attempt in 1..=TRIES {
        let failed: BTreeSet<String> = legs
            .into_iter()
            .filter(|(_, outcome)| *outcome == Refreshed::Failed)
            .map(|(supi, _)| supi)
            .collect();
        if failed.is_empty() {
            return;
        }
        if attempt == TRIES {
            let n = failed.len();
            log::warn!("{n} subscriptions at the UDR not checked: tried again at the next refresh");
            return;
        }
        // The first time at once: the connection to the old address is closed now.
        if attempt > 1 {
            tokio::time::sleep(AGAIN_AFTER).await;
        }
        legs = crate::sdm_udr::refresh_each(|supi| failed.contains(supi)).await;
    }
}

/// Send `body` to each of the `consumers` that asks for it, again to those that do not answer.
async fn tell(nrf_uri: &str, consumers: &'static [NfType], body: Value, tries: usize) {
    let callback = Callback::NUDM_DATA_RESTORATION;
    let mut tell = Tell::new(NfType::Udm, consumers, callback, body);
    for attempt in 1..=tries {
        match tell.round(nrf_uri).await {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) => log::warn!("The consumers of the UDM are not told of the data loss: {e}"),
        }
        if attempt < tries {
            tokio::time::sleep(AGAIN_AFTER).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// #3999: the NRF shows the profiles that the NFs register to a UDR and a UDM that look for
    /// whom to tell of a data loss. SMF and AUSF have the UDM in their lists too, which tests
    /// of their own see to.
    #[test]
    fn the_nrf_names_the_consumers_to_the_sender_of_a_data_loss_3999() {
        use nextgcore_nrfd::{nf_manager, DiscoveryQuery, NfProfile};
        let http = nextgcore_sbi::types::UriScheme::Http;
        let nef = nextgcore_sbi::nf_profiles::nef(
            "39990000-0000-4000-8000-0000000000e1",
            "10.0.0.9",
            7777,
            http,
        );
        let config = crate::context::NfProfileConfig::default();
        let udm_id = "39990000-0000-4000-8000-0000000000d1";
        let udm = crate::sbi_path::build_udm_nf_profile(udm_id, "10.0.0.8", 7777, http, &config);
        let amf_id = "39990000-0000-4000-8000-0000000000a1";
        let amf = nextgcore_amfd::sbi_path::amf_nf_profile_json(amf_id, "10.0.0.7", 7777);
        for (profile, senders) in [(nef, &["UDR", "UDM"][..]), (udm, &["UDR"]), (amf, &["UDM"])] {
            let mut profile = nextgcore_sbi::nf_profiles::visible_to_nwdaf(profile);
            let subscription = json!([default_subscription("http://10.0.0.9:7777/cb")]);
            profile["defaultNotificationSubscriptions"] = subscription.clone();
            let id = profile["nfInstanceId"].clone();
            let nf_type = profile["nfType"].as_str().expect("nfType").to_string();
            let stored = NfProfile::from_json(&profile).expect("a valid profile");
            nf_manager().register(stored).expect("registered");
            for sender in senders {
                let found = nextgcore_nrfd::discover_profiles(&DiscoveryQuery {
                    target_nf_type: nf_type.clone(),
                    requester_nf_type: sender.to_string(),
                    ..Default::default()
                });
                let found = found.iter().find(|p| p["nfInstanceId"] == id);
                let found = found.unwrap_or_else(|| panic!("the {nf_type} for a {sender}"));
                assert_eq!(found["defaultNotificationSubscriptions"], subscription);
                if *sender == "UDR" {
                    let services = found["nfServices"].as_array();
                    assert!(services.is_none_or(Vec::is_empty), "no service: {found}");
                }
            }
        }
    }

    /// The same notification waits once behind the one that is worked on, and no more than
    /// [`MAX_WAITING`] wait at all.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the queue
    async fn a_flood_of_notifications_is_bounded_2979() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let status = |n: usize| {
            // No data was lost: there is nothing to restore.
            let body = json!({"noResynchronizationRequired": true, "udrGroupId": n.to_string()});
            let request = SbiRequest::post("/").with_json_body(&body).expect("json");
            handle(TOKEN.as_str(), &request).status
        };
        assert_eq!([status(0), status(0), status(0)], [204; 3]);
        assert_eq!(waiting().len(), 2);
        for n in 1..=MAX_WAITING - 2 {
            assert_eq!(status(n), 204);
        }
        assert_eq!((status(1), status(MAX_WAITING)), (204, 503));
        assert_eq!(waiting().len(), MAX_WAITING);
        settled().await;
        assert_eq!(status(MAX_WAITING), 204, "taken in again");
        settled().await;
    }
}
