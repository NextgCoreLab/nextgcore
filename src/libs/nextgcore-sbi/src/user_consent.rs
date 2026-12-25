//! The consent of a user to the use of their data, from the UDM (#2893, #2906).
//!
//! TS 23.288 §6.2.2.2 and §6.2.6.3.2: before an NWDAF or a DCCF collects data about a user, it
//! reads the "User consent" subscription data (TS 29.503 `UcSubscriptionData`), and when the
//! consent is given it subscribes to changes of it. [`UserConsents`] does both, and keeps the
//! answers:
//!
//! - An answer with a subscription is good for an hour at most, or as long as the subscription.
//!   Without one it is read again after a minute.
//! - What cannot be read is not granted. It is asked again after ten seconds.
//! - When a consent that was given is no longer there, the function given to
//!   [`UserConsents::new`] is called, whether a notification or a later answer tells it.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::callback_auth::CallbackToken;
use crate::client::SbiClient;
use crate::nf_addressing::{service_host, service_port};
use crate::oauth::OAuth2Client;
use crate::service_list::services_of;
use crate::types::NfType;
use crate::uri_encode::encode_query_value;

/// How long an answer is good while a subscription reports changes.
const WITH_SUBSCRIPTION: Duration = Duration::from_secs(3600);
/// And without one.
const WITHOUT_SUBSCRIPTION: Duration = Duration::from_secs(60);
/// How long the UDM is not asked about a user after it could not be.
const AFTER_FAILURE: Duration = Duration::from_secs(10);
/// How long before a subscription ends its answer is no longer used.
const BEFORE_EXPIRY: Duration = Duration::from_secs(60);
/// How many users are remembered.
const MAX_USERS: usize = 100_000;
/// The UDM's answer to one request.
const TIMEOUT: Duration = Duration::from_secs(3);
/// Requests for one user are made one after the other. Users share this many locks.
const LOCKS: usize = 64;

/// The purpose "analytics" (TS 29.503 `UcPurpose`).
pub const ANALYTICS: &str = "ANALYTICS";

/// Who asks, and where changes are sent.
pub struct Consumer {
    pub nrf_uri: String,
    pub nf_type: NfType,
    pub nf_instance_id: String,
    /// The callback URI without the token, which follows after a `/`. Its last segment is one of
    /// [`crate::log_redact::CALLBACK_TOKEN_SEGMENTS`].
    pub callback: String,
    pub oauth2: Option<Arc<OAuth2Client>>,
}

/// Called with a SUPI and the purposes for which the user has taken the consent back.
pub type Revoked = Box<dyn Fn(&str, &BTreeSet<String>) + Send + Sync>;

/// What is known about one user.
struct Known {
    /// The purposes the user agreed to, in the last answer of the UDM.
    given: BTreeSet<String>,
    until: Instant,
    /// The UDM could not be asked since: nothing is granted, and nothing is revoked.
    failed: bool,
}

pub struct UserConsents {
    consumer: Consumer,
    token: CallbackToken,
    revoked: Revoked,
    known: Mutex<HashMap<String, Known>>,
    locks: Vec<tokio::sync::Mutex<()>>,
}

impl UserConsents {
    pub fn new(consumer: Consumer, revoked: Revoked) -> Self {
        Self {
            consumer,
            token: CallbackToken::mint(),
            revoked,
            known: Mutex::default(),
            locks: (0..LOCKS).map(|_| tokio::sync::Mutex::default()).collect(),
        }
    }

    /// Whether `token` is the one in the callback URI that the UDM was given.
    pub fn holds_callback_token(&self, token: &str) -> bool {
        self.token.matches(token)
    }

    /// Whether the user `supi` agreed to `purpose`, if that is known without a request.
    pub fn known(&self, supi: &str, purpose: &str) -> Option<bool> {
        self.map()
            .get(supi)
            .filter(|k| Instant::now() < k.until)
            .map(|k| !k.failed && k.given.contains(purpose))
    }

    /// Whether the user `supi` agreed to `purpose`. The UDM is asked when it is not known.
    pub async fn granted(&self, supi: &str, purpose: &str) -> bool {
        if let Some(known) = self.known(supi, purpose) {
            return known;
        }
        let _one = self.lock_of(supi).lock().await;
        if let Some(known) = self.known(supi, purpose) {
            return known;
        }
        self.read(supi).await;
        self.known(supi, purpose).unwrap_or(false)
    }

    /// Take a TS 29.503 `ModificationNotification`: the consent of the users it names is read
    /// again. `false` when it is not one.
    pub async fn changed(&self, notification: &Value) -> bool {
        let Some(items) = notification.get("notifyItems").and_then(Value::as_array) else {
            return false;
        };
        let named: BTreeSet<&str> = items
            .iter()
            .filter_map(|item| item.get("resourceId")?.as_str())
            .filter_map(|uri| uri.split_once("/nudm-sdm/")?.1.split('/').nth(1))
            .collect();
        let users: Vec<String> = self
            .map()
            .keys()
            .filter(|supi| {
                named.contains(supi.as_str()) || named.contains(encode_query_value(supi).as_str())
            })
            .cloned()
            .collect();
        for supi in users {
            let _one = self.lock_of(&supi).lock().await;
            // Not good any more, also when the UDM cannot be asked now.
            if let Some(known) = self.map().get_mut(&supi) {
                known.until = Instant::now();
            }
            self.read(&supi).await;
        }
        true
    }

    /// Read the consents again that are no longer good, of the users for whom `in_use` holds.
    /// The others are forgotten. The round ends when the UDM does not answer. To be called from
    /// time to time.
    pub async fn refresh(&self, in_use: impl Fn(&str) -> bool) {
        let now = Instant::now();
        let old: Vec<String> = {
            let mut map = self.map();
            map.retain(|_, k| now < k.until || !k.given.is_empty());
            let old = map.iter().filter(|(_, k)| now >= k.until);
            old.map(|(supi, _)| supi.clone()).collect()
        };
        for supi in old {
            let _one = self.lock_of(&supi).lock().await;
            if !in_use(&supi) {
                self.map().remove(&supi);
            } else if self.map().get(&supi).is_some_and(|k| now >= k.until)
                && !self.read(&supi).await
            {
                return;
            }
        }
    }

    /// Ask the UDM and keep the answer. `false` without one.
    async fn read(&self, supi: &str) -> bool {
        let answer = match self.ask(supi).await {
            Ok(answer) => Some(answer),
            Err(why) => {
                log::warn!("user consent: the UDM could not be asked: {why}");
                None
            }
        };
        let answered = answer.is_some();
        let revoked = {
            let mut map = self.map();
            if map.len() >= MAX_USERS && !map.contains_key(supi) {
                let now = Instant::now();
                map.retain(|_, k| now < k.until || !k.given.is_empty());
                if map.len() >= MAX_USERS {
                    log::warn!("user consent: {MAX_USERS} users are known, no more are kept");
                    return answered;
                }
            }
            let known = map.entry(supi.to_string()).or_insert(Known {
                given: BTreeSet::new(),
                until: Instant::now(),
                failed: false,
            });
            known.failed = !answered;
            match answer {
                None => {
                    known.until = Instant::now() + AFTER_FAILURE;
                    BTreeSet::new()
                }
                Some((given, good_for)) => {
                    known.until = Instant::now() + good_for;
                    let before = std::mem::replace(&mut known.given, given);
                    before.difference(&known.given).cloned().collect()
                }
            }
        };
        if !revoked.is_empty() {
            (self.revoked)(supi, &revoked);
        }
        answered
    }

    /// The purposes the user agreed to, and for how long that is good.
    async fn ask(&self, supi: &str) -> Result<(BTreeSet<String>, Duration), String> {
        let udm = self.udm().await?;
        let given = given_at(&udm, supi).await?;
        if given.is_empty() {
            return Ok((given, WITHOUT_SUBSCRIPTION));
        }
        match self.subscribe(&udm, supi).await {
            // A change before the subscription was there is not reported.
            Ok(good_for) => Ok((given_at(&udm, supi).await?, good_for)),
            Err(why) => {
                log::warn!("user consent: no subscription to changes: {why}");
                Ok((given, WITHOUT_SUBSCRIPTION))
            }
        }
    }

    /// Nudm_SDM_Subscribe for the consent of `supi`. Returned is how long the answer is good.
    async fn subscribe(&self, udm: &SbiClient, supi: &str) -> Result<Duration, String> {
        let supi = encode_query_value(supi);
        let now = crate::datetime::now_epoch_secs();
        let asked = now + (WITH_SUBSCRIPTION + BEFORE_EXPIRY).as_secs();
        let body = json!({
            "nfInstanceId": self.consumer.nf_instance_id,
            "callbackReference": format!("{}/{}", self.consumer.callback, self.token.as_str()),
            "monitoredResourceUris": [format!("/nudm-sdm/v2/{supi}/uc-data")],
            "expires": crate::datetime::epoch_to_rfc3339(asked),
        });
        let response = udm
            .post_json(&format!("/nudm-sdm/v2/{supi}/sdm-subscriptions"), &body)
            .await
            .map_err(|e| e.to_string())?;
        if response.status != 201 {
            return Err(format!("the UDM answered {}", response.status));
        }
        let created: Value =
            serde_json::from_str(response.http.content.as_deref().unwrap_or_default())
                .unwrap_or_default();
        let ends = created
            .get("expires")
            .and_then(Value::as_str)
            .and_then(crate::datetime::rfc3339_to_epoch);
        // Another one is made then; this one ends by itself.
        let good_for = Duration::from_secs(ends.unwrap_or(asked).saturating_sub(now))
            .saturating_sub(BEFORE_EXPIRY);
        Ok(good_for.clamp(WITHOUT_SUBSCRIPTION, WITH_SUBSCRIPTION))
    }

    /// A client for a UDM that the NRF knows.
    async fn udm(&self) -> Result<SbiClient, String> {
        let nrf = SbiClient::for_nrf_uri(&self.consumer.nrf_uri).ok_or("no usable NRF URI")?;
        let path = format!(
            "/nnrf-disc/v1/nf-instances?target-nf-type=UDM&requester-nf-type={}\
             &service-names=nudm-sdm",
            self.consumer.nf_type.to_str()
        );
        let found = tokio::time::timeout(TIMEOUT, nrf.get(&path))
            .await
            .map_err(|_| "the NRF does not answer".to_string())?
            .map_err(|e| format!("discovery: {e}"))?;
        if found.status != 200 {
            return Err(format!("the NRF answered {}", found.status));
        }
        let found: Value = serde_json::from_str(found.http.content.as_deref().unwrap_or_default())
            .map_err(|e| format!("discovery: {e}"))?;
        let (host, port) = found
            .get("nfInstances")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find_map(sdm_endpoint)
            .ok_or("the NRF knows no UDM with nudm-sdm")?;
        let config = crate::security::sbi_peer_client_config(&host, port)
            .with_connect_timeout(TIMEOUT)
            .with_request_timeout(TIMEOUT);
        let udm = SbiClient::new(config);
        Ok(match &self.consumer.oauth2 {
            Some(oauth2) => udm.with_oauth2(oauth2.clone(), NfType::Udm),
            None => udm,
        })
    }

    fn map(&self) -> MutexGuard<'_, HashMap<String, Known>> {
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_of(&self, supi: &str) -> &tokio::sync::Mutex<()> {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::hash::DefaultHasher::new();
        supi.hash(&mut hasher);
        &self.locks[hasher.finish() as usize % LOCKS]
    }

    /// For tests: every answer is no longer good.
    #[doc(hidden)]
    pub fn age(&self) {
        let now = Instant::now();
        self.map().values_mut().for_each(|k| k.until = now);
    }
}

/// Nudm_SDM_Get of the user consent: the purposes with `CONSENT_GIVEN`. Without such data there
/// is no consent.
async fn given_at(udm: &SbiClient, supi: &str) -> Result<BTreeSet<String>, String> {
    let path = format!("/nudm-sdm/v2/{}/uc-data", encode_query_value(supi));
    let answer = udm.get(&path).await.map_err(|e| e.to_string())?;
    match answer.status {
        200 => {}
        404 => return Ok(BTreeSet::new()),
        status => return Err(format!("the UDM answered {status}")),
    }
    let data: Value = serde_json::from_str(answer.http.content.as_deref().unwrap_or_default())
        .map_err(|e| format!("the answer of the UDM: {e}"))?;
    let purposes = data
        .get("userConsentPerPurposeList")
        .and_then(Value::as_object);
    Ok(purposes
        .into_iter()
        .flatten()
        .filter(|(_, consent)| *consent == "CONSENT_GIVEN")
        .map(|(purpose, _)| purpose.clone())
        .collect())
}

/// Where `profile` serves nudm-sdm.
fn sdm_endpoint(profile: &Value) -> Option<(String, u16)> {
    let service = services_of(profile)
        .into_iter()
        .find(|s| s.get("serviceName").is_some_and(|n| n == "nudm-sdm"))?;
    let host = service_host(profile, Some(service))?;
    let https = service.get("scheme").is_some_and(|s| s == "https");
    let port = service_port(Some(service)).unwrap_or(if https { 443 } else { 80 });
    Some((host, port))
}

#[cfg(test)]
#[path = "user_consent_tests.rs"]
mod tests;
