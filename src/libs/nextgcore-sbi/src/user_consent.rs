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
//! - A user has one subscription at most. It is made with the first consent, replaced before it
//!   ends, and deleted when the user takes the consent back or is forgotten.
//! - When a consent that was given is no longer there, the function given to
//!   [`UserConsents::new`] is called, whether a notification or a later answer tells it.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::callback_auth::CallbackToken;
use crate::client::SbiClient;
use crate::context::{global_context, search_result_validity};
use crate::delegated::{delegates, Producer, Wanted};
use crate::error::SbiResult;
use crate::log_redact::SendFailure;
use crate::message::SbiResponse;
use crate::nf_addressing::{service_host, service_port};
use crate::oauth::OAuth2Client;
use crate::selection::{order_profiles, Among};
use crate::service_list::services_of;
use crate::subscriber::{self, Subscriber};
use crate::types::{NfType, SbiServiceType};
use crate::uri_encode::{decode_query_value, encode_query_value};

/// How long an answer is good while a subscription reports changes.
const WITH_SUBSCRIPTION: Duration = Duration::from_secs(3600);
/// And without one.
const WITHOUT_SUBSCRIPTION: Duration = Duration::from_secs(60);
/// How long the UDM is not asked about a user after it could not be.
const AFTER_FAILURE: Duration = Duration::from_secs(10);
/// How long before a subscription ends its answer is no longer used, and a new one is made.
const BEFORE_EXPIRY: Duration = Duration::from_secs(60);
/// How many users are remembered.
const MAX_USERS: usize = 100_000;
/// The answer of the UDM or the NRF to one request.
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

/// A subscription to changes, at the UDM that has it.
#[derive(Clone)]
struct Subscription {
    udm: Producer,
    path: String,
    ends: Instant,
}

impl Subscription {
    /// How long answers are good with it.
    fn good_for(&self) -> Duration {
        self.ends
            .saturating_duration_since(Instant::now())
            .saturating_sub(BEFORE_EXPIRY)
            .min(WITH_SUBSCRIPTION)
    }
}

/// What is known about one user.
struct Known {
    /// The purposes the user agreed to, in the last answer of the UDM.
    given: BTreeSet<String>,
    until: Instant,
    /// The UDM could not be asked since: nothing is granted, and nothing is revoked.
    failed: bool,
    /// When the last request to the UDM began: changes that were told before are in it.
    began: Instant,
    subscription: Option<Subscription>,
}

impl Known {
    /// Whether it can be dropped without a request. A consent that is gone is still to be told,
    /// and a subscription to be deleted.
    fn is_idle(&self, now: Instant) -> bool {
        now >= self.until && self.given.is_empty() && self.subscription.is_none()
    }
}

/// A UDM that the NRF named.
struct Udm {
    at: Producer,
    /// Whom it serves ([`subscriber::of_profile`]).
    serves: Option<Value>,
}

pub struct UserConsents {
    consumer: Consumer,
    token: CallbackToken,
    revoked: Revoked,
    known: Mutex<HashMap<String, Known>>,
    locks: Vec<tokio::sync::Mutex<()>>,
    /// The UDMs that the NRF named, and until when that is valid.
    udms: Mutex<Option<(Vec<Udm>, Instant)>>,
}

impl UserConsents {
    pub fn new(consumer: Consumer, revoked: Revoked) -> Self {
        Self {
            consumer,
            token: CallbackToken::mint(),
            revoked,
            known: Mutex::default(),
            locks: (0..LOCKS).map(|_| tokio::sync::Mutex::default()).collect(),
            udms: Mutex::default(),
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
        self.answer(supi, purpose).await == Some(true)
    }

    /// As [`Self::granted`], and `None` when the UDM could not be asked.
    pub async fn answer(&self, supi: &str, purpose: &str) -> Option<bool> {
        let kept = || {
            let map = self.map();
            let known = map.get(supi).filter(|k| Instant::now() < k.until)?;
            Some((!known.failed).then(|| known.given.contains(purpose)))
        };
        if let Some(answer) = kept() {
            return answer;
        }
        let _one = self.lock_of(supi).lock().await;
        if let Some(answer) = kept() {
            return answer;
        }
        self.read(supi).await;
        kept().flatten()
    }

    /// The SUPI of the user with the GPSI `gpsi` (Nudm_SDM_Get of the identifier translation);
    /// `None` when the UDM knows none.
    pub async fn supi_of(&self, gpsi: &str) -> Result<Option<String>, String> {
        let udm = self.client(&self.udm(gpsi).await?).await;
        let gpsi = encode_query_value(gpsi);
        let path = format!("/nudm-sdm/v2/{gpsi}/id-translation-result");
        let answer = answer_to(udm.get(&path)).await.inspect_err(|_| {
            // The NRF may know another one by now.
            *self.cached_udms() = None;
        })?;
        match answer.status {
            200 => {}
            404 => return Ok(None),
            status => return Err(format!("the UDM answered {status}")),
        }
        let body = answer.http.content.as_deref().unwrap_or_default();
        let found: Value = serde_json::from_str(body).unwrap_or_default();
        Ok(found["supi"].as_str().map(str::to_string))
    }

    /// Take a TS 29.503 `ModificationNotification`: the consent of the users it names is read
    /// again. Notifications that come while it is read lead to one more read, not to one each.
    /// `false` when it is not a notification.
    pub async fn changed(&self, notification: &Value) -> bool {
        let told = Instant::now();
        let Some(items) = notification.get("notifyItems").and_then(Value::as_array) else {
            return false;
        };
        // The UDM writes the SUPI as it is or percent-encoded.
        let named: BTreeSet<String> = items
            .iter()
            .filter_map(|item| item.get("resourceId")?.as_str())
            .filter_map(|uri| uri.split_once("/nudm-sdm/")?.1.split('/').nth(1))
            .flat_map(|ue| {
                let decoded = decode_query_value(&ue.replace('+', "%2B"));
                [ue.to_string(), decoded]
            })
            .collect();
        for supi in named {
            // A first answer that is on its way is waited for: it may be older than the change.
            let _one = self.lock_of(&supi).lock().await;
            let stale = match self.map().get_mut(&supi) {
                Some(known) if known.began <= told => {
                    // Not good any more, also when the UDM cannot be asked now.
                    known.until = Instant::now();
                    true
                }
                _ => false,
            };
            if stale {
                self.read(&supi).await;
            }
        }
        true
    }

    /// Read the consents again that are no longer good, of the users for whom `in_use` holds.
    /// The others are forgotten, with their subscriptions. The round ends when the UDM does not
    /// answer. To be called from time to time.
    pub async fn refresh(&self, in_use: impl Fn(&str) -> bool) {
        let now = Instant::now();
        let old: Vec<String> = {
            let mut map = self.map();
            map.retain(|_, k| !k.is_idle(now));
            let old = map.iter().filter(|(_, k)| now >= k.until);
            old.map(|(supi, _)| supi.clone()).collect()
        };
        for supi in old {
            let _one = self.lock_of(&supi).lock().await;
            let still_old = self.map().get(&supi).is_some_and(|k| now >= k.until);
            if !still_old {
                continue;
            }
            let answered = if in_use(&supi) {
                self.read(&supi).await
            } else {
                let known = self.map().remove(&supi);
                match known.and_then(|k| k.subscription) {
                    Some(subscription) => self.unsubscribe(&subscription).await,
                    None => true,
                }
            };
            if !answered {
                return;
            }
        }
    }

    /// Ask the UDM and keep the answer. `false` without one.
    async fn read(&self, supi: &str) -> bool {
        let began = Instant::now();
        let kept = self.map().get(supi).and_then(|k| k.subscription.clone());
        // The newest one is last.
        let mut subscriptions: Vec<Subscription> = kept.into_iter().collect();
        let answer = match self.ask(supi, &mut subscriptions).await {
            Ok(answer) => Some(answer),
            Err(why) => {
                log::warn!("user consent: the UDM could not be asked: {why}");
                // The NRF may know another one by now.
                *self.cached_udms() = None;
                None
            }
        };
        let answered = answer.is_some();
        let subscription = match &answer {
            Some((given, _)) if given.is_empty() => None,
            _ => subscriptions.pop(),
        };
        let revoked = {
            let mut map = self.map();
            if map.len() >= MAX_USERS && !map.contains_key(supi) {
                let now = Instant::now();
                map.retain(|_, k| !k.is_idle(now));
            }
            if map.len() >= MAX_USERS && !map.contains_key(supi) {
                log::warn!("user consent: {MAX_USERS} users are known, no more are kept");
                subscriptions.extend(subscription);
                BTreeSet::new()
            } else {
                let known = map.entry(supi.to_string()).or_insert(Known {
                    given: BTreeSet::new(),
                    until: began,
                    failed: false,
                    began,
                    subscription: None,
                });
                known.failed = !answered;
                known.began = began;
                known.subscription = subscription;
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
            }
        };
        if !revoked.is_empty() {
            (self.revoked)(supi, &revoked);
        }
        for unused in subscriptions {
            self.unsubscribe(&unused).await;
        }
        answered
    }

    /// The purposes the user agreed to, and for how long that is good. A subscription that is
    /// made for it is added to `subscriptions`.
    async fn ask(
        &self,
        supi: &str,
        subscriptions: &mut Vec<Subscription>,
    ) -> Result<(BTreeSet<String>, Duration), String> {
        let producer = self.udm(supi).await?;
        let udm = self.client(&producer).await;
        let given = given_at(&udm, supi).await?;
        if given.is_empty() {
            return Ok((given, WITHOUT_SUBSCRIPTION));
        }
        if let Some(kept) = subscriptions.last() {
            let good_for = kept.good_for();
            if good_for >= WITHOUT_SUBSCRIPTION {
                return Ok((given, good_for));
            }
        }
        match self.subscribe(&producer, &udm, supi).await {
            Ok(made) => {
                // A UDM that grants less is asked again after a minute.
                let good_for = made.good_for().max(WITHOUT_SUBSCRIPTION);
                subscriptions.push(made);
                // A change before the subscription was there is not reported.
                Ok((given_at(&udm, supi).await?, good_for))
            }
            Err(why) => {
                log::warn!("user consent: no subscription to changes: {why}");
                Ok((given, WITHOUT_SUBSCRIPTION))
            }
        }
    }

    /// Nudm_SDM_Subscribe for the consent of `supi`.
    async fn subscribe(
        &self,
        producer: &Producer,
        udm: &SbiClient,
        supi: &str,
    ) -> Result<Subscription, String> {
        let supi = encode_query_value(supi);
        let now = crate::datetime::now_epoch_secs();
        let asked = now + (WITH_SUBSCRIPTION + BEFORE_EXPIRY).as_secs();
        let body = json!({
            "nfInstanceId": self.consumer.nf_instance_id,
            "callbackReference": format!("{}/{}", self.consumer.callback, self.token.as_str()),
            "monitoredResourceUris": [format!("/nudm-sdm/v2/{supi}/uc-data")],
            "expires": crate::datetime::epoch_to_rfc3339(asked),
        });
        let collection = format!("/nudm-sdm/v2/{supi}/sdm-subscriptions");
        let response = answer_to(udm.post_json(&collection, &body)).await?;
        if response.status != 201 {
            return Err(format!("the UDM answered {}", response.status));
        }
        let created: Value =
            serde_json::from_str(response.http.content.as_deref().unwrap_or_default())
                .unwrap_or_default();
        let ends = created
            .get("expires")
            .and_then(Value::as_str)
            .and_then(crate::datetime::rfc3339_to_epoch)
            .unwrap_or(asked)
            .min(asked);
        // Only its last segment is taken: requests go to the UDM that the NRF or the SCP named.
        let location = response.http.get_header("location");
        let id = location
            .and_then(|l| l.trim_end_matches('/').rsplit('/').next())
            .unwrap_or_default();
        Ok(Subscription {
            udm: producer.of_answer(&response),
            path: format!("{collection}/{id}"),
            ends: Instant::now() + Duration::from_secs(ends.saturating_sub(now)),
        })
    }

    /// Nudm_SDM_Unsubscribe. `false` when the UDM does not answer: the subscription is not tried
    /// again then, it ends by itself within the hour.
    async fn unsubscribe(&self, subscription: &Subscription) -> bool {
        if subscription.ends <= Instant::now() {
            return true;
        }
        let udm = self.client(&subscription.udm).await;
        match answer_to(udm.delete(&subscription.path)).await {
            Ok(answer) if matches!(answer.status, 204 | 404) => true,
            Ok(answer) => {
                let status = answer.status;
                log::warn!("user consent: the UDM answered {status} to the end of a subscription");
                true
            }
            Err(why) => {
                log::warn!("user consent: a subscription is not deleted: {why}");
                false
            }
        }
    }

    /// The UDM of the user `ue_id`, a SUPI or a GPSI: the one that the SCP finds, or one that
    /// the NRF knows. The NRF is asked when its last answer is no longer valid, or has no UDM
    /// that serves the user (#3511).
    async fn udm(&self, ue_id: &str) -> Result<Producer, String> {
        let user = Subscriber::named(ue_id);
        if delegates() {
            let wanted = Wanted::new(NfType::Udm, SbiServiceType::NudmSdm);
            return Ok(Producer::Delegated(user.add_to(wanted)));
        }
        let of_the_user = |udms: &[Udm]| {
            let serves = |udm: &&Udm| udm.serves.as_ref().is_none_or(|p| user.is_served_by(p));
            udms.iter().find(serves).map(|udm| udm.at.clone())
        };
        if let Some((udms, until)) = &*self.cached_udms() {
            if let Some(udm) = of_the_user(udms).filter(|_| Instant::now() < *until) {
                return Ok(udm);
            }
        }
        let (_, host, port) =
            crate::nrf_tls::parse_nrf_uri(&self.consumer.nrf_uri).ok_or("no usable NRF URI")?;
        let sbi = global_context();
        let nrf = sbi.get_client(&host, port).await;
        let path = format!(
            "/nnrf-disc/v1/nf-instances?target-nf-type=UDM&requester-nf-type={}\
             &service-names=nudm-sdm",
            self.consumer.nf_type.to_str()
        );
        let found = answer_to(nrf.get(&path))
            .await
            .map_err(|e| format!("discovery: {e}"))?;
        if found.status != 200 {
            return Err(format!("the NRF answered {}", found.status));
        }
        let found: Value = serde_json::from_str(found.http.content.as_deref().unwrap_or_default())
            .map_err(|e| format!("discovery: {e}"))?;
        let udms = found["nfInstances"]
            .as_array()
            .map_or(&[][..], Vec::as_slice);
        let udms: Vec<Udm> = order_profiles(udms, "nudm-sdm", Among::ByCapacity)
            .into_iter()
            .filter_map(|profile| {
                let (host, port) = sdm_endpoint(profile)?;
                let (at, serves) = (Producer::At(host, port), subscriber::of_profile(profile));
                Some(Udm { at, serves })
            })
            .collect();
        let udm = of_the_user(&udms).ok_or(if udms.is_empty() {
            "the NRF knows no UDM with nudm-sdm"
        } else {
            "no UDM that the NRF knows serves the user"
        })?;
        *self.cached_udms() = Some((udms, Instant::now() + search_result_validity(&found)));
        Ok(udm)
    }

    /// The shared client for `udm`, or one for the SCP to find it.
    async fn client(&self, udm: &Producer) -> Arc<SbiClient> {
        let (host, port) = match udm {
            Producer::At(host, port) => (host, port),
            Producer::Delegated(wanted) => {
                return Arc::new(wanted.client(self.consumer.oauth2.clone()));
            }
        };
        let sbi = global_context();
        match &self.consumer.oauth2 {
            Some(oauth2) => {
                sbi.get_tokened_client(host, *port, NfType::Udm, oauth2.clone())
                    .await
            }
            None => sbi.get_client(host, *port).await,
        }
    }

    fn cached_udms(&self) -> MutexGuard<'_, Option<(Vec<Udm>, Instant)>> {
        self.udms.lock().unwrap_or_else(|e| e.into_inner())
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

/// The answer to `request`, if it comes in time. The error is only the kind of the failure: its
/// text goes to the log, and the path of the request names the user.
async fn answer_to(
    request: impl Future<Output = SbiResult<SbiResponse>>,
) -> Result<SbiResponse, String> {
    match tokio::time::timeout(TIMEOUT, request).await {
        Ok(answer) => answer.map_err(|e| SendFailure::of(&e).to_string()),
        Err(_) => Err("no answer in time".to_string()),
    }
}

/// Nudm_SDM_Get of the user consent: the purposes with `CONSENT_GIVEN`. Without such data there
/// is no consent.
async fn given_at(udm: &SbiClient, supi: &str) -> Result<BTreeSet<String>, String> {
    let path = format!("/nudm-sdm/v2/{}/uc-data", encode_query_value(supi));
    let answer = answer_to(udm.get(&path)).await?;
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
