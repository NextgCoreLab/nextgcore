//! What the SMSF asks of the UDM of a subscriber: its registration (Nudm_UECM, TS 29.503
//! §5.3), the SMS management subscription data with their changes (Nudm_SDM, §5.2), and to
//! be told when it can be reached (Nudm_EventExposure, §5.5).
//!
//! A log line or an error text has no subscriber identifier in it.

use crate::callback::{self, About};
use crate::store::{Expiry, Management, Subscription};
use nextgcore_sbi::constants::content_type::APPLICATION_JSON;
use nextgcore_sbi::context::{search_result_validity, NfInstance, NfService, SbiContext};
use nextgcore_sbi::datetime::{epoch_to_rfc3339_signed, now_epoch_secs, rfc3339_to_epoch_signed};
use nextgcore_sbi::delegated::{delegates, Producer, Wanted};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::nf_addressing::{read_instance_addresses, read_service_addresses};
use nextgcore_sbi::oauth::OAuth2Client;
use nextgcore_sbi::owner_binding::same_nf_instance_id;
use nextgcore_sbi::search_again::SearchAgain;
use nextgcore_sbi::subscriber::{self, Subscriber};
use nextgcore_sbi::types::{NfType, SbiServiceType};
use nextgcore_sbi::uri_encode::encode_query_value;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

/// The longest that one search at the NRF takes.
const SEARCH_TIMEOUT: Duration = Duration::from_secs(1);

/// The longest that the SMSF tries to connect to a UDM or an AMF. The address of one that was
/// replaced can be dead without an answer. This must end, and the search for the new address
/// and the same request there, before [`crate::operations::UDM_BUDGET`] is over. It is more
/// than 1 s, after which TCP sends a lost SYN again.
pub const CONNECT_TIMEOUT: Duration = Duration::from_millis(1200);

/// The PLMN of this SMSF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plmn {
    pub mcc: String,
    pub mnc: String,
}

/// The lifetime that this SMSF proposes for a subscription that has an expiry, in seconds.
/// The UDM may confirm a shorter one.
const LIFETIME: i64 = 86_400;

const MERGE_PATCH: &str = "application/merge-patch+json";

/// A renewed subscription has this expiry, or none any more.
pub struct Renewed(pub Option<Expiry>);

pub fn now() -> i64 {
    i64::try_from(now_epoch_secs()).unwrap_or(i64::MAX)
}

/// `expires` of an `SdmSubscription`.
const EXPIRES: &str = "/expires";
/// The same of a `CreatedEeSubscription`.
const EE_EXPIRY: &str = "/eeSubscription/reportingOptions/expiry";

/// The expiry that `response` has at `place`.
fn confirmed(response: &SbiResponse, place: &str, now: i64) -> Option<Expiry> {
    let held: Value = serde_json::from_str(response.http.content.as_deref()?).ok()?;
    let at = rfc3339_to_epoch_signed(held.pointer(place)?.as_str()?)?;
    Some(Expiry::confirmed(at, now))
}

/// The receiver of a message.
#[derive(Debug, PartialEq, Eq)]
pub struct Receiver {
    pub supi: String,
    /// It is at another SMSF. This one does not pass messages on.
    pub is_elsewhere: bool,
}

/// Why the UDM did not do what it was asked.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// 404: it does not know the subscriber.
    UnknownUser,
    /// It does not allow the service for the subscriber.
    NotAllowed,
    /// It is not reached, or does not answer as it should. What was the matter.
    Unavailable(String),
}

pub struct Udm {
    pub sbi: Arc<SbiContext>,
    pub oauth2: Option<Arc<OAuth2Client>>,
    /// The NF instance ID of this SMSF.
    pub smsf_id: String,
    pub plmn: Plmn,
    /// `{apiRoot}` of this SMSF, for the notifications.
    pub api_root: String,
    pub searches: SearchAgain,
}

struct Answer {
    response: SbiResponse,
    /// The UDM that gave it, also when the SCP chose it or the first one was not reached.
    by: Producer,
}

pub fn cause(response: &SbiResponse) -> Option<String> {
    let problem: Value = serde_json::from_str(response.http.content.as_deref()?).ok()?;
    Some(problem["cause"].as_str()?.to_string())
}

/// What the UDM made, with the ID at the end of its `Location`.
fn made(
    what: &str,
    Answer { response, by }: Answer,
    (reference, token): (String, String),
    expiry_at: &str,
) -> Result<Subscription, Refusal> {
    if response.status != 201 {
        return Err(unexpected(what, &response));
    }
    let location = response.http.get_header("Location").map(String::as_str);
    let id = location
        .map(|l| l.split('?').next().unwrap_or_default())
        .and_then(|l| l.trim_end_matches('/').rsplit('/').next())
        .filter(|id| !id.is_empty())
        .ok_or_else(|| Refusal::Unavailable(format!("{what}: no Location")))?;
    Ok(Subscription {
        id: id.to_string(),
        reference,
        token,
        udm: match by {
            Producer::At(host, port) => Some((host, port)),
            Producer::Delegated(_) => None,
        },
        expiry: confirmed(&response, expiry_at, now()),
    })
}

fn unexpected(what: &str, response: &SbiResponse) -> Refusal {
    Refusal::Unavailable(format!("{what}: the UDM answered {}", response.status))
}

impl Udm {
    /// Nudm_UECM_Registration for 3GPP access (TS 29.503 §5.3.2.2.4).
    pub async fn register(&self, supi: &str) -> Result<(), Refusal> {
        let body = json!({
            "smsfInstanceId": self.smsf_id,
            "plmnId": {"mcc": self.plmn.mcc, "mnc": self.plmn.mnc},
        });
        let request =
            SbiRequest::put(registration(supi)).with_body(body.to_string(), APPLICATION_JSON);
        let what = "the registration";
        let answer = self.ask(SbiServiceType::NudmUecm, supi, what, request);
        let response = answer.await?.response;
        match response.status {
            200 | 201 | 204 => Ok(()),
            404 => Err(Refusal::UnknownUser),
            403 => Err(Refusal::NotAllowed),
            _ => Err(unexpected(what, &response)),
        }
    }

    /// Nudm_UECM_Deregistration. A registration that is not there is as good.
    pub async fn deregister(&self, supi: &str) -> Result<(), Refusal> {
        let request = SbiRequest::delete(registration(supi));
        let what = "the deregistration";
        let answer = self.ask(SbiServiceType::NudmUecm, supi, what, request);
        let response = answer.await?.response;
        match response.status {
            200 | 204 | 404 => Ok(()),
            _ => Err(unexpected(what, &response)),
        }
    }

    /// The SMS management subscription data. A subscriber without them has no SMS.
    pub async fn management(&self, supi: &str) -> Result<Management, Refusal> {
        let request = SbiRequest::get(management_data(supi));
        let what = "the SMS management data";
        let answer = self.ask(SbiServiceType::NudmSdm, supi, what, request);
        let response = answer.await?.response;
        match response.status {
            200 => {
                let text = response.http.content.as_deref().unwrap_or_default();
                let data: Value = serde_json::from_str(text)
                    .map_err(|_| Refusal::Unavailable(format!("{what} cannot be read")))?;
                Ok(Management::of(&data))
            }
            404 if cause(&response).as_deref() == Some("USER_NOT_FOUND") => {
                Err(Refusal::UnknownUser)
            }
            404 => Ok(Management::default()),
            403 => Err(Refusal::NotAllowed),
            _ => Err(unexpected(what, &response)),
        }
    }

    /// Nudm_SDM_Subscribe to the SMS management data. It ends with the registration at the
    /// latest (`implicitUnsubscribe`).
    pub async fn subscribe(
        &self,
        supi: &str,
        reference: String,
        token: String,
    ) -> Result<Subscription, Refusal> {
        let callback = callback::uri(&self.api_root, About::Data, &reference, &token);
        let body = json!({
            "nfInstanceId": self.smsf_id,
            "callbackReference": callback,
            "monitoredResourceUris": [management_data(supi)],
            "implicitUnsubscribe": true,
        });
        let path = format!(
            "/nudm-sdm/v2/{}/sdm-subscriptions",
            encode_query_value(supi)
        );
        let request = SbiRequest::post(path).with_body(body.to_string(), APPLICATION_JSON);
        let what = "the subscription to changes";
        let answer = self.ask(SbiServiceType::NudmSdm, supi, what, request);
        made(what, answer.await?, (reference, token), EXPIRES)
    }

    /// Nudm_EventExposure_Subscribe to the reachability for SMS (TS 29.503 §5.5.2.2, TS 23.502
    /// §4.15.3.1). It has an expiry, so that none stays at the UDM for ever.
    pub async fn order(
        &self,
        supi: &str,
        reference: String,
        token: String,
    ) -> Result<Subscription, Refusal> {
        let callback = callback::uri(&self.api_root, About::Reachability, &reference, &token);
        let body = json!({
            "callbackReference": callback,
            "monitoringConfigurations": {"1": {"eventType": "UE_REACHABILITY_FOR_SMS"}},
            "reportingOptions": {"expiry": epoch_to_rfc3339_signed(now() + LIFETIME)},
        });
        let path = format!("/nudm-ee/v1/{}/ee-subscriptions", encode_query_value(supi));
        let request = SbiRequest::post(path).with_body(body.to_string(), APPLICATION_JSON);
        let what = "the order of the reachability";
        let answer = self.ask(SbiServiceType::NudmEe, supi, what, request);
        made(what, answer.await?, (reference, token), EE_EXPIRY)
    }

    /// Nudm_EventExposure_Unsubscribe, at the UDM that has the order.
    pub async fn end_order(&self, supi: &str, made: &Subscription) -> Result<(), Refusal> {
        let what = "the end of the order";
        let (supi_in_path, id) = (encode_query_value(supi), encode_query_value(&made.id));
        let path = format!("/nudm-ee/v1/{supi_in_path}/ee-subscriptions/{id}");
        let (service, request) = (SbiServiceType::NudmEe, SbiRequest::delete(path));
        let sent = self.send_to_its_udm(service, supi, made, what, request);
        let response = sent.await?;
        match response.status {
            200 | 204 | 404 => Ok(()),
            _ => Err(unexpected(what, &response)),
        }
    }

    /// The subscriber with the number `digits`, who may receive messages. When the UE is at no
    /// SMSF now, the message waits.
    pub async fn receiver(&self, digits: &str) -> Result<Receiver, Refusal> {
        let gpsi = format!("msisdn-{digits}");
        let supi = self.supi_of(&gpsi).await?;
        let path = format!(
            "/nudm-uecm/v1/{}/registrations/send-routing-info-sm",
            encode_query_value(&supi)
        );
        let request = SbiRequest::post(path).with_body("{}", APPLICATION_JSON);
        let what = "the routing information";
        let answer = self.ask(SbiServiceType::NudmUecm, &supi, what, request);
        let response = answer.await?.response;
        // Without a cause it is not about the subscriber: the UDM refuses this SMSF, or does
        // not know the operation.
        match (response.status, cause(&response).as_deref()) {
            (200, _) => {
                let text = response.http.content.as_deref().unwrap_or_default();
                let info: Value = serde_json::from_str(text).unwrap_or_default();
                let at = info["smsf3Gpp"]["smsfInstanceId"].as_str();
                let is_elsewhere = at.is_some_and(|at| !same_nf_instance_id(at, &self.smsf_id));
                Ok(Receiver { supi, is_elsewhere })
            }
            (404, Some("ABSENT_SUBSCRIBER_SM")) => Ok(Receiver {
                supi,
                is_elsewhere: false,
            }),
            (404, Some("USER_NOT_FOUND")) => Err(Refusal::UnknownUser),
            (403, Some("SERVICE_NOT_PROVISIONED" | "SERVICE_NOT_ALLOWED")) => {
                Err(Refusal::NotAllowed)
            }
            _ => Err(unexpected(what, &response)),
        }
    }

    /// Nudm_SDM_Get of the identifier translation (TS 29.503 §5.2.2.2.10).
    async fn supi_of(&self, gpsi: &str) -> Result<String, Refusal> {
        let gpsi_in_path = encode_query_value(gpsi);
        let path = format!("/nudm-sdm/v2/{gpsi_in_path}/id-translation-result");
        let what = "the identifier translation";
        let request = SbiRequest::get(path);
        let answer = self.ask(SbiServiceType::NudmSdm, gpsi, what, request);
        let response = answer.await?.response;
        match response.status {
            200 => {
                let text = response.http.content.as_deref().unwrap_or_default();
                let found: Value = serde_json::from_str(text).unwrap_or_default();
                let supi = found["supi"].as_str().filter(|supi| !supi.is_empty());
                let none = || Refusal::Unavailable(format!("{what}: no SUPI"));
                supi.map(str::to_string).ok_or_else(none)
            }
            404 => Err(Refusal::UnknownUser),
            _ => Err(unexpected(what, &response)),
        }
    }

    /// Ask for a later expiry (Nudm_SDM_ModifySubscription, TS 29.503 §5.2.2.7.2). The one
    /// that is confirmed, or `None` when the UDM does not know the subscription.
    pub async fn renew(&self, supi: &str, made: &Subscription) -> Result<Option<Renewed>, Refusal> {
        let now = now();
        let expires = epoch_to_rfc3339_signed(now + LIFETIME);
        let request = SbiRequest::patch(subscription(supi, &made.id))
            .with_body(json!({"expires": expires}).to_string(), MERGE_PATCH);
        let what = "the renewal of the subscription";
        let sent = self.send_to_its_udm(SbiServiceType::NudmSdm, supi, made, what, request);
        let response = sent.await?;
        match response.status {
            200 => Ok(Some(Renewed(confirmed(&response, EXPIRES, now)))),
            204 => Ok(Some(Renewed(Some(Expiry::confirmed(now + LIFETIME, now))))),
            404 => Ok(None),
            _ => Err(unexpected(what, &response)),
        }
    }

    /// Nudm_SDM_Unsubscribe, at the UDM that made the subscription.
    pub async fn unsubscribe(&self, supi: &str, made: &Subscription) -> Result<(), Refusal> {
        let what = "the end of the subscription";
        let request = SbiRequest::delete(subscription(supi, &made.id));
        let sent = self.send_to_its_udm(SbiServiceType::NudmSdm, supi, made, what, request);
        let response = sent.await?;
        match response.status {
            200 | 204 | 404 => Ok(()),
            _ => Err(unexpected(what, &response)),
        }
    }

    async fn send_to_its_udm(
        &self,
        service: SbiServiceType,
        supi: &str,
        made: &Subscription,
        what: &str,
        request: SbiRequest,
    ) -> Result<SbiResponse, Refusal> {
        match &made.udm {
            Some((host, port)) => {
                let udm = Producer::At(host.clone(), *port);
                self.send(&udm, what, request).await
            }
            None => {
                let answer = self.ask(service, supi, what, request);
                Ok(answer.await?.response)
            }
        }
    }

    /// Send `request` to the UDM that serves `supi`.
    async fn ask(
        &self,
        service: SbiServiceType,
        supi: &str,
        what: &str,
        request: SbiRequest,
    ) -> Result<Answer, Refusal> {
        let udm = self.udm_of(service, supi, what).await?;
        let response = self.send(&udm, what, request).await?;
        Ok(Answer {
            by: udm.of_answer(&response),
            response,
        })
    }

    async fn udm_of(
        &self,
        service: SbiServiceType,
        supi: &str,
        what: &str,
    ) -> Result<Producer, Refusal> {
        let subscriber = Subscriber::named(supi);
        if delegates() {
            let wanted = subscriber.add_to(Wanted::new(NfType::Udm, service));
            return Ok(Producer::Delegated(wanted));
        }
        let known = || self.sbi.find_nf_instances_by_service(service);
        let serves =
            |nf: &NfInstance| subscriber.is_served_at(nf) && nf.endpoint_for(service).is_some();
        let udms = self.searches.unless_served(known, serves, || self.search());
        let udms = udms.await;
        let at = udms.iter().find(|nf| serves(nf));
        let Some((host, port)) = at.and_then(|nf| nf.endpoint_for(service)) else {
            let of = udms.len();
            let why = format!("{what}: none of {of} known UDMs serves the subscriber");
            return Err(Refusal::Unavailable(why));
        };
        Ok(Producer::At(host, port))
    }

    async fn send(
        &self,
        udm: &Producer,
        what: &str,
        request: SbiRequest,
    ) -> Result<SbiResponse, Refusal> {
        let client = match (udm, self.oauth2.clone()) {
            (Producer::Delegated(wanted), oauth2) => Arc::new(wanted.client(oauth2)),
            (Producer::At(host, port), Some(oauth2)) => {
                let client = self
                    .sbi
                    .get_tokened_client(host, *port, NfType::Udm, oauth2);
                client.await
            }
            (Producer::At(host, port), None) => self.sbi.get_client(host, *port).await,
        };
        let sent = client.send_request(request).await;
        sent.map_err(|e| Refusal::Unavailable(format!("{what}: {e}")))
    }

    /// Ask the NRF for the UDMs. No subscriber is named. Whether it answered.
    pub async fn search(&self) -> bool {
        match tokio::time::timeout(SEARCH_TIMEOUT, self.discover()).await {
            Ok(Ok(())) => return true,
            Ok(Err(why)) => log::warn!("UDM discovery: {why}"),
            Err(_) => log::warn!("UDM discovery: no answer in {SEARCH_TIMEOUT:?}"),
        }
        false
    }

    async fn discover(&self) -> Result<(), String> {
        let path = "/nnrf-disc/v1/nf-instances?target-nf-type=UDM&requester-nf-type=SMSF\
                    &service-names=nudm-sdm,nudm-uecm,nudm-ee";
        let found = nrf_answer(&self.sbi, path).await?;
        let profiles = found["nfInstances"].as_array().into_iter().flatten();
        let udms = profiles.filter(|p| p["nfType"] == "UDM");
        let udms = udms.filter_map(|p| instance_of(p, NfType::Udm)).collect();
        let validity = search_result_validity(&found);
        self.sbi
            .replace_nf_instances(NfType::Udm, udms, validity)
            .await;
        Ok(())
    }
}

/// The answer of the NRF to the discovery with `path`.
pub async fn nrf_answer(sbi: &SbiContext, path: &str) -> Result<Value, String> {
    let nrf = sbi.get_nrf_uri().await.ok_or("no NRF")?;
    let (_, host, port) = nextgcore_sbi::nrf_tls::parse_nrf_uri(&nrf).ok_or("no usable NRF URI")?;
    let nrf = sbi.get_client(&host, port).await;
    let answer = nrf.get(path).await.map_err(|e| e.to_string())?;
    if answer.status != 200 {
        return Err(format!("the NRF answered {}", answer.status));
    }
    let text = answer.http.content.as_deref().unwrap_or_default();
    serde_json::from_str(text).map_err(|e| e.to_string())
}

pub fn instance_of(profile: &Value, nf_type: NfType) -> Option<NfInstance> {
    let mut instance = NfInstance::new(profile["nfInstanceId"].as_str()?, nf_type);
    read_instance_addresses(&mut instance, profile);
    instance.subscriber_info = subscriber::of_profile(profile);
    instance.nf_set_ids = NfInstance::set_ids_from_profile(profile);
    for json in nextgcore_sbi::service_list::services_of(profile) {
        let name = json["serviceName"].as_str().unwrap_or_default();
        if let Some(kind) = SbiServiceType::from_name(name) {
            let mut service = NfService::new(name, kind);
            read_service_addresses(&mut service, json);
            instance.add_service(service);
        }
    }
    Some(instance)
}

fn registration(supi: &str) -> String {
    let supi = encode_query_value(supi);
    format!("/nudm-uecm/v1/{supi}/registrations/smsf-3gpp-access")
}

fn subscription(supi: &str, id: &str) -> String {
    let (supi, id) = (encode_query_value(supi), encode_query_value(id));
    format!("/nudm-sdm/v2/{supi}/sdm-subscriptions/{id}")
}

fn management_data(supi: &str) -> String {
    format!("/nudm-sdm/v2/{}/sms-mng-data", encode_query_value(supi))
}

#[cfg(test)]
#[path = "udm_tests.rs"]
mod tests;
