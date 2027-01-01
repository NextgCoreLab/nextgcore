//! What the SMSF asks of the AMF of a UE: to make the UE reachable (Namf_MT, TS 29.518
//! §5.4.2.2), and to send it a message (Namf_Communication, §5.2.2.3.1).
//!
//! A log line or an error text has no subscriber identifier and no message in it.

use crate::udm::{cause, instance_of, nrf_answer, CONNECT_TIMEOUT};
use bytes::Bytes;
use nextgcore_sbi::constants::content_type::APPLICATION_JSON;
use nextgcore_sbi::context::{search_result_validity, NfInstance, SbiContext};
use nextgcore_sbi::message::{SbiPart, SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::OAuth2Client;
use nextgcore_sbi::owner_binding::same_nf_instance_id;
use nextgcore_sbi::security::sbi_peer_client_config;
use nextgcore_sbi::types::{NfType, SbiServiceType};
use nextgcore_sbi::uri_encode::encode_query_value;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

const SEARCH_TIMEOUT: Duration = Duration::from_secs(1);
/// The AMF pages for 30 s at most before it answers.
const REACH_TIMEOUT: Duration = Duration::from_secs(35);
const SEND_TIMEOUT: Duration = Duration::from_secs(5);
const N1_CONTENT: &str = "application/vnd.3gpp.5gnas";
const CONTENT_ID: &str = "sms";

/// Why the UE does not get the message now.
#[derive(Debug, PartialEq, Eq)]
pub enum NotNow {
    /// It registers or is handed over, which takes a moment.
    Busy,
    /// It does not answer, or cannot be paged. What was the matter.
    NotReached(String),
    /// What was the matter.
    Failed(String),
}

/// Why a request to the AMF has no answer.
enum Unsent {
    /// The AMF did not get it, for sure.
    NotDelivered(String),
    Failed(String),
}

impl From<Unsent> for NotNow {
    fn from(unsent: Unsent) -> Self {
        match unsent {
            Unsent::NotDelivered(why) | Unsent::Failed(why) => Self::Failed(why),
        }
    }
}

pub struct Amfs {
    pub sbi: Arc<SbiContext>,
    pub oauth2: Option<Arc<OAuth2Client>>,
}

impl Amfs {
    /// Returns when the UE is connected. An idle one is paged.
    pub async fn reach(&self, amf_id: &str, supi: &str) -> Result<(), NotNow> {
        let supi = encode_query_value(supi);
        let path = format!("/namf-mt/v1/ue-contexts/{supi}/ue-reachind");
        let body = json!({"reachability": "REACHABLE"});
        let request = SbiRequest::post(path).with_body(body.to_string(), APPLICATION_JSON);
        let service = SbiServiceType::NamfMt;
        let response = self.send(amf_id, service, request, REACH_TIMEOUT).await?;
        match response.status {
            200 | 204 => Ok(()),
            _ => Err(refused("the UE is not reached", &response)),
        }
    }

    /// Send the CP message `n1` to the UE. With `last` the AMF need not keep the connection
    /// for another one.
    pub async fn transfer(
        &self,
        amf_id: &str,
        supi: &str,
        n1: Vec<u8>,
        last: bool,
    ) -> Result<(), NotNow> {
        let supi = encode_query_value(supi);
        let path = format!("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages");
        let body = json!({
            "n1MessageContainer": {
                "n1MessageClass": "SMS",
                "n1MessageContent": {"contentId": CONTENT_ID},
            },
            "lastMsgIndication": last,
        });
        let part = SbiPart::with_content(CONTENT_ID, N1_CONTENT, Bytes::from(n1));
        let request = SbiRequest::post(path)
            .with_body(body.to_string(), APPLICATION_JSON)
            .with_part(part);
        let service = SbiServiceType::NamfComm;
        let response = self.send(amf_id, service, request, SEND_TIMEOUT).await?;
        match response.status {
            200 | 202 => Ok(()),
            _ => Err(refused("the message is not sent", &response)),
        }
    }

    async fn send(
        &self,
        amf_id: &str,
        service: SbiServiceType,
        request: SbiRequest,
        timeout: Duration,
    ) -> Result<SbiResponse, NotNow> {
        match self
            .send_once(amf_id, service, request.clone(), timeout)
            .await
        {
            // It did not get there, so the UE does not get it twice.
            Err(Unsent::NotDelivered(_)) => {}
            done => return done.map_err(NotNow::from),
        }
        // The AMF can be at another address now. That one was forgotten.
        let again = self.send_once(amf_id, service, request, timeout).await;
        again.map_err(NotNow::from)
    }

    async fn send_once(
        &self,
        amf_id: &str,
        service: SbiServiceType,
        request: SbiRequest,
        timeout: Duration,
    ) -> Result<SbiResponse, Unsent> {
        let amf = self.amf(amf_id).await.map_err(Unsent::Failed)?;
        let Some((host, port)) = amf.endpoint_for(service) else {
            let name = service.to_name();
            return Err(Unsent::Failed(format!("the AMF has no {name}")));
        };
        let config = sbi_peer_client_config(&host, port)
            .with_connect_timeout(CONNECT_TIMEOUT)
            .with_request_timeout(timeout);
        // Another AMF does not have the UE.
        let of_ue = amf.id.clone();
        let is_it = move |nf: &NfInstance| same_nf_instance_id(&nf.id, &of_ue);
        let client = nextgcore_sbi::client::SbiClient::new(config);
        let mut client = client.with_failover_among(Arc::new(is_it));
        if let Some(oauth2) = self.oauth2.clone() {
            client = client.with_oauth2(oauth2, NfType::Amf);
        }
        match client.send_request(request).await {
            Ok(response) => Ok(response),
            Err(e) => {
                // It may be at another address now.
                self.sbi.remove_nf_instance(&amf.id).await;
                let why = format!("the AMF: {e}");
                Err(match e.is_undelivered() && !e.is_untried() {
                    true => Unsent::NotDelivered(why),
                    false => Unsent::Failed(why),
                })
            }
        }
    }

    /// The profile of the AMF with this NF instance ID.
    async fn amf(&self, amf_id: &str) -> Result<NfInstance, String> {
        if let Some(known) = self.sbi.get_nf_instance(amf_id).await {
            return Ok(known);
        }
        let found = tokio::time::timeout(SEARCH_TIMEOUT, self.discover(amf_id)).await;
        found.map_err(|_| format!("no answer of the NRF in {SEARCH_TIMEOUT:?}"))?
    }

    async fn discover(&self, amf_id: &str) -> Result<NfInstance, String> {
        let path = format!(
            "/nnrf-disc/v1/nf-instances?target-nf-type=AMF&requester-nf-type=SMSF\
             &target-nf-instance-id={}",
            encode_query_value(amf_id)
        );
        let found = nrf_answer(&self.sbi, &path).await?;
        let profiles = found["nfInstances"].as_array().into_iter().flatten();
        let amf = profiles
            .filter(|p| p["nfType"] == "AMF")
            .filter_map(|p| instance_of(p, NfType::Amf))
            .find(|amf| same_nf_instance_id(&amf.id, amf_id))
            .ok_or("the NRF does not list the AMF of the UE")?;
        let validity = search_result_validity(&found);
        self.sbi
            .add_nf_instance_with_validity(amf.clone(), validity)
            .await;
        Ok(amf)
    }
}

fn refused(what: &str, response: &SbiResponse) -> NotNow {
    let cause = cause(response).unwrap_or_default();
    match (response.status, cause.as_str()) {
        (409, "TEMPORARY_REJECT_REGISTRATION_ONGOING" | "TEMPORARY_REJECT_HANDOVER_ONGOING") => {
            NotNow::Busy
        }
        // UE_NOT_RESPONDING or UE_NOT_REACHABLE, for a message at another place in the body.
        (504, _) => NotNow::NotReached(format!("{what}: the AMF answered 504")),
        (status, _) => NotNow::Failed(format!("{what}: the AMF answered {status}")),
    }
}

#[cfg(test)]
#[path = "amf_tests.rs"]
mod tests;
