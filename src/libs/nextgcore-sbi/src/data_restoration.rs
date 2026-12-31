//! Telling the consumers of a UDR or a UDM that it may have lost subscriber data
//! (TS 23.527 §6.7, #2979).
//!
//! Who wants to know says so in its NRF profile, with a default notification subscription
//! of the type [`NOTIFICATION_TYPE`] (TS 29.510 §6.1.6.2.4). [`Tell`] finds these consumers
//! at the NRF and sends each the notification once.

use std::collections::HashSet;
use std::time::Duration;

use serde_json::{json, Value};

use crate::callback::{Callback, CallbackUri};
use crate::client::SbiClient;
use crate::message::SbiRequest;
use crate::types::NfType;

/// The `notificationType` of TS 29.510 Table 6.1.6.3.4-1.
pub const NOTIFICATION_TYPE: &str = "DATA_RESTORATION_NOTIFICATION";

/// The entry for `defaultNotificationSubscriptions` of a consumer that is reached at
/// `callback_uri`.
pub fn default_subscription(callback_uri: &str) -> Value {
    json!({ "notificationType": NOTIFICATION_TYPE, "callbackUri": callback_uri })
}

/// Where the NF of `profile` wants the notification: a default subscription of the NF, or
/// of one of its services.
fn callback_uri(profile: &Value) -> Option<&str> {
    let services = profile["nfServices"].as_array().into_iter().flatten();
    let service_map = profile["nfServiceList"].as_object();
    let service_map = service_map.into_iter().flat_map(|map| map.values());
    std::iter::once(profile)
        .chain(services)
        .chain(service_map)
        .filter_map(|holder| holder["defaultNotificationSubscriptions"].as_array())
        .flatten()
        .filter(|sub| sub["notificationType"] == NOTIFICATION_TYPE)
        .find_map(|sub| sub["callbackUri"].as_str())
}

/// One notification, and which consumers have it.
pub struct Tell {
    /// The NF type of the sender.
    pub sender: NfType,
    /// The NF types that may consume the sender's data.
    pub consumers: &'static [NfType],
    pub callback: Callback,
    pub body: Value,
    /// The instance IDs of the consumers that answered.
    answered: HashSet<String>,
    /// The NF types without a consumer, once logged.
    missing: HashSet<&'static str>,
}

impl Tell {
    pub fn new(
        sender: NfType,
        consumers: &'static [NfType],
        callback: Callback,
        body: Value,
    ) -> Self {
        Self {
            sender,
            consumers,
            callback,
            body,
            answered: HashSet::new(),
            missing: HashSet::new(),
        }
    }

    /// Look the consumers up at the NRF at `nrf_uri` and send the notification to each that
    /// has not answered it yet. A refusal (4xx) is an answer. Returns how many are still to
    /// be told, or why the NRF did not name the consumers.
    pub async fn round(&mut self, nrf_uri: &str) -> Result<usize, String> {
        let mut found = Vec::new();
        for nf_type in self.consumers {
            let consumers = self.consumers_at(nrf_uri, *nf_type).await?;
            if let Some(line) = self.nobody(*nf_type, consumers.len()) {
                log::info!("{line}");
            }
            found.extend(consumers);
        }
        let mut open = 0;
        for (id, nf_type, uri) in found {
            if self.answered.contains(&id) {
                continue;
            }
            let who = format!("{} {id}", nf_type.to_str());
            match self.send(&uri).await {
                Ok(status) if status < 500 && !matches!(status, 408 | 429) => {
                    log::info!("{who} was told of the data loss: {status}");
                    self.answered.insert(id);
                }
                Ok(status) => {
                    log::warn!("{who} answered {status} to the data loss notification");
                    open += 1;
                }
                Err(e) => {
                    log::warn!("{who} was not told of the data loss: {e}");
                    open += 1;
                }
            }
        }
        Ok(open)
    }

    /// What to log when the NRF names none of `nf_type`: once, as each round looks again. That
    /// can be so on purpose, or because the profile does not admit the sender (#3999).
    fn nobody(&mut self, nf_type: NfType, found: usize) -> Option<String> {
        let nf_type = nf_type.to_str();
        (found == 0 && self.missing.insert(nf_type)).then(|| {
            let sender = self.sender.to_str();
            format!("The NRF names no {nf_type} to this {sender} that wants to know of a data loss")
        })
    }

    /// The instance ID, type and callback URI of each `nf_type` that has the subscription.
    async fn consumers_at(
        &self,
        nrf_uri: &str,
        nf_type: NfType,
    ) -> Result<Vec<(String, NfType, String)>, String> {
        let client = crate::owner_binding::nrf_client(nrf_uri).ok_or("invalid NRF URI")?;
        let request = SbiRequest::get("/nnrf-disc/v1/nf-instances")
            .with_param("target-nf-type", nf_type.to_str())
            .with_param("requester-nf-type", self.sender.to_str());
        let answer = client
            .send_request(request)
            .await
            .map_err(|e| format!("the NRF did not answer: {e}"))?;
        // An NRF may answer 404 when it has no such NF.
        if answer.status == 404 {
            return Ok(Vec::new());
        }
        if answer.status != 200 {
            return Err(format!("the NRF answered {}", answer.status));
        }
        let body = answer.http.content.as_deref().unwrap_or_default();
        let body: Value = serde_json::from_str(body)
            .map_err(|e| format!("the answer of the NRF does not parse: {e}"))?;
        let profiles = body["nfInstances"].as_array().into_iter().flatten();
        Ok(profiles
            .filter_map(|profile| {
                let id = profile["nfInstanceId"].as_str()?.to_ascii_lowercase();
                Some((id, nf_type, callback_uri(profile)?.to_string()))
            })
            .collect())
    }

    /// The status of the answer. The errors do not have the URI, which may have a token.
    async fn send(&self, uri: &str) -> Result<u16, String> {
        let to =
            CallbackUri::new(uri).map_err(|why| format!("its callback URI is {}", why.reason()))?;
        let client = SbiClient::new(
            to.client_config()
                .with_connect_timeout(Duration::from_secs(2))
                .with_request_timeout(Duration::from_secs(3)),
        );
        let answer = client
            .notify_json(self.callback, to.path(), &self.body)
            .await;
        client.close().await;
        answer.map(|a| a.status).map_err(|_| "no answer".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::restoration_peers::{RestorationPeers, Subscribes};

    const TYPES: &[NfType] = &[NfType::Udm, NfType::Nef];

    #[tokio::test]
    async fn each_consumer_with_the_subscription_is_told_once_2979() {
        crate::security::set_sbi_profile_override(crate::security::SbiProfile::Dev);
        let peers = RestorationPeers::start(&[
            ("UDM", "udm-1", Subscribes::InTheProfile),
            ("UDM", "udm-2", Subscribes::Not),
            ("NEF", "nef-1", Subscribes::InAService),
            ("NEF", "nef-2", Subscribes::InTheProfile),
            ("AMF", "amf-1", Subscribes::InTheProfile),
        ])
        .await;
        let body = json!({"recoveryTime": "2026-12-26T00:00:00Z"});
        let callback = Callback::NUDR_DATA_RESTORATION;
        let mut tell = Tell::new(NfType::Udr, TYPES, callback, body.clone());

        peers.nrf_fails(true);
        assert!(tell.round(&peers.uri).await.is_err());
        assert!(peers.told().is_empty());

        peers.nrf_fails(false);
        peers.answers("nef-1", 503);
        peers.answers("nef-2", 400);
        assert_eq!(tell.round(&peers.uri).await, Ok(1), "nef-1 is to be told");
        assert_eq!(peers.who(), ["nef-1", "nef-2", "udm-1"]);
        for told in peers.told() {
            assert_eq!(told.body, body);
            assert_eq!(
                told.callback,
                "Nudr_DataRepository_restorationNotification; apiversion=2"
            );
        }

        peers.answers("nef-1", 204);
        peers.add("UDM", "udm-3");
        assert_eq!(tell.round(&peers.uri).await, Ok(0));
        assert_eq!(tell.round(&peers.uri).await, Ok(0));
        let all = ["nef-1", "nef-1", "nef-2", "udm-1", "udm-3"];
        assert_eq!(peers.who(), all, "again only the one that failed");
    }

    #[test]
    fn a_type_without_a_consumer_is_logged_once_3999() {
        let callback = Callback::NUDR_DATA_RESTORATION;
        let mut tell = Tell::new(NfType::Udr, TYPES, callback, json!({}));
        assert_eq!(tell.nobody(NfType::Udm, 1), None);
        let line = "The NRF names no NEF to this UDR that wants to know of a data loss";
        assert_eq!(tell.nobody(NfType::Nef, 0).as_deref(), Some(line));
        assert_eq!(tell.nobody(NfType::Nef, 0), None);
        assert!(tell.nobody(NfType::Udm, 0).is_some());
    }

    #[tokio::test]
    async fn a_callback_uri_that_is_not_valid_is_not_logged_2979() {
        let callback = Callback::NUDR_DATA_RESTORATION;
        let tell = Tell::new(NfType::Udr, TYPES, callback, json!({}));
        for uri in ["", "/cb/secret", "ftp://nf/secret", "http://:x/secret"] {
            let error = tell.send(uri).await.expect_err(uri);
            assert_eq!(
                error,
                "its callback URI is not an absolute http or https URI"
            );
        }
    }

    #[tokio::test]
    async fn the_scheme_of_the_callback_uri_decides_on_tls_3666() {
        crate::test_support::the_scheme_decides_on_tls(|uri| async move {
            let callback = Callback::NUDR_DATA_RESTORATION;
            let tell = Tell::new(NfType::Udr, TYPES, callback, json!({}));
            assert!(tell.send(&uri).await.is_err(), "the consumer hangs up");
        })
        .await;
    }
}
