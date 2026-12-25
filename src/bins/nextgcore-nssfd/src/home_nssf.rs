//! The NSSF of the home PLMN, for a home-routed session (TS 23.502 §4.3.2.2.3.3).
//!
//! The NSSF of the serving PLMN asks the one of the PLMN of the SUPI for the slice
//! information of the home S-NSSAI. Its address is configured (`nssf.home_nssf`), or
//! the NRF names it. The answer is kept for [`ANSWER_LIFETIME`].

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use nextgcore_sbi::nf_addressing::{service_host, service_port};
use nextgcore_sbi::oauth::TokenPlmns;
use nextgcore_sbi::service_list;
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::uri_encode::encode_query_value;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::context::{snssai_to_json, PlmnId, SNssai};
use crate::nnssf_handler::NsSelectionParam;

/// How long an answer of a home NSSF is used without asking again (#2986). Neither
/// TS 23.502 nor TS 29.531 has a value: short enough that a slice that the home network
/// moved to another NRF is followed.
pub const ANSWER_LIFETIME: Duration = Duration::from_secs(300);

const SERVICE: &str = "nnssf-nsselection";

/// TS 29.531 §6.1.6.2.7 `NsiInformation`: only `nrfId` is mandatory (#2984).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NsiInformation {
    pub nrf_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsi_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nrf_nf_mgt_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nrf_access_token_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nrf_oauth2_required: Option<BTreeMap<String, bool>>,
}

impl NsiInformation {
    /// A slice instance of this NSSF's own configuration.
    pub fn own(nrf_id: &str, nsi_id: &str) -> Self {
        Self {
            nrf_id: nrf_id.to_string(),
            nsi_id: Some(nsi_id.to_string()),
            nrf_nf_mgt_uri: None,
            nrf_access_token_uri: None,
            nrf_oauth2_required: None,
        }
    }
}

/// The answers of home NSSFs. Only an answer makes an entry (#2986).
#[derive(Debug, Default)]
pub struct HomeAnswers {
    by_slice: HashMap<(PlmnId, SNssai), (Instant, NsiInformation)>,
}

impl HomeAnswers {
    /// The answer for `snssai` of `plmn`, unless it is too old at `now`.
    pub fn get(&self, plmn: &PlmnId, snssai: &SNssai, now: Instant) -> Option<NsiInformation> {
        self.by_slice
            .get(&(plmn.clone(), snssai.clone()))
            .filter(|(since, _)| now.saturating_duration_since(*since) < ANSWER_LIFETIME)
            .map(|(_, info)| info.clone())
    }

    /// Keep an answer that came at `now`. With `max` others the oldest goes.
    pub fn put(
        &mut self,
        plmn: &PlmnId,
        snssai: &SNssai,
        info: NsiInformation,
        now: Instant,
        max: usize,
    ) {
        let key = (plmn.clone(), snssai.clone());
        self.by_slice.remove(&key);
        while !self.by_slice.is_empty() && self.by_slice.len() >= max {
            let oldest = self
                .by_slice
                .iter()
                .min_by_key(|(_, (since, _))| *since)
                .map(|(key, _)| key.clone());
            oldest.and_then(|key| self.by_slice.remove(&key));
        }
        if max > 0 {
            self.by_slice.insert(key, (now, info));
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.by_slice.len()
    }
}

/// Why there is no answer of the home NSSF.
#[derive(Debug, PartialEq, Eq)]
pub enum HomeNssfError {
    /// It has no slice instance for the S-NSSAI (TS 29.531 §5.2.2.2.3 step 2b).
    SnssaiNotSupported,
    /// No NSSF is known for the home PLMN, or none gave a usable answer.
    Failed(String),
}

/// The address in a `nssf.home_nssf[].uri`: `http(s)://host[:port]`. The transport is
/// that of the SBI profile, as for the NRF.
pub fn configured_address(uri: &str) -> Option<(String, u16)> {
    let rest = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))?;
    if rest
        .trim_end_matches('/')
        .contains(['/', '?', '#', '@', ' '])
    {
        return None;
    }
    crate::parse_host_port(uri).filter(|(host, port)| !host.is_empty() && *port != 0)
}

/// Ask the NSSF of the home PLMN for the slice information of the home S-NSSAI, and
/// keep the answer.
pub async fn query(
    param: &NsSelectionParam,
    plmn: &PlmnId,
    snssai: &SNssai,
) -> Result<NsiInformation, HomeNssfError> {
    let mut addresses =
        crate::with_nssf_context(|c| c.home_nssf_addresses(plmn)).unwrap_or_default();
    if addresses.is_empty() {
        addresses = discover(param, plmn).await.map_err(HomeNssfError::Failed)?;
    }
    if addresses.is_empty() {
        return Err(HomeNssfError::Failed(format!(
            "no NSSF is configured or registered for the home PLMN {}-{}",
            plmn.mcc, plmn.mnc
        )));
    }
    let path = query_path(param, snssai);
    let plmns = token_plmns(param, plmn);
    let mut failure = String::new();
    for (host, port) in &addresses {
        // #1660: with an NRF-issued token scoped to NSSF, as for any other producer.
        let client = crate::peer_client(host, *port, NfType::Nssf, plmns.clone()).await;
        let response = match client.get(&path).await {
            Ok(response) => response,
            Err(e) => {
                failure = format!("the home NSSF cannot be asked: {e}");
                continue;
            }
        };
        let body: Value = response
            .http
            .content
            .as_deref()
            .and_then(|body| serde_json::from_str(body).ok())
            .unwrap_or_default();
        match response.status {
            200 => {
                let info = read_answer(&body).map_err(HomeNssfError::Failed)?;
                crate::with_nssf_context(|c| c.keep_home_answer(plmn, snssai, info.clone()));
                return Ok(info);
            }
            403 if body["cause"] == "SNSSAI_NOT_SUPPORTED" => {
                return Err(HomeNssfError::SnssaiNotSupported)
            }
            // Another one of the home PLMN may be able to answer.
            status => failure = format!("the home NSSF answered {status}"),
        }
    }
    Err(HomeNssfError::Failed(failure))
}

/// The PLMNs in the token request for a query to `home`: the serving PLMN is the one of the
/// TAI, and is left out when the consumer gave none.
fn token_plmns(param: &NsSelectionParam, home: &PlmnId) -> Option<TokenPlmns> {
    let sbi_plmn =
        |plmn: &PlmnId| serde_json::from_value(json!({"mcc": plmn.mcc, "mnc": plmn.mnc})).ok();
    let serving = param.tai.as_ref().and_then(|tai| sbi_plmn(&tai.plmn_id));
    TokenPlmns::between(serving, sbi_plmn(home)?)
}

/// `nsiInformation` of a home NSSF's answer. `nsiInformationList` is what an older
/// release of this NSSF sent.
fn read_answer(body: &Value) -> Result<NsiInformation, String> {
    let info = body
        .get("nsiInformation")
        .or_else(|| body.get("nsiInformationList")?.get(0))
        .ok_or("the answer of the home NSSF has no nsiInformation")?;
    serde_json::from_value::<NsiInformation>(info.clone())
        .map_err(|e| format!("the nsiInformation of the home NSSF cannot be read: {e}"))
        .and_then(|info| match info.nrf_id.is_empty() {
            true => Err("the nrfId of the home NSSF is empty".to_string()),
            false => Ok(info),
        })
}

/// The query to the home NSSF. `sNssai` is the S-NSSAI of the home PLMN (#2983, TS
/// 29.531 Table 6.1.6.2.11-1). No `home-plmn-id`: that is for an NSSF in the serving PLMN.
pub fn query_path(param: &NsSelectionParam, snssai: &SNssai) -> String {
    let slice = json!({
        "sNssai": snssai_to_json(snssai),
        "roamingIndication": crate::ROAMING_HOME_ROUTED
    });
    let mut query = format!(
        "nf-type={}",
        encode_query_value(param.nf_type.as_deref().unwrap_or("AMF"))
    );
    if let Some(nf_id) = &param.nf_id {
        query += &format!("&nf-id={}", encode_query_value(nf_id));
    }
    // #1660: percent-encoded, JSON cannot stand in a URI as it is.
    format!(
        "/nnssf-nsselection/v2/network-slice-information?{query}&slice-info-request-for-pdu-session={}",
        encode_query_value(&slice.to_string())
    )
}

/// The NSSFs of `plmn` that the NRF knows, the preferred one first. Asked at each query:
/// the answers are what is kept.
async fn discover(param: &NsSelectionParam, plmn: &PlmnId) -> Result<Vec<(String, u16)>, String> {
    let sbi = nextgcore_sbi::context::global_context();
    let Some(nrf_uri) = sbi.get_nrf_uri().await else {
        return Ok(Vec::new());
    };
    let (host, port) = crate::parse_host_port(&nrf_uri).ok_or("Invalid NRF URI")?;
    let list = |plmn: &PlmnId| {
        encode_query_value(&json!([{"mcc": plmn.mcc, "mnc": plmn.mnc}]).to_string())
    };
    let mut path = format!(
        "/nnrf-disc/v1/nf-instances?target-nf-type=NSSF&requester-nf-type=NSSF\
         &service-names={SERVICE}&target-plmn-list={}",
        list(plmn)
    );
    // The serving PLMN is this NSSF's own.
    if let Some(tai) = &param.tai {
        path += &format!("&requester-plmn-list={}", list(&tai.plmn_id));
    }
    let response = sbi
        .get_client(&host, port)
        .await
        .get(&path)
        .await
        .map_err(|e| format!("the NRF cannot be asked for the home NSSF: {e}"))?;
    if response.status != 200 {
        return Err(format!(
            "the NRF answered {} for the home NSSF",
            response.status
        ));
    }
    let answer: Value = response
        .http
        .content
        .as_deref()
        .and_then(|body| serde_json::from_str(body).ok())
        .ok_or("the NRF's answer for the home NSSF cannot be read")?;
    let own = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Nssf).to_string();
    Ok(addresses_of(&answer, plmn, &own))
}

/// The addresses of the NSSFs of `plmn` in a `SearchResult`, without this NSSF itself.
///
/// A profile has to name `plmn`: one without `plmnList` is of the PLMN of the NRF
/// (TS 29.510 Table 6.2.6.2.3-1), and an NRF gives it for each `target-plmn-list`.
fn addresses_of(answer: &Value, plmn: &PlmnId, own_id: &str) -> Vec<(String, u16)> {
    let of_plmn = |profile: &&Value| {
        profile["nfInstanceId"] != own_id
            && profile["plmnList"].as_array().is_some_and(|list| {
                list.iter()
                    .any(|p| p["mcc"] == plmn.mcc.as_str() && p["mnc"] == plmn.mnc.as_str())
            })
    };
    let mut profiles: Vec<&Value> = answer["nfInstances"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(of_plmn)
        .collect();
    profiles.sort_by_key(|profile| profile["priority"].as_u64().unwrap_or(u64::MAX));
    profiles
        .into_iter()
        .filter_map(|profile| {
            let service = service_list::services_of(profile)
                .into_iter()
                .find(|service| service["serviceName"] == SERVICE)?;
            let port = if service["scheme"] == "http" { 80 } else { 443 };
            Some((
                service_host(profile, Some(service))?,
                service_port(Some(service)).unwrap_or(port),
            ))
        })
        .collect()
}
