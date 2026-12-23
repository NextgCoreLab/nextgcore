//! Nnrf_NFDiscovery for another NWDAF, shared by the demos that consume an
//! NWDAF's service (`model_retrain`, `fl::server`).

use serde_json::Value;

/// The `SearchResult` (TS 29.510 §6.2.6.2.2) of an NWDAF discovering NWDAFs at
/// `nrf_uri`. `query` is what follows the target and requester NF types,
/// already percent-encoded; `what` names the search in an error.
pub async fn search_nwdafs(nrf_uri: &str, query: &str, what: &str) -> Result<Value, String> {
    let (_, _, nrf_base) = crate::notification_dispatcher::parse_notify_uri(nrf_uri)
        .ok_or_else(|| format!("invalid NRF URI {nrf_uri:?}"))?;
    let nrf = crate::notification_dispatcher::nrf_client(nrf_uri)
        .ok_or_else(|| format!("invalid NRF URI {nrf_uri:?}"))?;
    let disc = format!(
        "{}/nnrf-disc/v1/nf-instances?target-nf-type=NWDAF&requester-nf-type=NWDAF&{query}",
        nrf_base.trim_end_matches('/')
    );
    let resp = nrf
        .get(&disc)
        .await
        .map_err(|e| format!("{what} discovery at the NRF failed: {e}"))?;
    if resp.status != 200 {
        return Err(format!("{what} discovery answered {}", resp.status));
    }
    serde_json::from_str(resp.http.content.as_deref().unwrap_or(""))
        .map_err(|e| format!("{what} discovery answer is not JSON: {e}"))
}

/// Where the NF profile `inst` serves `service`: the service's first endpoint,
/// else the profile's address. `None` when it does not offer the service.
pub fn service_endpoint(inst: &Value, service: &str) -> Option<(String, u16)> {
    let service = inst
        .get("nfServices")
        .and_then(Value::as_array)?
        .iter()
        .find(|s| s.get("serviceName").and_then(Value::as_str) == Some(service))?;
    let ep = service
        .get("ipEndPoints")
        .and_then(Value::as_array)
        .and_then(|e| e.first());
    let host = ep
        .and_then(|e| e.get("ipv4Address"))
        .and_then(Value::as_str)
        .or_else(|| service.get("fqdn").and_then(Value::as_str))
        .or_else(|| {
            inst.get("ipv4Addresses")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
        })
        .or_else(|| inst.get("fqdn").and_then(Value::as_str))?;
    let port = ep
        .and_then(|e| e.get("port"))
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(80);
    Some((host.to_string(), port))
}
