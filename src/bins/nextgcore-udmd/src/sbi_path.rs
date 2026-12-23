//! UDM SBI Path Functions
//!
//! Port of src/udm/sbi-path.c - SBI server and client path functions

use std::sync::atomic::{AtomicBool, Ordering};

use crate::context::{udm_self, NfProfileConfig};
use nextgcore_sbi::context::{global_context, NfInstance, NfService};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::types::{NfType, SbiServiceType};

/// SBI server configuration
#[derive(Debug, Clone)]
pub struct SbiServerConfig {
    /// Server address
    pub addr: String,
    /// Server port
    pub port: u16,
    /// TLS enabled
    pub tls_enabled: bool,
    /// TLS certificate path
    pub tls_cert: Option<String>,
    /// TLS key path
    pub tls_key: Option<String>,
}

impl Default for SbiServerConfig {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1".to_string(),
            port: 7777, // UDM default port
            tls_enabled: false,
            tls_cert: None,
            tls_key: None,
        }
    }
}

/// SBI server state
static SBI_RUNNING: AtomicBool = AtomicBool::new(false);

/// The Nudm services this UDM serves, with the API version each is defined at
/// and its `SbiServiceType`.
///
/// ONE list, consumed by both the typed self-instance built in [`udm_sbi_open`]
/// and the JSON NFProfile built by [`build_udm_nf_profile`]. Before #85 those
/// were two hand-written lists that disagreed: one advertised `nudm-sdm` at
/// `v1` and the other at `v2`, neither advertised the routed `nudm-ee` at all,
/// and which profile the NRF saw depended on the registration path taken.
///
/// #392 asked whether two registrations should exist at all. For this UDM the
/// answer is no and always was: there is exactly ONE registration, from
/// `app::register_with_nrf_id`, and #392 removed the dead second registration
/// FUNCTION that used to sit below this list. The list stays shared because the
/// self instance and the NFProfile are two RENDERINGS of one advertised surface,
/// not two registrations — keeping one list is what makes them unable to drift.
/// The only other caller of `register_with_nrf_id` is the issue #22 NES resume
/// path (`nes_driver.rs`), which is a deliberate RE-registration after a
/// suspend, not a startup duplicate.
///
/// The version per service is normative and easy to get wrong: TS 29.503 §6.1.1
/// says "The `<apiVersion>` shall be v2" for **Nudm_SDM** only; every other
/// Nudm service is v1.
///
/// The four Nudm services this UDM routes only to answer 501
/// (`nudm-niddau`, `nudm-rsds`, `nudm-ssau`, `nudm-ueid`; see
/// `app::route_nudm_unimplemented`) are deliberately absent: advertising a 501
/// makes a consumer discover the service, dial it and fail, where otherwise it
/// finds no producer and says so.
pub const UDM_ADVERTISED_SERVICES: [(&str, &str, SbiServiceType); 6] = [
    ("nudm-sdm", "v2", SbiServiceType::NudmSdm),
    ("nudm-uecm", "v1", SbiServiceType::NudmUecm),
    ("nudm-ueau", "v1", SbiServiceType::NudmUeau),
    ("nudm-ee", "v1", SbiServiceType::NudmEe),
    ("nudm-pp", "v1", SbiServiceType::NudmPp),
    ("nudm-mt", "v1", SbiServiceType::NudmMt),
];

/// Build the UDM's NFProfile for NRF registration (TS 29.510 §6.1.6.2.2).
///
/// The single source of truth for what this UDM advertises: the service list
/// comes from [`UDM_ADVERTISED_SERVICES`] and the operator knobs
/// (`heartBeatTimer`, `allowedNfTypes`) from [`NfProfileConfig`], so no caller
/// can advertise a different surface than another.
pub fn build_udm_nf_profile(
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    scheme: nextgcore_sbi::types::UriScheme,
    config: &NfProfileConfig,
) -> serde_json::Value {
    let services: Vec<serde_json::Value> = UDM_ADVERTISED_SERVICES
        .iter()
        .map(|(name, version, _)| {
            let mut service = serde_json::json!({
                "serviceInstanceId": format!("{nf_instance_id}-{name}"),
                "serviceName": name,
                "versions": [{
                    "apiVersionInUri": version,
                    // apiFullVersion must agree with the URI version, not lag it.
                    "apiFullVersion": format!("{}.0.0", version.trim_start_matches('v')),
                }],
                "scheme": scheme.as_str(),
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}]
            });
            // #1866: the NRF grants this service's token only to these types
            // (TS 29.510 Table 6.1.6.2.3-1), narrowed to the profile's below.
            if let Some(types) = crate::consumer_gate::service_allowed_nf_types(name) {
                service["allowedNfTypes"] = serde_json::json!(types);
            }
            service
        })
        .collect();
    let mut profile = nextgcore_sbi::nf_addressing::classify_profile_host(
        serde_json::json!({
            "nfInstanceId": nf_instance_id,
            "nfType": "UDM",
            "nfStatus": "REGISTERED",
            "ipv4Addresses": [sbi_addr],
            "nfServices": services,
            "allowedNfTypes": config.allowed_nf_types,
            "heartBeatTimer": config.heart_beat_timer,
        }),
        sbi_addr,
    );
    // #2570: the service's list prevails at the NRF, so an operator's narrower
    // `allowed_nf_types` has to reach each service.
    for name in nextgcore_sbi::nf_profiles::narrow_services_to_profile(&mut profile) {
        log::warn!("{name} is not registered: allowed_nf_types admits none of its consumers");
    }
    profile
}

/// Open SBI server and register with NRF
///
/// Port of udm_sbi_open()
pub async fn udm_sbi_open(config: Option<SbiServerConfig>) -> Result<(), String> {
    let config = config.unwrap_or_default();

    log::info!("Opening UDM SBI server on {}:{}", config.addr, config.port);

    // Build self NF instance for UDM
    let nf_instance_id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Udm).to_string();
    let mut nf_instance = NfInstance::new(&nf_instance_id, NfType::Udm);
    nextgcore_sbi::nf_addressing::set_instance_host(&mut nf_instance, &config.addr);

    // Register every Nudm service this UDM serves, from the shared table so the
    // self instance and the NRF profile cannot disagree (#85).
    for (name, version, service_type) in UDM_ADVERTISED_SERVICES {
        let mut service = NfService::new(name, service_type);
        service.versions = vec![version.to_string()];
        service.port = config.port;
        nf_instance.add_service(service);
    }
    nf_instance.heartbeat_interval = udm_self()
        .read()
        .map(|ctx| ctx.nf_profile_config().heart_beat_timer)
        .unwrap_or(10);

    // Store self NF instance in global SBI context.
    // #1479: awaited, not spawned, so it is in place when this returns: a
    // spawned write could still be pending when the first reader looked (pcfd
    // ran unregistered for its whole life on exactly that race).
    global_context().set_self_instance(nf_instance).await;

    SBI_RUNNING.store(true, Ordering::SeqCst);

    log::info!("UDM SBI server opened successfully (nf_instance_id={nf_instance_id})");
    Ok(())
}

// #392: a second NRF registration function, `udm_nrf_register`, used to live
// here. It PUT a full NFProfile to `/nnrf-nfm/v1/nf-instances/{id}` and NOTHING
// CALLED IT — the only reference outside its own body was the `pub use`
// re-export in `lib.rs`. The startup path is `app::run` -> `register_with_nrf`
// -> `register_with_nrf_id`, which is the one registration this UDM performs.
//
// Deleted rather than wired up: wiring it would create the very second PUT per
// startup that #392 exists to remove, and it would have raced
// `register_with_nrf_id` for last-writer-wins on the same `nfInstanceId` (#187
// made both paths share one id, so the second PUT overwrites rather than
// duplicating).
//
// `build_udm_nf_profile` above stays: it is the shared serialiser
// `app::build_udm_nf_profile` delegates to, and the ONE place the advertised
// service list is rendered.

/// Send NRF heartbeat (PATCH to NRF)
pub async fn udm_nrf_heartbeat(nrf_host: &str, nrf_port: u16) -> Result<(), String> {
    let sbi_ctx = global_context();
    let self_instance = sbi_ctx
        .get_self_instance()
        .await
        .ok_or("Self NF instance not initialized")?;

    let client = sbi_ctx.get_client(nrf_host, nrf_port).await;

    let path = format!("/nnrf-nfm/v1/nf-instances/{}", self_instance.id);

    let update = serde_json::json!([{
        "op": "replace",
        "path": "/nfStatus",
        "value": "REGISTERED"
    }, {
        "op": "replace",
        "path": "/load",
        "value": crate::context::get_ue_load()
    }]);

    let request = SbiRequest::patch(&path)
        .with_json_body(&update)
        .map_err(|e| format!("Failed to serialize heartbeat: {e}"))?;

    let response = client
        .send_request(request)
        .await
        .map_err(|e| format!("NRF heartbeat request failed: {e}"))?;

    if response.is_success() {
        log::debug!("NRF heartbeat OK (status={})", response.status);
        Ok(())
    } else {
        Err(format!(
            "NRF heartbeat failed with status {}",
            response.status
        ))
    }
}

/// Discover NF instances via NRF
///
/// Queries /nnrf-disc/v1/nf-instances?target-nf-type={type}
pub async fn udm_nrf_discover(
    nrf_host: &str,
    nrf_port: u16,
    target_nf_type: NfType,
) -> Result<Vec<NfInstance>, String> {
    let sbi_ctx = global_context();
    let _self_instance = sbi_ctx
        .get_self_instance()
        .await
        .ok_or("Self NF instance not initialized")?;

    let client = sbi_ctx.get_client(nrf_host, nrf_port).await;

    let target_type_str = match target_nf_type {
        NfType::Udr => "UDR",
        NfType::Ausf => "AUSF",
        NfType::Amf => "AMF",
        NfType::Smf => "SMF",
        _ => "UNKNOWN",
    };

    let request = SbiRequest::get("/nnrf-disc/v1/nf-instances")
        .with_param("target-nf-type", target_type_str)
        .with_param("requester-nf-type", "UDM");

    let response = client
        .send_request(request)
        .await
        .map_err(|e| format!("NRF discovery request failed: {e}"))?;

    if !response.is_success() {
        return Err(format!(
            "NRF discovery failed with status {}",
            response.status
        ));
    }

    // Parse discovered NF instances from response body
    let body = response
        .http
        .content
        .ok_or_else(|| "NRF discovery response has no body".to_string())?;
    let search_result: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| format!("Failed to parse NRF discovery response: {e}"))?;

    // #235: the SearchResult's validityPeriod bounds how long these profiles may
    // be selected; without it a cached peer was chosen for the process lifetime.
    let validity = nextgcore_sbi::context::search_result_validity(&search_result);

    let mut instances = Vec::new();
    if let Some(nf_instances) = search_result.get("nfInstances").and_then(|v| v.as_array()) {
        for nf_json in nf_instances {
            let id = nf_json
                .get("nfInstanceId")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let mut instance = NfInstance::new(&id, target_nf_type);

            // #1324: IPv4, IPv6 and FQDN alike.
            nextgcore_sbi::nf_addressing::read_instance_addresses(&mut instance, nf_json);

            // Cache discovered instance in SBI context, bounded by validityPeriod
            sbi_ctx
                .add_nf_instance_with_validity(instance.clone(), validity)
                .await;
            instances.push(instance);
        }
    }

    log::info!(
        "NRF discovery found {} {} instances",
        instances.len(),
        target_type_str
    );
    Ok(instances)
}

/// Discover ONE NF instance by id (TS 29.510 §6.2.3.2.3.1 `target-nf-instance-id`)
/// and cache it with its services, so a later request reaches the instance that
/// was asked for rather than any of its type (#1440: the AMF serving a UE).
///
/// Unlike [`udm_nrf_discover`], the profile's `nfServices` are read too, since
/// the caller needs a service endpoint, not only the instance address.
pub async fn udm_nrf_discover_instance(
    target_nf_type: NfType,
    nf_instance_id: &str,
) -> Result<(), String> {
    let sbi_ctx = global_context();
    let nrf_uri = sbi_ctx.get_nrf_uri().await.ok_or("no NRF configured")?;
    let (host, port, _) =
        parse_callback_uri(&nrf_uri).ok_or_else(|| format!("bad NRF URI {nrf_uri}"))?;
    let client = sbi_ctx.get_client(&host, port).await;
    let request = SbiRequest::get("/nnrf-disc/v1/nf-instances")
        .with_param("target-nf-type", target_nf_type.to_str())
        .with_param("requester-nf-type", "UDM")
        .with_param("target-nf-instance-id", nf_instance_id);
    let response = client
        .send_request(request)
        .await
        .map_err(|e| format!("NRF discovery request failed: {e}"))?;
    if !response.is_success() {
        return Err(format!("NRF discovery returned {}", response.status));
    }
    let result: serde_json::Value = response
        .http
        .content
        .as_deref()
        .and_then(|b| serde_json::from_str(b).ok())
        .ok_or("NRF discovery response is not JSON")?;
    let validity = nextgcore_sbi::context::search_result_validity(&result);
    let profile = result["nfInstances"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["nfInstanceId"] == nf_instance_id)
        .ok_or_else(|| format!("NRF knows no instance {nf_instance_id}"))?;
    let mut instance = NfInstance::new(nf_instance_id, target_nf_type);
    nextgcore_sbi::nf_addressing::read_instance_addresses(&mut instance, profile);
    for svc in profile["nfServices"].as_array().into_iter().flatten() {
        let Some(name) = svc["serviceName"].as_str() else {
            continue;
        };
        let Some(service_type) = SbiServiceType::from_name(name) else {
            continue;
        };
        let mut service = NfService::new(name, service_type);
        nextgcore_sbi::nf_addressing::read_service_addresses(&mut service, svc);
        if svc["scheme"] == "https" {
            service.scheme = nextgcore_sbi::types::UriScheme::Https;
        }
        instance.add_service(service);
    }
    sbi_ctx
        .add_nf_instance_with_validity(instance, validity)
        .await;
    Ok(())
}

// #235: `udm_nrf_deregister(nrf_host, nrf_port)` used to live here — a per-NF
// copy of NFDeregister that had NO caller, so udmd never actually deregistered
// despite owning the only client in the workspace. The one client is now
// `nextgcore_sbi::heartbeat::deregister_nf`, driven from `app.rs`'s shutdown
// path via `deregister_self()` and from the NES sleep path in `nes_driver.rs`.
// Keeping the local copy would have made three implementations of one DELETE.

/// Close SBI server
///
/// Port of udm_sbi_close(). The SBI clients and the NF-instance cache are cleared
/// before this returns. They used to be cleared from a detached task (#898), which
/// could run at any later point, so a caller could not tell when its cache entries
/// would vanish. In tests that wiped NF profiles another test had just registered.
pub async fn udm_sbi_close() {
    log::info!("Closing UDM SBI server");

    let sbi_ctx = global_context();
    sbi_ctx.clear_clients().await;
    sbi_ctx.clear_nf_instances().await;

    SBI_RUNNING.store(false, Ordering::SeqCst);

    log::info!("UDM SBI server closed");
}

/// Check if SBI server is running
pub fn udm_sbi_is_running() -> bool {
    SBI_RUNNING.load(Ordering::SeqCst)
}

/// Send SBI request to a specific NF instance by ID
///
/// Port of udm_sbi_send_request()
pub async fn udm_sbi_send_request(
    nf_instance_id: &str,
    request: SbiRequest,
) -> Result<SbiResponse, String> {
    let sbi_ctx = global_context();

    // Look up the NF instance to get its address
    let nf_instance = sbi_ctx
        .get_nf_instance(nf_instance_id)
        .await
        .ok_or_else(|| format!("NF instance not found: {nf_instance_id}"))?;

    let host = nf_instance
        .host()
        .ok_or_else(|| format!("NF instance {nf_instance_id} has no address"))?;

    // Determine port from first service or default
    let port = nf_instance.services.first().map(|s| s.port).unwrap_or(80);

    // #1659: a service request, so it carries the token when OAuth2 is on.
    let client = crate::app::peer_client(host, port, nf_instance.nf_type).await;

    log::debug!(
        "Sending SBI request to NF [{}] at {}:{} ({})",
        nf_instance_id,
        host,
        port,
        request.header.method
    );

    match client.send_request(request).await {
        Ok(response) => Ok(response),
        Err(e) => {
            // #235: a TRANSPORT failure is evidence the cached profile is wrong,
            // so drop it and let the next call re-discover. Deliberately not done
            // for an error STATUS: a 4xx/5xx means the peer answered, i.e. the
            // endpoint is live and the profile is fine.
            sbi_ctx.evict_nf_instance_on_failure(nf_instance_id).await;
            Err(format!("SBI request to {nf_instance_id} failed: {e}"))
        }
    }
}

/// The ONE agreement about the `UDR_SBI_ADDR` / `UDR_SBI_PORT` environment, for
/// tests (#308).
///
/// Declared beside the fallback below rather than inside `mod tests`, so a sibling
/// module that starts writing these variables reaches the same static instead of
/// declaring a second one. `app.rs` had three writers and no lock at all: each
/// pointed the fallback at its own mock UDR, and the fallback names ONE UDR for
/// every `nudr` query, so whoever wrote last owned every sibling's UDR traffic.
///
/// It covers readers as well as writers. `smfd`'s equivalent flake (#308's subject)
/// was a locked writer and an unlocked reader disagreeing about one variable, which
/// is not weaker protection than none — it is none, with a lock to look at.
#[cfg(test)]
pub(crate) static UDR_ENV_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Discover UDR and send a NUDR-DR request
///
/// Port of udm_sbi_discover_and_send() for UDR queries.
/// 1. Looks up cached UDR instances in SBI context
/// 2. If none found, returns error (caller should trigger NRF discovery first)
/// 3. Sends the request to the first available UDR
pub async fn udm_sbi_discover_and_send_nudr_dr(
    udm_ue_id: u64,
    stream_id: u64,
    request: SbiRequest,
) -> Result<SbiResponse, String> {
    let sbi_ctx = global_context();

    // Find UDR instances (from discovery cache or env var fallback)
    let udr_instances = sbi_ctx.find_nf_instances_by_type(NfType::Udr).await;

    // #235: remember WHICH cached profile was selected, so a transport failure
    // can evict that entry rather than leaving the consumer retrying a dead
    // endpoint. `None` on the env-var fallback path — there is no cache entry to
    // blame for a misconfigured environment variable.
    let selected_instance_id: Option<String>;

    let (host_str, port);
    if let Some(udr) = udr_instances.first() {
        selected_instance_id = Some(udr.id.clone());
        host_str = udr.host().ok_or("UDR has no address")?.clone();
        port = udr
            .find_service(SbiServiceType::NudrDr)
            .map(|s| s.port)
            .unwrap_or(80);
    } else {
        selected_instance_id = None;
        // Fallback: use UDR_SBI_ADDR/UDR_SBI_PORT env vars
        host_str = std::env::var("UDR_SBI_ADDR")
            .map_err(|_| "No UDR instance discovered and UDR_SBI_ADDR not set".to_string())?;
        port = std::env::var("UDR_SBI_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(7777);
        log::info!("Using UDR env var fallback: {host_str}:{port}");
    }

    // Attach an NRF-issued Bearer token to the Nudr_DataRepository call when
    // OAuth2 enforcement is on (Wave-6 H8 Phase A); pooled/no-op otherwise.
    let client = crate::app::peer_client(&host_str, port, NfType::Udr).await;

    log::debug!(
        "Sending NUDR-DR request for UE [{udm_ue_id}] stream [{stream_id}] to UDR at {host_str}:{port}"
    );

    match client.send_request(request).await {
        Ok(response) => Ok(response),
        Err(e) => {
            // #235: transport failure only — an error status means the UDR
            // answered, so its cached profile is still correct.
            if let Some(id) = selected_instance_id {
                sbi_ctx.evict_nf_instance_on_failure(&id).await;
            }
            Err(format!("NUDR-DR request to UDR failed: {e}"))
        }
    }
}

/// Build and send authentication subscription GET to UDR
///
/// Builds: GET /nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-subscription
pub async fn udm_nudr_dr_send_auth_subscription_get(
    supi: &str,
    udm_ue_id: u64,
    stream_id: u64,
) -> Result<SbiResponse, String> {
    let path = format!(
        "/nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-subscription"
    );
    let request = SbiRequest::get(&path);
    udm_sbi_discover_and_send_nudr_dr(udm_ue_id, stream_id, request).await
}

/// Build and send SQN update PATCH to UDR
///
/// Builds: PATCH /nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-subscription
pub async fn udm_nudr_dr_send_auth_subscription_patch(
    supi: &str,
    sqn_hex: &str,
    udm_ue_id: u64,
    stream_id: u64,
) -> Result<SbiResponse, String> {
    let path = format!(
        "/nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-subscription"
    );
    let patch_body = serde_json::json!([{
        "op": "replace",
        "path": "/sequenceNumber/sqn",
        "value": sqn_hex
    }]);
    let request = SbiRequest::patch(&path)
        .with_json_body(&patch_body)
        .map_err(|e| format!("Failed to serialize PATCH body: {e}"))?;

    udm_sbi_discover_and_send_nudr_dr(udm_ue_id, stream_id, request).await
}

/// The UDR path of `supi`'s provisioned data set `dataset`, or of the combined
/// `ProvisionedDataSets` when `dataset` is empty (TS 29.505
/// `/subscription-data/{ueId}/provisioned-data`). The combined form has no
/// trailing `/`: an empty path segment is refused by every SBI server (#1934).
fn provisioned_data_path(supi: &str, dataset: &str) -> String {
    if dataset.is_empty() {
        format!("/nudr-dr/v2/subscription-data/{supi}/provisioned-data")
    } else {
        format!("/nudr-dr/v2/subscription-data/{supi}/provisioned-data/{dataset}")
    }
}

/// Build and send provisioned data GET to UDR
///
/// Builds: GET /nudr-dr/v2/subscription-data/{supi}/provisioned-data/{dataset}
pub async fn udm_nudr_dr_send_provisioned_data_get(
    supi: &str,
    dataset: &str,
    udm_ue_id: u64,
    stream_id: u64,
) -> Result<SbiResponse, String> {
    let path = provisioned_data_path(supi, dataset);
    let request = SbiRequest::get(&path);
    udm_sbi_discover_and_send_nudr_dr(udm_ue_id, stream_id, request).await
}

/// Build and send provisioned data GET to UDR with forwarded query parameters (udmd-08).
///
/// Forwards standardised SDM query params (`plmn-id`, `dataset-names`,
/// `supported-features`, `single-nssai`) to the UDR so the response is
/// already scoped.
pub async fn udm_nudr_dr_send_provisioned_data_get_with_params(
    supi: &str,
    dataset: &str,
    params: &std::collections::HashMap<String, String>,
) -> Result<SbiResponse, String> {
    let path = provisioned_data_path(supi, dataset);
    let mut request = SbiRequest::get(&path);
    for (k, v) in params {
        request = request.with_param(k, v);
    }
    udm_sbi_discover_and_send_nudr_dr(0, 0, request).await
}

// ---------------------------------------------------------------------------
// UECM context-data persistence (Nudr_DataRepository, TS 29.505) — udmd-01/02
// ---------------------------------------------------------------------------

/// Build the UDR `context-data` URI for a resource under a SUPI.
///
/// `resource` is the path under `context-data/`, e.g. `amf-3gpp-access`,
/// `amf-non-3gpp-access`, `smsf-3gpp-access`, `ip-sm-gw`, `smf-registrations`
/// or `smf-registrations/{psi}` (TS 29.505 §5.2.2).
fn context_data_path(supi: &str, resource: &str) -> String {
    format!("/nudr-dr/v2/subscription-data/{supi}/context-data/{resource}")
}

/// GET a UECM `context-data` resource from UDR (#84 read-through, udmd-02
/// prior read).
///
/// Builds: `GET /nudr-dr/v2/subscription-data/{supi}/context-data/{resource}`
pub async fn udm_nudr_dr_send_context_get(
    supi: &str,
    resource: &str,
) -> Result<SbiResponse, String> {
    let path = context_data_path(supi, resource);
    udm_sbi_discover_and_send_nudr_dr(0, 0, SbiRequest::get(&path)).await
}

/// PUT a UECM `context-data` resource to UDR (udmd-01).
///
/// Builds: `PUT /nudr-dr/v2/subscription-data/{supi}/context-data/{resource}`
pub async fn udm_nudr_dr_send_context_put(
    supi: &str,
    resource: &str,
    body: &serde_json::Value,
) -> Result<SbiResponse, String> {
    let path = context_data_path(supi, resource);
    let request = SbiRequest::put(&path)
        .with_json_body(body)
        .map_err(|e| format!("Failed to serialize {resource} context: {e}"))?;
    udm_sbi_discover_and_send_nudr_dr(0, 0, request).await
}

/// PATCH a UECM `context-data` resource in UDR (udmd-05: purgeFlag /
/// modification).
///
/// Builds: `PATCH /nudr-dr/v2/subscription-data/{supi}/context-data/{resource}`
pub async fn udm_nudr_dr_send_context_patch(
    supi: &str,
    resource: &str,
    body: &serde_json::Value,
) -> Result<SbiResponse, String> {
    let path = context_data_path(supi, resource);
    let request = SbiRequest::patch(&path)
        .with_json_body(body)
        .map_err(|e| format!("Failed to serialize {resource} context patch: {e}"))?;
    udm_sbi_discover_and_send_nudr_dr(0, 0, request).await
}

/// DELETE a UECM context-data resource from UDR (udmd-01 deregistration).
///
/// Builds: `DELETE /nudr-dr/v2/subscription-data/{supi}/context-data/{resource}`
pub async fn udm_nudr_dr_send_context_delete(
    supi: &str,
    resource: &str,
) -> Result<SbiResponse, String> {
    let path = context_data_path(supi, resource);
    udm_sbi_discover_and_send_nudr_dr(0, 0, SbiRequest::delete(&path)).await
}

/// PUT an AuthEvent to the UDR authentication-status resource (udmd-09).
///
/// Builds: `PUT /nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-status`
pub async fn udm_nudr_dr_send_auth_status_put(
    supi: &str,
    body: &serde_json::Value,
) -> Result<SbiResponse, String> {
    let path =
        format!("/nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-status");
    let request = SbiRequest::put(&path)
        .with_json_body(body)
        .map_err(|e| format!("Failed to serialize auth status body: {e}"))?;
    udm_sbi_discover_and_send_nudr_dr(0, 0, request).await
}

// ---------------------------------------------------------------------------
// Generic subscription-data resources (Nudr_DataRepository, TS 29.505) — #85
// ---------------------------------------------------------------------------

/// Build the UDR `subscription-data` URI for a resource under a UE identifier.
///
/// `resource` is the path under `subscription-data/{ueId}/`, e.g.
/// `identity-data`, `pp-data` or `pp-data-store/{afInstanceId}`.
fn subscription_data_path(ue_id: &str, resource: &str) -> String {
    format!("/nudr-dr/v2/subscription-data/{ue_id}/{resource}")
}

/// GET a UDR `subscription-data` resource (#85: identity-data, pp-data, ...).
pub async fn udm_nudr_dr_send_subscription_data_get(
    ue_id: &str,
    resource: &str,
) -> Result<SbiResponse, String> {
    let path = subscription_data_path(ue_id, resource);
    udm_sbi_discover_and_send_nudr_dr(0, 0, SbiRequest::get(&path)).await
}

/// PUT a UDR `subscription-data` resource (#85: pp-data-store entries).
pub async fn udm_nudr_dr_send_subscription_data_put(
    ue_id: &str,
    resource: &str,
    body: &serde_json::Value,
) -> Result<SbiResponse, String> {
    let path = subscription_data_path(ue_id, resource);
    let request = SbiRequest::put(&path)
        .with_json_body(body)
        .map_err(|e| format!("Failed to serialize {resource}: {e}"))?;
    udm_sbi_discover_and_send_nudr_dr(0, 0, request).await
}

/// PATCH a UDR `subscription-data` resource (#85: pp-data provisioning).
pub async fn udm_nudr_dr_send_subscription_data_patch(
    ue_id: &str,
    resource: &str,
    body: &serde_json::Value,
) -> Result<SbiResponse, String> {
    let path = subscription_data_path(ue_id, resource);
    let request = SbiRequest::patch(&path)
        .with_json_body(body)
        .map_err(|e| format!("Failed to serialize {resource} patch: {e}"))?;
    udm_sbi_discover_and_send_nudr_dr(0, 0, request).await
}

/// DELETE a UDR `subscription-data` resource (#85: pp-data-store entries).
pub async fn udm_nudr_dr_send_subscription_data_delete(
    ue_id: &str,
    resource: &str,
) -> Result<SbiResponse, String> {
    let path = subscription_data_path(ue_id, resource);
    udm_sbi_discover_and_send_nudr_dr(0, 0, SbiRequest::delete(&path)).await
}

// ---------------------------------------------------------------------------
// Namf_MT client (#85 Nudm_MT QueryUeInfo, TS 29.518 §5.4.2.3)
// ---------------------------------------------------------------------------

/// `GET /namf-mt/v1/ue-contexts/{supi}?info-class=...` on the UE's serving AMF —
/// Namf_MT_ProvideDomainSelectionInfo (TS 29.518 §5.4.2.3).
///
/// Nudm_MT `QueryUeInfo` is a proxy operation: the UE information the consumer
/// asks for (T-ADS) lives in the AMF, not the UDM (TS 29.503 §5.10.2.2). AMF
/// selection therefore prefers the `amfInstanceId` recorded in the UE's UECM
/// registration — the AMF that is actually serving this UE — and falls back to a
/// cached AMF instance, then to the `AMF_SBI_ADDR`/`AMF_SBI_PORT` env vars
/// (mirrors the AUSF helpers above). Asking an arbitrary AMF would answer with
/// another AMF's view of a UE it does not serve.
pub async fn udm_amf_send_mt_ue_context_info(
    amf_instance_id: Option<&str>,
    supi: &str,
    info_class: &str,
) -> Result<SbiResponse, String> {
    let path = format!("/namf-mt/v1/ue-contexts/{supi}");
    let build_request = || SbiRequest::get(&path).with_param("info-class", info_class);

    if let Some(id) = amf_instance_id {
        if global_context().get_nf_instance(id).await.is_some() {
            return udm_sbi_send_request(id, build_request()).await;
        }
    }

    let sbi_ctx = global_context();
    let amf_instances = sbi_ctx.find_nf_instances_by_type(NfType::Amf).await;
    if let Some(amf) = amf_instances.first() {
        let host = amf.host().ok_or("AMF instance has no address")?;
        let port = amf.services.first().map(|s| s.port).unwrap_or(80);
        let client = crate::app::peer_client(host, port, NfType::Amf).await;
        return client
            .send_request(build_request())
            .await
            .map_err(|e| format!("Namf_MT request to AMF failed: {e}"));
    }

    let host = std::env::var("AMF_SBI_ADDR")
        .map_err(|_| "No AMF instance discovered and AMF_SBI_ADDR not set".to_string())?;
    let port: u16 = std::env::var("AMF_SBI_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(7777);
    let client = crate::app::peer_client(&host, port, NfType::Amf).await;
    client
        .send_request(build_request())
        .await
        .map_err(|e| format!("Namf_MT request to AMF failed: {e}"))
}

/// DELETE the UDR authentication-status resource for a SUPI (#84 `DeleteAuth`).
///
/// TS 29.503 §5.4.2.3.3: `DeleteAuth` removes the authentication result the UDM
/// stored on `ConfirmAuth`, which lives in the UDR
/// (`authentication-data/authentication-status`, TS 29.505 §6.3.3). The
/// collection form is addressed because the UDM stores one status per serving
/// network and an `authEventId` names the UDM's own resource, not a network.
///
/// Builds: `DELETE /nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-status`
pub async fn udm_nudr_dr_send_auth_status_delete(supi: &str) -> Result<SbiResponse, String> {
    let path =
        format!("/nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-status");
    udm_sbi_discover_and_send_nudr_dr(0, 0, SbiRequest::delete(&path)).await
}

/// Parse an absolute SBI callback URI into `(host, port, path)`.
///
/// Returns `None` for a relative URI (no scheme/authority) since a host cannot
/// be resolved — the caller treats that as a best-effort skip.
fn parse_callback_uri(uri: &str) -> Option<(String, u16, String)> {
    let (default_port, without_scheme) = if let Some(rest) = uri.strip_prefix("https://") {
        (443u16, rest)
    } else if let Some(rest) = uri.strip_prefix("http://") {
        (80u16, rest)
    } else {
        return None;
    };
    let (authority, path) = match without_scheme.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (without_scheme, "/".to_string()),
    };
    if authority.is_empty() {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().ok()?),
        None => (authority.to_string(), default_port),
    };
    Some((host, port, path))
}

/// POST a `DeregistrationData` to an old AMF's deregistration callback URI
/// (udmd-02, TS 29.503 §5.3.2.3.2). Best-effort: the caller logs failures and
/// does not fail the new registration.
pub async fn udm_sbi_send_dereg_notification(
    callback_uri: &str,
    body: &serde_json::Value,
) -> Result<SbiResponse, String> {
    udm_sbi_send_callback_notification(callback_uri, body).await
}

/// POST a notification body to an absolute `callbackReference` supplied by a
/// consumer.
///
/// Shared by the UECM dereg notification and by the SDM / EE producers (#83):
/// all three are "POST this JSON to the absolute URI the consumer gave us", and
/// having one implementation means a fix to the URI parsing or the client reaches
/// every notification the UDM sends.
pub async fn udm_sbi_send_callback_notification(
    callback_uri: &str,
    body: &serde_json::Value,
) -> Result<SbiResponse, String> {
    // A consumer's callback URI may carry its bearer token (the AMF's
    // dereg-notify, #789): errors, which are logged, name it redacted.
    let logged_uri = || nextgcore_sbi::log_redact::redact_last_segment(callback_uri);
    let (host, port, path) = parse_callback_uri(callback_uri).ok_or_else(|| {
        format!(
            "callback reference is not an absolute URI: {}",
            logged_uri()
        )
    })?;
    let client = global_context().get_client(&host, port).await;
    client
        .post_json(&path, body)
        .await
        .map_err(|e| format!("Notification POST to {} failed: {e}", logged_uri()))
}

// ---------------------------------------------------------------------------
// Nausf_SoRProtection client (Wave-6 F-04, TS 29.509 / TS 33.501 §6.14.2.1)
// ---------------------------------------------------------------------------

/// POST a `SorInfo` to the AUSF's Nausf_SoRProtection Protect custom operation
/// (`POST /nausf-sorprotection/v1/{supi}/ue-sor`, specs/TS29509_Nausf_SoRProtection.yaml:27).
///
/// AUSF selection (TS 33.501 §6.14.2.1 step 8 — "the AUSF that holds the latest
/// K_AUSF"): prefer the `ausf_instance_id` captured at authentication time;
/// fall back to a cached AUSF instance, then to the `AUSF_SBI_ADDR`/
/// `AUSF_SBI_PORT` env vars (mirrors the UDR fallback). When none resolves the
/// call errors and the caller withholds `sorInfo` (fail-closed).
pub async fn udm_ausf_send_sor_protect(
    supi: &str,
    ausf_instance_id: Option<&str>,
    sor_info: &serde_json::Value,
) -> Result<SbiResponse, String> {
    let path = format!("/nausf-sorprotection/v1/{supi}/ue-sor");
    let build_request = || {
        SbiRequest::post(&path)
            .with_json_body(sor_info)
            .map_err(|e| format!("Failed to serialize SorInfo: {e}"))
    };

    // 1. Prefer the AUSF that authenticated this UE (holds the latest KAUSF).
    if let Some(id) = ausf_instance_id {
        if global_context().get_nf_instance(id).await.is_some() {
            return udm_sbi_send_request(id, build_request()?).await;
        }
    }

    let sbi_ctx = global_context();

    // 2. Any cached AUSF instance discovered via NRF.
    let ausf_instances = sbi_ctx.find_nf_instances_by_type(NfType::Ausf).await;
    if let Some(ausf) = ausf_instances.first() {
        let host = ausf.host().ok_or("AUSF instance has no address")?;
        let port = ausf.services.first().map(|s| s.port).unwrap_or(80);
        let client = crate::app::peer_client(host, port, NfType::Ausf).await;
        return client
            .send_request(build_request()?)
            .await
            .map_err(|e| format!("Nausf_SoRProtection request to AUSF failed: {e}"));
    }

    // 3. Env-var fallback (matches the UDR env fallback pattern).
    let host = std::env::var("AUSF_SBI_ADDR")
        .map_err(|_| "No AUSF instance discovered and AUSF_SBI_ADDR not set".to_string())?;
    let port: u16 = std::env::var("AUSF_SBI_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(7777);
    let client = crate::app::peer_client(&host, port, NfType::Ausf).await;
    client
        .send_request(build_request()?)
        .await
        .map_err(|e| format!("Nausf_SoRProtection request to AUSF failed: {e}"))
}

// ---------------------------------------------------------------------------
// Nausf_UPUProtection client (Wave-6 F-05, TS 29.509 / TS 33.501 §6.15.2.1)
// ---------------------------------------------------------------------------

/// POST a `UpuInfo` to the AUSF's Nausf_UPUProtection Protect custom operation
/// (`POST /nausf-upuprotection/v1/{supi}/ue-upu`, specs/TS29509_Nausf_UPUProtection.yaml:27).
///
/// AUSF selection (TS 33.501 §6.15.2.1 — "the AUSF that holds the latest
/// K_AUSF"): prefer the `ausf_instance_id` captured at authentication time;
/// fall back to a cached AUSF instance, then to the `AUSF_SBI_ADDR`/
/// `AUSF_SBI_PORT` env vars (mirrors the SoR helper). When none resolves the
/// call errors and the caller withholds `upuInfo` (fail-closed).
pub async fn udm_ausf_send_upu_protect(
    supi: &str,
    ausf_instance_id: Option<&str>,
    upu_info: &serde_json::Value,
) -> Result<SbiResponse, String> {
    let path = format!("/nausf-upuprotection/v1/{supi}/ue-upu");
    let build_request = || {
        SbiRequest::post(&path)
            .with_json_body(upu_info)
            .map_err(|e| format!("Failed to serialize UpuInfo: {e}"))
    };

    // 1. Prefer the AUSF that authenticated this UE (holds the latest KAUSF).
    if let Some(id) = ausf_instance_id {
        if global_context().get_nf_instance(id).await.is_some() {
            return udm_sbi_send_request(id, build_request()?).await;
        }
    }

    let sbi_ctx = global_context();

    // 2. Any cached AUSF instance discovered via NRF.
    let ausf_instances = sbi_ctx.find_nf_instances_by_type(NfType::Ausf).await;
    if let Some(ausf) = ausf_instances.first() {
        let host = ausf.host().ok_or("AUSF instance has no address")?;
        let port = ausf.services.first().map(|s| s.port).unwrap_or(80);
        let client = crate::app::peer_client(host, port, NfType::Ausf).await;
        return client
            .send_request(build_request()?)
            .await
            .map_err(|e| format!("Nausf_UPUProtection request to AUSF failed: {e}"));
    }

    // 3. Env-var fallback (matches the SoR env fallback pattern).
    let host = std::env::var("AUSF_SBI_ADDR")
        .map_err(|_| "No AUSF instance discovered and AUSF_SBI_ADDR not set".to_string())?;
    let port: u16 = std::env::var("AUSF_SBI_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(7777);
    let client = crate::app::peer_client(&host, port, NfType::Ausf).await;
    client
        .send_request(build_request()?)
        .await
        .map_err(|e| format!("Nausf_UPUProtection request to AUSF failed: {e}"))
}

/// SBI transaction for tracking requests
#[derive(Debug, Clone)]
pub struct SbiXact {
    /// Transaction ID
    pub id: u64,
    /// Associated SBI object ID (e.g., udm_ue_id)
    pub sbi_object_id: u64,
    /// Associated stream ID for response
    pub assoc_stream_id: u64,
    /// Service type
    pub service_type: String,
    /// State for multi-step operations
    pub state: u32,
}

impl SbiXact {
    /// Create a new SBI transaction
    pub fn new(id: u64, sbi_object_id: u64, service_type: &str) -> Self {
        Self {
            id,
            sbi_object_id,
            assoc_stream_id: 0,
            service_type: service_type.to_string(),
            state: 0,
        }
    }
}

/// SBI server handle (placeholder)
pub struct SbiServer {
    config: SbiServerConfig,
}

impl SbiServer {
    /// Create a new SBI server
    pub fn new(config: SbiServerConfig) -> Self {
        Self { config }
    }

    /// Get server URI
    pub fn uri(&self) -> String {
        let scheme = if self.config.tls_enabled {
            "https"
        } else {
            "http"
        };
        format!(
            "{}://{}",
            scheme,
            nextgcore_sbi::uri_encode::uri_authority(&self.config.addr, self.config.port)
        )
    }
}

// #242 removed `send_sbi_response(stream_id, SbiResponse)` from here. It was a
// LOGGING PLACEHOLDER -- it formatted a debug line and returned, with a comment
// saying a real implementation would look up the stream and queue the response --
// and its only callers were `sbi_response.rs`'s error helpers, reached solely
// from the unreachable state-machine request path. So every error response that
// path appeared to send (400, 403, 404, 405, 504) went nowhere even in principle,
// which is a second, independent reason that path could not have served a request.
// `udmd`'s live responses are built and sent by `app.rs::udm_sbi_route` through
// `nextgcore_sbi`'s own server, which needs no such shim.

#[cfg(test)]
mod tests {
    use super::*;

    /// #1659, failure-path property 1 (a failed request applies nothing): when
    /// the token cannot be obtained, Namf_MT is not sent at all, not even bare.
    /// The caller gets the token error rather than a 401 from the AMF, and the
    /// gated AMF stand-in serves nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn a_failed_token_fetch_sends_nothing_1659() {
        use nextgcore_sbi::test_support::oauth2 as stand_in;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let sbi_ctx = global_context();
        for inst in sbi_ctx.find_nf_instances_by_type(NfType::Amf).await {
            sbi_ctx.remove_nf_instance(&inst.id).await;
        }
        let sk = nextgcore_sbi::oauth::generate_es256_key();
        let (_amf, amf_port, seen) =
            stand_in::oauth2_producer(&sk, NfType::Amf, |_| SbiResponse::with_status(200)).await;
        // Port 1 on loopback: nothing listens, so the token request fails.
        *crate::app::OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .expect("override") = Some(stand_in::oauth2_client_for(1, NfType::Udm));
        let mut instance = NfInstance::new("amf-1659-notoken", NfType::Amf);
        instance.ipv4_addresses.push("127.0.0.1".to_string());
        let mut svc = NfService::new("namf-mt", SbiServiceType::NamfMt);
        svc.port = amf_port;
        instance.add_service(svc);
        sbi_ctx
            .add_nf_instance_with_validity(instance, std::time::Duration::from_secs(3600))
            .await;

        let outcome = udm_amf_send_mt_ue_context_info(
            Some("amf-1659-notoken"),
            "imsi-001010000001659",
            "TADS",
        )
        .await;

        *crate::app::OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .expect("override") = None;
        sbi_ctx.remove_nf_instance("amf-1659-notoken").await;
        let err = outcome.expect_err("no token: the request must not be sent");
        assert!(
            err.contains("access token"),
            "the token error, not a 401: {err}"
        );
        assert!(seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
    }

    /// #1659, failure-path property 4 (both peers): Namf_MT against amfd's REAL
    /// Namf handler behind an OAuth2-required listener (nextgcore-sbi's gate,
    /// audience AMF), the receiving peer. With the token the AMF answers its own
    /// 404 for an unknown UE; without it the listener refuses 401.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn namf_mt_reaches_the_real_amf_handler_behind_its_oauth2_gate_1659() {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use nextgcore_sbi::test_support::oauth2 as stand_in;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        // #1771: the `AMF_SBI_*` fallback is reached only when NO AMF instance is
        // cached, and the NF-instance cache is process-global. The ee_amf and app
        // tests used to leave the AMFs they cached behind, pointing at servers that
        // were gone, so this test cleared them. #1822 item 6: they now remove their
        // own (`test_support::CachedNfCleanup`), so a leftover AMF here is a
        // sibling's leak, and it is named rather than cleared.
        let sbi_ctx = global_context();
        let leaked: Vec<String> = sbi_ctx
            .find_nf_instances_by_type(NfType::Amf)
            .await
            .into_iter()
            .map(|i| i.id)
            .collect();
        assert!(
            leaked.is_empty(),
            "AMF(s) a sibling test left cached: {leaked:?}"
        );
        nextgcore_amfd::test_support::init_context();
        let sk = nextgcore_sbi::oauth::generate_es256_key();
        let (_nrf, nrf_port) = stand_in::token_nrf(sk.clone()).await;
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let mut cfg = SbiServerConfig::new(addr).with_expected_audience_nf_type(NfType::Amf);
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(stand_in::jwks_for(&sk, stand_in::TEST_NRF_KID));
        let amf = SbiServer::on_listener(cfg, listener);
        amf.start(nextgcore_amfd::namf_request_handler)
            .await
            .expect("amfd Namf server starts");
        std::env::set_var("AMF_SBI_ADDR", "127.0.0.1");
        std::env::set_var("AMF_SBI_PORT", addr.port().to_string());
        let supi = "imsi-001010000001659";

        let bare = udm_amf_send_mt_ue_context_info(None, supi, "TADS").await;
        *crate::app::OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .expect("override") = Some(stand_in::oauth2_client_for(nrf_port, NfType::Udm));
        let tokened = udm_amf_send_mt_ue_context_info(None, supi, "TADS").await;
        *crate::app::OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .expect("override") = None;
        std::env::remove_var("AMF_SBI_ADDR");
        std::env::remove_var("AMF_SBI_PORT");

        assert_eq!(
            bare.map(|r| r.status),
            Ok(401),
            "the AMF's gate refuses a bare request"
        );
        assert_eq!(
            tokened.map(|r| r.status),
            Ok(404),
            "past the gate, amfd's handler answers for the unknown UE"
        );
    }

    /// #1659: with an outbound OAuth2 client installed, the Namf_MT and the
    /// Nausf SoR/UPU service requests carry the NRF-issued token on every route:
    /// the named instance (`udm_sbi_send_request`), a cached instance of the type,
    /// and the `*_SBI_ADDR` fallback. The stand-in AMF and AUSF are gated by
    /// nextgcore-sbi's own producer check (JWKS, audience AMF / AUSF), so a 200
    /// is a request that passed it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn namf_mt_and_nausf_requests_pass_oauth2_required_producers_1659() {
        use nextgcore_sbi::test_support::oauth2 as stand_in;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let sbi_ctx = global_context();
        for nf_type in [NfType::Amf, NfType::Ausf] {
            for inst in sbi_ctx.find_nf_instances_by_type(nf_type).await {
                sbi_ctx.remove_nf_instance(&inst.id).await;
            }
        }
        let sk = nextgcore_sbi::oauth::generate_es256_key();
        let (_nrf, nrf_port) = stand_in::token_nrf(sk.clone()).await;
        let ok = |_: &SbiRequest| SbiResponse::with_status(200);
        let (_amf, amf_port, amf_seen) = stand_in::oauth2_producer(&sk, NfType::Amf, ok).await;
        let (_ausf, ausf_port, ausf_seen) = stand_in::oauth2_producer(&sk, NfType::Ausf, ok).await;
        *crate::app::OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .expect("override") = Some(stand_in::oauth2_client_for(nrf_port, NfType::Udm));

        let supi = "imsi-001010000001659";
        let sor = serde_json::json!({ "ackInd": false });
        let upu = serde_json::json!({ "upuHeader": "00" });
        let status = |r: Result<SbiResponse, String>| r.map(|r| r.status);

        // 1. The `*_SBI_ADDR` fallback: nothing cached.
        std::env::set_var("AMF_SBI_ADDR", "127.0.0.1");
        std::env::set_var("AMF_SBI_PORT", amf_port.to_string());
        std::env::set_var("AUSF_SBI_ADDR", "127.0.0.1");
        std::env::set_var("AUSF_SBI_PORT", ausf_port.to_string());
        let fallback = (
            status(udm_amf_send_mt_ue_context_info(None, supi, "TADS").await),
            status(udm_ausf_send_sor_protect(supi, None, &sor).await),
            status(udm_ausf_send_upu_protect(supi, None, &upu).await),
        );
        for var in [
            "AMF_SBI_ADDR",
            "AMF_SBI_PORT",
            "AUSF_SBI_ADDR",
            "AUSF_SBI_PORT",
        ] {
            std::env::remove_var(var);
        }

        // 2. A cached instance of the type, and 3. that instance by its id.
        for (id, nf_type, name, svc_type, port) in [
            (
                "amf-1659",
                NfType::Amf,
                "namf-mt",
                SbiServiceType::NamfMt,
                amf_port,
            ),
            (
                "ausf-1659",
                NfType::Ausf,
                "nausf-sorprotection",
                SbiServiceType::NausfSorprotection,
                ausf_port,
            ),
        ] {
            let mut instance = NfInstance::new(id, nf_type);
            instance.ipv4_addresses.push("127.0.0.1".to_string());
            let mut svc = NfService::new(name, svc_type);
            svc.port = port;
            instance.add_service(svc);
            sbi_ctx
                .add_nf_instance_with_validity(instance, std::time::Duration::from_secs(3600))
                .await;
        }
        let cached = (
            status(udm_amf_send_mt_ue_context_info(None, supi, "TADS").await),
            status(udm_ausf_send_sor_protect(supi, None, &sor).await),
            status(udm_ausf_send_upu_protect(supi, None, &upu).await),
        );
        let named = (
            status(udm_amf_send_mt_ue_context_info(Some("amf-1659"), supi, "TADS").await),
            status(udm_ausf_send_sor_protect(supi, Some("ausf-1659"), &sor).await),
            status(udm_ausf_send_upu_protect(supi, Some("ausf-1659"), &upu).await),
        );

        *crate::app::OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .expect("override") = None;
        sbi_ctx.remove_nf_instance("amf-1659").await;
        sbi_ctx.remove_nf_instance("ausf-1659").await;

        let passed = (Ok(200), Ok(200), Ok(200));
        assert_eq!(
            fallback, passed,
            "the *_SBI_ADDR fallback must pass the gate"
        );
        assert_eq!(cached, passed, "a cached instance must pass the gate");
        assert_eq!(named, passed, "the named instance must pass the gate");
        assert_eq!(
            stand_in::bearer_requests(&amf_seen, "GET", "/namf-mt/v1/ue-contexts/"),
            3
        );
        assert_eq!(stand_in::bearer_requests(&ausf_seen, "POST", "/ue-sor"), 3);
        assert_eq!(stand_in::bearer_requests(&ausf_seen, "POST", "/ue-upu"), 3);
    }

    /// #235: a TRANSPORT failure to a cached NF must evict that cached profile,
    /// so the next call re-discovers instead of retrying an endpoint the NRF may
    /// already have replaced. This is the WIRING, not the library helper — the
    /// helper has its own tests in `nextgcore-sbi`, and a passing helper test says
    /// nothing about whether any caller invokes it.
    ///
    /// Port 1 on loopback is used rather than an allocated-then-dropped port:
    /// binding it needs root, so nothing can be listening and the refusal is
    /// deterministic with no port allocation to contend on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn transport_failure_evicts_the_cached_instance_by_id() {
        // The discovery cache is process-global and all three #235 tests below
        // seed `NfType::Udr` entries, so `.first()` in the by-type test could pick
        // up a sibling's profile. `CONTEXT_GUARD` is udmd's existing process-wide
        // test lock; poison-tolerant so one failing test does not turn its
        // siblings into misleading second failures.
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // The SBI profile defaults to Production, so `get_client` would build a
        // TLS client and fail loading /etc/nextgcore/tls/client.crt instead of
        // being refused by the port. That is still a transport failure, so the
        // eviction assertion would pass -- for the wrong reason, and only when
        // another test had not already forced Dev. Force it here so the failure
        // the test documents is the failure the test gets.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let sbi_ctx = global_context();
        let instance_id = "udmd-235-evict-by-id";

        let mut instance = NfInstance::new(instance_id, NfType::Udr);
        instance.ipv4_addresses.push("127.0.0.1".to_string());
        let mut svc = NfService::new("nudr-dr", SbiServiceType::NudrDr);
        svc.port = 1;
        instance.add_service(svc);
        sbi_ctx
            .add_nf_instance_with_validity(instance, std::time::Duration::from_secs(3600))
            .await;
        assert!(
            sbi_ctx.get_nf_instance(instance_id).await.is_some(),
            "precondition: the profile is cached and live"
        );

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            udm_sbi_send_request(instance_id, SbiRequest::get("/nudr-dr/v2/ping")),
        )
        .await
        .expect("the refused connection must not hang");
        assert!(result.is_err(), "connecting to a closed port must fail");

        assert!(
            sbi_ctx.get_nf_instance(instance_id).await.is_none(),
            "a transport failure must evict the cached profile"
        );
    }

    /// The same wiring on the by-type selection path (`find_nf_instances_by_type`
    /// then send), which resolves the UDR without being handed an ID. Kept as its
    /// own test because the two paths evict from different places: this one has to
    /// remember which instance it selected.
    ///
    /// `.first()` over a process-global map is order-dependent, and the two
    /// sibling tests here also seed `NfType::Udr` entries — this test DID pick up
    /// the by-id test's profile and evict that instead, intermittently, before the
    /// guard below was added. Do not remove the guard on the grounds that the IDs
    /// are distinct: distinctness was never the problem, the shared view was.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn transport_failure_evicts_the_selected_udr() {
        // The discovery cache is process-global and all three #235 tests below
        // seed `NfType::Udr` entries, so `.first()` in the by-type test could pick
        // up a sibling's profile. `CONTEXT_GUARD` is udmd's existing process-wide
        // test lock; poison-tolerant so one failing test does not turn its
        // siblings into misleading second failures.
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // See the sibling test: Dev profile so the failure is the refused
        // connection this test is about, not a missing TLS certificate.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let sbi_ctx = global_context();
        let instance_id = "udmd-235-evict-selected-udr";

        let mut instance = NfInstance::new(instance_id, NfType::Udr);
        instance.ipv4_addresses.push("127.0.0.1".to_string());
        let mut svc = NfService::new("nudr-dr", SbiServiceType::NudrDr);
        svc.port = 1;
        instance.add_service(svc);
        sbi_ctx
            .add_nf_instance_with_validity(instance, std::time::Duration::from_secs(3600))
            .await;

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            udm_sbi_discover_and_send_nudr_dr(1, 1, SbiRequest::get("/nudr-dr/v2/ping")),
        )
        .await
        .expect("the refused connection must not hang");
        assert!(result.is_err(), "connecting to a closed port must fail");

        assert!(
            sbi_ctx.get_nf_instance(instance_id).await.is_none(),
            "a transport failure must evict the UDR profile that was selected"
        );
    }

    /// #235: the discovery WIRING — a profile learned from the NRF must carry the
    /// SearchResult's `validityPeriod` into the cache, not be cached forever.
    ///
    /// Driven through the real `udm_nrf_discover` against a stub NRF, because the
    /// interesting failure is a discovery path that calls `add_nf_instance`
    /// (permanent) instead of `add_nf_instance_with_validity`. A library-level
    /// test cannot see that: the plain method still works, it is just the wrong
    /// one to call. `validityPeriod: 0` makes the assertion immediate and
    /// sleep-free.
    ///
    /// The other three discovery writers (`amfd`, `ausfd`, `nssfd`) have the same
    /// three lines and no equivalent test — see the spec's Ceilings section.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn discovery_honours_the_search_result_validity_period() {
        // The discovery cache is process-global and all three #235 tests below
        // seed `NfType::Udr` entries, so `.first()` in the by-type test could pick
        // up a sibling's profile. `CONTEXT_GUARD` is udmd's existing process-wide
        // test lock; poison-tolerant so one failing test does not turn its
        // siblings into misleading second failures.
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Dev profile: the stub NRF below is plain HTTP, and the default
        // Production profile would make the client attempt TLS against it.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let (addr_listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            addr_listener,
        );
        server
            .start(|_req: SbiRequest| async move {
                let body = serde_json::json!({
                    // The NRF says "do not cache this". Honouring it is the point.
                    "validityPeriod": 0,
                    "nfInstances": [{
                        "nfInstanceId": "udmd-235-validity-udr",
                        "nfType": "UDR",
                        "nfStatus": "REGISTERED",
                        "ipv4Addresses": ["127.0.0.1"],
                    }]
                });
                SbiResponse::ok().with_json_body(&body).unwrap()
            })
            .await
            .expect("stub NRF starts");

        let sbi_ctx = global_context();
        // `udm_nrf_discover` refuses to run without a self instance.
        sbi_ctx
            .set_self_instance(NfInstance::new("udmd-235-self", NfType::Udm))
            .await;

        let discovered = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            udm_nrf_discover("127.0.0.1", addr.port(), NfType::Udr),
        )
        .await
        .expect("discovery must not hang")
        .expect("discovery succeeds");
        assert_eq!(discovered.len(), 1, "the stub returned one profile");

        // Returned to the caller, but NOT selectable from the cache: a zero
        // validityPeriod means this answer was good for this call only.
        assert!(
            sbi_ctx
                .get_nf_instance("udmd-235-validity-udr")
                .await
                .is_none(),
            "a zero validityPeriod must not leave a selectable cache entry"
        );

        server.stop().await.expect("stub NRF stops");
    }

    #[test]
    fn test_sbi_server_config_default() {
        let config = SbiServerConfig::default();
        assert_eq!(config.addr, "127.0.0.1");
        assert_eq!(config.port, 7777);
        assert!(!config.tls_enabled);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn test_sbi_open_close() {
        // Closing clears the process-global NF-instance cache, which every test that
        // registers an NF profile relies on, so this runs under the same lock (#898).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        assert!(!udm_sbi_is_running());

        udm_sbi_open(None).await.unwrap();
        assert!(udm_sbi_is_running());

        udm_sbi_close().await;
        assert!(!udm_sbi_is_running());
    }

    /// #1479: the self instance is in place the moment `udm_sbi_open` returns.
    /// On the current-thread runtime nothing else runs until this task yields,
    /// so a spawned publication has deterministically not happened yet at the
    /// read. The sentinel keeps the real `nfInstanceId` but carries no services,
    /// which the instance `udm_sbi_open` builds always does.
    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn the_self_instance_is_published_before_udm_sbi_open_returns() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Udm).to_string();
        let ctx = global_context();
        ctx.set_self_instance(NfInstance::new(&id, NfType::Udm))
            .await;

        udm_sbi_open(None).await.expect("udm_sbi_open");
        // No yield between the open and this read.
        let published = ctx.get_self_instance().await.expect("self instance");
        udm_sbi_close().await;

        assert_eq!(published.id, id);
        assert!(
            !published.services.is_empty(),
            "the instance read straight after udm_sbi_open must be the one it built, \
             not whatever was there before"
        );
    }

    /// #898: the NF-instance cache is empty when `udm_sbi_close` returns, not at
    /// some later point. A current-thread runtime makes the old detached clear
    /// observable: the spawned task could not run before the assertion.
    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn close_clears_the_nf_cache_before_it_returns() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let instance_id = "udmd-898-close-clears";
        global_context()
            .add_nf_instance(NfInstance::new(instance_id, NfType::Ausf))
            .await;
        assert!(global_context()
            .get_nf_instance(instance_id)
            .await
            .is_some());

        udm_sbi_close().await;

        assert!(
            global_context()
                .get_nf_instance(instance_id)
                .await
                .is_none(),
            "the cache must be cleared by the time udm_sbi_close returns"
        );
    }

    #[test]
    fn test_sbi_server_uri() {
        let config = SbiServerConfig {
            addr: "192.168.1.1".to_string(),
            port: 8080,
            tls_enabled: false,
            tls_cert: None,
            tls_key: None,
        };
        let server = SbiServer::new(config);
        assert_eq!(server.uri(), "http://192.168.1.1:8080");
    }

    #[test]
    fn test_sbi_server_uri_tls() {
        let config = SbiServerConfig {
            addr: "192.168.1.1".to_string(),
            port: 8443,
            tls_enabled: true,
            tls_cert: Some("/path/to/cert".to_string()),
            tls_key: Some("/path/to/key".to_string()),
        };
        let server = SbiServer::new(config);
        assert_eq!(server.uri(), "https://192.168.1.1:8443");
    }

    #[test]
    fn test_sbi_xact() {
        let xact = SbiXact::new(1, 100, "nudm-ueau");
        assert_eq!(xact.id, 1);
        assert_eq!(xact.sbi_object_id, 100);
        assert_eq!(xact.service_type, "nudm-ueau");
        assert_eq!(xact.state, 0);
    }

    /// WSB-4: amfd now registers an ABSOLUTE deregCallbackUri (it was relative,
    /// which `parse_callback_uri` rejected -> the DeregistrationNotification
    /// round trip was broken). The absolute URI must parse; the old relative
    /// form must still be rejected (fail-closed, TS 29.503 §5.3.2.3.2 Uri).
    #[test]
    fn parse_callback_uri_accepts_absolute_amf_dereg_uri() {
        let uri = "http://127.0.0.1:7777/namf-callback/v1/imsi-001010000000001/dereg-notify";
        assert_eq!(
            parse_callback_uri(uri),
            Some((
                "127.0.0.1".to_string(),
                7777,
                "/namf-callback/v1/imsi-001010000000001/dereg-notify".to_string(),
            ))
        );
        // The pre-WSB-4 relative amfd URI is still rejected (no host to POST).
        assert_eq!(
            parse_callback_uri("/namf-callback/v1/imsi-001010000000001/dereg-notify"),
            None
        );
    }
}

/// #1324: the NFProfile carries its host where its type belongs (TS 29.510
/// §6.1.6.2.2): IPv4 in ipv4Addresses, IPv6 in ipv6Addresses, an FQDN as fqdn, and
/// the service ipEndPoints likewise.
#[cfg(test)]
mod tests_nf_profile_host_kind_1324 {
    use super::*;

    #[test]
    fn the_nf_profile_carries_its_host_by_type() {
        for host in nextgcore_sbi::nf_addressing::SAMPLE_HOSTS {
            let profile = build_udm_nf_profile(
                "id",
                host,
                7777,
                nextgcore_sbi::types::UriScheme::Http,
                &crate::context::NfProfileConfig::default(),
            );
            let problems =
                nextgcore_sbi::nf_addressing::profile_addressing_problems(&profile, host);
            assert!(problems.is_empty(), "{host}: {problems:?}\n{profile}");
        }
    }
}

/// #1791: the registered NFProfile advertises, in every `nfServices[].scheme`,
/// the scheme this NF's SBI listener serves (TS 29.510 §6.1.6.2.3
/// `NFService.scheme`). The listener follows the SBI security profile, so under
/// `production` that is `https` and under `dev` `http`. The listener config here
/// comes from `apply_sbi_security_policy`, the step `main` runs; `main` passes the
/// config's scheme in, and the nextgcore-sbi source guard
/// `every_nf_advertises_its_listener_scheme_1791` pins that wiring.
///
/// REVERT-VERIFIED: with the builder advertising `"http"` again, the production
/// case fails here.
#[cfg(test)]
mod tests_advertised_scheme_1791 {
    use super::*;
    use nextgcore_sbi::security::{SbiProfile, SbiSecurityPolicy, TlsPaths};

    #[test]
    fn the_nf_profile_advertises_the_listener_scheme_1791() {
        let dir = std::env::temp_dir().join(format!(
            "scheme-1791-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |n: &str| {
            let p = dir.join(n);
            std::fs::write(&p, "pem").unwrap();
            p.display().to_string()
        };
        let policy = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: file("nf.crt"),
                key: file("nf.key"),
                ca_cert: file("ca.crt"),
                client_cert: Some(file("client.crt")),
                client_key: Some(file("client.key")),
            },
            ..SbiSecurityPolicy::production()
        };
        let addr: std::net::SocketAddr = "127.0.0.1:7777".parse().unwrap();
        for (profile, want) in [(SbiProfile::Production, "https"), (SbiProfile::Dev, "http")] {
            let cfg = nextgcore_sbi::security::apply_sbi_security_policy(
                nextgcore_sbi::server::SbiServerConfig::new(addr),
                profile,
                &policy,
                nextgcore_sbi::types::NfType::Udm,
                "http://127.0.0.10:7777",
            )
            .expect("the profile applies");
            let nf_profile = build_udm_nf_profile(
                "udm-1791",
                "10.0.0.1",
                7777,
                cfg.scheme,
                &NfProfileConfig::default(),
            );
            let services = nf_profile["nfServices"].as_array().expect("nfServices");
            assert!(!services.is_empty(), "the profile offers services");
            for svc in services {
                assert_eq!(
                    svc["scheme"], want,
                    "under {profile:?}, {} must advertise the listener's scheme",
                    svc["serviceName"]
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
