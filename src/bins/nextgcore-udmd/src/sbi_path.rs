//! UDM SBI Path Functions
//!
//! Port of src/udm/sbi-path.c - SBI server and client path functions

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::context::{udm_self, NfProfileConfig};
use nextgcore_sbi::callback::CallbackUri;
use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::context::{global_context, NfInstance, NfService};
use nextgcore_sbi::delegated::{Producer, Wanted};
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::moved_consumer::{notify_consumer, Consumer};
use nextgcore_sbi::subscriber::{Subscriber, SUBSCRIPTION_DATA};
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
            service["allowedNfTypes"] = crate::consumer_gate::service_consumers(name).into();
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
    nextgcore_sbi::subscriber::with_info(profile, config.udm_info.clone())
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

/// The instance an NRF `NFProfile` describes, with its addresses and services.
/// `None` for a profile without an `nfInstanceId`.
fn instance_from_profile(profile: &serde_json::Value, nf_type: NfType) -> Option<NfInstance> {
    let id = profile["nfInstanceId"]
        .as_str()
        .filter(|id| !id.is_empty())?;
    let mut instance = NfInstance::new(id, nf_type);
    // #1324: IPv4, IPv6 and FQDN alike.
    nextgcore_sbi::nf_addressing::read_instance_addresses(&mut instance, profile);
    instance.subscriber_info = nextgcore_sbi::subscriber::of_profile(profile);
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
    Some(instance)
}

/// Why an NRF search has no result.
#[derive(Debug)]
enum SearchError {
    /// The NRF answered this request with a 4xx: it works, so it is not backed off.
    Refused(u16),
    /// No usable answer: transport failure, timeout, another status or a bad body.
    Failed(String),
    /// Nothing was sent: no NRF is configured, or it is backed off.
    NotAsked(String),
}

impl std::fmt::Display for SearchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(status) => write!(f, "the NRF answered {status}"),
            Self::Failed(why) | Self::NotAsked(why) => f.write_str(why),
        }
    }
}

/// One NFDiscover request (TS 29.510 §5.3.2.2): the instances of `target_nf_type`,
/// only `nf_instance_id` when given, and how long the answer may be cached (#235).
async fn nrf_search(
    nrf_host: &str,
    nrf_port: u16,
    target_nf_type: NfType,
    nf_instance_id: Option<&str>,
) -> Result<(Vec<NfInstance>, Duration), SearchError> {
    let result = nrf_answer(nrf_host, nrf_port, target_nf_type, nf_instance_id).await?;
    let validity = nextgcore_sbi::context::search_result_validity(&result);
    let instances = result["nfInstances"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| instance_from_profile(p, target_nf_type))
        .collect();
    Ok((instances, validity))
}

/// The `SearchResult` of the NRF for `target_nf_type`, or for its one `nf_instance_id`.
async fn nrf_answer(
    nrf_host: &str,
    nrf_port: u16,
    target_nf_type: NfType,
    nf_instance_id: Option<&str>,
) -> Result<serde_json::Value, SearchError> {
    let client = global_context().get_client(nrf_host, nrf_port).await;
    let mut request = SbiRequest::get("/nnrf-disc/v1/nf-instances")
        .with_param("target-nf-type", target_nf_type.to_str())
        .with_param("requester-nf-type", "UDM");
    if let Some(id) = nf_instance_id {
        request = request.with_param("target-nf-instance-id", id);
    }
    let response = client
        .send_request(request)
        .await
        .map_err(|e| SearchError::Failed(format!("NRF discovery request failed: {e}")))?;
    if (400..500).contains(&response.status) {
        return Err(SearchError::Refused(response.status));
    }
    if !response.is_success() {
        return Err(SearchError::Failed(format!(
            "NRF discovery returned {}",
            response.status
        )));
    }
    response
        .http
        .content
        .as_deref()
        .and_then(|b| serde_json::from_str(b).ok())
        .ok_or_else(|| SearchError::Failed("NRF discovery response is not JSON".to_string()))
}

/// The NF sets that the NRF lists the instance in (`nfSetIdList`, and the AMF Set of each
/// GUAMI of an AMF): asked now, as an instance can change its sets. None when the NRF does
/// not say.
pub(crate) async fn nf_sets_at_nrf(nf_type: NfType, nf_instance_id: &str) -> Vec<String> {
    let search = async {
        let (host, port) = nrf_endpoint().await.map_err(SearchError::NotAsked)?;
        nrf_answer(&host, port, nf_type, Some(nf_instance_id)).await
    };
    let Ok(answer) = bounded_search(search).await else {
        return Vec::new();
    };
    let is_it = |p: &&serde_json::Value| {
        let id = p["nfInstanceId"].as_str();
        id.is_some_and(|id| nextgcore_sbi::owner_binding::same_nf_instance_id(id, nf_instance_id))
    };
    let Some(profile) = answer["nfInstances"]
        .as_array()
        .and_then(|profiles| profiles.iter().find(is_it))
    else {
        return Vec::new();
    };
    let guamis = profile["amfInfo"]["guamiList"].as_array();
    let amf_sets = guamis.into_iter().flatten().filter_map(amf_set_of);
    let mut sets = NfInstance::set_ids_from_profile(profile);
    sets.extend(amf_sets);
    sets
}

/// The NF Set ID of the AMF Set that `guami` names (TS 23.003 §28.12).
pub(crate) fn amf_set_of(guami: &serde_json::Value) -> Option<String> {
    let plmn = &guami["plmnId"];
    let (mcc, mnc) = (plmn["mcc"].as_str()?, plmn["mnc"].as_str()?);
    let amf_id = guami["amfId"].as_str().filter(|id| id.len() == 6)?;
    // AMF Region ID (8 bits), AMF Set ID (10), AMF Pointer (6): TS 23.003 §2.10.1.
    let amf_id = u32::from_str_radix(amf_id, 16).ok()?;
    let (region, set) = (amf_id >> 16, (amf_id >> 6) & 0x3ff);
    let nid = match plmn["nid"].as_str() {
        Some(nid) => format!("nid{nid}."),
        None => String::new(),
    };
    Some(format!(
        "set{set:03x}-region{region:02x}.amfset.5gc.{nid}mnc{mnc:0>3}.mcc{mcc}"
    ))
}

/// The `(host, port)` of the configured NRF.
async fn nrf_endpoint() -> Result<(String, u16), String> {
    let nrf_uri = global_context()
        .get_nrf_uri()
        .await
        .ok_or("no NRF configured")?;
    let (host, port, _) =
        parse_callback_uri(&nrf_uri).ok_or_else(|| format!("bad NRF URI {nrf_uri}"))?;
    Ok((host, port))
}

/// Discover the instances of `target_nf_type` at the NRF and cache them for the
/// answer's `validityPeriod` (#235). The answer replaces the cached instances of the
/// type, so one the NRF no longer lists is not selected again (#664).
pub async fn udm_nrf_discover(
    nrf_host: &str,
    nrf_port: u16,
    target_nf_type: NfType,
) -> Result<Vec<NfInstance>, String> {
    discover_type(nrf_host, nrf_port, target_nf_type)
        .await
        .map_err(|e| e.to_string())
}

/// [`udm_nrf_discover`], with the kind of failure.
async fn discover_type(
    nrf_host: &str,
    nrf_port: u16,
    target_nf_type: NfType,
) -> Result<Vec<NfInstance>, SearchError> {
    let (instances, validity) = nrf_search(nrf_host, nrf_port, target_nf_type, None).await?;
    global_context()
        .replace_nf_instances(target_nf_type, instances.clone(), validity)
        .await;
    log::info!(
        "NRF discovery found {} {} instances",
        instances.len(),
        target_nf_type.to_str()
    );
    Ok(instances)
}

/// The instance `nf_instance_id` as the NRF has it, cached for later requests.
/// `Ok(None)` when the NRF answered and has no such instance, or refused the request, as it
/// does for an ID that is not a UUID.
async fn find_instance_at_nrf(
    target_nf_type: NfType,
    nf_instance_id: &str,
) -> Result<Option<NfInstance>, SearchError> {
    let (host, port) = nrf_endpoint().await.map_err(SearchError::NotAsked)?;
    let found = nrf_search(&host, port, target_nf_type, Some(nf_instance_id)).await;
    if let Err(SearchError::Refused(status)) = &found {
        log::warn!(
            "the NRF answered {status} to the lookup of one {} by its instance ID",
            target_nf_type.to_str()
        );
        return Ok(None);
    }
    let (instances, validity) = found?;
    let Some(instance) = instances.into_iter().find(|i| i.id == nf_instance_id) else {
        return Ok(None);
    };
    global_context()
        .add_nf_instance_with_validity(instance.clone(), validity)
        .await;
    Ok(Some(instance))
}

/// Discover ONE NF instance by id (TS 29.510 §6.2.3.2.3.1 `target-nf-instance-id`)
/// and cache it with its services, so a later request reaches the instance that
/// was asked for rather than any of its type (#1440: the AMF serving a UE).
pub async fn udm_nrf_discover_instance(
    target_nf_type: NfType,
    nf_instance_id: &str,
) -> Result<(), String> {
    find_instance_at_nrf(target_nf_type, nf_instance_id)
        .await
        .map_err(|e| e.to_string())?
        .map(|_| ())
        .ok_or_else(|| format!("NRF knows no instance {nf_instance_id}"))
}

/// The longest a request to a UDR or an AUSF waits for the NRF to name its target.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(2);

/// How long the NRF is not asked again after it failed, or for a type it has no instance of.
/// Without it every UDR request would wait for an NRF that is down before it uses
/// `UDR_SBI_ADDR`.
const DISCOVERY_BACK_OFF: Duration = Duration::from_secs(10);

/// What the NRF is not asked for now, and since when: an NRF endpoint that failed, or
/// a type of which it had no other instances than those known. Few entries: each ends after
/// [`DISCOVERY_BACK_OFF`].
static DISCOVERY_BACKED_OFF: Mutex<Vec<(String, Instant)>> = Mutex::new(Vec::new());

/// One discovery by type at a time: requests that find the cache empty together ask once.
static DISCOVERY_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn discovery_backed_off(key: &str) -> bool {
    let mut held = DISCOVERY_BACKED_OFF
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    held.retain(|(_, since)| since.elapsed() < DISCOVERY_BACK_OFF);
    held.iter().any(|(k, _)| k == key)
}

fn back_off_discovery(key: String) {
    let mut held = DISCOVERY_BACKED_OFF
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    held.retain(|(k, _)| *k != key);
    held.push((key, Instant::now()));
}

/// Run `search` against the NRF within [`DISCOVERY_TIMEOUT`], and not at all while the
/// NRF is backed off. A failure backs it off, and is logged here, once per back-off; an
/// answer, a 4xx too, does not.
async fn bounded_search<T>(
    search: impl std::future::Future<Output = Result<T, SearchError>>,
) -> Result<T, SearchError> {
    let (host, port) = nrf_endpoint().await.map_err(SearchError::NotAsked)?;
    let nrf = format!("{host}:{port}");
    if discovery_backed_off(&nrf) {
        return Err(SearchError::NotAsked(
            "the NRF failed a moment ago and is not asked again yet".to_string(),
        ));
    }
    let found = tokio::time::timeout(DISCOVERY_TIMEOUT, search)
        .await
        .unwrap_or_else(|_| Err(SearchError::Failed("NRF discovery timed out".to_string())));
    if let Err(SearchError::Failed(why)) = &found {
        log::warn!(
            "{why}; the NRF is not asked again for {} s",
            DISCOVERY_BACK_OFF.as_secs()
        );
        back_off_discovery(nrf);
    }
    found
}

/// The instances of `nf_type` that serve the `subscriber`: the cached ones that `usable`
/// accepts, else those the NRF lists now. Empty when there is no NRF, it fails or it has none.
async fn known_or_discovered(
    nf_type: NfType,
    subscriber: Subscriber<'_>,
    usable: impl Fn(&NfInstance) -> bool,
) -> Vec<NfInstance> {
    let ctx = global_context();
    // With the IDs of the usable ones, whomever they serve.
    let choose = |mut found: Vec<NfInstance>| {
        found.retain(|i| usable(i));
        let mut all: Vec<String> = found.iter().map(|i| i.id.clone()).collect();
        all.sort();
        found.retain(|i| subscriber.is_served_at(i));
        (found, all.join(" "))
    };
    let cached = || async { choose(ctx.find_nf_instances_by_type(nf_type).await) };
    let (found, _) = cached().await;
    if !found.is_empty() {
        return found;
    }
    let _turn = DISCOVERY_TURN.lock().await;
    let (found, all) = cached().await;
    if !found.is_empty() {
        return found;
    }
    let Ok((host, port)) = nrf_endpoint().await else {
        return Vec::new();
    };
    // A subscriber that no instance serves does not stop the search once one of them is gone.
    let key = |all: String| format!("{host}:{port} {} {all}", nf_type.to_str());
    if discovery_backed_off(&key(all.clone())) {
        return Vec::new();
    }
    match bounded_search(discover_type(&host, port, nf_type)).await {
        Ok(found) => {
            let (found, all) = choose(found);
            if found.is_empty() {
                back_off_discovery(key(all));
            }
            found
        }
        Err(SearchError::Refused(status)) => {
            log::warn!(
                "the NRF answered {status} to {} discovery",
                nf_type.to_str()
            );
            back_off_discovery(key(all));
            Vec::new()
        }
        // `bounded_search` logged a failure.
        Err(_) => Vec::new(),
    }
}

/// Register the SBI client's re-discovery (#664): a request that could not be delivered
/// to a cached UDR is sent once to another one the NRF lists. The AUSF is looked up too,
/// for one that came back at a new address; [`send_to_the_ues_ausf`] keeps such a
/// request at the same instance. Other types are left out: the UDM addresses an AMF as
/// the one that serves the UE, so no other AMF may stand in for it.
pub(crate) fn register_rediscovery_hook() {
    global_context().set_rediscovery_hook(std::sync::Arc::new(|nf_type, _service| {
        Box::pin(async move {
            // The UDM has no use for others, so there is nothing to ask again.
            if !matches!(nf_type, NfType::Udr | NfType::Ausf) {
                return true;
            }
            let Ok((host, port)) = nrf_endpoint().await else {
                return false;
            };
            let found = bounded_search(discover_type(&host, port, nf_type)).await;
            if let Err(e) = &found {
                log::debug!("Re-discovery of the {} failed: {e}", nf_type.to_str());
            }
            found.is_ok()
        })
    }));
}

/// `(host, port)` of `service` at `instance`, else of its first service.
fn instance_endpoint(instance: &NfInstance, service: SbiServiceType) -> Option<(String, u16)> {
    instance.endpoint_for(service).or_else(|| {
        let port = instance.services.first().map(|s| s.port).unwrap_or(80);
        Some((instance.host()?.clone(), port))
    })
}

/// `<nf>_SBI_ADDR` and `<nf>_SBI_PORT` (default 7777), the address an operator sets for
/// a set-up whose NRF does not name the peer.
fn env_endpoint(nf: &str) -> Option<(String, u16)> {
    let host = std::env::var(format!("{nf}_SBI_ADDR"))
        .ok()
        .filter(|h| !h.is_empty())?;
    let port = std::env::var(format!("{nf}_SBI_PORT"))
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(7777);
    Some((host, port))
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
            drop_unreached(nf_instance_id, &e).await;
            unanswered(&format!("SBI request to {nf_instance_id}"), e)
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

/// The UDR to send to: the one that the SCP finds, when it does the discovery (#2931).
/// Else a discovered one that has not just failed, else `UDR_SBI_ADDR`, else a discovered
/// one that did fail (#2773). With its instance ID when this UDM discovered it.
///
/// Only a UDR that has the data (#3599) and serves the `subscriber` (#3511). It is
/// an error when there are only others, also with `UDR_SBI_ADDR`: that is for a network whose
/// NRF names no UDR, and can be the address of one of them.
async fn resolve_udr(subscriber: Subscriber<'_>) -> Result<(Option<String>, Producer), String> {
    if nextgcore_sbi::delegated::delegates() {
        let wanted = Wanted::new(NfType::Udr, SbiServiceType::NudrDr);
        let wanted = subscriber.add_to(wanted);
        return Ok((None, Producer::Delegated(wanted)));
    }
    let ctx = global_context();
    let endpoint = |i: &NfInstance| instance_endpoint(i, SbiServiceType::NudrDr);
    let up = |i: &NfInstance| endpoint(i).is_some_and(|(h, p)| !ctx.endpoint_held_down(&h, p));
    let selected =
        |i: &NfInstance| endpoint(i).map(|(h, p)| (Some(i.id.clone()), Producer::At(h, p)));
    let found = known_or_discovered(NfType::Udr, subscriber, up).await;
    if let Some(udr) = found.first().and_then(selected) {
        return Ok(udr);
    }
    let known = ctx.find_nf_instances_by_type(NfType::Udr).await;
    let serving = known.iter().find(|i| subscriber.is_served_at(i));
    if serving.is_none() && !known.is_empty() {
        let of_anybody = Subscriber {
            data_set: subscriber.data_set,
            ..Default::default()
        };
        let why = match subscriber.data_set {
            Some(data_set) if !known.iter().any(|i| of_anybody.is_served_at(i)) => {
                format!("has the data set {data_set}")
            }
            _ => "serves the subscriber".to_string(),
        };
        let why = format!("none of the {} known UDRs {why}", known.len());
        log::warn!("{why}");
        return Err(why);
    }
    if let Some((host, port)) = env_endpoint("UDR") {
        log::debug!("no UDR discovered; using UDR_SBI_ADDR: {host}:{port}");
        return Ok((None, Producer::At(host, port)));
    }
    serving
        .and_then(selected)
        .ok_or_else(|| "No UDR instance discovered and UDR_SBI_ADDR not set".to_string())
}

/// The UE that a Nudr_DataRepository `uri` is about: the `{ueId}` of
/// `subscription-data/{ueId}` (TS 29.505). Nobody when it is about no UE.
fn subscriber_of(uri: &str) -> Subscriber<'_> {
    let path = uri.split('?').next().unwrap_or_default();
    let below = path.strip_prefix("/nudr-dr/v2/subscription-data/");
    let ue_id = below.and_then(|below| below.split('/').next());
    Subscriber::named(ue_id.unwrap_or_default())
}

/// Send a Nudr_DataRepository request to a UDR that serves the UE in its path
/// (`resolve_udr`).
pub async fn udm_sbi_discover_and_send_nudr_dr(
    udm_ue_id: u64,
    stream_id: u64,
    request: SbiRequest,
) -> Result<SbiResponse, String> {
    let uri = request.header.uri.clone();
    // On the heap: this is deep in the futures of most requests.
    let sent = send_nudr_dr_for(subscriber_of(&uri), udm_ue_id, stream_id, request);
    Box::pin(sent).await
}

/// Take the instance `id` out of the cache after a request to it that failed with `e`, so that
/// the next one asks the NRF where it is (#235). Not for a request that was not tried: an NRF
/// that has just started may not list the instance yet (#3967).
async fn drop_unreached(id: &str, e: &SbiError) {
    if !e.is_untried() {
        global_context().evict_nf_instance_on_failure(id).await;
    }
}

/// What a request without an answer is for the caller. One that was held back is one that the
/// producer refuses with 503: it did so with those before (TS 29.500 §6.4.2.1).
fn unanswered(what: &str, e: SbiError) -> Result<SbiResponse, String> {
    match e {
        SbiError::OverloadShed(why) => {
            log::warn!("{what} held back: {why}");
            Ok(SbiResponse::with_status(503))
        }
        e => Err(format!("{what} failed: {e}")),
    }
}

/// As [`udm_sbi_discover_and_send_nudr_dr`], for a request whose path does not name the
/// `subscriber`.
pub(crate) async fn send_nudr_dr_for(
    subscriber: Subscriber<'_>,
    udm_ue_id: u64,
    stream_id: u64,
    request: SbiRequest,
) -> Result<SbiResponse, String> {
    // The UDM reads and writes no other data (#3599).
    let subscriber = Subscriber {
        data_set: Some(SUBSCRIPTION_DATA),
        ..subscriber
    };

    // #235: the instance ID is kept so that a transport failure can evict its profile.
    let (selected_instance_id, udr) = resolve_udr(subscriber).await?;

    // Attach an NRF-issued Bearer token to the Nudr_DataRepository call when
    // OAuth2 enforcement is on (Wave-6 H8 Phase A); pooled/no-op otherwise.
    let client = crate::app::producer_client(&udr, NfType::Udr).await;
    // If it does not get there, another one that serves the subscriber may.
    let client = SbiClient::clone(&client).with_failover_among(subscriber.instances());

    log::debug!("Sending NUDR-DR request for UE [{udm_ue_id}] stream [{stream_id}] to UDR {udr:?}");

    match client.send_request(request).await {
        Ok(response) => Ok(response),
        Err(e) => {
            if let Some(id) = selected_instance_id {
                drop_unreached(&id, &e).await;
            }
            unanswered("NUDR-DR request to UDR", e)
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

/// Build and send SQN update PATCH to UDR. The UDR refuses it when its SQN is not
/// `read_hex` any more: then another UDM or request stored one (#2782).
///
/// Builds: PATCH /nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-subscription
pub async fn udm_nudr_dr_send_auth_subscription_patch(
    supi: &str,
    read_hex: &str,
    sqn_hex: &str,
    udm_ue_id: u64,
    stream_id: u64,
) -> Result<SbiResponse, String> {
    let path = format!(
        "/nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-subscription"
    );
    let path_of_sqn = "/sequenceNumber/sqn";
    let patch_body = serde_json::json!([
        { "op": "test", "path": path_of_sqn, "value": read_hex },
        { "op": "replace", "path": path_of_sqn, "value": sqn_hex },
    ]);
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
            .or_else(|e| unanswered("Namf_MT request to AMF", e));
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
        .or_else(|e| unanswered("Namf_MT request to AMF", e))
}

fn auth_status_path(supi: &str, serving_network_name: &str) -> String {
    format!(
        "/nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-status/\
         {serving_network_name}"
    )
}

/// GET the authentication status of `supi` in one serving network (TS 29.505 §5.2.24A).
pub async fn udm_nudr_dr_query_auth_status(
    supi: &str,
    serving_network_name: &str,
) -> Result<SbiResponse, String> {
    let path = auth_status_path(supi, serving_network_name);
    udm_sbi_discover_and_send_nudr_dr(0, 0, SbiRequest::get(&path)).await
}

/// DELETE the authentication status of `supi` in one serving network (TS 29.505
/// §5.2.24A), which `DeleteAuth` ends (TS 29.503 §5.4.2.3.3). That of another serving
/// network stays (#2787).
///
/// Builds: `DELETE /nudr-dr/v2/subscription-data/{supi}/authentication-data/authentication-status/{snn}`
pub async fn udm_nudr_dr_send_auth_status_delete(
    supi: &str,
    serving_network_name: &str,
) -> Result<SbiResponse, String> {
    let path = auth_status_path(supi, serving_network_name);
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

/// Whether a notification can be sent to `uri`: an absolute http or https URI.
pub(crate) fn is_callback_uri(uri: &str) -> bool {
    CallbackUri::new(uri).is_ok()
}

/// POST a notification body to an absolute `callbackReference` supplied by a
/// consumer.
///
/// Shared by the UECM dereg notification and by the SDM / EE producers (#83):
/// all three are "POST this JSON to the absolute URI the consumer gave us", and
/// having one implementation means a fix to the URI parsing or the client reaches
/// every notification the UDM sends.
///
/// `consumer` is the NF whose URI it is. When nobody is at the address, the notification goes
/// to the one in the profile of that NF (#4016).
pub async fn udm_sbi_send_callback_notification(
    callback: nextgcore_sbi::callback::Callback,
    callback_uri: &str,
    consumer: Option<&Consumer>,
    body: &serde_json::Value,
) -> Result<SbiResponse, String> {
    // A consumer's callback URI may carry its bearer token (the AMF's
    // dereg-notify, #789): errors, which are logged, name it redacted.
    let logged_uri = || nextgcore_sbi::log_redact::redact_last_segment(callback_uri);
    let to = CallbackUri::new(callback_uri)
        .map_err(|why| format!("the callback reference {} is {why}", logged_uri()))?;
    let client = |to: &CallbackUri| SbiClient::clone(&global_context().callback_client(to));
    notify_consumer(&to, consumer, callback, body, client)
        .await
        .map_err(|e| format!("Notification POST to {} failed: {e}", logged_uri()))
}

// ---------------------------------------------------------------------------
// Nausf_SoRProtection client (Wave-6 F-04, TS 29.509 / TS 33.501 §6.14.2.1)
// ---------------------------------------------------------------------------

/// The AUSF that holds the latest KAUSF of a UE (#2773; TS 33.501 §6.14.2.1, §6.15.2.1):
/// the one recorded at its authentication, from the cache or the NRF.
///
/// No other AUSF stands in for a recorded one: it has no KAUSF of the UE, or an older one
/// whose MAC the UE refuses. `AUSF_SBI_ADDR` is used only when the NRF cannot be asked. For
/// a UE with no recorded AUSF, here or in the UDR, the only AUSF there is can be
/// named, several cannot be told apart.
///
/// Returns the instance ID when it was discovered, and where `service` is reached.
async fn ausf_of_ue(
    ausf_instance_id: Option<&str>,
    service: SbiServiceType,
) -> Result<(Option<String>, String, u16), String> {
    let discovered = |ausf: NfInstance| {
        let (host, port) = instance_endpoint(&ausf, service)
            .ok_or_else(|| format!("AUSF {} has no address", ausf.id))?;
        Ok((Some(ausf.id), host, port))
    };
    let configured = |why: String| {
        env_endpoint("AUSF")
            .map(|(host, port)| (None, host, port))
            .ok_or_else(|| format!("{why}, and AUSF_SBI_ADDR is not set"))
    };
    let Some(id) = ausf_instance_id else {
        let mut found = known_or_discovered(NfType::Ausf, Subscriber::default(), |_| true).await;
        return match (found.len(), found.pop()) {
            (1, Some(ausf)) => discovered(ausf),
            (n, _) => configured(format!("no AUSF is recorded for the UE and {n} are known")),
        };
    };
    if let Some(ausf) = global_context().get_nf_instance(id).await {
        return discovered(ausf);
    }
    match bounded_search(find_instance_at_nrf(NfType::Ausf, id)).await {
        Ok(Some(ausf)) => discovered(ausf),
        Ok(None) => Err(format!(
            "AUSF {id}, which authenticated the UE, is not registered at the NRF"
        )),
        Err(e) => configured(format!("AUSF {id} could not be discovered ({e})")),
    }
}

/// The AUSF of `supi`'s last successful authentication as the UDR has it (TS 29.503
/// `AuthEvent.nfInstanceId`), for a UE this UDM has no record of (#2769).
async fn ausf_in_the_udr(supi: &str) -> Option<String> {
    let resource = "authentication-data/authentication-status";
    let resp = udm_nudr_dr_send_subscription_data_get(supi, resource)
        .await
        .ok()
        .filter(|resp| resp.is_success())?;
    let event: serde_json::Value = serde_json::from_str(resp.http.content.as_deref()?).ok()?;
    (event.get("success")?.as_bool()?)
        .then(|| event.get("nfInstanceId")?.as_str().map(String::from))?
}

/// Send a Nausf `service` request for `supi` to the AUSF that holds its KAUSF. An error
/// means the caller withholds the payload.
async fn send_to_the_ues_ausf(
    supi: &str,
    ausf_instance_id: Option<&str>,
    service: SbiServiceType,
    mut request: SbiRequest,
) -> Result<SbiResponse, String> {
    let stored = match ausf_instance_id {
        Some(id) => Some(id.to_string()),
        None => ausf_in_the_udr(supi).await,
    };
    let (instance_id, host, port) = ausf_of_ue(stored.as_deref(), service).await?;
    if let Some(id) = instance_id {
        // TS 29.500 §6.12: only this instance has the UE's KAUSF, so the client's
        // resend of an undelivered request (#664) may go to no other.
        request
            .http
            .set_routing_binding(format!("bl=nf-instance; nfinst={id}"));
    }
    crate::app::peer_client(&host, port, NfType::Ausf)
        .await
        .send_request(request)
        .await
        .map_err(|e| format!("{} request to the AUSF failed: {e}", service.to_name()))
}

/// POST a `SorInfo` to the Nausf_SoRProtection Protect operation of the UE's AUSF
/// (`POST /nausf-sorprotection/v1/{supi}/ue-sor`, TS 33.501 §6.14.2.1).
pub async fn udm_ausf_send_sor_protect(
    supi: &str,
    ausf_instance_id: Option<&str>,
    sor_info: &serde_json::Value,
) -> Result<SbiResponse, String> {
    let request = SbiRequest::post(format!("/nausf-sorprotection/v1/{supi}/ue-sor"))
        .with_json_body(sor_info)
        .map_err(|e| format!("Failed to serialize SorInfo: {e}"))?;
    send_to_the_ues_ausf(
        supi,
        ausf_instance_id,
        SbiServiceType::NausfSorprotection,
        request,
    )
    .await
}

// ---------------------------------------------------------------------------
// Nausf_UPUProtection client (Wave-6 F-05, TS 29.509 / TS 33.501 §6.15.2.1)
// ---------------------------------------------------------------------------

/// POST a `UpuInfo` to the Nausf_UPUProtection Protect operation of the UE's AUSF
/// (`POST /nausf-upuprotection/v1/{supi}/ue-upu`, TS 33.501 §6.15.2.1).
pub async fn udm_ausf_send_upu_protect(
    supi: &str,
    ausf_instance_id: Option<&str>,
    upu_info: &serde_json::Value,
) -> Result<SbiResponse, String> {
    let request = SbiRequest::post(format!("/nausf-upuprotection/v1/{supi}/ue-upu"))
        .with_json_body(upu_info)
        .map_err(|e| format!("Failed to serialize UpuInfo: {e}"))?;
    send_to_the_ues_ausf(
        supi,
        ausf_instance_id,
        SbiServiceType::NausfUpuprotection,
        request,
    )
    .await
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
        let kept = sbi_ctx.remove_nf_instance("amf-1659-notoken").await;
        assert!(kept.is_some(), "it says nothing of the AMF (#3967)");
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
        // #2773: UDR_SBI_ADDR comes before a UDR that has just failed.
        let _udr_env = UDR_ENV_TEST_LOCK.lock().await;
        std::env::remove_var("UDR_SBI_ADDR");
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

    /// Without a token nothing is sent, and the UDR stays known: the first request after the
    /// NRF gives tokens again gets there, with no discovery (#3967).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn a_udr_stays_known_while_there_is_no_token_for_it_3967() {
        use nextgcore_sbi::test_support::oauth2 as stand_in;
        let _udr_env = UDR_ENV_TEST_LOCK.lock().await;
        std::env::remove_var("UDR_SBI_ADDR");
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let sbi_ctx = global_context();
        for inst in sbi_ctx.find_nf_instances_by_type(NfType::Udr).await {
            sbi_ctx.remove_nf_instance(&inst.id).await;
        }
        let sk = nextgcore_sbi::oauth::generate_es256_key();
        let (_udr, port, seen) =
            stand_in::oauth2_producer(&sk, NfType::Udr, |_| SbiResponse::with_status(200)).await;
        let mut instance = NfInstance::new("udr-3967", NfType::Udr);
        instance.ipv4_addresses.push("127.0.0.1".to_string());
        let mut service = NfService::new("nudr-dr", SbiServiceType::NudrDr);
        service.port = port;
        instance.add_service(service);
        let hour = std::time::Duration::from_secs(3600);
        sbi_ctx.add_nf_instance_with_validity(instance, hour).await;

        let nrf = |port| {
            *crate::app::OAUTH2_CLIENT_TEST_OVERRIDE
                .write()
                .expect("override") = Some(stand_in::oauth2_client_for(port, NfType::Udm));
        };
        let read = || {
            let path = "/nudr-dr/v2/subscription-data/imsi-001010000003967/context-data";
            udm_sbi_discover_and_send_nudr_dr(1, 1, SbiRequest::get(path))
        };
        nrf(1); // Nothing listens there.
        let without = read().await;
        let (_nrf, nrf_port) = stand_in::token_nrf(sk).await;
        nrf(nrf_port);
        let with = read().await;
        *crate::app::OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .expect("override") = None;
        sbi_ctx.remove_nf_instance("udr-3967").await;

        assert!(without.is_err_and(|e| e.contains("access token")));
        assert_eq!(with.expect("sent").status, 200);
        assert_eq!(seen.lock().unwrap_or_else(|e| e.into_inner()).len(), 1);
    }

    /// A stand-in NRF whose NFDiscover answers from `peers` (`instance ID`, NF type,
    /// service, port), by type and by `target-nf-instance-id`, and counts its requests.
    async fn discovery_nrf(
        peers: Vec<(&'static str, &'static str, &'static str, u16)>,
    ) -> (
        nextgcore_sbi::server::SbiServer,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = asked.clone();
        server
            .start(move |req: SbiRequest| {
                count.fetch_add(1, Ordering::SeqCst);
                let param = |n: &str| req.http.params.get(n).cloned();
                let (nf_type, id) = (param("target-nf-type"), param("target-nf-instance-id"));
                let refused = match id.as_deref() {
                    Some("not-a-uuid") => Some(400),
                    Some("nrf-fails") => Some(500),
                    _ => None,
                };
                let found: Vec<_> = peers
                    .iter()
                    .filter(|p| nf_type.as_deref() == Some(p.1))
                    .filter(|p| id.as_deref().is_none_or(|id| id == p.0))
                    .map(|(id, nf_type, service, port)| {
                        serde_json::json!({
                            "nfInstanceId": id, "nfType": nf_type, "nfStatus": "REGISTERED",
                            "ipv4Addresses": ["127.0.0.1"],
                            "nfServices": [
                                // Not the service asked for: its port must not be taken.
                                {"serviceName": "nausf-auth", "scheme": "http",
                                 "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": 1}]},
                                {"serviceName": service, "scheme": "http",
                                 "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": port}]},
                            ],
                        })
                    })
                    .collect();
                async move {
                    if let Some(status) = refused {
                        return SbiResponse::with_status(status);
                    }
                    SbiResponse::ok()
                        .with_json_body(
                            &serde_json::json!({"validityPeriod": 3600, "nfInstances": found}),
                        )
                        .unwrap()
                }
            })
            .await
            .expect("stand-in NRF starts");
        global_context().set_nrf_uri(format!("http://{addr}")).await;
        (server, asked)
    }

    /// A peer that answers every request `status`; returns its port.
    async fn answering_peer(status: u16) -> (nextgcore_sbi::server::SbiServer, u16) {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(addr),
            listener,
        );
        server
            .start(move |_: SbiRequest| async move { SbiResponse::with_status(status) })
            .await
            .expect("peer starts");
        (server, addr.port())
    }

    async fn forget_udrs_and_ausfs() {
        let ctx = global_context();
        for nf_type in [NfType::Udr, NfType::Ausf] {
            for i in ctx.find_nf_instances_by_type(nf_type).await {
                ctx.remove_nf_instance(&i.id).await;
            }
        }
    }

    /// The process-wide NRF URI cannot be unset: leave it at a port that refuses.
    async fn leave_no_nrf() {
        global_context()
            .set_nrf_uri(format!(
                "http://127.0.0.1:{}",
                nextgcore_sbi::test_support::refused_port()
            ))
            .await;
    }

    /// #2773: SoR and UPU protection are asked of the AUSF that authenticated the UE, found
    /// at the NRF with nothing cached and no `AUSF_SBI_ADDR`. No other AUSF stands in for
    /// it, neither when the NRF does not know it nor when it cannot be reached.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn the_ausf_of_the_ue_is_found_at_the_nrf_2773() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        register_rediscovery_hook();
        forget_udrs_and_ausfs().await;
        let (_a, port_a) = answering_peer(201).await;
        let (_b, port_b) = answering_peer(202).await;
        let dead = nextgcore_sbi::test_support::refused_port();
        let (_nrf, _) = discovery_nrf(vec![
            ("ausf-2773-a", "AUSF", "nausf-sorprotection", port_a),
            ("ausf-2773-b", "AUSF", "nausf-sorprotection", port_b),
            ("ausf-2773-dead", "AUSF", "nausf-sorprotection", dead),
            ("ausf-2773-u", "AUSF", "nausf-upuprotection", port_b),
        ])
        .await;
        let body = serde_json::json!({});
        let supi = "imsi-001010000002773";
        let mut sor = Vec::new();
        for id in [
            "ausf-2773-b",
            "ausf-2773-a",
            "ausf-2773-dead",
            "ausf-2773-gone",
        ] {
            let answer = udm_ausf_send_sor_protect(supi, Some(id), &body).await;
            sor.push(answer.ok().map(|r| r.status));
        }
        let upu = udm_ausf_send_upu_protect(supi, Some("ausf-2773-u"), &body).await;
        // Several AUSFs and none recorded: which one has the KAUSF is not known.
        let unrecorded = udm_ausf_send_sor_protect(supi, None, &body).await;
        leave_no_nrf().await;
        forget_udrs_and_ausfs().await;

        assert_eq!(sor, [Some(202), Some(201), None, None]);
        assert_eq!(upu.map(|r| r.status), Ok(202));
        assert!(unrecorded.is_err());
    }

    /// #2773: a 4xx to the lookup of one AUSF is an answer: `AUSF_SBI_ADDR` is not used, and
    /// the NRF is still asked for a UDR. A 5xx is a failure: the variable is used, and the
    /// NRF is left alone for a while.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn a_refused_ausf_lookup_does_not_back_the_nrf_off_2773() {
        let _udr_env = UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        forget_udrs_and_ausfs().await;
        let (_udr, udr_port) = answering_peer(201).await;
        let (_ausf, ausf_port) = answering_peer(202).await;
        std::env::remove_var("UDR_SBI_ADDR");
        std::env::set_var("AUSF_SBI_ADDR", "127.0.0.1");
        std::env::set_var("AUSF_SBI_PORT", ausf_port.to_string());
        let (_nrf, asked) = discovery_nrf(vec![("udr-2773-r", "UDR", "nudr-dr", udr_port)]).await;
        let sor = |id: &'static str| async move {
            udm_ausf_send_sor_protect("imsi-001010000002773", Some(id), &serde_json::json!({}))
                .await
                .ok()
                .map(|r| r.status)
        };
        let udr = || async {
            udm_sbi_discover_and_send_nudr_dr(1, 1, SbiRequest::get("/nudr-dr/v2/ping"))
                .await
                .ok()
                .map(|r| r.status)
        };

        let refused = (sor("not-a-uuid").await, udr().await);
        let asked_then = asked.load(Ordering::SeqCst);
        forget_udrs_and_ausfs().await;
        let failed = (sor("nrf-fails").await, udr().await);
        let asked_after = asked.load(Ordering::SeqCst) - asked_then;
        std::env::remove_var("AUSF_SBI_ADDR");
        std::env::remove_var("AUSF_SBI_PORT");
        leave_no_nrf().await;
        forget_udrs_and_ausfs().await;

        assert_eq!(refused, (None, Some(201)));
        assert_eq!(asked_then, 2, "the AUSF lookup and the UDR discovery");
        assert_eq!(failed, (Some(202), None));
        assert_eq!(asked_after, 1, "nothing is asked during the back-off");
    }

    /// #2773: the UDR is found at the NRF, before `UDR_SBI_ADDR`, and asked for once. A
    /// request that cannot reach it goes to the other UDR the NRF lists. With no UDR at the
    /// NRF the variable is used, and the NRF is not asked again for each request.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn the_udr_is_found_at_the_nrf_before_the_variable_2773() {
        let _udr_env = UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        register_rediscovery_hook();
        let (_udr, udr_port) = answering_peer(201).await;
        let (_env, env_port) = answering_peer(202).await;
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", env_port.to_string());
        let get = || async {
            udm_sbi_discover_and_send_nudr_dr(1, 1, SbiRequest::get("/nudr-dr/v2/ping"))
                .await
                .map(|r| r.status)
        };

        forget_udrs_and_ausfs().await;
        let (_nrf1, asked1) = discovery_nrf(vec![("udr-2773", "UDR", "nudr-dr", udr_port)]).await;
        let discovered = (get().await, get().await, asked1.load(Ordering::SeqCst));

        // A cached UDR that is gone, with a live one at the NRF.
        forget_udrs_and_ausfs().await;
        let mut gone = NfInstance::new("udr-2773-gone", NfType::Udr);
        gone.ipv4_addresses.push("127.0.0.1".to_string());
        let mut svc = NfService::new("nudr-dr", SbiServiceType::NudrDr);
        svc.port = nextgcore_sbi::test_support::refused_port();
        gone.add_service(svc);
        global_context()
            .add_nf_instance_with_validity(gone, Duration::from_secs(3600))
            .await;
        let resent = get().await;

        forget_udrs_and_ausfs().await;
        let (_nrf2, asked2) = discovery_nrf(Vec::new()).await;
        let from_env = (get().await, get().await, asked2.load(Ordering::SeqCst));

        std::env::remove_var("UDR_SBI_ADDR");
        std::env::remove_var("UDR_SBI_PORT");
        leave_no_nrf().await;
        forget_udrs_and_ausfs().await;

        assert_eq!(discovered, (Ok(201), Ok(201), 1));
        assert_eq!(resent, Ok(201));
        assert_eq!(from_env, (Ok(202), Ok(202), 1));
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
