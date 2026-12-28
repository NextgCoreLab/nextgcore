//! The HSS tells the UDM that a UE registered in EPS (TS 23.502 §4.11.1.3.2 step 15).
//!
//! The UDM then ends the UE's registration at the AMF: `dereg-amf` of Nudm_UECM (TS 29.503
//! §5.3.2.9). It is off without `hss.sbi.client.nrf` or [`NRF_URI_ENV`]. With it the HSS
//! registers at that NRF, which gives access tokens only to NFs that it knows.
//!
//! All of it runs in a thread of its own, so neither the NRF nor the UDM holds up S6a.

use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use nextgcore_sbi::context::global_context;
use nextgcore_sbi::delegated::{delegates, Wanted};
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::heartbeat;
use nextgcore_sbi::log_redact::redact_uri;
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::nf_addressing::{service_host, service_port};
use nextgcore_sbi::oauth::OAuth2Client;
use nextgcore_sbi::security::SbiProfile;
use nextgcore_sbi::selection::{order_profiles, Among};
use nextgcore_sbi::subscriber::Subscriber;
use nextgcore_sbi::types::{NfType, SbiServiceType};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::Instant;

/// The URI of the NRF. It has precedence over the configuration file.
pub const NRF_URI_ENV: &str = "HSS_NRF_URI";
const REQUIRE_OAUTH2_ENV: &str = "NEXTGCORE_SBI_OAUTH2_REQUIRE";

/// The UDM is told in this time after the Update Location Request, or not at all: later the UE
/// can be registered at an AMF again, and the UDM would end that registration.
const LIMIT: Duration = Duration::from_secs(5);
/// Between the two attempts when the first one reached no UDM.
const PAUSE: Duration = Duration::from_secs(1);
/// How many calls are open at a time, and how many more can wait.
const MAX_OPEN: usize = 64;
const MAX_WAITING: usize = 1024;
/// How long the end of the process waits for this client to end.
const STOP_LIMIT: Duration = Duration::from_secs(2);

static OAUTH2_CLIENT: OnceLock<Option<Arc<OAuth2Client>>> = OnceLock::new();

fn oauth2_client() -> Option<Arc<OAuth2Client>> {
    OAUTH2_CLIENT.get().cloned().flatten()
}

/// What the HSS needs for its calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub nrf_uri: String,
    /// Access tokens under the `dev` profile too.
    pub require_oauth2: bool,
    /// The name in the NF profile, which is the Diameter identity.
    pub fqdn: String,
}

impl Settings {
    /// From the configuration file, with the environment `env` before it. `None`: no NRF, so
    /// the UDM is not told.
    pub fn resolve(
        sbi: &crate::context::SbiYaml,
        fqdn: &str,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, String> {
        let set = |name: &str| env(name).filter(|value| !value.trim().is_empty());
        let Some(nrf_uri) = set(NRF_URI_ENV).or_else(|| sbi.nrf_uri()) else {
            return Ok(None);
        };
        let nrf_uri = nrf_uri.trim().to_string();
        if nextgcore_sbi::nrf_tls::parse_nrf_uri(&nrf_uri).is_none() {
            return Err(format!("the URI of the NRF cannot be read: {nrf_uri:?}"));
        }
        let require_oauth2 = set(REQUIRE_OAUTH2_ENV).map_or_else(
            || sbi.requires_oauth2(),
            |value| matches!(value.trim(), "1" | "true" | "TRUE" | "yes"),
        );
        Ok(Some(Self {
            nrf_uri,
            require_oauth2,
            fqdn: fqdn.to_string(),
        }))
    }
}

/// A UE that registered in EPS.
struct Move {
    /// Not `Debug`: a subscriber's identity goes into no log.
    supi: String,
    until: Instant,
}

/// Where [`registered_in_eps`] puts them. `None`: the UDM is not told.
static MOVES: RwLock<Option<mpsc::Sender<Move>>> = RwLock::new(None);

/// Tell the UDM that this UE registered in EPS and in 5GS no more. It returns at once.
pub fn registered_in_eps(imsi_bcd: &str) {
    let moves = MOVES.read().unwrap_or_else(PoisonError::into_inner);
    let Some(moves) = moves.as_ref() else {
        return;
    };
    let ue = Move {
        supi: format!("imsi-{imsi_bcd}"),
        until: Instant::now() + LIMIT,
    };
    if moves.try_send(ue).is_err() {
        log::warn!("the UDM is not told that a UE registered in EPS: too many calls wait");
    }
}

/// The running client.
pub struct UdmClient {
    stop: oneshot::Sender<()>,
    ended: std_mpsc::Receiver<()>,
}

/// Start it. The NRF need not be there.
pub fn start(settings: Settings) -> Result<UdmClient, String> {
    nextgcore_sbi::scp::check_configured()?;
    nextgcore_sbi::other_nrfs::check_configured()?;
    if delegates() && nextgcore_sbi::oauth::cca_signing_key_default().is_none() {
        return Err(
            "the SCP does the discovery only for an NF with a key for its client \
                    credentials assertions"
                .to_string(),
        );
    }
    let (stop, stopped) = oneshot::channel();
    let (end, ended) = std_mpsc::channel();
    let (moves, waiting) = mpsc::channel(MAX_WAITING);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime of the UDM client: {e}"))?;
    std::thread::Builder::new()
        .name("hss-udm".to_string())
        .spawn(move || {
            runtime.block_on(run(settings, waiting, stopped));
            let _ = end.send(());
        })
        .map_err(|e| format!("the thread of the UDM client: {e}"))?;
    *MOVES.write().unwrap_or_else(PoisonError::into_inner) = Some(moves);
    Ok(UdmClient { stop, ended })
}

impl UdmClient {
    /// Deregister at the NRF and end. An NRF that is silent holds this up for 2 s at most.
    pub fn stop(self) {
        *MOVES.write().unwrap_or_else(PoisonError::into_inner) = None;
        let _ = self.stop.send(());
        if self.ended.recv_timeout(STOP_LIMIT).is_err() {
            log::warn!("the client of the UDM did not deregister at the NRF in {STOP_LIMIT:?}");
        }
    }
}

async fn run(
    settings: Settings,
    mut moves: mpsc::Receiver<Move>,
    mut stopped: oneshot::Receiver<()>,
) {
    let profile = SbiProfile::resolve();
    let _ = OAUTH2_CLIENT.set(nextgcore_sbi::oauth::outbound_oauth2_client(
        profile,
        settings.require_oauth2,
        Some(&settings.nrf_uri),
        NfType::Hss,
    ));
    nextgcore_sbi::nrf_tls::set_nrf_oauth2_client(OAUTH2_CLIENT.get().cloned().flatten());
    global_context().set_nrf_uri(&settings.nrf_uri).await;
    let id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Hss).to_string();
    tokio::spawn(register(id, settings.fqdn));

    let mut open = JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            Some(ue) = moves.recv(), if open.len() < MAX_OPEN => {
                open.spawn(tell(ue));
            }
            Some(_) = open.join_next() => {}
        }
    }
    let finish = async { while open.join_next().await.is_some() {} };
    tokio::join!(finish, heartbeat::deregister_self());
}

/// The profile of the HSS at the NRF (TS 29.510 §6.1.6.2.2). It has no service: the HSS is a
/// consumer only.
pub fn nf_profile(nf_instance_id: &str, fqdn: &str) -> Value {
    json!({
        "nfInstanceId": nf_instance_id,
        "nfType": "HSS",
        "nfStatus": "REGISTERED",
        "fqdn": fqdn,
        "heartBeatTimer": 10,
    })
}

async fn register(id: String, fqdn: String) {
    let attempt = move || register_once(id.clone(), fqdn.clone());
    heartbeat::register_or_retry("HSS", Default::default(), attempt, |id| {
        heartbeat::spawn_heartbeat_worker(id, 5);
    })
    .await;
}

async fn register_once(id: String, fqdn: String) -> Result<Option<String>, String> {
    let client = nrf_client().await.ok_or("Invalid NRF URI")?;
    let profile = nf_profile(&id, &fqdn);
    let path = format!("/nnrf-nfm/v1/nf-instances/{id}");
    let response = client.put_json(&path, &profile).await;
    let response = response.map_err(|e| format!("NRF registration failed: {e}"))?;
    match response.status {
        200 | 201 => {
            log::info!("HSS registered with NRF (id={id})");
            heartbeat::set_registered_profile(&profile);
            Ok(Some(id))
        }
        status => Err(format!("NRF registration returned status {status}")),
    }
}

async fn nrf_client() -> Option<Arc<nextgcore_sbi::client::SbiClient>> {
    let nrf_uri = global_context().get_nrf_uri().await?;
    let (_, host, port) = nextgcore_sbi::nrf_tls::parse_nrf_uri(&nrf_uri)?;
    Some(global_context().get_client(&host, port).await)
}

/// Why the UDM was not told.
#[derive(Debug, PartialEq, Eq)]
struct NotTold {
    why: String,
    /// No UDM got the request.
    not_sent: bool,
}

impl NotTold {
    fn new(why: impl Into<String>) -> Self {
        Self {
            why: why.into(),
            not_sent: false,
        }
    }

    /// The text of an error can have the path of the request in it, and so the SUPI.
    fn of(what: &str, error: &SbiError) -> Self {
        Self {
            why: format!("{what}: {}", redact_uri(&error.to_string())),
            not_sent: error.is_undelivered(),
        }
    }
}

async fn tell(ue: Move) {
    let told = tokio::time::timeout_at(ue.until, async {
        match tell_once(&ue.supi).await {
            Err(failure) if failure.not_sent => {
                log::debug!("no UDM reached, once more: {}", failure.why);
                tokio::time::sleep(PAUSE).await;
                tell_once(&ue.supi).await
            }
            told => told,
        }
    });
    let why = match told.await {
        Ok(Ok(())) => return,
        Ok(Err(failure)) => failure.why,
        Err(_) => format!("no answer in {LIMIT:?}"),
    };
    log::warn!("the UDM is not told that a UE registered in EPS: {why}");
}

async fn tell_once(supi: &str) -> Result<(), NotTold> {
    let client = udm_for(supi).await?;
    let body = json!({ "deregReason": "5GS_TO_EPS_MOBILITY" });
    let path = format!("/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access/dereg-amf");
    let request = SbiRequest::post(path).with_body(body.to_string(), "application/json");
    let response = client.send_request(request).await;
    let response = response.map_err(|e| NotTold::of("the UDM", &e))?;
    match response.status {
        200..=299 => log::debug!("the UDM ends the registration at the AMF"),
        404 => log::debug!("the UE is registered at no AMF"),
        status => return Err(NotTold::new(format!("the UDM answered {status}"))),
    }
    Ok(())
}

/// A client for the UDM that serves the subscriber.
async fn udm_for(supi: &str) -> Result<Arc<nextgcore_sbi::client::SbiClient>, NotTold> {
    let subscriber = Subscriber::named(supi);
    if delegates() {
        let wanted = Wanted::new(NfType::Udm, SbiServiceType::NudmUecm);
        return Ok(Arc::new(subscriber.add_to(wanted).client(oauth2_client())));
    }
    let service = SbiServiceType::NudmUecm.to_name();
    let nrf = nrf_client().await;
    let nrf = nrf.ok_or_else(|| NotTold::new("there is no NRF"))?;
    // Without the SUPI: the path of a request can be in a log of the NRF.
    let path = format!(
        "/nnrf-disc/v1/nf-instances\
         ?target-nf-type=UDM&requester-nf-type=HSS&service-names={service}"
    );
    let found = nrf.get(&path).await;
    let found = found.map_err(|e| NotTold {
        not_sent: true,
        ..NotTold::of("the NRF", &e)
    })?;
    if found.status != 200 {
        let why = format!("the NRF answered {} to the search for a UDM", found.status);
        return Err(NotTold::new(why));
    }
    let found = found.http.content.as_deref().unwrap_or_default();
    let mut found: Value = serde_json::from_str(found).unwrap_or_default();
    let mut udms = match found["nfInstances"].take() {
        Value::Array(udms) => udms,
        _ => Vec::new(),
    };
    udms.retain(|udm| subscriber.is_served_by(udm));
    let (host, port) = order_profiles(&udms, service, Among::ByCapacity)
        .into_iter()
        .find_map(|udm| endpoint_of(udm, service))
        .ok_or_else(|| NotTold::new("the NRF knows no UDM for the subscriber"))?;
    let sbi = global_context();
    Ok(match oauth2_client() {
        Some(oauth2) => {
            let client = sbi.get_tokened_client(&host, port, NfType::Udm, oauth2);
            client.await
        }
        None => sbi.get_client(&host, port).await,
    })
}

fn endpoint_of(udm: &Value, service: &str) -> Option<(String, u16)> {
    let services = udm["nfServices"].as_array()?;
    let service = services.iter().find(|s| s["serviceName"] == service)?;
    let host = service_host(udm, Some(service))?;
    Some((host, service_port(Some(service)).unwrap_or(7777)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: fn(&str) -> Option<String> = |_| None;

    fn sbi(yaml: &str) -> crate::context::SbiYaml {
        serde_yaml::from_str(yaml).expect("hss.sbi")
    }

    /// #3787: without an NRF the UDM is not told, and the environment has precedence.
    #[test]
    fn the_nrf_is_configured_in_the_file_or_the_environment_3787() {
        let resolve = |yaml: &str, env: &dyn Fn(&str) -> Option<String>| {
            Settings::resolve(&sbi(yaml), "hss.example.org", env)
        };
        let settings = |nrf_uri: &str, require_oauth2| {
            Ok(Some(Settings {
                nrf_uri: nrf_uri.to_string(),
                require_oauth2,
                fqdn: "hss.example.org".to_string(),
            }))
        };
        for none in [
            "{}",
            "client: {}",
            "client: {nrf: []}",
            "oauth2: {require: true}",
        ] {
            assert_eq!(resolve(none, &NONE), Ok(None), "{none}");
        }
        let file = "{client: {nrf: [{uri: 'https://nrf:7777'}, {uri: 'https://b:1'}]}, \
                     oauth2: {require: true}}";
        assert_eq!(resolve(file, &NONE), settings("https://nrf:7777", true));
        let set = |uri: &'static str, oauth2: &'static str| {
            move |name: &str| match name {
                NRF_URI_ENV => Some(uri.to_string()),
                REQUIRE_OAUTH2_ENV => Some(oauth2.to_string()),
                _ => None,
            }
        };
        let env = set("http://other:80", "0");
        assert_eq!(resolve(file, &env), settings("http://other:80", false));
        let env = set("http://other:80", "1");
        assert_eq!(resolve("{}", &env), settings("http://other:80", true));
        let empty = set(" ", "");
        assert_eq!(resolve(file, &empty), settings("https://nrf:7777", true));
        assert_eq!(resolve("{}", &empty), Ok(None));
        for wrong in ["ftp://nrf", "http://", "http://nrf:port"] {
            let file = format!("{{client: {{nrf: [{{uri: '{wrong}'}}]}}}}");
            assert!(resolve(&file, &NONE).is_err(), "{wrong}");
        }
    }

    /// The reason goes into the log: without the subscriber, also when the error names the
    /// request.
    #[test]
    fn the_reason_does_not_name_the_subscriber_3787() {
        let path = "/nudm-uecm/v1/imsi-001010000378703/registrations";
        for (error, not_sent) in [
            (
                SbiError::ConnectionError(format!("http://udm:7777{path}")),
                true,
            ),
            (
                SbiError::SentButFailed(format!("POST {path}: reset")),
                false,
            ),
            (SbiError::Timeout, false),
        ] {
            let failure = NotTold::of("the UDM", &error);
            assert!(!failure.why.contains("378703"), "{}", failure.why);
            assert!(failure.why.starts_with("the UDM: "), "{}", failure.why);
            assert_eq!(failure.not_sent, not_sent, "{}", failure.why);
        }
    }

    /// The service's own endpoint, and only one of the UDM that has the service.
    #[test]
    fn the_udm_is_called_where_its_uecm_service_is_3787() {
        let udm = json!({
            "ipv4Addresses": ["192.0.2.1"],
            "nfServices": [
                { "serviceName": "nudm-sdm", "ipEndPoints": [{ "port": 1 }] },
                { "serviceName": "nudm-uecm",
                  "ipEndPoints": [{ "ipv4Address": "192.0.2.2", "port": 2 }] },
            ],
        });
        let at = |service| endpoint_of(&udm, service);
        assert_eq!(at("nudm-uecm"), Some(("192.0.2.2".to_string(), 2)));
        assert_eq!(at("nudm-sdm"), Some(("192.0.2.1".to_string(), 1)));
        assert_eq!(at("nudm-ee"), None);
    }
}
