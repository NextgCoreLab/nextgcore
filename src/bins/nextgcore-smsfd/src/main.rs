//! NextGCore SMSF, the Short Message Service Function (TS 23.501 §6.2.13).
//!
//! It serves Nsmsf_SMService (TS 29.540, `nsmsf-sms/v2`) to the AMF, for SMS over NAS
//! (TS 23.502 §4.13.3). [`service`] has the routes and the checks of each request,
//! [`operations`] what they do, [`udm`] the requests to the UDM, and [`store`] the UE
//! contexts and their file.
//!
//! An operation that is not there answers `501 NOT_IMPLEMENTED`, never a success.

mod amf;
mod callback;
mod delivery;
mod messages;
mod metrics;
mod operations;
#[cfg(test)]
mod phone;
mod reachability;
mod relay;
mod renewal;
mod service;
#[cfg(test)]
mod stand_in;
mod store;
mod talk;
mod udm;

use crate::messages::Limits;
use crate::operations::Smsf;
use crate::store::Store;
use crate::udm::{Plmn, Udm};
use anyhow::{Context as _, Result};
use clap::Parser;
use nextgcore_core::sockaddr::SbiEndpoint;
use nextgcore_sbi::context::{global_context, NfInstance, SbiContext};
use nextgcore_sbi::oauth::{JwksCache, OAuth2Client};
use nextgcore_sbi::search_again::SearchAgain;
use nextgcore_sbi::security::{SbiProfile, SbiSecurityPolicy};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::types::{NfType, SbiServiceType, UriScheme};
use nextgcore_sms::address::Address;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const DEFAULT_SBI_PORT: u16 = 7777;

#[derive(Debug, Default, Deserialize)]
struct SmsfYaml {
    smsf: Option<SmsfSection>,
}

#[derive(Debug, Default, Deserialize)]
struct SmsfSection {
    sbi: Option<SbiYaml>,
    nrf: Option<NrfYaml>,
    plmn_id: Option<PlmnYaml>,
    service_centre: Option<String>,
    #[serde(default)]
    limits: LimitsYaml,
}

/// An unknown key is an error: a limit that is misspelled would not hold.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsYaml {
    per_receiver: Option<usize>,
    per_sender: Option<usize>,
    total: Option<usize>,
    default_validity_hours: Option<u32>,
    max_validity_hours: Option<u32>,
}

/// The PLMN of this SMSF.
#[derive(Debug, Deserialize)]
struct PlmnYaml {
    mcc: String,
    mnc: String,
}

#[derive(Debug, Default, Deserialize)]
struct SbiYaml {
    server: Option<Vec<ServerYaml>>,
    oauth2: Option<Oauth2Yaml>,
}

#[derive(Debug, Default, Deserialize)]
struct ServerYaml {
    address: Option<String>,
    port: Option<u16>,
    advertise: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NrfYaml {
    uri: String,
}

#[derive(Debug, Default, Deserialize)]
struct Oauth2Yaml {
    require: Option<bool>,
}

/// NextGCore SMSF - Short Message Service Function
#[derive(Parser, Debug)]
#[command(name = "nextgcore-smsfd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core SMSF (SMS over NAS, TS 23.501 6.2.13 / TS 29.540)", long_about = None)]
struct Args {
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/smsf.yaml")]
    config: String,
    #[arg(short = 'e', long)]
    log_level: Option<String>,
    /// Disable color output
    #[arg(short = 'm', long)]
    no_color: bool,
    /// SBI address; overrides `smsf.sbi.server[0].address`.
    #[arg(long)]
    sbi_addr: Option<String>,
    /// SBI port; overrides `smsf.sbi.server[0].port`.
    #[arg(long)]
    sbi_port: Option<u16>,
    /// The SBI host told to the NRF and put into `Location`. Without it
    /// `NEXTGCORE_SBI_ADVERTISE`, else `smsf.sbi.server[0].advertise`, else the SBI
    /// address. A wildcard address is never told.
    #[arg(long)]
    sbi_advertise: Option<String>,
    #[arg(long)]
    tls: bool,
    #[arg(long, default_value = "/etc/nextgcore/tls/server.crt")]
    tls_cert: String,
    #[arg(long, default_value = "/etc/nextgcore/tls/server.key")]
    tls_key: String,
    /// NRF base URI; overrides `smsf.nrf.uri`.
    #[arg(long)]
    nrf_uri: Option<String>,
    /// Overrides `smsf.sbi.oauth2.require`.
    #[arg(long)]
    oauth2_require: Option<bool>,
    /// The file that keeps the UE contexts for SMS over a restart. Without it
    /// `NEXTGCORE_SMSF_STATE_FILE`; without both they are in memory only.
    #[arg(long)]
    state_file: Option<String>,
    /// The number of this service centre, which a UE gets with each message; overrides
    /// `smsf.service_centre`. One of both must be there.
    #[arg(long)]
    service_centre: Option<String>,
}

/// The configuration file with the command line over it.
#[derive(Debug)]
struct Settings {
    sbi: SbiEndpoint,
    nrf_uri: String,
    require_oauth2: bool,
    plmn: Plmn,
    service_centre: Address,
    limits: Limits,
}

fn settle(args: &Args, yaml: Option<&str>) -> Result<Settings> {
    let parsed: Option<SmsfYaml> = match yaml {
        Some(text) => serde_yaml::from_str(text).context("invalid SMSF configuration")?,
        None => None,
    };
    let smsf = parsed.and_then(|y| y.smsf).unwrap_or_default();
    let sbi = smsf.sbi.unwrap_or_default();
    let server = sbi.server.and_then(|s| s.into_iter().next());
    let server = server.unwrap_or_default();
    let plmn = match smsf.plmn_id {
        None => Plmn {
            mcc: "999".to_string(),
            mnc: "70".to_string(),
        },
        Some(PlmnYaml { mcc, mnc }) => {
            let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
            let right = mcc.len() == 3 && matches!(mnc.len(), 2 | 3);
            anyhow::ensure!(
                right && digits(&mcc) && digits(&mnc),
                "smsf.plmn_id needs an mcc of 3 digits and an mnc of 2 or 3, in quotes"
            );
            Plmn { mcc, mnc }
        }
    };
    let centre = args.service_centre.clone().or(smsf.service_centre);
    let centre = centre.context(
        "smsf.service_centre (or --service-centre) is not set: the number of this service centre",
    )?;
    let number = centre.strip_prefix('+').unwrap_or(&centre);
    anyhow::ensure!(
        (3..=15).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_digit()),
        "smsf.service_centre needs 3 to 15 digits, in quotes, with or without a + before them"
    );
    let default = Limits::default();
    let hours = |hours: Option<u32>, default| hours.map_or(default, |h| i64::from(h) * 3600);
    let limits = Limits {
        per_receiver: smsf.limits.per_receiver.unwrap_or(default.per_receiver),
        per_sender: smsf.limits.per_sender.unwrap_or(default.per_sender),
        total: smsf.limits.total.unwrap_or(default.total),
        default_validity: hours(smsf.limits.default_validity_hours, default.default_validity),
        max_validity: hours(smsf.limits.max_validity_hours, default.max_validity),
    };
    anyhow::ensure!(
        limits.per_receiver.min(limits.per_sender).min(limits.total) > 0,
        "smsf.limits: a limit of 0 takes no message"
    );
    anyhow::ensure!(
        (1..=limits.max_validity).contains(&limits.default_validity),
        "smsf.limits: default_validity_hours must be at least 1 and at most max_validity_hours"
    );
    Ok(Settings {
        sbi: SbiEndpoint::resolve(
            args.sbi_addr.as_deref(),
            args.sbi_port,
            args.sbi_advertise.as_deref(),
            server.address.as_deref(),
            server.port,
            server.advertise.as_deref(),
            DEFAULT_SBI_PORT,
        ),
        nrf_uri: args
            .nrf_uri
            .clone()
            .or(smsf.nrf.map(|n| n.uri))
            .unwrap_or_else(|| "http://127.0.0.1:7777".to_string()),
        require_oauth2: args
            .oauth2_require
            .or(sbi.oauth2.and_then(|o| o.require))
            .unwrap_or(false),
        plmn,
        service_centre: relay::address(&centre)?,
        limits,
    })
}

/// The path of the state file: the option, else the environment. An empty one is none.
fn state_file(option: Option<&str>, env: Option<&str>) -> Option<PathBuf> {
    option.or(env).filter(|p| !p.is_empty()).map(PathBuf::from)
}

/// The access token client of the requests to the UDM and the NRF (#1665).
static OAUTH2_CLIENT: OnceLock<Arc<OAuth2Client>> = OnceLock::new();

/// The text of the configuration file. A file that does not exist is no configuration;
/// one that cannot be read stops the start.
fn read_config(path: &str) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot read {path}")),
    }
}

/// The client that gets access tokens for the calls of this SMSF: under the `production`
/// SBI profile, or when this SMSF asks for tokens itself (#1665).
fn outbound_oauth2_client(
    profile: SbiProfile,
    require_oauth2: bool,
    nrf_uri: Option<&str>,
) -> Option<Arc<OAuth2Client>> {
    nextgcore_sbi::oauth::outbound_oauth2_client(profile, require_oauth2, nrf_uri, NfType::Smsf)
}

/// The listener under the SBI security profile (#1795): with `production` TLS, a verified
/// client certificate and an access token for an SMSF (TS 33.501 §13.1.0, §13.3, §13.4.1).
fn sbi_listener_config(
    config: SbiServerConfig,
    profile: SbiProfile,
    policy: &SbiSecurityPolicy,
    nrf_uri: &str,
) -> nextgcore_sbi::SbiResult<SbiServerConfig> {
    nextgcore_sbi::security::apply_sbi_security_policy(
        config,
        profile,
        policy,
        NfType::Smsf,
        nrf_uri,
    )
}

/// The identity of this SMSF is known before the first request can come (#2160).
async fn register_self_instance_in(ctx: &SbiContext, nf_instance_id: &str) {
    ctx.set_self_instance(NfInstance::new(nf_instance_id, NfType::Smsf))
        .await;
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    nextgcore_core::log::nf_log_init(
        &nextgcore_core::log::nf_log_level(args.log_level.as_deref(), Some(&args.config)),
        args.no_color,
    );
    nextgcore_metrics::otel::log_otel_state();
    log::info!("NextGCore SMSF v{}", env!("CARGO_PKG_VERSION"));
    let settings = settle(&args, read_config(&args.config)?.as_deref())?;

    let shutdown = Arc::new(AtomicBool::new(false));
    {
        let shutdown = shutdown.clone();
        ctrlc::set_handler(move || {
            log::info!("Received shutdown signal");
            shutdown.store(true, Ordering::SeqCst);
        })
        .context("installing the signal handler")?;
    }

    let addr: SocketAddr =
        nextgcore_core::sockaddr::parse_listen_addr(&settings.sbi.host, settings.sbi.port)
            .context("Invalid SBI address")?;
    nextgcore_core::sockaddr::warn_if_loopback_listener(
        "SBI",
        &addr,
        "--sbi-addr (or smsf.sbi.server[0].address in the config file)",
    );
    // Before anything listens: an address that no peer can reach is never told (#1322).
    let host = settings
        .sbi
        .registration_host()
        .map_err(|why| anyhow::anyhow!("refusing to start: {why}"))?
        .to_string();

    let sbi_profile = nextgcore_sbi::security::SbiProfile::resolve();
    if let Some(oauth2) = outbound_oauth2_client(
        sbi_profile,
        settings.require_oauth2,
        Some(&settings.nrf_uri),
    ) {
        let _ = OAUTH2_CLIENT.set(oauth2);
        nextgcore_sbi::nrf_tls::set_nrf_oauth2_client(OAUTH2_CLIENT.get().cloned());
    }
    let mut sbi_config = SbiServerConfig::new(addr);
    if args.tls {
        sbi_config = sbi_config.with_tls(&args.tls_key, &args.tls_cert);
    }
    if settings.require_oauth2 {
        sbi_config.require_oauth2 = true;
        sbi_config.oauth2_jwks_uri =
            Some(JwksCache::for_nrf(&settings.nrf_uri).jwks_uri().to_string());
        sbi_config = sbi_config.with_expected_audience_nf_type(NfType::Smsf);
    }
    let sbi_config = sbi_listener_config(
        sbi_config,
        sbi_profile,
        &SbiSecurityPolicy::for_profile(sbi_profile),
        &settings.nrf_uri,
    )
    .map_err(|e| anyhow::anyhow!("SBI security profile: {e}"))?;

    let nf_instance_id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Smsf).to_string();
    global_context().set_nrf_uri(&settings.nrf_uri).await;
    register_self_instance_in(&global_context(), &nf_instance_id).await;
    let api_root = nextgcore_sbi::uri_encode::uri_base(sbi_config.scheme, &host, settings.sbi.port);
    log::info!("Callback base: {api_root}");
    let from_env = std::env::var("NEXTGCORE_SMSF_STATE_FILE").ok();
    let path = state_file(args.state_file.as_deref(), from_env.as_deref());
    if path.is_none() {
        log::warn!(
            "No SMSF state file (--state-file, NEXTGCORE_SMSF_STATE_FILE): the UE contexts \
             for SMS are in memory only, and lost on restart"
        );
    }
    let udm = Udm {
        sbi: global_context(),
        oauth2: OAUTH2_CLIENT.get().cloned(),
        smsf_id: nf_instance_id.clone(),
        plmn: settings.plmn.clone(),
        api_root,
        searches: SearchAgain::new(),
    };
    let smsf = Arc::new(Smsf::new(
        udm,
        Store::open(path.as_deref(), settings.limits),
        settings.service_centre.clone(),
    ));
    smsf.follow_the_udm();
    let sbi_config = sbi_config.with_oauth2_callback_exemptions(callback::exemptions(&smsf));
    // #1791: the profile names the scheme that this listener serves.
    let sbi_scheme = sbi_config.scheme;
    let sbi_server = SbiServer::new(sbi_config);
    let served = smsf.clone();
    sbi_server
        .start(move |request| service::handle(served.clone(), request))
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI server: {e}"))?;
    log::info!("SBI server listening on {addr}");

    let _metrics = nextgcore_metrics::nf::serve_nf_metrics("SMSF", "SMSF_METRICS_PORT", {
        let smsf = smsf.clone();
        Arc::new(move || {
            metrics::render_prometheus(smsf.store.count(), smsf.store.messages.count())
        })
    })
    .await;

    // #1482: a failed attempt is repeated in the background, and the heartbeat starts after
    // the one that succeeds.
    let (port, id) = (settings.sbi.port, nf_instance_id.clone());
    nextgcore_sbi::heartbeat::register_or_retry(
        "SMSF",
        Default::default(),
        move || {
            let (host, id) = (host.clone(), id.clone());
            async move {
                register_with_nrf(&host, port, sbi_scheme, &id)
                    .await
                    .map(|()| Some(id))
            }
        },
        |id| nextgcore_sbi::heartbeat::spawn_heartbeat_worker(id, 5),
    )
    .await;
    let renewals = renewal::spawn(smsf.clone());
    let deliveries = delivery::spawn(smsf.clone());
    log::info!("NextGCore SMSF ready (instance: {nf_instance_id})");

    while !shutdown.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    log::info!("Shutting down...");
    renewals.abort();
    deliveries.abort();
    // TS 29.510 §5.2.2.4: the NRF knows it before the listener goes away.
    nextgcore_sbi::heartbeat::deregister_self().await;
    sbi_server
        .stop()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to stop SBI server: {e}"))?;
    log::info!("SMSF shutdown complete");
    Ok(())
}

/// The NFProfile of this SMSF (TS 29.510 §6.1.6.2.2). Only the AMF, and the SCP for it, may
/// have a token for the service: send-mt-sms, the operation of the other consumers, is not
/// there.
fn nf_profile(nf_instance_id: &str, sbi_addr: &str, sbi_port: u16, scheme: UriScheme) -> Value {
    let name = SbiServiceType::NsmsfSms.to_name();
    let profile = json!({
        "nfInstanceId": nf_instance_id,
        "nfType": "SMSF",
        "nfStatus": "REGISTERED",
        "ipv4Addresses": [sbi_addr],
        "allowedNfTypes": ["AMF", "SCP"],
        "heartBeatTimer": 10,
        "nfServices": [{
            "serviceInstanceId": format!("{nf_instance_id}-{name}"),
            "serviceName": name,
            "versions": [{
                "apiVersionInUri": service::API_VERSION,
                "apiFullVersion": service::API_FULL_VERSION,
            }],
            "scheme": scheme.as_str(),
            "nfServiceStatus": "REGISTERED",
            "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}],
            "allowedNfTypes": ["AMF", "SCP"],
        }],
    });
    nextgcore_sbi::nf_profiles::visible_to_nwdaf(
        nextgcore_sbi::nf_addressing::classify_profile_host(profile, sbi_addr),
    )
}

async fn register_with_nrf(
    sbi_addr: &str,
    sbi_port: u16,
    scheme: UriScheme,
    nf_instance_id: &str,
) -> Result<(), String> {
    let ctx = global_context();
    let Some(nrf_uri) = ctx.get_nrf_uri().await else {
        return Err("no NRF is configured".to_string());
    };
    let (_, host, port) =
        nextgcore_sbi::nrf_tls::parse_nrf_uri(&nrf_uri).ok_or("Invalid NRF URI")?;
    let client = ctx.get_client(&host, port).await;
    let profile = nf_profile(nf_instance_id, sbi_addr, sbi_port, scheme);
    let path = format!("/nnrf-nfm/v1/nf-instances/{nf_instance_id}");
    let response = client
        .put_json(&path, &profile)
        .await
        .map_err(|e| format!("NRF registration failed: {e}"))?;
    match response.status {
        200 | 201 => {
            log::info!("SMSF registered with NRF (id={nf_instance_id})");
            nextgcore_sbi::heartbeat::set_registered_profile(&profile);
            Ok(())
        }
        s => Err(format!("NRF registration returned status {s}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(extra: &[&str]) -> Args {
        let centre = ["nextgcore-smsfd", "--service-centre", "+491700000000"];
        Args::try_parse_from(centre.iter().chain(extra)).unwrap()
    }

    use crate::relay::address;

    #[test]
    fn the_service_centre_must_be_a_number_and_has_no_default() {
        let none = Args::try_parse_from(["nextgcore-smsfd"]).unwrap();
        assert!(settle(&none, Some(YAML)).is_err());
        let with = |centre: &str| {
            let yaml = format!("smsf:\n  service_centre: {centre}\n");
            settle(&none, Some(&yaml)).map(|s| s.service_centre)
        };
        assert_eq!(
            with("\"+491700000001\"").unwrap(),
            address("+491700000001").unwrap()
        );
        assert_eq!(with("\"12345\"").unwrap(), address("12345").unwrap());
        for wrong in [
            "\"\"",
            "\"+\"",
            "\"12\"",
            "\"12a45\"",
            "\"1234567890123456\"",
            "[]",
        ] {
            assert!(with(wrong).is_err(), "{wrong}");
        }
        let option = settle(&args(&[]), Some("smsf:\n  service_centre: \"12345\"\n"));
        assert_eq!(
            option.unwrap().service_centre,
            address("+491700000000").unwrap()
        );
    }

    #[test]
    fn a_limit_is_that_of_the_file_or_the_default() {
        let with = |limits: &str| {
            let yaml = format!("smsf:\n  limits: {limits}\n");
            settle(&args(&[]), Some(&yaml)).map(|s| s.limits)
        };
        assert_eq!(with("{}").unwrap(), Limits::default());
        let all = "{per_receiver: 1, per_sender: 2, total: 3, default_validity_hours: 4, \
                   max_validity_hours: 5}";
        let wanted = Limits {
            per_receiver: 1,
            per_sender: 2,
            total: 3,
            default_validity: 4 * 3600,
            max_validity: 5 * 3600,
        };
        assert_eq!(with(all).unwrap(), wanted);
        for wrong in [
            "{per_receiver: 0}",
            "{total: -1}",
            "{per_reciever: 5}",
            "{default_validity_hours: 0}",
            "{max_validity_hours: 23}",
        ] {
            assert!(with(wrong).is_err(), "{wrong}");
        }
    }

    const YAML: &str = "smsf:\n  sbi:\n    server:\n      - address: 192.0.2.7\n        port: 7800\n        advertise: smsf.example\n    oauth2:\n      require: true\n  nrf:\n    uri: https://192.0.2.1:7777\n  plmn_id:\n    mcc: \"001\"\n    mnc: \"01\"\n";

    #[test]
    fn the_command_line_wins_over_the_file_and_the_file_over_the_defaults() {
        let s = settle(&args(&[]), None).unwrap();
        assert_eq!((s.sbi.host.as_str(), s.sbi.port), ("127.0.0.1", 7777));
        assert_eq!(s.nrf_uri, "http://127.0.0.1:7777");
        assert!(!s.require_oauth2);

        let s = settle(&args(&[]), Some(YAML)).unwrap();
        assert_eq!((s.sbi.host.as_str(), s.sbi.port), ("192.0.2.7", 7800));
        assert_eq!(s.nrf_uri, "https://192.0.2.1:7777");
        assert!(s.require_oauth2);
        assert_eq!((s.plmn.mcc.as_str(), s.plmn.mnc.as_str()), ("001", "01"));

        let over = args(&[
            "--sbi-addr",
            "192.0.2.9",
            "--sbi-port",
            "7801",
            "--nrf-uri",
            "http://192.0.2.2:80",
            "--oauth2-require",
            "false",
        ]);
        let s = settle(&over, Some(YAML)).unwrap();
        assert_eq!((s.sbi.host.as_str(), s.sbi.port), ("192.0.2.9", 7801));
        assert_eq!(s.nrf_uri, "http://192.0.2.2:80");
        assert!(!s.require_oauth2);
    }

    #[test]
    fn a_file_that_is_wrong_or_cannot_be_read_stops_the_start() {
        assert!(settle(&args(&[]), Some("smsf: [")).is_err());
        assert!(settle(&args(&[]), Some("smsf:\n  sbi:\n    server: 7\n")).is_err());
        for plmn in [
            "{mcc: \"01\", mnc: \"01\"}",
            "{mcc: \"001\", mnc: x1}",
            "{}",
        ] {
            let yaml = format!("smsf:\n  plmn_id: {plmn}\n");
            assert!(settle(&args(&[]), Some(&yaml)).is_err(), "{plmn}");
        }
        assert!(read_config("/nonexistent/smsf.yaml").unwrap().is_none());
        // A directory is there and cannot be read as a file.
        assert!(read_config(env!("CARGO_MANIFEST_DIR")).is_err());
    }

    /// TS 29.510 §6.1.6.2.2: the host stands in the member of its kind.
    #[test]
    fn the_profile_has_the_service_for_the_amf_and_the_scp_only() {
        for host in nextgcore_sbi::nf_addressing::SAMPLE_HOSTS {
            let profile = nf_profile("id", host, 7777, UriScheme::Https);
            let wrong = nextgcore_sbi::nf_addressing::profile_addressing_problems(&profile, host);
            assert!(wrong.is_empty(), "{host}: {wrong:?}");
        }
        let profile = nf_profile("id", "192.0.2.7", 7800, UriScheme::Https);
        assert_eq!(profile["nfType"], "SMSF");
        let service = &profile["nfServices"][0];
        assert_eq!(service["serviceName"], "nsmsf-sms");
        assert_eq!(service["versions"][0]["apiVersionInUri"], "v2");
        assert_eq!(service["scheme"], "https");
        assert_eq!(service["allowedNfTypes"], json!(["AMF", "SCP"]));
    }

    #[test]
    fn the_listener_follows_the_sbi_profile_1795() {
        nextgcore_sbi::test_support::assert_listener_follows_sbi_profile(
            NfType::Smsf,
            sbi_listener_config,
        );
    }

    #[test]
    fn the_production_profile_has_the_token_client_without_the_knob() {
        let nrf = Some("http://127.0.0.10:7777");
        let client = outbound_oauth2_client(SbiProfile::Production, false, nrf).unwrap();
        assert_eq!(client.self_consumer().nf_type, NfType::Smsf);
        assert!(outbound_oauth2_client(SbiProfile::Dev, true, nrf).is_some());
        assert!(outbound_oauth2_client(SbiProfile::Dev, false, nrf).is_none());
    }

    #[test]
    fn the_metrics_name_the_nf() {
        let text = metrics::render_prometheus(3, 4);
        assert!(text.contains("nf=\"smsf\""), "{text}");
        assert!(text.contains("\nsmsf_ue_contexts 3\n"), "{text}");
        assert!(text.contains("\nsmsf_messages_waiting 4\n"), "{text}");
    }

    #[test]
    fn the_state_file_is_that_of_the_option_then_of_the_environment() {
        let is = |p: &str| Some(PathBuf::from(p));
        assert_eq!(state_file(Some("/a"), Some("/b")), is("/a"));
        assert_eq!(state_file(None, Some("/b")), is("/b"));
        assert_eq!(state_file(None, Some("")), None);
        assert_eq!(state_file(None, None), None);
    }
}
