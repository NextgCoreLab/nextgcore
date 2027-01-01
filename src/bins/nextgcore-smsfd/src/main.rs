//! NextGCore SMSF, the Short Message Service Function (TS 23.501 §6.2.13).
//!
//! It serves Nsmsf_SMService (TS 29.540, `nsmsf-sms/v2`) to the AMF, for SMS over NAS
//! (TS 23.502 §4.13.3). [`service`] has the routes and the checks of each request.
//!
//! An operation that is not there answers `501 NOT_IMPLEMENTED`, never a success.

mod metrics;
mod service;

use anyhow::{Context as _, Result};
use clap::Parser;
use nextgcore_core::sockaddr::SbiEndpoint;
use nextgcore_sbi::context::{global_context, NfInstance, SbiContext};
use nextgcore_sbi::oauth::{JwksCache, OAuth2Client};
use nextgcore_sbi::security::{SbiProfile, SbiSecurityPolicy};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::types::{NfType, SbiServiceType, UriScheme};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_SBI_PORT: u16 = 7777;

#[derive(Debug, Default, Deserialize)]
struct SmsfYaml {
    smsf: Option<SmsfSection>,
}

#[derive(Debug, Default, Deserialize)]
struct SmsfSection {
    sbi: Option<SbiYaml>,
}

#[derive(Debug, Default, Deserialize)]
struct SbiYaml {
    server: Option<Vec<ServerYaml>>,
    client: Option<ClientYaml>,
    oauth2: Option<Oauth2Yaml>,
}

#[derive(Debug, Default, Deserialize)]
struct ServerYaml {
    address: Option<String>,
    port: Option<u16>,
    advertise: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ClientYaml {
    nrf: Option<Vec<NrfYaml>>,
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
    /// NRF base URI; overrides `smsf.sbi.client.nrf[0].uri`.
    #[arg(long)]
    nrf_uri: Option<String>,
    /// Overrides `smsf.sbi.oauth2.require`.
    #[arg(long)]
    oauth2_require: Option<bool>,
}

/// The configuration file with the command line over it.
#[derive(Debug)]
struct Settings {
    sbi: SbiEndpoint,
    nrf_uri: String,
    require_oauth2: bool,
}

fn settle(args: &Args, yaml: Option<&str>) -> Result<Settings> {
    let parsed: Option<SmsfYaml> = match yaml {
        Some(text) => serde_yaml::from_str(text).context("invalid SMSF configuration")?,
        None => None,
    };
    let sbi = parsed
        .and_then(|y| y.smsf)
        .and_then(|s| s.sbi)
        .unwrap_or_default();
    let server = sbi.server.and_then(|s| s.into_iter().next());
    let server = server.unwrap_or_default();
    let nrf = sbi.client.and_then(|c| c.nrf);
    let nrf = nrf.and_then(|n| n.into_iter().next()).map(|n| n.uri);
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
            .or(nrf)
            .unwrap_or_else(|| "http://127.0.0.1:7777".to_string()),
        require_oauth2: args
            .oauth2_require
            .or(sbi.oauth2.and_then(|o| o.require))
            .unwrap_or(false),
    })
}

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
    nextgcore_core::log::nf_log_builder(&nextgcore_core::log::nf_log_level(
        args.log_level.as_deref(),
        Some(&args.config),
    ))
    .init();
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
        nextgcore_sbi::nrf_tls::set_nrf_oauth2_client(Some(oauth2));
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
    // #1791: the profile names the scheme that this listener serves.
    let sbi_scheme = sbi_config.scheme;
    let sbi_server = SbiServer::new(sbi_config);
    sbi_server
        .start(service::handle)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI server: {e}"))?;
    log::info!("SBI server listening on {addr}");

    let _metrics = nextgcore_metrics::nf::serve_nf_metrics(
        "SMSF",
        "SMSF_METRICS_PORT",
        Arc::new(metrics::render_prometheus),
    )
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
    log::info!("NextGCore SMSF ready (instance: {nf_instance_id})");

    while !shutdown.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    log::info!("Shutting down...");
    // TS 29.510 §5.2.2.4: the NRF knows it before the listener goes away.
    nextgcore_sbi::heartbeat::deregister_self().await;
    sbi_server
        .stop()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to stop SBI server: {e}"))?;
    log::info!("SMSF shutdown complete");
    Ok(())
}

/// The NFProfile of this SMSF (TS 29.510 §6.1.6.2.2). Only the AMF may have a token for the
/// service: send-mt-sms, the operation of the other consumers, is not there.
fn nf_profile(nf_instance_id: &str, sbi_addr: &str, sbi_port: u16, scheme: UriScheme) -> Value {
    let name = SbiServiceType::NsmsfSms.to_name();
    let profile = json!({
        "nfInstanceId": nf_instance_id,
        "nfType": "SMSF",
        "nfStatus": "REGISTERED",
        "ipv4Addresses": [sbi_addr],
        "allowedNfTypes": ["AMF"],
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
            "allowedNfTypes": ["AMF"],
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
        Args::try_parse_from(["nextgcore-smsfd"].iter().chain(extra)).unwrap()
    }

    const YAML: &str = "smsf:\n  sbi:\n    server:\n      - address: 192.0.2.7\n        port: 7800\n        advertise: smsf.example\n    client:\n      nrf:\n        - uri: https://192.0.2.1:7777\n    oauth2:\n      require: true\n";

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
        assert!(read_config("/nonexistent/smsf.yaml").unwrap().is_none());
        // A directory is there and cannot be read as a file.
        assert!(read_config(env!("CARGO_MANIFEST_DIR")).is_err());
    }

    /// TS 29.510 §6.1.6.2.2: the host stands in the member of its kind.
    #[test]
    fn the_profile_has_the_service_for_the_amf_only() {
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
        assert_eq!(service["allowedNfTypes"], json!(["AMF"]));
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
        let text = metrics::render_prometheus();
        assert!(text.contains("nf=\"smsf\""), "{text}");
    }
}
