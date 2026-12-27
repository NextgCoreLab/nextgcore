//! NextGCore SCP (Service Communication Proxy)
//!
//! The SCP is a 5G core network function responsible for:
//! - Acting as a proxy between NF consumers and producers
//! - Performing NF discovery delegation
//! - Routing requests to target NFs
//! - Sending requests for another PLMN to the SEPP

use anyhow::{Context, Result};
use clap::Parser;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nextgcore_sbi::security::SbiProfile;

use crate::next_hop::{NextHopScpYaml, NextHops, Plmn};

mod access_token;
mod binding;
mod cache;
mod circuit_breaker;
mod config;
mod consumer_identity;
mod context;
mod event;
#[cfg(test)]
mod forwarding_tests;
mod location;
mod next_hop;
#[cfg(test)]
mod next_hop_tests;
#[cfg(test)]
mod nf_client_tests;
mod nrfs;
mod overload;
mod proxy;
mod reselection;
mod sbi_path;
mod sbi_response;
mod scp_sm;
mod timer;

pub use context::{scp_context_final, scp_context_init, scp_self, NfType, ScpContext};
pub use event::{ScpEvent, ScpEventId, ScpTimerId};
pub use proxy::{
    forwardable_request_headers, relayable_response_headers, ApiRoot, ScpProxy, ScpProxyConfig,
};
pub use sbi_path::{
    headers, parse_search_result, scp_sbi_close, scp_sbi_is_running, scp_sbi_open, DiscoveryCache,
    NfInstanceCandidate, SbiServerConfig,
};
pub use scp_sm::{ScpSmContext, ScpState};
pub use timer::{timer_manager, ScpTimerManager};

/// Built-in SBI listen/advertise address when neither CLI, env, nor config
/// sets one. A `clap` `default_value` is deliberately NOT used: it would make
/// `--sbi-addr` always look explicitly set, so the config file could never
/// override it (the precedence-inversion trap; see the config module).
const DEFAULT_SBI_ADDR: &str = "127.0.0.1";
/// Built-in SBI port (SCP default 7777).
const DEFAULT_SBI_PORT: u16 = 7777;
/// How often the main loop reclaims expired proxy-cache entries (scpd-#102).
const CACHE_PURGE_INTERVAL: Duration = Duration::from_secs(60);

/// NextGCore SCP - Service Communication Proxy
#[derive(Parser, Debug)]
#[command(name = "nextgcore-scpd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core Service Communication Proxy", long_about = None)]
struct Args {
    /// Configuration file path
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/scp.yaml")]
    config: String,

    /// Log file path
    #[arg(short = 'l', long)]
    log_file: Option<String>,

    /// Log level (trace, debug, info, warn, error). Without it, the config
    /// file's `logger.level`, else `info`; `RUST_LOG` overrides (#691).
    #[arg(short = 'e', long)]
    log_level: Option<String>,

    /// Disable color output
    #[arg(short = 'm', long)]
    no_color: bool,

    /// Kill a running instance (NOT SUPPORTED: exits with an error;
    /// stop the NF through its supervisor)
    #[arg(short = 'k', long)]
    kill: bool,

    /// SBI server address [default: 127.0.0.1]. Overrides `scp.sbi.server[0].address`.
    #[arg(long)]
    sbi_addr: Option<String>,

    /// SBI server port [default: 7777]. Overrides `scp.sbi.server[0].port`.
    #[arg(long)]
    sbi_port: Option<u16>,

    /// Enable TLS (also settable via `scp.sbi.tls.enabled`)
    #[arg(long)]
    tls: bool,

    /// TLS certificate path
    #[arg(long)]
    tls_cert: Option<String>,

    /// TLS key path
    #[arg(long)]
    tls_key: Option<String>,

    /// Upstream connect timeout in seconds [default: 2].
    /// Precedence: this flag > SCP_CONNECT_TIMEOUT > `scp.connect_timeout` > default.
    #[arg(long)]
    connect_timeout: Option<u64>,

    /// Upstream request timeout in seconds [default: 10].
    /// Precedence: this flag > SCP_REQUEST_TIMEOUT > `scp.request_timeout` > default.
    #[arg(long)]
    request_timeout: Option<u64>,

    /// NRF base URI for Model D delegated discovery
    /// (falls back to the NRF_URI environment variable, then `scp.sbi.client.nrf[0].uri`)
    #[arg(long)]
    nrf_uri: Option<String>,

    /// The SCP's own NF Instance ID, used as `nfInstanceId` when the SCP
    /// acquires delegated OAuth2 access tokens for Model D requests
    /// (falls back to NF_INSTANCE_ID, then `scp.nf_instance_id`)
    #[arg(long)]
    nf_instance_id: Option<String>,

    /// The SCP's own FQDN/identity, used for the `Via`/`Server` headers and
    /// `SCP-<FQDN>` loop detection (TS 29.500 §6.10.8/§6.10.10). Falls back to
    /// SCP_FQDN, then `scp.fqdn`, then a built-in default.
    #[arg(long)]
    scp_fqdn: Option<String>,

    /// The PLMN of this SCP as `<mcc>:<mnc>`, once for each (falls back to
    /// SCP_PLMN_IDS, separated by commas, then `scp.plmn_ids`, then the PLMN in the
    /// SCP's FQDN). A target in another PLMN is reached through the SEPP.
    #[arg(long = "plmn-id", value_name = "MCC:MNC", value_delimiter = ',')]
    plmn_ids: Vec<String>,

    /// The apiRoot of the SEPP (falls back to SCP_SEPP_URI, then `scp.sepp_uri`).
    /// Without it, a request for another PLMN is answered with 504.
    #[arg(long, value_name = "URI")]
    sepp_uri: Option<String>,

    /// The apiRoot of another SCP through which every target is reached that no other
    /// next hop has (falls back to SCP_NEXT_HOP_SCP). It takes the place of all of
    /// `scp.next_hop_scps`, which can also give targets to an SCP.
    #[arg(long, value_name = "URI")]
    next_hop_scp: Option<String>,
}

/// Global shutdown flag
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// #1795: the SCP's listener under the SBI security profile. Under
/// `production`: TLS from `policy`'s certificate paths (whatever `--tls` or
/// `scp.sbi.tls` said) and the client certificate verified against its CA
/// (TS 33.501 §13.1.0, §13.3). No access token is required OF the SCP: in
/// indirect communication the token a consumer sends is for the producer,
/// which verifies it (TS 33.501 §13.4.1.2), so an SCP that demanded one for
/// itself would refuse every proxied request. A missing certificate fails
/// startup, naming it. Under `dev` the config is left as the SCP's own TLS
/// settings made it.
fn sbi_listener_config(
    config: nextgcore_sbi::server::SbiServerConfig,
    profile: SbiProfile,
    policy: &nextgcore_sbi::security::SbiSecurityPolicy,
) -> nextgcore_sbi::SbiResult<nextgcore_sbi::server::SbiServerConfig> {
    let policy = nextgcore_sbi::security::SbiSecurityPolicy {
        oauth2_required: false,
        ..policy.clone()
    };
    nextgcore_sbi::security::apply_sbi_security_policy(
        config,
        profile,
        &policy,
        nextgcore_sbi::types::NfType::Scp,
        // Only read for a token requirement, which the SCP does not have.
        "",
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // Initialize logging
    init_logging(&args)?;
    // G32/G43: Initialize OpenTelemetry tracing (Jaeger/OTLP exporter)
    let _otel = nextgcore_metrics::otel::init_otel(
        nextgcore_metrics::otel::OtelConfig::new(env!("CARGO_PKG_NAME")).with_endpoint(
            std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                .unwrap_or_else(|_| "http://jaeger:4317".to_string()),
        ),
    )
    .ok();

    log::info!("NextGCore SCP v{} starting...", env!("CARGO_PKG_VERSION"));

    // Issue: `--kill` was advertised as "Kill running instance" and did
    // NOTHING -- it logged an intention and returned success, so the process
    // exited 0 while the instance kept serving. Fail loudly instead.
    if args.kill {
        return Err(nextgcore_core::signal::kill_unsupported().into());
    }

    // Set up signal handlers
    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone())?;

    // Initialize SCP context
    scp_context_init();
    log::info!("SCP context initialized");

    // Initialize SCP state machine
    let mut scp_sm = ScpSmContext::new();
    scp_sm.init();
    log::info!("SCP state machine initialized");

    // Parse configuration (if the file exists). As in hssd/pcrfd (#58), a file that
    // cannot be used stops the start: it says which targets are in another PLMN, and
    // without it the SCP would connect to them directly.
    let scp_yaml = load_config(&args.config)?;

    // Resolve every config-driven setting with CLI > env > file > default
    // precedence (config::resolve). CLI flags that participate are `Option`
    // (no clap default_value) so "unset" is distinguishable from "explicit".
    let defaults = ScpProxyConfig::default();

    let sbi_addr = config::resolve(
        args.sbi_addr.clone(),
        std::env::var("SCP_SBI_ADDR").ok(),
        scp_yaml.sbi_address(),
        DEFAULT_SBI_ADDR.to_string(),
    );
    let sbi_port = config::resolve(
        args.sbi_port,
        std::env::var("SCP_SBI_PORT")
            .ok()
            .and_then(|v| v.parse().ok()),
        scp_yaml.sbi_port(),
        DEFAULT_SBI_PORT,
    );

    let nrf_uri = args
        .nrf_uri
        .clone()
        .or_else(|| std::env::var("NRF_URI").ok())
        .or_else(|| scp_yaml.nrf_uri());
    let other_nrf_uris = scp_yaml.other_nrf_uris();
    nrfs::check_others(SbiProfile::resolve(), &other_nrf_uris).map_err(anyhow::Error::msg)?;
    if nrf_uri.is_none() {
        log::warn!(
            "No NRF URI configured (--nrf-uri / NRF_URI / scp.sbi.client.nrf): \
             Model D delegated discovery is disabled"
        );
    }

    let nf_instance_id = args
        .nf_instance_id
        .clone()
        .or_else(|| std::env::var("NF_INSTANCE_ID").ok())
        .or_else(|| scp_yaml.section().nf_instance_id.clone());

    // SCP identity: warn when it is left at the built-in default so multi-SCP
    // deployments are nudged to set a unique FQDN (TS 29.500 §6.10.10).
    let fqdn_source = args
        .scp_fqdn
        .clone()
        .or_else(|| std::env::var("SCP_FQDN").ok())
        .or_else(|| scp_yaml.section().fqdn.clone());
    let (own_fqdn, identity_is_default) = resolve_identity(fqdn_source, defaults.own_fqdn.clone());
    if identity_is_default {
        log::warn!(
            "SCP identity left at the default '{own_fqdn}'; set scp.fqdn / --scp-fqdn / SCP_FQDN \
             to a unique FQDN so loop detection and Via annotation are correct in a multi-SCP \
             deployment (TS 29.500 §6.10.10)"
        );
    }

    let sbi_profile = SbiProfile::resolve();
    let next_hops = next_hops(
        &args,
        |name| std::env::var(name).ok(),
        &scp_yaml,
        sbi_profile,
        &own_fqdn,
    )?;
    log::info!("SCP next hops: {}", next_hops.describe());
    if !next_hops.knows_own_plmn() {
        log::warn!(
            "The PLMN of this SCP is not known (--plmn-id / SCP_PLMN_IDS / scp.plmn_ids): it \
             cannot tell a target in another PLMN and will connect to it directly, not \
             through a SEPP (TS 29.500 §6.1.4.3.3). It also cannot check the PLMN of a \
             requester: under the production SBI profile it refuses a discovery with \
             3gpp-Sbi-Discovery-requester-plmn-list, and one from a SEPP without a client \
             credentials assertion"
        );
    }

    let connect_timeout = Duration::from_secs(config::resolve(
        args.connect_timeout,
        env_u64("SCP_CONNECT_TIMEOUT"),
        scp_yaml.section().connect_timeout,
        defaults.connect_timeout.as_secs(),
    ));
    let request_timeout = Duration::from_secs(config::resolve(
        args.request_timeout,
        env_u64("SCP_REQUEST_TIMEOUT"),
        scp_yaml.section().request_timeout,
        defaults.request_timeout.as_secs(),
    ));

    let max_cache_entries = scp_yaml
        .section()
        .max_cache_entries
        .unwrap_or(defaults.max_cache_entries);
    let cache_ttl = scp_yaml
        .section()
        .cache_ttl
        .map(Duration::from_secs)
        .unwrap_or(defaults.cache_ttl);
    // scpd-#209: how many discovered producers one Model D request may be tried
    // against. Clamped to >= 1 here as well as in the proxy so a `0` in the config
    // cannot silently mean "never forward anything".
    let max_producer_attempts = scp_yaml
        .section()
        .max_producer_attempts
        .unwrap_or(defaults.max_producer_attempts)
        .max(1);

    // TLS: --tls forces on; otherwise honour scp.sbi.tls.enabled. cert/key
    // come from the flag first, then the config.
    let tls_cfg = scp_yaml.section().sbi.as_ref().and_then(|s| s.tls.as_ref());
    let own_tls = args.tls || tls_cfg.and_then(|t| t.enabled).unwrap_or(false);
    // #1795: the listener serves TLS under its own setting or the production
    // SBI profile, and the lifecycle state says what it serves.
    let tls_enabled = own_tls || sbi_profile.is_production();
    let tls_cert = args
        .tls_cert
        .clone()
        .or_else(|| tls_cfg.and_then(|t| t.cert.clone()));
    let tls_key = args
        .tls_key
        .clone()
        .or_else(|| tls_cfg.and_then(|t| t.key.clone()));

    log::info!(
        "SCP identity: SCP-{own_fqdn}; SBI {sbi_addr}:{sbi_port} (tls={tls_enabled}); \
         connect_timeout={}s request_timeout={}s; cache max={max_cache_entries} ttl={}s; \
         max_producer_attempts={max_producer_attempts}",
        connect_timeout.as_secs(),
        request_timeout.as_secs(),
        cache_ttl.as_secs()
    );

    // Build SBI server lifecycle configuration
    let sbi_config = sbi_path::SbiServerConfig {
        addr: sbi_addr.clone(),
        port: sbi_port,
        tls_enabled,
        tls_cert: tls_cert.clone(),
        tls_key: tls_key.clone(),
    };

    // Open SBI server (lifecycle state)
    scp_sbi_open(Some(sbi_config)).map_err(|e| anyhow::anyhow!(e))?;

    // #1868: say how producers are dialled. Under production the forwarding
    // client is https-only with the SCP's own client certificate and the profile
    // CA, and an `http` target is refused rather than dialled.
    // #1868 review: under production the forwarding material must exist, or
    // the SCP refuses to start instead of forwarding without a certificate.
    proxy::check_forward_tls(defaults.sbi_profile, &defaults.forward_tls)
        .map_err(|e| anyhow::anyhow!(e))?;
    if defaults.sbi_profile.is_production() {
        log::info!(
            "SCP forwarding: production SBI profile, https only; CA={} client \
             certificate={}",
            defaults.forward_tls.ca_cert,
            defaults
                .forward_tls
                .client_cert
                .as_deref()
                .unwrap_or("NONE (an mTLS producer will refuse the SCP)")
        );
    } else {
        log::warn!(
            "SCP forwarding: dev SBI profile, each target's own scheme (http allowed); a \
             consumer's bearer token can be forwarded in cleartext"
        );
    }

    // Who sent a Model D request (TS 33.501 §13.4.1.3.2).
    let cca_trust_anchors = load_cca_trust_anchors(scp_yaml.cca_trust_anchors())?;
    if nrf_uri.is_some() {
        if let Some(warning) = consumer_identity::missing_trust_anchors_warning(
            defaults.sbi_profile.is_production(),
            cca_trust_anchors.is_some(),
        ) {
            log::warn!("{warning}");
        }
    }

    // Start the actual HTTP/2 proxy (TS 29.500 §6.10: Model C + Model D)
    let scp_proxy = Arc::new(ScpProxy::new(ScpProxyConfig {
        nrf_uri,
        other_nrf_uris,
        connect_timeout,
        request_timeout,
        nf_instance_id,
        own_fqdn,
        next_hops,
        max_cache_entries,
        cache_ttl,
        max_producer_attempts,
        cca_trust_anchors,
        ..defaults
    }));
    let mut http_config =
        nextgcore_sbi::server::SbiServerConfig::with_host_port(&sbi_addr, sbi_port)
            .map_err(|e| anyhow::anyhow!("Invalid SBI listen address: {e}"))?;
    // #1308: loopback by default; say which setting opens it to remote peers.
    nextgcore_core::sockaddr::warn_if_loopback_listener(
        "SBI",
        &http_config.addr,
        "--sbi-addr (or SCP_SBI_ADDR, or scp.sbi.server[0].address in the config file)",
    );
    if own_tls {
        match (&tls_key, &tls_cert) {
            (Some(key), Some(cert)) => {
                http_config = http_config.with_tls(key.clone(), cert.clone());
            }
            _ => {
                anyhow::bail!("TLS enabled but tls-cert/tls-key not provided (flag or scp.sbi.tls)")
            }
        }
    }
    // #1795: the listener follows the SBI security profile.
    let http_config = sbi_listener_config(
        http_config,
        sbi_profile,
        &nextgcore_sbi::security::SbiSecurityPolicy::for_profile(sbi_profile),
    )
    .map_err(|e| anyhow::anyhow!("SBI security profile: {e}"))?;
    let http_server =
        nextgcore_sbi::server::SbiServer::new(proxy::unread_request_bodies(http_config));
    let handler_proxy = scp_proxy.clone();
    http_server
        .start(move |request: nextgcore_sbi::message::SbiRequest| {
            let proxy = handler_proxy.clone();
            async move { proxy.handle(request).await }
        })
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI HTTP/2 server: {e}"))?;
    log::info!("SBI server listening on {sbi_addr}:{sbi_port}");

    log::info!("NextGCore SCP ready");

    // Main event loop (async)
    run_event_loop_async(&mut scp_sm, scp_proxy.clone(), shutdown).await?;

    // Graceful shutdown
    log::info!("Shutting down...");

    // Stop the HTTP/2 proxy server, then the lifecycle state
    if let Err(e) = http_server.stop().await {
        log::warn!("Error stopping SBI HTTP/2 server: {e}");
    }
    scp_sbi_close();
    log::info!("SBI server closed");

    // Cleanup state machine
    scp_sm.fini();
    log::info!("SCP state machine finalized");

    // Cleanup context
    scp_context_final();
    log::info!("SCP context finalized");

    log::info!("NextGCore SCP stopped");
    Ok(())
}

/// Read a `u64` from an environment variable, returning `None` when it is unset
/// or not a valid integer.
fn env_u64(key: &str) -> Option<u64> {
    std::env::var(key).ok().and_then(|v| v.parse().ok())
}

/// Load the CAs of `scp.sbi.oauth2.cca_trust_anchors` as DER. A configured file
/// that cannot be used is a start-up error: going on without it would verify less
/// than the operator asked for.
fn load_cca_trust_anchors(path: Option<&str>) -> Result<Option<Vec<Vec<u8>>>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let certs = nextgcore_sbi::tls::load_certs(path)
        .map_err(|e| anyhow::anyhow!("scp.sbi.oauth2.cca_trust_anchors: {e}"))?;
    Ok(Some(certs.iter().map(|c| c.to_vec()).collect()))
}

/// Resolve the SCP identity from the first configured source, falling back to
/// `default`. Returns `(fqdn, is_default)`; `is_default` is `true` when no
/// source supplied a value, which the caller uses to emit the multi-SCP
/// identity warning (TS 29.500 §6.10.10). Pure so it is unit-testable.
fn resolve_identity(source: Option<String>, default: String) -> (String, bool) {
    match source {
        Some(fqdn) => (fqdn, false),
        None => (default, true),
    }
}

/// The next hops, each setting from the command line, else from the environment, else
/// from the file. One that cannot be used is a start-up error.
fn next_hops(
    args: &Args,
    env: impl Fn(&str) -> Option<String>,
    yaml: &config::ScpYaml,
    profile: SbiProfile,
    own_fqdn: &str,
) -> Result<NextHops> {
    let env = |name: &str| env(name).filter(|value| !value.trim().is_empty());
    let parse = |ids: Vec<&str>| ids.into_iter().map(Plmn::parse).collect();
    let plmns: Result<Vec<Plmn>, String> = match env("SCP_PLMN_IDS") {
        _ if !args.plmn_ids.is_empty() => parse(args.plmn_ids.iter().map(String::as_str).collect()),
        Some(ids) => parse(ids.split(',').collect()),
        None => yaml.plmn_ids().map(Option::unwrap_or_default),
    };
    let sepp = args
        .sepp_uri
        .clone()
        .or_else(|| env("SCP_SEPP_URI"))
        .or_else(|| yaml.section().sepp_uri.clone());
    let scps = match args
        .next_hop_scp
        .clone()
        .or_else(|| env("SCP_NEXT_HOP_SCP"))
    {
        Some(uri) => vec![NextHopScpYaml {
            uri,
            ..NextHopScpYaml::default()
        }],
        None => yaml.section().next_hop_scps.clone().unwrap_or_default(),
    };
    plmns
        .and_then(|plmns| NextHops::new(profile, plmns, own_fqdn, sepp.as_deref(), &scps))
        .map_err(|e| anyhow::anyhow!(e))
}

/// Load and parse the SCP config file, if present. A missing file is silent
/// (the built-in defaults are a working dev configuration). One that is there and
/// cannot be read or parsed is an error.
fn load_config(path: &str) -> Result<config::ScpYaml> {
    if !std::path::Path::new(path).exists() {
        log::debug!("Configuration file not found: {path}");
        return Ok(config::ScpYaml::default());
    }
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read the configuration file {path}"))?;
    let config = config::parse(&content)
        .with_context(|| format!("the configuration file {path} is malformed"))?;
    log::info!("Loaded configuration from {path}");
    Ok(config)
}

/// Initialize logging based on command line arguments
fn init_logging(args: &Args) -> Result<()> {
    // RUST_LOG if set, else --log-level: the same for every NF (#691).
    let mut builder = nextgcore_core::log::nf_log_builder(&nextgcore_core::log::nf_log_level(
        args.log_level.as_deref(),
        Some(&args.config),
    ));

    if args.no_color {
        builder.write_style(env_logger::WriteStyle::Never);
    }

    builder.init();

    Ok(())
}

/// Set up signal handlers for graceful shutdown
fn setup_signal_handlers(shutdown: Arc<AtomicBool>) -> Result<()> {
    // Set up Ctrl+C handler
    let shutdown_clone = shutdown.clone();
    ctrlc::set_handler(move || {
        log::info!("Received shutdown signal");
        shutdown_clone.store(true, Ordering::SeqCst);
        SHUTDOWN.store(true, Ordering::SeqCst);
    })
    .context("Failed to set Ctrl+C handler")?;

    Ok(())
}

/// Async main event loop with timer integration and periodic cache reclamation.
async fn run_event_loop_async(
    scp_sm: &mut ScpSmContext,
    proxy: Arc<ScpProxy>,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    log::debug!("Entering async main event loop");

    let timer_mgr = timer_manager();
    let mut last_purge = Instant::now();

    while !shutdown.load(Ordering::SeqCst) && !SHUTDOWN.load(Ordering::SeqCst) {
        // Compute optimal sleep duration based on pending timers
        let poll_interval = nextgcore_core::async_timer::compute_poll_interval(
            timer_mgr.inner(),
            Duration::from_millis(100),
        );
        tokio::time::sleep(poll_interval).await;

        // Process timer expirations and dispatch to state machine
        let expired = timer_mgr.process_expired();
        for entry in &expired {
            log::debug!(
                "SCP timer expired: id={} type={:?} data={:?}",
                entry.id,
                entry.timer_type,
                entry.data
            );

            // Create timer event and dispatch to state machine
            let mut event = ScpEvent::sbi_timer(entry.timer_type);
            if let Some(ref nf_id) = entry.data {
                event = event.with_nf_instance(nf_id.clone());
            }

            scp_sm.dispatch(&mut event);
        }

        // scpd-#102: periodically reclaim expired proxy-cache entries so the
        // bounded caches shrink between inserts on their keys.
        if last_purge.elapsed() >= CACHE_PURGE_INTERVAL {
            proxy.purge_expired_caches();
            last_purge = Instant::now();
        }

        // Check for shutdown
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
    }

    // Cleanup: clear all timers on shutdown
    timer_mgr.clear();
    log::debug!("Exiting async main event loop");
    Ok(())
}

#[cfg(test)]
mod consumer_identity_tests;

#[cfg(test)]
mod via_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn args(more: &[&str]) -> Args {
        let all = std::iter::once(&"nextgcore-scpd").chain(more);
        Args::try_parse_from(all).expect("arguments")
    }

    /// #3069: without an address the option means nothing.
    #[test]
    fn the_next_hop_scp_needs_an_address_3069() {
        assert!(Args::try_parse_from(["nextgcore-scpd", "--next-hop-scp"]).is_err());
        let given = args(&["--next-hop-scp", "https://scp2"]);
        assert_eq!(given.next_hop_scp.as_deref(), Some("https://scp2"));
    }

    /// #3068, #3069: command line, then environment, then file, then the own FQDN.
    #[test]
    fn the_next_hops_come_from_the_first_source_that_has_them_3068_3069() {
        let yaml = config::parse(
            r#"
scp:
  plmn_ids: [{ mcc: "003", mnc: "03" }]
  sepp_uri: https://sepp3
  next_hop_scps: [{ uri: "https://scp3", domains: [three.org] }]
"#,
        )
        .expect("valid yaml");
        let env = |name: &str| match name {
            "SCP_PLMN_IDS" => Some("002:02,002:022".to_string()),
            "SCP_SEPP_URI" => Some("https://sepp2".to_string()),
            "SCP_NEXT_HOP_SCP" => Some("https://scp2".to_string()),
            _ => None,
        };
        let line = [
            "--plmn-id",
            "001:01",
            "--sepp-uri",
            "https://sepp1",
            "--next-hop-scp",
            "https://scp1",
        ];
        let own = "scp.5gc.mnc004.mcc004.3gppnetwork.org";
        let hops = |line: &[&str], env: &dyn Fn(&str) -> Option<String>, yaml| {
            next_hops(&args(line), env, yaml, SbiProfile::Production, own).map(|h| h.describe())
        };
        let none = |_: &str| None;
        let no_file = config::ScpYaml::default();
        let empty = |_: &str| Some(String::new());
        for (seen, want) in [
            (
                hops(&line, &env, &yaml),
                "own PLMN mnc001.mcc001; SEPP https://sepp1:443; next hop SCP https://scp1:443 \
                 for all other targets",
            ),
            (
                hops(&[], &env, &yaml),
                "own PLMN mnc002.mcc002, mnc022.mcc002; SEPP https://sepp2:443; next hop SCP \
                 https://scp2:443 for all other targets",
            ),
            (
                hops(&[], &empty, &yaml),
                "own PLMN mnc003.mcc003; SEPP https://sepp3:443; next hop SCP https://scp3:443 \
                 for three.org",
            ),
            (
                hops(&[], &none, &no_file),
                "own PLMN mnc004.mcc004; SEPP none",
            ),
        ] {
            assert_eq!(seen.expect("next hops"), want);
        }
        let bad = hops(&["--plmn-id", "1:1"], &none, &yaml).expect_err("no PLMN");
        assert!(bad.to_string().contains("PLMN ID"), "{bad}");
    }

    /// #3068: a file that says which targets are in another PLMN is not left out.
    #[test]
    fn a_malformed_configuration_file_is_a_startup_error_3068() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scp.yaml");
        let load = || load_config(path.to_str().unwrap());
        assert!(load().expect("no file").scp.is_none());
        std::fs::write(&path, "scp:\n  sepp_uri: https://sepp\n").unwrap();
        assert!(load().expect("a file").section().sepp_uri.is_some());
        std::fs::write(&path, "scp:\n  plmn_ids: 999\n").unwrap();
        let error = load().expect_err("malformed");
        assert!(error.to_string().contains("scp.yaml"), "{error}");
    }

    /// No setting is no anchors; a set file must hold certificates, else the
    /// start-up fails naming the setting.
    #[test]
    fn an_unusable_cca_trust_anchor_file_is_a_startup_error() {
        assert!(load_cca_trust_anchors(None).unwrap().is_none());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchors.pem");
        let load = || load_cca_trust_anchors(path.to_str());
        assert!(load()
            .unwrap_err()
            .to_string()
            .contains("cca_trust_anchors"));
        std::fs::write(&path, "").unwrap();
        assert!(load()
            .unwrap_err()
            .to_string()
            .contains("cca_trust_anchors"));

        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(Vec::new())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        std::fs::write(&path, cert.pem()).unwrap();
        assert_eq!(load().unwrap(), Some(vec![cert.der().to_vec()]));
    }

    #[test]
    fn the_cca_trust_anchor_setting_is_read() {
        let yaml = "scp:\n  sbi:\n    oauth2:\n      cca_trust_anchors: /pki/cca-ca.crt\n";
        assert_eq!(
            config::parse(yaml).unwrap().cca_trust_anchors(),
            Some("/pki/cca-ca.crt")
        );
        assert_eq!(config::parse("scp: {}").unwrap().cca_trust_anchors(), None);
    }

    #[test]
    fn test_args_default() {
        let args = Args::parse_from(["nextgcore-scpd"]);
        assert_eq!(args.config, "/etc/nextgcore/scp.yaml");
        assert_eq!(args.log_level, None);
        // Unset by default so env/config can win (the precedence-inversion
        // trap: a clap default_value would make these always look explicit).
        assert_eq!(args.sbi_addr, None);
        assert_eq!(args.sbi_port, None);
        assert_eq!(args.connect_timeout, None);
        assert_eq!(args.request_timeout, None);
        assert!(!args.tls);
    }

    #[test]
    fn test_args_custom() {
        let args = Args::parse_from([
            "nextgcore-scpd",
            "-c",
            "/custom/scp.yaml",
            "-e",
            "debug",
            "--sbi-addr",
            "0.0.0.0",
            "--sbi-port",
            "8080",
            "--connect-timeout",
            "5",
            "--request-timeout",
            "20",
        ]);
        assert_eq!(args.config, "/custom/scp.yaml");
        assert_eq!(args.log_level.as_deref(), Some("debug"));
        assert_eq!(args.sbi_addr.as_deref(), Some("0.0.0.0"));
        assert_eq!(args.sbi_port, Some(8080));
        assert_eq!(args.connect_timeout, Some(5));
        assert_eq!(args.request_timeout, Some(20));
    }

    #[test]
    fn test_args_tls() {
        let args = Args::parse_from([
            "nextgcore-scpd",
            "--tls",
            "--tls-cert",
            "/path/to/cert.pem",
            "--tls-key",
            "/path/to/key.pem",
        ]);
        assert!(args.tls);
        assert_eq!(args.tls_cert, Some("/path/to/cert.pem".to_string()));
        assert_eq!(args.tls_key, Some("/path/to/key.pem".to_string()));
    }

    /// A temp scp.yaml with non-default values is parsed, and its settings flow
    /// through with CLI > env > file > default precedence (scpd-#102 acceptance).
    #[test]
    fn test_config_file_values_are_applied() {
        let yaml = r#"
scp:
  sbi:
    server:
      - address: 10.9.8.7
        port: 9999
    client:
      nrf:
        - uri: http://10.0.0.10:7777
  fqdn: scp-from-file.5gc.example.org
  connect_timeout: 7
  request_timeout: 21
"#;
        let cfg = config::parse(yaml).expect("valid config");
        // File value applies when neither CLI nor env is set.
        let sbi_addr = config::resolve(
            None::<String>,
            None,
            cfg.sbi_address(),
            DEFAULT_SBI_ADDR.to_string(),
        );
        assert_eq!(sbi_addr, "10.9.8.7");
        assert_eq!(
            config::resolve(None, None, cfg.sbi_port(), DEFAULT_SBI_PORT),
            9999
        );
        assert_eq!(cfg.nrf_uri().as_deref(), Some("http://10.0.0.10:7777"));
        assert_eq!(
            cfg.section().fqdn.as_deref(),
            Some("scp-from-file.5gc.example.org")
        );

        // CLI beats the file; env beats the file; the default is the floor.
        assert_eq!(
            config::resolve(
                Some("cli".to_string()),
                None,
                cfg.sbi_address(),
                DEFAULT_SBI_ADDR.to_string()
            ),
            "cli"
        );
        assert_eq!(
            config::resolve(None, Some(2u64), cfg.section().connect_timeout, 2),
            2,
            "env overrides the file's connect_timeout"
        );
        assert_eq!(
            config::resolve::<u64>(
                None,
                None,
                None,
                ScpProxyConfig::default().request_timeout.as_secs()
            ),
            10,
            "the built-in default holds when nothing else is set"
        );
    }

    /// scpd-#102 acceptance: the multi-SCP identity warning fires exactly when
    /// no source supplied an FQDN (so it is left at the default).
    #[test]
    fn test_identity_default_triggers_warning() {
        let default = ScpProxyConfig::default().own_fqdn;

        // No source -> default is used and the warn condition is set.
        let (fqdn, is_default) = resolve_identity(None, default.clone());
        assert_eq!(fqdn, default);
        assert!(
            is_default,
            "warn fires when identity is left at the default"
        );

        // An explicit source -> used verbatim, no warning.
        let (fqdn, is_default) =
            resolve_identity(Some("scp1.5gc.example.org".to_string()), default.clone());
        assert_eq!(fqdn, "scp1.5gc.example.org");
        assert!(!is_default, "no warning when the identity is configured");
    }

    /// scpd-#102 acceptance: a supplied timeout (CLI arg here) propagates into
    /// the ScpProxyConfig the proxy is built with; the default holds when unset.
    #[test]
    fn test_timeout_propagates_into_proxy_config() {
        let defaults = ScpProxyConfig::default();

        // CLI value wins and reaches the config as a Duration.
        let connect = Duration::from_secs(config::resolve(
            Some(5u64),
            None,
            None,
            defaults.connect_timeout.as_secs(),
        ));
        let cfg = ScpProxyConfig {
            connect_timeout: connect,
            ..ScpProxyConfig::default()
        };
        assert_eq!(cfg.connect_timeout, Duration::from_secs(5));

        // Unset everywhere -> the 2s/10s built-in defaults are preserved.
        let connect_default = Duration::from_secs(config::resolve::<u64>(
            None,
            None,
            None,
            defaults.connect_timeout.as_secs(),
        ));
        let request_default = Duration::from_secs(config::resolve::<u64>(
            None,
            None,
            None,
            defaults.request_timeout.as_secs(),
        ));
        assert_eq!(connect_default, Duration::from_secs(2));
        assert_eq!(request_default, Duration::from_secs(10));
    }
}

/// #1795: the listener `main` builds follows the SBI security profile.
#[cfg(test)]
mod sbi_profile_tests_1795 {
    use super::sbi_listener_config;
    use nextgcore_sbi::security::{SbiProfile, SbiSecurityPolicy, TlsPaths};
    use nextgcore_sbi::server::SbiServerConfig;
    use nextgcore_sbi::types::UriScheme;
    use std::net::SocketAddr;

    /// REVERT-VERIFIED: with `sbi_listener_config` returning its input, the
    /// production case serves cleartext and the first assertion fails.
    #[test]
    fn the_listener_follows_the_sbi_profile_1795() {
        let dir = std::env::temp_dir().join(format!(
            "scpd-1795-{}-{}",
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
                cert: file("scp.crt"),
                key: file("scp.key"),
                ca_cert: file("ca.crt"),
                client_cert: Some(file("client.crt")),
                client_key: Some(file("client.key")),
            },
            ..SbiSecurityPolicy::production()
        };
        let addr: SocketAddr = "127.0.0.1:7777".parse().unwrap();

        for base in [
            SbiServerConfig::new(addr),
            SbiServerConfig::new(addr).with_tls("/own.key", "/own.crt"),
        ] {
            let prod = sbi_listener_config(base, SbiProfile::Production, &policy)
                .expect("production applies");
            assert_eq!(prod.scheme, UriScheme::Https, "production serves TLS");
            assert_eq!(prod.cert.as_deref(), Some(policy.tls_paths.cert.as_str()));
            assert!(prod.verify_client, "and verifies the client certificate");
            assert_eq!(
                prod.verify_client_cacert.as_deref(),
                Some(policy.tls_paths.ca_cert.as_str())
            );
            assert!(
                !prod.require_oauth2,
                "a proxied request carries the producer's token, not one for the SCP"
            );
        }

        let missing = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: dir.join("absent.crt").display().to_string(),
                ..policy.tls_paths.clone()
            },
            ..SbiSecurityPolicy::production()
        };
        let err = sbi_listener_config(SbiServerConfig::new(addr), SbiProfile::Production, &missing)
            .expect_err("no cleartext fallback");
        assert!(err.to_string().contains("absent.crt"), "{err}");

        let dev =
            sbi_listener_config(SbiServerConfig::new(addr), SbiProfile::Dev, &policy).unwrap();
        assert_eq!(dev.scheme, UriScheme::Http, "dev stays cleartext");
        assert!(!dev.verify_client);
        let dev_tls = sbi_listener_config(
            SbiServerConfig::new(addr).with_tls("/own.key", "/own.crt"),
            SbiProfile::Dev,
            &policy,
        )
        .unwrap();
        assert_eq!(dev_tls.cert.as_deref(), Some("/own.crt"), "dev keeps --tls");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
