//! NextGCore BSF (Binding Support Function)
//!
//! The BSF is a 5G core network function responsible for:
//! - Managing PCF (Policy Control Function) bindings
//! - Providing binding information to PCF and AF
//! - Supporting session binding based on IP addresses
//!
//! Wave-6 H1 (strict-peer harness foundation): the whole NF lives in this
//! library crate so integration tests in other NF crates can call the real
//! [`bsf_sbi_request_handler`] in-process (no lenient mocks); `src/main.rs`
//! is a thin wrapper around [`run`].

use anyhow::{Context, Result};
use clap::Parser;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::{JwksCache, OAuth2Client};
use nextgcore_sbi::server::{
    send_bad_request, send_method_not_allowed, send_not_found, SbiServer,
    SbiServerConfig as NextgcoreSbiServerConfig,
};
use nextgcore_sbi::types::NfType;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

pub mod bsf_sm;
pub mod context;
pub mod event;
pub mod metrics;
pub mod nnrf_handler;
pub mod sbi_path;
pub mod sbi_response;
pub mod stale;
mod table;
pub mod timer;

pub use bsf_sm::{BsfSmContext, BsfState};
pub use context::*;
pub use event::{
    BsfEvent, BsfEventId, BsfTimerId, EventSbiRequest, EventSbiResponse, SbiEventData, SbiMessage,
};
pub use nnrf_handler::*;
pub use sbi_path::*;
pub use timer::{timer_manager, BsfTimerManager};

/// NextGCore BSF - Binding Support Function
#[derive(Parser, Debug)]
#[command(name = "nextgcore-bsfd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core Binding Support Function", long_about = None)]
struct Args {
    /// Configuration file path
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/bsf.yaml")]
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

    /// SBI bind address. Without it, `bsf.sbi.server[0].address`, else
    /// 127.0.0.1 (#1308, #1312): the command line overrides the config file.
    #[arg(long)]
    sbi_addr: Option<String>,

    /// The SBI host advertised in the NRF NFProfile and callback URIs. Without it,
    /// `NEXTGCORE_SBI_ADVERTISE`, else `bsf.sbi.server[0].advertise`, else the
    /// bind address; a wildcard is never advertised (#1312).
    #[arg(long)]
    sbi_advertise: Option<String>,

    /// SBI server port. Without it, `bsf.sbi.server[0].port`, else 7777.
    #[arg(long)]
    sbi_port: Option<u16>,

    /// Enable TLS
    #[arg(long)]
    tls: bool,

    /// TLS certificate path
    #[arg(long)]
    tls_cert: Option<String>,

    /// TLS key path
    #[arg(long)]
    tls_key: Option<String>,

    /// NRF URI (e.g., http://127.0.0.10:7777)
    #[arg(long)]
    nrf_uri: Option<String>,

    /// Most PDU session bindings held; beats bsf.limits.pdu_session_bindings
    #[arg(long)]
    max_sess: Option<usize>,
}

// ---------------------------------------------------------------------------
// Typed YAML configuration structs for NRF URI seeding
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct NrfClientYaml {
    uri: String,
}

#[derive(Debug, Default, Deserialize)]
struct SbiClientYaml {
    nrf: Option<Vec<NrfClientYaml>>,
}

#[derive(Debug, Default, Deserialize)]
struct SbiServerYaml {
    address: Option<String>,
    port: Option<u16>,
    /// The host advertised to the NRF and in callback URIs (#1312).
    advertise: Option<String>,
}

/// SBI OAuth2 enforcement knob (`bsf.sbi.oauth2.require`).
///
/// Defaults to disabled so the existing dev/E2E path keeps working without
/// tokens; the production/docker `bsf-oauth2.yaml` variant sets it true.
#[derive(Debug, Default, Deserialize)]
struct SbiOauth2Yaml {
    require: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct SbiYaml {
    server: Option<Vec<SbiServerYaml>>,
    client: Option<SbiClientYaml>,
    oauth2: Option<SbiOauth2Yaml>,
}

#[derive(Debug, Default, Deserialize)]
struct StaleRegistrationYaml {
    /// Seconds a binding goes unasked about (default 3600; 0 turns it off).
    check_interval: Option<u32>,
}

/// `bsf.limits` (#3011): the most bindings held of each kind.
#[derive(Debug, Default, Deserialize)]
struct LimitsYaml {
    pdu_session_bindings: Option<usize>,
    ue_bindings: Option<usize>,
    mbs_bindings: Option<usize>,
}

/// The limits: the `--max-sess` flag, then the YAML, then the default. A limit of 0
/// would refuse every binding, so it is an error.
fn binding_limits(max_sess: Option<usize>, yaml: &LimitsYaml) -> Result<context::BindingLimits> {
    let default = context::BindingLimits::default();
    let limits = context::BindingLimits {
        pdu_session: max_sess
            .or(yaml.pdu_session_bindings)
            .unwrap_or(default.pdu_session),
        ue: yaml.ue_bindings.unwrap_or(default.ue),
        mbs: yaml.mbs_bindings.unwrap_or(default.mbs),
    };
    if limits.pdu_session == 0 || limits.ue == 0 || limits.mbs == 0 {
        anyhow::bail!("a binding limit is 0 (--max-sess, bsf.limits): {limits:?}");
    }
    Ok(limits)
}

#[derive(Debug, Default, Deserialize)]
struct BsfSection {
    sbi: Option<SbiYaml>,
    limits: Option<LimitsYaml>,
    /// #3009: the questions to a PCF whether its bindings are still valid.
    stale_registration: Option<StaleRegistrationYaml>,
}

/// Process-wide OAuth2 client for automatic Bearer-token acquisition on
/// outbound SBI calls (set only when `bsf.sbi.oauth2.require` is true).
static OAUTH2_CLIENT: OnceLock<Option<Arc<OAuth2Client>>> = OnceLock::new();

/// The shared OAuth2 client, if SBI OAuth2 enforcement is enabled.
#[allow(dead_code)]
fn oauth2_client() -> Option<Arc<OAuth2Client>> {
    OAUTH2_CLIENT.get().and_then(|opt| opt.clone())
}

/// #1665: the outbound OAuth2 client this BSF installs at startup: under the
/// `production` SBI profile or the `sbi.oauth2.require` knob, when an NRF is
/// configured (see [`nextgcore_sbi::oauth::outbound_oauth2_client`]).
fn outbound_oauth2_client(
    profile: nextgcore_sbi::security::SbiProfile,
    require_oauth2: bool,
    nrf_uri: Option<&str>,
) -> Option<Arc<OAuth2Client>> {
    nextgcore_sbi::oauth::outbound_oauth2_client(
        profile,
        require_oauth2,
        nrf_uri,
        nextgcore_sbi::types::NfType::Bsf,
    )
}

#[derive(Debug, Default, Deserialize)]
struct BsfYaml {
    bsf: Option<BsfSection>,
}

/// Global shutdown flag
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// #1795: the BSF's SBI listener under the SBI security profile. Under
/// `production`: TLS from `policy`'s certificate paths (whatever `--tls` or the
/// config file said), the client certificate verified against its CA, and an
/// access token required, with BSF as the audience and the NRF's JWKS unless
/// the NF configured its own (TS 33.501 §13.1.0, §13.3, §13.4.1). A missing
/// certificate fails startup, naming it, rather than serving cleartext. Under
/// `dev` the config is left as the NF's own settings made it.
fn sbi_listener_config(
    config: NextgcoreSbiServerConfig,
    profile: nextgcore_sbi::security::SbiProfile,
    policy: &nextgcore_sbi::security::SbiSecurityPolicy,
    nrf_uri: &str,
) -> nextgcore_sbi::SbiResult<NextgcoreSbiServerConfig> {
    nextgcore_sbi::security::apply_sbi_security_policy(
        config,
        profile,
        policy,
        nextgcore_sbi::types::NfType::Bsf,
        nrf_uri,
    )
}

/// Run the BSF network function (argument parsing, context/SM init, SBI
/// server, NRF registration, event loop, graceful shutdown).
///
/// This is the whole former `fn main`; the `nextgcore-bsfd` binary target is
/// a thin wrapper calling this (Wave-6 H1 lib-targetization, zero logic diff).
#[tokio::main]
pub async fn run() -> Result<()> {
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

    log::info!("NextGCore BSF v{} starting...", env!("CARGO_PKG_VERSION"));

    // Issue: `--kill` was advertised as "Kill running instance" and did
    // NOTHING -- it logged an intention and returned success, so the process
    // exited 0 while the instance kept serving. Fail loudly instead.
    if args.kill {
        return Err(nextgcore_core::signal::kill_unsupported().into());
    }

    // Set up signal handlers
    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone())?;

    // Initialize BSF state machine
    let mut bsf_sm = BsfSmContext::new();
    bsf_sm.init();
    log::info!("BSF state machine initialized");

    // Parse configuration (if file exists) and seed NRF URI
    let mut nrf_uri_cfg: Option<String> = args.nrf_uri.clone();
    let mut require_oauth2 = false;
    let mut limits_yaml = LimitsYaml::default();
    // #1312: the YAML `server[0]`, used once the command line has had its say.
    let mut yaml_sbi = nextgcore_core::sockaddr::YamlServer::default();
    if std::path::Path::new(&args.config).exists() {
        log::info!("Loading configuration from {}", args.config);
        match std::fs::read_to_string(&args.config) {
            Ok(content) => {
                log::debug!("Configuration file loaded ({} bytes)", content.len());
                // Seed NRF URI into SBI context for NF registration
                {
                    // #1313 review: a config that does not parse fails startup
                    // rather than falling back to the defaults (the bind among them).
                    let yaml: BsfYaml = serde_yaml::from_str(&content).map_err(|e| {
                        anyhow::anyhow!("configuration file {} does not parse: {e}", args.config)
                    })?;
                    if let Some(bsf) = yaml.bsf {
                        limits_yaml = bsf.limits.unwrap_or_default();
                        if let Some(secs) = bsf.stale_registration.and_then(|s| s.check_interval) {
                            stale::set_interval(secs).map_err(|e| anyhow::anyhow!(e))?;
                        }
                        if let Some(sbi) = bsf.sbi {
                            // Override the advertised/bind SBI address with the
                            // routable address from config so the NRF NFProfile
                            // advertises a reachable endpoint (not 0.0.0.0).
                            if let Some(server) = sbi.server.as_ref().and_then(|s| s.first()) {
                                yaml_sbi = nextgcore_core::sockaddr::YamlServer {
                                    address: server.address.clone(),
                                    port: server.port,
                                    advertise: server.advertise.clone(),
                                };
                            }
                            if let Some(client) = sbi.client {
                                if let Some(nrf_list) = client.nrf {
                                    if let Some(nrf) = nrf_list.first() {
                                        log::info!("NRF URI configured: {}", nrf.uri);
                                        nrf_uri_cfg = Some(nrf.uri.clone());
                                        nextgcore_sbi::context::global_context()
                                            .set_nrf_uri(&nrf.uri)
                                            .await;
                                    }
                                }
                            }
                            // SBI OAuth2 enforcement knob (bsf.sbi.oauth2.require).
                            require_oauth2 = sbi.oauth2.and_then(|o| o.require).unwrap_or(false);
                        }
                    }
                }
            }
            Err(e) => {
                log::warn!("Failed to read configuration file: {e}");
            }
        }
    } else {
        log::debug!("Configuration file not found: {}", args.config);
    }

    // Initialize BSF context
    context::bsf_context_init_with(binding_limits(args.max_sess, &limits_yaml)?);

    // Load persisted bindings from database (if available) without blocking
    // the async runtime (sync -> async Mongo).
    context::load_persisted_bindings_async().await;

    // Build SBI server configuration (legacy, for context)
    // #1312: bind CLI, then YAML, then loopback; advertise --sbi-advertise, then
    // NEXTGCORE_SBI_ADVERTISE, then the YAML advertise, then the bind (never a wildcard).
    let sbi = nextgcore_core::sockaddr::SbiEndpoint::resolve(
        args.sbi_addr.as_deref(),
        args.sbi_port,
        args.sbi_advertise.as_deref(),
        yaml_sbi.address.as_deref(),
        yaml_sbi.port,
        yaml_sbi.advertise.as_deref(),
        7777,
    );
    let sbi_config = SbiServerConfig {
        addr: sbi.host.clone(),
        port: sbi.port,
        // #1795: the listener below serves TLS under `--tls` or the production
        // profile, so what this NF publishes says so too.
        tls_enabled: args.tls || nextgcore_sbi::security::SbiProfile::resolve().is_production(),
        tls_cert: args.tls_cert.clone(),
        tls_key: args.tls_key.clone(),
        nrf_uri: args.nrf_uri.clone(),
    };

    // Open legacy SBI server (for context initialization)
    bsf_sbi_open(Some(sbi_config))
        .await
        .map_err(|e| anyhow::anyhow!(e))?;

    // Start actual HTTP/2 SBI server using nextgcore-sbi
    let sbi_addr: SocketAddr = nextgcore_core::sockaddr::parse_listen_addr(&sbi.host, sbi.port)
        .context("Invalid SBI address")?;
    // #1308: loopback by default; say which setting opens it to remote peers.
    nextgcore_core::sockaddr::warn_if_loopback_listener(
        "SBI",
        &sbi_addr,
        "--sbi-addr (or bsf.sbi.server[0].address in the config file)",
    );
    let mut sbi_server_config = NextgcoreSbiServerConfig::new(sbi_addr);
    // #1795: `--tls` reaches the listener it advertises (under `dev`; the
    // profile's certificate wins under `production`).
    if args.tls {
        sbi_server_config = sbi_server_config.with_tls(
            args.tls_key
                .as_deref()
                .unwrap_or("/etc/nextgcore/tls/server.key"),
            args.tls_cert
                .as_deref()
                .unwrap_or("/etc/nextgcore/tls/server.crt"),
        );
    }
    // #1665: the outbound token client follows the SBI security profile as well
    // as the knob. The production profile's AMF/AUSF/SMF/UDM demand a token on
    // every service request (TS 33.501 §13.4.1.1.2), whatever this listener asks.
    let sbi_profile = nextgcore_sbi::security::SbiProfile::resolve();
    let _ = OAUTH2_CLIENT.set(outbound_oauth2_client(
        sbi_profile,
        require_oauth2,
        nrf_uri_cfg.as_deref(),
    ));
    // #1667: the same client gives this NF's own NRF calls their access token.
    nextgcore_sbi::nrf_tls::set_nrf_oauth2_client(OAUTH2_CLIENT.get().cloned().flatten());
    if require_oauth2 {
        // Server side (TS 33.501 §13.4.1): verify incoming Bearer tokens
        // against the NRF's JWKS and require the token's `aud` to include this
        // NF's own type ("BSF"). With no NRF URI configured the server fails
        // closed (503).
        sbi_server_config.require_oauth2 = true;
        sbi_server_config.oauth2_jwks_uri = nrf_uri_cfg
            .as_deref()
            .map(|uri| JwksCache::for_nrf(uri).jwks_uri().to_string());
        sbi_server_config = sbi_server_config.with_expected_audience_nf_type(NfType::Bsf);

        log::info!(
            "OAuth2 enforcement enabled (JWKS: {})",
            sbi_server_config
                .oauth2_jwks_uri
                .as_deref()
                .unwrap_or("UNCONFIGURED")
        );
    }
    // #1795: the listener follows the SBI security profile.
    let sbi_server_config = sbi_listener_config(
        sbi_server_config,
        sbi_profile,
        &nextgcore_sbi::security::SbiSecurityPolicy::for_profile(sbi_profile),
        nrf_uri_cfg.as_deref().unwrap_or_default(),
    )
    .map_err(|e| anyhow::anyhow!("SBI security profile: {e}"))?;
    // #1791: the NFProfile advertises the scheme this listener serves.
    let serves_tls = sbi_server_config.scheme == nextgcore_sbi::types::UriScheme::Https;
    let sbi_server = SbiServer::new(sbi_server_config);

    sbi_server
        .start(bsf_sbi_request_handler)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI server: {e}"))?;

    log::info!("SBI HTTP/2 server listening on {sbi_addr}");

    // #1334: the Prometheus endpoint, on NEXTGCORE_METRICS_BIND (loopback by default,
    // #837) and BSF_METRICS_PORT (9090). Non-fatal, like smfd's.
    let _metrics = nextgcore_metrics::nf::serve_nf_metrics(
        "BSF",
        "BSF_METRICS_PORT",
        Arc::new(crate::metrics::render_prometheus),
    )
    .await;

    // Register with NRF and start heartbeat worker
    // #1482: a failed attempt is retried in the background, and the heartbeat
    // starts after the one that succeeds.
    match sbi.registration_host() {
        Ok(host) => {
            let (host, port, tls) = (host.to_string(), sbi.port, serves_tls);
            nextgcore_sbi::heartbeat::register_or_retry(
                "BSF",
                Default::default(),
                move || {
                    let host = host.clone();
                    async move {
                        register_with_nrf(&host, port, tls)
                            .await
                            .map(nextgcore_sbi::heartbeat::registered_id)
                    }
                },
                |nf_instance_id| {
                    // G2-2: PATCH a real NFProfile "/load" gauge to NRF each heartbeat
                    // (BSF bindings vs configured capacity; TS 29.510 §5.2.2.3.2).
                    nextgcore_sbi::heartbeat::spawn_heartbeat_worker_with_load(
                        nf_instance_id,
                        5,
                        || {
                            let load = crate::context::get_sess_load();
                            load.clamp(0, 100) as u8
                        },
                    );
                },
            )
            .await;
        }
        Err(e) => log::warn!("NRF registration not attempted (will operate without NRF): {e}"),
    }

    log::info!("NextGCore BSF ready");

    // Main event loop (async)
    run_event_loop_async(&mut bsf_sm, shutdown).await?;

    // Graceful shutdown
    log::info!("Shutting down...");

    // #235: NFDeregister (TS 29.510 5.2.2.2.3) BEFORE the listener goes
    // away, so the NRF stops handing this profile to consumers instead of
    // waiting out its supervision timer. Stopping the server first would
    // open the bad window: not serving, but still advertised.
    nextgcore_sbi::heartbeat::deregister_self().await;

    // Stop SBI server
    sbi_server
        .stop()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to stop SBI server: {e}"))?;
    log::info!("SBI HTTP/2 server stopped");

    // Close legacy SBI server
    bsf_sbi_close().await;
    log::info!("SBI server closed");

    // Cleanup state machine
    bsf_sm.fini();
    log::info!("BSF state machine finalized");

    // Cleanup context
    bsf_context_final();
    log::info!("BSF context finalized");

    log::info!("NextGCore BSF stopped");
    Ok(())
}

/// SBI request handler for BSF.
///
/// Public so strict-peer integration tests (Wave-6 H1/H2) can route real
/// consumer-built `SbiRequest`s through the real BSF validation/handlers
/// in-process instead of a lenient mock.
pub async fn bsf_sbi_request_handler(request: SbiRequest) -> SbiResponse {
    // #1334: Nbsf_Management operations, counted by outcome.
    let operation = crate::metrics::classify(&request.header.method, &request.header.uri);
    let response = bsf_sbi_route(request).await;
    if let Some(op) = operation {
        crate::metrics::observe(op, response.status);
    }
    response
}

async fn bsf_sbi_route(request: SbiRequest) -> SbiResponse {
    let method = request.header.method.as_str();
    let uri = &request.header.uri;

    log::debug!(
        "BSF SBI request: {method} {uri}",
        uri = nextgcore_sbi::log_redact::redact_callback_tokens(uri)
    );

    // Parse the URI path
    let path = uri.split('?').next().unwrap_or(uri);
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    // Route based on service and resource
    // Expected paths:
    // - /nbsf-management/v1/pcfBindings
    // - /nbsf-management/v1/pcfBindings/{bindingId}

    if parts.len() < 3 {
        return send_not_found("Invalid path", None);
    }

    let service = parts[0];
    let _version = parts[1];
    let resource = parts[2];

    match (service, resource, method) {
        // #98: Nbsf_Management event subscriptions (TS 29.521 §4.2.6-4.2.8).
        // These replace the bsfd-13 501 stub, which sat on
        // `pcfBindings/{id}/subscriptions` — a path the spec does not define — while
        // the spec's own top-level `/subscriptions` was unrouted and fell through
        // to 405.
        ("nbsf-management", "subscriptions", "POST") if parts.len() == 3 => {
            handle_bsf_subscription_create(&request).await
        }
        ("nbsf-management", "subscriptions", "PUT") if parts.len() >= 4 => {
            handle_bsf_subscription_replace(parts[3], &request).await
        }
        ("nbsf-management", "subscriptions", "DELETE") if parts.len() >= 4 => {
            handle_bsf_subscription_delete(parts[3], &request).await
        }
        // A defined resource reached with the wrong method answers 405 WITH an
        // Allow header (the shared helper #229 added), rather than the bare 405
        // the fallthrough gives.
        ("nbsf-management", "subscriptions", _) if parts.len() == 3 => {
            nextgcore_sbi::server::send_method_not_allowed_with_allow(method, uri, &["POST"])
        }
        ("nbsf-management", "subscriptions", _) => {
            nextgcore_sbi::server::send_method_not_allowed_with_allow(
                method,
                uri,
                &["PUT", "DELETE"],
            )
        }
        // BSF Management Service (nbsf-management) — PDU-session bindings
        ("nbsf-management", "pcfBindings", "POST") => handle_pcf_binding_create(&request).await,
        // #98: TS 29.521 defines only DELETE and PATCH on
        // /pcfBindings/{bindingId} — there is no GET. Serving one told a
        // strict OpenAPI-validating peer this BSF has a resource operation the
        // API does not define. 405 WITH the Allow header naming what the
        // resource does support, rather than a bare 404, so the consumer learns
        // the resource exists and which verbs it takes.
        ("nbsf-management", "pcfBindings", "GET") if parts.len() >= 4 => {
            nextgcore_sbi::server::send_method_not_allowed_with_allow(
                method,
                uri,
                &["DELETE", "PATCH"],
            )
        }
        ("nbsf-management", "pcfBindings", "GET") => handle_pcf_binding_discovery(&request).await,
        ("nbsf-management", "pcfBindings", "DELETE") if parts.len() >= 4 => {
            let binding_id = parts[3];
            handle_pcf_binding_delete(binding_id, &request).await
        }
        ("nbsf-management", "pcfBindings", "PATCH") if parts.len() >= 4 => {
            let binding_id = parts[3];
            handle_pcf_binding_update(binding_id, &request).await
        }
        // bsfd-11: pcf-ue-bindings resource
        ("nbsf-management", "pcf-ue-bindings", "POST") => {
            handle_pcf_ue_binding_create(&request).await
        }
        ("nbsf-management", "pcf-ue-bindings", "GET") if parts.len() >= 4 => {
            handle_pcf_ue_binding_get(parts[3]).await
        }
        ("nbsf-management", "pcf-ue-bindings", "GET") => {
            handle_pcf_ue_binding_discovery(&request).await
        }
        ("nbsf-management", "pcf-ue-bindings", "DELETE") if parts.len() >= 4 => {
            handle_pcf_ue_binding_delete(parts[3], &request).await
        }
        ("nbsf-management", "pcf-ue-bindings", "PATCH") if parts.len() >= 4 => {
            handle_pcf_ue_binding_update(parts[3], &request).await
        }
        // bsfd-12: pcf-mbs-bindings resource
        ("nbsf-management", "pcf-mbs-bindings", "POST") => {
            handle_pcf_mbs_binding_create(&request).await
        }
        ("nbsf-management", "pcf-mbs-bindings", "GET") if parts.len() >= 4 => {
            handle_pcf_mbs_binding_get(parts[3]).await
        }
        ("nbsf-management", "pcf-mbs-bindings", "GET") => {
            handle_pcf_mbs_binding_discovery(&request).await
        }
        ("nbsf-management", "pcf-mbs-bindings", "DELETE") if parts.len() >= 4 => {
            handle_pcf_mbs_binding_delete(parts[3], &request).await
        }
        ("nbsf-management", "pcf-mbs-bindings", "PATCH") if parts.len() >= 4 => {
            handle_pcf_mbs_binding_update(parts[3], &request).await
        }

        _ => {
            log::warn!(
                "Unknown BSF request: {method} {uri}",
                uri = nextgcore_sbi::log_redact::redact_callback_tokens(uri)
            );
            send_method_not_allowed(method, uri)
        }
    }
}

// PCF Binding handlers

/// BSF-supported SBI feature bitmask (TS 29.521 Table 5.8-1, hex encoding).
/// Feature 1 = MultiUeAddr (bit 0 / 0x1, not supported); feature 2 =
/// BindingUpdate (bit 1 / 0x2, PATCH wired); feature 3 = SamePcf (bit 2 / 0x4,
/// duplicate detection, bsfd-07). BSF advertises BindingUpdate + SamePcf.
const BSF_SUPPORTED_FEATURES: u64 = 0x6;

/// SamePcf feature bit (TS 29.521 Table 5.8-1, feature 3 = bit 2).
const SAME_PCF_BIT: u64 = 0x4;

/// StaleRegistration feature bit (TS 29.521 Table 5.8-1, feature 9 = bit 8): the BSF
/// asks at `cleanUpCallbackUri` whether a binding is still valid (#3009). Offered on
/// PDU session bindings only: UE and MBS bindings are not asked about.
const STALE_REGISTRATION_BIT: u64 = 0x100;

/// 400 ProblemDetails for a missing mandatory PcfBinding attribute.
fn missing_mandatory(attr: &str) -> SbiResponse {
    nextgcore_sbi::server::send_error(
        400,
        "Bad Request",
        &format!("Missing mandatory attribute: {attr}"),
        Some("MANDATORY_IE_MISSING"),
    )
}

/// Build the TS 29.521 PcfBinding representation of a session.
///
/// `dnn` and `snssai` are mandatory in the schema and always emitted;
/// optional attributes are emitted only when present (incl. the persisted
/// pcfIpEndPoints).
fn binding_json(sess: &BsfSess) -> serde_json::Value {
    let mut b = serde_json::Map::new();
    b.insert(
        "pcfBindingId".to_string(),
        serde_json::Value::String(sess.binding_id.clone()),
    );
    b.insert(
        "dnn".to_string(),
        serde_json::Value::String(sess.dnn.clone().unwrap_or_default()),
    );
    let mut snssai = serde_json::Map::new();
    snssai.insert(
        "sst".to_string(),
        serde_json::Value::Number(sess.s_nssai.sst.into()),
    );
    if let Some(sd) = sess.s_nssai.sd_to_string() {
        snssai.insert("sd".to_string(), serde_json::Value::String(sd));
    }
    b.insert("snssai".to_string(), serde_json::Value::Object(snssai));
    if let Some(ref v) = sess.ipv4addr_string {
        b.insert("ipv4Addr".to_string(), serde_json::Value::String(v.clone()));
    }
    if let Some(ref v) = sess.ipv6prefix_string {
        b.insert(
            "ipv6Prefix".to_string(),
            serde_json::Value::String(v.clone()),
        );
    }
    if let Some(ref v) = sess.mac_addr48 {
        b.insert(
            "macAddr48".to_string(),
            serde_json::Value::String(v.clone()),
        );
    }
    if let Some(ref v) = sess.ip_domain {
        b.insert("ipDomain".to_string(), serde_json::Value::String(v.clone()));
    }
    if let Some(ref v) = sess.supi {
        b.insert("supi".to_string(), serde_json::Value::String(v.clone()));
    }
    if let Some(ref v) = sess.gpsi {
        b.insert("gpsi".to_string(), serde_json::Value::String(v.clone()));
    }
    if let Some(ref v) = sess.pcf_fqdn {
        b.insert("pcfFqdn".to_string(), serde_json::Value::String(v.clone()));
    }
    // #98: NO `expiry` on PcfBinding. TS 29.521's PcfBinding schema does not
    // define one — `expiry` belongs to the SUBSCRIPTION resource — so emitting it
    // here made every binding response fail strict schema validation. The value is
    // still held on the session, which goes at that time; it is simply not a wire
    // member of this resource.
    //
    // `cleanUpCallbackUri` is left out as well: this body also answers discovery by
    // other NFs, and the URI may hold a token of the PCF.
    if !sess.pcf_ip.is_empty() {
        let endpoints: Vec<serde_json::Value> = sess
            .pcf_ip
            .iter()
            .map(|ep| {
                let mut e = serde_json::Map::new();
                if let Some(ref a) = ep.addr {
                    e.insert(
                        "ipv4Address".to_string(),
                        serde_json::Value::String(a.clone()),
                    );
                }
                if let Some(ref a6) = ep.addr6 {
                    e.insert(
                        "ipv6Address".to_string(),
                        serde_json::Value::String(a6.clone()),
                    );
                }
                if ep.is_port {
                    e.insert(
                        "port".to_string(),
                        serde_json::Value::Number(ep.port.into()),
                    );
                }
                serde_json::Value::Object(e)
            })
            .collect();
        b.insert(
            "pcfIpEndPoints".to_string(),
            serde_json::Value::Array(endpoints),
        );
    }
    if !sess.ipv4_frame_route_list.is_empty() {
        b.insert(
            "ipv4FrameRouteList".to_string(),
            serde_json::Value::Array(
                sess.ipv4_frame_route_list
                    .iter()
                    .map(|s| serde_json::Value::String(s.clone()))
                    .collect(),
            ),
        );
    }
    if !sess.ipv6_frame_route_list.is_empty() {
        b.insert(
            "ipv6FrameRouteList".to_string(),
            serde_json::Value::Array(
                sess.ipv6_frame_route_list
                    .iter()
                    .map(|s| serde_json::Value::String(s.clone()))
                    .collect(),
            ),
        );
    }
    // bsfd-08: optional PCF identity / Diameter addressing fields
    if let Some(ref v) = sess.pcf_id {
        b.insert("pcfId".to_string(), serde_json::Value::String(v.clone()));
    }
    if let Some(ref v) = sess.pcf_set_id {
        b.insert("pcfSetId".to_string(), serde_json::Value::String(v.clone()));
    }
    if let Some(ref v) = sess.bind_level {
        b.insert(
            "bindLevel".to_string(),
            serde_json::Value::String(v.clone()),
        );
    }
    if let Some(ref v) = sess.recovery_time {
        b.insert(
            "recoveryTime".to_string(),
            serde_json::Value::String(v.clone()),
        );
    }
    if let Some(ref v) = sess.pcf_diam_host {
        b.insert(
            "pcfDiamHost".to_string(),
            serde_json::Value::String(v.clone()),
        );
    }
    if let Some(ref v) = sess.pcf_diam_realm {
        b.insert(
            "pcfDiamRealm".to_string(),
            serde_json::Value::String(v.clone()),
        );
    }
    // bsfd-06: echo the per-session negotiated suppFeat (consumer ∩ BSF-supported).
    // Omit when zero per the C cardinality (TS 29.521 §5.8).
    if sess.management_features != 0 {
        b.insert(
            "suppFeat".to_string(),
            serde_json::Value::String(format!("{:X}", sess.management_features)),
        );
    }
    serde_json::Value::Object(b)
}

/// Parse a TS 29.510 IpEndPoint array into PcfIpEndpoint records.
fn parse_pcf_ip_endpoints(v: &serde_json::Value) -> Vec<context::PcfIpEndpoint> {
    v.as_array()
        .map(|endpoints| {
            endpoints
                .iter()
                .map(|ep| context::PcfIpEndpoint {
                    addr: ep
                        .get("ipv4Address")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                    addr6: ep
                        .get("ipv6Address")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                    is_port: ep.get("port").is_some(),
                    port: ep.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// TS 29.510 `IpEndPoint` array of `endpoints`.
fn ip_end_points(endpoints: &[context::PcfIpEndpoint]) -> serde_json::Value {
    endpoints
        .iter()
        .map(|ep| {
            let mut e = serde_json::Map::new();
            if let Some(ref a) = ep.addr {
                e.insert("ipv4Address".to_string(), serde_json::json!(a));
            }
            if let Some(ref a6) = ep.addr6 {
                e.insert("ipv6Address".to_string(), serde_json::json!(a6));
            }
            if ep.is_port {
                e.insert("port".to_string(), serde_json::json!(ep.port));
            }
            serde_json::Value::Object(e)
        })
        .collect()
}

/// The S-NSSAI `snssai` with its `sst`, already read.
fn binding_snssai(snssai: &serde_json::Value, sst: u64) -> context::SNssai {
    let sd = snssai["sd"]
        .as_str()
        .and_then(|s| u32::from_str_radix(s, 16).ok());
    context::SNssai::new(sst as u8, sd)
}

/// #3016: a `paraCom`. The error is the member that has no valid value.
fn parameter_combination(
    asked: &serde_json::Value,
) -> Result<context::ParameterCombination, &'static str> {
    let text = |name: &'static str| match asked.get(name) {
        None => Ok(None),
        Some(v) => v.as_str().map(|v| Some(v.to_string())).ok_or(name),
    };
    let snssai = match asked.get("snssai") {
        None => None,
        Some(v) => {
            let sst = v["sst"].as_u64().filter(|sst| *sst <= 255);
            Some(binding_snssai(v, sst.ok_or("snssai")?))
        }
    };
    if !asked.is_object() {
        return Err("not an object");
    }
    Ok(context::ParameterCombination {
        supi: text("supi")?,
        dnn: text("dnn")?,
        snssai,
    })
}

/// The 403 of the SamePcf feature (TS 29.521 §4.2.2.2): another PCF, that of
/// `held`, has the combination.
fn same_pcf_refusal(held: &context::BsfSess) -> SbiResponse {
    let mut ext = serde_json::json!({
        "status": 403,
        "cause": "EXISTING_BINDING_INFO_FOUND",
    });
    // BindingResp (the ExtProblemDetails extension) defines
    // pcfSmFqdn / pcfSmIpEndPoints: the Npcf_SMPolicyControl
    // endpoint, NOT the PolicyAuthorization address. Emitting
    // pcf_fqdn here advertised the wrong service and routed
    // SamePcf recovery to the wrong node. Fall back to the
    // PolicyAuthorization address only when no SM address was
    // registered, and say so rather than substituting silently.
    let sm_fqdn = held.pcf_sm_fqdn.as_ref().or_else(|| {
        if held.pcf_fqdn.is_some() {
            log::warn!(
                "SamePcf 403: no pcfSmFqdn registered for this binding; \
                 falling back to pcfFqdn, which may not host \
                 Npcf_SMPolicyControl"
            );
        }
        held.pcf_fqdn.as_ref()
    });
    if let Some(fqdn) = sm_fqdn {
        ext["pcfSmFqdn"] = serde_json::json!(fqdn);
    }
    let sm_eps = if !held.pcf_sm_ip.is_empty() {
        &held.pcf_sm_ip
    } else {
        &held.pcf_ip
    };
    if !sm_eps.is_empty() {
        ext["pcfSmIpEndPoints"] = ip_end_points(sm_eps);
    }
    // TS 29.521 declares this 403 as application/problem+json with
    // ExtProblemDetails. with_json_body hardcodes application/json
    // (message.rs:553), and with_problem cannot be used because
    // ExtProblemDetails is allOf [ProblemDetails, BindingResp] -- it
    // carries members the typed ProblemDetails has no room for.
    SbiResponse::with_status(403).with_body(ext.to_string(), "application/problem+json")
}

async fn handle_pcf_binding_create(request: &SbiRequest) -> SbiResponse {
    log::info!("PCF Binding Create");

    // #1937: the PCF this binding is bound to, before anything is stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(
        request,
        "Nbsf_Management_Register",
    ) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MANDATORY_IE_MISSING")),
    };

    let binding_data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => {
            return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_MSG_FORMAT"))
        }
    };

    // Mandatory attributes per TS 29.521 PcfBinding: dnn + snssai.
    let Some(dnn) = binding_data.get("dnn").and_then(|v| v.as_str()) else {
        return missing_mandatory("dnn");
    };
    let Some(sst) = binding_data
        .get("snssai")
        .and_then(|s| s.get("sst"))
        .and_then(|v| v.as_u64())
    else {
        return missing_mandatory("snssai");
    };

    // UE address: at least one of ipv4Addr / ipv6Prefix / macAddr48
    // (MAC-only bindings for Ethernet PDU sessions are valid).
    let ipv4addr = binding_data.get("ipv4Addr").and_then(|v| v.as_str());
    let ipv6prefix = binding_data.get("ipv6Prefix").and_then(|v| v.as_str());
    let mac_addr48 = binding_data.get("macAddr48").and_then(|v| v.as_str());
    if ipv4addr.is_none() && ipv6prefix.is_none() && mac_addr48.is_none() {
        return missing_mandatory("ipv4Addr|ipv6Prefix|macAddr48");
    }
    if let Some(mac) = mac_addr48 {
        if context::normalize_mac(mac).is_none() {
            return nextgcore_sbi::server::send_error(
                400,
                "Bad Request",
                &format!("Invalid macAddr48: {mac}"),
                Some("MANDATORY_IE_INCORRECT"),
            );
        }
    }

    // Optional expiry: must be a valid RFC 3339 DateTime when present.
    let expiry = binding_data.get("expiry").and_then(|v| v.as_str());
    if let Some(e) = expiry {
        if context::rfc3339_to_epoch(e).is_none() {
            return nextgcore_sbi::server::send_error(
                400,
                "Bad Request",
                &format!("expiry is not a valid RFC 3339 DateTime: {e}"),
                Some("MANDATORY_IE_INCORRECT"),
            );
        }
    }

    // bsfd-08: parse PCF address and identity attributes early (needed for
    // bsfd-05 mandatory check and bsfd-07 duplicate detection).
    let pcf_fqdn = binding_data.get("pcfFqdn").and_then(|v| v.as_str());
    let has_pcf_endpoints = binding_data
        .get("pcfIpEndPoints")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty());
    let pcf_diam_host = binding_data.get("pcfDiamHost").and_then(|v| v.as_str());
    let pcf_diam_realm = binding_data.get("pcfDiamRealm").and_then(|v| v.as_str());
    let has_pcf_diam = pcf_diam_host.is_some() && pcf_diam_realm.is_some();
    let pcf_id_val = binding_data.get("pcfId").and_then(|v| v.as_str());
    let pcf_set_id_val = binding_data.get("pcfSetId").and_then(|v| v.as_str());
    let bind_level_val = binding_data.get("bindLevel").and_then(|v| v.as_str());
    let recovery_time_val = binding_data.get("recoveryTime").and_then(|v| v.as_str());

    // bsfd-05: a PcfBinding must carry at least one PCF address:
    // pcfFqdn, pcfIpEndPoints, or pcfDiamHost+pcfDiamRealm (Rx interface).
    if pcf_fqdn.is_none() && !has_pcf_endpoints && !has_pcf_diam {
        return missing_mandatory("pcfFqdn|pcfIpEndPoints");
    }

    // bsfd-06: negotiate suppFeat = consumer_requested ∩ BSF_SUPPORTED_FEATURES.
    let consumer_feat = binding_data
        .get("suppFeat")
        .and_then(|v| v.as_str())
        .and_then(|s| u64::from_str_radix(s, 16).ok())
        .unwrap_or(0);
    let negotiated_features = consumer_feat & (BSF_SUPPORTED_FEATURES | STALE_REGISTRATION_BIT);

    // #3009: where the PCF answers whether this binding is still valid.
    let clean_up_callback = binding_data
        .get("cleanUpCallbackUri")
        .and_then(|v| v.as_str());
    if let Some(refused) = clean_up_callback.and_then(refuse_clean_up_callback) {
        return refused;
    }

    // bsfd-07: SamePcf duplicate detection.
    // Only when the SamePcf feature was negotiated AND paraCom is present.
    let snssai = binding_snssai(&binding_data["snssai"], sst);
    let supi = binding_data.get("supi").and_then(|v| v.as_str());
    let same_pcf = match binding_data.get("paraCom") {
        Some(asked) if negotiated_features & SAME_PCF_BIT != 0 => {
            match parameter_combination(asked) {
                // It names nothing to compare: the binding's own values.
                Ok(context::ParameterCombination {
                    supi: None,
                    dnn: None,
                    snssai: None,
                }) => supi.map(|supi| context::ParameterCombination {
                    supi: Some(supi.to_string()),
                    dnn: Some(dnn.to_string()),
                    snssai: Some(snssai.clone()),
                }),
                Ok(asked) => Some(asked),
                Err(member) => {
                    return send_bad_request(
                        &format!("Invalid paraCom: {member}"),
                        Some("OPTIONAL_IE_INCORRECT"),
                    )
                }
            }
        }
        _ => None,
    };

    // Add session to context. It has what `paraCom` is compared with from the
    // start, so that a registration at the same time finds it (#3016).
    let ctx = bsf_self();
    let sess = context::BsfContext::sess_of_addresses(ipv4addr, ipv6prefix, mac_addr48).and_then(
        |mut sess| {
            sess.dnn = Some(dnn.to_string());
            sess.s_nssai = snssai;
            sess.supi = supi.map(str::to_string);
            // For the answer to such a registration.
            sess.pcf_fqdn = pcf_fqdn.map(str::to_string);
            sess.pcf_ip = parse_pcf_ip_endpoints(&binding_data["pcfIpEndPoints"]);
            sess.pcf_sm_fqdn = binding_data["pcfSmFqdn"].as_str().map(str::to_string);
            sess.pcf_sm_ip = parse_pcf_ip_endpoints(&binding_data["pcfSmIpEndPoints"]);
            let now = nextgcore_sbi::datetime::now_epoch_secs() as i64;
            let context = ctx.read().map_err(|_| context::BindingRefused::Full)?;
            Ok(context.sess_add_same_pcf(sess, same_pcf.as_ref(), now))
        },
    );
    let sess = match sess {
        Ok(Err(held)) => return same_pcf_refusal(&held),
        Ok(Ok(sess)) => sess,
        Err(why) => Err(why),
    };

    match sess {
        Ok(mut sess) => {
            sess.owner = owner;
            if let Some(gpsi) = binding_data.get("gpsi").and_then(|v| v.as_str()) {
                sess.gpsi = Some(gpsi.to_string());
            }
            if let Some(ip_domain) = binding_data.get("ipDomain").and_then(|v| v.as_str()) {
                sess.ip_domain = Some(ip_domain.to_string());
            }
            // bsfd-06: store the negotiated suppFeat for this session.
            sess.management_features = negotiated_features;

            // Framed routes (PcfBinding.ipv4FrameRouteList / ipv6FrameRouteList,
            // :1126-1134). Only the PATCH path parsed these, yet discovery
            // matching depends on them (context ipv4_in_frame_routes /
            // ipv6_in_frame_routes), so a UE reachable only via a framed route was
            // undiscoverable after a conformant registration.
            if let Some(routes) = binding_data
                .get("ipv4FrameRouteList")
                .and_then(|v| v.as_array())
            {
                sess.ipv4_frame_route_list = routes
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
            }
            if let Some(routes) = binding_data
                .get("ipv6FrameRouteList")
                .and_then(|v| v.as_array())
            {
                sess.ipv6_frame_route_list = routes
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
            }
            if let Some(e) = expiry {
                sess.set_expiry(e);
            }
            // bsfd-08: optional PCF identity and Diameter fields.
            if let Some(v) = pcf_id_val {
                sess.pcf_id = Some(v.to_string());
            }
            if let Some(v) = pcf_set_id_val {
                sess.pcf_set_id = Some(v.to_string());
            }
            if let Some(v) = bind_level_val {
                sess.bind_level = Some(v.to_string());
            }
            if let Some(v) = recovery_time_val {
                sess.recovery_time = Some(v.to_string());
            }
            if let Some(v) = pcf_diam_host {
                sess.pcf_diam_host = Some(v.to_string());
            }
            if let Some(v) = pcf_diam_realm {
                sess.pcf_diam_realm = Some(v.to_string());
            }

            // #3009: a binding lives until its PCF removes it, or until the `expiry`
            // the PCF gave. Age alone does not end it: the BSF asks the PCF.
            if negotiated_features & STALE_REGISTRATION_BIT != 0 {
                sess.set_clean_up_callback(clean_up_callback);
            }
            // Stored before the awaited persist (#2084): a future dropped at that
            // await must not leave a half-filled record.
            if let Ok(context) = ctx.read() {
                context.sess_update(&sess);
            }
            context::persist_binding_async(sess.clone()).await;

            log::info!(
                "PCF Binding created (id={}, expiry={:?}, stale checks={})",
                sess.binding_id,
                sess.expiry,
                sess.stale_check_at.is_some()
            );

            // #98 / TS 29.521 §4.2.6.3: tell every matching subscriber the binding
            // was registered. `pcfForPduSessInfos` carries the identity of the
            // binding rather than only its id, so a subscriber can tell WHICH PCF
            // now serves the session — which is the whole point of a PCF watching
            // for a binding created by a different PCF.
            spawn_bsf_notifications(
                "PCF_PDU_SESSION_BINDING_REGISTRATION",
                sess.supi.as_deref(),
                &sess.binding_id,
                pdu_session_event_info(&sess),
            );

            SbiResponse::with_status(201)
                .with_header(
                    "Location",
                    format!("/nbsf-management/v1/pcfBindings/{}", sess.binding_id),
                )
                .with_json_body(&binding_json(&sess))
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        Err(context::BindingRefused::Address) => send_bad_request(
            "ipv4Addr, ipv6Prefix or macAddr48 does not parse",
            Some("MANDATORY_IE_INCORRECT"),
        ),
        Err(context::BindingRefused::Full) => table_full("PDU session"),
    }
}

/// #3011: 500 INSUFFICIENT_RESOURCES (TS 29.500 Table 5.2.7.2-1), as for a full
/// subscription table. The request was good, so it is not a 400.
fn table_full(kind: &str) -> SbiResponse {
    nextgcore_sbi::server::send_error(
        500,
        "Internal Server Error",
        &format!("the BSF holds the maximum number of {kind} bindings"),
        Some("INSUFFICIENT_RESOURCES"),
    )
}

/// 400 when a `cleanUpCallbackUri` is not one the BSF can POST to. The value is not
/// repeated: it may hold a token.
fn refuse_clean_up_callback(uri: &str) -> Option<SbiResponse> {
    if split_notify_uri(uri).is_some() {
        return None;
    }
    Some(nextgcore_sbi::server::send_error(
        400,
        "Bad Request",
        "cleanUpCallbackUri is not an absolute http or https URI",
        Some("OPTIONAL_IE_INCORRECT"),
    ))
}

/// The end points of a PCF, and its `pcfId`, `pcfSetId` and `bindLevel`, as far as
/// they are held.
fn insert_pcf(
    info: &mut serde_json::Map<String, serde_json::Value>,
    endpoints: &[context::PcfIpEndpoint],
    identity: [&Option<String>; 3],
) {
    if !endpoints.is_empty() {
        info.insert("pcfIpEndPoints".to_string(), ip_end_points(endpoints));
    }
    for (name, value) in ["pcfId", "pcfSetId", "bindLevel"].iter().zip(identity) {
        if let Some(value) = value {
            info.insert((*name).to_string(), serde_json::json!(value));
        }
    }
}

/// #3013: the body of the answer that makes or replaces `sub`
/// (`BsfSubscriptionResp`): the subscription, and as `eventNotifs` the bindings
/// it asks about that the BSF has already (TS 29.521 §4.2.6.2).
///
/// Read after the subscription is stored: a binding that is made meanwhile may
/// be told twice, here and in a notification, but never not at all.
fn subscription_answer(sub: &context::BsfSubscription) -> serde_json::Value {
    let now = nextgcore_sbi::datetime::now_epoch_secs();
    let (sessions, ues) = match context::bsf_self().read() {
        Ok(c) => c.bindings_of(&sub.supi, now as i64),
        Err(_) => Default::default(),
    };
    let sessions = sessions.iter().map(|s| {
        (
            "PCF_PDU_SESSION_BINDING_REGISTRATION",
            pdu_session_event_info(s),
        )
    });
    let ues = ues
        .iter()
        .map(|b| ("PCF_UE_BINDING_REGISTRATION", ue_binding_event_info(b)));
    let events: Vec<serde_json::Value> = sessions
        .chain(ues)
        .filter(|(event, _)| sub.wants(event, Some(&sub.supi), now))
        .map(|(event, mut info)| {
            info["event"] = serde_json::json!(event);
            info
        })
        .collect();
    let mut answer = sub.raw.clone();
    if let Some(answer) = answer.as_object_mut() {
        // Not what the consumer may have sent under that name.
        answer.remove("eventNotifs");
        if !events.is_empty() {
            answer.insert("eventNotifs".to_string(), serde_json::Value::Array(events));
        }
    }
    answer
}

/// The `PcfForPduSessionInfo`-shaped members describing the binding an event is
/// about (TS 29.521 `BsfEventNotification.pcfForPduSessInfos`).
///
/// Only members actually held are emitted — a `pcfFqdn` or endpoint list the BSF
/// does not have stays absent rather than being placeheld, so a subscriber can
/// tell "the PCF has no FQDN" from "the BSF did not know".
fn pdu_session_event_info(sess: &context::BsfSess) -> serde_json::Value {
    let mut info = serde_json::Map::new();
    if let Some(ref dnn) = sess.dnn {
        info.insert("dnn".to_string(), serde_json::json!(dnn));
    }
    // The binding always carries an S-NSSAI (it is one of PcfBinding's two
    // required members), so it is always emitted.
    let mut snssai = serde_json::json!({ "sst": sess.s_nssai.sst });
    if let Some(sd) = sess.s_nssai.sd {
        snssai["sd"] = serde_json::json!(format!("{sd:06x}"));
    }
    info.insert("snssai".to_string(), snssai);
    if let Some(ref fqdn) = sess.pcf_fqdn {
        info.insert("pcfFqdn".to_string(), serde_json::json!(fqdn));
    }
    // #3015: which UE address the event is about, and where the PCF is.
    if let Some(ref addr) = sess.ipv4addr_string {
        info.insert("ipv4Addr".to_string(), serde_json::json!(addr));
    }
    if let Some(ref domain) = sess.ip_domain {
        info.insert("ipDomain".to_string(), serde_json::json!(domain));
    }
    if let Some(ref prefix) = sess.ipv6prefix_string {
        info.insert("ipv6Prefixes".to_string(), serde_json::json!([prefix]));
    }
    if let Some(ref mac) = sess.mac_addr48 {
        info.insert("macAddrs".to_string(), serde_json::json!([mac]));
    }
    insert_pcf(
        &mut info,
        &sess.pcf_ip,
        [&sess.pcf_id, &sess.pcf_set_id, &sess.bind_level],
    );
    serde_json::json!({ "pcfForPduSessInfos": [serde_json::Value::Object(info)] })
}

/// The `PcfForUeInfo`-shaped members describing a UE binding
/// (TS 29.521 `BsfEventNotification.pcfForUeInfo`).
fn ue_binding_event_info(binding: &context::PcfUeBinding) -> serde_json::Value {
    let mut info = serde_json::Map::new();
    if let Some(ref fqdn) = binding.pcf_fqdn {
        info.insert("pcfFqdn".to_string(), serde_json::json!(fqdn));
    }
    insert_pcf(
        &mut info,
        &binding.pcf_ip,
        [&binding.pcf_id, &binding.pcf_set_id, &binding.bind_level],
    );
    serde_json::json!({ "pcfForUeInfo": serde_json::Value::Object(info) })
}

/// The `BsfEvent` tokens this BSF can actually emit.
///
/// PDU-session and UE binding register/deregister are the four transitions this
/// BSF observes. `SNSSAI_DNN_BINDING_REGISTRATION`/`_DEREGISTRATION` have no
/// producer here — nothing in this BSF tracks an S-NSSAI/DNN binding as a resource
/// distinct from the PDU-session binding — so a subscription naming only those is
/// refused rather than accepted and never fired.
const BSF_REPORTABLE_EVENTS: &[&str] = &[
    "PCF_PDU_SESSION_BINDING_REGISTRATION",
    "PCF_PDU_SESSION_BINDING_DEREGISTRATION",
    "PCF_UE_BINDING_REGISTRATION",
    "PCF_UE_BINDING_DEREGISTRATION",
];

/// Parse and validate a `BsfSubscription` (TS 29.521 §4.2.6.2).
///
/// `required` is `[events, notifUri, notifCorreId, supi]` — four members, not the
/// two a reader might assume. `supi` being required is what makes a subscription
/// UE-scoped, and therefore what notification matching filters on.
fn parse_bsf_subscription(
    sub_id: &str,
    body: &str,
) -> Result<context::BsfSubscription, Box<SbiResponse>> {
    let doc: serde_json::Value = serde_json::from_str(body).map_err(|e| {
        Box::new(nextgcore_sbi::server::send_bad_request(
            &format!("Invalid JSON: {e}"),
            Some("INVALID_MSG_FORMAT"),
        ))
    })?;

    let mut missing = Vec::new();
    let notif_uri = doc
        .get("notifUri")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    if notif_uri.is_none() {
        missing.push("notifUri");
    }
    let notif_corre_id = doc
        .get("notifCorreId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    if notif_corre_id.is_none() {
        missing.push("notifCorreId");
    }
    let supi = doc
        .get("supi")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    if supi.is_none() {
        missing.push("supi");
    }
    let events_json = doc.get("events").and_then(|v| v.as_array());
    if events_json.map(|a| a.is_empty()).unwrap_or(true) {
        missing.push("events");
    }
    if !missing.is_empty() {
        return Err(Box::new(nextgcore_sbi::server::send_bad_request(
            &format!("Missing mandatory attribute(s): {}", missing.join(", ")),
            Some("MANDATORY_IE_MISSING"),
        )));
    }

    // A notifUri that is not an absolute http(s) URI can never be POSTed to, so
    // accepting it would create a subscription guaranteed to fail silently at
    // every notification.
    let notif_uri = notif_uri.expect("checked above");
    if !(notif_uri.starts_with("http://") || notif_uri.starts_with("https://")) {
        return Err(Box::new(nextgcore_sbi::server::send_bad_request(
            &format!("notifUri must be an absolute http(s) URI, got {notif_uri}"),
            Some("MANDATORY_IE_INCORRECT"),
        )));
    }

    let mut events = Vec::new();
    for e in events_json.expect("checked above") {
        match e.as_str() {
            Some(s) if !s.is_empty() => events.push(s.to_string()),
            _ => {
                return Err(Box::new(nextgcore_sbi::server::send_bad_request(
                    "events members must be non-empty BsfEvent strings",
                    Some("MANDATORY_IE_INCORRECT"),
                )))
            }
        }
    }
    // An UNRECOGNISED token is not rejected: `BsfEvent` is an anyOf over the enum
    // plus a free-form string, so an unknown value is forward-compatibility with a
    // later release. Only a subscription with NOTHING this BSF can emit is
    // refused, because it could never fire.
    if !events
        .iter()
        .any(|e| BSF_REPORTABLE_EVENTS.contains(&e.as_str()))
    {
        return Err(Box::new(nextgcore_sbi::server::send_bad_request(
            &format!(
                "none of the requested events {events:?} can be reported by this BSF; \
                 reportable events are {BSF_REPORTABLE_EVENTS:?}"
            ),
            Some("EVENT_NOT_SUPPORTED"),
        )));
    }

    // #2084, TS 29.521 Table 5.6.2.4-1: a suggested `expiry` is confirmed no later
    // than [`timer::defaults::SUBSCRIPTION_VALIDITY`] from now ("the confirmed expiry
    // time shall be less than or equal to the expiry time suggested in the request"),
    // and the confirmed one is what the response carries and the BSF keeps.
    let mut doc = doc.clone();
    let mut expiry = doc.get("expiry").and_then(|v| v.as_str()).map(String::from);
    if let Some(suggested) = expiry
        .as_deref()
        .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch_signed)
    {
        // #2106 (R31 on #2105): a suggested expiry that has already passed is
        // refused. The confirmed expiry may not be later than the suggested one
        // (Table 5.6.2.4-1), so it cannot be clamped forward; a subscription
        // confirmed as already expired would only be swept unused.
        if suggested <= nextgcore_sbi::datetime::now_epoch_secs() as i64 {
            return Err(Box::new(nextgcore_sbi::server::send_bad_request(
                &format!(
                    "the suggested expiry {} has already passed",
                    expiry.as_deref().unwrap_or_default()
                ),
                Some("MANDATORY_IE_INCORRECT"),
            )));
        }
        let cap = nextgcore_sbi::datetime::now_epoch_secs() as i64
            + timer::defaults::SUBSCRIPTION_VALIDITY.as_secs() as i64;
        if suggested > cap {
            let confirmed = nextgcore_sbi::datetime::epoch_to_rfc3339_signed(cap);
            if let Some(obj) = doc.as_object_mut() {
                obj.insert("expiry".to_string(), serde_json::json!(confirmed));
            }
            expiry = Some(confirmed);
        }
    }

    Ok(context::BsfSubscription {
        sub_id: sub_id.to_string(),
        notif_uri: notif_uri.to_string(),
        notif_corre_id: notif_corre_id.expect("checked above").to_string(),
        supi: supi.expect("checked above").to_string(),
        events,
        expiry,
        raw: doc,
        owner: None,
    })
}

/// `POST /nbsf-management/v1/subscriptions` (TS 29.521 §4.2.6.2) — 201 + Location.
async fn handle_bsf_subscription_create(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer's verified identity, decided before anything
    // is parsed or stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(
        request,
        "Nbsf_Management Subscribe",
    ) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let Some(body) = &request.http.content else {
        return nextgcore_sbi::server::send_bad_request(
            "Missing mandatory request body",
            Some("MANDATORY_IE_MISSING"),
        );
    };
    let sub_id = uuid::Uuid::new_v4().to_string();
    let sub = match parse_bsf_subscription(&sub_id, body) {
        Ok(s) => context::BsfSubscription { owner, ..s },
        Err(resp) => return *resp,
    };
    let ctx = context::bsf_self();
    let stored = ctx
        .read()
        .map(|c| c.subscription_add(sub.clone()))
        .unwrap_or(false);
    if !stored {
        // #2084: bounded, so a consumer cannot grow the set without limit.
        log::warn!(
            "Nbsf_Management subscription refused: {} are already held",
            context::MAX_SUBSCRIPTIONS
        );
        return nextgcore_sbi::server::send_error(
            500,
            "Internal Server Error",
            &format!(
                "the BSF holds the maximum of {} subscriptions",
                context::MAX_SUBSCRIPTIONS
            ),
            Some("INSUFFICIENT_RESOURCES"),
        );
    }
    log::info!("Nbsf_Management subscription created: {sub_id}");
    SbiResponse::with_status(201)
        .with_json_body(&subscription_answer(&sub))
        .unwrap_or_else(|_| SbiResponse::with_status(201))
        .with_header(
            "Location",
            format!("/nbsf-management/v1/subscriptions/{sub_id}"),
        )
}

/// `PUT /nbsf-management/v1/subscriptions/{subId}` (TS 29.521 §4.2.7.2) —
/// full replacement, 200 with the updated resource, 404 when unknown.
async fn handle_bsf_subscription_replace(sub_id: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = context::bsf_self();
    let existing = ctx.read().ok().and_then(|c| c.subscription_get(sub_id));
    let Some(existing) = existing else {
        return nextgcore_sbi::server::send_not_found(
            &format!("Subscription {sub_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        );
    };
    // #1865: only the consumer that subscribed may replace it, checked before the
    // body is read.
    if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
        existing.owner.as_deref(),
        request,
        "Nbsf_Management Modify",
    ) {
        return refused;
    }
    let Some(body) = &request.http.content else {
        return nextgcore_sbi::server::send_bad_request(
            "Missing mandatory request body",
            Some("MANDATORY_IE_MISSING"),
        );
    };
    // The same parse as create, so a replacement cannot skip a validation the
    // create enforced. The subId is preserved, so the resource URI the consumer
    // holds stays valid.
    let sub = match parse_bsf_subscription(sub_id, body) {
        // A replacement keeps its creator: a PUT is not a transfer.
        Ok(s) => context::BsfSubscription {
            owner: existing.owner,
            ..s
        },
        Err(resp) => return *resp,
    };
    if let Ok(c) = ctx.read() {
        // A replacement of a held subscription is never refused by the bound.
        let _ = c.subscription_add(sub.clone());
    }
    log::info!("Nbsf_Management subscription {sub_id} replaced");
    SbiResponse::with_status(200)
        .with_json_body(&subscription_answer(&sub))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// `DELETE /nbsf-management/v1/subscriptions/{subId}` (TS 29.521 §4.2.8.2) — 204,
/// 404 when unknown, 403 for any consumer but the one that subscribed (#1865).
async fn handle_bsf_subscription_delete(sub_id: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = context::bsf_self();
    if let Some(refused) = ctx
        .read()
        .ok()
        .and_then(|c| c.subscription_get(sub_id))
        .and_then(|s| {
            nextgcore_sbi::owner_binding::refuse_non_owner(
                s.owner.as_deref(),
                request,
                "Nbsf_Management Unsubscribe",
            )
        })
    {
        return refused;
    }
    let removed = ctx
        .read()
        .ok()
        .map(|c| c.subscription_remove(sub_id))
        .unwrap_or(false);
    if removed {
        log::info!("Nbsf_Management subscription {sub_id} deleted");
        SbiResponse::with_status(204)
    } else {
        nextgcore_sbi::server::send_not_found(
            &format!("Subscription {sub_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        )
    }
}

/// Split an absolute notification URI into `(host, port, path)`.
fn split_notify_uri(uri: &str) -> Option<(String, u16, String)> {
    let (scheme_default, rest) = if let Some(r) = uri.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = uri.strip_prefix("http://") {
        (80u16, r)
    } else {
        return None;
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().ok()?),
        None => (authority.to_string(), scheme_default),
    };
    Some((host, port, path.to_string()))
}

/// POST a `BsfNotification` to every subscription that wants `event` for `supi`
/// (TS 29.521 §4.2.6.3).
///
/// Fire-and-forget per subscriber: a subscriber that is down must not add latency
/// to, or fail, the binding CRUD that produced the event. Nothing was emitted at
/// all before #98, so even a subscriber that existed received nothing.
fn spawn_bsf_notifications(
    event: &str,
    supi: Option<&str>,
    binding_id: &str,
    info: serde_json::Value,
) {
    let ctx = context::bsf_self();
    let subs = match ctx.read() {
        Ok(c) => c.subscriptions_wanting(event, supi),
        Err(_) => return,
    };
    if subs.is_empty() {
        return;
    }
    log::info!(
        "Nbsf_Management {event} for binding {binding_id}: notifying {} subscriber(s)",
        subs.len()
    );
    for sub in subs {
        // BsfNotification's oneOf: either `bindingIds` alone, or `notifCorreId`
        // AND `eventNotifs` together. The second form is emitted, so BOTH members
        // are always present — sending eventNotifs without notifCorreId would
        // satisfy neither branch of the oneOf.
        let mut event_notif = serde_json::json!({ "event": event });
        if let Some(obj) = event_notif.as_object_mut() {
            if let Some(extra) = info.as_object() {
                for (k, v) in extra {
                    obj.insert(k.clone(), v.clone());
                }
            }
        }
        let body = serde_json::json!({
            "notifCorreId": sub.notif_corre_id,
            "eventNotifs": [event_notif],
        });
        let uri = sub.notif_uri.clone();
        let sub_id = sub.sub_id.clone();
        tokio::spawn(async move {
            let Some((host, port, path)) = split_notify_uri(&uri) else {
                log::warn!(
                    "subscription {sub_id}: unusable notifUri {uri}",
                    uri = nextgcore_sbi::log_redact::redact_last_segment(&uri)
                );
                // #2084: it can never be delivered, so it counts as a failure.
                if let Ok(c) = context::bsf_self().read() {
                    c.note_notification(&sub_id, false);
                }
                return;
            };
            let client = nextgcore_sbi::client::SbiClient::new(
                nextgcore_sbi::security::sbi_peer_client_config(&host, port)
                    .with_connect_timeout(Duration::from_secs(2))
                    .with_request_timeout(Duration::from_secs(3)),
            );
            let delivered = match client.post_json(&path, &body).await {
                Ok(resp) if resp.is_success() => {
                    log::debug!(
                        "BsfNotification delivered to {uri} for {sub_id} (status {})",
                        resp.status,
                        uri = nextgcore_sbi::log_redact::redact_last_segment(&uri)
                    );
                    true
                }
                Ok(resp) => {
                    log::warn!(
                        "BsfNotification to {uri} for {sub_id} answered {}",
                        resp.status,
                        uri = nextgcore_sbi::log_redact::redact_last_segment(&uri)
                    );
                    false
                }
                Err(e) => {
                    log::warn!(
                        "BsfNotification to {uri} for {sub_id} failed: {e}",
                        uri = nextgcore_sbi::log_redact::redact_last_segment(&uri)
                    );
                    false
                }
            };
            // #2084: a consumer that stopped answering loses its subscription after
            // MAX_NOTIFY_FAILURES in a row, rather than keeping it for good.
            let removed = context::bsf_self()
                .read()
                .map(|c| c.note_notification(&sub_id, delivered))
                .unwrap_or(false);
            if removed {
                log::warn!(
                    "Nbsf_Management subscription {sub_id} removed: {} notifications in a \
                     row to {uri} failed",
                    context::MAX_NOTIFY_FAILURES,
                    uri = nextgcore_sbi::log_redact::redact_last_segment(&uri)
                );
            }
        });
    }
}

async fn handle_pcf_binding_get(binding_id: &str) -> SbiResponse {
    log::debug!("PCF Binding Get: {binding_id}");

    let ctx = bsf_self();
    let sess = if let Ok(context) = ctx.read() {
        context.sess_find_by_binding_id(binding_id)
    } else {
        None
    };

    match sess {
        // Expired bindings are not served (swept by the event loop).
        Some(sess) if !sess.is_expired(context::now_epoch()) => SbiResponse::with_status(200)
            .with_json_body(&binding_json(&sess))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        _ => send_not_found(
            &format!("PCF Binding {binding_id} not found"),
            Some("BINDING_NOT_FOUND"),
        ),
    }
}

async fn handle_pcf_binding_discovery(request: &SbiRequest) -> SbiResponse {
    // TS 29.521 GET /pcfBindings query parameters (+ macAddr48, supi,
    // gpsi, dnn, ipDomain, snssai on top of the existing ipv4/ipv6).
    let params = &request.http.params;
    let snssai = params.get("snssai").and_then(|raw| {
        let decoded = pct_decode(raw);
        let v: serde_json::Value = serde_json::from_str(&decoded).ok()?;
        let sst = v.get("sst")?.as_u64()? as u8;
        let sd = v
            .get("sd")
            .and_then(|s| s.as_str())
            .and_then(|s| u32::from_str_radix(s, 16).ok());
        Some(context::SNssai::new(sst, sd))
    });
    let filter = context::BindingFilter {
        ipv4addr: params.get("ipv4Addr").cloned(),
        ipv6prefix: params.get("ipv6Prefix").map(|s| pct_decode(s)),
        mac_addr48: params.get("macAddr48").cloned(),
        supi: params.get("supi").cloned(),
        gpsi: params.get("gpsi").cloned(),
        dnn: params.get("dnn").cloned(),
        ip_domain: params.get("ipDomain").cloned(),
        snssai,
    };

    log::info!(
        "PCF Binding Discovery: ipv4={:?}, ipv6={:?}, mac={:?}, supi={:?}, dnn={:?}",
        filter.ipv4addr,
        filter.ipv6prefix,
        filter.mac_addr48,
        filter.supi,
        filter.dnn
    );

    // TS 29.521 §4.2.4.2: the query "shall include: UE address". A SUPI/GPSI- or
    // DNN-only query (no ipv4Addr/ipv6Prefix/macAddr48) is rejected 400.
    if !filter.has_ue_address() {
        return send_bad_request(
            "Discovery query must include a UE address (ipv4Addr, ipv6Prefix or macAddr48)",
            Some("MANDATORY_QUERY_PARAM_MISSING"),
        );
    }
    // #3161: "no binding" would be the wrong answer to a query that names no address.
    if let Some(name) = filter.malformed_ue_address() {
        return send_bad_request(
            &format!("{name} is not a valid address"),
            Some("MANDATORY_QUERY_PARAM_INCORRECT"),
        );
    }

    let ctx = bsf_self();
    let matches = if let Ok(context) = ctx.read() {
        context.sess_find_matching(&filter, context::now_epoch())
    } else {
        Vec::new()
    };

    match matches.as_slice() {
        // TS 29.521 §4.2.4.2: no binding matching the query parameters -> 204 No
        // Content (empty body). 404 is reserved for an absent resource path.
        [] => SbiResponse::with_status(204),
        [sess] => {
            log::info!("PCF Binding found: {}", sess.binding_id);
            SbiResponse::with_status(200)
                .with_json_body(&binding_json(sess))
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        _ => nextgcore_sbi::server::send_error(
            400,
            "Bad Request",
            "Multiple PCF bindings match the query parameter combination",
            Some("MULTIPLE_BINDING_INFO_FOUND"),
        ),
    }
}

/// Minimal percent-decoding for query parameter values.
fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // Octet-wise: slicing `&s[i + 1..i + 3]` panicked when the cut landed
        // inside a multi-byte character, and from_str_radix took `%+1` as
        // 0x01 (#765).
        if bytes[i] == b'%' {
            let digit = |j: usize| bytes.get(j).and_then(|b| (*b as char).to_digit(16));
            if let (Some(h), Some(l)) = (digit(i + 1), digit(i + 2)) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn handle_pcf_binding_delete(binding_id: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("PCF Binding Delete: {binding_id}");

    let ctx = bsf_self();

    // #1937: only the PCF that registered it, checked against the binding stored
    // at removal time, under the same lock, before anything is unpersisted or
    // notified. An id that names no binding, one from before a restart included
    // (#3010), is 404.
    let removed = ctx.read().ok().and_then(|context| {
        let id = context.sess_find_by_binding_id(binding_id)?.id;
        Some(context.sess_remove_checked(id, |sess| {
            match nextgcore_sbi::owner_binding::refuse_non_owner(
                sess.owner.as_deref(),
                request,
                "Nbsf_Management_Deregister",
            ) {
                Some(refused) => Err(Box::new(refused)),
                None => Ok(()),
            }
        }))
    });
    // The session is taken out by the removal itself: the notification identifies
    // the binding that went away.
    let sess = match removed {
        Some(Ok(Some(sess))) => sess,
        Some(Err(refused)) => return *refused,
        Some(Ok(None)) | None => {
            return send_not_found(
                &format!("PCF Binding {binding_id} not found"),
                Some("BINDING_NOT_FOUND"),
            )
        }
    };
    // Guard dropped above; unpersist off-thread.
    context::unpersist_binding_async(binding_id.to_string()).await;
    log::info!("PCF Binding {binding_id} deleted");
    // #98 / TS 29.521 §4.2.6.3: the deregistration half. Emitted after the removal
    // has actually happened, so a subscriber is never told a binding is gone while
    // it is still discoverable.
    spawn_bsf_notifications(
        "PCF_PDU_SESSION_BINDING_DEREGISTRATION",
        sess.supi.as_deref(),
        binding_id,
        pdu_session_event_info(&sess),
    );
    SbiResponse::with_status(204)
}

/// RFC 7396 merge-patch interpretation of a single attribute in a PATCH body.
enum Patch<'a> {
    /// JSON `null` present -> remove/clear the attribute.
    Clear,
    /// A concrete string value present -> set the attribute.
    Set(&'a str),
    /// Attribute absent (or a non-string, non-null value) -> leave unchanged.
    Keep,
}

/// Classify a string-valued attribute in a merge-patch document, distinguishing
/// JSON `null` (clear) from an absent key (no-op) per RFC 7396.
fn patch_str<'a>(data: &'a serde_json::Value, key: &str) -> Patch<'a> {
    match data.get(key) {
        Some(serde_json::Value::Null) => Patch::Clear,
        Some(serde_json::Value::String(s)) => Patch::Set(s),
        _ => Patch::Keep,
    }
}

/// TS 29.521 §5.2 requires the PATCH body to be encoded as JSON Merge Patch and
/// signalled by `application/merge-patch+json`. `application/json` is accepted
/// leniently for current consumers; any other media type is rejected 415.
/// An absent Content-Type is accepted (lenient).
fn merge_patch_content_type_ok(request: &SbiRequest) -> bool {
    match request.http.get_header("Content-Type") {
        None => true,
        Some(ct) => {
            let media = ct.split(';').next().unwrap_or(ct).trim();
            media.eq_ignore_ascii_case("application/merge-patch+json")
                || media.eq_ignore_ascii_case("application/json")
        }
    }
}

async fn handle_pcf_binding_update(binding_id: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("PCF Binding Update (PATCH): {binding_id}");

    // TS 29.521 §5.2: validate the merge-patch Content-Type before any mutation.
    if !merge_patch_content_type_ok(request) {
        return nextgcore_sbi::server::send_error(
            415,
            "Unsupported Media Type",
            "PATCH body must be application/merge-patch+json",
            None,
        );
    }

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };

    let update_data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    let ctx = bsf_self();

    // Apply the merge patch under the context read-guard, yielding the updated
    // session. The guard (which is `!Send`) is confined to this block so it is
    // released before the persistence `.await` below. Validation failures
    // `return` directly (no await is crossed on those paths).
    let sess = {
        let context = match ctx.read() {
            Ok(c) => c,
            Err(_) => {
                return nextgcore_sbi::server::send_error(
                    500,
                    "Internal Server Error",
                    "BSF context unavailable",
                    Some("SYSTEM_FAILURE"),
                )
            }
        };

        let Some(mut sess) = context.sess_find_by_binding_id(binding_id) else {
            return send_not_found(
                &format!("PCF Binding {binding_id} not found"),
                Some("BINDING_NOT_FOUND"),
            );
        };
        // #1937: only the PCF that registered it, before anything is changed.
        if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
            sess.owner.as_deref(),
            request,
            "Nbsf_Management_Update",
        ) {
            return refused;
        }

        // pcfFqdn
        match patch_str(&update_data, "pcfFqdn") {
            Patch::Clear => sess.pcf_fqdn = None,
            Patch::Set(s) => sess.pcf_fqdn = Some(s.to_string()),
            Patch::Keep => {}
        }

        // The lookups follow in `sess_update` below, once the whole patch is good: a
        // refused one changes nothing. ipv4 null also clears ipDomain (TS 29.521
        // §4.2.5.2).
        match patch_str(&update_data, "ipv4Addr") {
            Patch::Clear => {
                sess.set_ue_ipv4(None);
            }
            Patch::Set(s) => {
                if !sess.set_ue_ipv4(Some(s)) {
                    return nextgcore_sbi::server::send_error(
                        400,
                        "Bad Request",
                        &format!("Invalid ipv4Addr: {s}"),
                        Some("MANDATORY_IE_INCORRECT"),
                    );
                }
            }
            Patch::Keep => {}
        }
        match patch_str(&update_data, "ipv6Prefix") {
            Patch::Clear => {
                sess.set_ue_ipv6(None);
            }
            Patch::Set(s) => {
                if !sess.set_ue_ipv6(Some(s)) {
                    return nextgcore_sbi::server::send_error(
                        400,
                        "Bad Request",
                        &format!("Invalid ipv6Prefix: {s}"),
                        Some("MANDATORY_IE_INCORRECT"),
                    );
                }
            }
            Patch::Keep => {}
        }
        match patch_str(&update_data, "macAddr48") {
            Patch::Clear => {
                sess.set_ue_mac(None);
            }
            Patch::Set(s) => {
                if !sess.set_ue_mac(Some(s)) {
                    return nextgcore_sbi::server::send_error(
                        400,
                        "Bad Request",
                        &format!("Invalid macAddr48: {s}"),
                        Some("MANDATORY_IE_INCORRECT"),
                    );
                }
            }
            Patch::Keep => {}
        }

        // ipDomain (an explicit value in the patch overrides the ipv4-null clear)
        match patch_str(&update_data, "ipDomain") {
            Patch::Clear => sess.ip_domain = None,
            Patch::Set(s) => sess.ip_domain = Some(s.to_string()),
            Patch::Keep => {}
        }

        // expiry
        match patch_str(&update_data, "expiry") {
            // #3009: without an expiry the binding stays until its PCF removes it,
            // as one created without an expiry does.
            Patch::Clear => {
                sess.expiry = None;
                sess.expiry_epoch = None;
            }
            Patch::Set(s) => {
                if !sess.set_expiry(s) {
                    return nextgcore_sbi::server::send_error(
                        400,
                        "Bad Request",
                        &format!("expiry is not a valid RFC 3339 DateTime: {s}"),
                        Some("MANDATORY_IE_INCORRECT"),
                    );
                }
            }
            Patch::Keep => {}
        }

        // #3009: PcfBindingPatch.cleanUpCallbackUri, for a PCF that supports it.
        if sess.management_features & STALE_REGISTRATION_BIT != 0 {
            match patch_str(&update_data, "cleanUpCallbackUri") {
                Patch::Clear => sess.set_clean_up_callback(None),
                Patch::Set(uri) => {
                    if let Some(refused) = refuse_clean_up_callback(uri) {
                        return refused;
                    }
                    sess.set_clean_up_callback(Some(uri));
                }
                Patch::Keep => {}
            }
        }

        // supi / gpsi
        match patch_str(&update_data, "supi") {
            Patch::Clear => sess.supi = None,
            Patch::Set(s) => sess.supi = Some(s.to_string()),
            Patch::Keep => {}
        }
        match patch_str(&update_data, "gpsi") {
            Patch::Clear => sess.gpsi = None,
            Patch::Set(s) => sess.gpsi = Some(s.to_string()),
            Patch::Keep => {}
        }

        // dnn is mandatory: only a concrete value is honored (a null is ignored).
        if let Patch::Set(s) = patch_str(&update_data, "dnn") {
            sess.dnn = Some(s.to_string());
        }

        // snssai (mandatory): apply only a concrete object.
        if let Some(snssai) = update_data.get("snssai") {
            if !snssai.is_null() {
                let sst = snssai.get("sst").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
                let sd = snssai
                    .get("sd")
                    .and_then(|v| v.as_str())
                    .and_then(|s| u32::from_str_radix(s, 16).ok());
                sess.s_nssai = context::SNssai::new(sst, sd);
            }
        }

        // Frame route lists: null -> clear, array -> replace, absent -> no-op.
        match update_data.get("ipv4FrameRouteList") {
            Some(serde_json::Value::Null) => sess.ipv4_frame_route_list.clear(),
            Some(serde_json::Value::Array(routes)) => {
                sess.ipv4_frame_route_list = routes
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
            }
            _ => {}
        }
        match update_data.get("ipv6FrameRouteList") {
            Some(serde_json::Value::Null) => sess.ipv6_frame_route_list.clear(),
            Some(serde_json::Value::Array(routes)) => {
                sess.ipv6_frame_route_list = routes
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
            }
            _ => {}
        }

        // pcfIpEndPoints: null -> clear, array -> replace, absent -> no-op.
        match update_data.get("pcfIpEndPoints") {
            Some(serde_json::Value::Null) => sess.pcf_ip.clear(),
            Some(v) if v.is_array() => sess.pcf_ip = parse_pcf_ip_endpoints(v),
            _ => {}
        }

        // bsfd-08: optional PCF identity / Diameter fields (clearable via null).
        match patch_str(&update_data, "pcfId") {
            Patch::Clear => sess.pcf_id = None,
            Patch::Set(s) => sess.pcf_id = Some(s.to_string()),
            Patch::Keep => {}
        }
        match patch_str(&update_data, "pcfSetId") {
            Patch::Clear => sess.pcf_set_id = None,
            Patch::Set(s) => sess.pcf_set_id = Some(s.to_string()),
            Patch::Keep => {}
        }
        match patch_str(&update_data, "bindLevel") {
            Patch::Clear => sess.bind_level = None,
            Patch::Set(s) => sess.bind_level = Some(s.to_string()),
            Patch::Keep => {}
        }
        match patch_str(&update_data, "recoveryTime") {
            Patch::Clear => sess.recovery_time = None,
            Patch::Set(s) => sess.recovery_time = Some(s.to_string()),
            Patch::Keep => {}
        }
        match patch_str(&update_data, "pcfDiamHost") {
            Patch::Clear => sess.pcf_diam_host = None,
            Patch::Set(s) => sess.pcf_diam_host = Some(s.to_string()),
            Patch::Keep => {}
        }
        match patch_str(&update_data, "pcfDiamRealm") {
            Patch::Clear => sess.pcf_diam_realm = None,
            Patch::Set(s) => sess.pcf_diam_realm = Some(s.to_string()),
            Patch::Keep => {}
        }

        // Write the updated session back; the context guard is released when
        // this block ends, before the persistence await. #1937: refused when
        // the id now holds another PCF's binding, so it is not overwritten.
        if !context.sess_update(&sess) {
            return send_not_found(
                &format!("PCF Binding {binding_id} not found"),
                Some("BINDING_NOT_FOUND"),
            );
        }
        sess
    };

    context::persist_binding_async(sess.clone()).await;

    log::info!("PCF Binding {binding_id} updated");

    SbiResponse::with_status(200)
        .with_json_body(&binding_json(&sess))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

// ---------------------------------------------------------------------------
// bsfd-11: pcf-ue-bindings resource (TS 29.521 §4.2.2.3/§4.2.4.3)
// ---------------------------------------------------------------------------

/// Build the PcfForUeBinding JSON representation of a UE binding.
fn ue_binding_json(b: &context::PcfUeBinding) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    // No pcfUeBindingId member: that identifier appears nowhere in TS 29.521.
    // The binding id is the store key and the Location URI path segment
    // (/nbsf-management/v1/pcf-ue-bindings/{id}), so the resource stays
    // addressable without polluting the body.
    if let Some(ref v) = b.supi {
        m.insert("supi".to_string(), serde_json::Value::String(v.clone()));
    }
    if let Some(ref v) = b.gpsi {
        m.insert("gpsi".to_string(), serde_json::Value::String(v.clone()));
    }
    // pcfForUe*-prefixed on this resource (TS 29.521 PcfForUeBinding). The
    // unprefixed spellings belong to PcfBinding, the PDU-session binding.
    if let Some(ref v) = b.pcf_fqdn {
        m.insert(
            "pcfForUeFqdn".to_string(),
            serde_json::Value::String(v.clone()),
        );
    }
    if !b.pcf_ip.is_empty() {
        let eps: Vec<serde_json::Value> = b
            .pcf_ip
            .iter()
            .map(|ep| {
                let mut e = serde_json::Map::new();
                if let Some(ref a) = ep.addr {
                    e.insert(
                        "ipv4Address".to_string(),
                        serde_json::Value::String(a.clone()),
                    );
                }
                if let Some(ref a6) = ep.addr6 {
                    e.insert(
                        "ipv6Address".to_string(),
                        serde_json::Value::String(a6.clone()),
                    );
                }
                if ep.is_port {
                    e.insert(
                        "port".to_string(),
                        serde_json::Value::Number(ep.port.into()),
                    );
                }
                serde_json::Value::Object(e)
            })
            .collect();
        m.insert(
            "pcfForUeIpEndPoints".to_string(),
            serde_json::Value::Array(eps),
        );
    }
    if let Some(ref v) = b.pcf_id {
        m.insert("pcfId".to_string(), serde_json::Value::String(v.clone()));
    }
    if let Some(ref v) = b.pcf_set_id {
        m.insert("pcfSetId".to_string(), serde_json::Value::String(v.clone()));
    }
    if let Some(ref v) = b.bind_level {
        m.insert(
            "bindLevel".to_string(),
            serde_json::Value::String(v.clone()),
        );
    }
    if let Some(ref v) = b.recovery_time {
        m.insert(
            "recoveryTime".to_string(),
            serde_json::Value::String(v.clone()),
        );
    }
    if b.management_features != 0 {
        m.insert(
            "suppFeat".to_string(),
            serde_json::Value::String(format!("{:X}", b.management_features)),
        );
    }
    serde_json::Value::Object(m)
}

async fn handle_pcf_ue_binding_create(request: &SbiRequest) -> SbiResponse {
    // #1937: the PCF this binding is bound to, before anything is stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(
        request,
        "Nbsf_Management_Register",
    ) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    log::info!("PCF UE Binding Create");
    let body = match &request.http.content {
        Some(c) => c,
        None => return send_bad_request("Missing request body", Some("MANDATORY_IE_MISSING")),
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_MSG_FORMAT"))
        }
    };

    // Mandatory: supi. TS 29.521 PcfForUeBinding declares `required: - supi`
    // with gpsi merely optional, so a gpsi-only registration is NOT valid --
    // this previously accepted one whenever either identifier was present.
    let supi = data.get("supi").and_then(|v| v.as_str());
    let gpsi = data.get("gpsi").and_then(|v| v.as_str());
    if supi.is_none() {
        return missing_mandatory("supi");
    }

    // Mandatory: PCF address, per the schema's
    // `anyOf: [required: [pcfForUeFqdn], required: [pcfForUeIpEndPoints]]`.
    //
    // These are pcfForUe*-prefixed on THIS resource. The unprefixed pcfFqdn /
    // pcfIpEndPoints spellings this used to read belong to PcfBinding (the
    // PDU-session binding), so a conformant PCF's UE-policy registration was
    // rejected 400 while the resource this BSF emitted could not be parsed
    // back by a conformant reader. pcfDiamHost/pcfDiamRealm are likewise not
    // PcfForUeBinding members and no longer satisfy the address requirement
    // here (they remain valid, and are still handled, on the PDU path).
    let pcf_fqdn = data.get("pcfForUeFqdn").and_then(|v| v.as_str());
    let has_eps = data
        .get("pcfForUeIpEndPoints")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty());
    if pcf_fqdn.is_none() && !has_eps {
        return missing_mandatory("pcfForUeFqdn|pcfForUeIpEndPoints");
    }

    let consumer_feat = data
        .get("suppFeat")
        .and_then(|v| v.as_str())
        .and_then(|s| u64::from_str_radix(s, 16).ok())
        .unwrap_or(0);
    let negotiated = consumer_feat & BSF_SUPPORTED_FEATURES;

    let binding_id = uuid::Uuid::new_v4().to_string();
    let binding = context::PcfUeBinding {
        owner,
        binding_id: binding_id.clone(),
        supi: supi.map(|s| s.to_string()),
        gpsi: gpsi.map(|s| s.to_string()),
        pcf_fqdn: pcf_fqdn.map(|s| s.to_string()),
        pcf_ip: data
            .get("pcfForUeIpEndPoints")
            .map(parse_pcf_ip_endpoints)
            .unwrap_or_default(),
        pcf_id: data
            .get("pcfId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        pcf_set_id: data
            .get("pcfSetId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        bind_level: data
            .get("bindLevel")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        recovery_time: data
            .get("recoveryTime")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        management_features: negotiated,
    };

    let ctx = bsf_self();
    let stored = ctx.read().map(|c| c.ue_binding_add(binding.clone()));
    if !matches!(stored, Ok(Ok(()))) {
        return table_full("UE");
    }

    log::info!("PCF UE Binding created (id={binding_id})");

    // #98: the UE-binding half of the event surface. `pcfForUeInfo` rather than
    // `pcfForPduSessInfos`, because BsfEventNotification models the two binding
    // kinds with different members and using one for the other would misreport
    // which resource changed.
    spawn_bsf_notifications(
        "PCF_UE_BINDING_REGISTRATION",
        supi,
        &binding_id,
        ue_binding_event_info(&binding),
    );

    SbiResponse::with_status(201)
        .with_header(
            "Location",
            format!("/nbsf-management/v1/pcf-ue-bindings/{binding_id}"),
        )
        .with_json_body(&ue_binding_json(&binding))
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

async fn handle_pcf_ue_binding_get(binding_id: &str) -> SbiResponse {
    let ctx = bsf_self();
    match ctx
        .read()
        .ok()
        .and_then(|g| g.ue_binding_find_by_id(binding_id))
    {
        Some(b) => SbiResponse::with_status(200)
            .with_json_body(&ue_binding_json(&b))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("PCF UE Binding {binding_id} not found"),
            Some("BINDING_NOT_FOUND"),
        ),
    }
}

async fn handle_pcf_ue_binding_discovery(request: &SbiRequest) -> SbiResponse {
    let params = &request.http.params;
    let supi = params.get("supi").map(|s| s.as_str());
    let gpsi = params.get("gpsi").map(|s| s.as_str());

    if supi.is_none() && gpsi.is_none() {
        return send_bad_request(
            "Discovery query must include supi or gpsi",
            Some("MANDATORY_QUERY_PARAM_MISSING"),
        );
    }

    let ctx = bsf_self();
    let results = ctx
        .read()
        .map(|g| g.ue_binding_find_matching(supi, gpsi))
        .unwrap_or_default();

    // TS 29.521 defines only a 200 whose schema is `type: array, minItems: 0`
    // for this operation -- no 204 exists, so an empty result is an empty ARRAY.
    // (The SM GET /pcfBindings legitimately defines 204 and keeps it.)
    let arr: Vec<serde_json::Value> = results.iter().map(ue_binding_json).collect();
    SbiResponse::with_status(200)
        .with_json_body(&serde_json::Value::Array(arr))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

async fn handle_pcf_ue_binding_delete(binding_id: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = bsf_self();
    // #1937: only the registering PCF, checked under the removal's lock.
    let removed = ctx.read().ok().map(|g| {
        g.ue_binding_remove_checked(binding_id, |b| {
            match nextgcore_sbi::owner_binding::refuse_non_owner(
                b.owner.as_deref(),
                request,
                "Nbsf_Management_Deregister",
            ) {
                Some(refused) => Err(Box::new(refused)),
                None => Ok(()),
            }
        })
    });
    let removed = match removed {
        Some(Ok(removed)) => removed,
        Some(Err(refused)) => return *refused,
        None => None,
    };
    match removed {
        Some(removed) => {
            log::info!("PCF UE Binding {binding_id} deleted");
            spawn_bsf_notifications(
                "PCF_UE_BINDING_DEREGISTRATION",
                removed.supi.as_deref(),
                binding_id,
                ue_binding_event_info(&removed),
            );
            SbiResponse::with_status(204)
        }
        None => send_not_found(
            &format!("PCF UE Binding {binding_id} not found"),
            Some("BINDING_NOT_FOUND"),
        ),
    }
}

async fn handle_pcf_ue_binding_update(binding_id: &str, request: &SbiRequest) -> SbiResponse {
    if !merge_patch_content_type_ok(request) {
        return nextgcore_sbi::server::send_error(
            415,
            "Unsupported Media Type",
            "PATCH body must be application/merge-patch+json",
            None,
        );
    }
    let body = match &request.http.content {
        Some(c) => c,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    let ctx = bsf_self();
    let Some(mut b) = ctx
        .read()
        .ok()
        .and_then(|g| g.ue_binding_find_by_id(binding_id))
    else {
        return send_not_found(
            &format!("PCF UE Binding {binding_id} not found"),
            Some("BINDING_NOT_FOUND"),
        );
    };
    // #1937: only the registering PCF, before anything is changed.
    if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
        b.owner.as_deref(),
        request,
        "Nbsf_Management_Update",
    ) {
        return refused;
    }

    // Apply merge-patch: string fields (null = clear, string = set, absent = keep).
    macro_rules! patch_opt {
        ($field:expr, $key:expr) => {
            match patch_str(&data, $key) {
                Patch::Clear => $field = None,
                Patch::Set(s) => $field = Some(s.to_string()),
                Patch::Keep => {}
            }
        };
    }
    // pcfForUe*-prefixed here too: PcfForUeBindingPatch (TS 29.521) defines
    // pcfForUeFqdn / pcfForUeIpEndPoints / pcfId / cleanUpCallbackUri.
    patch_opt!(b.pcf_fqdn, "pcfForUeFqdn");
    patch_opt!(b.pcf_id, "pcfId");
    patch_opt!(b.pcf_set_id, "pcfSetId");
    patch_opt!(b.bind_level, "bindLevel");
    patch_opt!(b.recovery_time, "recoveryTime");
    match data.get("pcfForUeIpEndPoints") {
        Some(serde_json::Value::Null) => b.pcf_ip.clear(),
        Some(v) if v.is_array() => b.pcf_ip = parse_pcf_ip_endpoints(v),
        _ => {}
    }

    if let Ok(g) = ctx.read() {
        g.ue_binding_update(&b);
    }

    SbiResponse::with_status(200)
        .with_json_body(&ue_binding_json(&b))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

// ---------------------------------------------------------------------------
// bsfd-12: pcf-mbs-bindings resource (TS 29.521 §4.2.2.4/§4.2.4.4)
// ---------------------------------------------------------------------------

/// Validate a TS 29.571 `MbsSessionId` object.
///
/// Schema: `type: object`, `anyOf: [required: [tmgi], required: [ssm]]`, with
/// `Tmgi` requiring `mbsServiceId` + `plmnId` and `Ssm` requiring
/// `sourceIpAddr` + `destIpAddr`. Returns a human-readable detail on rejection.
///
/// A bare string is rejected explicitly rather than coerced, so the pre-fix
/// spelling fails loudly instead of being accepted as a degenerate object.
fn validate_mbs_session_id(v: &serde_json::Value) -> Result<(), String> {
    let Some(obj) = v.as_object() else {
        return Err(
            "mbsSessionId must be an object with tmgi or ssm (TS 29.571 MbsSessionId), \
             not a string"
                .to_string(),
        );
    };
    let has_tmgi = obj.contains_key("tmgi");
    let has_ssm = obj.contains_key("ssm");
    if !has_tmgi && !has_ssm {
        return Err("mbsSessionId requires tmgi or ssm (TS 29.571 anyOf)".to_string());
    }
    if has_tmgi {
        let Some(t) = obj.get("tmgi").and_then(|t| t.as_object()) else {
            return Err("mbsSessionId.tmgi must be an object".to_string());
        };
        if !t
            .get("mbsServiceId")
            .and_then(|x| x.as_str())
            .is_some_and(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(
                "mbsSessionId.tmgi.mbsServiceId must be 6 hex digits (TS 29.571 Tmgi)".to_string(),
            );
        }
        let plmn_ok = t
            .get("plmnId")
            .and_then(|p| p.as_object())
            .is_some_and(|p| {
                p.get("mcc").and_then(|x| x.as_str()).is_some()
                    && p.get("mnc").and_then(|x| x.as_str()).is_some()
            });
        if !plmn_ok {
            return Err(
                "mbsSessionId.tmgi.plmnId must carry mcc and mnc (TS 29.571 Tmgi)".to_string(),
            );
        }
    }
    if has_ssm {
        let Some(m) = obj.get("ssm").and_then(|x| x.as_object()) else {
            return Err("mbsSessionId.ssm must be an object".to_string());
        };
        if !m.contains_key("sourceIpAddr") || !m.contains_key("destIpAddr") {
            return Err(
                "mbsSessionId.ssm requires sourceIpAddr and destIpAddr (TS 29.571 Ssm)".to_string(),
            );
        }
    }
    // Belt-and-braces: the canonical key must be derivable, or discovery could
    // never find what we are about to store.
    if context::mbs_session_key(v).is_none() {
        return Err("mbsSessionId is not usable as a binding key".to_string());
    }
    Ok(())
}

/// Build the PcfMbsBinding JSON representation.
fn mbs_binding_json(b: &context::PcfMbsBinding) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    m.insert(
        "pcfMbsBindingId".to_string(),
        serde_json::Value::String(b.binding_id.clone()),
    );
    // Echoed verbatim: MbsSessionId is an object, and TS 29.521 requires the
    // create response to carry the PcfMbsBinding that was stored.
    m.insert("mbsSessionId".to_string(), b.mbs_session_id.clone());
    if let Some(ref v) = b.pcf_fqdn {
        m.insert("pcfFqdn".to_string(), serde_json::Value::String(v.clone()));
    }
    if !b.pcf_ip.is_empty() {
        let eps: Vec<serde_json::Value> = b
            .pcf_ip
            .iter()
            .map(|ep| {
                let mut e = serde_json::Map::new();
                if let Some(ref a) = ep.addr {
                    e.insert(
                        "ipv4Address".to_string(),
                        serde_json::Value::String(a.clone()),
                    );
                }
                if let Some(ref a6) = ep.addr6 {
                    e.insert(
                        "ipv6Address".to_string(),
                        serde_json::Value::String(a6.clone()),
                    );
                }
                if ep.is_port {
                    e.insert(
                        "port".to_string(),
                        serde_json::Value::Number(ep.port.into()),
                    );
                }
                serde_json::Value::Object(e)
            })
            .collect();
        m.insert("pcfIpEndPoints".to_string(), serde_json::Value::Array(eps));
    }
    if let Some(ref v) = b.pcf_id {
        m.insert("pcfId".to_string(), serde_json::Value::String(v.clone()));
    }
    if let Some(ref v) = b.pcf_set_id {
        m.insert("pcfSetId".to_string(), serde_json::Value::String(v.clone()));
    }
    // PcfMbsBinding members that the MBS path previously dropped entirely.
    if let Some(ref v) = b.bind_level {
        m.insert(
            "bindLevel".to_string(),
            serde_json::Value::String(v.clone()),
        );
    }
    if let Some(ref v) = b.recovery_time {
        m.insert(
            "recoveryTime".to_string(),
            serde_json::Value::String(v.clone()),
        );
    }
    if b.management_features != 0 {
        m.insert(
            "suppFeat".to_string(),
            serde_json::Value::String(format!("{:X}", b.management_features)),
        );
    }
    serde_json::Value::Object(m)
}

async fn handle_pcf_mbs_binding_create(request: &SbiRequest) -> SbiResponse {
    // #1937: the PCF this binding is bound to, before anything is stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(
        request,
        "Nbsf_Management_Register",
    ) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    log::info!("PCF MBS Binding Create");
    let body = match &request.http.content {
        Some(c) => c,
        None => return send_bad_request("Missing request body", Some("MANDATORY_IE_MISSING")),
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_MSG_FORMAT"))
        }
    };

    // Mandatory: mbsSessionId, which TS 29.571 defines as an OBJECT
    // (anyOf tmgi / ssm, plus optional nid) -- not a scalar string. This used to
    // read it with .as_str(), so a conformant object body yielded None and every
    // spec-compliant MBS registration was rejected 400.
    let Some(mbs_session_id) = data.get("mbsSessionId") else {
        return missing_mandatory("mbsSessionId");
    };
    if let Err(detail) = validate_mbs_session_id(mbs_session_id) {
        return send_bad_request(&detail, Some("MANDATORY_IE_INCORRECT"));
    }

    // Mandatory: PCF address.
    let pcf_fqdn = data.get("pcfFqdn").and_then(|v| v.as_str());
    let has_eps = data
        .get("pcfIpEndPoints")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty());
    if pcf_fqdn.is_none() && !has_eps {
        return missing_mandatory("pcfFqdn|pcfIpEndPoints");
    }

    // bsfd-12: 403 if a binding with the same mbsSessionId already exists.
    let ctx = bsf_self();
    let existing = ctx
        .read()
        .map(|g| g.mbs_binding_find_by_mbs_session_id(mbs_session_id))
        .unwrap_or_default();
    if !existing.is_empty() {
        let first = &existing[0];
        let mut ext = serde_json::Map::new();
        ext.insert("status".to_string(), serde_json::json!(403));
        ext.insert(
            "cause".to_string(),
            serde_json::json!("EXISTING_BINDING_INFO_FOUND"),
        );
        // MbsExtProblemDetails extends ProblemDetails with MbsBindingResp, whose
        // members are pcfFqdn / pcfIpEndPoints (anyOf) -- NOT pcfSmFqdn. An MBS
        // binding has no Npcf_SMPolicyControl notion at all.
        if let Some(ref fqdn) = first.pcf_fqdn {
            ext.insert(
                "pcfFqdn".to_string(),
                serde_json::Value::String(fqdn.clone()),
            );
        }
        if !first.pcf_ip.is_empty() {
            let eps: Vec<serde_json::Value> = first
                .pcf_ip
                .iter()
                .map(|ep| {
                    let mut e = serde_json::Map::new();
                    if let Some(ref a) = ep.addr {
                        e.insert(
                            "ipv4Address".to_string(),
                            serde_json::Value::String(a.clone()),
                        );
                    }
                    if let Some(ref a6) = ep.addr6 {
                        e.insert(
                            "ipv6Address".to_string(),
                            serde_json::Value::String(a6.clone()),
                        );
                    }
                    if ep.is_port {
                        e.insert(
                            "port".to_string(),
                            serde_json::Value::Number(ep.port.into()),
                        );
                    }
                    serde_json::Value::Object(e)
                })
                .collect();
            ext.insert("pcfIpEndPoints".to_string(), serde_json::Value::Array(eps));
        }
        return SbiResponse::with_status(403).with_body(
            serde_json::Value::Object(ext).to_string(),
            "application/problem+json",
        );
    }

    let consumer_feat = data
        .get("suppFeat")
        .and_then(|v| v.as_str())
        .and_then(|s| u64::from_str_radix(s, 16).ok())
        .unwrap_or(0);

    let binding_id = uuid::Uuid::new_v4().to_string();
    let binding = context::PcfMbsBinding {
        owner,
        binding_id: binding_id.clone(),
        mbs_session_id: mbs_session_id.clone(),
        pcf_fqdn: pcf_fqdn.map(|s| s.to_string()),
        pcf_ip: data
            .get("pcfIpEndPoints")
            .map(parse_pcf_ip_endpoints)
            .unwrap_or_default(),
        pcf_id: data
            .get("pcfId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        pcf_set_id: data
            .get("pcfSetId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        // TS 29.521 PcfMbsBinding defines bindLevel and recoveryTime; the MBS
        // path never parsed them even though the PDU and UE paths both do.
        bind_level: data
            .get("bindLevel")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        recovery_time: data
            .get("recoveryTime")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        management_features: consumer_feat & BSF_SUPPORTED_FEATURES,
    };

    let stored = ctx.read().map(|g| g.mbs_binding_add(binding.clone()));
    if !matches!(stored, Ok(Ok(()))) {
        return table_full("MBS session");
    }

    log::info!(
        "PCF MBS Binding created (id={}, mbsSessionId={})",
        binding_id,
        mbs_session_id
    );

    SbiResponse::with_status(201)
        .with_header(
            "Location",
            format!("/nbsf-management/v1/pcf-mbs-bindings/{binding_id}"),
        )
        .with_json_body(&mbs_binding_json(&binding))
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

async fn handle_pcf_mbs_binding_get(binding_id: &str) -> SbiResponse {
    let ctx = bsf_self();
    match ctx
        .read()
        .ok()
        .and_then(|g| g.mbs_binding_find_by_id(binding_id))
    {
        Some(b) => SbiResponse::with_status(200)
            .with_json_body(&mbs_binding_json(&b))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("PCF MBS Binding {binding_id} not found"),
            Some("BINDING_NOT_FOUND"),
        ),
    }
}

async fn handle_pcf_mbs_binding_discovery(request: &SbiRequest) -> SbiResponse {
    // TS 29.521 §4.2.4.4: the query parameter is `mbs-session-id`; accept the
    // legacy `mbsSessionId` spelling only as a lenient fallback.
    let Some(raw) = request
        .http
        .params
        .get("mbs-session-id")
        .or_else(|| request.http.params.get("mbsSessionId"))
    else {
        return send_bad_request(
            "Discovery query must include mbs-session-id",
            Some("MANDATORY_QUERY_PARAM_MISSING"),
        );
    };

    // The parameter is declared `content: application/json` with schema
    // MbsSessionId, so a conformant consumer sends URL-encoded JSON -- an
    // object, not a bare string. This used to compare the raw query text
    // against the stored value, which no conformant request could match.
    let decoded = pct_decode(raw);
    let query_id: serde_json::Value = match serde_json::from_str(&decoded) {
        Ok(v) => v,
        Err(e) => {
            return send_bad_request(
                &format!("mbs-session-id must be JSON-encoded MbsSessionId: {e}"),
                Some("INVALID_QUERY_PARAM"),
            )
        }
    };
    if let Err(detail) = validate_mbs_session_id(&query_id) {
        return send_bad_request(&detail, Some("INVALID_QUERY_PARAM"));
    }

    let ctx = bsf_self();
    let results = ctx
        .read()
        .map(|g| g.mbs_binding_find_by_mbs_session_id(&query_id))
        .unwrap_or_default();

    match results.as_slice() {
        // As above: a 200 array with minItems 0, never a 204 and never a bare
        // object -- a consumer following the array contract breaks on both.
        [] | [_] => {
            let arr: Vec<serde_json::Value> = results.iter().map(mbs_binding_json).collect();
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::Value::Array(arr))
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        // Multi-match now indicates corrupt state rather than a normal outcome:
        // defect 3's canonical keying refuses a second binding for one session at
        // create time with 403, and the spec's array response does not describe
        // how to rank duplicates.
        _ => nextgcore_sbi::server::send_error(
            400,
            "Bad Request",
            "Multiple MBS bindings match the query parameter combination",
            Some("MULTIPLE_BINDING_INFO_FOUND"),
        ),
    }
}

async fn handle_pcf_mbs_binding_delete(binding_id: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = bsf_self();
    // #1937: only the registering PCF, checked under the removal's lock.
    let removed = ctx.read().ok().map(|g| {
        g.mbs_binding_remove_checked(binding_id, |b| {
            match nextgcore_sbi::owner_binding::refuse_non_owner(
                b.owner.as_deref(),
                request,
                "Nbsf_Management_Deregister",
            ) {
                Some(refused) => Err(Box::new(refused)),
                None => Ok(()),
            }
        })
    });
    let removed = match removed {
        Some(Ok(removed)) => removed,
        Some(Err(refused)) => return *refused,
        None => None,
    };
    match removed {
        Some(_) => {
            log::info!("PCF MBS Binding {binding_id} deleted");
            SbiResponse::with_status(204)
        }
        None => send_not_found(
            &format!("PCF MBS Binding {binding_id} not found"),
            Some("BINDING_NOT_FOUND"),
        ),
    }
}

async fn handle_pcf_mbs_binding_update(binding_id: &str, request: &SbiRequest) -> SbiResponse {
    if !merge_patch_content_type_ok(request) {
        return nextgcore_sbi::server::send_error(
            415,
            "Unsupported Media Type",
            "PATCH body must be application/merge-patch+json",
            None,
        );
    }
    let body = match &request.http.content {
        Some(c) => c,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    let ctx = bsf_self();
    let Some(mut b) = ctx
        .read()
        .ok()
        .and_then(|g| g.mbs_binding_find_by_id(binding_id))
    else {
        return send_not_found(
            &format!("PCF MBS Binding {binding_id} not found"),
            Some("BINDING_NOT_FOUND"),
        );
    };
    // #1937: only the registering PCF, before anything is changed.
    if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
        b.owner.as_deref(),
        request,
        "Nbsf_Management_Update",
    ) {
        return refused;
    }

    match patch_str(&data, "pcfFqdn") {
        Patch::Clear => b.pcf_fqdn = None,
        Patch::Set(s) => b.pcf_fqdn = Some(s.to_string()),
        Patch::Keep => {}
    }
    match patch_str(&data, "pcfId") {
        Patch::Clear => b.pcf_id = None,
        Patch::Set(s) => b.pcf_id = Some(s.to_string()),
        Patch::Keep => {}
    }
    match patch_str(&data, "pcfSetId") {
        Patch::Clear => b.pcf_set_id = None,
        Patch::Set(s) => b.pcf_set_id = Some(s.to_string()),
        Patch::Keep => {}
    }
    match data.get("pcfIpEndPoints") {
        Some(serde_json::Value::Null) => b.pcf_ip.clear(),
        Some(v) if v.is_array() => b.pcf_ip = parse_pcf_ip_endpoints(v),
        _ => {}
    }

    if let Ok(g) = ctx.read() {
        g.mbs_binding_update(&b);
    }

    SbiResponse::with_status(200)
        .with_json_body(&mbs_binding_json(&b))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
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
    let shutdown_clone = shutdown.clone();
    ctrlc::set_handler(move || {
        log::info!("Received shutdown signal");
        shutdown_clone.store(true, Ordering::SeqCst);
        SHUTDOWN.store(true, Ordering::SeqCst);
    })
    .context("Failed to set Ctrl+C handler")?;

    Ok(())
}

/// Async main event loop with timer integration
async fn run_event_loop_async(bsf_sm: &mut BsfSmContext, shutdown: Arc<AtomicBool>) -> Result<()> {
    log::debug!("Entering async main event loop");

    let timer_mgr = timer_manager();
    // Each sweep reads every binding, so it runs once a second and not on every
    // turn of this loop. Discovery leaves out an expired binding by itself.
    let mut swept_at = None;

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
                "BSF timer expired: id={} type={:?} data={:?}",
                entry.id,
                entry.timer_type,
                entry.data
            );

            // Create timer event and dispatch to state machine
            let mut event = BsfEvent::sbi_timer(entry.timer_type);
            if let Some(ref nf_id) = entry.data {
                event = event.with_nf_instance(nf_id.clone());
            }

            bsf_sm.dispatch(&mut event);
        }

        let now = context::now_epoch();
        if swept_at.is_some_and(|at| at == now) {
            continue;
        }
        swept_at = Some(now);

        // Sweep bindings whose RFC 3339 expiry has passed (expired
        // bindings excluded from discovery and removed from storage).
        let swept = {
            let ctx = bsf_self();
            ctx.read()
                .map(|context| context.sweep_expired(now))
                .unwrap_or_default()
        };
        for binding_id in swept {
            context::unpersist_binding_async(binding_id).await;
        }
        // #3009: ask PCFs whether their older bindings are still valid.
        stale::ask_about_due(now);
        // #2084: and subscriptions whose `expiry` has passed.
        let swept_subs = bsf_self()
            .read()
            .map(|c| c.subscriptions_sweep_expired(nextgcore_sbi::datetime::now_epoch_secs()))
            .unwrap_or_default();
        for sub_id in swept_subs {
            log::info!("Nbsf_Management subscription {sub_id} expired, removed");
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

/// Build the BSF's NFProfile for NRF registration (TS 29.510 §6.1.6.2.2).
///
/// The single authoritative profile shape for this BSF: the service list comes
/// from `sbi_path::BSF_SERVICES`, so it cannot drift from the typed self instance
/// `bsf_sbi_open` publishes from the same table (#392).
///
/// `tls` selects the advertised `scheme`. The literal `"http"` this replaced was
/// wrong whenever the listener ran TLS: the NRF would then serve consumers a
/// `http://` endpoint for an HTTPS-only port, and the failure surfaced on THEIR
/// side as a connection error with nothing pointing back here.
///
/// Each service carries its own `ipEndPoints` — without them a consumer that
/// discovers `nbsf-management` has no port to dial, only the NF-level
/// `ipv4Addresses` — and its own `allowedNfTypes`; the NF-level `allowedNfTypes`
/// is the UNION over the services, since a type barred at NF level can never
/// reach any service.
fn bsf_nf_profile_json(
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    tls: bool,
) -> serde_json::Value {
    let scheme = if tls { "https" } else { "http" };
    let services: Vec<serde_json::Value> = crate::sbi_path::BSF_SERVICES
        .iter()
        .map(|(service_type, allowed)| {
            let name = service_type.to_name();
            serde_json::json!({
                "serviceInstanceId": format!("{nf_instance_id}-{name}"),
                "serviceName": name,
                "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                "scheme": scheme,
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}],
                "allowedNfTypes": allowed,
            })
        })
        .collect();

    let mut nf_allowed: Vec<&str> = Vec::new();
    for (_, allowed) in crate::sbi_path::BSF_SERVICES {
        for t in *allowed {
            if !nf_allowed.contains(t) {
                nf_allowed.push(t);
            }
        }
    }

    nextgcore_sbi::nf_profiles::visible_to_nwdaf(
        nextgcore_sbi::nf_addressing::classify_profile_host(
            serde_json::json!({
                "nfInstanceId": nf_instance_id,
                "nfType": "BSF",
                "nfStatus": "REGISTERED",
                "ipv4Addresses": [sbi_addr],
                "nfServices": services,
                "allowedNfTypes": nf_allowed,
                "heartBeatTimer": 10
            }),
            sbi_addr,
        ),
    )
}

/// Register BSF with NRF — the ONLY NRF registration this BSF performs.
///
/// Returns the NF instance ID on success so the caller can start a heartbeat
/// worker.
///
/// #392: `sbi_path::bsf_sbi_open` used to PUT a second, divergent profile before
/// the SBI listener accepted. It no longer registers; see its doc comment.
async fn register_with_nrf(sbi_addr: &str, sbi_port: u16, tls: bool) -> Result<String, String> {
    let sbi_ctx = nextgcore_sbi::context::global_context();

    let nrf_uri = sbi_ctx.get_nrf_uri().await;
    let nrf_uri = match nrf_uri {
        Some(uri) => uri,
        None => {
            log::debug!("No NRF URI configured, skipping NRF registration");
            return Ok(String::new());
        }
    };

    log::info!("Registering BSF with NRF at {nrf_uri}");

    let (nrf_host, nrf_port) = parse_nrf_host_port(&nrf_uri).ok_or("Invalid NRF URI")?;
    let client = sbi_ctx.get_client(&nrf_host, nrf_port).await;

    let nf_instance_id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Bsf).to_string();

    let nf_profile = bsf_nf_profile_json(&nf_instance_id, sbi_addr, sbi_port, tls);

    let path = format!("/nnrf-nfm/v1/nf-instances/{nf_instance_id}");
    let response = client
        .put_json(&path, &nf_profile)
        .await
        .map_err(|e| format!("NRF registration request failed: {e}"))?;

    match response.status {
        200 | 201 => {
            log::info!("BSF registered with NRF successfully (id={nf_instance_id})");
            // #434: what a 404 heartbeat re-registers if the NRF loses us.
            nextgcore_sbi::heartbeat::set_registered_profile(&nf_profile);
            Ok(nf_instance_id)
        }
        _ => Err(format!(
            "NRF registration returned status {}",
            response.status
        )),
    }
}

/// Parse host and port from a URI string (e.g., "http://localhost:7777").
fn parse_nrf_host_port(uri: &str) -> Option<(String, u16)> {
    let without_scheme = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .unwrap_or(uri);
    let (host_port, _) = without_scheme
        .split_once('/')
        .unwrap_or((without_scheme, ""));
    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        let port: u16 = port_str.parse().ok()?;
        Some((host.to_string(), port))
    } else {
        let default_port = if uri.starts_with("https://") { 443 } else { 80 };
        Some((host_port.to_string(), default_port))
    }
}

/// In-process strict-peer test support (Wave-6 H1 harness foundation).
///
/// Peer NF crates (e.g. `nextgcore-pcfd`) depend on this crate as a
/// dev-dependency and use this module to bring up the process-global BSF
/// context, then feed real consumer-built `SbiRequest`s into
/// [`bsf_sbi_request_handler`]. NOT for production use.
pub mod test_support {
    /// Initialize the process-global BSF context for in-process strict-peer
    /// tests (wraps `bsf_context_init`). The underlying init is tolerant of
    /// repeated calls, mirroring the crate's own unit-test usage.
    pub fn init_context(max_sess: usize) {
        crate::context::bsf_context_init(max_sess);
    }

    /// Run the BSF's event loop on that context until `shutdown` is set.
    pub async fn run_event_loop(shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>) {
        let mut sm = crate::BsfSmContext::new();
        let _ = crate::run_event_loop_async(&mut sm, shutdown).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #392: the ONE registration this BSF performs carries everything the
    /// deleted second registration contributed, and more.
    ///
    /// `bsf_sbi_open` used to PUT a profile of its own before the SBI listener
    /// accepted, so every startup registered TWICE under one `nfInstanceId` (#187
    /// unified the id) and the profile the NRF served was whichever PUT landed
    /// last. The two were not equivalent, and this test pins the merge rather than
    /// merely asserting "not twice":
    ///
    /// - from the SURVIVING profile: per-service `ipEndPoints` and
    ///   `allowedNfTypes`, which `bsf_sbi_open`'s profile omitted entirely — a
    ///   consumer discovering `nbsf-management` from it had no port to dial;
    /// - from the DELETED profile: the TLS-derived `scheme`, which the survivor
    ///   hardcoded to `"http"`. Asserted in both positions below, because a
    ///   `https` listener advertised as `http` fails on the CONSUMER's side with
    ///   nothing pointing back here.
    ///
    /// `each_daemon_registers_with_the_nrf_exactly_once` in `nextgcore-sbi` is the
    /// other half: it pins that there is exactly one PUT.
    #[test]
    fn the_one_bsf_registration_carries_both_former_profiles_attributes() {
        let plain = bsf_nf_profile_json("bsf-test-instance", "10.45.0.17", 7777, false);
        let services = plain["nfServices"].as_array().expect("nfServices");
        assert_eq!(services.len(), 1, "the BSF serves one service");

        let svc = &services[0];
        assert_eq!(svc["serviceName"], "nbsf-management");

        // Contributed by the surviving profile, absent from the deleted one.
        let eps = svc["ipEndPoints"]
            .as_array()
            .expect("per-service ipEndPoints: without them a consumer has no port to dial");
        assert_eq!(eps[0]["ipv4Address"], "10.45.0.17");
        assert_eq!(eps[0]["port"].as_u64(), Some(7777));

        let allowed: Vec<&str> = svc["allowedNfTypes"]
            .as_array()
            .expect("per-service allowedNfTypes (TS 29.510 §6.1.6.2.3)")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(allowed.contains(&"PCF"), "the PCF registers bindings");
        assert!(
            allowed.contains(&"AF") && allowed.contains(&"NEF"),
            "the AF and NEF look bindings up: {allowed:?}"
        );

        // The NF-level set is the union, so nothing is barred at NF level that a
        // service permits.
        let nf_level: Vec<&str> = plain["allowedNfTypes"]
            .as_array()
            .expect("NF-level allowedNfTypes")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        for t in &allowed {
            assert!(
                nf_level.contains(t),
                "{t} may consume nbsf-management but is barred at NF level: {nf_level:?}"
            );
        }

        // Contributed by the DELETED profile: the scheme follows the listener.
        assert_eq!(
            svc["scheme"], "http",
            "a plaintext listener advertises http"
        );
        let tls = bsf_nf_profile_json("bsf-test-instance", "10.45.0.17", 7777, true);
        assert_eq!(
            tls["nfServices"][0]["scheme"], "https",
            "a TLS listener must advertise https; the deleted profile derived this from \
             config.tls_enabled and the survivor hardcoded \"http\""
        );

        assert_eq!(plain["nfType"], "BSF");
        assert_eq!(plain["nfStatus"], "REGISTERED");
        assert_eq!(plain["nfInstanceId"], "bsf-test-instance");
    }

    /// #392: the typed self instance `bsf_sbi_open` publishes and the registered
    /// profile advertise the SAME surface, because both render `BSF_SERVICES`.
    #[test]
    fn the_bsf_self_instance_matches_the_registered_profile() {
        let profile = bsf_nf_profile_json("bsf-test-instance", "10.45.0.17", 7777, false);
        let from_profile: Vec<String> = profile["nfServices"]
            .as_array()
            .expect("nfServices")
            .iter()
            .map(|s| s["serviceName"].as_str().unwrap_or_default().to_string())
            .collect();
        let from_table: Vec<String> = crate::sbi_path::BSF_SERVICES
            .iter()
            .map(|(t, _)| t.to_name().to_string())
            .collect();
        assert_eq!(from_profile, from_table);
        assert!(crate::sbi_path::allowed_nf_types_for("nbsf-management").contains(&"PCF"));
        // A service this BSF does not serve has no consumers, rather than all.
        assert!(crate::sbi_path::allowed_nf_types_for("npcf-smpolicycontrol").is_empty());
    }

    /// #1308: with no flag the SBI listener binds loopback, not every interface.
    #[test]
    fn sbi_listener_defaults_to_loopback_1308() {
        let args = Args::parse_from(["nextgcore-bsfd"]);
        assert_eq!(args.sbi_addr, None);
    }

    #[test]
    fn test_args_default() {
        let args = Args::parse_from(["nextgcore-bsfd"]);
        assert_eq!(args.config, "/etc/nextgcore/bsf.yaml");
        assert_eq!(args.log_level, None);
        assert_eq!(args.sbi_addr, None);
        assert_eq!(args.sbi_port, None);
        assert!(!args.tls);
        assert_eq!(args.max_sess, None);
    }

    #[test]
    fn test_args_custom() {
        let args = Args::parse_from([
            "nextgcore-bsfd",
            "-c",
            "/custom/bsf.yaml",
            "-e",
            "debug",
            "--sbi-addr",
            "0.0.0.0",
            "--sbi-port",
            "8080",
            "--max-sess",
            "2048",
        ]);
        assert_eq!(args.config, "/custom/bsf.yaml");
        assert_eq!(args.log_level.as_deref(), Some("debug"));
        assert_eq!(args.sbi_addr.as_deref(), Some("0.0.0.0"));
        assert_eq!(args.sbi_port, Some(8080));
        assert_eq!(args.max_sess, Some(2048));
    }

    #[test]
    fn test_args_tls() {
        let args = Args::parse_from([
            "nextgcore-bsfd",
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

    #[test]
    fn test_pct_decode() {
        assert_eq!(pct_decode("a%2Cb"), "a,b");
        assert_eq!(pct_decode("plain"), "plain");
        assert_eq!(
            pct_decode("%7B%22sst%22%3A1%2C%22sd%22%3A%22010203%22%7D"),
            "{\"sst\":1,\"sd\":\"010203\"}"
        );
        assert_eq!(pct_decode("2001%3Adb8%3A%3A1%2F128"), "2001:db8::1/128");
        // #765: a cut inside a multi-byte character used to panic, and a sign
        // was taken as a digit.
        assert_eq!(pct_decode("%a\u{e9}"), "%a\u{e9}");
        assert_eq!(pct_decode("%+1"), "%+1");
        assert_eq!(pct_decode("x%41"), "xA");
        assert_eq!(pct_decode("%4"), "%4");
    }

    #[test]
    fn test_binding_json_shape() {
        let mut sess = BsfSess::new(9);
        sess.binding_id = "9".to_string();
        sess.dnn = Some("internet".to_string());
        sess.s_nssai = context::SNssai::new(1, Some(0x010203));
        sess.set_mac_addr48("aa:bb:cc:dd:ee:ff");
        sess.pcf_ip = vec![context::PcfIpEndpoint {
            addr: Some("10.0.0.10".to_string()),
            addr6: None,
            is_port: true,
            port: 7777,
        }];
        let j = binding_json(&sess);
        // Mandatory PcfBinding attributes always present
        assert_eq!(j["dnn"], "internet");
        assert_eq!(j["snssai"]["sst"], 1);
        assert_eq!(j["snssai"]["sd"], "010203");
        // MAC canonical form, persisted endpoints echoed
        assert_eq!(j["macAddr48"], "aa-bb-cc-dd-ee-ff");
        assert_eq!(j["pcfIpEndPoints"][0]["ipv4Address"], "10.0.0.10");
        assert_eq!(j["pcfIpEndPoints"][0]["port"], 7777);
        // Absent optionals are omitted, not null
        assert!(j.get("ipv4Addr").is_none());
        assert!(j.get("expiry").is_none());
    }

    // ------------------------------------------------------------------
    // HTTP-level lifecycle tests over a real HTTP/2 SBI server on an
    // ephemeral port (strict-peer rejections + discovery matrix + expiry).
    // ------------------------------------------------------------------

    use nextgcore_sbi::client::SbiClient;
    use serde_json::json;

    async fn start_bsf() -> (SbiServer, SbiClient) {
        // The handlers consult the global BSF context: initialize it once.
        bsf_context_init(1024);
        let (addr_listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), addr_listener);
        // #1865: a plaintext listener verifies no identity, so the requests these
        // tests send are stamped with a verified consumer, as a production listener
        // would. The subscriptions they create are owned, under either profile.
        server
            .start(|mut req: SbiRequest| async move {
                if req.oauth2_subject.is_none() {
                    req.oauth2_subject = Some(TEST_CONSUMER_1865.to_string());
                }
                bsf_sbi_request_handler(req).await
            })
            .await
            .expect("BSF SBI server starts");
        (server, SbiClient::with_host_port("127.0.0.1", addr.port()))
    }

    /// #1865: the NF Instance ID `start_bsf`'s listener stamps on every request.
    const TEST_CONSUMER_1865: &str = "c0c0c0c0-1865-4000-8000-0000000000bf";

    /// #1334: the BSF's `/metrics`, scraped over HTTP, follows Nbsf_Management traffic
    /// over the real SBI server: a binding registered, discovered and deregistered, a
    /// discovery that matches nothing, each counted by result, the census showing the
    /// binding while it exists.
    ///
    /// REVERT-VERIFIED: without the `crate::metrics::observe` in
    /// `bsf_sbi_request_handler` the operation counts stay; without
    /// `render_bsf_families` the series are missing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_scraped_endpoint_follows_nbsf_management_traffic_1334() {
        let (server, client) = start_bsf().await;
        let (bound, handle) = nextgcore_metrics::nes_energy::serve_metrics(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(crate::metrics::render_prometheus),
        )
        .await
        .expect("metrics endpoint");
        let value = |b: &str, s: &str| nextgcore_metrics::nf::sample_value(b, s).unwrap_or(0.0);
        let op = |o: &str, r: &str| {
            format!(r#"bsf_binding_operations_total{{binding="pdu",operation="{o}",result="{r}"}}"#)
        };
        let watched = [
            op("register", "success"),
            op("discovery", "success"),
            op("deregister", "success"),
            op("deregister", "failure"),
        ];
        let before = nextgcore_metrics::nf::scrape_for_test(bound).await;
        let b: Vec<f64> = watched.iter().map(|s| value(&before, s)).collect();

        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet", "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.133.4", "supi": "imsi-001019913340001",
                    "pcfFqdn": "pcf.example.com"
                }),
            )
            .await
            .expect("POST");
        assert_eq!(resp.status, 201);
        let id = resp
            .http
            .get_header("Location")
            .expect("Location")
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        let during = nextgcore_metrics::nf::scrape_for_test(bound).await;
        assert!(
            value(&during, r#"bsf_pcf_bindings{binding="pdu"}"#) >= 1.0,
            "{during}"
        );
        let resp = client
            .get("/nbsf-management/v1/pcfBindings?ipv4Addr=10.45.133.4")
            .await
            .expect("GET");
        assert_eq!(resp.status, 200);
        let resp = client
            .get("/nbsf-management/v1/pcfBindings?ipv4Addr=10.45.133.99")
            .await
            .expect("GET none");
        assert_eq!(
            resp.status, 204,
            "no match is 204 (TS 29.521 §4.2.4.2), a success"
        );
        let resp = client
            .delete(&format!("/nbsf-management/v1/pcfBindings/{id}"))
            .await
            .expect("DELETE");
        assert_eq!(resp.status, 204);
        let resp = client
            .delete(&format!("/nbsf-management/v1/pcfBindings/{id}"))
            .await
            .expect("DELETE again");
        assert_eq!(resp.status, 404, "already deregistered");

        // #1334 review: an operation label is admitted on a 2xx, so a made-up resource
        // of every service this NF serves must be answered with an error, or a client
        // could mint label values.
        for service in ["nbsf-management"] {
            for path in [
                format!("/{service}/v1/madeup-resource-1334"),
                format!("/{service}/v1/imsi-001010000000001/madeup-resource-1334"),
            ] {
                for request in [
                    nextgcore_sbi::message::SbiRequest::get(&path),
                    nextgcore_sbi::message::SbiRequest::post(&path)
                        .with_body("{}", "application/json"),
                ] {
                    let resp = client.send_request(request).await.expect("answered");
                    assert!(resp.status >= 400, "{path} answered {}", resp.status);
                }
            }
        }
        let after = nextgcore_metrics::nf::scrape_for_test(bound).await;
        assert!(
            !after.contains("madeup"),
            "no made-up resource in a label: {after}"
        );
        for ((s, b), w) in watched.iter().zip(&b).zip([1.0, 2.0, 1.0, 1.0]) {
            assert!(value(&after, s) >= b + w, "{s}: {b} -> {after}");
        }
        for name in [
            "bsf_pcf_bindings",
            "bsf_subscriptions",
            "nextgcore_sbi_request_total",
            "nextgcore_nrf_registered",
            "nextgcore_uptime_seconds",
            "process_resident_memory_bytes",
        ] {
            assert!(
                nextgcore_metrics::nf::has_series(&after, name),
                "{name}:\n{after}"
            );
        }
        assert!(!after.contains("10.45.133"), "no UE address in a label");
        assert!(!after.contains("9913340001"), "no SUPI in a label");
        handle.abort();
        client.close().await;
        server.stop().await.expect("stops");
    }

    // -----------------------------------------------------------------
    // OAuth2 enforcement (T1.1): server-side require_oauth2 + aud check
    // -----------------------------------------------------------------

    /// Mint an ES256 access token (matching the NRF's token shape) with the
    /// given `aud`, signed by `sk` and tagged with `kid`.
    fn build_es256_token(sk: &p256::ecdsa::SigningKey, kid: &str, aud: &str) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use p256::ecdsa::{signature::Signer, Signature};

        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{kid}"}}"#);
        let claims = serde_json::json!({
            "iss": "NRF", "sub": "pcf-1", "aud": aud,
            "scope": "nbsf-management", "exp": exp, "iat": 0
        })
        .to_string();
        let h = URL_SAFE_NO_PAD.encode(header.as_bytes());
        let p = URL_SAFE_NO_PAD.encode(claims.as_bytes());
        let sig: Signature = sk.sign(format!("{h}.{p}").as_bytes());
        let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{h}.{p}.{s}")
    }

    /// Public JWKS for the signing key `sk` under `kid`.
    fn jwks_for(sk: &p256::ecdsa::SigningKey, kid: &str) -> serde_json::Value {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let point = sk.verifying_key().to_encoded_point(false);
        serde_json::json!({"keys":[{
            "kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":kid,
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        }]})
    }

    /// Start a BSF SBI server with OAuth2 enforcement keyed to a static JWKS
    /// and the BSF audience.
    async fn start_bsf_oauth2(jwks: serde_json::Value) -> (SbiServer, SbiClient) {
        bsf_context_init(1024);
        let (addr_listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let mut cfg = NextgcoreSbiServerConfig::new(addr);
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(jwks);
        cfg = cfg.with_expected_audience_nf_type(NfType::Bsf);
        let server = SbiServer::on_listener(cfg, addr_listener);
        server
            .start(bsf_sbi_request_handler)
            .await
            .expect("BSF SBI server starts");
        (server, SbiClient::with_host_port("127.0.0.1", addr.port()))
    }

    #[test]
    fn test_yaml_oauth2_require_parses() {
        let yaml = "bsf:\n  sbi:\n    oauth2:\n      require: true\n";
        let parsed: BsfYaml = serde_yaml::from_str(yaml).unwrap();
        let require = parsed
            .bsf
            .and_then(|b| b.sbi)
            .and_then(|s| s.oauth2)
            .and_then(|o| o.require)
            .unwrap_or(false);
        assert!(require, "oauth2.require should parse to true");
    }

    #[test]
    fn test_yaml_oauth2_absent_defaults_off() {
        let yaml = "bsf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: 7777\n";
        let parsed: BsfYaml = serde_yaml::from_str(yaml).unwrap();
        let require = parsed
            .bsf
            .and_then(|b| b.sbi)
            .and_then(|s| s.oauth2)
            .and_then(|o| o.require)
            .unwrap_or(false);
        assert!(!require, "absent oauth2 block must default to off");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_oauth2_missing_token_rejected() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let (server, client) = start_bsf_oauth2(jwks_for(&sk, "nrf-es256")).await;

        // No Authorization header -> 401.
        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            client.get("/nbsf-management/v1/pcfBindings?ipv4Addr=10.45.9.1"),
        )
        .await
        .expect("bounded")
        .expect("response");
        assert_eq!(resp.status, 401, "unauthenticated request must be 401");

        server.stop().await.expect("stop");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_oauth2_valid_token_accepted() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let (server, client) = start_bsf_oauth2(jwks_for(&sk, "nrf-es256")).await;

        // Valid token whose aud includes "BSF" passes enforcement and reaches
        // the handler (a discovery miss is 204 No Content, NOT 401/403).
        let token = build_es256_token(&sk, "nrf-es256", "BSF");
        let req = SbiRequest::get("/nbsf-management/v1/pcfBindings?ipv4Addr=10.45.9.1")
            .with_header("Authorization", format!("Bearer {token}"));
        let resp = tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
            .await
            .expect("bounded")
            .expect("response");
        assert_ne!(resp.status, 401, "valid token must not be 401");
        assert_ne!(resp.status, 403, "valid token must not be 403");
        assert_eq!(resp.status, 204, "request reached handler (discovery miss)");

        server.stop().await.expect("stop");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_oauth2_wrong_audience_rejected() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let (server, client) = start_bsf_oauth2(jwks_for(&sk, "nrf-es256")).await;

        // Token addressed to a different NF (aud="UDM") is rejected (401).
        let token = build_es256_token(&sk, "nrf-es256", "UDM");
        let req = SbiRequest::get("/nbsf-management/v1/pcfBindings?ipv4Addr=10.45.9.1")
            .with_header("Authorization", format!("Bearer {token}"));
        let resp = tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
            .await
            .expect("bounded")
            .expect("response");
        assert_eq!(resp.status, 403, "wrong-audience token must be 403 (#1766)");
        // #1779 review m2: the gate's claim mismatch, not a handler's own 403.
        let problem: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap_or_default();
        assert_eq!(problem["cause"], "ACCESS_TOKEN_CLAIM_MISMATCH", "{problem}");
        assert_eq!(problem["invalidParams"][0]["param"], "aud", "{problem}");

        server.stop().await.expect("stop");
    }

    fn problem(resp: &SbiResponse) -> serde_json::Value {
        serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap()
    }

    /// Strict-peer rejections: missing mandatory attrs and malformed values
    /// produce 400 ProblemDetails with the spec cause.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_create_rejects_missing_mandatory() {
        let (server, client) = start_bsf().await;

        // Missing dnn
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({"snssai": {"sst": 1}, "ipv4Addr": "10.45.9.1"}),
            )
            .await
            .expect("POST no dnn");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_IE_MISSING");
        assert!(problem(&resp)["detail"].as_str().unwrap().contains("dnn"));

        // Missing snssai
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({"dnn": "internet", "ipv4Addr": "10.45.9.1"}),
            )
            .await
            .expect("POST no snssai");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_IE_MISSING");

        // No UE address at all
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({"dnn": "internet", "snssai": {"sst": 1}}),
            )
            .await
            .expect("POST no address");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_IE_MISSING");

        // Malformed MAC
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({"dnn": "internet", "snssai": {"sst": 1}, "macAddr48": "nope"}),
            )
            .await
            .expect("POST bad mac");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_IE_INCORRECT");

        // Malformed expiry (integer seconds, not RFC 3339)
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({"dnn": "internet", "snssai": {"sst": 1},
                        "ipv4Addr": "10.45.9.1", "expiry": "3600"}),
            )
            .await
            .expect("POST bad expiry");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_IE_INCORRECT");

        server.stop().await.expect("server stops");
    }

    /// Full lifecycle: MAC-only create with pcfIpEndPoints, discovery by
    /// mac/supi/dnn/ipv4, multiple-match rejection, PATCH, expiry exclusion,
    /// DELETE.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_binding_lifecycle_discovery_and_expiry() {
        let (server, client) = start_bsf().await;

        // MAC-only binding (Ethernet PDU session, no UE IP) with endpoints.
        let create = json!({
            "dnn": "internet",
            "snssai": {"sst": 1, "sd": "010203"},
            "macAddr48": "AA:BB:CC:00:11:22",
            "supi": "imsi-001019900100001",
            "pcfFqdn": "pcf.example.com",
            "pcfIpEndPoints": [
                {"ipv4Address": "10.0.0.10", "port": 7777},
                {"ipv6Address": "2001:db8::10"}
            ]
        });
        let resp = client
            .post_json("/nbsf-management/v1/pcfBindings", &create)
            .await
            .expect("POST create");
        assert_eq!(resp.status, 201);
        let location = resp.http.get_header("Location").expect("Location").clone();
        let binding_id = location.rsplit('/').next().unwrap().to_string();
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        // pcfIpEndPoints persisted and returned (not echoed from raw input)
        assert_eq!(body["pcfIpEndPoints"][0]["ipv4Address"], "10.0.0.10");
        assert_eq!(body["pcfIpEndPoints"][0]["port"], 7777);
        assert_eq!(body["pcfIpEndPoints"][1]["ipv6Address"], "2001:db8::10");
        assert_eq!(body["macAddr48"], "aa-bb-cc-00-11-22");
        assert!(body.get("ipv4Addr").is_none());

        // Second binding for the same SUPI on another DNN (IPv4-keyed).
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "ims",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.9.7",
                    "supi": "imsi-001019900100001",
                    "pcfFqdn": "pcf.ims.example.com"
                }),
            )
            .await
            .expect("POST second");
        assert_eq!(resp.status, 201);
        let second_body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let second_id = second_body["pcfBindingId"].as_str().unwrap().to_string();

        // Third binding sharing the SAME UE IPv4 address as the second (on yet
        // another DNN), to exercise the multiple-match path with a UE address.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet2",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.9.7",
                    "supi": "imsi-001019900100001",
                    "pcfFqdn": "pcf.internet2.example.com"
                }),
            )
            .await
            .expect("POST third");
        assert_eq!(resp.status, 201);
        let third_body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let third_id = third_body["pcfBindingId"].as_str().unwrap().to_string();

        // Discovery without any UE address -> 400 MANDATORY_QUERY_PARAM_MISSING.
        let req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        let resp = client.send_request(req).await.expect("discover none");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_QUERY_PARAM_MISSING");

        // Discovery by MAC (different separator/case) -> the MAC binding.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("macAddr48", "aa-bb-cc-00-11-22");
        let resp = client.send_request(req).await.expect("discover mac");
        assert_eq!(resp.status, 200);
        let found: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(found["pcfBindingId"].as_str().unwrap(), binding_id);
        assert_eq!(found["pcfIpEndPoints"][0]["port"], 7777);

        // Discovery by SUPI alone (no UE address) -> 400 MANDATORY_QUERY_PARAM_MISSING.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("supi", "imsi-001019900100001");
        let resp = client.send_request(req).await.expect("discover supi");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_QUERY_PARAM_MISSING");

        // Discovery by the shared ipv4Addr alone -> two matches -> 400 MULTIPLE.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("ipv4Addr", "10.45.9.7");
        let resp = client.send_request(req).await.expect("discover ipv4 multi");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MULTIPLE_BINDING_INFO_FOUND");

        // Discovery by ipv4Addr + DNN narrows to a single binding (200).
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("ipv4Addr", "10.45.9.7");
        req.http.set_param("dnn", "ims");
        let resp = client.send_request(req).await.expect("discover ipv4+dnn");
        assert_eq!(resp.status, 200);
        let found: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(found["pcfBindingId"].as_str().unwrap(), second_id);

        // PATCH the MAC binding's endpoints; echoed in the response and GET.
        let mut req = SbiRequest::patch(format!("/nbsf-management/v1/pcfBindings/{binding_id}"));
        req.http.set_content(
            json!({"pcfIpEndPoints": [{"ipv4Address": "10.0.0.20", "port": 8888}]}).to_string(),
        );
        req.http.set_header("Content-Type", "application/json");
        let resp = client.send_request(req).await.expect("PATCH");
        assert_eq!(resp.status, 200);
        let patched: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(patched["pcfIpEndPoints"][0]["ipv4Address"], "10.0.0.20");
        // #98: TS 29.521 defines only DELETE and PATCH on /pcfBindings/{bindingId}
        // — no GET. This assertion used to expect 200 from that undefined
        // operation; it now pins that the operation is refused with an Allow
        // header naming what the resource does support. The PATCH response above
        // already carries the updated representation, so nothing is lost.
        let resp = client
            .get(&format!("/nbsf-management/v1/pcfBindings/{binding_id}"))
            .await
            .expect("GET after PATCH");
        assert_eq!(
            resp.status, 405,
            "GET on an individual PCF binding is not a TS 29.521 operation"
        );
        assert_eq!(patched["pcfIpEndPoints"][0]["port"], 8888);

        // A binding with an already-past RFC 3339 expiry is excluded from
        // discovery and GET (expired -> not served).
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "expired",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.9.99",
                    "expiry": "2000-01-01T00:00:00Z",
                    "pcfFqdn": "pcf.expired.example.com"
                }),
            )
            .await
            .expect("POST expired");
        assert_eq!(resp.status, 201);
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("ipv4Addr", "10.45.9.99");
        let resp = client.send_request(req).await.expect("discover expired");
        // No matching (live) binding for a valid UE address -> 204 No Content.
        assert_eq!(resp.status, 204);
        assert!(resp.http.content.as_deref().unwrap_or("").is_empty());

        // DELETE all live bindings -> 204; GET -> 404 afterwards.
        for id in [&binding_id, &second_id, &third_id] {
            let resp = client
                .delete(&format!("/nbsf-management/v1/pcfBindings/{id}"))
                .await
                .expect("DELETE");
            assert_eq!(resp.status, 204);
            // #98: the deletion is confirmed by the second DELETE returning 404
            // below rather than by a GET, since GET is not a TS 29.521 operation on
            // this resource. It now answers 405 whether or not the binding exists,
            // so it can no longer serve as an existence probe.
            let resp = client
                .get(&format!("/nbsf-management/v1/pcfBindings/{id}"))
                .await
                .expect("GET deleted");
            assert_eq!(resp.status, 405);
            let resp = client
                .delete(&format!("/nbsf-management/v1/pcfBindings/{id}"))
                .await
                .expect("DELETE again confirms removal");
            assert_eq!(resp.status, 404, "the binding must really be gone");
        }
        // Deleting again -> 404.
        let resp = client
            .delete(&format!("/nbsf-management/v1/pcfBindings/{binding_id}"))
            .await
            .expect("DELETE again");
        assert_eq!(resp.status, 404);

        server.stop().await.expect("server stops");
    }

    /// bsfd-02: discovery must carry a UE address; a SUPI/GPSI-only query is
    /// rejected 400 MANDATORY_QUERY_PARAM_MISSING, while a UE-address query is
    /// accepted (and a clean miss returns 204, not 400/404).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_discovery_requires_ue_address() {
        let (server, client) = start_bsf().await;

        // SUPI only -> 400 MANDATORY_QUERY_PARAM_MISSING.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("supi", "imsi-001019900177701");
        let resp = client.send_request(req).await.expect("discover supi-only");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_QUERY_PARAM_MISSING");

        // GPSI only -> 400 as well.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("gpsi", "msisdn-7770000");
        let resp = client.send_request(req).await.expect("discover gpsi-only");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_QUERY_PARAM_MISSING");

        // A UE address (ipv4) with no matching binding -> 204 (not 400/404).
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("ipv4Addr", "10.77.0.1");
        let resp = client.send_request(req).await.expect("discover ipv4 miss");
        assert_eq!(resp.status, 204);

        server.stop().await.expect("server stops");
    }

    /// bsfd-01: a discovery with a valid UE address that matches no binding
    /// returns 204 No Content with an empty body.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_discovery_no_match_returns_204() {
        let (server, client) = start_bsf().await;

        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("ipv4Addr", "10.77.0.2");
        let resp = client.send_request(req).await.expect("discover miss");
        assert_eq!(resp.status, 204);
        assert!(resp.http.content.as_deref().unwrap_or("").is_empty());

        server.stop().await.expect("server stops");
    }

    /// bsfd-03: IPv6 longest-prefix containment match over HTTP (a /128 query
    /// inside a stored /64 prefix returns that binding).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_discovery_ipv6_prefix_match() {
        let (server, client) = start_bsf().await;

        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "ipv6Prefix": "2001:dba::/64",
                    "supi": "imsi-001019900166601",
                    "pcfFqdn": "pcf.ipv6.example.com"
                }),
            )
            .await
            .expect("POST ipv6");
        assert_eq!(resp.status, 201);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let id = created["pcfBindingId"].as_str().unwrap().to_string();

        // Bare in-prefix address matches the stored /64.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("ipv6Prefix", "2001:dba::1");
        let resp = client.send_request(req).await.expect("discover ipv6 in");
        assert_eq!(resp.status, 200);
        let found: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(found["pcfBindingId"].as_str().unwrap(), id);

        // Out-of-prefix address -> 204.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("ipv6Prefix", "2001:dbb::1");
        let resp = client.send_request(req).await.expect("discover ipv6 out");
        assert_eq!(resp.status, 204);

        client
            .delete(&format!("/nbsf-management/v1/pcfBindings/{id}"))
            .await
            .expect("DELETE ipv6");

        server.stop().await.expect("server stops");
    }

    /// bsfd-04: PATCH JSON Merge Patch null-removal clears the attribute and its
    /// dependent hash index (old-address discovery then returns 204), ipv4 null
    /// also clears ipDomain, and a non-merge-patch Content-Type is rejected 415.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_patch_null_removal_and_content_type() {
        let (server, client) = start_bsf().await;

        // Create a binding with ipv4Addr + ipDomain + macAddr48.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.88.0.1",
                    "ipDomain": "domain-x",
                    "macAddr48": "AA:BB:CC:88:00:01",
                    "supi": "imsi-001019900188801",
                    "pcfFqdn": "pcf.patch.example.com"
                }),
            )
            .await
            .expect("POST patchable");
        assert_eq!(resp.status, 201);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let id = created["pcfBindingId"].as_str().unwrap().to_string();
        assert_eq!(created["ipDomain"], "domain-x");

        // text/plain Content-Type is rejected 415 (before any mutation).
        let mut req = SbiRequest::patch(format!("/nbsf-management/v1/pcfBindings/{id}"));
        req.http.set_content(json!({"ipv4Addr": null}).to_string());
        req.http.set_header("Content-Type", "text/plain");
        let resp = client.send_request(req).await.expect("PATCH wrong CT");
        assert_eq!(resp.status, 415);

        // merge-patch+json Content-Type is accepted: clear ipv4Addr.
        let mut req = SbiRequest::patch(format!("/nbsf-management/v1/pcfBindings/{id}"));
        req.http.set_content(json!({"ipv4Addr": null}).to_string());
        req.http
            .set_header("Content-Type", "application/merge-patch+json");
        let resp = client.send_request(req).await.expect("PATCH ipv4 null");
        assert_eq!(resp.status, 200);
        let patched: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        // ipv4Addr and the dependent ipDomain are both gone.
        assert!(patched.get("ipv4Addr").is_none());
        assert!(patched.get("ipDomain").is_none());

        // GET confirms removal persisted.
        let resp = client
            .get(&format!("/nbsf-management/v1/pcfBindings/{id}"))
            .await
            .expect("GET after ipv4 null");
        let got: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(got.get("ipv4Addr").is_none());
        assert!(got.get("ipDomain").is_none());

        // Discovery by the now-removed ipv4 address -> 204 (hash re-keyed).
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("ipv4Addr", "10.88.0.1");
        let resp = client
            .send_request(req)
            .await
            .expect("discover removed ipv4");
        assert_eq!(resp.status, 204);

        // PATCH macAddr48 null removes the MAC and clears the mac hash.
        let mut req = SbiRequest::patch(format!("/nbsf-management/v1/pcfBindings/{id}"));
        req.http.set_content(json!({"macAddr48": null}).to_string());
        req.http
            .set_header("Content-Type", "application/merge-patch+json");
        let resp = client.send_request(req).await.expect("PATCH mac null");
        assert_eq!(resp.status, 200);
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("macAddr48", "aa-bb-cc-88-00-01");
        let resp = client
            .send_request(req)
            .await
            .expect("discover removed mac");
        assert_eq!(resp.status, 204);

        client
            .delete(&format!("/nbsf-management/v1/pcfBindings/{id}"))
            .await
            .expect("DELETE patchable");

        server.stop().await.expect("server stops");
    }

    // bsfd-05: mandatory PCF address on Register
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_create_rejects_missing_pcf_address() {
        let (server, client) = start_bsf().await;

        // No PCF address at all → 400 MANDATORY_IE_MISSING.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.5.1"
                }),
            )
            .await
            .expect("POST no pcf addr");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_IE_MISSING");
        assert!(problem(&resp)["detail"]
            .as_str()
            .unwrap()
            .contains("pcfFqdn"));

        // pcfFqdn only → 201 (sufficient).
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.5.2",
                    "pcfFqdn": "pcf.example.com"
                }),
            )
            .await
            .expect("POST pcfFqdn only");
        assert_eq!(resp.status, 201);

        // pcfDiamHost + pcfDiamRealm only (Rx) → 201.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.5.3",
                    "pcfDiamHost": "pcf.diam.example.com",
                    "pcfDiamRealm": "example.com"
                }),
            )
            .await
            .expect("POST Diameter addr");
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["pcfDiamHost"], "pcf.diam.example.com");
        assert_eq!(body["pcfDiamRealm"], "example.com");

        server.stop().await.expect("server stops");
    }

    // bsfd-06: suppFeat negotiation — intersection returned, absent → omitted
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_supp_feat_negotiation() {
        let (server, client) = start_bsf().await;

        // Consumer sends "6" (BindingUpdate+SamePcf), BSF supports 0x6 → "6".
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.6.1",
                    "pcfFqdn": "pcf.example.com",
                    "suppFeat": "6"
                }),
            )
            .await
            .expect("POST suppFeat 6");
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["suppFeat"], "6", "intersection of 6 & 6 = 6");

        // Consumer sends "F" (all low bits), BSF supports 0x6 → echoed "6".
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.6.2",
                    "pcfFqdn": "pcf.example.com",
                    "suppFeat": "F"
                }),
            )
            .await
            .expect("POST suppFeat F");
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["suppFeat"], "6", "intersection of F & 6 = 6");

        // No suppFeat sent → intersection = 0 → suppFeat omitted from response.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.6.3",
                    "pcfFqdn": "pcf.example.com"
                }),
            )
            .await
            .expect("POST no suppFeat");
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(
            body.get("suppFeat").is_none(),
            "absent consumer suppFeat → omitted (intersection = 0)"
        );

        server.stop().await.expect("server stops");
    }

    // bsfd-07: SamePcf duplicate detection → 403 EXISTING_BINDING_INFO_FOUND
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_same_pcf_duplicate_detection() {
        let (server, client) = start_bsf().await;

        // Create binding A (dnn + snssai + supi).
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.7.1",
                    "supi": "imsi-001019900700001",
                    "pcfFqdn": "pcf-a.example.com",
                    "suppFeat": "4"
                }),
            )
            .await
            .expect("POST binding A");
        assert_eq!(resp.status, 201);

        // POST B: same dnn+snssai+supi + paraCom + SamePcf negotiated → 403.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.7.2",
                    "supi": "imsi-001019900700001",
                    "pcfFqdn": "pcf-b.example.com",
                    "suppFeat": "4",
                    "paraCom": {}
                }),
            )
            .await
            .expect("POST binding B duplicate");
        assert_eq!(resp.status, 403);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "EXISTING_BINDING_INFO_FOUND");
        assert_eq!(
            body["pcfSmFqdn"], "pcf-a.example.com",
            "existing PCF address echoed"
        );

        // Without SamePcf feature negotiated (suppFeat absent → 0): no 403.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.7.2",
                    "supi": "imsi-001019900700001",
                    "pcfFqdn": "pcf-b.example.com",
                    "paraCom": {}
                }),
            )
            .await
            .expect("POST without SamePcf");
        assert_ne!(
            resp.status, 403,
            "SamePcf not negotiated → no duplicate 403"
        );

        server.stop().await.expect("server stops");
    }

    // bsfd-08: pcfId/pcfSetId/bindLevel/recoveryTime/pcfDiamHost/pcfDiamRealm stored + echoed
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_pcf_identity_fields_stored_and_echoed() {
        let (server, client) = start_bsf().await;

        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "ipv4Addr": "10.45.8.1",
                    "pcfFqdn": "pcf.example.com",
                    "pcfId": "pcf-uuid-abcd",
                    "pcfSetId": "pcfSet-01",
                    "bindLevel": "NF_INSTANCE",
                    "recoveryTime": "2026-06-01T00:00:00Z"
                }),
            )
            .await
            .expect("POST with identity fields");
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let id = body["pcfBindingId"].as_str().unwrap().to_string();
        assert_eq!(body["pcfId"], "pcf-uuid-abcd");
        assert_eq!(body["pcfSetId"], "pcfSet-01");
        assert_eq!(body["bindLevel"], "NF_INSTANCE");
        assert_eq!(body["recoveryTime"], "2026-06-01T00:00:00Z");

        // #98: the individual GET is not a TS 29.521 operation, so it is refused.
        // This block used to assert 200 and echo the identity fields; the create
        // response above already asserts them.
        let resp = client
            .get(&format!("/nbsf-management/v1/pcfBindings/{id}"))
            .await
            .expect("GET identity");
        assert_eq!(
            resp.status, 405,
            "GET on an individual PCF binding is not a TS 29.521 operation"
        );

        // PATCH clears pcfId (null remove).
        let mut req = SbiRequest::patch(format!("/nbsf-management/v1/pcfBindings/{id}"));
        req.http.set_content(json!({"pcfId": null}).to_string());
        req.http
            .set_header("Content-Type", "application/merge-patch+json");
        let resp = client.send_request(req).await.expect("PATCH pcfId null");
        assert_eq!(resp.status, 200);
        let patched: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(
            patched.get("pcfId").is_none(),
            "pcfId cleared by null patch"
        );

        server.stop().await.expect("server stops");
    }

    // bsfd-11: pcf-ue-bindings full CRUD lifecycle
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_pcf_ue_bindings_lifecycle() {
        let (server, client) = start_bsf().await;

        // POST without supi|gpsi → 400.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-ue-bindings",
                &json!({"pcfFqdn": "pcf.example.com"}),
            )
            .await
            .expect("POST ue no identity");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_IE_MISSING");

        // POST without PCF address → 400.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-ue-bindings",
                &json!({"supi": "imsi-001019900111001"}),
            )
            .await
            .expect("POST ue no pcf addr");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_IE_MISSING");

        // Valid POST → 201 + Location.
        //
        // pcfForUeFqdn, not pcfFqdn: this test previously sent and asserted the
        // unprefixed spelling, which PINNED the #97 non-conformance -- TS 29.521
        // PcfForUeBinding names the member pcfForUeFqdn, and the unprefixed form
        // belongs to PcfBinding (the PDU-session binding).
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-ue-bindings",
                &json!({
                    "supi": "imsi-001019900111001",
                    "pcfForUeFqdn": "pcf.ue.example.com",
                    "suppFeat": "2"
                }),
            )
            .await
            .expect("POST ue binding");
        assert_eq!(resp.status, 201);
        let location = resp.http.get_header("Location").expect("Location").clone();
        let ue_id = location.rsplit('/').next().unwrap().to_string();
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["supi"], "imsi-001019900111001");
        assert_eq!(body["pcfForUeFqdn"], "pcf.ue.example.com");
        assert_eq!(body["suppFeat"], "2");
        // The non-schema members are gone from the representation.
        assert!(
            body.get("pcfFqdn").is_none(),
            "pcfFqdn is not a PcfForUeBinding member"
        );
        assert!(
            body.get("pcfUeBindingId").is_none(),
            "pcfUeBindingId appears nowhere in TS 29.521"
        );
        assert!(body.get("pcfDiamHost").is_none());
        assert!(body.get("pcfDiamRealm").is_none());

        // GET by id → 200.
        let resp = client
            .get(&format!("/nbsf-management/v1/pcf-ue-bindings/{ue_id}"))
            .await
            .expect("GET ue binding");
        assert_eq!(resp.status, 200);

        // Discovery by supi → 200 with array.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcf-ue-bindings");
        req.http.set_param("supi", "imsi-001019900111001");
        let resp = client.send_request(req).await.expect("discover ue supi");
        assert_eq!(resp.status, 200);
        let arr: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(arr.as_array().is_some_and(|a| a.len() == 1));

        // Discovery without supi|gpsi → 400.
        let req = SbiRequest::get("/nbsf-management/v1/pcf-ue-bindings");
        let resp = client
            .send_request(req)
            .await
            .expect("discover ue no filter");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_QUERY_PARAM_MISSING");

        // PATCH pcfForUeFqdn → 200 (PcfForUeBindingPatch member name).
        let mut req = SbiRequest::patch(format!("/nbsf-management/v1/pcf-ue-bindings/{ue_id}"));
        req.http
            .set_content(json!({"pcfForUeFqdn": "pcf.ue2.example.com"}).to_string());
        req.http
            .set_header("Content-Type", "application/merge-patch+json");
        let resp = client.send_request(req).await.expect("PATCH ue");
        assert_eq!(resp.status, 200);
        let patched: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(patched["pcfForUeFqdn"], "pcf.ue2.example.com");

        // DELETE → 204; GET → 404 afterwards.
        let resp = client
            .delete(&format!("/nbsf-management/v1/pcf-ue-bindings/{ue_id}"))
            .await
            .expect("DELETE ue");
        assert_eq!(resp.status, 204);
        let resp = client
            .get(&format!("/nbsf-management/v1/pcf-ue-bindings/{ue_id}"))
            .await
            .expect("GET deleted ue");
        assert_eq!(resp.status, 404);

        // Discovery after delete → 200 with an EMPTY ARRAY.
        //
        // This asserted 204, which is the #97 defect 5 non-conformance: TS 29.521
        // defines only a 200 of `type: array, minItems: 0` for this operation.
        // (The SM GET /pcfBindings legitimately defines 204 -- see the guard in
        // test_discovery_success_shapes.)
        let mut req = SbiRequest::get("/nbsf-management/v1/pcf-ue-bindings");
        req.http.set_param("supi", "imsi-001019900111001");
        let resp = client
            .send_request(req)
            .await
            .expect("discover ue after delete");
        assert_eq!(resp.status, 200);
        let arr: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(arr, json!([]), "empty result is an empty array, not a 204");

        server.stop().await.expect("server stops");
    }

    /// #97 defects 1-2: PcfForUeBinding wire conformance.
    ///
    /// TS 29.521 PcfForUeBinding names the PCF address members pcfForUeFqdn /
    /// pcfForUeIpEndPoints (the unprefixed spellings belong to PcfBinding, the
    /// PDU-session binding), declares `required: - supi` with gpsi optional, and
    /// defines no pcfUeBindingId / pcfDiamHost / pcfDiamRealm.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_pcf_for_ue_binding_conformant_attribute_names() {
        let (_srv, client) = start_bsf().await;

        // The conformant fqdn form is ACCEPTED. This returned 400 before the
        // fix, so a spec-compliant PCF could not register at all.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-ue-bindings",
                &json!({
                    "supi": "imsi-001019900197001",
                    "pcfForUeFqdn": "pcf-ue.example.com"
                }),
            )
            .await
            .expect("POST pcfForUeFqdn");
        assert_eq!(
            resp.status, 201,
            "a conformant PcfForUeBinding must be accepted"
        );
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["pcfForUeFqdn"], "pcf-ue.example.com");
        assert!(body.get("pcfFqdn").is_none());
        assert!(body.get("pcfUeBindingId").is_none());
        assert!(body.get("pcfDiamHost").is_none());
        assert!(body.get("pcfDiamRealm").is_none());

        // The endpoints-only form also satisfies the schema's
        // `anyOf: [pcfForUeFqdn, pcfForUeIpEndPoints]`.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-ue-bindings",
                &json!({
                    "supi": "imsi-001019900197002",
                    "pcfForUeIpEndPoints": [{"ipv4Address": "10.45.0.77", "port": 7777}]
                }),
            )
            .await
            .expect("POST pcfForUeIpEndPoints");
        assert_eq!(
            resp.status, 201,
            "pcfForUeIpEndPoints alone satisfies anyOf"
        );
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["pcfForUeIpEndPoints"][0]["ipv4Address"], "10.45.0.77");
        assert!(body.get("pcfIpEndPoints").is_none());

        // supi is MANDATORY: a gpsi-only registration used to be accepted.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-ue-bindings",
                &json!({
                    "gpsi": "msisdn-14155550197",
                    "pcfForUeFqdn": "pcf-ue.example.com"
                }),
            )
            .await
            .expect("POST gpsi only");
        assert_eq!(
            resp.status, 400,
            "TS 29.521 declares `required: - supi`; gpsi alone is not enough"
        );
        assert_eq!(problem(&resp)["cause"], "MANDATORY_IE_MISSING");

        // Neither address form -> 400, naming the spec attributes.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-ue-bindings",
                &json!({"supi": "imsi-001019900197003"}),
            )
            .await
            .expect("POST no address");
        assert_eq!(resp.status, 400);
        let detail = problem(&resp)["detail"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(
            detail.contains("pcfForUeFqdn"),
            "the error should name the conformant attribute, got: {detail}"
        );

        // The unprefixed spelling is no longer an accepted address: it is not a
        // member of this resource, so it cannot satisfy the anyOf.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-ue-bindings",
                &json!({
                    "supi": "imsi-001019900197004",
                    "pcfFqdn": "pcf-ue.example.com"
                }),
            )
            .await
            .expect("POST legacy spelling");
        assert_eq!(
            resp.status, 400,
            "pcfFqdn belongs to PcfBinding, not PcfForUeBinding"
        );
    }

    /// Guard for the scoping of the above: pcfDiamHost / pcfDiamRealm ARE valid
    /// members of PcfBinding (TS29521_Nbsf_Management.yaml:1097-1099) and of
    /// PcfBindingPatch (:1176-1178). Removing them from PcfForUeBinding must not
    /// leak into the PDU-session path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_pdu_binding_still_accepts_diameter_members() {
        let (_srv, client) = start_bsf().await;

        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "supi": "imsi-001019900197010",
                    "ipv4Addr": "10.45.0.197",
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "pcfDiamHost": "pcf.diam.example.com",
                    "pcfDiamRealm": "example.com",
                    "pcfFqdn": "pcf.example.com"
                }),
            )
            .await
            .expect("POST pdu binding with diam members");
        assert_eq!(
            resp.status, 201,
            "the PDU-session binding legitimately carries pcfDiamHost/Realm"
        );
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["pcfDiamHost"], "pcf.diam.example.com");
        assert_eq!(body["pcfDiamRealm"], "example.com");
        // And the PDU resource keeps the UNPREFIXED pcfFqdn, correct for
        // PcfBinding.
        assert_eq!(body["pcfFqdn"], "pcf.example.com");
    }

    /// #97 defect 3: MbsSessionId is an OBJECT (TS 29.571), not a string.
    ///
    /// A conformant PCF sends `{tmgi: {mbsServiceId, plmnId}}` or
    /// `{ssm: {sourceIpAddr, destIpAddr}}`; bsfd read the field with `.as_str()`
    /// so every such registration was rejected 400 missing_mandatory.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_mbs_session_id_object_form() {
        let (_srv, client) = start_bsf().await;

        let tmgi = json!({
            "tmgi": {"mbsServiceId": "aabbcc", "plmnId": {"mcc": "001", "mnc": "01"}}
        });

        // The conformant tmgi object form is ACCEPTED (was 400).
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-mbs-bindings",
                &json!({
                    "mbsSessionId": tmgi.clone(),
                    "pcfFqdn": "pcf.mbs97.example.com",
                    "bindLevel": "NF_SET",
                    "recoveryTime": "2026-08-10T00:00:00Z"
                }),
            )
            .await
            .expect("POST tmgi object");
        assert_eq!(
            resp.status, 201,
            "a conformant object MbsSessionId must be accepted"
        );
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["mbsSessionId"], tmgi, "echoed as an object, verbatim");
        // bindLevel / recoveryTime are PcfMbsBinding members and must round-trip;
        // the MBS path never parsed them before.
        assert_eq!(body["bindLevel"], "NF_SET");
        assert_eq!(body["recoveryTime"], "2026-08-10T00:00:00Z");

        // The ssm form also satisfies the schema's anyOf.
        let ssm = json!({
            "ssm": {"sourceIpAddr": {"ipv4Addr": "10.0.0.9"},
                    "destIpAddr": {"ipv4Addr": "232.0.0.9"}}
        });
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-mbs-bindings",
                &json!({"mbsSessionId": ssm.clone(), "pcfFqdn": "pcf.ssm.example.com"}),
            )
            .await
            .expect("POST ssm object");
        assert_eq!(resp.status, 201, "the ssm form satisfies anyOf");

        // A bare string is rejected LOUDLY rather than coerced.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-mbs-bindings",
                &json!({"mbsSessionId": "TMGI-001", "pcfFqdn": "pcf.example.com"}),
            )
            .await
            .expect("POST string form");
        assert_eq!(
            resp.status, 400,
            "the pre-fix string spelling must not be accepted"
        );
        let detail = problem(&resp)["detail"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(
            detail.contains("object"),
            "the error should name the expected shape, got: {detail}"
        );

        // Neither tmgi nor ssm -> 400 per the anyOf.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-mbs-bindings",
                &json!({"mbsSessionId": {"nid": "000007ABCDE"}, "pcfFqdn": "pcf.example.com"}),
            )
            .await
            .expect("POST neither");
        assert_eq!(resp.status, 400);

        // tmgi missing plmnId -> 400 (Tmgi requires mbsServiceId AND plmnId).
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-mbs-bindings",
                &json!({
                    "mbsSessionId": {"tmgi": {"mbsServiceId": "aabbcc"}},
                    "pcfFqdn": "pcf.example.com"
                }),
            )
            .await
            .expect("POST tmgi no plmn");
        assert_eq!(resp.status, 400);

        // Discovery with the JSON-encoded query parameter finds the binding, and
        // matching is case-insensitive on mbsServiceId and order-independent --
        // a textual comparison would miss both.
        let upper = json!({
            "tmgi": {"plmnId": {"mnc": "01", "mcc": "001"}, "mbsServiceId": "AABBCC"}
        });
        let mut req = SbiRequest::get("/nbsf-management/v1/pcf-mbs-bindings");
        req.http.set_param("mbs-session-id", upper.to_string());
        let resp = client
            .send_request(req)
            .await
            .expect("discover upper/reordered");
        assert_eq!(
            resp.status, 200,
            "hex case and key order must not affect discovery"
        );

        // A duplicate differing only in hex case is still caught as a duplicate.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-mbs-bindings",
                &json!({"mbsSessionId": upper.clone(), "pcfFqdn": "pcf.dup.example.com"}),
            )
            .await
            .expect("POST duplicate different case");
        assert_eq!(
            resp.status, 403,
            "canonical matching must catch the duplicate"
        );
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "EXISTING_BINDING_INFO_FOUND");

        // A non-JSON query parameter is a client error, not a 500.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcf-mbs-bindings");
        req.http.set_param("mbs-session-id", "TMGI-001");
        let resp = client.send_request(req).await.expect("discover non-json");
        assert_eq!(resp.status, 400);
    }

    /// #97 defect 5: discovery success shapes.
    ///
    /// TS 29.521 defines for GET /pcf-ue-bindings and GET /pcf-mbs-bindings ONLY
    /// a 200 whose schema is `type: array, minItems: 0` -- no 204 on either, and
    /// never a bare object. The SM GET /pcfBindings DOES define 204 (:104-105),
    /// and that asymmetry is deliberate: the fix must not make all three uniform.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_discovery_success_shapes() {
        let (_srv, client) = start_bsf().await;

        // UE: no match -> 200 [].
        let mut req = SbiRequest::get("/nbsf-management/v1/pcf-ue-bindings");
        req.http.set_param("supi", "imsi-001019900975001");
        let resp = client.send_request(req).await.expect("ue discover empty");
        assert_eq!(resp.status, 200, "no 204 is defined for this operation");
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body, json!([]));

        // MBS: no match -> 200 [].
        let id = json!({
            "tmgi": {"mbsServiceId": "975002", "plmnId": {"mcc": "001", "mnc": "01"}}
        });
        let mut req = SbiRequest::get("/nbsf-management/v1/pcf-mbs-bindings");
        req.http.set_param("mbs-session-id", id.to_string());
        let resp = client.send_request(req).await.expect("mbs discover empty");
        assert_eq!(resp.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body, json!([]));

        // MBS: ONE match -> a one-element ARRAY, not a bare object. A consumer
        // iterating the array contract breaks on a bare object.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-mbs-bindings",
                &json!({"mbsSessionId": id.clone(), "pcfFqdn": "pcf.shapes.example.com"}),
            )
            .await
            .expect("POST mbs");
        assert_eq!(resp.status, 201);
        let mut req = SbiRequest::get("/nbsf-management/v1/pcf-mbs-bindings");
        req.http.set_param("mbs-session-id", id.to_string());
        let resp = client.send_request(req).await.expect("mbs discover one");
        assert_eq!(resp.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let arr = body
            .as_array()
            .expect("must be an array, not a bare object");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["mbsSessionId"], id);

        // ASYMMETRY GUARD: the SM GET /pcfBindings legitimately defines 204 and
        // must keep it.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("ipv4Addr", "10.45.99.199");
        let resp = client.send_request(req).await.expect("sm discover empty");
        assert_eq!(
            resp.status, 204,
            "GET /pcfBindings DOES define 204; this must not be normalised away"
        );
    }

    /// #3013, #3015: a subscription is answered with the bindings that are there,
    /// with everything the BSF holds of them, and so is its replacement.
    #[tokio::test]
    async fn a_subscription_is_told_what_is_there_already_3013() {
        let (_srv, client) = start_bsf().await;
        let supi = "imsi-001010000003013";
        let events = [
            "PCF_PDU_SESSION_BINDING_REGISTRATION",
            "PCF_UE_BINDING_REGISTRATION",
        ];
        let mut doc = bsf_sub_doc("http://127.0.0.1:9/notify", supi, &events);
        doc["eventNotifs"] = json!("not from the consumer");
        let subscribe = async || {
            let resp = client
                .post_json("/nbsf-management/v1/subscriptions", &doc)
                .await
                .expect("POST subscription");
            assert_eq!(resp.status, 201);
            let answer: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            (resp.http.get_header("Location").cloned().unwrap(), answer)
        };
        let (at, nothing_yet) = subscribe().await;
        assert_eq!(nothing_yet.get("eventNotifs"), None);
        assert_eq!(nothing_yet["supi"], supi);

        let pcf = json!({
            "supi": supi,
            "pcfIpEndPoints": [{"ipv4Address": "10.0.0.13", "port": 7777}],
            "pcfId": "30130000-0000-4000-8000-000000000001",
            "pcfSetId": "set1.pcfset.5gc.mnc001.mcc001",
            "bindLevel": "NF_SET",
        });
        let mut session = pcf.clone();
        for (name, value) in [
            ("dnn", json!("internet")),
            ("snssai", json!({"sst": 1, "sd": "010203"})),
            ("ipv4Addr", json!("10.45.30.13")),
            ("ipDomain", json!("site-1")),
            ("ipv6Prefix", json!("2001:db8:3013::/64")),
            ("macAddr48", json!("00-11-22-33-30-13")),
        ] {
            session[name] = value;
        }
        let mut ue = pcf.clone();
        ue["pcfForUeIpEndPoints"] = pcf["pcfIpEndPoints"].clone();
        ue.as_object_mut().unwrap().remove("pcfIpEndPoints");
        for (path, body) in [("pcfBindings", &session), ("pcf-ue-bindings", &ue)] {
            let resp = client
                .post_json(&format!("/nbsf-management/v1/{path}"), body)
                .await
                .expect("POST binding");
            assert_eq!(resp.status, 201, "{path}: {:?}", resp.http.content);
        }

        let mut pcf_info = pcf.clone();
        pcf_info.as_object_mut().unwrap().remove("supi");
        let mut session_info = pcf_info.clone();
        for (name, value) in [
            ("dnn", json!("internet")),
            ("snssai", json!({"sst": 1, "sd": "010203"})),
            ("ipv4Addr", json!("10.45.30.13")),
            ("ipDomain", json!("site-1")),
            ("ipv6Prefixes", json!(["2001:db8:3013::/64"])),
            ("macAddrs", json!(["00-11-22-33-30-13"])),
        ] {
            session_info[name] = value;
        }
        let want = json!([
            { "event": events[0], "pcfForPduSessInfos": [session_info] },
            { "event": events[1], "pcfForUeInfo": pcf_info },
        ]);
        let (_, answer) = subscribe().await;
        assert_eq!(answer["eventNotifs"], want);
        assert_eq!(answer["notifCorreId"], doc["notifCorreId"]);

        // The first one, replaced: only what it asks for now.
        let mut one = doc.clone();
        one["events"] = json!([events[1]]);
        let resp = client.put_json(&at, &one).await.expect("PUT subscription");
        assert_eq!(resp.status, 200);
        let answer: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(answer["eventNotifs"], json!([want[1]]));
    }

    /// #3016: `paraCom` says what is compared, whatever the binding itself has.
    #[tokio::test]
    async fn the_values_in_para_com_are_compared_3016() {
        let (_srv, client) = start_bsf().await;
        let supi = "imsi-001010000003016";
        let register = async |n: u8, dnn: &str, para_com: serde_json::Value| {
            let body = json!({
                "supi": supi,
                "ipv4Addr": format!("10.45.30.{n}"),
                "dnn": dnn,
                "snssai": {"sst": 1},
                "pcfSmFqdn": format!("pcf{n}.example.com"),
                "pcfFqdn": format!("pcf{n}.example.com"),
                "suppFeat": "4",
                "paraCom": para_com,
            });
            let resp = client
                .post_json("/nbsf-management/v1/pcfBindings", &body)
                .await
                .expect("POST binding");
            let body: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            (resp.status, body)
        };
        assert_eq!(
            register(160, "internet", json!({"supi": supi})).await.0,
            201
        );
        // Another DNN: the same PCF is wanted for the UE, so that does not matter.
        let (status, body) = register(161, "ims", json!({"supi": supi})).await;
        assert_eq!(status, 403);
        assert_eq!(body["pcfSmFqdn"], "pcf160.example.com");
        let slice = json!({"supi": supi, "snssai": {"sst": 1}});
        assert_eq!(register(162, "ims", slice).await.0, 403);
        let all = json!({"supi": supi, "snssai": {"sst": 1}, "dnn": "ims"});
        assert_eq!(register(163, "ims", all).await.0, 201);
        for wrong in [json!({"supi": 7}), json!({"snssai": {}}), json!([])] {
            let (status, body) = register(164, "ims", wrong.clone()).await;
            assert_eq!(
                (status, &body["cause"]),
                (400, &json!("OPTIONAL_IE_INCORRECT")),
                "{wrong}"
            );
        }
    }

    /// #3016: of many registrations at the same time one is taken.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_of_many_registrations_at_the_same_time_3016() {
        let (_srv, client) = start_bsf().await;
        let client = Arc::new(client);
        let mut all = tokio::task::JoinSet::new();
        for n in 1..=24u8 {
            let client = Arc::clone(&client);
            all.spawn(async move {
                let body = json!({
                    "supi": "imsi-001010000013016",
                    "ipv4Addr": format!("10.45.31.{n}"),
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "pcfFqdn": "pcf.example.com",
                    "suppFeat": "4",
                    "paraCom": {"supi": "imsi-001010000013016"},
                });
                let path = "/nbsf-management/v1/pcfBindings";
                client.post_json(path, &body).await.expect("POST").status
            });
        }
        let answers = all.join_all().await;
        assert_eq!(
            answers.iter().filter(|s| **s == 201).count(),
            1,
            "{answers:?}"
        );
        assert_eq!(
            answers.iter().filter(|s| **s == 403).count(),
            23,
            "{answers:?}"
        );
    }

    /// #97 defect 4: the SamePcf duplicate 403 media type and the SM-PCF address.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_same_pcf_403_problem_json_and_sm_address() {
        let (_srv, client) = start_bsf().await;

        // Register with DISTINCT PolicyAuthorization and SM-PCF addresses, plus
        // paraCom so SamePcf detection can fire.
        let body = json!({
            "supi": "imsi-001019900974001",
            "ipv4Addr": "10.45.0.174",
            "dnn": "internet",
            "snssai": {"sst": 1},
            "pcfFqdn": "pcf-authz.example.com",
            "pcfSmFqdn": "pcf-smpolicy.example.com",
            "pcfSmIpEndPoints": [{"ipv4Address": "10.45.0.199", "port": 8888}],
            "suppFeat": "4",
            "paraCom": {"supi": "imsi-001019900974001", "dnn": "internet",
                        "snssai": {"sst": 1}}
        });
        let resp = client
            .post_json("/nbsf-management/v1/pcfBindings", &body)
            .await
            .expect("POST first");
        assert_eq!(resp.status, 201);

        // Duplicate -> 403.
        let resp = client
            .post_json("/nbsf-management/v1/pcfBindings", &body)
            .await
            .expect("POST duplicate");
        assert_eq!(resp.status, 403);

        // application/problem+json, not application/json: TS 29.521 declares the
        // 403 as ExtProblemDetails. with_json_body hardcoded application/json.
        let ct = resp
            .http
            .get_header("Content-Type")
            .cloned()
            .unwrap_or_default();
        assert!(
            ct.contains("application/problem+json"),
            "403 must be application/problem+json, got {ct:?}"
        );

        let ext: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(ext["cause"], "EXISTING_BINDING_INFO_FOUND");
        // BindingResp defines pcfSmFqdn as the Npcf_SMPolicyControl endpoint. The
        // handler used to emit the PolicyAuthorization address under this name,
        // routing SamePcf recovery to the wrong service.
        assert_eq!(
            ext["pcfSmFqdn"], "pcf-smpolicy.example.com",
            "the 403 must advertise the SM-PCF address, not the PolicyAuthorization one"
        );
        assert_eq!(ext["pcfSmIpEndPoints"][0]["ipv4Address"], "10.45.0.199");
        assert_eq!(ext["pcfSmIpEndPoints"][0]["port"], 8888);
    }

    /// #97 defect 4 (MBS half): MbsExtProblemDetails extends MbsBindingResp,
    /// whose members are pcfFqdn / pcfIpEndPoints -- an MBS binding has no
    /// Npcf_SMPolicyControl notion, so pcfSmFqdn is wrong there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_mbs_duplicate_403_uses_pcf_fqdn_and_problem_json() {
        let (_srv, client) = start_bsf().await;
        let id = json!({
            "tmgi": {"mbsServiceId": "974100", "plmnId": {"mcc": "001", "mnc": "01"}}
        });
        let body = json!({
            "mbsSessionId": id.clone(),
            "pcfFqdn": "pcf.mbs974.example.com",
            "pcfIpEndPoints": [{"ipv4Address": "10.45.0.174", "port": 7777}]
        });

        let resp = client
            .post_json("/nbsf-management/v1/pcf-mbs-bindings", &body)
            .await
            .expect("POST mbs first");
        assert_eq!(resp.status, 201);

        let resp = client
            .post_json("/nbsf-management/v1/pcf-mbs-bindings", &body)
            .await
            .expect("POST mbs duplicate");
        assert_eq!(resp.status, 403);
        let ct = resp
            .http
            .get_header("Content-Type")
            .cloned()
            .unwrap_or_default();
        assert!(
            ct.contains("application/problem+json"),
            "MBS 403 must be application/problem+json, got {ct:?}"
        );
        let ext: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(ext["pcfFqdn"], "pcf.mbs974.example.com");
        assert_eq!(ext["pcfIpEndPoints"][0]["ipv4Address"], "10.45.0.174");
        assert!(
            ext.get("pcfSmFqdn").is_none(),
            "pcfSmFqdn is not an MbsBindingResp member"
        );
    }

    /// #97 defect 6: framed-route lists must be stored on CREATE, not only on
    /// PATCH -- discovery matching (context ipv4_in_frame_routes /
    /// ipv6_in_frame_routes) depends on them, so a UE reachable only via a framed
    /// route was undiscoverable after a conformant registration.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_framed_routes_stored_on_create() {
        let (_srv, client) = start_bsf().await;

        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "supi": "imsi-001019900976001",
                    "ipv4Addr": "10.45.0.176",
                    "dnn": "internet",
                    "snssai": {"sst": 1},
                    "pcfFqdn": "pcf.routes.example.com",
                    "ipv4FrameRouteList": ["10.76.0.0/24"],
                    "ipv6FrameRouteList": ["2001:db8:76::/64"]
                }),
            )
            .await
            .expect("POST with framed routes");
        assert_eq!(resp.status, 201);

        // An address INSIDE the framed route resolves to this binding. Before the
        // fix, create dropped the lists so this found nothing.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("ipv4Addr", "10.76.0.9");
        let resp = client
            .send_request(req)
            .await
            .expect("discover by framed route");
        assert_eq!(
            resp.status, 200,
            "a UE inside an ipv4FrameRouteList must be discoverable"
        );
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["supi"], "imsi-001019900976001");

        // Same for the IPv6 framed route.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
        req.http.set_param("ipv6Prefix", "2001:db8:76::5/128");
        let resp = client
            .send_request(req)
            .await
            .expect("discover by ipv6 route");
        assert_eq!(resp.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["supi"], "imsi-001019900976001");
    }

    // bsfd-12: pcf-mbs-bindings lifecycle + duplicate 403 + multi-match 400
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_pcf_mbs_bindings_lifecycle() {
        let (server, client) = start_bsf().await;

        // TS 29.571 MbsSessionId is an OBJECT (anyOf tmgi / ssm), not a string.
        // This test previously used the bare string "TMGI-001", which is not a
        // valid MbsSessionId in any form -- it only passed because bsfd read the
        // field with .as_str(), which is the #97 defect being fixed here.
        let mbs_id_obj = json!({
            "tmgi": {"mbsServiceId": "0a1b2c", "plmnId": {"mcc": "001", "mnc": "01"}}
        });
        let mbs_id_other = json!({
            "tmgi": {"mbsServiceId": "ffeedd", "plmnId": {"mcc": "001", "mnc": "01"}}
        });

        // POST without mbsSessionId → 400.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-mbs-bindings",
                &json!({"pcfFqdn": "pcf.example.com"}),
            )
            .await
            .expect("POST mbs no mbsSessionId");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_IE_MISSING");

        // POST without PCF address → 400.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-mbs-bindings",
                &json!({"mbsSessionId": mbs_id_obj.clone()}),
            )
            .await
            .expect("POST mbs no pcf");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_IE_MISSING");

        // Valid POST → 201.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-mbs-bindings",
                &json!({
                    "mbsSessionId": mbs_id_obj.clone(),
                    "pcfFqdn": "pcf.mbs.example.com"
                }),
            )
            .await
            .expect("POST mbs binding");
        assert_eq!(resp.status, 201);
        let loc = resp.http.get_header("Location").expect("Location").clone();
        let mbs_id = loc.rsplit('/').next().unwrap().to_string();
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        // Echoed back as an OBJECT, not a string.
        assert_eq!(body["mbsSessionId"], mbs_id_obj);

        // Duplicate mbsSessionId → 403 EXISTING_BINDING_INFO_FOUND.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-mbs-bindings",
                &json!({
                    "mbsSessionId": mbs_id_obj.clone(),
                    "pcfFqdn": "pcf.mbs2.example.com"
                }),
            )
            .await
            .expect("POST mbs duplicate");
        assert_eq!(resp.status, 403);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "EXISTING_BINDING_INFO_FOUND");

        // Discovery by mbsSessionId → 200 single result.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcf-mbs-bindings");
        req.http.set_param("mbs-session-id", mbs_id_obj.to_string());
        let resp = client.send_request(req).await.expect("discover mbs");
        assert_eq!(resp.status, 200);

        // Discovery without mbsSessionId → 400.
        let req = SbiRequest::get("/nbsf-management/v1/pcf-mbs-bindings");
        let resp = client
            .send_request(req)
            .await
            .expect("discover mbs no filter");
        assert_eq!(resp.status, 400);
        assert_eq!(problem(&resp)["cause"], "MANDATORY_QUERY_PARAM_MISSING");

        // Unknown mbsSessionId → 204.
        let mut req = SbiRequest::get("/nbsf-management/v1/pcf-mbs-bindings");
        req.http
            .set_param("mbs-session-id", mbs_id_other.to_string());
        let resp = client.send_request(req).await.expect("discover mbs miss");
        // 200 with an empty array, not 204 (see the UE site above).
        assert_eq!(resp.status, 200);
        let arr: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(arr, json!([]));

        // PATCH → 200.
        let mut req = SbiRequest::patch(format!("/nbsf-management/v1/pcf-mbs-bindings/{mbs_id}"));
        req.http
            .set_content(json!({"pcfFqdn": "pcf.mbs-patched.example.com"}).to_string());
        req.http
            .set_header("Content-Type", "application/merge-patch+json");
        let resp = client.send_request(req).await.expect("PATCH mbs");
        assert_eq!(resp.status, 200);
        let patched: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(patched["pcfFqdn"], "pcf.mbs-patched.example.com");

        // DELETE → 204; GET → 404.
        let resp = client
            .delete(&format!("/nbsf-management/v1/pcf-mbs-bindings/{mbs_id}"))
            .await
            .expect("DELETE mbs");
        assert_eq!(resp.status, 204);
        let resp = client
            .get(&format!("/nbsf-management/v1/pcf-mbs-bindings/{mbs_id}"))
            .await
            .expect("GET deleted mbs");
        assert_eq!(resp.status, 404);

        server.stop().await.expect("server stops");
    }

    // bsfd-13: Subscribe/Unsubscribe stub returns 501 Not Implemented.
    // GAP: Notify callback fanout is not implemented; the BSF does not advertise
    // Subscribe feature bits in BSF_SUPPORTED_FEATURES. This stub documents the
    // gap for future implementation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_http_subscription_stub_not_implemented() {
        let (server, client) = start_bsf().await;

        // #98: the bsfd-13 stub sat on `pcfBindings/{id}/subscriptions`, a path
        // TS 29.521 does not define. This test used to assert that 501; it now
        // asserts the non-spec path is NOT a subscription resource, and that the
        // spec's own top-level `/subscriptions` is served instead. Inverted rather
        // than deleted so review can see the flip.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings/1/subscriptions",
                &json!({"notifUri": "http://smf.example.com/notify"}),
            )
            .await
            .expect("POST to the non-spec sub-resource");
        assert_ne!(
            resp.status, 501,
            "the bsfd-13 stub on a path the spec does not define must be gone"
        );
        assert_ne!(
            resp.status, 201,
            "a path TS 29.521 does not define must not create a subscription"
        );

        server.stop().await.expect("server stops");
    }

    // ── #98: Nbsf_Management Subscribe / Unsubscribe / Notify ─────────────────

    fn bsf_sub_doc(notif_uri: &str, supi: &str, events: &[&str]) -> serde_json::Value {
        json!({
            "notifUri": notif_uri,
            "notifCorreId": "corr-98",
            "supi": supi,
            "events": events,
        })
    }

    /// R32 on #1959: pcf-ue-bindings and pcf-mbs-bindings are updated and
    /// deleted only by the PCF that registered them, like PDU bindings. Every
    /// stranger gets 403 on PATCH and DELETE with the binding unchanged and
    /// still there; the owner then succeeds.
    ///
    /// REVERT-VERIFIED: with the UE DELETE check removed (`Ok(())` in its
    /// `ue_binding_remove_checked` closure) the stranger's UE DELETE is 204;
    /// with the MBS PATCH check removed the stranger's MBS PATCH is 200; with
    /// `owner` dropped from the UE create the strangers pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ue_and_mbs_bindings_are_managed_only_by_their_pcf_1937() {
        bsf_context_init(1024);
        const OWNER: &str = "aaaaaaaa-1937-4000-8000-0000000000c1";
        const OTHER: &str = "0e0e0e0e-1937-4000-8000-0000000000cf";
        let as_caller = |mut r: SbiRequest, cert: Option<&str>, token: Option<&str>| {
            r.peer_cert_nf_instance_id = cert.map(str::to_string);
            if cert.is_some() {
                // #2065: a consumer's certificate names its NF type (RFC 9310); an
                // untyped one is no identity under the production profile.
                r.peer_cert_nf_types = vec!["PCF".into()];
            }
            r.oauth2_subject = token.map(str::to_string);
            r
        };
        for (collection, body, fqdn_member) in [
            (
                "/nbsf-management/v1/pcf-ue-bindings",
                serde_json::json!({
                    "supi": "imsi-001019900193701",
                    "pcfForUeFqdn": "pcf-ue-1937.example.org",
                }),
                "pcfForUeFqdn",
            ),
            (
                "/nbsf-management/v1/pcf-mbs-bindings",
                serde_json::json!({
                    "mbsSessionId": {"tmgi": {"mbsServiceId": "193700",
                                               "plmnId": {"mcc": "001", "mnc": "01"}}},
                    "pcfFqdn": "pcf-mbs-1937.example.org",
                }),
                "pcfFqdn",
            ),
        ] {
            let create = as_caller(
                SbiRequest::post(collection).with_json_body(&body).unwrap(),
                None,
                Some(OWNER),
            );
            let resp = bsf_sbi_request_handler(create).await;
            assert_eq!(resp.status, 201, "{collection}: {:?}", resp.http.content);
            let location = resp
                .http
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone())
                .expect("Location");
            let path = location
                .find("/nbsf-management/")
                .map(|i| location[i..].to_string())
                .unwrap();
            let original = body[fqdn_member].clone();
            let read = || {
                let path = path.clone();
                async move {
                    let r = bsf_sbi_request_handler(SbiRequest::get(path)).await;
                    (r.status == 200).then(|| {
                        serde_json::from_str::<serde_json::Value>(
                            r.http.content.as_deref().unwrap_or("{}"),
                        )
                        .unwrap()
                    })
                }
            };
            let patch = |cert: Option<&str>, token: Option<&str>| {
                as_caller(
                    SbiRequest::patch(path.clone()).with_body(
                        serde_json::json!({ fqdn_member: "hijacked.example.org" }).to_string(),
                        "application/merge-patch+json",
                    ),
                    cert,
                    token,
                )
            };
            let delete = |cert: Option<&str>, token: Option<&str>| {
                as_caller(SbiRequest::delete(path.clone()), cert, token)
            };
            for (cert, token, what) in [
                (Some(OTHER), None, "another PCF's certificate"),
                (None, Some(OTHER), "another PCF's token"),
                (
                    Some(OWNER),
                    Some(OTHER),
                    "a certificate and token that disagree",
                ),
                (None, None, "an anonymous caller"),
            ] {
                let r = bsf_sbi_request_handler(patch(cert, token)).await;
                assert_eq!(
                    r.status, 403,
                    "{path} PATCH by {what}: {:?}",
                    r.http.content
                );
                let r = bsf_sbi_request_handler(delete(cert, token)).await;
                assert_eq!(
                    r.status, 403,
                    "{path} DELETE by {what}: {:?}",
                    r.http.content
                );
                let now = read()
                    .await
                    .unwrap_or_else(|| panic!("{path}: gone after {what}"));
                assert_eq!(now[fqdn_member], original, "{path}: unchanged by {what}");
            }
            let r = bsf_sbi_request_handler(patch(Some(OWNER), None)).await;
            assert_eq!(
                r.status, 200,
                "{path}: the owner updates: {:?}",
                r.http.content
            );
            let r = bsf_sbi_request_handler(delete(None, Some(OWNER))).await;
            assert_eq!(
                r.status, 204,
                "{path}: the owner deletes: {:?}",
                r.http.content
            );
            assert!(read().await.is_none());
        }
    }

    /// R32 on #1959: the owner check and the removal are one step. A pool id
    /// freed and handed to another PCF's binding is checked as THAT binding,
    /// so a deregister aimed at the old one is refused instead of removing
    /// the new one; and a write-back of the old binding does not overwrite it.
    ///
    /// REVERT-VERIFIED: with `sess_remove_checked` skipping its `check`, the
    /// new PCF's binding is removed and the first assertion fails; with the
    /// owner comparison dropped from `sess_update`, the stale write-back
    /// succeeds.
    #[test]
    fn a_reused_pool_id_is_checked_as_the_binding_it_now_holds_1937() {
        bsf_context_init(1024);
        const A: &str = "aaaaaaaa-1937-4000-8000-0000000000a1";
        const B: &str = "bbbbbbbb-1937-4000-8000-0000000000b2";
        let ctx = bsf_self();
        let guard = ctx.read().unwrap();
        // PCF A's binding was checked by a deregister (and read by an update)...
        let mut held_by_a = guard
            .sess_add_binding(Some("10.45.193.7"), None, None)
            .expect("sess");
        held_by_a.owner = Some(A.into());
        // ...but the id is now PCF B's: A's binding went, the pool id was reused.
        let mut b = held_by_a.clone();
        b.owner = Some(B.into());
        assert!(
            guard.sess_update(&b),
            "a fresh register binds an ownerless record"
        );

        let only_a = |sess: &BsfSess| {
            if sess.owner.as_deref() == Some(A) {
                Ok(())
            } else {
                Err("not A's")
            }
        };
        assert!(
            matches!(guard.sess_remove_checked(b.id, only_a), Err("not A's")),
            "checked as B's binding, so A's deregister is refused"
        );
        assert!(
            guard.sess_find_by_binding_id(&b.binding_id).is_some(),
            "B's binding survives"
        );
        assert!(
            !guard.sess_update(&held_by_a),
            "A's stale write-back does not overwrite B's binding"
        );
        assert_eq!(
            guard
                .sess_find_by_binding_id(&b.binding_id)
                .and_then(|s| s.owner)
                .as_deref(),
            Some(B)
        );
        let _ = guard.sess_remove(b.id);
    }

    /// #3011: the limit comes from the flag, then the YAML, then the default, and 0 is
    /// refused. The answer of a full table is a 500 and not the 400 of a bad request.
    #[test]
    fn the_binding_limits_come_from_the_flag_then_the_file_3011() {
        let yaml: BsfYaml = serde_yaml::from_str(
            "bsf:\n  limits:\n    pdu_session_bindings: 500\n    mbs_bindings: 7\n",
        )
        .expect("parses");
        let file = yaml.bsf.and_then(|b| b.limits).expect("limits");
        let default = context::DEFAULT_MAX_BINDINGS;
        let of = |flag, yaml: &LimitsYaml| {
            let l = binding_limits(flag, yaml).expect("valid");
            (l.pdu_session, l.ue, l.mbs)
        };
        assert_eq!(
            of(None, &LimitsYaml::default()),
            (default, default, default)
        );
        assert_eq!(of(None, &file), (500, default, 7));
        assert_eq!(of(Some(9), &file), (9, default, 7));
        assert!(binding_limits(Some(0), &file).is_err());

        let full = table_full("UE");
        assert_eq!(full.status, 500);
        let body = full.http.content.unwrap_or_default();
        assert!(body.contains("INSUFFICIENT_RESOURCES"), "{body}");
    }

    /// #3010: DELETE and PATCH with a binding id this BSF did not give answer 404
    /// and leave every binding as it is: the numbers earlier versions gave, and an
    /// id from before a restart.
    #[tokio::test]
    async fn an_id_from_before_a_restart_reaches_no_binding_3010() {
        let (server, client) = start_bsf().await;
        let created = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({"supi": "imsi-001010000003010", "dnn": "internet",
                        "snssai": {"sst": 1}, "ipv4Addr": "10.30.10.10",
                        "pcfFqdn": "pcf.example.com"}),
            )
            .await
            .expect("POST");
        assert_eq!(created.status, 201);
        let held = bsf_self()
            .read()
            .unwrap()
            .sess_find_by_ipv4addr("10.30.10.10")
            .expect("stored");
        let location = created.http.get_header("location").expect("Location");
        assert!(location.ends_with(&format!("/pcfBindings/{}", held.binding_id)));

        let old_uuid = nextgcore_sbi::owner_binding::unguessable_id();
        for stale in [held.id.to_string(), old_uuid] {
            let path = format!("/nbsf-management/v1/pcfBindings/{stale}");
            let mut patch = SbiRequest::patch(&path);
            patch
                .http
                .set_content(json!({"pcfFqdn": "other.example.com"}).to_string());
            let patched = client.send_request(patch).await.expect("PATCH");
            assert_eq!(patched.status, 404, "PATCH {stale}");
            let deleted = client.delete(&path).await.expect("DELETE");
            assert_eq!(deleted.status, 404, "DELETE {stale}");
        }
        let now = bsf_self()
            .read()
            .unwrap()
            .sess_find_by_binding_id(&held.binding_id)
            .expect("still there");
        assert_eq!(now.pcf_fqdn.as_deref(), Some("pcf.example.com"));

        let path = format!("/nbsf-management/v1/pcfBindings/{}", held.binding_id);
        assert_eq!(client.delete(&path).await.expect("DELETE").status, 204);
        let _ = server.stop().await;
    }

    /// #1937: a PCF binding is updated (TS 29.521 §5.2.2.4) or deregistered
    /// (§5.2.2.3) only by the PCF that registered it. Another PCF's
    /// certificate or token, a certificate/token pair that disagree and an
    /// anonymous caller get 403 with the binding unchanged and still
    /// discoverable; the owner's PATCH and DELETE succeed. A mismatched
    /// register stores nothing.
    ///
    /// REVERT-VERIFIED: with the DELETE check removed the foreign DELETE is
    /// 204; with the PATCH check removed the foreign PATCH is 200; with
    /// `sess.owner = owner` dropped the foreign callers pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pcf_binding_is_managed_only_by_the_pcf_that_registered_it_1937() {
        bsf_context_init(1024);
        const OWNER: &str = "aaaaaaaa-1937-4000-8000-0000000000b1";
        const OTHER: &str = "0e0e0e0e-1937-4000-8000-0000000000ff";
        let binding = |ip: &str| {
            serde_json::json!({
                "supi": "imsi-001010000001937",
                "dnn": "internet",
                "snssai": {"sst": 1},
                "ipv4Addr": ip,
                "pcfFqdn": "pcf-1937.example.org",
            })
        };
        let as_caller = |mut r: SbiRequest, cert: Option<&str>, token: Option<&str>| {
            r.peer_cert_nf_instance_id = cert.map(str::to_string);
            if cert.is_some() {
                // #2065: a consumer's certificate names its NF type (RFC 9310); an
                // untyped one is no identity under the production profile.
                r.peer_cert_nf_types = vec!["PCF".into()];
            }
            r.oauth2_subject = token.map(str::to_string);
            r
        };

        // A mismatched register stores nothing.
        let mismatched = as_caller(
            SbiRequest::post("/nbsf-management/v1/pcfBindings")
                .with_json_body(&binding("10.45.19.2"))
                .unwrap(),
            Some(OWNER),
            Some(OTHER),
        );
        let resp = bsf_sbi_request_handler(mismatched).await;
        assert_eq!(resp.status, 403, "{:?}", resp.http.content);
        assert!(
            bsf_self()
                .read()
                .unwrap()
                .sess_find_by_ipv4addr("10.45.19.2")
                .is_none(),
            "a refused register stores nothing"
        );

        let create = as_caller(
            SbiRequest::post("/nbsf-management/v1/pcfBindings")
                .with_json_body(&binding("10.45.19.1"))
                .unwrap(),
            None,
            Some(OWNER),
        );
        let resp = bsf_sbi_request_handler(create).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let location = resp
            .http
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.clone())
            .expect("Location");
        let id = location.rsplit('/').next().unwrap().to_string();
        let stored = || {
            bsf_self()
                .read()
                .ok()
                .and_then(|c| c.sess_find_by_binding_id(&id))
        };
        assert_eq!(stored().and_then(|s| s.owner).as_deref(), Some(OWNER));

        let patch = |cert: Option<&str>, token: Option<&str>| {
            as_caller(
                SbiRequest::patch(format!("/nbsf-management/v1/pcfBindings/{id}")).with_body(
                    serde_json::json!({"pcfFqdn": "hijacked.example.org"}).to_string(),
                    "application/merge-patch+json",
                ),
                cert,
                token,
            )
        };
        let delete = |cert: Option<&str>, token: Option<&str>| {
            as_caller(
                SbiRequest::delete(format!("/nbsf-management/v1/pcfBindings/{id}")),
                cert,
                token,
            )
        };
        for (cert, token, what) in [
            (Some(OTHER), None, "another PCF's certificate"),
            (None, Some(OTHER), "another PCF's token"),
            (
                Some(OWNER),
                Some(OTHER),
                "a certificate and token that disagree",
            ),
            (None, None, "an anonymous caller"),
        ] {
            let r = bsf_sbi_request_handler(patch(cert, token)).await;
            assert_eq!(r.status, 403, "{what} PATCH: {:?}", r.http.content);
            assert_eq!(
                stored().and_then(|s| s.pcf_fqdn).as_deref(),
                Some("pcf-1937.example.org"),
                "{what}: unchanged"
            );
            let r = bsf_sbi_request_handler(delete(cert, token)).await;
            assert_eq!(r.status, 403, "{what} DELETE: {:?}", r.http.content);
            assert!(stored().is_some(), "{what}: still registered");
        }

        let r = bsf_sbi_request_handler(patch(Some(OWNER), None)).await;
        assert_eq!(r.status, 200, "the owner updates: {:?}", r.http.content);
        let r = bsf_sbi_request_handler(delete(None, Some(&OWNER.to_uppercase()))).await;
        assert_eq!(r.status, 204, "the owner deregisters: {:?}", r.http.content);
        assert!(stored().is_none());
    }

    /// #1865: an Nbsf_Management subscription is replaced and removed only by the
    /// consumer that created it. A foreign certificate, a foreign token, an
    /// anonymous caller and a certificate/token mismatch each get 403 and leave
    /// it untouched; the owner then succeeds.
    ///
    /// REVERT-VERIFIED: with the PUT check dropped the PUT assertion fails;
    /// with the DELETE check dropped the DELETE assertion fails; with the owner
    /// not recorded at create (`owner: None`) the foreign callers pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bsf_subscription_is_managed_only_by_its_creator_1865() {
        bsf_context_init(1024);
        const OWNER: &str = "aaaaaaaa-1865-4000-8000-0000000000b1";
        const OTHER: &str = "0e0e0e0e-1865-4000-8000-0000000000ff";
        let supi = "imsi-001010000001865";
        let doc = |uri: &str| bsf_sub_doc(uri, supi, &["PCF_UE_BINDING_REGISTRATION"]);
        let request = |method: &str, path: &str, body: Option<serde_json::Value>| {
            let mut r = match method {
                "POST" => SbiRequest::post(path),
                "PUT" => SbiRequest::put(path),
                _ => SbiRequest::delete(path),
            };
            if let Some(b) = body {
                r = r.with_json_body(&b).expect("encode");
            }
            r
        };
        let mut create = request(
            "POST",
            "/nbsf-management/v1/subscriptions",
            Some(doc("http://127.0.0.1:9/bsf-1865")),
        );
        create.oauth2_subject = Some(OWNER.into());
        let resp = bsf_sbi_request_handler(create).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let location = resp
            .http
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.clone())
            .expect("Location");
        let id = location.rsplit('/').next().unwrap().to_string();
        let stored = || bsf_self().read().ok().and_then(|c| c.subscription_get(&id));
        assert_eq!(
            stored().and_then(|s| s.owner).as_deref(),
            Some(OWNER),
            "bound to the verified consumer at create"
        );

        let as_caller = |method: &str, cert: Option<&str>, token: Option<&str>| {
            let body = (method == "PUT").then(|| doc("http://127.0.0.1:9/hijacked"));
            let mut r = request(method, &location, body);
            r.peer_cert_nf_instance_id = cert.map(str::to_string);
            if cert.is_some() {
                // #2065: a consumer's certificate names its NF type (RFC 9310); an
                // untyped one is no identity under the production profile.
                r.peer_cert_nf_types = vec!["PCF".into()];
            }
            r.oauth2_subject = token.map(str::to_string);
            r
        };
        for (cert, token) in [
            (Some(OTHER), None),
            (None, Some(OTHER)),
            (None, None),
            (Some(OWNER), Some(OTHER)),
        ] {
            for method in ["PUT", "DELETE"] {
                let resp = bsf_sbi_request_handler(as_caller(method, cert, token)).await;
                assert_eq!(
                    resp.status, 403,
                    "{method} by cert={cert:?} token={token:?} must be refused"
                );
            }
            assert_eq!(
                stored().expect("still stored").notif_uri,
                "http://127.0.0.1:9/bsf-1865",
                "unchanged after the refusals"
            );
        }

        assert_eq!(
            bsf_sbi_request_handler(as_caller("PUT", Some(OWNER), None))
                .await
                .status,
            200
        );
        assert_eq!(
            stored().and_then(|s| s.owner).as_deref(),
            Some(OWNER),
            "a replacement keeps its creator"
        );
        assert_eq!(
            bsf_sbi_request_handler(as_caller("DELETE", Some(OWNER), None))
                .await
                .status,
            204
        );
        assert!(stored().is_none());

        // A certificate/token mismatch at create is refused and stores nothing.
        let mut mixed = request(
            "POST",
            "/nbsf-management/v1/subscriptions",
            Some(doc("http://127.0.0.1:9/mixed")),
        );
        mixed.peer_cert_nf_instance_id = Some(OWNER.into());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        mixed.peer_cert_nf_types = vec!["PCF".into()];
        mixed.oauth2_subject = Some(OTHER.into());
        assert_eq!(bsf_sbi_request_handler(mixed).await.status, 403);
        assert!(
            bsf_self()
                .read()
                .unwrap()
                .subscriptions_wanting("PCF_UE_BINDING_REGISTRATION", Some(supi))
                .is_empty(),
            "nothing stored"
        );
    }

    /// The binding id in the Location of a 201.
    fn created_id(resp: &SbiResponse) -> String {
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let location = resp.http.get_header("Location").expect("Location");
        location.rsplit('/').next().unwrap().to_string()
    }

    fn held(id: &str) -> Option<BsfSess> {
        bsf_self().read().unwrap().sess_find_by_binding_id(id)
    }

    fn binding_body(ipv4: &str, more: serde_json::Value) -> serde_json::Value {
        let mut body = json!({
            "dnn": "internet", "snssai": {"sst": 1}, "ipv4Addr": ipv4,
            "pcfFqdn": "pcf.example.com"
        });
        for (k, v) in more.as_object().expect("object") {
            body[k] = v.clone();
        }
        body
    }

    /// #3161 (TS 29.500 Table 5.2.7.2-1): a UE address that is not one is 400, for each
    /// kind of address alike; an unknown one is 204, in every accepted form.
    #[tokio::test]
    async fn a_malformed_ue_address_is_refused_3161() {
        bsf_context_init(1024);
        let ask = |name: &'static str, value: &'static str| async move {
            let mut req = SbiRequest::get("/nbsf-management/v1/pcfBindings");
            req.http.set_param(name, value);
            bsf_sbi_request_handler(req).await
        };
        for (name, value) in [
            ("ipv4Addr", "10.0.0"),
            ("ipv6Prefix", "2001:db8::x/128"),
            ("macAddr48", "02-00-00"),
        ] {
            let resp = ask(name, value).await;
            assert_eq!(resp.status, 400, "{name}={value}");
            let body = resp.http.content.unwrap_or_default();
            assert!(body.contains("MANDATORY_QUERY_PARAM_INCORRECT"), "{body}");
            assert!(body.contains(name) && !body.contains(value), "{body}");
        }
        for (name, value) in [
            ("ipv4Addr", "192.0.2.161"),
            ("ipv6Prefix", "2001:db8:3161::1/128"),
            ("ipv6Prefix", "2001:db8:3161::1%2F128"),
            ("ipv6Prefix", "2001:db8:3161::1"),
            ("macAddr48", "02-00-00-31-61-01"),
            ("macAddr48", "02:00:00:31:61:01"),
        ] {
            assert_eq!(ask(name, value).await.status, 204, "{name}={value}");
        }
    }

    /// #3011: a PATCH that is refused for one member changes no lookup either.
    #[tokio::test]
    async fn a_refused_patch_changes_no_lookup_3011() {
        let (server, client) = start_bsf().await;
        let path = "/nbsf-management/v1/pcfBindings";
        let made = client
            .post_json(path, &binding_body("10.30.11.41", json!({})))
            .await
            .expect("POST");
        let id = created_id(&made);
        let mut req = SbiRequest::patch(format!("{path}/{id}"));
        req.http
            .set_content(json!({"ipv4Addr": "10.30.11.42", "macAddr48": "x"}).to_string());
        assert_eq!(client.send_request(req).await.expect("PATCH").status, 400);
        let at = |ip: &str| {
            let ctx = bsf_self();
            let ctx = ctx.read().unwrap();
            ctx.sess_find_by_ipv4addr(ip).map(|s| s.binding_id)
        };
        assert_eq!(at("10.30.11.41"), Some(id.clone()));
        assert_eq!(at("10.30.11.42"), None);
        client
            .delete(&format!("{path}/{id}"))
            .await
            .expect("DELETE");
        server.stop().await.ok();
    }

    /// #3009: a binding registered without an `expiry` has none, and a PATCH with
    /// `expiry: null` takes away the one it had. Neither goes by age: at any later
    /// time it is not expired.
    #[tokio::test]
    async fn a_binding_without_an_expiry_does_not_go_by_age_3009() {
        let (server, client) = start_bsf().await;
        let path = "/nbsf-management/v1/pcfBindings";
        let plain = client
            .post_json(path, &binding_body("10.45.208.4", json!({})))
            .await
            .expect("POST");
        let dated = client
            .post_json(
                path,
                &binding_body("10.45.210.6", json!({"expiry": "2099-01-01T00:00:00Z"})),
            )
            .await
            .expect("POST");
        let (plain, dated) = (created_id(&plain), created_id(&dated));
        assert!(held(&dated).is_some_and(|s| s.expiry_epoch.is_some()));

        let mut req = SbiRequest::patch(format!("{path}/{dated}"));
        req.http.set_content(json!({ "expiry": null }).to_string());
        let patched = client.send_request(req).await.expect("PATCH");
        assert_eq!(patched.status, 200, "{:?}", patched.http.content);

        for id in [plain, dated] {
            let sess = held(&id).expect("stored");
            assert_eq!(sess.expiry_epoch, None, "{id}");
            assert!(!sess.is_expired(i64::MAX), "{id}");
            assert_eq!(sess.stale_check_at, None, "no callback, no question");
            client
                .delete(&format!("{path}/{id}"))
                .await
                .expect("DELETE");
        }
        server.stop().await.ok();
    }

    /// #3009, TS 29.521 §4.2.8.2: the PCF is asked at `cleanUpCallbackUri` about the
    /// bindings that are due. Those it calls invalid go, the others are kept and
    /// asked about later. An error answer removes nothing. The callback is taken only
    /// from a PCF that supports StaleRegistration, and is not in any answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pcf_is_asked_before_a_binding_is_removed_3009() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (server, client) = start_bsf().await;
        let path = "/nbsf-management/v1/pcfBindings";

        // The PCF: it answers 500 first, then that the id in `ended` is invalid.
        let ended = Arc::new(std::sync::Mutex::new(String::new()));
        let asked: Arc<std::sync::Mutex<Vec<Vec<String>>>> = Arc::default();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let pcf = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), listener);
        let (pcf_ended, pcf_asked) = (Arc::clone(&ended), Arc::clone(&asked));
        pcf.start(move |req: SbiRequest| {
            let (ended, asked) = (Arc::clone(&pcf_ended), Arc::clone(&pcf_asked));
            async move {
                let body: serde_json::Value =
                    serde_json::from_str(req.http.content.as_deref().unwrap_or("{}")).unwrap();
                let mut ids: Vec<String> = serde_json::from_value(body["bindingIds"].clone())
                    .expect("bindingIds is an array of strings");
                ids.sort();
                let mut asked = asked.lock().unwrap();
                asked.push(ids);
                if asked.len() == 1 {
                    return SbiResponse::with_status(500);
                }
                let ended = ended.lock().unwrap().clone();
                SbiResponse::with_status(200)
                    .with_json_body(&json!({ "invalidBindingIds": [ended] }))
                    .unwrap()
            }
        })
        .await
        .expect("PCF starts");
        let callback = format!("http://127.0.0.1:{}/stale/secret-token", addr.port());

        let with_callback = json!({"suppFeat": "100", "cleanUpCallbackUri": callback});
        let mut ids = Vec::new();
        for ip in ["10.30.9.1", "10.30.9.2"] {
            let resp = client
                .post_json(path, &binding_body(ip, with_callback.clone()))
                .await
                .expect("POST");
            let body = resp.http.content.clone().unwrap_or_default();
            assert!(body.contains(r#""suppFeat":"100""#), "{body}");
            assert!(!body.contains("secret-token"), "{body}");
            ids.push(created_id(&resp));
        }
        let old_pcf = client
            .post_json(
                path,
                &binding_body("10.30.9.3", json!({ "cleanUpCallbackUri": callback })),
            )
            .await
            .expect("POST");
        let old_pcf = created_id(&old_pcf);
        assert!(held(&old_pcf).is_some_and(|s| s.clean_up_callback.is_none()));
        let refused = client
            .post_json(
                path,
                &binding_body("10.30.9.4", json!({"cleanUpCallbackUri": "not a uri"})),
            )
            .await
            .expect("POST");
        assert_eq!(refused.status, 400);

        let (live, gone) = (ids[0].clone(), ids[1].clone());
        *ended.lock().unwrap() = gone.clone();
        ids.sort();
        let ask = |round: usize| {
            for id in [&live, &gone] {
                let mut sess = held(id).expect("still stored");
                assert!(
                    sess.stale_check_at
                        .is_some_and(|t| t > context::now_epoch()),
                    "a question is planned for later"
                );
                sess.stale_check_at = Some(0);
                assert!(bsf_self().read().unwrap().sess_update(&sess));
            }
            stale::ask_about_due(context::now_epoch());
            let asked = Arc::clone(&asked);
            async move {
                for _ in 0..300 {
                    if asked.lock().unwrap().len() >= round {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                panic!("the PCF was not asked in round {round}");
            }
        };

        ask(1).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(held(&live).is_some() && held(&gone).is_some(), "500: kept");

        ask(2).await;
        for _ in 0..300 {
            if held(&gone).is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(held(&gone).is_none(), "the PCF called it invalid");
        assert!(held(&live).is_some_and(|s| s.stale_check_at.is_some_and(|t| t > 0)));
        assert!(held(&old_pcf).is_some());
        assert_eq!(*asked.lock().unwrap(), vec![ids.clone(), ids]);

        // The PCF takes the callback back: no more questions.
        let mut req = SbiRequest::patch(format!("{path}/{live}"));
        req.http
            .set_content(json!({ "cleanUpCallbackUri": null }).to_string());
        assert_eq!(client.send_request(req).await.expect("PATCH").status, 200);
        assert!(held(&live).is_some_and(|s| s.stale_check_at.is_none()));

        for id in [live, old_pcf] {
            client
                .delete(&format!("{path}/{id}"))
                .await
                .expect("DELETE");
        }
        pcf.stop().await.ok();
        server.stop().await.ok();
    }

    /// #2106 (R31 on #2105), TS 29.521 Table 5.6.2.4-1: a subscription whose
    /// suggested `expiry` has already passed is refused 400 and not stored. The
    /// confirmed expiry may not be later than the suggested one, so it is not
    /// clamped forward.
    ///
    /// REVERT-VERIFIED: without the refusal, the subscription is 201.
    #[tokio::test]
    async fn a_suggested_subscription_expiry_in_the_past_is_refused_2106() {
        let (server, client) = start_bsf().await;
        let mut doc = bsf_sub_doc(
            "http://127.0.0.1:9/bsf-notify-2106",
            "imsi-001010000021062",
            &["PCF_PDU_SESSION_BINDING_REGISTRATION"],
        );
        doc["expiry"] = json!("2000-01-01T00:00:00Z");
        let resp = client
            .post_json("/nbsf-management/v1/subscriptions", &doc)
            .await
            .expect("POST");
        server.stop().await.ok();
        assert_eq!(resp.status, 400, "{:?}", resp.http.content);
        assert!(resp.http.get_header("Location").is_none());
    }

    /// #2084, TS 29.521 Table 5.6.2.4-1: a suggested subscription `expiry` is
    /// confirmed no later than SUBSCRIPTION_VALIDITY from now, and the confirmed one
    /// is in the response and kept; a sooner one is confirmed as suggested.
    ///
    /// REVERT-VERIFIED: with the clamp removed, this fails: 2099 is confirmed.
    #[tokio::test]
    async fn a_suggested_subscription_expiry_is_confirmed_within_the_validity_2084() {
        let (server, client) = start_bsf().await;
        let far = {
            let mut d = bsf_sub_doc(
                "http://127.0.0.1:9/bsf-notify-2084",
                "imsi-001010000020842",
                &["PCF_PDU_SESSION_BINDING_REGISTRATION"],
            );
            d["expiry"] = json!("2099-01-01T00:00:00Z");
            d
        };
        let resp = client
            .post_json("/nbsf-management/v1/subscriptions", &far)
            .await
            .expect("POST");
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let sub_id = resp
            .http
            .get_header("Location")
            .expect("Location")
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        let kept = bsf_self()
            .read()
            .ok()
            .and_then(|c| c.subscription_get(&sub_id))
            .and_then(|s| s.expiry);
        let soon = nextgcore_sbi::datetime::epoch_to_rfc3339_signed(
            nextgcore_sbi::datetime::now_epoch_secs() as i64 + 60,
        );
        let mut near = far.clone();
        near["expiry"] = json!(soon);
        let near_resp = client
            .put_json(
                &format!("/nbsf-management/v1/subscriptions/{sub_id}"),
                &near,
            )
            .await
            .expect("PUT");
        let near_body: serde_json::Value =
            serde_json::from_str(near_resp.http.content.as_deref().unwrap()).unwrap();
        let _ = client
            .delete(&format!("/nbsf-management/v1/subscriptions/{sub_id}"))
            .await;
        server.stop().await.ok();

        let confirmed = body["expiry"]
            .as_str()
            .expect("confirmed expiry in the response");
        let confirmed_at =
            nextgcore_sbi::datetime::rfc3339_to_epoch_signed(confirmed).expect("RFC 3339");
        let cap = nextgcore_sbi::datetime::now_epoch_secs() as i64
            + timer::defaults::SUBSCRIPTION_VALIDITY.as_secs() as i64;
        assert!(confirmed_at <= cap, "confirmed {confirmed}, not 2099");
        assert_eq!(
            kept.as_deref(),
            Some(confirmed),
            "and the confirmed one is kept"
        );
        assert_eq!(near_body["expiry"], json!(soon), "a sooner one stands");
    }

    /// #2084: a subscription whose consumer stopped answering is removed after
    /// MAX_NOTIFY_FAILURES failed notifications in a row, through the live fan-out.
    ///
    /// REVERT-VERIFIED: with the fan-out not recording outcomes, this fails: the
    /// subscription stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dead_consumers_subscription_is_removed_by_the_fan_out_2084() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        bsf_context_init(1024);
        let supi = "imsi-001010000020843";
        let sub_id = "sub-2084-dead";
        // A port nothing listens on: every notification fails to connect.
        let ctx = bsf_self();
        assert!(ctx
            .read()
            .map(|c| c.subscription_add(context::BsfSubscription {
                sub_id: sub_id.to_string(),
                notif_uri: "http://127.0.0.1:1/bsf-notify".to_string(),
                notif_corre_id: "corr-2084".to_string(),
                supi: supi.to_string(),
                events: vec!["PCF_PDU_SESSION_BINDING_REGISTRATION".to_string()],
                expiry: None,
                raw: json!({}),
                owner: None,
            }))
            .unwrap_or(false));
        let held = || {
            bsf_self()
                .read()
                .map(|c| c.subscription_get(sub_id).is_some())
                .unwrap_or(false)
        };
        for _ in 0..context::MAX_NOTIFY_FAILURES {
            spawn_bsf_notifications(
                "PCF_PDU_SESSION_BINDING_REGISTRATION",
                Some(supi),
                "2084",
                json!({}),
            );
            // One at a time, so each failure is counted before the next is sent.
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while held() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let still = held();
        if let Ok(c) = bsf_self().read() {
            c.subscription_remove(sub_id);
        }
        assert!(
            !still,
            "removed after {} failures",
            context::MAX_NOTIFY_FAILURES
        );
    }

    /// #98 criteria 1–3 + 5: the subscription resource is routed and its CRUD
    /// answers the spec's status codes, replacing the 405 fallthrough.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bsf_subscription_crud_lifecycle() {
        let (server, client) = start_bsf().await;

        // POST -> 201 + Location
        let resp = client
            .post_json(
                "/nbsf-management/v1/subscriptions",
                &bsf_sub_doc(
                    "http://127.0.0.1:9/bsf-notify",
                    "imsi-001010000000098",
                    &["PCF_PDU_SESSION_BINDING_REGISTRATION"],
                ),
            )
            .await
            .expect("POST subscription");
        assert_eq!(
            resp.status, 201,
            "the spec /subscriptions resource must be routed, not 405"
        );
        let location = resp
            .http
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.clone())
            .expect("201 must carry a Location header (TS 29.521 §4.2.6.2)");
        assert!(
            location.starts_with("/nbsf-management/v1/subscriptions/"),
            "Location must name the individual resource, got {location}"
        );
        let sub_id = location.rsplit('/').next().expect("subId").to_string();

        // PUT replaces -> 2xx
        let resp = client
            .put_json(
                &format!("/nbsf-management/v1/subscriptions/{sub_id}"),
                &bsf_sub_doc(
                    "http://127.0.0.1:9/bsf-notify-moved",
                    "imsi-001010000000098",
                    &["PCF_UE_BINDING_REGISTRATION"],
                ),
            )
            .await
            .expect("PUT subscription");
        assert_eq!(resp.status, 200, "PUT must replace, not 405");

        // The replacement took effect and kept the same subId.
        let stored = bsf_self()
            .read()
            .ok()
            .and_then(|c| c.subscription_get(&sub_id))
            .expect("still stored under the same subId");
        assert_eq!(stored.notif_uri, "http://127.0.0.1:9/bsf-notify-moved");
        assert_eq!(stored.events, vec!["PCF_UE_BINDING_REGISTRATION"]);

        // PUT on an unknown subId -> 404
        let resp = client
            .put_json(
                "/nbsf-management/v1/subscriptions/no-such-sub",
                &bsf_sub_doc(
                    "http://127.0.0.1:9/x",
                    "imsi-1",
                    &["PCF_UE_BINDING_REGISTRATION"],
                ),
            )
            .await
            .expect("PUT unknown");
        assert_eq!(resp.status, 404);

        // DELETE -> 204, then 404
        let resp = client
            .delete(&format!("/nbsf-management/v1/subscriptions/{sub_id}"))
            .await
            .expect("DELETE subscription");
        assert_eq!(resp.status, 204);
        let resp = client
            .delete(&format!("/nbsf-management/v1/subscriptions/{sub_id}"))
            .await
            .expect("DELETE again");
        assert_eq!(resp.status, 404);

        server.stop().await.expect("server stops");
    }

    /// Mandatory members are enforced, and the spec's four are all required —
    /// `supi` included, which is what makes a subscription UE-scoped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bsf_subscription_create_enforces_the_four_mandatory_members() {
        let (server, client) = start_bsf().await;
        let full = bsf_sub_doc(
            "http://127.0.0.1:9/cb",
            "imsi-1",
            &["PCF_PDU_SESSION_BINDING_REGISTRATION"],
        );

        for member in ["notifUri", "notifCorreId", "supi", "events"] {
            let mut doc = full.clone();
            doc.as_object_mut().expect("obj").remove(member);
            let resp = client
                .post_json("/nbsf-management/v1/subscriptions", &doc)
                .await
                .expect("POST");
            assert_eq!(
                resp.status, 400,
                "{member} is mandatory per TS 29.521 BsfSubscription"
            );
            assert!(
                resp.http.content.as_deref().unwrap_or("").contains(member),
                "the 400 must name the missing member {member}"
            );
        }

        // A relative notifUri could never be POSTed to, so it is refused at
        // ingress rather than failing silently at every notification.
        let mut doc = full.clone();
        doc["notifUri"] = json!("/relative/cb");
        assert_eq!(
            client
                .post_json("/nbsf-management/v1/subscriptions", &doc)
                .await
                .expect("POST")
                .status,
            400
        );

        // A subscription naming only events this BSF cannot emit is refused,
        // because it could never fire...
        let mut doc = full.clone();
        doc["events"] = json!(["SNSSAI_DNN_BINDING_REGISTRATION"]);
        assert_eq!(
            client
                .post_json("/nbsf-management/v1/subscriptions", &doc)
                .await
                .expect("POST")
                .status,
            400
        );
        // ...but an UNRECOGNISED token alongside a reportable one is accepted:
        // BsfEvent is an anyOf over the enum plus a free-form string.
        let mut doc = full.clone();
        doc["events"] = json!(["PCF_PDU_SESSION_BINDING_REGISTRATION", "A_FUTURE_EVENT"]);
        assert_eq!(
            client
                .post_json("/nbsf-management/v1/subscriptions", &doc)
                .await
                .expect("POST")
                .status,
            201
        );

        server.stop().await.expect("server stops");
    }

    /// #98 criterion 4: subscribe → register → **notify** round-trip, and
    /// deregister too, observed at a real stub callback.
    ///
    /// Drives the real binding handlers through the real router and reads what
    /// arrives at the consumer, rather than asserting the notifier was called.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn subscribe_register_deregister_delivers_notifications() {
        // #1666: the notification client follows the SBI profile, and this
        // drives it at a loopback plaintext peer, i.e. a dev deployment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (server, client) = start_bsf().await;

        // A stub consumer that records every BsfNotification. Handed back so the
        // caller keeps the listener alive, and polled until the port accepts.
        let recorded: Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&recorded);
        let (cb_listener, cb_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let cb = SbiServer::on_listener(NextgcoreSbiServerConfig::new(cb_addr), cb_listener);
        cb.start(move |req: SbiRequest| {
            let sink = Arc::clone(&sink);
            async move {
                if let Some(body) = req.http.content.as_deref() {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
                        sink.lock().unwrap_or_else(|e| e.into_inner()).push(v);
                    }
                }
                SbiResponse::with_status(204)
            }
        })
        .await
        .expect("callback server starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(cb_addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let notif_uri = format!("http://127.0.0.1:{}/bsf-notify", cb_addr.port());

        let supi = "imsi-001010000000099";
        let resp = client
            .post_json(
                "/nbsf-management/v1/subscriptions",
                &bsf_sub_doc(
                    &notif_uri,
                    supi,
                    &[
                        "PCF_PDU_SESSION_BINDING_REGISTRATION",
                        "PCF_PDU_SESSION_BINDING_DEREGISTRATION",
                    ],
                ),
            )
            .await
            .expect("POST subscription");
        assert_eq!(resp.status, 201);

        // Register a binding for that SUPI.
        let resp = client
            .post_json(
                "/nbsf-management/v1/pcfBindings",
                &json!({
                    "supi": supi,
                    "ipv4Addr": "10.98.0.1",
                    "dnn": "internet",
                    "snssai": {"sst": 98},
                    "pcfFqdn": "pcf98.example.com",
                    "pcfIpEndPoints": [{"ipv4Address": "10.0.0.98", "port": 7777}],
                    // An expiry IS supplied so the assertion below is anchored:
                    // without one, `sess.expiry` is None and "no expiry in the
                    // response" would hold even with the bespoke insertion
                    // restored. The revert pass caught exactly that.
                    "expiry": "2030-01-01T00:00:00Z"
                }),
            )
            .await
            .expect("POST binding");
        assert_eq!(resp.status, 201);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        // #98: the bespoke non-spec `expiry` is gone from PcfBinding responses —
        // TS 29.521 puts `expiry` on the SUBSCRIPTION resource, not on PcfBinding.
        // The value is still honoured for the TTL timer, just not emitted here.
        assert!(
            created.get("expiry").is_none(),
            "PcfBinding has no `expiry` in TS 29.521; got {created}"
        );
        let binding_id = resp
            .http
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .and_then(|(_, v)| v.rsplit('/').next().map(str::to_string))
            .expect("Location");

        let mut got = Vec::new();
        for _ in 0..150 {
            got = recorded.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if !got.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(got.len(), 1, "registration must notify the subscriber once");
        let n = &got[0];
        // BsfNotification's oneOf: notifCorreId AND eventNotifs together.
        assert_eq!(n["notifCorreId"], "corr-98");
        let evs = n["eventNotifs"].as_array().expect("eventNotifs array");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0]["event"], "PCF_PDU_SESSION_BINDING_REGISTRATION");
        // The binding identity, so a consumer can tell WHICH PCF now serves it.
        assert_eq!(evs[0]["pcfForPduSessInfos"][0]["dnn"], "internet");
        assert_eq!(evs[0]["pcfForPduSessInfos"][0]["snssai"]["sst"], 98);
        assert_eq!(
            evs[0]["pcfForPduSessInfos"][0]["pcfFqdn"],
            "pcf98.example.com"
        );

        // Deregister -> the second notification.
        let resp = client
            .delete(&format!("/nbsf-management/v1/pcfBindings/{binding_id}"))
            .await
            .expect("DELETE binding");
        assert_eq!(resp.status, 204);
        let mut got = Vec::new();
        for _ in 0..150 {
            got = recorded.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if got.len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(got.len(), 2, "deregistration must notify too");
        assert_eq!(
            got[1]["eventNotifs"][0]["event"],
            "PCF_PDU_SESSION_BINDING_DEREGISTRATION"
        );

        cb.stop().await.expect("callback stops");
        server.stop().await.expect("server stops");
    }

    /// Closes the #98 verification ceiling for the UE-BINDING half of the event
    /// surface.
    ///
    /// `subscribe_register_deregister_delivers_notifications` above proves the
    /// PDU-session pair end-to-end against a stub consumer. The UE-binding pair was
    /// wired and its SUPI/event matching covered, but NOTHING observed a
    /// `PCF_UE_BINDING_REGISTRATION` or `_DEREGISTRATION` notification arriving —
    /// the recorded "the helper is tested and the wiring is not" pattern, where the
    /// better the helper's test the more convincing the illusion.
    ///
    /// The load-bearing assertion is not merely that a notification arrives: it is
    /// that it carries `pcfForUeInfo` and NOT `pcfForPduSessInfos`.
    /// `BsfEventNotification` models the two binding kinds with different members,
    /// so using one for the other would tell a consumer the wrong resource changed
    /// — and a test that only counted notifications would pass either way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ue_binding_register_deregister_delivers_notifications() {
        // #1666: the notification client follows the SBI profile, and this
        // drives it at a loopback plaintext peer, i.e. a dev deployment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (server, client) = start_bsf().await;

        let recorded: Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&recorded);
        let (cb_listener, cb_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let cb = SbiServer::on_listener(NextgcoreSbiServerConfig::new(cb_addr), cb_listener);
        cb.start(move |req: SbiRequest| {
            let sink = Arc::clone(&sink);
            async move {
                if let Some(body) = req.http.content.as_deref() {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
                        sink.lock().unwrap_or_else(|e| e.into_inner()).push(v);
                    }
                }
                SbiResponse::with_status(204)
            }
        })
        .await
        .expect("callback server starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(cb_addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let notif_uri = format!("http://127.0.0.1:{}/bsf-notify", cb_addr.port());

        // A SUPI distinct from the PDU-session test's, so the two cannot cross-report
        // through the process-global context even if they run concurrently.
        let supi = "imsi-001010000000097";
        let resp = client
            .post_json(
                "/nbsf-management/v1/subscriptions",
                &bsf_sub_doc(
                    &notif_uri,
                    supi,
                    &[
                        "PCF_UE_BINDING_REGISTRATION",
                        "PCF_UE_BINDING_DEREGISTRATION",
                    ],
                ),
            )
            .await
            .expect("POST subscription");
        assert_eq!(resp.status, 201);

        let resp = client
            .post_json(
                "/nbsf-management/v1/pcf-ue-bindings",
                &json!({
                    "supi": supi,
                    "pcfForUeFqdn": "pcf97.example.com",
                    "pcfId": "pcf-97",
                }),
            )
            .await
            .expect("POST ue-binding");
        assert_eq!(resp.status, 201);
        let binding_id = resp
            .http
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .and_then(|(_, v)| v.rsplit('/').next().map(str::to_string))
            .expect("Location");

        let mut got = Vec::new();
        for _ in 0..150 {
            got = recorded.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if !got.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            got.len(),
            1,
            "a UE-binding registration must notify the subscriber once"
        );
        let n = &got[0];
        // BsfNotification's oneOf: notifCorreId AND eventNotifs together.
        assert_eq!(n["notifCorreId"], "corr-98");
        let evs = n["eventNotifs"].as_array().expect("eventNotifs array");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0]["event"], "PCF_UE_BINDING_REGISTRATION");
        // The UE-binding identity member, and NOT the PDU-session one.
        assert_eq!(evs[0]["pcfForUeInfo"]["pcfFqdn"], "pcf97.example.com");
        assert_eq!(evs[0]["pcfForUeInfo"]["pcfId"], "pcf-97");
        assert!(
            evs[0].get("pcfForPduSessInfos").is_none(),
            "a UE-binding event must not carry the PDU-session member: {:?}",
            evs[0]
        );

        // Deregister -> the second notification, with the same identity member.
        let resp = client
            .delete(&format!("/nbsf-management/v1/pcf-ue-bindings/{binding_id}"))
            .await
            .expect("DELETE ue-binding");
        assert_eq!(resp.status, 204);
        let mut got = Vec::new();
        for _ in 0..150 {
            got = recorded.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if got.len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(got.len(), 2, "UE-binding deregistration must notify too");
        assert_eq!(
            got[1]["eventNotifs"][0]["event"],
            "PCF_UE_BINDING_DEREGISTRATION"
        );
        assert!(
            got[1]["eventNotifs"][0].get("pcfForUeInfo").is_some(),
            "the deregistration also names WHICH PCF binding went away: {:?}",
            got[1]
        );

        cb.stop().await.expect("callback stops");
        server.stop().await.expect("server stops");
    }

    /// A subscription is UE-scoped: a binding for a DIFFERENT SUPI must not be
    /// reported to it, or one UE's binding activity leaks to a consumer watching
    /// another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn notifications_are_scoped_to_the_subscribed_supi_and_event() {
        bsf_context_init(1024);
        let ctx = bsf_self();
        if let Ok(c) = ctx.read() {
            c.subscription_add(context::BsfSubscription {
                sub_id: "sub-98s".to_string(),
                notif_uri: "http://127.0.0.1:9/cb".to_string(),
                notif_corre_id: "corr".to_string(),
                supi: "imsi-watched".to_string(),
                events: vec!["PCF_PDU_SESSION_BINDING_REGISTRATION".to_string()],
                expiry: None,
                raw: json!({}),
                owner: None,
            });
        }
        let wanting = |event: &str, supi: Option<&str>| {
            ctx.read()
                .map(|c| c.subscriptions_wanting(event, supi).len())
                .unwrap_or(0)
        };

        assert_eq!(
            wanting("PCF_PDU_SESSION_BINDING_REGISTRATION", Some("imsi-watched")),
            1
        );
        assert_eq!(
            wanting("PCF_PDU_SESSION_BINDING_REGISTRATION", Some("imsi-other")),
            0,
            "another UE's binding must not reach this subscriber"
        );
        assert_eq!(
            wanting(
                "PCF_PDU_SESSION_BINDING_DEREGISTRATION",
                Some("imsi-watched")
            ),
            0,
            "an event this subscription did not ask for must not match"
        );
        assert_eq!(
            wanting("PCF_PDU_SESSION_BINDING_REGISTRATION", None),
            0,
            "a binding with no SUPI must not match a SUPI-scoped subscription"
        );

        // An expired subscription stops matching.
        if let Ok(c) = ctx.read() {
            let mut s = c.subscription_get("sub-98s").expect("there");
            s.expiry = Some(nextgcore_sbi::datetime::epoch_to_rfc3339(
                nextgcore_sbi::datetime::now_epoch_secs().saturating_sub(10),
            ));
            c.subscription_add(s);
        }
        assert_eq!(
            wanting("PCF_PDU_SESSION_BINDING_REGISTRATION", Some("imsi-watched")),
            0,
            "an expired subscription must not be notified"
        );

        if let Ok(c) = ctx.read() {
            c.subscription_remove("sub-98s");
        }
        drop(ctx);
    }

    /// The notification URI splitter handles the forms a consumer may send.
    #[test]
    fn notify_uri_split_handles_default_ports_and_paths() {
        assert_eq!(
            split_notify_uri("http://host:8080/cb/x"),
            Some(("host".to_string(), 8080, "/cb/x".to_string()))
        );
        // No explicit port: the scheme's default, so a consumer that omits :80
        // is still reachable rather than silently dropped.
        assert_eq!(
            split_notify_uri("http://host/cb"),
            Some(("host".to_string(), 80, "/cb".to_string()))
        );
        assert_eq!(
            split_notify_uri("https://host/cb"),
            Some(("host".to_string(), 443, "/cb".to_string()))
        );
        // No path at all: root.
        assert_eq!(
            split_notify_uri("http://host:9"),
            Some(("host".to_string(), 9, "/".to_string()))
        );
        // Not an absolute http(s) URI.
        assert_eq!(split_notify_uri("/relative"), None);
        assert_eq!(split_notify_uri("ftp://host/x"), None);
    }
}

/// #1313 review: a config that does not parse now fails startup, so every
/// shipped config of this daemon must parse with its typed structs.
#[cfg(test)]
mod shipped_config_tests {
    #[test]
    fn the_shipped_configs_parse() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        for rel in [
            "docker/rust/configs/5gc/bsf.yaml",
            "docker/rust/configs/5gc/bsf-oauth2.yaml",
        ] {
            let text = std::fs::read_to_string(root.join(rel)).unwrap();
            serde_yaml::from_str::<super::BsfYaml>(&text).unwrap_or_else(|e| panic!("{rel}: {e}"));
        }
        let cm: serde_yaml::Value = serde_yaml::from_str(
            &std::fs::read_to_string(root.join("k8s/manifests/configmap.yaml")).unwrap(),
        )
        .unwrap();
        let text = cm["data"]["bsf.yaml"]
            .as_str()
            .expect("the ConfigMap's bsf.yaml");
        serde_yaml::from_str::<super::BsfYaml>(text).expect("k8s bsf.yaml");
        // #1312 (#1317 review): and as the Helm chart renders it (CI installs helm
        // and sets NEXTGCORE_HELM_REQUIRED, so this is never skipped there).
        if let Some(text) = nextgcore_core::helm_render::helm_rendered_config(&root, "bsf.yaml") {
            serde_yaml::from_str::<super::BsfYaml>(&text).expect("Helm bsf.yaml");
        }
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
            let profile = bsf_nf_profile_json("id", host, 7777, false);
            let problems =
                nextgcore_sbi::nf_addressing::profile_addressing_problems(&profile, host);
            assert!(problems.is_empty(), "{host}: {problems:?}\n{profile}");
        }
    }
}

/// #1665: the outbound OAuth2 client follows the SBI security profile.
#[cfg(test)]
mod outbound_oauth2_1665_tests {
    use nextgcore_sbi::security::SbiProfile;
    use nextgcore_sbi::types::NfType;

    const NRF: &str = "http://127.0.0.10:7777";

    /// Under the `production` profile this BSF installs its token client with
    /// the `sbi.oauth2.require` knob off, so its service requests to the AMF, AUSF,
    /// SMF and UDM (which require a bearer under that profile, #63) carry one
    /// (TS 33.501 §13.4.1.1.2). Before #1665 it installed it only under the knob.
    #[test]
    fn the_production_profile_installs_the_outbound_oauth2_client_without_the_knob() {
        let oauth2 = super::outbound_oauth2_client(SbiProfile::Production, false, Some(NRF))
            .expect("production profile, knob off: the outbound OAuth2 client is installed");
        assert_eq!(oauth2.self_consumer().nf_type, NfType::Bsf);
        assert_eq!(oauth2.nrf_uri(), NRF);
        assert!(
            super::outbound_oauth2_client(SbiProfile::Dev, true, Some(NRF)).is_some(),
            "dev profile, knob on: the client is installed"
        );
        assert!(
            super::outbound_oauth2_client(SbiProfile::Dev, false, Some(NRF)).is_none(),
            "dev profile, knob off: no client, the token-free path is unchanged"
        );
    }
}

/// #1795: the listener `main` builds follows the SBI security profile.
#[cfg(test)]
mod sbi_profile_tests_1795 {
    /// REVERT-VERIFIED: with `sbi_listener_config` returning its input, the
    /// production half serves cleartext and the helper fails naming BSF.
    #[test]
    fn the_listener_follows_the_sbi_profile_1795() {
        nextgcore_sbi::test_support::assert_listener_follows_sbi_profile(
            nextgcore_sbi::types::NfType::Bsf,
            super::sbi_listener_config,
        );
    }
}
