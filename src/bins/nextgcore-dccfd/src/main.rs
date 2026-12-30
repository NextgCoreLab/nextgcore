//! NextGCore DCCF (Data Collection Co-ordination Function)
//!
//! The DCCF is a Rel-17 optional NF defined in 3GPP TS 23.288 §6.7.
//! It acts as a broker between data producers (AMF, SMF, PCF, etc.)
//! and analytics consumers (NWDAF, ADRF).  Core responsibilities:
//!
//! - Ndccf_DataManagement_Subscribe: consumer registers interest in
//!   network data events (UE location, NF load, QoS, etc.)
//! - Ndccf_DataManagement_Notify: forward collected data to consumers
//! - Ndccf_ContextManagement: an NWDAF or ADRF registers the data it already has
//! - Routing: fan-out collected data to all matching subscribers

use anyhow::{Context, Result};
use clap::Parser;
use data_mgmt::Collection;
use nextgcore_sbi::callback::CallbackUri;
use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_method_not_allowed, send_not_found, SbiServer, SbiServerConfig};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
mod callback_uri_tests;
mod consent;
mod context;
mod coordination;
#[cfg(test)]
mod coordination_tests;
mod data_mgmt;
mod profiles;
mod state;
mod transfer;

pub use context::*;

/// NextGCore DCCF - Data Collection Co-ordination Function
#[derive(Parser, Debug)]
#[command(name = "nextgcore-dccfd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core Data Collection Co-ordination Function (TS 23.288 §6.7)", long_about = None)]
struct Args {
    /// Configuration file path
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/dccf.yaml")]
    config: String,

    /// Deprecated, no effect: the log goes to stderr
    #[arg(short = 'l', long)]
    log_file: Option<String>,

    /// Log level (trace, debug, info, warn, error). Without it, the config
    /// file's `logger.level`, else `info`; `RUST_LOG` overrides (#691).
    #[arg(short = 'e', long)]
    log_level: Option<String>,

    /// Disable color output
    #[arg(short = 'm', long)]
    no_color: bool,

    /// SBI bind address
    /// Without it, `dccf.sbi.server[0].address` from the config file, else
    /// 127.0.0.1 (#1308, #1312). The port likewise defaults to the file, else 7816.
    #[arg(long)]
    sbi_addr: Option<String>,

    /// The SBI host advertised in the NRF NFProfile and callback URIs. Without it,
    /// `NEXTGCORE_SBI_ADVERTISE`, else `dccf.sbi.server[0].advertise`, else the
    /// bind address; a wildcard is never advertised (#1312).
    #[arg(long)]
    sbi_advertise: Option<String>,

    /// SBI port (TS 29.574 default: 7816)
    #[arg(long)]
    sbi_port: Option<u16>,

    /// Enable TLS for SBI
    #[arg(long)]
    tls: bool,

    /// TLS certificate path
    #[arg(long)]
    tls_cert: Option<String>,

    /// TLS key path
    #[arg(long)]
    tls_key: Option<String>,

    /// NRF URI for NF registration
    #[arg(long, default_value = "http://127.0.0.1:7777")]
    nrf_uri: String,

    /// Maximum concurrent data subscriptions
    #[arg(long, default_value = "4096")]
    max_subscriptions: usize,

    /// Collect data for the consumers: subscribe at the data source and share what
    /// it sends (TS 23.288 §5A.2). Without it, `DCCF_COORDINATION`, else
    /// `dccf.coordination` in the config file, else off, and then the DCCF offers
    /// no service.
    #[arg(long)]
    coordination: bool,

    /// JSON file that keeps the subscriptions and the collection profiles over a restart
    /// (#2903). Without it, `NEXTGCORE_DCCF_STATE_FILE`; empty is not set. Without both, a
    /// planned shutdown ends the subscriptions. One that cannot be read fails startup.
    #[arg(long)]
    state_file: Option<String>,
}

/// The path of the state file: the flag, else the environment variable (`env`).
fn resolve_state_file(flag: Option<&str>, env: Option<&str>) -> Option<std::path::PathBuf> {
    let set = |path: Option<&str>| {
        path.map(str::trim)
            .filter(|p| !p.is_empty())
            .map(Into::into)
    };
    set(flag).or_else(|| set(env))
}

/// Whether coordination is on (#2897): the flag, else `DCCF_COORDINATION` (`env`),
/// else `dccf.coordination`. A value that is neither on nor off fails startup.
fn coordination_requested(
    flag: bool,
    env: Option<&str>,
    config: &serde_yaml::Value,
) -> Result<bool, String> {
    if flag {
        return Ok(true);
    }
    match env.map(str::trim) {
        None | Some("") => {}
        Some("1" | "true" | "TRUE" | "yes") => return Ok(true),
        Some("0" | "false" | "FALSE" | "no") => return Ok(false),
        Some(other) => return Err(format!("DCCF_COORDINATION={other:?} is neither on nor off")),
    }
    match config.get("dccf").and_then(|d| d.get("coordination")) {
        None => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("dccf.coordination must be true or false, got {value:?}")),
    }
}

/// The coordination this DCCF starts with, `None` when it is off. On, it needs the
/// NRF to find a source and an address of its own for the source to send to.
fn coordination_config(
    args: &Args,
    env: Option<&str>,
    config: &serde_yaml::Value,
    sbi: &nextgcore_core::sockaddr::SbiEndpoint,
    scheme: nextgcore_sbi::types::UriScheme,
    nf_instance_id: &str,
) -> Result<Option<coordination::CoordinationConfig>, String> {
    if !coordination_requested(args.coordination, env, config)? {
        return Ok(None);
    }
    if args.nrf_uri.trim().is_empty() {
        return Err("coordination needs --nrf-uri".to_string());
    }
    let host = sbi
        .registration_host()
        .map_err(|e| format!("coordination needs an address data sources can reach: {e}"))?;
    Ok(Some(coordination::CoordinationConfig {
        nrf_uri: args.nrf_uri.clone(),
        own_api_root: format!(
            "{}://{}",
            scheme.as_str(),
            nextgcore_sbi::uri_encode::uri_authority(host, sbi.port)
        ),
        nf_instance_id: nf_instance_id.to_string(),
    }))
}

/// The config file as YAML; `Null` when there is none.
fn read_config(path: &str) -> Result<serde_yaml::Value, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            serde_yaml::from_str(&text).map_err(|e| format!("{path} is not valid YAML: {e}"))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(serde_yaml::Value::Null),
        Err(e) => Err(format!("cannot read {path}: {e}")),
    }
}

fn init_logging(args: &Args) {
    // RUST_LOG if set, else --log-level: the same for every NF (#691).
    nextgcore_core::log::nf_log_init(
        &nextgcore_core::log::nf_log_level(args.log_level.as_deref(), Some(&args.config)),
        args.no_color,
    );
    nextgcore_core::no_effect::LOG_FILE.warn_if(args.log_file.is_some());
}

fn setup_signal_handlers(shutdown: Arc<AtomicBool>) {
    ctrlc::set_handler(move || {
        log::info!("Received shutdown signal");
        shutdown.store(true, Ordering::SeqCst);
    })
    .expect("value expected");
}

/// DCCF SBI request handler (called by the SBI server per request).
async fn dccf_request_handler(req: SbiRequest) -> SbiResponse {
    let method = req.header.method.as_str();
    let uri = &req.header.uri;
    let path = uri.split('?').next().unwrap_or(uri);

    log::debug!(
        "DCCF SBI: {method} {}",
        nextgcore_sbi::log_redact::redact_callback_tokens(path)
    );

    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    // #2897: without coordination there is nothing to deliver, so nothing is accepted.
    if method == "POST" && !coordination::accepting() {
        if let ["ndccf-datamanagement", "v1", "analytics-subscriptions" | "data-subscriptions"]
        | ["ndccf-contextmanagement", "v1", "data-collection-profiles"] = parts.as_slice()
        {
            return coordination::Refusal::Disabled.response();
        }
    }

    match parts.as_slice() {
        // ----------------------------------------------------------------
        // Health check
        // ----------------------------------------------------------------
        ["healthz"] => SbiResponse::ok().with_body(r#"{"status":"ok"}"#, "application/json"),

        // ----------------------------------------------------------------
        // Ndccf_DataManagement (TS 29.574 §5.2)
        // ----------------------------------------------------------------
        // An individual subscription has PUT and DELETE only (Table 5.1.3.1-1).
        ["ndccf-datamanagement", "v1", "analytics-subscriptions"] => match method {
            "POST" => handle_dm_subscribe(Collection::Analytics, &req).await,
            _ => send_method_not_allowed(method, "analytics-subscriptions"),
        },
        ["ndccf-datamanagement", "v1", "analytics-subscriptions", sub_id] => match method {
            "PUT" => handle_dm_update(Collection::Analytics, sub_id, &req).await,
            "DELETE" => handle_dm_unsubscribe(Collection::Analytics, sub_id, &req).await,
            _ => send_method_not_allowed(method, "analytics-subscriptions/{id}"),
        },
        ["ndccf-datamanagement", "v1", "data-subscriptions"] => match method {
            "POST" => handle_dm_subscribe(Collection::Data, &req).await,
            _ => send_method_not_allowed(method, "data-subscriptions"),
        },
        ["ndccf-datamanagement", "v1", "data-subscriptions", sub_id] => match method {
            "PUT" => handle_dm_update(Collection::Data, sub_id, &req).await,
            "DELETE" => handle_dm_unsubscribe(Collection::Data, sub_id, &req).await,
            _ => send_method_not_allowed(method, "data-subscriptions/{id}"),
        },
        // The feature SubscriptionTransfer.
        ["ndccf-datamanagement", "v1", "transfer-data-sub"] => match method {
            "POST" => transfer::handle_transfer(&req).await,
            _ => send_method_not_allowed(method, "transfer-data-sub"),
        },

        // POST /ndccf-datamanagement/v1/notify/dccf-data-notify/{token} — inbound
        // data from a producer, on the token of the producer subscription it is for
        // (#1518). The token-less `/notify` of before is gone.
        ["ndccf-datamanagement", "v1", "notify", PRODUCER_NOTIFY_SEGMENT, token] => match method {
            "POST" => handle_dm_notify(token, &req).await,
            _ => send_method_not_allowed(method, "notify"),
        },

        // #2906: the UDM tells of a changed user consent.
        ["ndccf-datamanagement", "v1", "notify", consent::CALLBACK_SEGMENT, token] => {
            match method {
                "POST" => consent::handle_change(token, &req),
                _ => send_method_not_allowed(method, "notify"),
            }
        }

        // ----------------------------------------------------------------
        // Ndccf_ContextManagement (TS 29.574, TS 23.288 §8.3)
        // ----------------------------------------------------------------
        ["ndccf-contextmanagement", "v1", "data-collection-profiles"] => match method {
            "POST" => profiles::handle_register(&req),
            _ => send_method_not_allowed(method, "data-collection-profiles"),
        },
        ["ndccf-contextmanagement", "v1", "data-collection-profiles", id] => match method {
            "PUT" => profiles::handle_update(id, &req),
            "DELETE" => profiles::handle_deregister(id, &req),
            _ => send_method_not_allowed(method, "data-collection-profiles/{id}"),
        },

        // ----------------------------------------------------------------
        // Fallthrough
        // ----------------------------------------------------------------
        _ => send_not_found("resource not found", None),
    }
}

// ---------------------------------------------------------------------------
// OAuth2 rollout (Wave-6 H8): opt-in producer verification + outbound consumer
// token install. Default OFF so the matched-sim E2E path is byte-unchanged;
// enabled per-NF via `NEXTGCORE_SBI_OAUTH2_REQUIRE=1` (overlay-friendly) or the
// `dccf.sbi.oauth2.require: true` yaml knob. TS 33.501 §13.4.1, TS 29.510 §5.4.2.
// ---------------------------------------------------------------------------

/// Process-wide OAuth2 client for automatic Bearer-token acquisition on
/// outbound SBI calls (installed only when OAuth2 enforcement is enabled).
static OAUTH2_CLIENT: std::sync::OnceLock<Option<Arc<nextgcore_sbi::oauth::OAuth2Client>>> =
    std::sync::OnceLock::new();

/// The installed outbound OAuth2 client, if any (Wave-6 H8 Phase A, #1663).
pub(crate) fn oauth2_client() -> Option<Arc<nextgcore_sbi::oauth::OAuth2Client>> {
    #[cfg(test)]
    if let Ok(oauth2) = TEST_OAUTH2_CLIENT.try_with(Arc::clone) {
        return Some(oauth2);
    }
    OAUTH2_CLIENT.get().and_then(|opt| opt.clone())
}

#[cfg(test)]
tokio::task_local! {
    /// #1663 tests: the OAuth2 client [`oauth2_client`] returns inside
    /// `TEST_OAUTH2_CLIENT.scope(..)`. Task-local, so the other tests in the
    /// process keep the default (none installed).
    pub(crate) static TEST_OAUTH2_CLIENT: Arc<nextgcore_sbi::oauth::OAuth2Client>;
}

/// #1755: spawn `fut` on its own task, so dropping the caller (a consumer request
/// whose client went away) does not drop it. Under test the task-local OAuth2
/// client is carried into the task, as the caller would have seen it.
pub(crate) fn spawn_detached<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    #[cfg(test)]
    if let Ok(oauth2) = TEST_OAUTH2_CLIENT.try_with(Arc::clone) {
        return tokio::spawn(TEST_OAUTH2_CLIENT.scope(oauth2, fut));
    }
    tokio::spawn(fut)
}

/// #1663: `client` with the installed OAuth2 client attached, so a service
/// request to the `target` producer carries an NRF-issued token (TS 33.501
/// §13.4.1.1.2, TS 29.500 §6.7.3). Unchanged when no client is installed.
/// Notifications do not go through this: they carry no token.
pub(crate) fn attach_oauth2(
    client: nextgcore_sbi::client::SbiClient,
    target: nextgcore_sbi::types::NfType,
) -> nextgcore_sbi::client::SbiClient {
    match oauth2_client() {
        Some(oauth2) => client.with_oauth2(oauth2, target),
        None => client,
    }
}

/// #1665: the outbound OAuth2 client this DCCF installs at startup: under the
/// `production` SBI profile or the `sbi.oauth2.require` knob, when an NRF is
/// configured (see [`nextgcore_sbi::oauth::outbound_oauth2_client`]).
fn outbound_oauth2_client(
    profile: nextgcore_sbi::security::SbiProfile,
    require_oauth2: bool,
    nrf_uri: Option<&str>,
) -> Option<Arc<nextgcore_sbi::oauth::OAuth2Client>> {
    nextgcore_sbi::oauth::outbound_oauth2_client(
        profile,
        require_oauth2,
        nrf_uri,
        nextgcore_sbi::types::NfType::Dccf,
    )
}

/// Parse the opt-in `sbi.oauth2.require` knob (Wave-6 H8). Default false so the
/// matched-sim path is untouched. Honors `NEXTGCORE_SBI_OAUTH2_REQUIRE` first
/// (overlay-friendly), then the yaml `<nf>.sbi.oauth2.require` (root-key
/// agnostic: true iff any top-level section sets it).
fn oauth2_required(config_path: &str) -> bool {
    if let Ok(v) = std::env::var("NEXTGCORE_SBI_OAUTH2_REQUIRE") {
        return matches!(v.trim(), "1" | "true" | "TRUE" | "yes");
    }
    let Ok(content) = std::fs::read_to_string(config_path) else {
        return false;
    };
    let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(&content) else {
        return false;
    };
    value.as_mapping().is_some_and(|map| {
        map.values().any(|section| {
            section
                .get("sbi")
                .and_then(|s| s.get("oauth2"))
                .and_then(|o| o.get("require"))
                .and_then(|r| r.as_bool())
                .unwrap_or(false)
        })
    })
}

/// Apply OAuth2 producer enforcement to `cfg` (Wave-6 H8). The outbound client
/// is installed apart from it, by [`outbound_oauth2_client`] (#1665). The server verifies incoming Bearer tokens against the
/// NRF JWKS and requires `aud` to include NfType::Dccf; with no NRF URI it
/// fails closed (503). `nrf_uri` empty ⇒ unconfigured ⇒ fail-closed.
fn apply_oauth2_enforcement(mut cfg: SbiServerConfig, nrf_uri: &str) -> SbiServerConfig {
    cfg.require_oauth2 = true;
    let uri = (!nrf_uri.is_empty()).then_some(nrf_uri);
    cfg.oauth2_jwks_uri = uri.map(|u| {
        nextgcore_sbi::oauth::JwksCache::for_nrf(u)
            .jwks_uri()
            .to_string()
    });
    cfg = cfg.with_expected_audience_nf_type(nextgcore_sbi::types::NfType::Dccf);
    log::info!(
        "OAuth2 enforcement enabled (JWKS: {})",
        cfg.oauth2_jwks_uri.as_deref().unwrap_or("UNCONFIGURED")
    );
    cfg
}

/// #1795: the DCCF's SBI listener under the SBI security profile. Under
/// `production`: TLS from `policy`'s certificate paths (whatever `--tls` or the
/// config file said), the client certificate verified against its CA, and an
/// access token required, with DCCF as the audience and the NRF's JWKS unless
/// the NF configured its own (TS 33.501 §13.1.0, §13.3, §13.4.1). A missing
/// certificate fails startup, naming it, rather than serving cleartext. Under
/// `dev` the config is left as the NF's own settings made it.
fn sbi_listener_config(
    config: SbiServerConfig,
    profile: nextgcore_sbi::security::SbiProfile,
    policy: &nextgcore_sbi::security::SbiSecurityPolicy,
    nrf_uri: &str,
) -> nextgcore_sbi::SbiResult<SbiServerConfig> {
    nextgcore_sbi::security::apply_sbi_security_policy(
        config,
        profile,
        policy,
        nextgcore_sbi::types::NfType::Dccf,
        nrf_uri,
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    // #1312: the command line, else `dccf.sbi.server[0]` in the config file,
    // else loopback.
    let sbi = nextgcore_core::sockaddr::SbiEndpoint::resolve_from_file(
        args.sbi_addr.as_deref(),
        args.sbi_port,
        args.sbi_advertise.as_deref(),
        &args.config,
        "dccf",
        7816,
    )
    .map_err(|e| anyhow::anyhow!("SBI listen address: {e}"))?;
    let (sbi_addr, sbi_port) = (sbi.host.clone(), sbi.port);
    init_logging(&args);
    nextgcore_metrics::otel::log_otel_state();

    log::info!("NextGCore DCCF v{}", env!("CARGO_PKG_VERSION"));
    log::info!("Data Collection Co-ordination Function (3GPP TS 23.288 §6.7)");

    dccf_context_init(args.max_subscriptions);

    let nf_instance_id =
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Dccf)
            .to_string();

    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone());

    let bind_addr: SocketAddr = nextgcore_core::sockaddr::parse_listen_addr(&sbi_addr, sbi_port)
        .context("Invalid SBI bind address")?;
    // #1308: loopback by default; say which setting opens it to remote peers.
    nextgcore_core::sockaddr::warn_if_loopback_listener("SBI", &bind_addr, "--sbi-addr");
    log::info!("DCCF SBI listening on {bind_addr}");

    let mut sbi_config = SbiServerConfig::new(bind_addr)
        .with_oauth2_callback_exemptions(oauth2_callback_exemptions());
    if args.tls {
        // #3689: the default paths of the other NFs. A file that is missing stops the start.
        let cert = args.tls_cert.as_deref();
        let key = args.tls_key.as_deref();
        sbi_config = sbi_config.with_tls(
            key.unwrap_or("/etc/nextgcore/tls/server.key"),
            cert.unwrap_or("/etc/nextgcore/tls/server.crt"),
        );
    }
    let require_oauth2 = oauth2_required(&args.config);
    // #1665: the outbound token client follows the SBI security profile as well
    // as the knob. The production profile's AMF/AUSF/SMF/UDM demand a token on
    // every service request (TS 33.501 §13.4.1.1.2), whatever this listener asks.
    let sbi_profile = nextgcore_sbi::security::SbiProfile::resolve();
    let _ = OAUTH2_CLIENT.set(outbound_oauth2_client(
        sbi_profile,
        require_oauth2,
        Some(&args.nrf_uri),
    ));
    // #1667: the same client gives this NF's own NRF calls their access token.
    nextgcore_sbi::nrf_tls::set_nrf_oauth2_client(OAUTH2_CLIENT.get().cloned().flatten());
    if require_oauth2 {
        sbi_config = apply_oauth2_enforcement(sbi_config, &args.nrf_uri);
    }
    // #1795: the listener follows the SBI security profile.
    let sbi_config = sbi_listener_config(
        sbi_config,
        sbi_profile,
        &nextgcore_sbi::security::SbiSecurityPolicy::for_profile(sbi_profile),
        &args.nrf_uri,
    )
    .map_err(|e| anyhow::anyhow!("SBI security profile: {e}"))?;

    // #1791: the NFProfile advertises the scheme this listener serves.
    let sbi_scheme = sbi_config.scheme;
    let sbi_server = SbiServer::new(sbi_config);
    // #2897: before the listener can take a subscription.
    let config = read_config(&args.config).map_err(|e| anyhow::anyhow!("{e}"))?;
    let coordination = coordination_config(
        &args,
        std::env::var("DCCF_COORDINATION").ok().as_deref(),
        &config,
        &sbi,
        sbi_scheme,
        &nf_instance_id,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let restrict_to = allowed_nf_types_from_config(&config).map_err(|e| anyhow::anyhow!("{e}"))?;
    let offered = OfferedServices::new(coordination.is_some(), restrict_to.as_deref());
    let consent_required = consent::required(&config).map_err(|e| anyhow::anyhow!("{e}"))?;
    let consent_required = match coordination {
        Some(coordination) => {
            if consent_required {
                consent::require(&coordination);
                log::info!("the user consent is required (dccf.user_consent.required)");
            }
            coordination::enable_coordination(coordination);
            tokio::spawn(coordination::sweep_profiles_forever());
            tokio::spawn(end_windows_forever());
            consent_required
        }
        None => {
            log::warn!(
                "coordination is off (--coordination, DCCF_COORDINATION, dccf.coordination): this \
                 DCCF registers no service and refuses subscriptions"
            );
            false
        }
    };
    // #2903: before a request can find a subscription missing.
    let state_file = resolve_state_file(
        args.state_file.as_deref(),
        std::env::var("NEXTGCORE_DCCF_STATE_FILE").ok().as_deref(),
    );
    let lost = match state_file {
        Some(path) => state::attach(path).map_err(|e| anyhow::anyhow!("state file: {e}"))?,
        None => {
            log::info!("no state file (--state-file, NEXTGCORE_DCCF_STATE_FILE): a shutdown ends the subscriptions");
            context::Held::default()
        }
    };
    sbi_server
        .start(dccf_request_handler)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI server: {e}"))?;

    // Register with NRF
    let sbi_ctx = global_context();
    sbi_ctx.set_nrf_uri(&args.nrf_uri).await;
    // #1482: a failed attempt is retried in the background, and the heartbeat
    // starts after the one that succeeds.
    match sbi.registration_host() {
        Ok(host) => {
            let (host, id) = (host.to_string(), nf_instance_id.clone());
            nextgcore_sbi::heartbeat::register_or_retry(
                "DCCF",
                Default::default(),
                move || {
                    let (host, id, offered) = (host.clone(), id.clone(), offered.clone());
                    async move {
                        register_with_nrf(&host, sbi_port, &id, sbi_scheme, &offered)
                            .await
                            .map(|()| Some(id))
                    }
                },
                |nf_instance_id| {
                    // G2-2: PATCH a real NFProfile "/load" gauge to NRF each heartbeat
                    // (active data-collection subscriptions, saturated at 100;
                    // TS 29.510 §5.2.2.3.2). Honest subscription-count proxy — no
                    // fabricated CPU numbers.
                    nextgcore_sbi::heartbeat::spawn_heartbeat_worker_with_load(
                        nf_instance_id,
                        5,
                        || dccf_context_subscription_count().min(100) as u8,
                    );
                },
            )
            .await;
        }
        Err(e) => log::warn!("NRF registration not attempted (will operate without NRF): {e}"),
    }

    tokio::spawn(state::end(lost));
    if consent_required {
        tokio::spawn(consent::refresh_forever());
    }

    log::info!("NextGCore DCCF ready (instance: {nf_instance_id})");

    while !shutdown.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    log::info!("DCCF shutting down");
    // #2903: while the NRF still knows this DCCF, whose requests need its access tokens.
    state::shut_down().await;

    // #235: NFDeregister (TS 29.510 5.2.2.2.3) BEFORE the listener goes away, so
    // the NRF stops handing this profile to consumers instead of waiting out its
    // supervision timer. Stopping the server first would open the bad window:
    // not serving, but still advertised.
    nextgcore_sbi::heartbeat::deregister_self().await;

    sbi_server
        .stop()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to stop SBI server: {e}"))?;

    dccf_context_final();
    log::info!("DCCF shutdown complete");
    Ok(())
}

/// Every Ndccf service this DCCF serves, with the NF types of its consumers in
/// TS 23.288 Table 8.1-1 (#2907), the DCCF that hands over a subscription (TS 29.574
/// clause 4.2.1.3.2, #3929), and the SCP that forwards for them.
const DCCF_SERVICES: &[(nextgcore_sbi::types::SbiServiceType, &[&str])] = &[
    (
        nextgcore_sbi::types::SbiServiceType::NdccfDatamanagement,
        &[
            "NWDAF", "PCF", "NSSF", "AMF", "SMF", "NEF", "AF", "ADRF", "LMF", "UDM", "NRF", "DCCF",
            "SCP",
        ],
    ),
    (
        nextgcore_sbi::types::SbiServiceType::NdccfContextmanagement,
        &["NWDAF", "ADRF", "SCP"],
    ),
];

/// The services this DCCF registers, with the NF types allowed to use each
/// (TS 29.510 §6.1.6.2.3 `NFService.allowedNfTypes`). Consumed by both
/// [`build_dccf_nf_instance`] and [`build_dccf_nf_profile`], so the two cannot
/// drift (#392).
#[derive(Debug, Clone, PartialEq, Eq)]
struct OfferedServices(Vec<(nextgcore_sbi::types::SbiServiceType, Vec<String>)>);

impl OfferedServices {
    /// None while coordination is off (#2897). `restrict_to` is
    /// `dccf.sbi.nrf_profile.allowed_nf_types`: the consumers that are left of each
    /// service's own; a service with none is not offered.
    fn new(coordination: bool, restrict_to: Option<&[String]>) -> Self {
        if !coordination {
            return Self(Vec::new());
        }
        Self(
            DCCF_SERVICES
                .iter()
                .map(|(service, consumers)| {
                    let allowed = consumers
                        .iter()
                        .filter(|t| restrict_to.is_none_or(|only| only.iter().any(|o| o == *t)))
                        .map(|t| t.to_string())
                        .collect::<Vec<_>>();
                    (*service, allowed)
                })
                .filter(|(_, allowed)| !allowed.is_empty())
                .collect(),
        )
    }
}

/// `dccf.sbi.nrf_profile.allowed_nf_types` (#2907): which of the consumers of
/// Table 8.1-1 may find and use this DCCF, all of them without the key. This is
/// access control, so a list that is empty or names another type fails startup.
fn allowed_nf_types_from_config(config: &serde_yaml::Value) -> Result<Option<Vec<String>>, String> {
    let key = "dccf.sbi.nrf_profile.allowed_nf_types";
    let Some(list) = config
        .get("dccf")
        .and_then(|d| d.get("sbi"))
        .and_then(|s| s.get("nrf_profile"))
        .and_then(|p| p.get("allowed_nf_types"))
    else {
        return Ok(None);
    };
    let items = list
        .as_sequence()
        .filter(|items| !items.is_empty())
        .ok_or_else(|| format!("{key} must be a list of at least one NF type"))?;
    items
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|t| DCCF_SERVICES.iter().any(|(_, known)| known.contains(t)))
                .map(str::to_string)
                .ok_or_else(|| format!("{key}: {item:?} is not a consumer of the DCCF services"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// Build this DCCF's typed self NF instance.
fn build_dccf_nf_instance(
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    offered: &OfferedServices,
) -> nextgcore_sbi::context::NfInstance {
    let mut self_instance =
        nextgcore_sbi::context::NfInstance::new(nf_instance_id, nextgcore_sbi::types::NfType::Dccf);
    nextgcore_sbi::nf_addressing::set_instance_host(&mut self_instance, sbi_addr);
    self_instance.heartbeat_interval = 10;
    for (service_type, _allowed) in &offered.0 {
        let mut svc = nextgcore_sbi::context::NfService::new(service_type.to_name(), *service_type);
        svc.port = sbi_port;
        nextgcore_sbi::nf_addressing::set_service_host(&mut svc, sbi_addr);
        self_instance.add_service(svc);
    }
    self_instance
}

/// Build the DCCF's NFProfile for NRF registration (TS 29.510 §6.1.6.2.2).
///
/// Split out of [`register_with_nrf`] so a test can assert the advertised service
/// list without standing up an NRF. Each service carries its own `ipEndPoints`
/// and `allowedNfTypes`; the NF-level `allowedNfTypes` is the UNION over the
/// services, since a type barred at NF level can never reach any service.
fn build_dccf_nf_profile(
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    scheme: nextgcore_sbi::types::UriScheme,
    offered: &OfferedServices,
) -> serde_json::Value {
    let mut profile = serde_json::json!({
        "nfInstanceId": nf_instance_id,
        "nfType": "DCCF",
        "nfStatus": "REGISTERED",
        "ipv4Addresses": [sbi_addr],
        "heartBeatTimer": 10
    });
    // Neither attribute may be an empty array.
    if !offered.0.is_empty() {
        let services: Vec<serde_json::Value> = offered
            .0
            .iter()
            .map(|(service_type, allowed)| {
                let name = service_type.to_name();
                serde_json::json!({
                    "serviceInstanceId": format!("{nf_instance_id}-{name}"),
                    "serviceName": name,
                    "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                    "scheme": scheme.as_str(),
                    "nfServiceStatus": "REGISTERED",
                    "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}],
                    "allowedNfTypes": allowed,
                })
            })
            .collect();
        let mut nf_allowed: Vec<&String> = Vec::new();
        for t in offered.0.iter().flat_map(|(_, allowed)| allowed) {
            if !nf_allowed.contains(&t) {
                nf_allowed.push(t);
            }
        }
        profile["allowedNfTypes"] = serde_json::json!(nf_allowed);
        profile["nfServices"] = services.into();
    }
    nextgcore_sbi::nf_addressing::classify_profile_host(profile, sbi_addr)
}

/// Register DCCF with NRF
async fn register_with_nrf(
    sbi_addr: &str,
    sbi_port: u16,
    nf_instance_id: &str,
    sbi_scheme: nextgcore_sbi::types::UriScheme,
    offered: &OfferedServices,
) -> Result<(), String> {
    let sbi_ctx = global_context();

    let nrf_uri = sbi_ctx.get_nrf_uri().await;
    let nrf_uri = match nrf_uri {
        Some(uri) => uri,
        None => {
            log::debug!("No NRF URI configured, skipping NRF registration");
            return Ok(());
        }
    };

    log::info!("Registering DCCF with NRF at {nrf_uri}");

    let (nrf_host, nrf_port) = parse_host_port(&nrf_uri).ok_or("Invalid NRF URI")?;
    let client = sbi_ctx.get_client(&nrf_host, nrf_port).await;

    let nf_profile = build_dccf_nf_profile(nf_instance_id, sbi_addr, sbi_port, sbi_scheme, offered);

    let path = format!("/nnrf-nfm/v1/nf-instances/{nf_instance_id}");
    log::debug!("NRF registration: PUT {path}");

    let response = client
        .put_json(&path, &nf_profile)
        .await
        .map_err(|e| format!("NRF registration failed: {e}"))?;

    match response.status {
        200 | 201 => {
            log::info!("DCCF registered with NRF successfully (id={nf_instance_id})");
            // #434: what a 404 heartbeat re-registers if the NRF loses us.
            nextgcore_sbi::heartbeat::set_registered_profile(&nf_profile);

            // From the SAME table the profile came from: it used to be built here
            // with `ndccf-datamanagement` alone (#392).
            sbi_ctx
                .set_self_instance(build_dccf_nf_instance(
                    nf_instance_id,
                    sbi_addr,
                    sbi_port,
                    offered,
                ))
                .await;

            Ok(())
        }
        _ => Err(format!(
            "NRF registration returned status {}",
            response.status
        )),
    }
}

// ---------------------------------------------------------------------------
// Ndccf_DataManagement handlers (TS 29.574, #112, #3279)
// ---------------------------------------------------------------------------

/// A `400` with a conformant `application/problem+json` body (TS 29.500 §5.2.7).
fn bad_request(detail: &str, cause: &str) -> SbiResponse {
    nextgcore_sbi::server::send_bad_request(detail, Some(cause))
}

/// Parse and validate the body of a create or an update in `collection`, all but its time
/// window ([`check_window`]).
///
/// The error is boxed: `SbiResponse` is ~300 bytes (`clippy::result_large_err`).
fn parse_subsc(
    collection: Collection,
    req: &SbiRequest,
) -> Result<data_mgmt::DataManagementSubsc, Box<SbiResponse>> {
    use data_mgmt::SubscError;
    let Some(body) = req.http.content.as_deref().filter(|b| !b.trim().is_empty()) else {
        return Err(Box::new(bad_request(
            "A request body is required",
            "MANDATORY_IE_MISSING",
        )));
    };
    // The error does not quote the body.
    let body = serde_json::from_str(body).map_err(|e| {
        Box::new(bad_request(
            &format!("Unparseable request body: {e}"),
            "INVALID_MSG_FORMAT",
        ))
    })?;
    // #2905: a 201 would tell the consumer that this is done.
    let not_done = |why: String| coordination::Refusal::Unsupported(why).response();
    data_mgmt::DataManagementSubsc::parse(collection, &body).map_err(|e| {
        Box::new(match e {
            SubscError::Missing(name) => {
                bad_request(&format!("{name} is missing"), "MANDATORY_IE_MISSING")
            }
            SubscError::Incorrect(name) => {
                bad_request(&format!("{name} is incorrect"), "MANDATORY_IE_INCORRECT")
            }
            SubscError::Callback(name, why) => bad_request(
                &format!("{name} is {}", why.reason()),
                "MANDATORY_IE_INCORRECT",
            ),
            SubscError::OptionalIncorrect(name) => {
                bad_request(&format!("{name} is incorrect"), "OPTIONAL_IE_INCORRECT")
            }
            SubscError::NotSupported(name) => {
                not_done(format!("{name} is not supported by this DCCF"))
            }
            // TS 29.574 clause 4.2.2.2.4.
            SubscError::Muting => nextgcore_sbi::server::send_error(
                403,
                "Forbidden",
                "This DCCF does not store notifications: notifFlag can only be ACTIVATE",
                Some("MUTING_INSTR_NOT_ACCEPTED"),
            ),
        })
    })
}

/// Check the time window of `sub`, which replaces `stored`.
fn check_window(
    sub: &data_mgmt::DataManagementSubsc,
    stored: Option<&data_mgmt::DataManagementSubsc>,
) -> Result<(), Box<SbiResponse>> {
    use data_mgmt::WindowError;
    match sub.check_window(epoch_now(), stored) {
        Ok(()) => Ok(()),
        Err(WindowError::Past) => Err(Box::new(
            coordination::Refusal::Unsupported(
                "timePeriod is in the past, and this DCCF has no source of old data".to_string(),
            )
            .response(),
        )),
        Err(WindowError::Incorrect) => Err(Box::new(bad_request(
            "timePeriod needs a startTime and a later stopTime",
            "OPTIONAL_IE_INCORRECT",
        ))),
    }
}

/// `POST` to a collection: subscribe (TS 29.574 clauses 4.2.2.2.2 and 4.2.2.2.4).
async fn handle_dm_subscribe(collection: Collection, req: &SbiRequest) -> SbiResponse {
    // #1909: bound to the consumer's verified identity, before anything is
    // read or stored.
    let owner =
        match nextgcore_sbi::owner_binding::owner_for_new_resource(req, "DataManagement subscribe")
        {
            Ok(owner) => owner,
            Err(refused) => return *refused,
        };
    let sub = match parse_subsc(collection, req) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(refused) = check_window(&sub, None) {
        return *refused;
    }
    let holder = Holder {
        owner,
        transferred_by: None,
    };
    let (stored, reports) = match create_subscription(req, sub, holder).await {
        Ok(created) => created,
        Err(refused) => return *refused,
    };
    let location = format!("{}/{}", collection.path(), stored.id);
    SbiResponse::created()
        .with_header("Location", location)
        .with_json_body(&representation(stored, reports))
        .unwrap_or_else(|_| SbiResponse::created())
}

/// Whom a new subscription belongs to.
struct Holder {
    owner: Option<String>,
    transferred_by: Option<String>,
}

/// Create the subscription `sub` of the request `req`, with its data collection. Returned is
/// what is stored, with the reports that the producer gave with its own answer.
async fn create_subscription(
    req: &SbiRequest,
    mut sub: data_mgmt::DataManagementSubsc,
    holder: Holder,
) -> Result<(context::DccfSubscription, serde_json::Value), Box<SbiResponse>> {
    let consent = match consent::check(req, &mut sub).await {
        Ok(checked) => checked,
        Err(resp) => return Err(resp),
    };
    let scope = match coordination::resolve_scope(&sub).await {
        Ok(scope) => scope,
        Err(refusal) => return Err(Box::new(refusal.response())),
    };
    let sub_id = uuid::Uuid::new_v4().to_string();
    log::info!(
        "[DCCF] {} subscribe sub={} notifCorrId={} notifUri={} events={:?}",
        sub.collection.segment(),
        context::log_id(&sub_id),
        sub.notif_corr_id,
        nextgcore_sbi::log_redact::redact_last_segment(&sub.notif_uri),
        scope.events
    );

    let stored = dccf_context_store_subscription(context::DccfSubscription {
        id: sub_id.clone(),
        scope: scope.clone(),
        resource: sub.clone(),
        owner: holder.owner,
        transferred_by: holder.transferred_by,
        consent: consent.clone(),
    });
    if !stored {
        return Err(Box::new(nextgcore_sbi::server::send_error(
            507,
            "Insufficient Storage",
            "Subscription capacity exhausted",
            Some("INSUFFICIENT_RESOURCES"),
        )));
    }

    // #1808: from here until the 201 is returned, a cancelled request (the
    // consumer's client went away) rolls the subscription back: the consumer never
    // learns its resource URI, so nothing could ever delete it.
    let rollback = SubscribeRollback {
        sub_id: Some(sub_id.clone()),
    };

    // The time window can end from here on, also before the claim is made. A claim
    // that no subscription uses is then released.
    let _claim = UnusedClaim::of(&sub_id, &scope);

    // TS 23.288 §5A.2: collect once, share to many. A subscription that no data can
    // come for is not kept (#2899): the consumer could not tell it from a source
    // with nothing to say.
    let reports = match coordination::ensure_producer_subscription(&sub_id, &scope, &sub).await {
        Ok(reports) => reports,
        Err(refusal) => {
            rollback.disarm();
            remove_consumer_subscription(&sub_id).await;
            return Err(Box::new(refusal.response()));
        }
    };

    if !consent::still_there(&consent) {
        return Err(Box::new(consent::not_granted()));
    }
    rollback.disarm();
    let Some(stored) = dccf_context_get_subscription(&sub_id) else {
        return Err(Box::new(nextgcore_sbi::server::send_error(
            500,
            "Internal Server Error",
            "The subscription ended while the producer was asked",
            Some("UNSPECIFIED_NF_FAILURE"),
        )));
    };
    Ok((stored, reports))
}

/// The representation of `stored` for the answer to its consumer, with the `reports` that the
/// producer gave with its own answer (#3320). Those that have no place in it are sent as a
/// notification.
fn representation(
    stored: context::DccfSubscription,
    reports: serde_json::Value,
) -> serde_json::Value {
    let mut answer = stored.resource.to_json();
    if stored.resource.wants_data_of(epoch_now()) {
        if let Some(data) = stored.resource.add_reports(&mut answer, reports) {
            let notif = stored.resource.notification(&rfc3339_now(), data);
            send_to_consumer(stored, notif);
        }
    }
    answer
}

/// #1808 (failure-path check 3, cancellation after a side effect): a stored consumer
/// subscription whose subscribe request is dropped before it answers. On drop while
/// armed, the subscription is removed and its producer claim released, on a task
/// of its own ([`remove_consumer_subscription`]): a producer subscription still
/// being created for it is deleted when that create completes (#1755). Disarmed
/// once the 201 is built. Outside a runtime there is nothing to cancel.
struct SubscribeRollback {
    sub_id: Option<String>,
}

impl SubscribeRollback {
    fn disarm(mut self) {
        self.sub_id = None;
    }
}

impl Drop for SubscribeRollback {
    fn drop(&mut self) {
        let Some(sub_id) = self.sub_id.take() else {
            return;
        };
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        log::info!(
            "[DCCF] subscribe {} cancelled before it answered; the subscription is \
             rolled back",
            context::log_id(&sub_id)
        );
        spawn_detached(async move {
            remove_consumer_subscription(&sub_id).await;
        });
    }
}

/// The subscription `sub_id`, if it is in `collection`.
fn subscription_in(collection: Collection, sub_id: &str) -> Option<context::DccfSubscription> {
    dccf_context_get_subscription(sub_id).filter(|s| s.resource.collection == collection)
}

/// `PUT` of an individual subscription (TS 29.574 clauses 4.2.2.2.3 and 4.2.2.2.5).
///
/// A full replace, which is what PUT means: the new body is validated exactly as
/// on create. When it asks for other data, the producer subscription for that is
/// made first and the old one is released after it (#2902); if the new one cannot
/// be made, the subscription stays as it was and the PUT is refused. `404` when the
/// resource does not exist, or was deleted meanwhile (#2908).
async fn handle_dm_update(collection: Collection, sub_id: &str, req: &SbiRequest) -> SbiResponse {
    let Some(existing) = subscription_in(collection, sub_id) else {
        return send_not_found("subscription not found", None);
    };
    // #1909: only the consumer that created it, before the body is read.
    let owner = match transfer::owner_after(&existing, req, "DataManagement update").await {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let mut sub = match parse_subsc(collection, req) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(refused) = check_window(&sub, Some(&existing.resource)) {
        return *refused;
    }
    let consent = match consent::check(req, &mut sub).await {
        Ok(checked) => checked,
        Err(resp) => return *resp,
    };
    let scope = match coordination::resolve_scope(&sub).await {
        Ok(scope) => scope,
        Err(refusal) => return refusal.response(),
    };
    log::info!(
        "[DCCF] DataManagement update sub={} events={:?}",
        context::log_id(sub_id),
        scope.events
    );
    // Whatever happens from here, a claim the subscription does not use is released:
    // the old one after the update, the new one when it is refused or cancelled.
    let _new = UnusedClaim::of(sub_id, &scope);
    let reports = match coordination::ensure_producer_subscription(sub_id, &scope, &sub).await {
        Ok(reports) => reports,
        Err(refusal) => return refusal.response(),
    };
    let _old = UnusedClaim::of(sub_id, &existing.scope);
    let new = context::DccfSubscription {
        id: sub_id.to_string(),
        scope,
        resource: sub,
        // #1909: a replacement keeps its creator. #3321: a transferred one has its owner now.
        owner,
        transferred_by: None,
        consent: consent.clone(),
    };
    let replaced = dccf_context_replace_subscription(&existing, new.clone());
    match replaced {
        Replacement::Done if !consent::still_there(&consent) => {
            remove_consumer_subscription(sub_id).await;
            consent::not_granted()
        }
        Replacement::Done => SbiResponse::ok()
            .with_json_body(&representation(new, reports))
            .unwrap_or_else(|_| SbiResponse::ok()),
        Replacement::Gone => send_not_found("subscription not found", None),
        Replacement::Taken => transfer::not_the_consumer("DataManagement update"),
        Replacement::Changed => nextgcore_sbi::server::send_error(
            409,
            "Conflict",
            "The subscription was changed by another update",
            None,
        ),
    }
}

/// On drop, releases a consumer's claim of a scope that its subscription does not
/// have, on a task of its own, since a dropped request cannot wait.
struct UnusedClaim {
    sub_id: String,
    scope: data_mgmt::SubscriptionScope,
}

impl UnusedClaim {
    fn of(sub_id: &str, scope: &data_mgmt::SubscriptionScope) -> Self {
        Self {
            sub_id: sub_id.to_string(),
            scope: scope.clone(),
        }
    }
}

impl Drop for UnusedClaim {
    fn drop(&mut self) {
        let unused = dccf_context_release_unused_claim(&self.sub_id, &self.scope);
        if let Some(uri) = unused.and_then(|producer| producer.resource_uri) {
            if tokio::runtime::Handle::try_current().is_ok() {
                spawn_detached(
                    async move { coordination::delete_producer_subscription(&uri).await },
                );
            }
        }
    }
}

/// `DELETE` of an individual subscription (#112).
///
/// Releases this consumer's claim on its producer subscription, and deletes that
/// producer subscription when it was the last consumer — refcounted, so one
/// consumer unsubscribing cannot cut off another's data.
async fn handle_dm_unsubscribe(
    collection: Collection,
    sub_id: &str,
    req: &SbiRequest,
) -> SbiResponse {
    let Some(existing) = subscription_in(collection, sub_id) else {
        return send_not_found("subscription not found", None);
    };
    // #1909: only the consumer that created it, before its producer claim is
    // released.
    let operation = "DataManagement unsubscribe";
    if !transfer::may_withdraw(&existing, req) {
        if let Err(refused) = transfer::owner_after(&existing, req, operation).await {
            return *refused;
        }
    }
    match context::dccf_context_remove_held(&existing) {
        Replacement::Done => release_producers(sub_id).await,
        Replacement::Taken => return transfer::not_the_consumer(operation),
        Replacement::Gone | Replacement::Changed => {
            return send_not_found("subscription not found", None)
        }
    }
    log::info!(
        "[DCCF] DataManagement subscription deleted sub={}",
        context::log_id(sub_id)
    );
    SbiResponse::no_content()
}

/// Remove a consumer subscription and release its producer claim, deleting the
/// producer subscription at the producer when it was the last consumer. `false`
/// when there was no such subscription.
async fn remove_consumer_subscription(sub_id: &str) -> bool {
    if !dccf_context_remove_subscription(sub_id) {
        return false;
    }
    release_producers(sub_id).await;
    true
}

/// Release the producer claims of a subscription that was removed.
async fn release_producers(sub_id: &str) {
    for orphaned in dccf_context_release_producer_subs(sub_id) {
        // One still being created is deleted when its create completes.
        if let Some(uri) = orphaned.resource_uri.as_deref() {
            coordination::delete_producer_subscription(uri).await;
        }
    }
}

/// The producer notify callback, admitted without an OAuth2 bearer when the
/// listener requires one (#1518): a notification carries no access token (TS
/// 33.501 §13.4.1, TS 29.500 §6.10.7 NOTE). It needs the producer subscription's
/// token AND a verified mutual-TLS peer that is the producer NF instance the
/// subscription was created on: producer event-exposure subscriptions can be read
/// back by other consumers of the producer (the #1522 rule). Without a verified
/// certificate the route stays on the bearer.
fn oauth2_callback_exemptions() -> Vec<nextgcore_sbi::server::OAuth2CallbackExemption> {
    vec![
        nextgcore_sbi::server::OAuth2CallbackExemption::for_verified_peer(
            "POST",
            format!("/ndccf-datamanagement/v1/notify/{PRODUCER_NOTIFY_SEGMENT}/{{token}}"),
            |cb, peer| async move {
                dccf_context_producer_for_token(&cb.token)
                    .is_some_and(|producer| same_nf_instance(&producer, &peer.nf_instance_id))
            },
        ),
        // #2906: what the UDM is asked again for after a notification is the UDM's own answer.
        nextgcore_sbi::server::OAuth2CallbackExemption::new(
            "POST",
            format!(
                "/ndccf-datamanagement/v1/notify/{}/{{token}}",
                consent::CALLBACK_SEGMENT
            ),
            |cb| consent::holds_callback_token(cb.token),
        ),
    ]
}

/// Whether two NF instance ids name the same instance: UUIDs compare
/// case-insensitively, with or without the `urn:uuid:` prefix a certificate's URI
/// SAN carries.
fn same_nf_instance(a: &str, b: &str) -> bool {
    let norm = |s: &str| {
        let s = s.trim();
        s.strip_prefix("urn:uuid:")
            .unwrap_or(s)
            .to_ascii_lowercase()
    };
    !a.trim().is_empty() && norm(a) == norm(b)
}

/// The segment before the token in a producer `notificationURI` (#1518).
const PRODUCER_NOTIFY_SEGMENT: &str = "dccf-data-notify";

/// `POST /ndccf-datamanagement/v1/notify/dccf-data-notify/{token}` — inbound
/// producer data (#112).
///
/// #1518: acted on only for the producer subscription holding `token`, whatever
/// admitted the request, and fanned out only to that subscription's consumers.
/// Any other token is 404, and nothing is sent.
///
/// The fan-out is keyed on `(events, target)`, and each consumer gets a notification of
/// the kind of its subscription with its own correlation ID.
async fn handle_dm_notify(token: &str, req: &SbiRequest) -> SbiResponse {
    if dccf_context_producer_for_token(token).is_none() {
        return send_not_found(
            "no producer subscription holds this callback",
            Some("SUBSCRIPTION_NOT_FOUND"),
        );
    }
    let raw = req.http.content.as_deref().unwrap_or("{}");
    let body: serde_json::Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            return bad_request(
                &format!("Unparseable producer notification: {e}"),
                "INVALID_MSG_FORMAT",
            )
        }
    };
    let notif_scope = data_mgmt::SubscriptionScope::from_notification(&body);
    log::debug!(
        "[DCCF] notify received: events={:?} target={:?} len={}",
        notif_scope.events,
        notif_scope.target,
        raw.len()
    );

    let Some(targets) = dccf_context_fanout_for_token(token, &notif_scope, epoch_now()) else {
        return send_not_found(
            "no producer subscription holds this callback",
            Some("SUBSCRIPTION_NOT_FOUND"),
        );
    };
    let timestamp = rfc3339_now();
    let body = match dccf_context_source_for_token(token) {
        Some(source) => source.notification(body),
        None => body,
    };
    for sub in targets {
        let notif = sub.resource.notification(&timestamp, body.clone());
        send_to_consumer(sub, notif);
    }
    SbiResponse::no_content()
}

/// POST `notif` to the consumer of `sub`, on a task of its own.
fn send_to_consumer(
    sub: context::DccfSubscription,
    notif: serde_json::Value,
) -> Option<tokio::task::JoinHandle<()>> {
    let (sub_id, notify_uri) = (sub.id, sub.resource.notif_uri.as_str());
    let shown_id = context::log_id(&sub_id);
    let to = match CallbackUri::new(notify_uri) {
        Ok(to) => to,
        Err(why) => {
            let shown = nextgcore_sbi::log_redact::redact_last_segment(notify_uri);
            log::warn!("[DCCF] subscriber {shown_id}: nothing is sent to {shown}: {why}");
            return None;
        }
    };
    let client = SbiClient::new(to.client_config());
    let callback = sub.resource.collection.callback();
    Some(tokio::spawn(async move {
        match client.notify_json(callback, to.path(), &notif).await {
            // The consumer no longer has the subscription (TS 29.500 §6.2.3: a
            // 404 to a notification should end it, SUBSCRIPTION_NOT_FOUND, and
            // may for any other 404), so neither does this DCCF.
            Ok(resp) if resp.status == 404 => {
                log::info!("[DCCF] consumer of {shown_id} answered 404; subscription removed");
                remove_consumer_subscription(&sub_id).await;
            }
            Ok(resp) => {
                log::debug!("[DCCF] fanout POST {shown_id} -> status={}", resp.status)
            }
            Err(e) => log::warn!("[DCCF] fanout POST {shown_id} failed: {e}"),
        }
    }))
}

/// How often the subscriptions are looked at for the end of their time window. No data of
/// after the end is sent in between.
const WINDOW_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

async fn end_windows_forever() {
    loop {
        tokio::time::sleep(WINDOW_SWEEP_INTERVAL).await;
        end_windows(epoch_now());
        state::retry();
    }
}

/// End the subscriptions whose time window is over at `now` (#2905).
fn end_windows(now: i64) {
    let over = |sub: &DccfSubscription| matches!(sub.resource.time_window(), Ok(Some((_, stop))) if stop <= now);
    let ended = dccf_context_take_where(over);
    for sub in &ended {
        log::info!(
            "[DCCF] the time window of {} is over",
            context::log_id(&sub.id)
        );
    }
    end_subscriptions(ended, |_| Vec::new());
}

/// End subscriptions that are already taken out of the context: the consumer gets a
/// termination notification, with the purposes for which the consent was `revoked`, and a
/// producer subscription without a consumer is deleted.
fn end_subscriptions(
    ended: Vec<DccfSubscription>,
    revoked: impl Fn(&DccfSubscription) -> Vec<String>,
) {
    for sub in ended {
        let notif = sub.resource.termination(&rfc3339_now(), &revoked(&sub));
        let released = dccf_context_release_producer_subs(&sub.id);
        send_to_consumer(sub, notif);
        // A task for each: a producer that does not answer delays no other one.
        for orphaned in released {
            if let Some(uri) = orphaned.resource_uri {
                spawn_detached(
                    async move { coordination::delete_producer_subscription(&uri).await },
                );
            }
        }
    }
}

/// Current time as an RFC 3339 UTC timestamp, for `timeStamp`.
///
/// Delegates to the shared SBI formatter rather than hand-rolling one: the
/// per-daemon copies of this were consolidated for a reason (a copy that
/// formats a pre-epoch instant wrongly, or omits the `Z`, produces a `DateTime`
/// a conformant consumer rejects).
fn rfc3339_now() -> String {
    nextgcore_sbi::datetime::epoch_to_rfc3339_signed(epoch_now())
}

/// Seconds of the epoch.
fn epoch_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parse host and port from a URI string
fn parse_host_port(uri: &str) -> Option<(String, u16)> {
    let without_scheme = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .unwrap_or(uri);
    let (host_port, _path) = without_scheme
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

#[cfg(test)]
mod oauth2_h8_tests {
    //! Wave-6 H8 (Phase B) strict-peer OAuth2 enforcement triplet: the real
    //! `dccf_request_handler` is mounted behind nextgcore-sbi's server-side
    //! OAuth2 verification (TS 33.501 §13.4.1). A missing or wrong-audience
    //! Bearer is rejected (401) before the handler runs; a valid NRF-audience
    //! token (aud=DCCF, ES256-signed against the served JWKS) passes through.
    use super::dccf_request_handler;
    use nextgcore_sbi::client::SbiClient;
    use nextgcore_sbi::message::SbiRequest;
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use nextgcore_sbi::types::NfType;
    use std::net::SocketAddr;
    use std::time::Duration;

    fn build_es256_token(
        sk: &p256::ecdsa::SigningKey,
        kid: &str,
        aud: &str,
        scope: &str,
    ) -> String {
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
            "iss": "NRF", "sub": "dccf-1", "aud": aud,
            "scope": scope, "exp": exp, "iat": 0
        })
        .to_string();
        let h = URL_SAFE_NO_PAD.encode(header.as_bytes());
        let p = URL_SAFE_NO_PAD.encode(claims.as_bytes());
        let sig: Signature = sk.sign(format!("{h}.{p}").as_bytes());
        let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{h}.{p}.{s}")
    }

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

    async fn start_server(jwks: serde_json::Value) -> (SbiServer, u16) {
        super::dccf_context_init(256);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let mut cfg = SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], port)));
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(jwks);
        cfg = cfg.with_expected_audience_nf_type(NfType::Dccf);
        let server = SbiServer::on_listener(cfg, port_listener);
        server
            .start(dccf_request_handler)
            .await
            .expect("server start");
        (server, port)
    }

    #[test]
    fn test_oauth2_require_knob_parses_and_defaults_off() {
        let dir = std::env::temp_dir();
        let off = dir.join(format!("dccf-h8-off-{}.yaml", std::process::id()));
        std::fs::write(
            &off,
            "dccf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n",
        )
        .unwrap();
        assert!(!super::oauth2_required(off.to_str().unwrap()));
        let on = dir.join(format!("dccf-h8-on-{}.yaml", std::process::id()));
        std::fs::write(&on, "dccf:\n  sbi:\n    oauth2:\n      require: true\n").unwrap();
        assert!(super::oauth2_required(on.to_str().unwrap()));
        let _ = std::fs::remove_file(off);
        let _ = std::fs::remove_file(on);
    }

    #[tokio::test]
    async fn test_oauth2_missing_token_rejected_401() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let (server, port) = start_server(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            client.get("/ndccf-datamanagement/v1/analytics-subscriptions"),
        )
        .await
        .expect("bounded")
        .expect("response");
        assert_eq!(resp.status, 401, "unauthenticated request must be 401");
        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn test_oauth2_wrong_audience_rejected_403() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let (server, port) = start_server(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let token = build_es256_token(&sk, "nrf-es256", "AMF", "ndccf-datamanagement");
        let req = SbiRequest::get("/ndccf-datamanagement/v1/analytics-subscriptions")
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

    #[tokio::test]
    async fn test_oauth2_valid_token_reaches_handler() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let (server, port) = start_server(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let token = build_es256_token(&sk, "nrf-es256", "DCCF", "ndccf-datamanagement");
        let req =
            SbiRequest::get("/ndccf-datamanagement/v1/analytics-subscriptions/does-not-exist")
                .with_header("Authorization", format!("Bearer {token}"));
        let resp = tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
            .await
            .expect("bounded")
            .expect("response");
        assert_ne!(resp.status, 401, "valid token must not be 401");
        assert_ne!(resp.status, 403, "valid token must not be 403");
        server.stop().await.expect("stop");
    }
}

// ---------------------------------------------------------------------------
// #112: Ndccf_DataManagement conformance and coordination
// ---------------------------------------------------------------------------
#[cfg(test)]
mod data_management_tests {
    use super::*;
    use std::sync::{Arc, Mutex as StdMutex};

    /// Serialises these tests: they share the process-global DCCF context (its
    /// subscription map and producer-subscription registry) and the coordination
    /// switch.
    ///
    /// The CRATE-WIDE lock from `context`, not a private one: `context::tests`
    /// mutates the same singleton, and `clear_subscriptions` below would otherwise
    /// wipe a subscription a `context::tests` case was mid-way through asserting
    /// on.
    use context::GLOBAL_TEST_LOCK as TEST_GUARD;

    /// #1909: the verified consumer these tests call the router as.
    const TEST_CONSUMER_1909: &str = "c0c0c0c0-1909-4000-8000-0000000000c0";

    /// #1909: the router as [`TEST_CONSUMER_1909`] unless the request already
    /// names a verified identity. Shadows the glob import, so the subscriptions
    /// these tests create are owned and manageable under either SBI profile; a
    /// test that needs an anonymous caller calls `super::dccf_request_handler`.
    async fn dccf_request_handler(mut req: SbiRequest) -> SbiResponse {
        if req.peer_cert_nf_instance_id.is_none() && req.oauth2_subject.is_none() {
            req.oauth2_subject = Some(TEST_CONSUMER_1909.to_string());
        }
        super::dccf_request_handler(req).await
    }

    /// #1785: also selects the Dev SBI profile, which every test here needs for its
    /// loopback-plaintext peers (the default is Production, whose peer clients
    /// speak TLS). `a_consumer_answering_404_loses_its_subscription_1747` relied on
    /// a sibling having set it: run alone, or first, its fan-out to the stand-in
    /// consumer failed and the subscription was never removed. Set and never
    /// reset, as the CONVENTIONS profile rule requires.
    fn init() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        dccf_context_init(256);
        profiles::clear();
        coordination::accept_without_producer_for_test();
    }

    /// Remove every subscription, so a test's assertions are about its own
    /// subscriptions and not whatever a sibling left behind. The context is
    /// process-global, and `GLOBAL` locks serialise but do not isolate.
    ///
    /// Releases each consumer's producer-subscription claim as well, as
    /// `handle_dm_unsubscribe` does: removing only the consumer record left the
    /// producer subscription behind, so whichever test took the lock next
    /// inherited it (`coordination_off_creates_no_producer_subscription` failed
    /// with a count of 1 when it ran after the coordination test). No remote
    /// DELETE is sent, since the loopback producer is already stopped by then.
    fn clear_subscriptions() {
        for id in context::dccf_context_subscription_ids() {
            dccf_context_remove_subscription(&id);
            dccf_context_release_producer_subs(&id);
        }
    }

    const ANALYTICS: &str = "/ndccf-datamanagement/v1/analytics-subscriptions";

    /// This DCCF's instance ID in these tests.
    const DCCF_ID: &str = "6b1d7e3c-0000-4000-8000-00000000dccf";

    fn subscribe_body(corr: &str, uri: &str, event: &str) -> String {
        serde_json::json!({
            "anaNotifCorrId": corr,
            "anaNotifUri": uri,
            "anaSub": {"eventSubscriptions": [{"event": event}]}
        })
        .to_string()
    }

    /// The sub id in a 201's `Location`.
    fn created_id(resp: &SbiResponse) -> String {
        resp.http
            .get_header("location")
            .expect("Location")
            .rsplit('/')
            .next()
            .unwrap()
            .to_string()
    }

    /// Hold a producer subscription on `producer` for consumer `sub_id`'s scope,
    /// as coordination does before its create (#1518), and return its token.
    fn claim_producer_token(sub_id: &str, producer: &str) -> String {
        let scope = dccf_context_get_subscription(sub_id).expect("stored").scope;
        match context::dccf_context_claim_producer_sub(sub_id, &scope, Some(producer)) {
            context::ProducerClaim::NeedsCreate { notify_token, .. } => {
                notify_token.as_str().to_string()
            }
            other => panic!("expected a fresh claim, got {other:?}"),
        }
    }

    /// The producer notify path for `token` (#1518).
    fn notify_path(token: &str) -> String {
        format!("{}/{token}", coordination::PRODUCER_NOTIFY_PREFIX)
    }

    fn post(path: &str, body: &str) -> SbiResponse {
        let req = SbiRequest::post(path).with_body(body.to_string(), "application/json");
        futures_lite_block_on(dccf_request_handler(req))
    }

    /// Minimal block_on: this crate has tokio but these handler calls need no
    /// reactor beyond what the runtime provides.
    fn futures_lite_block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(fut)
    }

    /// A loopback consumer that records the notification bodies it receives.
    async fn spawn_consumer() -> (SbiServer, u16, Arc<StdMutex<Vec<serde_json::Value>>>) {
        let seen: Arc<StdMutex<Vec<serde_json::Value>>> = Arc::new(StdMutex::new(Vec::new()));
        let sink = seen.clone();
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let server = SbiServer::on_listener(
            SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], port))),
            port_listener,
        );
        server
            .start(move |req: SbiRequest| {
                let sink = sink.clone();
                async move {
                    if let Some(body) = req.http.content.as_deref() {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
                            let kind = if v.get("anaNotifCorrId").is_some() {
                                "Ndccf_DataManagement_dccfAnalyticsNotification"
                            } else {
                                "Ndccf_DataManagement_dccfDataNotification"
                            };
                            nextgcore_sbi::test_support::assert_callback(&req, Some(kind));
                            sink.lock().unwrap_or_else(|e| e.into_inner()).push(v);
                        }
                    }
                    SbiResponse::no_content()
                }
            })
            .await
            .expect("consumer server start");
        (server, port, seen)
    }

    fn offered() -> OfferedServices {
        OfferedServices::new(true, None)
    }

    fn profile_of(offered: &OfferedServices) -> serde_json::Value {
        build_dccf_nf_profile(
            "dccf-test-instance",
            "10.45.0.12",
            7813,
            nextgcore_sbi::types::UriScheme::Http,
            offered,
        )
    }

    /// #392, #2904, #2907: the services under the names of TS 29.510
    /// Table 6.1.6.3.11-1, each with the consumers of TS 23.288 Table 8.1-1.
    #[test]
    fn the_profile_has_both_services_with_their_consumers() {
        let profile = profile_of(&offered());
        let services = profile["nfServices"].as_array().expect("nfServices");
        let consumers = |name: &str| {
            let service = services
                .iter()
                .find(|s| s["serviceName"] == name)
                .unwrap_or_else(|| panic!("{name} is not in {services:?}"));
            assert_eq!(service["ipEndPoints"][0]["port"], 7813, "{name}");
            service["allowedNfTypes"].clone()
        };
        let data = serde_json::json!([
            "NWDAF", "PCF", "NSSF", "AMF", "SMF", "NEF", "AF", "ADRF", "LMF", "UDM", "NRF", "DCCF",
            "SCP"
        ]);
        assert_eq!(consumers("ndccf-datamanagement"), data);
        assert_eq!(
            consumers("ndccf-contextmanagement"),
            serde_json::json!(["NWDAF", "ADRF", "SCP"])
        );
        assert_eq!(services.len(), 2);
        assert_eq!(profile["allowedNfTypes"], data, "the union");
    }

    /// #2897: with coordination off the DCCF has nothing to offer, and says so at
    /// the NRF. The arrays are left out, since neither may be empty.
    #[test]
    fn no_service_is_registered_while_coordination_is_off() {
        let off = OfferedServices::new(false, None);
        let profile = profile_of(&off);
        assert_eq!(profile.get("nfServices"), None);
        assert_eq!(profile.get("allowedNfTypes"), None);
        assert_eq!(profile["nfType"], "DCCF", "the NF itself is registered");
        assert!(build_dccf_nf_instance("id", "10.45.0.12", 7813, &off)
            .services
            .is_empty());
    }

    /// #2907: the key restricts the consumers of each service, and a list that would
    /// bar or admit someone by mistake is refused.
    #[test]
    fn the_configured_consumers_restrict_each_service() {
        let read = |list: &str| {
            let yaml = format!("dccf:\n  sbi:\n    nrf_profile:\n      allowed_nf_types: {list}\n");
            allowed_nf_types_from_config(&serde_yaml::from_str(&yaml).unwrap())
        };
        assert_eq!(
            allowed_nf_types_from_config(&serde_yaml::Value::Null),
            Ok(None)
        );

        let only = read("[NWDAF, AF]").unwrap().expect("a list");
        let profile = profile_of(&OfferedServices::new(true, Some(&only)));
        assert_eq!(
            profile["nfServices"][0]["allowedNfTypes"],
            serde_json::json!(["NWDAF", "AF"])
        );
        assert_eq!(
            profile["nfServices"][1]["allowedNfTypes"],
            serde_json::json!(["NWDAF"])
        );

        let only = read("[AF]").unwrap().expect("a list");
        let OfferedServices(services) = OfferedServices::new(true, Some(&only));
        assert_eq!(services.len(), 1, "no consumer of the other one is left");

        for bad in ["[]", "NWDAF", "[nwdaf]", "[NWDAF, 5]", "[UPF]"] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    /// #392: the typed self instance and the registered profile advertise the SAME
    /// surface.
    #[test]
    fn the_dccf_self_instance_matches_the_registered_profile() {
        let instance = build_dccf_nf_instance("dccf-test-instance", "10.45.0.12", 7813, &offered());
        let mut from_instance: Vec<String> =
            instance.services.iter().map(|s| s.name.clone()).collect();
        let mut from_profile: Vec<String> = profile_of(&offered())["nfServices"]
            .as_array()
            .expect("nfServices")
            .iter()
            .map(|s| s["serviceName"].as_str().unwrap_or_default().to_string())
            .collect();
        from_instance.sort();
        from_profile.sort();

        assert_eq!(from_instance, from_profile);
        assert_eq!(from_instance.len(), DCCF_SERVICES.len());
    }

    /// #112 acceptance: a conformant subscription receives its notifications, over a
    /// real connection: parse, store, key and deliver.
    #[test]
    fn a_conformant_subscription_receives_its_notifications() {
        // The consumer here is a loopback peer in clear. An `http` callback URI is
        // for a dev deployment only (#3666).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();

        futures_lite_block_on(async {
            let (consumer, port, seen) = spawn_consumer().await;

            let resp = dccf_request_handler(SbiRequest::post(ANALYTICS).with_body(
                subscribe_body("corr-A", &format!("http://127.0.0.1:{port}/cb"), "NF_LOAD"),
                "application/json",
            ))
            .await;
            assert_eq!(resp.status, 201);
            let token = claim_producer_token(&created_id(&resp), "amf-1");

            // A producer notification for the subscribed event, on its
            // subscription's token (#1518).
            let resp = dccf_request_handler(
                SbiRequest::post(notify_path(&token)).with_body(
                    serde_json::json!({
                        "subscriptionId": "prod-1",
                        "eventNotifications": [{"event": "NF_LOAD"}]
                    })
                    .to_string(),
                    "application/json",
                ),
            )
            .await;
            assert_eq!(resp.status, 204);

            // The fan-out POSTs are spawned, so wait for delivery.
            for _ in 0..50 {
                if !seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let delivered = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
            assert_eq!(
                delivered.len(),
                1,
                "the conformant consumer must be notified exactly once, got {delivered:?}"
            );

            // #3279: an NdccfAnalyticsSubscriptionNotification with the consumer's own ID.
            let notif = &delivered[0];
            assert_eq!(notif["anaNotifCorrId"], "corr-A");
            assert!(notif["timeStamp"].is_string());
            assert_eq!(
                notif["anaNotifications"],
                serde_json::json!([{
                    "subscriptionId": "prod-1", "eventNotifications": [{"event": "NF_LOAD"}]
                }])
            );
            assert_eq!(notif.as_object().unwrap().len(), 3);

            consumer.stop().await.expect("stop");
        });
        clear_subscriptions();
    }

    /// #112 acceptance: fan-out is keyed on the event — a notification for event
    /// A reaches only the consumer subscribed to A.
    ///
    /// The old fan-out returned every subscriber with a callback URI, so any
    /// consumer received every other consumer's collected data.
    #[test]
    fn fanout_is_keyed_on_the_subscribed_event() {
        // The consumer here is a loopback peer in clear. An `http` callback URI is
        // for a dev deployment only (#3666).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();

        futures_lite_block_on(async {
            let (consumer_a, port_a, seen_a) = spawn_consumer().await;
            let (consumer_b, port_b, seen_b) = spawn_consumer().await;

            let mut tokens = Vec::new();
            for (corr, port, event) in [
                ("corr-A", port_a, "NF_LOAD"),
                ("corr-B", port_b, "UE_MOBILITY"),
            ] {
                let resp = dccf_request_handler(SbiRequest::post(ANALYTICS).with_body(
                    subscribe_body(corr, &format!("http://127.0.0.1:{port}/cb"), event),
                    "application/json",
                ))
                .await;
                assert_eq!(resp.status, 201);
                tokens.push(claim_producer_token(&created_id(&resp), "amf-1"));
            }

            // A notification for NF_LOAD only, on A's producer subscription.
            dccf_request_handler(SbiRequest::post(notify_path(&tokens[0])).with_body(
                serde_json::json!({"eventNotifications": [{"event": "NF_LOAD"}]}).to_string(),
                "application/json",
            ))
            .await;

            for _ in 0..50 {
                if !seen_a.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // Give B a fair chance to be (wrongly) notified before asserting it
            // was not: an absence assertion checked too early passes for the
            // wrong reason.
            tokio::time::sleep(Duration::from_millis(150)).await;

            assert_eq!(
                seen_a.lock().unwrap_or_else(|e| e.into_inner()).len(),
                1,
                "consumer A subscribed to NF_LOAD and must receive it"
            );
            assert!(
                seen_b.lock().unwrap_or_else(|e| e.into_inner()).is_empty(),
                "consumer B subscribed to UE_MOBILITY and must NOT receive NF_LOAD data"
            );

            consumer_a.stop().await.expect("stop");
            consumer_b.stop().await.expect("stop");
        });
        clear_subscriptions();
    }

    /// #112 acceptance: every `required` / `oneOf` violation is a `400` with
    /// `application/problem+json`. A missing or unparseable body used to answer
    /// `201`.
    #[test]
    fn invalid_subscribe_bodies_are_rejected_with_problem_details() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();

        let sub = r#""anaSub":{"eventSubscriptions":[{"event":"NF_LOAD"}]}"#;
        let named = r#""anaNotifCorrId":"c","anaNotifUri":"http://c/cb""#;
        let cases = [
            (String::new(), "no body at all"),
            ("not json".to_string(), "unparseable"),
            ("{}".to_string(), "no attributes"),
            (
                format!(r#"{{"anaNotifUri":"http://c/cb",{sub}}}"#),
                "no anaNotifCorrId",
            ),
            (
                format!(r#"{{"anaNotifCorrId":"c",{sub}}}"#),
                "no anaNotifUri",
            ),
            (
                format!(r#"{{"notifCorrId":"c","notificURI":"http://c/cb",{sub}}}"#),
                "the names of Nnwdaf_DataManagement",
            ),
            (format!("{{{named}}}"), "no anaSub"),
            (format!(r#"{{{named},"anaSub":{{}}}}"#), "no event"),
            (
                format!(r#"{{{named},"dataSub":{{"amfDataSub":{{}}}}}}"#),
                "a data subscription in the analytics collection",
            ),
        ];
        for (body, why) in cases {
            let resp = post(ANALYTICS, &body);
            assert_eq!(resp.status, 400, "must be 400 for: {why}");
            assert_eq!(
                resp.http.get_header("content-type").map(String::as_str),
                Some("application/problem+json"),
                "a 400 must carry ProblemDetails for: {why}"
            );
            let problem: nextgcore_sbi::message::ProblemDetails =
                serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}"))
                    .expect("parses as ProblemDetails");
            assert_eq!(problem.status, Some(400));
        }
        clear_subscriptions();
    }

    /// #112 acceptance: the `201` carries the mandatory `Location` header and a
    /// body that is the resource.
    #[test]
    fn create_returns_location_and_the_spec_resource() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();

        let resp = post(
            ANALYTICS,
            &subscribe_body("corr-1", "http://consumer/cb", "NF_LOAD"),
        );
        assert_eq!(resp.status, 201);
        let location = resp
            .http
            .get_header("location")
            .cloned()
            .expect("Location is required: true in the yaml");
        assert!(
            location.starts_with(ANALYTICS),
            "Location must point at the individual resource, got {location}"
        );
        assert!(!location.rsplit('/').next().unwrap().is_empty());
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let sent: serde_json::Value =
            serde_json::from_str(&subscribe_body("corr-1", "http://consumer/cb", "NF_LOAD"))
                .unwrap();
        assert_eq!(created, sent);
        clear_subscriptions();
    }

    /// #112 acceptance: `PUT` updates the subscription (no longer `405`), and the
    /// change is seen in what the consumer receives: the scope is recomputed, not just
    /// the stored body.
    #[test]
    fn put_updates_the_subscription_and_its_scope() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();

        let resp = post(
            ANALYTICS,
            &subscribe_body("corr-1", "http://consumer/cb", "NF_LOAD"),
        );
        let sub_id = resp
            .http
            .get_header("location")
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();

        let put = SbiRequest::put(format!("{ANALYTICS}/{sub_id}")).with_body(
            subscribe_body("corr-2", "http://consumer/other", "UE_MOBILITY"),
            "application/json",
        );
        let resp = futures_lite_block_on(dccf_request_handler(put));
        assert_ne!(resp.status, 405, "PUT must be implemented");
        assert_eq!(resp.status, 200);

        // The scope moved with it: the subscription now matches UE_MOBILITY and no longer
        // NF_LOAD.
        let stored = dccf_context_get_subscription(&sub_id).expect("stored");
        assert!(stored.scope.events.contains("UE_MOBILITY"));
        assert!(
            !stored.scope.events.contains("NF_LOAD"),
            "the old event must not linger in the recomputed scope"
        );
        assert_eq!(stored.resource.notif_corr_id, "corr-2");
        assert_eq!(stored.resource.notif_uri, "http://consumer/other");

        // PUT on an unknown id is 404, not a create at a consumer-chosen id.
        let put = SbiRequest::put(format!("{ANALYTICS}/no-such-id")).with_body(
            subscribe_body("c", "http://c/cb", "NF_LOAD"),
            "application/json",
        );
        assert_eq!(futures_lite_block_on(dccf_request_handler(put)).status, 404);
        clear_subscriptions();
    }

    /// #112 acceptance (coordination): two consumers asking for the same
    /// `(events, target)` share ONE producer subscription.
    ///
    /// Runs against a loopback NRF (serving `GET
    /// /nnrf-nfm/v1/nf-instances/{id}`) and a loopback producer (counting
    /// `POST /nnwdaf-eventssubscription/v1/subscriptions`), so the discovery and the producer
    /// signalling are real HTTP, not a stubbed seam.
    #[test]
    fn overlapping_consumers_share_one_producer_subscription() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        // A plaintext NRF: the dev profile, or #1617's NRF client dials https.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        init();
        clear_subscriptions();

        futures_lite_block_on(async {
            // Producer: counts the subscriptions created on it.
            let created = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counter = created.clone();
            let bodies: Arc<StdMutex<Vec<serde_json::Value>>> = Arc::default();
            let seen_bodies = bodies.clone();
            let (producer_listener, producer_addr) =
                nextgcore_sbi::test_support::bound_listener().into_parts();
            let producer_port = producer_addr.port();
            let producer = SbiServer::on_listener(
                SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], producer_port))),
                producer_listener,
            );
            producer
                .start(move |req: SbiRequest| {
                    let counter = counter.clone();
                    let seen_bodies = seen_bodies.clone();
                    async move {
                        if req.header.method == "POST" {
                            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if let Some(b) = req
                                .http
                                .content
                                .as_deref()
                                .and_then(|c| serde_json::from_str(c).ok())
                            {
                                seen_bodies
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push(b);
                            }
                            return SbiResponse::created()
                                .with_header("Location", "http://producer/sub/1");
                        }
                        SbiResponse::no_content()
                    }
                })
                .await
                .expect("producer start");

            // NRF: answers the NF profile retrieval with an event-exposure service
            // pointing at the producer above.
            let (nrf_listener, nrf_addr) =
                nextgcore_sbi::test_support::bound_listener().into_parts();
            let nrf_port = nrf_addr.port();
            let nrf = SbiServer::on_listener(
                SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], nrf_port))),
                nrf_listener,
            );
            nrf.start(move |_req: SbiRequest| async move {
                SbiResponse::ok()
                    .with_json_body(&serde_json::json!({
                        "nfInstanceId": "amf-1",
                        "nfType": "AMF",
                        "nfStatus": "REGISTERED",
                        "nfServices": [{
                            "serviceInstanceId": "amf-evts-1",
                            "serviceName": "nnwdaf-eventssubscription",
                            "scheme": "http",
                            "ipEndPoints": [
                                {"ipv4Address": "127.0.0.1", "port": producer_port}
                            ]
                        }]
                    }))
                    .unwrap_or_else(|_| SbiResponse::ok())
            })
            .await
            .expect("nrf start");

            coordination::set_coordination_for_test(Some(coordination::CoordinationConfig {
                nrf_uri: format!("http://127.0.0.1:{nrf_port}"),
                own_api_root: "http://dccf".to_string(),
                nf_instance_id: DCCF_ID.to_string(),
            }));

            // Two consumers, same event and same target NF.
            let body = |corr: &str| {
                serde_json::json!({
                    "anaNotifCorrId": corr,
                    "anaNotifUri": "http://consumer/cb",
                    "targetNfId": "amf-1",
                    "anaSub": {"eventSubscriptions": [{"event": "UE_MOBILITY"}]}
                })
                .to_string()
            };
            for corr in ["corr-1", "corr-2"] {
                let resp = dccf_request_handler(
                    SbiRequest::post(ANALYTICS).with_body(body(corr), "application/json"),
                )
                .await;
                assert_eq!(resp.status, 201);
            }

            assert_eq!(
                created.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "the second consumer must REUSE the producer subscription, not create a second"
            );
            assert_eq!(
                dccf_context_producer_sub_count(),
                1,
                "one producer subscription for the shared scope"
            );

            // #1518: the producer is handed a notificationURI carrying that
            // subscription's token, which names the producer it was created on.
            let uri = bodies.lock().unwrap_or_else(|e| e.into_inner())[0]["notificationURI"]
                .as_str()
                .expect("notificationURI")
                .to_string();
            let token = uri
                .strip_prefix(&format!(
                    "http://dccf{}/",
                    coordination::PRODUCER_NOTIFY_PREFIX
                ))
                .unwrap_or_else(|| panic!("tokened notificationURI, got {uri}"));
            assert!(token.len() >= 32 && !token.contains('/'), "{uri}");
            assert_eq!(
                context::dccf_context_producer_for_token(token).as_deref(),
                Some("amf-1")
            );
            assert!(
                !nextgcore_sbi::log_redact::redact_callback_tokens(&uri).contains(token),
                "the token must never reach a log"
            );

            coordination::set_coordination_for_test(None);
            producer.stop().await.expect("stop");
            nrf.stop().await.expect("stop");
        });
        clear_subscriptions();
        assert_eq!(
            dccf_context_producer_sub_count(),
            0,
            "clearing must release the producer subscription too, or the next \
             test inherits it"
        );
    }

    /// #2897: with coordination off nothing could ever be delivered, so neither a
    /// subscription nor a collection profile is accepted, and nothing is kept.
    #[test]
    fn coordination_off_accepts_nothing() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();
        coordination::set_coordination_for_test(None);
        for path in [
            ANALYTICS,
            "/ndccf-datamanagement/v1/data-subscriptions",
            profiles::PROFILES_PATH,
        ] {
            assert_eq!(post(path, &targeted_body("corr-1")).status, 501, "{path}");
        }
        assert_eq!(dccf_context_subscription_count(), 0);
        assert_eq!(dccf_context_producer_sub_count(), 0);
        assert!(profiles::registered_nfs().is_empty());
    }

    /// Wait for a spawned fan-out to land, then give stragglers a fair chance so
    /// an absence assertion is not checked too early.
    async fn settle(seen: &StdMutex<Vec<serde_json::Value>>, want: usize) {
        for _ in 0..50 {
            if seen.lock().unwrap_or_else(|e| e.into_inner()).len() >= want {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    /// #1518: producer data is acted on only on the token of a producer
    /// subscription this DCCF holds. Any other token, and the token-less
    /// `/notify` of earlier builds, is 404 and nothing is fanned out.
    ///
    /// REVERT-VERIFIED: with any non-empty token taken as held (the lookups in
    /// `context` no longer comparing it), this test and the other #1518 fan-out
    /// and exemption tests fail.
    #[test]
    fn producer_data_is_acted_on_only_on_a_held_token_1518() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();

        futures_lite_block_on(async {
            let (consumer, port, seen) = spawn_consumer().await;
            let resp = dccf_request_handler(SbiRequest::post(ANALYTICS).with_body(
                subscribe_body("corr-A", &format!("http://127.0.0.1:{port}/cb"), "NF_LOAD"),
                "application/json",
            ))
            .await;
            assert_eq!(resp.status, 201);
            let token = claim_producer_token(&created_id(&resp), "amf-1");
            let notif =
                serde_json::json!({"eventNotifications": [{"event": "NF_LOAD"}]}).to_string();
            let send = |path: String| {
                dccf_request_handler(
                    SbiRequest::post(path).with_body(notif.clone(), "application/json"),
                )
            };

            assert_eq!(
                send(notify_path("0123456789abcdef0123456789abcdef"))
                    .await
                    .status,
                404,
                "a token no producer subscription holds"
            );
            // #1755: with SUBSCRIPTION_NOT_FOUND (TS 29.500 Table 5.2.7.2-1), so the
            // producer terminates the subscription rather than retrying.
            let refused = send(notify_path("0123456789abcdef0123456789abcdef")).await;
            assert!(
                refused
                    .http
                    .content
                    .as_deref()
                    .is_some_and(|b| b.contains("\"SUBSCRIPTION_NOT_FOUND\"")),
                "the 404 names SUBSCRIPTION_NOT_FOUND: {:?}",
                refused.http.content
            );
            assert_eq!(
                send("/ndccf-datamanagement/v1/notify".to_string())
                    .await
                    .status,
                404,
                "the token-less route is gone"
            );
            settle(&seen, 1).await;
            assert!(
                seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty(),
                "nothing may be fanned out on a refused notification"
            );

            assert_eq!(send(notify_path(&token)).await.status, 204);
            settle(&seen, 1).await;
            assert_eq!(seen.lock().unwrap_or_else(|e| e.into_inner()).len(), 1);

            // Once its last consumer leaves, the token is no longer held.
            let id = context::dccf_context_subscription_ids()[0].clone();
            assert!(remove_consumer_subscription(&id).await);
            assert_eq!(send(notify_path(&token)).await.status, 404);

            consumer.stop().await.expect("stop");
        });
        clear_subscriptions();
    }

    /// #1518: a notification on one producer subscription's token reaches only
    /// that subscription's consumers, even when another consumer's scope matches
    /// it too. Before, every consumer whose scope matched was sent it.
    #[test]
    fn a_token_fans_out_only_to_its_own_consumers_1518() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();

        futures_lite_block_on(async {
            let (consumer_a, port_a, seen_a) = spawn_consumer().await;
            let (consumer_b, port_b, seen_b) = spawn_consumer().await;
            let mut tokens = Vec::new();
            for (corr, port, event) in [
                ("corr-A", port_a, "NF_LOAD"),
                ("corr-B", port_b, "UE_MOBILITY"),
            ] {
                let resp = post_async(&subscribe_body(
                    corr,
                    &format!("http://127.0.0.1:{port}/cb"),
                    event,
                ))
                .await;
                tokens.push(claim_producer_token(&created_id(&resp), "amf-1"));
            }

            // Both events, so B's scope matches as well as A's.
            let resp = dccf_request_handler(
                SbiRequest::post(notify_path(&tokens[0])).with_body(
                    serde_json::json!({"eventNotifications": [
                        {"event": "NF_LOAD"}, {"event": "UE_MOBILITY"}
                    ]})
                    .to_string(),
                    "application/json",
                ),
            )
            .await;
            assert_eq!(resp.status, 204);
            settle(&seen_a, 1).await;
            assert_eq!(seen_a.lock().unwrap_or_else(|e| e.into_inner()).len(), 1);
            assert!(
                seen_b.lock().unwrap_or_else(|e| e.into_inner()).is_empty(),
                "B's data comes on B's producer subscription, not A's"
            );

            consumer_a.stop().await.expect("stop");
            consumer_b.stop().await.expect("stop");
        });
        clear_subscriptions();
    }

    async fn post_async(body: &str) -> SbiResponse {
        let resp = dccf_request_handler(
            SbiRequest::post(ANALYTICS).with_body(body.to_string(), "application/json"),
        )
        .await;
        assert_eq!(resp.status, 201);
        resp
    }

    /// #1518: on an OAuth2-required listener the producer notify route is admitted
    /// without a bearer only on a held token AND a verified certificate of the
    /// producer NF instance that subscription was created on. Producer
    /// subscriptions can be read back by the producer's other consumers, so the
    /// token alone is not enough.
    ///
    /// REVERT-VERIFIED: with the exemption admitting on a held token whatever the
    /// certificate names, the other instance's certificate is admitted.
    #[test]
    fn the_notify_route_admits_only_the_subscriptions_producer_1518() {
        use nextgcore_sbi::callback_auth::VerifiedPeer;
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();

        let producer = "4e3c1518-0000-4000-8000-0000000000dc";
        let resp = post(
            ANALYTICS,
            &subscribe_body("corr-1", "http://consumer/cb", "NF_LOAD"),
        );
        let token = claim_producer_token(&created_id(&resp), producer);
        let exemptions = oauth2_callback_exemptions();
        let admits = |path: String, id: Option<&str>| {
            let peer = id.map(|id| VerifiedPeer {
                nf_instance_id: id.to_string(),
                nf_types: vec!["AMF".to_string()],
            });
            futures_lite_block_on(nextgcore_sbi::callback_auth::admits_without_bearer_from(
                &exemptions,
                "POST",
                &path,
                peer.as_ref(),
            ))
        };

        assert!(admits(notify_path(&token), Some(producer)));
        assert!(
            admits(
                notify_path(&token),
                Some("urn:uuid:4E3C1518-0000-4000-8000-0000000000DC")
            ),
            "the certificate's urn:uuid: form, in any case"
        );
        assert!(!admits(
            notify_path(&token),
            Some("4e3c1518-0000-4000-8000-0000000000ee")
        ));
        assert!(!admits(notify_path(&token), Some("")));
        assert!(!admits(notify_path(&token), None), "no certificate");
        assert!(!admits(
            notify_path("0123456789abcdef0123456789abcdef"),
            Some(producer)
        ));
        assert!(!admits(
            "/ndccf-datamanagement/v1/notify".to_string(),
            Some(producer)
        ));

        // Real HTTP: an OAuth2-required listener with an empty JWKS and the
        // exemption. Plaintext carries no certificate, so the held token is 401 as
        // well as the forged one, the token-less route and a service request.
        let got = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
                let mut cfg = SbiServerConfig::new(addr)
                    .with_oauth2_callback_exemptions(oauth2_callback_exemptions());
                cfg.require_oauth2 = true;
                cfg.oauth2_jwks = Some(serde_json::json!({"keys": []}));
                let server = SbiServer::on_listener(cfg, listener);
                server.start(dccf_request_handler).await.expect("start");
                let client = SbiClient::with_host_port("127.0.0.1", addr.port());
                let mut got = Vec::new();
                for path in [
                    notify_path(&token),
                    notify_path("0123456789abcdef0123456789abcdef"),
                    "/ndccf-datamanagement/v1/notify".to_string(),
                    ANALYTICS.to_string(),
                ] {
                    let req = SbiRequest::post(path.clone())
                        .with_body("{}".to_string(), "application/json");
                    let status =
                        tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
                            .await
                            .expect("bounded")
                            .expect("response")
                            .status;
                    got.push((path, status));
                }
                server.stop().await.ok();
                got
            });
        for (path, status) in got {
            assert_eq!(status, 401, "{path}");
        }
        clear_subscriptions();
    }

    /// A fresh claim for consumer `sub_id`'s scope on `producer`: its token and seq.
    fn claim(sub_id: &str, producer: &str) -> (String, u64) {
        let scope = dccf_context_get_subscription(sub_id).expect("stored").scope;
        match context::dccf_context_claim_producer_sub(sub_id, &scope, Some(producer)) {
            context::ProducerClaim::NeedsCreate {
                notify_token,
                claim_seq,
            } => (notify_token.as_str().to_string(), claim_seq),
            other => panic!("expected a fresh claim, got {other:?}"),
        }
    }

    /// A consumer subscription to NF_LOAD with no producer signalling: its id and
    /// scope.
    fn consumer() -> (String, data_mgmt::SubscriptionScope) {
        let resp = post(
            ANALYTICS,
            &subscribe_body("corr-1", "http://consumer/cb", "NF_LOAD"),
        );
        let id = created_id(&resp);
        let scope = dccf_context_get_subscription(&id).unwrap().scope;
        (id, scope)
    }

    /// #1518: a producer subscription is held from the claim, so its token is
    /// admitted before the 201 arrives; a concurrent claim reuses it; a failed
    /// create forgets it and its token; a create that lands after every consumer
    /// left is not recorded (the caller deletes it).
    #[test]
    fn an_in_flight_producer_subscription_is_held_and_released_1518() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();

        let (id, scope) = consumer();
        let (token, seq) = claim(&id, "amf-1");
        assert_eq!(
            context::dccf_context_producer_for_token(&token).as_deref(),
            Some("amf-1"),
            "in flight, already held"
        );
        assert!(matches!(
            context::dccf_context_claim_producer_sub("other", &scope, Some("amf-1")),
            context::ProducerClaim::Reused { .. }
        ));
        assert!(matches!(
            context::dccf_context_claim_producer_sub(
                "x",
                &data_mgmt::SubscriptionScope::default(),
                None
            ),
            context::ProducerClaim::NoProducer
        ));

        // A failed create forgets it, and names who relied on it.
        let mut left = context::dccf_context_abandon_producer_sub(&scope, seq);
        left.sort();
        let mut want = vec![id.clone(), "other".to_string()];
        want.sort();
        assert_eq!(left, want);
        assert!(context::dccf_context_producer_for_token(&token).is_none());

        // Every consumer leaves while the create is in flight.
        let (token, seq) = claim(&id, "amf-1");
        let orphaned = dccf_context_release_producer_subs(&id);
        assert!(
            matches!(orphaned.as_slice(), [one] if one.resource_uri.is_none()),
            "deleted when its create lands"
        );
        assert!(!context::dccf_context_record_producer_sub(
            &scope,
            seq,
            "http://producer/sub/1".to_string()
        ));
        assert!(context::dccf_context_producer_for_token(&token).is_none());
        clear_subscriptions();
    }

    /// #1747 review (R7 probe): an old claim's late abandon does not remove a newer
    /// claim of the same scope.
    ///
    /// REVERT-VERIFIED: with abandon keyed on the scope alone, B's claim is removed.
    #[test]
    fn r7_stale_abandon_hits_newer_claim() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();
        let (id, scope) = consumer();
        let (_, a) = claim(&id, "amf-1");
        assert_eq!(
            dccf_context_release_producer_subs(&id).len(),
            1,
            "A released"
        );
        let (token_b, b) = claim(&id, "amf-1");
        assert_ne!(a, b);
        assert!(context::dccf_context_abandon_producer_sub(&scope, a).is_empty());
        assert!(
            context::dccf_context_producer_for_token(&token_b).is_some(),
            "B's in-flight claim stays"
        );
        assert!(context::dccf_context_record_producer_sub(
            &scope,
            b,
            "http://producer/sub/b".to_string()
        ));
        clear_subscriptions();
    }

    /// #1747 review (R7 probe): an old claim's late 201 does not bind to a newer
    /// claim of the same scope; it is refused, so its creator deletes it.
    ///
    /// REVERT-VERIFIED: with record keyed on the scope alone, X's 201 is recorded on
    /// Y's entry.
    #[test]
    fn r7_stale_record_binds_newer_claim() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();
        let (id, scope) = consumer();
        let (_, x) = claim(&id, "amf-1");
        assert_eq!(
            dccf_context_release_producer_subs(&id).len(),
            1,
            "X released"
        );
        let (_, y) = claim(&id, "amf-1");
        assert!(!context::dccf_context_record_producer_sub(
            &scope,
            x,
            "http://producer/sub/x".to_string()
        ));
        let held = dccf_context_release_producer_subs(&id)
            .pop()
            .expect("Y held");
        assert_eq!(held.claim_seq, y);
        assert!(held.resource_uri.is_none(), "X's resource is not Y's");
        clear_subscriptions();
    }

    /// A loopback server answering with `handler`, recording each request's method
    /// and path.
    async fn stub<F, Fut>(handler: F) -> (SbiServer, u16, Arc<StdMutex<Vec<(String, String)>>>)
    where
        F: Fn(SbiRequest) -> Fut + Send + Sync + Clone + 'static,
        Fut: std::future::Future<Output = SbiResponse> + Send + 'static,
    {
        let seen: Arc<StdMutex<Vec<(String, String)>>> = Arc::default();
        let sink = seen.clone();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = addr.port();
        let server = SbiServer::on_listener(
            SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], port))),
            listener,
        );
        server
            .start(move |req: SbiRequest| {
                let (sink, handler) = (sink.clone(), handler.clone());
                async move {
                    sink.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((req.header.method.clone(), req.header.uri.clone()));
                    handler(req).await
                }
            })
            .await
            .expect("stub start");
        (server, port, seen)
    }

    /// An NRF answering every NF profile retrieval with an event-exposure service
    /// on `producer_port`.
    async fn nrf_for(producer_port: u16) -> (SbiServer, u16) {
        let (nrf, port, _) = stub(move |_req| async move {
            SbiResponse::ok()
                .with_json_body(&serde_json::json!({
                    "nfInstanceId": "amf-1",
                    "nfType": "AMF",
                    "nfStatus": "REGISTERED",
                    "nfServices": [{
                        "serviceInstanceId": "amf-evts-1",
                        "serviceName": "nnwdaf-eventssubscription",
                        "scheme": "http",
                        "ipEndPoints": [{"ipv4Address": "127.0.0.1", "port": producer_port}]
                    }]
                }))
                .unwrap_or_else(|_| SbiResponse::ok())
        })
        .await;
        (nrf, port)
    }

    fn coordinate_via(nrf_port: u16) {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        coordination::set_coordination_for_test(Some(coordination::CoordinationConfig {
            nrf_uri: format!("http://127.0.0.1:{nrf_port}"),
            own_api_root: "http://dccf".to_string(),
            nf_instance_id: DCCF_ID.to_string(),
        }));
    }

    /// A consumer subscription naming producer amf-1, so coordination claims.
    fn targeted_body(corr: &str) -> String {
        serde_json::json!({
            "anaNotifCorrId": corr,
            "anaNotifUri": "http://consumer/cb",
            "targetNfId": "amf-1",
            "anaSub": {"eventSubscriptions": [{"event": "UE_MOBILITY"}]}
        })
        .to_string()
    }

    fn targeted_scope() -> data_mgmt::SubscriptionScope {
        let body = serde_json::from_str(&targeted_body("c")).expect("body");
        let sub = data_mgmt::DataManagementSubsc::parse(Collection::Analytics, &body).unwrap();
        data_mgmt::SubscriptionScope::from_subsc(&sub)
    }

    /// #1747 review (R7 probe, MAJOR): a consumer subscribe cancelled while its
    /// producer create is in flight (its client went away) abandons the claim, so
    /// the next consumer of the scope creates a producer subscription instead of
    /// reusing one that is never made.
    ///
    /// #1808: the cancelled subscribe is rolled back, which releases its claim at
    /// once, so the scope is free for the next consumer before the create fails.
    ///
    /// REVERT-VERIFIED (#1808): with `SubscribeRollback` disarmed, the claim stays
    /// held after the cancel ("the cancelled subscribe's claim is released"). The
    /// abandon-on-failure that #1747 added here is now guarded by
    /// `a_failed_create_is_abandoned_on_every_path_1747`: a cancelled subscribe no
    /// longer reaches it with a claim still held.
    #[test]
    fn r7_cancelled_create_wedges_scope() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();
        futures_lite_block_on(async {
            // An NRF that accepts the connection and never answers.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let nrf_port = listener.local_addr().unwrap().port();
            let hold = tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((sock, _)) = listener.accept().await {
                    held.push(sock);
                }
            });
            coordinate_via(nrf_port);
            let task = tokio::spawn(dccf_request_handler(
                SbiRequest::post(ANALYTICS).with_body(targeted_body("corr-1"), "application/json"),
            ));
            let scope = targeted_scope();
            for _ in 0..100 {
                if context::dccf_context_holds_producer_sub(&scope) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                context::dccf_context_holds_producer_sub(&scope),
                "in flight"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            // #1808: the cancelled subscribe is rolled back, and with it its claim, so
            // the scope is free at once; its create still runs on its own task (#1755)
            // and deletes what it made when it completes.
            assert!(
                eventually(|| !context::dccf_context_holds_producer_sub(&scope)).await,
                "the cancelled subscribe's claim is released"
            );
            // The NRF drops its connections: discovery fails, and the task abandons.
            hold.abort();
            for _ in 0..300 {
                if !context::dccf_context_holds_producer_sub(&scope) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                !context::dccf_context_holds_producer_sub(&scope),
                "abandoned when the create fails"
            );
            assert!(matches!(
                context::dccf_context_claim_producer_sub("next", &scope, Some("amf-1")),
                context::ProducerClaim::NeedsCreate { .. }
            ));
            dccf_context_release_producer_subs("next");
            coordination::set_coordination_for_test(None);
        });
        clear_subscriptions();
    }

    /// #1755: a producer that holds a create's 201 until `release`, signalling
    /// `arrived` when the POST lands. DELETEs are answered 204. Every request is
    /// recorded.
    async fn holding_producer() -> (
        SbiServer,
        u16,
        Arc<StdMutex<Vec<(String, String)>>>,
        Arc<tokio::sync::Notify>,
        Arc<tokio::sync::Notify>,
    ) {
        let arrived = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let location: Arc<StdMutex<String>> = Arc::default();
        let (a, r, loc) = (arrived.clone(), release.clone(), location.clone());
        let (producer, port, seen) = stub(move |req: SbiRequest| {
            let (a, r, loc) = (a.clone(), r.clone(), loc.clone());
            async move {
                if req.header.method == "POST" {
                    a.notify_one();
                    r.notified().await;
                    let l = loc.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    return SbiResponse::created().with_header("Location", l);
                }
                SbiResponse::no_content()
            }
        })
        .await;
        *location.lock().unwrap_or_else(|e| e.into_inner()) =
            format!("http://127.0.0.1:{port}/nnwdaf-eventssubscription/v1/subscriptions/held");
        (producer, port, seen, arrived, release)
    }

    /// Start a targeted consumer subscribe and cancel it once the producer holds its
    /// create: the consumer's client went away mid-POST. Returns the consumer's id.
    async fn subscribe_then_cancel_mid_post(arrived: &tokio::sync::Notify) -> String {
        let task = tokio::spawn(dccf_request_handler(
            SbiRequest::post(ANALYTICS).with_body(targeted_body("corr-1755"), "application/json"),
        ));
        tokio::time::timeout(Duration::from_secs(5), arrived.notified())
            .await
            .expect("the producer receives the create");
        let id = context::dccf_context_subscription_ids()[0].clone();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        id
    }

    /// Wait (bounded) until `cond` holds.
    async fn eventually(mut cond: impl FnMut() -> bool) -> bool {
        for _ in 0..300 {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        cond()
    }

    /// #1808, #1755 (failure-path check 3, cancellation after a side effect): a
    /// consumer subscribe cancelled while the producer holds its 201 never answered
    /// the consumer, which so never learned its resource URI. The stored consumer
    /// subscription is rolled back at once, and the producer subscription it claimed
    /// is deleted when the producer's late 201 arrives, so neither is orphaned. A
    /// later unsubscribe of that id finds nothing.
    ///
    /// REVERT-VERIFIED: with `SubscribeRollback` disarmed at once, the consumer
    /// subscription outlives the cancelled request ("rolled back") and no DELETE
    /// reaches the producer; with the create awaited inline again (#1755), the late
    /// 201 is never read and the producer sees no DELETE.
    #[test]
    fn a_subscribe_cancelled_mid_post_is_rolled_back_and_its_late_201_deleted_1808() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();
        futures_lite_block_on(async {
            let (producer, producer_port, seen, arrived, release) = holding_producer().await;
            let (nrf, nrf_port) = nrf_for(producer_port).await;
            coordinate_via(nrf_port);
            let scope = targeted_scope();
            let id = subscribe_then_cancel_mid_post(&arrived).await;
            assert!(
                eventually(|| !dccf_context_has_subscription(&id)).await,
                "the cancelled subscribe is rolled back"
            );

            release.notify_one();
            let deleted = eventually(|| {
                seen.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .any(|(m, p)| m == "DELETE" && p.ends_with("/subscriptions/held"))
            })
            .await;
            assert!(
                deleted,
                "the late 201 is deleted: {:?}",
                seen.lock().unwrap()
            );
            assert!(!context::dccf_context_holds_producer_sub(&scope));
            assert!(
                !remove_consumer_subscription(&id).await,
                "nothing is left to unsubscribe"
            );
            coordination::set_coordination_for_test(None);
            producer.stop().await.ok();
            nrf.stop().await.ok();
        });
        clear_subscriptions();
    }

    /// **#1822 item 5 (#1808).** A consumer subscribe cancelled mid-POST is rolled
    /// back, but when ANOTHER consumer reused its in-flight claim first, the claim
    /// is still held when the producer's late 201 arrives: the 201 is recorded for
    /// the remaining consumer, not deleted, and that consumer's unsubscribe is what
    /// finally deletes it at the producer.
    #[test]
    fn a_late_201_is_kept_for_the_consumer_that_reused_the_claim_1822() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();
        futures_lite_block_on(async {
            let (producer, producer_port, seen, arrived, release) = holding_producer().await;
            let (nrf, nrf_port) = nrf_for(producer_port).await;
            coordinate_via(nrf_port);
            let scope = targeted_scope();
            let deletes = || {
                seen.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .filter(|(m, p)| m == "DELETE" && p.ends_with("/subscriptions/held"))
                    .count()
            };

            // Consumer A claims the scope; the producer holds its create.
            let a = tokio::spawn(dccf_request_handler(
                SbiRequest::post(ANALYTICS).with_body(targeted_body("corr-a"), "application/json"),
            ));
            tokio::time::timeout(Duration::from_secs(5), arrived.notified())
                .await
                .expect("the producer receives A's create");
            let a_id = context::dccf_context_subscription_ids()[0].clone();

            // Consumer B reuses the in-flight claim.
            let b = tokio::spawn(dccf_request_handler(
                SbiRequest::post(ANALYTICS).with_body(targeted_body("corr-b"), "application/json"),
            ));
            assert!(eventually(|| dccf_context_subscription_count() == 2).await);
            let b_id = context::dccf_context_subscription_ids()
                .into_iter()
                .find(|id| *id != a_id)
                .expect("B's id");
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!b.is_finished(), "B waits for the create it reuses");

            // A's client goes away: A is rolled back, B keeps the claim.
            a.abort();
            assert!(a.await.unwrap_err().is_cancelled());
            assert!(
                eventually(|| !dccf_context_has_subscription(&a_id)).await,
                "the cancelled subscribe is rolled back"
            );
            assert!(dccf_context_has_subscription(&b_id));

            release.notify_one();
            assert!(
                eventually(|| context::dccf_context_producer_resource(&scope).is_some()).await,
                "the late 201 is recorded for B"
            );
            assert_eq!(b.await.expect("joined").status, 201);
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(deletes(), 0, "and not deleted: {:?}", seen.lock().unwrap());

            assert!(remove_consumer_subscription(&b_id).await);
            assert!(
                eventually(|| deletes() == 1).await,
                "B's unsubscribe deletes it at the producer: {:?}",
                seen.lock().unwrap()
            );
            assert!(!context::dccf_context_holds_producer_sub(&scope));
            coordination::set_coordination_for_test(None);
            producer.stop().await.ok();
            nrf.stop().await.ok();
        });
        clear_subscriptions();
    }

    /// #1808: a subscribe that answers is not rolled back (the guard is disarmed
    /// before the 201), with coordination on and a producer that answers at once.
    #[test]
    fn an_answered_subscribe_is_kept_1808() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();
        futures_lite_block_on(async {
            let (producer, producer_port, _seen) = stub(|_req: SbiRequest| async move {
                SbiResponse::created().with_header("Location", "http://127.0.0.1:9/s/1")
            })
            .await;
            let (nrf, nrf_port) = nrf_for(producer_port).await;
            coordinate_via(nrf_port);
            let resp = dccf_request_handler(
                SbiRequest::post(ANALYTICS)
                    .with_body(targeted_body("corr-1808"), "application/json"),
            )
            .await;
            assert_eq!(resp.status, 201);
            let id = context::dccf_context_subscription_ids()[0].clone();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(dccf_context_has_subscription(&id), "kept after its 201");
            assert!(remove_consumer_subscription(&id).await);
            coordination::set_coordination_for_test(None);
            producer.stop().await.ok();
            nrf.stop().await.ok();
        });
        clear_subscriptions();
    }

    /// #1747 review MINOR: coordination abandons its claim on every failed path:
    /// discovery fails, the producer advertises no event exposure, and the producer
    /// refuses the create.
    ///
    /// REVERT-VERIFIED: with the guard never abandoning, the claim survives each.
    #[test]
    fn a_failed_create_is_abandoned_on_every_path_1747() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();
        futures_lite_block_on(async {
            let scope = targeted_scope();
            let (refusing, refusing_port, refused) = stub(|_req| async move {
                nextgcore_sbi::server::send_error(500, "Internal", "no", None)
            })
            .await;
            let (nrf_ok, nrf_ok_port) = nrf_for(refusing_port).await;
            let (nrf_404, nrf_404_port, _) =
                stub(|_req| async move { send_not_found("no such NF", None) }).await;
            let (nrf_bare, nrf_bare_port, _) = stub(|_req| async move {
                SbiResponse::ok()
                    .with_json_body(&serde_json::json!({
                        "nfInstanceId": "amf-1", "nfType": "AMF",
                        "nfServices": [{"serviceName": "namf-comm"}]
                    }))
                    .unwrap_or_else(|_| SbiResponse::ok())
            })
            .await;
            for (nrf_port, status, why) in [
                (nrf_404_port, 400, "discovery fails"),
                (nrf_bare_port, 400, "no event-exposure service"),
                (nrf_ok_port, 502, "the producer refuses"),
            ] {
                coordinate_via(nrf_port);
                let resp = dccf_request_handler(
                    SbiRequest::post(ANALYTICS)
                        .with_body(targeted_body("corr-1"), "application/json"),
                )
                .await;
                // #2899: refused, and nothing is kept.
                assert_eq!(resp.status, status, "{why}");
                assert_eq!(dccf_context_subscription_count(), 0, "{why}");
                assert!(
                    !context::dccf_context_holds_producer_sub(&scope),
                    "{why}: the claim is abandoned"
                );
            }
            assert!(
                refused
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .any(|(m, _)| m == "POST"),
                "the producer was asked"
            );
            coordination::set_coordination_for_test(None);
            for s in [refusing, nrf_ok, nrf_404, nrf_bare] {
                s.stop().await.ok();
            }
        });
        clear_subscriptions();
    }

    /// #1747 review MINOR: a producer create that lands after every consumer of its
    /// claim left is deleted at the producer, not recorded.
    ///
    /// REVERT-VERIFIED: without the delete when record answers `false`, the
    /// producer sees no DELETE.
    #[test]
    fn a_create_landing_after_its_consumers_left_is_deleted_1747() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();
        futures_lite_block_on(async {
            let location: Arc<StdMutex<String>> = Arc::default();
            let loc = location.clone();
            let (producer, producer_port, seen) = stub(move |req: SbiRequest| {
                let loc = loc.clone();
                async move {
                    if req.header.method == "POST" {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        let l = loc.lock().unwrap_or_else(|e| e.into_inner()).clone();
                        return SbiResponse::created().with_header("Location", l);
                    }
                    SbiResponse::no_content()
                }
            })
            .await;
            *location.lock().unwrap() = format!(
                "http://127.0.0.1:{producer_port}/nnwdaf-eventssubscription/v1/subscriptions/late"
            );
            let (nrf, nrf_port) = nrf_for(producer_port).await;
            coordinate_via(nrf_port);
            let scope = targeted_scope();
            let task = tokio::spawn(dccf_request_handler(
                SbiRequest::post(ANALYTICS).with_body(targeted_body("corr-1"), "application/json"),
            ));
            for _ in 0..100 {
                if context::dccf_context_holds_producer_sub(&scope) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // The subscription goes while the create is in flight: no 201 for it.
            let id = context::dccf_context_subscription_ids()[0].clone();
            assert!(remove_consumer_subscription(&id).await);
            assert_eq!(task.await.expect("joined").status, 500);
            let mut deleted = false;
            for _ in 0..100 {
                deleted = seen
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .any(|(m, p)| m == "DELETE" && p.ends_with("/subscriptions/late"));
                if deleted {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                deleted,
                "the orphaned create is deleted: {:?}",
                seen.lock().unwrap()
            );
            assert!(!context::dccf_context_holds_producer_sub(&scope));
            coordination::set_coordination_for_test(None);
            producer.stop().await.ok();
            nrf.stop().await.ok();
        });
        clear_subscriptions();
    }

    /// #1747 review MINOR: a consumer that answers a fan-out with 404 no longer has
    /// the subscription (TS 29.500 §6.2.3), so the DCCF removes it.
    ///
    /// REVERT-VERIFIED: without the 404 removal, the subscription stays.
    #[test]
    fn a_consumer_answering_404_loses_its_subscription_1747() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        init();
        clear_subscriptions();
        futures_lite_block_on(async {
            let (gone, port, seen) =
                stub(|_req| async move { send_not_found("no such subscription", None) }).await;
            let resp = dccf_request_handler(SbiRequest::post(ANALYTICS).with_body(
                subscribe_body("corr-A", &format!("http://127.0.0.1:{port}/cb"), "NF_LOAD"),
                "application/json",
            ))
            .await;
            let id = created_id(&resp);
            let token = claim_producer_token(&id, "amf-1");
            let resp = dccf_request_handler(SbiRequest::post(notify_path(&token)).with_body(
                serde_json::json!({"eventNotifications": [{"event": "NF_LOAD"}]}).to_string(),
                "application/json",
            ))
            .await;
            assert_eq!(resp.status, 204);
            for _ in 0..100 {
                if dccf_context_get_subscription(&id).is_none() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(!seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
            assert!(
                dccf_context_get_subscription(&id).is_none(),
                "removed on the consumer's 404"
            );
            assert!(
                context::dccf_context_producer_for_token(&token).is_none(),
                "and its producer claim released"
            );
            gone.stop().await.ok();
        });
        clear_subscriptions();
    }

    const OWNER_1909: &str = "aaaaaaaa-1909-4000-8000-0000000000a1";
    const OTHER_1909: &str = "bbbbbbbb-1909-4000-8000-0000000000b2";

    fn with_1909(mut r: SbiRequest, cert: Option<&str>, token: Option<&str>) -> SbiRequest {
        r.peer_cert_nf_instance_id = cert.map(str::to_string);
        r.oauth2_subject = token.map(str::to_string);
        r
    }

    /// A foreign certificate, a foreign token, the owner's certificate with a
    /// foreign token, and nobody (sent past the test shim).
    async fn intruders_get_403(r: impl Fn() -> SbiRequest, what: &str) {
        for (who, req) in [
            (
                "foreign certificate",
                with_1909(r(), Some(OTHER_1909), None),
            ),
            ("foreign token", with_1909(r(), None, Some(OTHER_1909))),
            (
                "mismatched pair",
                with_1909(r(), Some(OWNER_1909), Some(OTHER_1909)),
            ),
        ] {
            assert_eq!(
                dccf_request_handler(req).await.status,
                403,
                "{what} by {who}"
            );
        }
        assert_eq!(
            super::dccf_request_handler(r()).await.status,
            403,
            "{what} by an anonymous caller"
        );
    }

    /// #1909: a data-management subscription is replaced and deleted only
    /// by the consumer that created it; a mismatched create stores nothing.
    /// REVERT-VERIFIED: each of the update and unsubscribe checks replaced
    /// by `None` makes the matching intruder assertion fail; the create binding
    /// dropped (owner `None`) fails the owner assertion.
    #[test]
    fn a_data_management_subscription_is_managed_only_by_its_creator_1909() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|p| p.into_inner());
        init();
        clear_subscriptions();
        futures_lite_block_on(async {
            let body = subscribe_body("corr-1909", "http://127.0.0.1:9/cb-1909", "NF_LOAD");
            let create = || SbiRequest::post(ANALYTICS).with_body(body.clone(), "application/json");
            // A certificate and token that disagree create nothing.
            let before = context::dccf_context_subscription_count();
            let resp =
                dccf_request_handler(with_1909(create(), Some(OWNER_1909), Some(OTHER_1909))).await;
            assert_eq!(resp.status, 403);
            assert_eq!(context::dccf_context_subscription_count(), before);

            let resp = dccf_request_handler(with_1909(create(), Some(OWNER_1909), None)).await;
            assert_eq!(resp.status, 201, "{:?}", resp.http.content);
            let id = created_id(&resp);
            assert_eq!(
                dccf_context_get_subscription(&id)
                    .and_then(|s| s.owner)
                    .as_deref(),
                Some(OWNER_1909),
                "bound to the verified certificate"
            );
            let uri = format!("{ANALYTICS}/{id}");
            let replacement = subscribe_body("corr-1909", "http://127.0.0.1:9/hijack", "NF_LOAD");
            intruders_get_403(
                || SbiRequest::put(uri.clone()).with_body(replacement.clone(), "application/json"),
                "PUT",
            )
            .await;
            intruders_get_403(|| SbiRequest::delete(uri.clone()), "DELETE").await;
            let held = dccf_context_get_subscription(&id).expect("still stored");
            assert_eq!(
                held.resource.notif_uri, "http://127.0.0.1:9/cb-1909",
                "nothing applied"
            );

            // The owner, by token: replace keeps the owner, then delete.
            let put = with_1909(
                SbiRequest::put(uri.clone()).with_body(replacement.clone(), "application/json"),
                None,
                Some(OWNER_1909),
            );
            assert_eq!(dccf_request_handler(put).await.status, 200);
            assert_eq!(
                dccf_context_get_subscription(&id)
                    .and_then(|s| s.owner)
                    .as_deref(),
                Some(OWNER_1909),
                "a replacement keeps its creator"
            );
            let delete = with_1909(SbiRequest::delete(uri.clone()), None, Some(OWNER_1909));
            assert_eq!(dccf_request_handler(delete).await.status, 204);
            assert!(dccf_context_get_subscription(&id).is_none());
        });
        clear_subscriptions();
    }

    /// #1909: a data collection profile is replaced and deleted only by the consumer
    /// that registered it.
    #[test]
    fn a_collection_profile_is_managed_only_by_its_creator_1909() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|p| p.into_inner());
        init();
        futures_lite_block_on(async {
            let body = |event: &str| {
                serde_json::json!({
                    "nwdafId": OWNER_1909,
                    "anaSub": {"eventSubscriptions": [{"event": event}]}
                })
                .to_string()
            };
            let create = SbiRequest::post(profiles::PROFILES_PATH)
                .with_body(body("NF_LOAD"), "application/json");
            let resp = dccf_request_handler(with_1909(create, Some(OWNER_1909), None)).await;
            assert_eq!(resp.status, 201);
            let uri = resp.http.get_header("location").expect("Location").clone();
            let put =
                || SbiRequest::put(uri.clone()).with_body(body("UE_MOBILITY"), "application/json");
            intruders_get_403(put, "PUT").await;
            intruders_get_403(|| SbiRequest::delete(uri.clone()), "DELETE").await;
            assert_eq!(profiles::registered_nfs().len(), 1, "still there");
            let put = with_1909(put(), Some(OWNER_1909), None);
            assert_eq!(dccf_request_handler(put).await.status, 200);
            let delete = || with_1909(SbiRequest::delete(uri.clone()), Some(OWNER_1909), None);
            assert_eq!(dccf_request_handler(delete()).await.status, 204);
            assert!(profiles::registered_nfs().is_empty());
            assert_eq!(dccf_request_handler(delete()).await.status, 404);
        });
    }

    /// TS 23.288 §6.2.6.3.6: the NF instance of a profile is the one that registers it,
    /// at the register and at an update. A set is no instance.
    #[test]
    fn a_collection_profile_is_of_the_nf_that_registers_it() {
        let _g = TEST_GUARD.lock().unwrap_or_else(|p| p.into_inner());
        init();
        futures_lite_block_on(async {
            let body = |holder: &str, id: &str| {
                serde_json::json!({
                    holder: id,
                    "anaSub": {"eventSubscriptions": [{"event": "NF_LOAD"}]}
                })
                .to_string()
            };
            let register = |holder: &str, id: &str| {
                let post = SbiRequest::post(profiles::PROFILES_PATH)
                    .with_body(body(holder, id), "application/json");
                dccf_request_handler(with_1909(post, Some(OWNER_1909), None))
            };
            let other = "0b1d2f3a-0000-4000-8000-00000000beef";
            for holder in ["nwdafId", "adrfId"] {
                assert_eq!(register(holder, other).await.status, 403, "{holder}");
            }
            assert!(profiles::registered_nfs().is_empty());
            assert_eq!(register("nwdafSetId", "set1").await.status, 201);

            // The same UUID in capitals is the same instance.
            let created = register("nwdafId", &OWNER_1909.to_uppercase()).await;
            assert_eq!(created.status, 201);
            let uri = created.http.get_header("location").expect("Location");
            let put =
                SbiRequest::put(uri.clone()).with_body(body("nwdafId", other), "application/json");
            let put = with_1909(put, Some(OWNER_1909), None);
            assert_eq!(dccf_request_handler(put).await.status, 403);
            assert!(!profiles::registered_nfs().contains(other));
        });
        profiles::clear();
    }
}

#[cfg(test)]
mod default_bind_tests {
    use super::Args;
    use clap::Parser;

    /// #1308: with no flag the SBI listener binds loopback, not every interface.
    #[test]
    fn sbi_listener_defaults_to_loopback_1308() {
        let args = Args::parse_from(["nextgcore-dccfd"]);
        assert_eq!(args.sbi_addr, None);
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
            let profile = build_dccf_nf_profile(
                "id",
                host,
                7777,
                nextgcore_sbi::types::UriScheme::Http,
                &OfferedServices::new(true, None),
            );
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

    /// Under the `production` profile this DCCF installs its token client with
    /// the `sbi.oauth2.require` knob off, so its service requests to the AMF, AUSF,
    /// SMF and UDM (which require a bearer under that profile, #63) carry one
    /// (TS 33.501 §13.4.1.1.2). Before #1665 it installed it only under the knob.
    #[test]
    fn the_production_profile_installs_the_outbound_oauth2_client_without_the_knob() {
        let oauth2 = super::outbound_oauth2_client(SbiProfile::Production, false, Some(NRF))
            .expect("production profile, knob off: the outbound OAuth2 client is installed");
        assert_eq!(oauth2.self_consumer().nf_type, NfType::Dccf);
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

/// #1791: the registered NFProfile advertises, in every `nfServices[].scheme`,
/// the scheme this NF's SBI listener serves (TS 29.510 §6.1.6.2.3
/// `NFService.scheme`): `http` for the cleartext listener, `https` once `--tls`
/// makes it TLS. This listener ignores NEXTGCORE_SBI_PROFILE (it serves TLS only with `--tls`; #1795), so `--tls` alone decides. `main` passes the listener config's scheme in; the
/// nextgcore-sbi source guard `every_nf_advertises_its_listener_scheme_1791`
/// pins that wiring.
///
/// REVERT-VERIFIED: with the builder advertising `"http"` again, the TLS case
/// fails here.
#[cfg(test)]
mod tests_advertised_scheme_1791 {
    use super::*;

    #[test]
    fn the_nf_profile_advertises_the_listener_scheme_1791() {
        let addr: std::net::SocketAddr = "127.0.0.1:7777".parse().unwrap();
        let plain = nextgcore_sbi::server::SbiServerConfig::new(addr);
        let tls = nextgcore_sbi::server::SbiServerConfig::new(addr).with_tls("tls.key", "tls.crt");
        for (cfg, want) in [(plain, "http"), (tls, "https")] {
            let profile = build_dccf_nf_profile(
                "dccf-1791",
                "10.0.0.1",
                7777,
                cfg.scheme,
                &OfferedServices::new(true, None),
            );
            let services = profile["nfServices"].as_array().expect("nfServices");
            assert!(!services.is_empty(), "the profile offers services");
            for svc in services {
                assert_eq!(
                    svc["scheme"], want,
                    "{} must advertise the listener's scheme",
                    svc["serviceName"]
                );
            }
        }
    }
}

/// #1795: the listener `main` builds follows the SBI security profile.
#[cfg(test)]
mod sbi_profile_tests_1795 {
    /// REVERT-VERIFIED: with `sbi_listener_config` returning its input, the
    /// production half serves cleartext and the helper fails naming DCCF.
    #[test]
    fn the_listener_follows_the_sbi_profile_1795() {
        nextgcore_sbi::test_support::assert_listener_follows_sbi_profile(
            nextgcore_sbi::types::NfType::Dccf,
            super::sbi_listener_config,
        );
    }
}
