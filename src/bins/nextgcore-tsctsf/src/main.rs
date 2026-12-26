//! NextGCore TSCTSF — Time Sensitive Communication and Time
//! Synchronization Function (TS 23.501 §5.27–§5.28; service API TS 29.565).
//!
//! #113 completed the CONTROL-PLANE surface of all three services TS 23.501
//! Table 7.2.26-1 mandates. Issue #23 landed only a three-verb store over one
//! bespoke collection.
//!
//! `Ntsctsf_TimeSynchronization` (TS 23.502 §5.2.27.2):
//!
//! - `POST   /ntsctsf-time-synchronization/v1/configuration` — ConfigCreate.
//! - `GET    /ntsctsf-time-synchronization/v1/configuration/{configId}`.
//! - `PATCH  /…/configuration/{configId}` — ConfigUpdate, merge semantics.
//! - `PUT    /…/configuration/{configId}` — ConfigUpdate, whole-resource replace.
//! - `DELETE /…/configuration/{configId}` — ConfigDelete.
//! - `POST   /…/subscriptions` — CapsSubscribe (mints a Subscription Correlation
//!   ID).
//! - `GET`/`DELETE /…/subscriptions/{subscriptionId}` — CapsUnsubscribe.
//! - ConfigUpdateNotify fires on a config change; CapsNotify fans out to every
//!   capability subscriber.
//!
//! `Ntsctsf_ASTI` (§5.2.27.4): `POST`/`GET`/`PATCH`/`PUT`/`DELETE` on
//! `/ntsctsf-asti/v1/configurations[/{configId}]`, with UpdateNotify.
//!
//! `Ntsctsf_QoSandTSCAssistance` (§5.2.27.3): `POST`/`GET`/`PATCH`/`PUT`/`DELETE`
//! on `/ntsctsf-qos-tsctsf/v1/tsc-qos-requests[/{transactionRefId}]` plus
//! Subscribe/Unsubscribe on `/ntsctsf-qos-tsctsf/v1/subscriptions`, with Notify.
//!
//! Configurations are now stored as TYPED IEs (see `context::TimeSyncExposureConfig`
//! and siblings), so a malformed body is refused at ingress with the TS 29.500
//! §5.2.7.2 cause that names the offending member, instead of being stored verbatim
//! and discovered later.
//!
//! **What #113 deliberately did NOT do, and where it went instead.** The
//! actuation leg — a PCF client issuing `Npcf_PolicyAuthorization_Create`/
//! `Subscribe`, deriving PMIC/UMIC/TSCAI, and driving the UPF `tsn_bridge` and the
//! SMF port-management path — is cross-NF and cannot be verified end-to-end
//! anywhere in this tree: tsctsf, smfd and upfd are separate processes and there is
//! no PFCP TSC container codec. #113's own suggested approach says the issue is
//! *"best tracked as an umbrella issue split into per-service child issues rather
//! than delivered in one change"*, so that leg is split out as its own issue rather
//! than landed off-by-default where no test would exercise it. Consequence worth
//! being blunt about: **a stored configuration still actuates nothing.** An operator
//! discovering `nfType: TSCTSF` now gets three conformant control-plane services,
//! not a working time-synchronisation function.
//!
//! **Spelling caveat:** `TS29565_Ntsctsf_*.yaml` is not vendored in this tree, so
//! the resource paths and JSON member names are derived from the Stage-2 parameter
//! names in TS 23.502 §5.2.27 rather than verified against the Stage-3 schema.
//!
//! OAuth2 producer enforcement mirrors dccfd: enable with
//! `NEXTGCORE_SBI_OAUTH2_REQUIRE=1` or `<nf>.sbi.oauth2.require: true` in
//! the YAML config; tokens are verified against the NRF JWKS with audience
//! `TSCTSF`.

use anyhow::{Context, Result};
use clap::Parser;
use nextgcore_sbi::context::SbiContext;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding;
use nextgcore_sbi::server::{
    send_bad_request, send_error, send_internal_error, send_method_not_allowed, send_not_found,
    SbiServer, SbiServerConfig,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

mod actuation; // #284: derivation + PCF actuation for stored TSC configurations
mod context;
mod notifier; // #3127: notifications, sent without holding up the answer
mod reconcile; // #1817: PCF app-session Deletes that outlived their retry budget

pub use context::*;

/// Outbound OAuth2 client (installed only when enforcement is enabled).
static OAUTH2_CLIENT: std::sync::OnceLock<Option<Arc<nextgcore_sbi::oauth::OAuth2Client>>> =
    std::sync::OnceLock::new();

/// The installed outbound OAuth2 client, if any (#1658).
pub(crate) fn oauth2_client() -> Option<Arc<nextgcore_sbi::oauth::OAuth2Client>> {
    #[cfg(test)]
    if let Ok(oauth2) = TEST_OAUTH2_CLIENT.try_with(Arc::clone) {
        return Some(oauth2);
    }
    OAUTH2_CLIENT.get().and_then(|opt| opt.clone())
}

#[cfg(test)]
tokio::task_local! {
    /// #1658 tests: the OAuth2 client [`oauth2_client`] returns inside
    /// `TEST_OAUTH2_CLIENT.scope(..)`. Task-local, so the other tests in the
    /// process keep the default (none installed).
    pub(crate) static TEST_OAUTH2_CLIENT: Arc<nextgcore_sbi::oauth::OAuth2Client>;
}

/// #1658: `client` with the installed OAuth2 client attached, so a service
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

/// #1817: what `/metrics` serves: the families every NF shares and the reconciler's.
fn render_prometheus() -> String {
    let mut out = nextgcore_metrics::nf::render_common(&nextgcore_metrics::nf::NfIdentity {
        nf: "tsctsf",
        version: env!("CARGO_PKG_VERSION"),
        nrf_client: true,
    });
    reconcile::render(&mut out);
    out
}

/// #1754: spawn `fut` on its own task, so dropping the caller (a consumer that
/// disconnects mid-request) does not drop it. Under test the task-local OAuth2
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

/// #1754: whether a time-sync configuration is still stored, for a PCF Create that
/// lands late. A poisoned lock answers "held", so nothing is retracted on a guess.
fn time_sync_config_held(id: &str) -> bool {
    tsctsf_self()
        .read()
        .map(|c| c.config_find(id).is_some())
        .unwrap_or(true)
}

/// #1754: the same for a QoS/TSC session.
fn qos_tsc_session_held(id: &str) -> bool {
    tsctsf_self()
        .read()
        .map(|c| c.qos_tsc_find(id).is_some())
        .unwrap_or(true)
}

/// #1665: the outbound OAuth2 client this TSCTSF installs at startup: under the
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
        nextgcore_sbi::types::NfType::Tsctsf,
    )
}

/// NextGCore TSCTSF - Time Sensitive Communication and Time Synchronization Function
#[derive(Parser, Debug)]
#[command(name = "nextgcore-tsctsf")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core TSCTSF (TS 23.501 5.27-5.28)", long_about = None)]
struct Args {
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/tsctsf.yaml")]
    config: String,

    #[arg(short = 'l', long)]
    log_file: Option<String>,

    #[arg(short = 'e', long)]
    log_level: Option<String>,

    #[arg(short = 'm', long)]
    no_color: bool,

    #[arg(long, default_value = nextgcore_core::sockaddr::DEFAULT_LISTEN_HOST)]
    sbi_addr: String,

    #[arg(long, default_value = "7819")]
    sbi_port: u16,

    /// The SBI host advertised in the NRF NFProfile (#1322). Without it,
    /// `NEXTGCORE_SBI_ADVERTISE`, else the bind address when it is not a wildcard.
    /// A wildcard is never registered: the NF then skips NRF registration.
    #[arg(long)]
    sbi_advertise: Option<String>,

    #[arg(long)]
    tls: bool,

    #[arg(long)]
    tls_cert: Option<String>,

    #[arg(long)]
    tls_key: Option<String>,

    #[arg(long, default_value = "http://127.0.0.1:7777")]
    nrf_uri: String,

    /// #1971: address of the admin listener (`admin/capability-change`).
    /// Loopback only; anything else refuses to start.
    #[arg(long, default_value = "127.0.0.1")]
    admin_addr: String,

    /// #1971: port of the admin listener. Unset (the default) serves no admin
    /// listener, so no CapsNotify can be pushed by hand.
    #[arg(long)]
    admin_port: Option<u16>,

    /// NF instance ID
    #[arg(long)]
    nf_instance_id: Option<String>,

    /// Maximum stored time-sync configurations.
    #[arg(long, default_value = "4096")]
    max_configs: usize,
}

/// OAuth2 enforcement toggle (dccfd pattern): env override, else
/// `<any-section>.sbi.oauth2.require: true` in the YAML config.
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

/// Apply OAuth2 producer enforcement (dccfd pattern): verify incoming
/// Bearer tokens against the NRF JWKS with audience `TSCTSF`; with no NRF
/// URI it fails closed.
fn apply_oauth2_enforcement(mut cfg: SbiServerConfig, nrf_uri: &str) -> SbiServerConfig {
    cfg.require_oauth2 = true;
    let uri = (!nrf_uri.is_empty()).then_some(nrf_uri);
    cfg.oauth2_jwks_uri = uri.map(|u| {
        nextgcore_sbi::oauth::JwksCache::for_nrf(u)
            .jwks_uri()
            .to_string()
    });
    cfg = cfg.with_expected_audience_nf_type(nextgcore_sbi::types::NfType::Tsctsf);
    log::info!(
        "OAuth2 enforcement enabled (JWKS: {})",
        cfg.oauth2_jwks_uri.as_deref().unwrap_or("UNCONFIGURED")
    );
    cfg
}

fn init_logging(level: &str) {
    nextgcore_core::log::nf_log_builder(level).init();
}

fn setup_signal_handlers(shutdown: Arc<AtomicBool>) {
    ctrlc::set_handler(move || {
        log::info!("Received shutdown signal");
        shutdown.store(true, Ordering::SeqCst);
    })
    .expect("value expected");
}

/// #1795: the TSCTSF's SBI listener under the SBI security profile. Under
/// `production`: TLS from `policy`'s certificate paths (whatever `--tls` or the
/// config file said), the client certificate verified against its CA, and an
/// access token required, with TSCTSF as the audience and the NRF's JWKS unless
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
        nextgcore_sbi::types::NfType::Tsctsf,
        nrf_uri,
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    init_logging(&nextgcore_core::log::nf_log_level(
        args.log_level.as_deref(),
        Some(&args.config),
    ));
    // G32/G43: Initialize OpenTelemetry tracing (Jaeger/OTLP exporter)
    let _otel = nextgcore_metrics::otel::init_otel(
        nextgcore_metrics::otel::OtelConfig::new(env!("CARGO_PKG_NAME")).with_endpoint(
            std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                .unwrap_or_else(|_| "http://jaeger:4317".to_string()),
        ),
    )
    .ok();

    log::info!("NextGCore TSCTSF v{}", env!("CARGO_PKG_VERSION"));
    log::info!(
        "Time Sensitive Communication and Time Synchronization Function (TS 23.501 5.27-5.28)"
    );

    tsctsf_context_init(args.max_configs);
    // #284: resolve the actuation switch once, before anything can be served, so
    // no request is answered under a different setting from the next.
    actuation::init_from_env();

    // Issue #187: the flag seeds the shared resolver (so it still wins) and the
    // fallback resolves there rather than minting an id no operator can pin.
    if let Some(id) = args.nf_instance_id.as_deref() {
        nextgcore_sbi::nf_instance_id::seed(id);
    }
    let nf_instance_id =
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Tsctsf)
            .to_string();

    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone());

    let addr: SocketAddr =
        nextgcore_core::sockaddr::parse_listen_addr(&args.sbi_addr, args.sbi_port)
            .context("Invalid SBI address")?;
    // #1308: loopback by default; say which setting opens it to remote peers.
    nextgcore_core::sockaddr::warn_if_loopback_listener("SBI", &addr, "--sbi-addr");

    let mut sbi_server_config = SbiServerConfig::new(addr);
    if args.tls {
        let cert = args
            .tls_cert
            .as_deref()
            .unwrap_or("/etc/nextgcore/tls/server.crt");
        let key = args
            .tls_key
            .as_deref()
            .unwrap_or("/etc/nextgcore/tls/server.key");
        sbi_server_config = sbi_server_config.with_tls(key, cert);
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
        sbi_server_config = apply_oauth2_enforcement(sbi_server_config, &args.nrf_uri);
    }

    // #1795: the listener follows the SBI security profile.

    let sbi_server_config = sbi_listener_config(
        sbi_server_config,
        sbi_profile,
        &nextgcore_sbi::security::SbiSecurityPolicy::for_profile(sbi_profile),
        &args.nrf_uri,
    )
    .map_err(|e| anyhow::anyhow!("SBI security profile: {e}"))?;

    // #1791: the NFProfile advertises the scheme this listener serves.
    let sbi_scheme = sbi_server_config.scheme;
    let sbi_server = SbiServer::new(sbi_server_config);
    log::info!("Starting TSCTSF SBI server on {addr}");
    sbi_server
        .start(tsctsf_sbi_request_handler)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI server: {e}"))?;

    // #1971: the admin trigger, on its own loopback listener, only when asked
    // (the nsacfd #1864/#1912 pattern).
    let _admin_server = match args.admin_port {
        Some(port) => {
            let admin_addr = admin_listen_addr(&args.admin_addr, port)?;
            let server = SbiServer::new(SbiServerConfig::new(admin_addr));
            server
                .start(tsctsf_admin_request_handler)
                .await
                .map_err(|e| anyhow::anyhow!("Failed to start the admin listener: {e}"))?;
            log::info!("TSCTSF admin listener (capability-change) on {admin_addr}");
            Some(server)
        }
        None => None,
    };

    // Register with NRF as nfType TSCTSF advertising
    // ntsctsf-time-synchronization (non-fatal on failure, nwdafd pattern).
    let sbi_ctx = nextgcore_sbi::context::global_context();
    sbi_ctx.set_nrf_uri(&args.nrf_uri).await;
    // #1322: the advertised host, never a wildcard.
    // #1482: a failed attempt is retried in the background, and the heartbeat
    // starts after the one that succeeds.
    match nrf_registration_host(
        &args.sbi_addr,
        args.sbi_port,
        args.sbi_advertise.as_deref(),
        std::env::var(nextgcore_core::sockaddr::SBI_ADVERTISE_ENV)
            .ok()
            .as_deref(),
    ) {
        Ok(host) => {
            let (port, id) = (args.sbi_port, nf_instance_id.clone());
            nextgcore_sbi::heartbeat::register_or_retry(
                "TSCTSF",
                Default::default(),
                move || {
                    let (ctx, host, id) = (sbi_ctx.clone(), host.clone(), id.clone());
                    async move {
                        register_with_nrf(ctx, &host, port, &id, sbi_scheme)
                            .await
                            .map(|()| Some(id))
                    }
                },
                |nf_instance_id| {
                    // PATCH a real NFProfile "/load" gauge each heartbeat: stored
                    // time-sync configurations, saturated at 100 (TS 29.510 §5.2.2.3.2).
                    nextgcore_sbi::heartbeat::spawn_heartbeat_worker_with_load(
                        nf_instance_id,
                        5,
                        || {
                            let load = tsctsf_self().read().map(|c| c.config_count()).unwrap_or(0);
                            load.min(100) as u8
                        },
                    );
                },
            )
            .await;
        }
        Err(e) => log::warn!("NRF registration not attempted (will operate without NRF): {e}"),
    }

    // #1817: retry the PCF app-session Deletes that outlived their retry budget.
    let _reconciler = reconcile::spawn_reconciler();

    // #1817: the Prometheus endpoint (the reconciler's gauge and counter beside the
    // common families), on NEXTGCORE_METRICS_BIND (loopback by default) and
    // TSCTSF_METRICS_PORT (9090). Non-fatal, like every NF's.
    let _metrics = nextgcore_metrics::nf::serve_nf_metrics(
        "TSCTSF",
        "TSCTSF_METRICS_PORT",
        Arc::new(render_prometheus),
    )
    .await;

    log::info!("NextGCore TSCTSF ready (instance: {nf_instance_id})");

    while !shutdown.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    log::info!("Shutting down...");

    // #235: NFDeregister (TS 29.510 5.2.2.2.3) BEFORE the listener goes
    // away, so the NRF stops handing this profile to consumers instead of
    // waiting out its supervision timer. Stopping the server first would
    // open the bad window: not serving, but still advertised.
    nextgcore_sbi::heartbeat::deregister_self().await;
    sbi_server
        .stop()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to stop SBI server: {e}"))?;
    tsctsf_context_final();
    log::info!("TSCTSF shutdown complete");

    Ok(())
}

/// TSCTSF SBI request handler
/// #1971: the TSCTSF administration extension (NOT a TS 29.565 resource).
fn is_admin_path(parts: &[&str]) -> bool {
    matches!(
        parts,
        [
            "ntsctsf-time-synchronization",
            "v1",
            "admin",
            "capability-change"
        ]
    )
}

/// #1971: the admin listener's bind, refused unless it is loopback. The admin
/// extension has no credential of its own, so who can reach the socket is the
/// whole access control: an operator on the host (or in the pod), never a peer
/// NF on the SBI network.
fn admin_listen_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let addr =
        nextgcore_core::sockaddr::parse_listen_addr(host, port).context("Invalid admin address")?;
    if !addr.ip().is_loopback() {
        anyhow::bail!(
            "--admin-addr {host} is not a loopback address: the TSCTSF admin listener \
             (capability-change) has no credential, so it binds loopback only (#1971)"
        );
    }
    Ok(addr)
}

/// #1971: the TSCTSF admin listener's handler: the admin extension only.
///
/// #113: the administrative trigger for CapsNotify (§5.2.27.2.8). NOT a 3GPP
/// service operation. The 5GS capability change that would trigger CapsNotify
/// has no in-tree source of its own beyond the derivation, so this route is a
/// producer kept for tests and operations, named `admin` so nobody mistakes it
/// for part of the Ntsctsf API.
async fn tsctsf_admin_request_handler(request: SbiRequest) -> SbiResponse {
    let method = request.header.method.as_str();
    let uri = &request.header.uri;
    log::debug!(
        "TSCTSF admin: {method} {uri}",
        uri = nextgcore_sbi::log_redact::redact_callback_tokens(uri)
    );
    let path = uri.split('?').next().unwrap_or(uri);
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match parts.as_slice() {
        ["ntsctsf-time-synchronization", "v1", "admin", "capability-change"] => match method {
            "POST" => handle_admin_capability_change(&request).await,
            _ => send_method_not_allowed(method, "admin/capability-change"),
        },
        _ => send_not_found(
            &format!("{path} is not a TSCTSF administration resource"),
            None,
        ),
    }
}

async fn tsctsf_sbi_request_handler(request: SbiRequest) -> SbiResponse {
    let method = request.header.method.as_str();
    let uri = &request.header.uri;

    log::debug!(
        "TSCTSF SBI: {method} {uri}",
        uri = nextgcore_sbi::log_redact::redact_callback_tokens(uri)
    );

    let path = uri.split('?').next().unwrap_or(uri);
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    match parts.as_slice() {
        // ---- Ntsctsf_TimeSynchronization (TS 23.502 §5.2.27.2) ----
        ["ntsctsf-time-synchronization", "v1", "configuration"] => match method {
            "POST" => handle_config_create(&request).await,
            _ => send_method_not_allowed(method, "configuration"),
        },
        ["ntsctsf-time-synchronization", "v1", "configuration", config_id] => match method {
            "GET" => handle_config_get(config_id, &request).await,
            // #113: ConfigUpdate (§5.2.27.2.3). PATCH merges; PUT replaces. Both
            // are served because §5.2.27.2.3's only required input is the PTP
            // instance reference and every parameter is optional, which is merge
            // semantics -- but a consumer that wants to state the whole
            // configuration should not be forced into a merge.
            "PATCH" => handle_config_update(config_id, &request).await,
            "PUT" => handle_config_replace(config_id, &request).await,
            "DELETE" => handle_config_delete(config_id, &request).await,
            _ => send_method_not_allowed(method, "configuration/{configId}"),
        },
        // #113: CapsSubscribe / CapsUnsubscribe (§5.2.27.2.6, §5.2.27.2.7).
        ["ntsctsf-time-synchronization", "v1", "subscriptions"] => match method {
            "POST" => handle_caps_subscribe(&request).await,
            _ => send_method_not_allowed(method, "subscriptions"),
        },
        ["ntsctsf-time-synchronization", "v1", "subscriptions", subscription_id] => match method {
            "GET" => handle_caps_subscription_get(subscription_id, &request).await,
            "DELETE" => handle_caps_unsubscribe(subscription_id, &request).await,
            _ => send_method_not_allowed(method, "subscriptions/{subscriptionId}"),
        },

        // ---- Ntsctsf_ASTI (TS 23.502 §5.2.27.4) ----
        ["ntsctsf-asti", "v1", "configurations"] => match method {
            "POST" => handle_asti_create(&request).await,
            _ => send_method_not_allowed(method, "configurations"),
        },
        ["ntsctsf-asti", "v1", "configurations", config_id] => match method {
            "GET" => handle_asti_get(config_id, &request).await,
            "PATCH" | "PUT" => handle_asti_update(config_id, &request).await,
            "DELETE" => handle_asti_delete(config_id, &request).await,
            _ => send_method_not_allowed(method, "configurations/{configId}"),
        },

        // ---- Ntsctsf_QoSandTSCAssistance (TS 23.502 §5.2.27.3) ----
        ["ntsctsf-qos-tsctsf", "v1", "tsc-qos-requests"] => match method {
            "POST" => handle_qos_tsc_create(&request).await,
            _ => send_method_not_allowed(method, "tsc-qos-requests"),
        },
        ["ntsctsf-qos-tsctsf", "v1", "tsc-qos-requests", transaction_id] => match method {
            "GET" => handle_qos_tsc_get(transaction_id, &request).await,
            "PATCH" | "PUT" => handle_qos_tsc_update(transaction_id, &request).await,
            "DELETE" => handle_qos_tsc_delete(transaction_id, &request).await,
            _ => send_method_not_allowed(method, "tsc-qos-requests/{transactionId}"),
        },
        ["ntsctsf-qos-tsctsf", "v1", "subscriptions"] => match method {
            "POST" => handle_qos_tsc_subscribe(&request).await,
            _ => send_method_not_allowed(method, "subscriptions"),
        },
        ["ntsctsf-qos-tsctsf", "v1", "subscriptions", subscription_id] => match method {
            "GET" => handle_qos_tsc_subscription_get(subscription_id, &request).await,
            "DELETE" => handle_qos_tsc_unsubscribe(subscription_id, &request).await,
            _ => send_method_not_allowed(method, "subscriptions/{subscriptionId}"),
        },

        // #1971: the administrative CapsNotify trigger is not on this listener.
        // Any NF that passed the server gate could otherwise push a CapsNotify
        // with arbitrary content to every subscriber. It is served by
        // `tsctsf_admin_request_handler` on the loopback admin listener
        // (`--admin-port`).
        parts if is_admin_path(parts) => send_not_found(
            &format!("{path} is a TSCTSF administration resource, not served on the SBI (#1971)"),
            None,
        ),

        _ => send_not_found(&format!("Resource not found: {path}"), None),
    }
}

/// POST /ntsctsf-time-synchronization/v1/configuration — create a time-sync
/// exposure configuration (TS 29.565 subset): the body must be a JSON
/// object; an optional `timeDomain` must be an integer 0..=255
/// (IEEE 802.1AS domain number).
/// #1937: the owner a new configuration, ASTI configuration or QoS/TSC
/// session is bound to, refused (403) before anything is parsed or stored.
fn new_resource_owner(
    request: &SbiRequest,
    operation: &str,
) -> Result<Option<String>, Box<SbiResponse>> {
    owner_binding::owner_for_new_resource(request, operation)
}

async fn handle_config_create(request: &SbiRequest) -> SbiResponse {
    let owner = match new_resource_owner(request, "ConfigCreate") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let (data, config) = match parse_typed_body::<context::TimeSyncExposureConfig>(request) {
        Ok(pair) => pair,
        Err(resp) => return *resp,
    };
    if let Err(err) = config.validate() {
        return send_bad_request(&err.detail(), Some(err.cause()));
    }
    let mut config = config;
    config.raw = data.clone();

    let mut stored = context::TimeSyncConfig::new(config.clone());
    stored.owner = owner;
    let config_id = stored.id.clone();
    let ctx = tsctsf_self();
    let insert = match ctx.read() {
        Ok(c) => c.config_insert(stored),
        Err(_) => Err(TsctsfContextError::LockPoisoned),
    };
    match insert {
        Ok(()) => {}
        Err(err @ TsctsfContextError::MaxConfigsReached) => {
            return send_error(507, "Insufficient Storage", err.detail(), Some(err.cause()))
        }
        Err(err) => return send_internal_error(err.detail()),
    }

    let location = format!("/ntsctsf-time-synchronization/v1/configuration/{config_id}");
    log::info!("Time-sync configuration created: id={config_id}");
    // #284: the stored record now DOES something. Off by default, so with the
    // switch clear this is a no-op and the response below is byte-identical to
    // #113's.
    actuate_time_sync_create(&config_id, &config).await;
    report_capability_change();
    SbiResponse::with_status(201)
        .with_header("Location", location.clone())
        .with_json_body(&config_body(&config_id, &data, &location))
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// Parse a request body into `T`, distinguishing the TS 29.500 §5.2.7.2 causes.
///
/// Returns the raw JSON alongside the typed value, because every handler here
/// echoes the body back with the server-minted id and `self` link, and a consumer
/// that sent an optional parameter this build does not model should get it back
/// rather than have it silently dropped.
///
/// A serde TYPE mismatch is `INVALID_MSG_FORMAT` and an absent required member is
/// `MANDATORY_IE_MISSING` (raised by each type's `validate`). `serde(default)`
/// covers an absent member; it does **not** rescue a mismatched one, which is why
/// the two causes come from two different places.
fn parse_typed_body<T: serde::de::DeserializeOwned>(
    request: &SbiRequest,
) -> Result<(serde_json::Value, T), Box<SbiResponse>> {
    let Some(body) = &request.http.content else {
        return Err(Box::new(send_bad_request(
            "Missing request body",
            Some("MISSING_BODY"),
        )));
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return Err(Box::new(send_bad_request(
                &format!("Invalid JSON: {e}"),
                Some("INVALID_MSG_FORMAT"),
            )))
        }
    };
    if !data.is_object() {
        return Err(Box::new(send_bad_request(
            "request body must be a JSON object",
            Some("INVALID_MSG_FORMAT"),
        )));
    }
    match serde_json::from_value::<T>(data.clone()) {
        Ok(typed) => Ok((data, typed)),
        Err(e) => Err(Box::new(send_bad_request(
            &format!("Invalid IE: {e}"),
            Some("INVALID_MSG_FORMAT"),
        ))),
    }
}

/// The response body for a configuration resource: the body as received plus the
/// server-minted `configId` and the server-canonical `self` link.
///
/// `self` overrides any client-supplied value: the link is the server's statement
/// about where the resource lives, not the consumer's.
fn config_body(config_id: &str, raw: &serde_json::Value, self_link: &str) -> serde_json::Value {
    let mut body = raw.clone();
    if let Some(obj) = body.as_object_mut() {
        obj.insert("configId".to_string(), serde_json::json!(config_id));
        obj.insert("self".to_string(), serde_json::json!(self_link));
    }
    body
}

/// PATCH /ntsctsf-time-synchronization/v1/configuration/{configId} — ConfigUpdate
/// (#113, TS 23.502 §5.2.27.2.3). 200 on success, 404 for an unknown id.
/// #1937: the stored configuration `config_id` if `request` may act on it:
/// 404 for an unknown id, 403 for anyone but its creator, both before the body
/// is read or anything changes.
fn owned_config(
    config_id: &str,
    request: &SbiRequest,
    operation: &str,
) -> Result<context::TimeSyncConfig, Box<SbiResponse>> {
    let found = match tsctsf_self().read() {
        Ok(c) => c.config_find(config_id),
        Err(_) => {
            return Err(Box::new(send_internal_error(
                "TSCTSF context lock poisoned",
            )))
        }
    };
    let Some(found) = found else {
        return Err(Box::new(send_not_found(
            &format!("Configuration {config_id} not found"),
            Some("CONFIG_NOT_FOUND"),
        )));
    };
    match owner_binding::refuse_non_owner(found.owner.as_deref(), request, operation) {
        Some(refused) => Err(Box::new(refused)),
        None => Ok(found),
    }
}

/// The JSON object in the body of an update.
fn update_members(request: &SbiRequest) -> Result<serde_json::Value, Box<SbiResponse>> {
    parse_typed_body::<serde_json::Value>(request).map(|(data, _)| data)
}

/// The lock of the resource `id`: its updates and its removal come one after the
/// other, so what the PCF was told is what gets stored. Two resources can share
/// one, which only makes the second wait.
async fn resource_lock(id: &str) -> tokio::sync::MutexGuard<'static, ()> {
    use std::hash::{Hash, Hasher};
    static LOCKS: [tokio::sync::Mutex<()>; 64] = [const { tokio::sync::Mutex::const_new(()) }; 64];
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    id.hash(&mut hasher);
    LOCKS[(hasher.finish() % 64) as usize].lock().await
}

/// Run an update on a task of its own, so that a consumer that goes away does
/// not leave the PCF with something else than the stored resource.
async fn run_update(
    update: impl std::future::Future<Output = SbiResponse> + Send + 'static,
) -> SbiResponse {
    spawn_detached(update)
        .await
        .unwrap_or_else(|_| send_internal_error("the update did not finish"))
}

/// #3124: the answer to an update that the PCF does not have. Nothing was
/// stored.
fn not_authorised(why: &actuation::NotAuthorised) -> SbiResponse {
    use actuation::NotAuthorised;
    match why {
        NotAuthorised::Refused {
            status: status @ (400 | 403),
            cause,
        } => send_error(
            *status,
            if *status == 400 {
                "Bad Request"
            } else {
                "Forbidden"
            },
            "the PCF refused the update; the old values stay",
            cause.as_deref(),
        ),
        NotAuthorised::Refused { status, .. } => send_internal_error(&format!(
            "the PCF answered the update with {status}; the old values stay"
        )),
        NotAuthorised::Unreachable => send_error(
            504,
            "Gateway Timeout",
            "the PCF did not take the update; the old values stay",
            Some("TARGET_NF_NOT_REACHABLE"),
        ),
    }
}

/// Take a time-sync configuration to `updated`: at the PCF, in the store, and to
/// its notification target. The caller holds its [`resource_lock`].
async fn commit_config(updated: context::TimeSyncConfig) -> SbiResponse {
    let ctx = tsctsf_self();
    let id = updated.id.clone();
    let gone = || {
        send_not_found(
            &format!("Configuration {id} not found"),
            Some("CONFIG_NOT_FOUND"),
        )
    };
    if actuation::enabled() {
        let Some(before) = ctx.read().ok().and_then(|c| c.config_find(&id)) else {
            return gone();
        };
        let (before, after) = (
            time_sync_app_session(&before.config),
            time_sync_app_session(&updated.config),
        );
        if let Err(why) = actuation::policy_authorization_update(&id, before, after).await {
            return not_authorised(&why);
        }
    }
    if !ctx.read().is_ok_and(|c| c.config_store(updated.clone())) {
        return gone();
    }
    let self_link = format!("/ntsctsf-time-synchronization/v1/configuration/{id}");
    let body = updated_config_body(&updated, &self_link);
    // ConfigUpdateNotify (§5.2.27.2.5): the configuration changed, so tell whoever
    // asked to be told.
    notify_config_update(&updated, &body);
    report_capability_change();
    log::info!("Time-sync configuration updated: id={id}");
    SbiResponse::with_status(200)
        .with_json_body(&body)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

async fn handle_config_update(config_id: &str, request: &SbiRequest) -> SbiResponse {
    if let Err(refused) = owned_config(config_id, request, "ConfigUpdate") {
        return *refused;
    }
    let data = match update_members(request) {
        Ok(data) => data,
        Err(refused) => return *refused,
    };
    let config_id = config_id.to_string();
    run_update(async move {
        let _one_at_a_time = resource_lock(&config_id).await;
        let updated = match tsctsf_self().read() {
            Ok(c) => c.config_updated(&config_id, &data),
            Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
        };
        match updated {
            Some(Ok(updated)) => commit_config(updated).await,
            // An update that blanks the notification target address, for example,
            // would leave a configuration that can never notify.
            Some(Err(err)) => send_bad_request(&err.detail(), Some(err.cause())),
            None => send_not_found(
                &format!("Configuration {config_id} not found"),
                Some("CONFIG_NOT_FOUND"),
            ),
        }
    })
    .await
}

/// PUT /ntsctsf-time-synchronization/v1/configuration/{configId} — ConfigUpdate as
/// a whole-resource replace (#113).
async fn handle_config_replace(config_id: &str, request: &SbiRequest) -> SbiResponse {
    if let Err(refused) = owned_config(config_id, request, "ConfigUpdate") {
        return *refused;
    }
    let (data, config) = match parse_typed_body::<context::TimeSyncExposureConfig>(request) {
        Ok(pair) => pair,
        Err(resp) => return *resp,
    };
    if let Err(err) = config.validate() {
        return send_bad_request(&err.detail(), Some(err.cause()));
    }
    let mut config = config;
    config.raw = data;

    let config_id = config_id.to_string();
    run_update(async move {
        let _one_at_a_time = resource_lock(&config_id).await;
        let stored = match tsctsf_self().read() {
            Ok(c) => c.config_find(&config_id),
            Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
        };
        match stored {
            Some(stored) => commit_config(context::TimeSyncConfig { config, ..stored }).await,
            None => send_not_found(
                &format!("Configuration {config_id} not found"),
                Some("CONFIG_NOT_FOUND"),
            ),
        }
    })
    .await
}

/// Render a stored configuration, merging the typed members over the body as
/// received so an update is visible in the response.
fn updated_config_body(stored: &context::TimeSyncConfig, self_link: &str) -> serde_json::Value {
    let mut body = match serde_json::to_value(&stored.config) {
        Ok(serde_json::Value::Object(typed)) => {
            // Start from what the consumer sent, so unmodelled optional parameters
            // survive, then overlay the typed members, which are authoritative for
            // anything this build understands.
            let mut merged = match stored.config.raw.clone() {
                serde_json::Value::Object(raw) => raw,
                _ => serde_json::Map::new(),
            };
            for (k, v) in typed {
                if !v.is_null() {
                    merged.insert(k, v);
                }
            }
            serde_json::Value::Object(merged)
        }
        _ => stored.config.raw.clone(),
    };
    if let Some(obj) = body.as_object_mut() {
        obj.insert("configId".to_string(), serde_json::json!(stored.id));
        obj.insert("self".to_string(), serde_json::json!(self_link));
    }
    body
}

/// GET /ntsctsf-time-synchronization/v1/configuration/{configId} — 200/404.
async fn handle_config_get(config_id: &str, request: &SbiRequest) -> SbiResponse {
    let config = match owned_config(config_id, request, "ConfigGet") {
        Ok(config) => config,
        Err(refused) => return *refused,
    };
    // Returns the same server-canonical `self` link the create response carried,
    // overriding any client-supplied value in the stored body.
    let self_link = format!(
        "/ntsctsf-time-synchronization/v1/configuration/{}",
        config.id
    );
    SbiResponse::with_status(200)
        .with_json_body(&updated_config_body(&config, &self_link))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// DELETE /ntsctsf-time-synchronization/v1/configuration/{configId} — 204/404.
async fn handle_config_delete(config_id: &str, request: &SbiRequest) -> SbiResponse {
    if let Err(refused) = owned_config(config_id, request, "ConfigDelete") {
        return *refused;
    }
    let ctx = tsctsf_self();
    let removed = {
        let _after_an_update = resource_lock(config_id).await;
        match ctx.read() {
            Ok(c) => c.config_remove(config_id),
            Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
        }
    };
    match removed {
        Some(_) => {
            log::info!("Time-sync configuration removed: id={config_id}");
            // #284: a delete must retract what the create authorised, or the PCF is
            // left enforcing policy for a configuration that no longer exists.
            if actuation::enabled() {
                actuation::policy_authorization_delete(config_id).await;
            }
            report_capability_change();
            SbiResponse::with_status(204)
        }
        None => send_not_found(
            &format!("Configuration {config_id} not found"),
            Some("CONFIG_NOT_FOUND"),
        ),
    }
}

// ============================================================================
// #113: Ntsctsf_TimeSynchronization capability subscriptions (§5.2.27.2.6-.2.8)
// ============================================================================

/// POST /ntsctsf-time-synchronization/v1/subscriptions — CapsSubscribe
/// (§5.2.27.2.6). 201 + Location + the minted Subscription Correlation ID.
async fn handle_caps_subscribe(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the verified identity of its creator, checked before the
    // body is read or anything is stored.
    let owner = match owner_binding::owner_for_new_resource(request, "Subscribe") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let (data, mut sub) = match parse_typed_body::<context::CapsSubscription>(request) {
        Ok(pair) => pair,
        Err(resp) => return *resp,
    };
    sub.owner = owner;
    if let Err(err) = sub.validate() {
        return send_bad_request(&err.detail(), Some(err.cause()));
    }

    let ctx = tsctsf_self();
    let created = match ctx.read() {
        Ok(c) => c.caps_sub_create(sub),
        Err(_) => Err(TsctsfContextError::LockPoisoned),
    };
    let created = match created {
        Ok(sub) => sub,
        Err(
            err @ (TsctsfContextError::MaxConfigsReached
            | TsctsfContextError::MaxPerConsumerReached),
        ) => return send_error(507, "Insufficient Storage", err.detail(), Some(err.cause())),
        Err(err) => return send_internal_error(err.detail()),
    };

    let location = format!(
        "/ntsctsf-time-synchronization/v1/subscriptions/{}",
        created.subscription_id
    );
    log::info!(
        "Time-sync capability subscription created: id={}",
        created.subscription_id
    );
    let mut body = data;
    if let Some(obj) = body.as_object_mut() {
        obj.insert(
            "subscriptionId".to_string(),
            serde_json::json!(created.subscription_id),
        );
        obj.insert("self".to_string(), serde_json::json!(location));
    }
    SbiResponse::with_status(201)
        .with_header("Location", location.clone())
        .with_json_body(&body)
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// GET /ntsctsf-time-synchronization/v1/subscriptions/{subscriptionId} — 200/404.
async fn handle_caps_subscription_get(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = tsctsf_self();
    let sub = match ctx.read() {
        Ok(c) => c.caps_sub_find(subscription_id),
        Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
    };
    match sub {
        // #1865: read by the consumer that subscribed only.
        Some(sub) => {
            if let Some(refused) =
                owner_binding::refuse_non_owner(sub.owner.as_deref(), request, "Get")
            {
                return refused;
            }
            SbiResponse::with_status(200)
                .with_json_body(&sub)
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        None => send_not_found(
            &format!("Subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

/// DELETE /ntsctsf-time-synchronization/v1/subscriptions/{subscriptionId} —
/// CapsUnsubscribe (§5.2.27.2.7). 204/404/403: only the consumer that
/// subscribed may unsubscribe (#1865), checked before anything is removed.
async fn handle_caps_unsubscribe(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = tsctsf_self();
    let existing = match ctx.read() {
        Ok(c) => c.caps_sub_find(subscription_id),
        Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
    };
    if let Some(existing) = existing {
        if let Some(refused) =
            owner_binding::refuse_non_owner(existing.owner.as_deref(), request, "CapsUnsubscribe")
        {
            return refused;
        }
    }
    let removed = match ctx.read() {
        Ok(c) => c.caps_sub_remove(subscription_id),
        Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
    };
    match removed {
        Some(_) => {
            log::info!("Time-sync capability subscription removed: id={subscription_id}");
            SbiResponse::with_status(204)
        }
        None => send_not_found(
            &format!("Subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

// ============================================================================
// #113: Ntsctsf_ASTI (§5.2.27.4)
// ============================================================================

/// POST /ntsctsf-asti/v1/configurations — ASTI_Create (§5.2.27.4.2).
async fn handle_asti_create(request: &SbiRequest) -> SbiResponse {
    let owner = match new_resource_owner(request, "ASTI_Create") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let (data, mut cfg) = match parse_typed_body::<context::AstiConfig>(request) {
        Ok(pair) => pair,
        Err(resp) => return *resp,
    };
    cfg.owner = owner;
    if let Err(err) = cfg.validate() {
        return send_bad_request(&err.detail(), Some(err.cause()));
    }

    let ctx = tsctsf_self();
    let created = match ctx.read() {
        Ok(c) => c.asti_create(cfg),
        Err(_) => Err(TsctsfContextError::LockPoisoned),
    };
    let created = match created {
        Ok(cfg) => cfg,
        Err(err @ TsctsfContextError::MaxConfigsReached) => {
            return send_error(507, "Insufficient Storage", err.detail(), Some(err.cause()))
        }
        Err(err) => return send_internal_error(err.detail()),
    };

    let location = format!("/ntsctsf-asti/v1/configurations/{}", created.config_id);
    log::info!(
        "ASTI configuration created: id={} (af={})",
        created.config_id,
        created.af_id
    );
    let mut body = data;
    if let Some(obj) = body.as_object_mut() {
        obj.insert("configId".to_string(), serde_json::json!(created.config_id));
        obj.insert("self".to_string(), serde_json::json!(location));
    }
    SbiResponse::with_status(201)
        .with_header("Location", location.clone())
        .with_json_body(&body)
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// #1937: the stored ASTI configuration if `request` may act on it (404,
/// then 403 for anyone but its creator), before anything changes.
fn owned_asti(
    config_id: &str,
    request: &SbiRequest,
    operation: &str,
) -> Result<context::AstiConfig, Box<SbiResponse>> {
    let found = match tsctsf_self().read() {
        Ok(c) => c.asti_find(config_id),
        Err(_) => {
            return Err(Box::new(send_internal_error(
                "TSCTSF context lock poisoned",
            )))
        }
    };
    let Some(found) = found else {
        return Err(Box::new(send_not_found(
            &format!("ASTI configuration {config_id} not found"),
            Some("CONFIG_NOT_FOUND"),
        )));
    };
    match owner_binding::refuse_non_owner(found.owner.as_deref(), request, operation) {
        Some(refused) => Err(Box::new(refused)),
        None => Ok(found),
    }
}

/// GET /ntsctsf-asti/v1/configurations/{configId} — ASTI_Get (§5.2.27.4.5).
async fn handle_asti_get(config_id: &str, request: &SbiRequest) -> SbiResponse {
    match owned_asti(config_id, request, "ASTI_Get") {
        Ok(cfg) => SbiResponse::with_status(200)
            .with_json_body(&cfg)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(refused) => *refused,
    }
}

/// PATCH/PUT /ntsctsf-asti/v1/configurations/{configId} — ASTI_Update
/// (§5.2.27.4.3).
async fn handle_asti_update(config_id: &str, request: &SbiRequest) -> SbiResponse {
    if let Err(refused) = owned_asti(config_id, request, "ASTI_Update") {
        return *refused;
    }
    let data = match update_members(request) {
        Ok(data) => data,
        Err(refused) => return *refused,
    };
    let _one_at_a_time = resource_lock(config_id).await;
    let gone = || {
        send_not_found(
            &format!("ASTI configuration {config_id} not found"),
            Some("CONFIG_NOT_FOUND"),
        )
    };
    let ctx = tsctsf_self();
    let updated = match ctx.read() {
        Ok(c) => c.asti_updated(config_id, &data),
        Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
    };
    let updated = match updated {
        Some(Ok(updated)) => updated,
        Some(Err(err)) => return send_bad_request(&err.detail(), Some(err.cause())),
        None => return gone(),
    };
    if !ctx.read().is_ok_and(|c| c.asti_store(updated.clone())) {
        return gone();
    }
    // ASTI_UpdateNotify (§5.2.27.4, "UpdateNotify"): the configuration changed, so
    // tell the target the create registered, if any.
    notify_asti_update(&updated);
    log::info!("ASTI configuration updated: id={config_id}");
    SbiResponse::with_status(200)
        .with_json_body(&updated)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// DELETE /ntsctsf-asti/v1/configurations/{configId} — ASTI_Delete
/// (§5.2.27.4.4). 204/404.
async fn handle_asti_delete(config_id: &str, request: &SbiRequest) -> SbiResponse {
    if let Err(refused) = owned_asti(config_id, request, "ASTI_Delete") {
        return *refused;
    }
    let ctx = tsctsf_self();
    let removed = match ctx.read() {
        Ok(c) => c.asti_remove(config_id),
        Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
    };
    match removed {
        Some(_) => {
            log::info!("ASTI configuration removed: id={config_id}");
            SbiResponse::with_status(204)
        }
        None => send_not_found(
            &format!("ASTI configuration {config_id} not found"),
            Some("CONFIG_NOT_FOUND"),
        ),
    }
}

// ============================================================================
// #113: Ntsctsf_QoSandTSCAssistance (§5.2.27.3)
// ============================================================================

/// POST /ntsctsf-qos-tsctsf/v1/tsc-qos-requests — Create (§5.2.27.3.2). The
/// response carries the Transaction Reference ID.
async fn handle_qos_tsc_create(request: &SbiRequest) -> SbiResponse {
    let owner = match new_resource_owner(request, "Create") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let (data, mut session) = match parse_typed_body::<context::QosTscSession>(request) {
        Ok(pair) => pair,
        Err(resp) => return *resp,
    };
    session.owner = owner;
    if let Err(err) = session.validate() {
        return send_bad_request(&err.detail(), Some(err.cause()));
    }

    let ctx = tsctsf_self();
    let created = match ctx.read() {
        Ok(c) => c.qos_tsc_create(session),
        Err(_) => Err(TsctsfContextError::LockPoisoned),
    };
    let created = match created {
        Ok(s) => s,
        Err(err @ TsctsfContextError::MaxConfigsReached) => {
            return send_error(507, "Insufficient Storage", err.detail(), Some(err.cause()))
        }
        Err(err) => return send_internal_error(err.detail()),
    };

    let location = format!(
        "/ntsctsf-qos-tsctsf/v1/tsc-qos-requests/{}",
        created.transaction_ref_id
    );
    log::info!(
        "QoS/TSC assistance session created: transaction={} (af={})",
        created.transaction_ref_id,
        created.af_id
    );
    // #284: one without a UE address or a notification target (#3126) is not
    // actuated.
    if actuation::enabled() {
        match qos_tsc_app_session(&created) {
            Ok(asc) => {
                actuation::policy_authorization_create(
                    &created.transaction_ref_id,
                    &asc,
                    qos_tsc_session_held,
                )
                .await;
            }
            Err(reason) => log::warn!(
                "not actuating QoS/TSC session {}: {reason}",
                created.transaction_ref_id
            ),
        }
    }
    let mut body = data;
    if let Some(obj) = body.as_object_mut() {
        obj.insert(
            "transactionRefId".to_string(),
            serde_json::json!(created.transaction_ref_id),
        );
        obj.insert("self".to_string(), serde_json::json!(location));
    }
    SbiResponse::with_status(201)
        .with_header("Location", location.clone())
        .with_json_body(&body)
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// #1937: the stored QoS/TSC session if `request` may act on it (404, then
/// 403 for anyone but its creator), before anything changes.
fn owned_qos_tsc(
    transaction_id: &str,
    request: &SbiRequest,
    operation: &str,
) -> Result<context::QosTscSession, Box<SbiResponse>> {
    let found = match tsctsf_self().read() {
        Ok(c) => c.qos_tsc_find(transaction_id),
        Err(_) => {
            return Err(Box::new(send_internal_error(
                "TSCTSF context lock poisoned",
            )))
        }
    };
    let Some(found) = found else {
        return Err(Box::new(send_not_found(
            &format!("Transaction {transaction_id} not found"),
            Some("TRANSACTION_NOT_FOUND"),
        )));
    };
    match owner_binding::refuse_non_owner(found.owner.as_deref(), request, operation) {
        Some(refused) => Err(Box::new(refused)),
        None => Ok(found),
    }
}

/// GET /ntsctsf-qos-tsctsf/v1/tsc-qos-requests/{transactionRefId} — 200/404.
async fn handle_qos_tsc_get(transaction_id: &str, request: &SbiRequest) -> SbiResponse {
    match owned_qos_tsc(transaction_id, request, "Get") {
        Ok(s) => SbiResponse::with_status(200)
            .with_json_body(&s)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(refused) => *refused,
    }
}

/// PATCH/PUT /ntsctsf-qos-tsctsf/v1/tsc-qos-requests/{transactionRefId} — Update
/// (§5.2.27.3.3).
async fn handle_qos_tsc_update(transaction_id: &str, request: &SbiRequest) -> SbiResponse {
    if let Err(refused) = owned_qos_tsc(transaction_id, request, "Update") {
        return *refused;
    }
    let data = match update_members(request) {
        Ok(data) => data,
        Err(refused) => return *refused,
    };
    let transaction_id = transaction_id.to_string();
    run_update(async move { update_qos_tsc(&transaction_id, &data).await }).await
}

async fn update_qos_tsc(transaction_id: &str, data: &serde_json::Value) -> SbiResponse {
    let _one_at_a_time = resource_lock(transaction_id).await;
    let gone = || {
        send_not_found(
            &format!("Transaction {transaction_id} not found"),
            Some("TRANSACTION_NOT_FOUND"),
        )
    };
    let ctx = tsctsf_self();
    let (before, updated) = match ctx.read() {
        Ok(c) => (
            c.qos_tsc_find(transaction_id),
            c.qos_tsc_updated(transaction_id, data),
        ),
        Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
    };
    let (before, updated) = match (before, updated) {
        (Some(before), Some(Ok(updated))) => (before, updated),
        (_, Some(Err(err))) => return send_bad_request(&err.detail(), Some(err.cause())),
        _ => return gone(),
    };
    if actuation::enabled() {
        let (before, after) = (qos_tsc_app_session(&before), qos_tsc_app_session(&updated));
        if let Err(why) =
            actuation::policy_authorization_update(transaction_id, before, after).await
        {
            return not_authorised(&why);
        }
    }
    if !ctx.read().is_ok_and(|c| c.qos_tsc_store(updated.clone())) {
        return gone();
    }
    // Notify (§5.2.27.3): the authorised QoS changed, so tell the subscribers
    // this session is reported to.
    notify_qos_tsc_subscribers(transaction_id, &updated);
    log::info!("QoS/TSC assistance session updated: transaction={transaction_id}");
    SbiResponse::with_status(200)
        .with_json_body(&updated)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// DELETE /ntsctsf-qos-tsctsf/v1/tsc-qos-requests/{transactionRefId} — Delete
/// (§5.2.27.3.4). 204/404.
async fn handle_qos_tsc_delete(transaction_id: &str, request: &SbiRequest) -> SbiResponse {
    if let Err(refused) = owned_qos_tsc(transaction_id, request, "Delete") {
        return *refused;
    }
    let ctx = tsctsf_self();
    let removed = {
        let _after_an_update = resource_lock(transaction_id).await;
        match ctx.read() {
            Ok(c) => c.qos_tsc_remove(transaction_id),
            Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
        }
    };
    match removed {
        Some(_) => {
            log::info!("QoS/TSC assistance session removed: transaction={transaction_id}");
            // #284: retract the PCF authorisation this session created.
            if actuation::enabled() {
                actuation::policy_authorization_delete(transaction_id).await;
            }
            SbiResponse::with_status(204)
        }
        None => send_not_found(
            &format!("Transaction {transaction_id} not found"),
            Some("TRANSACTION_NOT_FOUND"),
        ),
    }
}

// ============================================================================
// #284: actuation glue -- the SBI handlers' view of `actuation`
// ============================================================================

/// The notification URI to give the PCF for a time-sync configuration.
///
/// The AF's own `notificationTargetAddr`: the PCF's TSC notifications are about
/// the configuration the AF asked for, so the AF is who wants them. A TSCTSF-side
/// callback would need a receiving route this build does not serve, and pointing
/// the PCF at a 404 would be worse than pointing it at the consumer.
fn time_sync_notif_uri(cfg: &context::TimeSyncExposureConfig) -> String {
    cfg.notification_target_addr.clone()
}

/// The same for a QoS/TSC session, which types its target as optional.
fn qos_tsc_notif_uri(session: &context::QosTscSession) -> String {
    session.notification_target_addr.clone().unwrap_or_default()
}

/// The body for the PCF for a time-sync configuration, or why there is none.
fn time_sync_app_session(
    cfg: &context::TimeSyncExposureConfig,
) -> Result<serde_json::Value, String> {
    let derived = actuation::derive_tsn_management(cfg);
    actuation::build_time_sync_app_session(cfg, &derived, &time_sync_notif_uri(cfg))
}

/// The same for a QoS/TSC session.
fn qos_tsc_app_session(session: &context::QosTscSession) -> Result<serde_json::Value, String> {
    actuation::build_qos_tsc_app_session(session, &qos_tsc_notif_uri(session))
}

/// Actuate a time-sync create: derive, then authorise with the PCF.
///
/// A no-op with the switch off, which is the shipped default. With it on, a
/// configuration that cannot produce a conformant body (no UE address, or
/// unmeetable clock-quality criteria) is DECLINED with the reason logged at warn
/// rather than half-sent -- the stored record and the 201 are unaffected either
/// way, because #113's control plane is the contract the consumer was answered
/// against.
async fn actuate_time_sync_create(config_id: &str, cfg: &context::TimeSyncExposureConfig) {
    if !actuation::enabled() {
        return;
    }
    let derived = actuation::derive_tsn_management(cfg);
    log::info!(
        "time-sync configuration {config_id} derives {} DS-TT port(s) + {} NW-TT port(s), \
         gmEnabled={}, clockQuality={:?}",
        derived.dstt_ports.len(),
        derived.nwtt_ports.len(),
        derived.gm_enabled,
        derived.clock_quality
    );
    match actuation::build_time_sync_app_session(cfg, &derived, &time_sync_notif_uri(cfg)) {
        Ok(asc) => {
            actuation::policy_authorization_create(config_id, &asc, time_sync_config_held).await;
        }
        Err(reason) => {
            log::warn!("not actuating time-sync configuration {config_id}: {reason}")
        }
    }
}

/// Recompute the derived capability set and fire `CapsNotify` if it changed
/// (#284 criterion 5).
///
/// This is the in-tree capability SOURCE that #113's `admin/capability-change`
/// route stood in for. It fires on a change, not on every request: a create that
/// alters nothing about the derived capabilities must not wake every subscriber.
fn report_capability_change() {
    if !actuation::enabled() {
        return;
    }
    let configs = match tsctsf_self().read() {
        Ok(c) => c.config_list(),
        Err(_) => return,
    };
    let caps = actuation::derive_capabilities(&configs);
    if actuation::capabilities_changed(&caps) {
        let notified = notify_capability_change(&caps);
        log::info!("CapsNotify (derived capability change): {notified} subscriber(s)");
    }
}

/// POST /ntsctsf-qos-tsctsf/v1/subscriptions — Subscribe (§5.2.27.3). One that
/// names a transaction is answered as a read of it is when the caller may not
/// read it (404, 403), and nothing is stored.
async fn handle_qos_tsc_subscribe(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the verified identity of its creator, checked before the
    // body is read or anything is stored.
    let owner = match owner_binding::owner_for_new_resource(request, "Subscribe") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let (data, mut sub) = match parse_typed_body::<context::QosTscSubscription>(request) {
        Ok(pair) => pair,
        Err(resp) => return *resp,
    };
    sub.owner = owner;
    if let Err(err) = sub.validate() {
        return send_bad_request(&err.detail(), Some(err.cause()));
    }
    if let Some(transaction_id) = sub.transaction_ref_id.as_deref() {
        if let Err(refused) = owned_qos_tsc(transaction_id, request, "Subscribe") {
            return *refused;
        }
    }

    let ctx = tsctsf_self();
    let created = match ctx.read() {
        Ok(c) => c.qos_tsc_sub_create(sub),
        Err(_) => Err(TsctsfContextError::LockPoisoned),
    };
    let created = match created {
        Ok(s) => s,
        Err(
            err @ (TsctsfContextError::MaxConfigsReached
            | TsctsfContextError::MaxPerConsumerReached),
        ) => return send_error(507, "Insufficient Storage", err.detail(), Some(err.cause())),
        Err(err) => return send_internal_error(err.detail()),
    };

    let location = format!(
        "/ntsctsf-qos-tsctsf/v1/subscriptions/{}",
        created.subscription_id
    );
    let mut body = data;
    if let Some(obj) = body.as_object_mut() {
        obj.insert(
            "subscriptionId".to_string(),
            serde_json::json!(created.subscription_id),
        );
        obj.insert("self".to_string(), serde_json::json!(location));
    }
    SbiResponse::with_status(201)
        .with_header("Location", location.clone())
        .with_json_body(&body)
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// GET /ntsctsf-qos-tsctsf/v1/subscriptions/{subscriptionId} — 200/404.
async fn handle_qos_tsc_subscription_get(
    subscription_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    let ctx = tsctsf_self();
    let sub = match ctx.read() {
        Ok(c) => c.qos_tsc_sub_find(subscription_id),
        Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
    };
    match sub {
        // #1865: read by the consumer that subscribed only.
        Some(s) => {
            if let Some(refused) =
                owner_binding::refuse_non_owner(s.owner.as_deref(), request, "Get")
            {
                return refused;
            }
            SbiResponse::with_status(200)
                .with_json_body(&s)
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        None => send_not_found(
            &format!("Subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

/// DELETE /ntsctsf-qos-tsctsf/v1/subscriptions/{subscriptionId} — Unsubscribe
/// (§5.2.27.3). 204/404/403: only the consumer that subscribed may
/// unsubscribe (#1865), checked before anything is removed.
async fn handle_qos_tsc_unsubscribe(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = tsctsf_self();
    let existing = match ctx.read() {
        Ok(c) => c.qos_tsc_sub_find(subscription_id),
        Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
    };
    if let Some(existing) = existing {
        if let Some(refused) =
            owner_binding::refuse_non_owner(existing.owner.as_deref(), request, "Unsubscribe")
        {
            return refused;
        }
    }
    let removed = match ctx.read() {
        Ok(c) => c.qos_tsc_sub_remove(subscription_id),
        Err(_) => return send_internal_error("TSCTSF context lock poisoned"),
    };
    match removed {
        Some(_) => SbiResponse::with_status(204),
        None => send_not_found(
            &format!("Subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

// ============================================================================
// #113: notifications (ConfigUpdateNotify, CapsNotify, ASTI UpdateNotify, Notify)
// ============================================================================

/// POST a notification body to a consumer-supplied target address.
///
/// Best-effort: a failure is logged and never propagated to the consumer whose
/// request triggered it. The alternative would let an unreachable AF fail the
/// operation that changed the configuration, which is a worse outcome than a
/// missed notification. True when the target answered, whatever its status.
///
/// The address is logged without its path, where a consumer puts a secret token
/// (#3128).
async fn post_notification(
    target: &str,
    callback: nextgcore_sbi::callback::Callback,
    kind: &str,
    body: &serde_json::Value,
) -> bool {
    use nextgcore_sbi::constants::content_type;

    let Some((host, port, path)) = split_target(target) else {
        log::warn!(
            "{kind}: notification target {} is not a usable URI; not sent",
            loggable_target(target)
        );
        return false;
    };
    let request = callback
        .request(&path)
        .with_body(body.to_string(), content_type::APPLICATION_JSON);
    let client = nextgcore_sbi::client::SbiClient::new(
        nextgcore_sbi::security::sbi_peer_client_config(&host, port)
            .with_connect_timeout(std::time::Duration::from_secs(2))
            .with_request_timeout(std::time::Duration::from_secs(3)),
    );
    match client.send_request(request).await {
        Ok(resp) => {
            log::info!(
                "{kind} → {}: status={}",
                loggable_target(target),
                resp.status
            );
            true
        }
        Err(e) => {
            log::warn!("{kind} → {} failed: {e}", loggable_target(target));
            false
        }
    }
}

/// #3128: a notification target as it may be logged.
fn loggable_target(target: &str) -> String {
    nextgcore_sbi::log_redact::target_origin(target)
}

/// Split a notification target address into (host, port, path).
///
/// The address is consumer-supplied and TS 29.571 types it as a URI, so both a
/// bare authority and a full URI with a path are accepted. A target with no usable
/// host is refused rather than guessed at: notifying the wrong node is worse than
/// not notifying.
fn split_target(target: &str) -> Option<(String, u16, String)> {
    let without_scheme = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .unwrap_or(target);
    let default_port = if target.starts_with("https://") {
        443
    } else {
        80
    };
    let (authority, path) = match without_scheme.find('/') {
        Some(i) => (&without_scheme[..i], without_scheme[i..].to_string()),
        None => (without_scheme, "/".to_string()),
    };
    if authority.is_empty() {
        return None;
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => {
            Some((host.to_string(), port.parse().ok()?, path))
        }
        _ => Some((authority.to_string(), default_port, path)),
    }
}

/// ConfigUpdateNotify (§5.2.27.2.5): tell the configuration's notification target
/// that it changed.
fn notify_config_update(stored: &context::TimeSyncConfig, body: &serde_json::Value) {
    let target = stored.config.notification_target_addr.clone();
    if target.trim().is_empty() {
        return;
    }
    let mut notification = serde_json::json!({
        "configId": stored.id,
        "timeSyncExposureConfig": body,
    });
    if let Some(id) = &stored.config.notification_correlation_id {
        notification["notifyCorrelationId"] = serde_json::json!(id);
    }
    notifier::send(
        &target,
        nextgcore_sbi::callback::Callback::NTSCTSF_TIME_SYNC_CONFIG,
        "ConfigUpdateNotify",
        notification,
    );
}

/// ASTI UpdateNotify (§5.2.27.4): tell the configuration's notification target, if
/// one was registered, that the access-stratum time distribution changed.
fn notify_asti_update(cfg: &context::AstiConfig) {
    let Some(target) = cfg
        .notification_target_addr
        .as_deref()
        .filter(|t| !t.trim().is_empty())
    else {
        return;
    };
    let mut notification = serde_json::json!({
        "configId": cfg.config_id,
        "astiConfig": cfg,
    });
    if let Some(id) = &cfg.notification_correlation_id {
        notification["notifyCorrelationId"] = serde_json::json!(id);
    }
    notifier::send(
        target,
        nextgcore_sbi::callback::Callback::NTSCTSF_ASTI,
        "ASTI UpdateNotify",
        notification,
    );
}

/// Whether a consumer that subscribed as `subscriber` may be sent a QoS/TSC
/// session of `owner`: exactly when it could read the session
/// (`owner_binding::non_owner_refusal_with`, for a caller whose identity was
/// verified when it subscribed). `required` is `owner_binding::identity_required`:
///
/// - an owned session goes to its owner's subscriptions only, so never to one
///   made with no verified identity;
/// - an ownerless session (created with no verified identity) goes to every
///   subscriber under `dev`, and to none under `production`.
fn subscriber_may_read(subscriber: Option<&str>, owner: Option<&str>, required: bool) -> bool {
    match (subscriber, owner) {
        (Some(subscriber), Some(owner)) => owner_binding::same_nf_instance_id(subscriber, owner),
        (None, Some(_)) => false,
        (_, None) => !required,
    }
}

/// QoSandTSCAssistance Notify (§5.2.27.3): tell the subscribers scoped to this
/// transaction, and the unscoped ones (no `transactionRefId`), that may read the
/// session ([`subscriber_may_read`]).
///
/// An unscoped subscription covers the sessions of the consumer that made it, not
/// those of other consumers: TS 23.502 §5.2.27.3.6 subscribes to events "about the
/// AF session with requested QoS", and the notification carries the session. The
/// owner is compared for a scoped subscription too, here as well as at Subscribe.
fn notify_qos_tsc_subscribers(transaction_id: &str, session: &context::QosTscSession) {
    let ctx = tsctsf_self();
    let subs = match ctx.read() {
        Ok(c) => c.qos_tsc_sub_list(),
        Err(_) => return,
    };
    let required = owner_binding::identity_required();
    for sub in subs {
        if !subscriber_may_read(sub.owner.as_deref(), session.owner.as_deref(), required) {
            continue;
        }
        let scoped = sub
            .transaction_ref_id
            .as_deref()
            .is_none_or(|t| t == transaction_id);
        if !scoped {
            continue;
        }
        let mut notification = serde_json::json!({
            "transactionRefId": transaction_id,
            "tscQosSession": session,
        });
        if let Some(id) = &sub.notification_correlation_id {
            notification["notifyCorrelationId"] = serde_json::json!(id);
        }
        notifier::send(
            &sub.notification_target_addr,
            nextgcore_sbi::callback::Callback::NTSCTSF_QOS_TSC_EVENT,
            "QoSandTSCAssistance Notify",
            notification,
        );
    }
}

/// CapsNotify (§5.2.27.2.8): tell every capability subscriber about a change in
/// the reported time-synchronization capabilities.
///
/// Exposed (rather than private) because the trigger is a capability change in the
/// 5GS, which this build has no source for — the actuation leg that would report
/// one is split out as its own issue. So this is called by the admin trigger below
/// and by tests, and the absence of an in-tree producer is stated rather than left
/// to be discovered.
pub fn notify_capability_change(capabilities: &serde_json::Value) -> usize {
    let ctx = tsctsf_self();
    let subs = match ctx.read() {
        Ok(c) => c.caps_sub_list(),
        Err(_) => return 0,
    };
    let mut sent = 0usize;
    for sub in subs {
        let mut notification = serde_json::json!({
            "subscriptionId": sub.subscription_id,
            "timeSyncCapabilities": capabilities,
        });
        if let Some(id) = &sub.notification_correlation_id {
            notification["notifyCorrelationId"] = serde_json::json!(id);
        }
        if notifier::send(
            &sub.notification_target_addr,
            nextgcore_sbi::callback::Callback::NTSCTSF_TIME_SYNC_CAPABILITY,
            "CapsNotify",
            notification,
        ) {
            sent += 1;
        }
    }
    sent
}

/// POST /ntsctsf-time-synchronization/v1/admin/capability-change — fan a
/// capability change out to every CapsSubscribe subscriber (#113).
///
/// Administrative, not a service operation: see the router comment. Answers 200
/// with the number of subscribers notified, so an operator can tell "notified
/// nobody because nobody subscribed" from "notified nobody because the fan-out is
/// broken" — two states a 204 would conflate.
///
/// # A TEST-ONLY SHIM as of #284
///
/// #113 added this because `CapsNotify` had no in-tree producer at all. It now has
/// one: [`report_capability_change`] recomputes the derived capability set on every
/// configuration change and fires the notification when it differs. This route is
/// kept rather than removed for two reasons — #113's subscribe/notify/unsubscribe
/// test drives the fan-out through it, and it lets an operator force a fan-out
/// while diagnosing — but it is **not** a capability source and must not be
/// mistaken for one. Anything relying on it in a deployment is relying on a shim.
async fn handle_admin_capability_change(request: &SbiRequest) -> SbiResponse {
    let capabilities: serde_json::Value = match &request.http.content {
        Some(body) => match serde_json::from_str(body) {
            Ok(v) => v,
            Err(e) => {
                return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_MSG_FORMAT"))
            }
        },
        None => serde_json::json!({}),
    };
    let notified = notify_capability_change(&capabilities);
    log::info!("CapsNotify fan-out: {notified} subscriber(s)");
    SbiResponse::with_status(200)
        .with_json_body(&serde_json::json!({ "notified": notified }))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// Build the NFProfile registered with the NRF (TS 29.510): nfType TSCTSF
/// advertising the ntsctsf-time-synchronization service (TS 29.565).
fn build_nf_profile(
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    scheme: nextgcore_sbi::types::UriScheme,
) -> serde_json::Value {
    nextgcore_sbi::nf_profiles::visible_to_nwdaf(
        nextgcore_sbi::nf_addressing::classify_profile_host(
            serde_json::json!({
                "nfInstanceId": nf_instance_id,
                "nfType": "TSCTSF",
                "nfStatus": "REGISTERED",
                "ipv4Addresses": [sbi_addr],
                // #113: all THREE services TS 23.501 Table 7.2.26-1 mandates, not just
                // the one. Advertising only `ntsctsf-time-synchronization` while serving
                // the other two would make them undiscoverable, and advertising services
                // that are not served would be worse -- so this list and the router are
                // changed together.
                "nfServices": [
                    {
                        "serviceInstanceId": format!("{nf_instance_id}-ntsctsf-time-synchronization"),
                        "serviceName": "ntsctsf-time-synchronization",
                        "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                        "scheme": scheme.as_str(),
                        "nfServiceStatus": "REGISTERED",
                        "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}]
                    },
                    {
                        "serviceInstanceId": format!("{nf_instance_id}-ntsctsf-asti"),
                        "serviceName": "ntsctsf-asti",
                        "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                        "scheme": scheme.as_str(),
                        "nfServiceStatus": "REGISTERED",
                        "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}]
                    },
                    {
                        "serviceInstanceId": format!("{nf_instance_id}-ntsctsf-qos-tsctsf"),
                        "serviceName": "ntsctsf-qos-tsctsf",
                        "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                        "scheme": scheme.as_str(),
                        "nfServiceStatus": "REGISTERED",
                        "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}]
                    }
                ],
                "allowedNfTypes": ["AF", "NEF", "PCF", "SMF", "SCP"],
                "heartBeatTimer": 10
            }),
            sbi_addr,
        ),
    )
}

/// #1322: the host to register with the NRF: `--sbi-advertise`, else
/// `NEXTGCORE_SBI_ADVERTISE` (`env_advertise`), else the bind when it is not a
/// wildcard. `Err` (registration skipped, the reason logged) with none of them.
fn nrf_registration_host(
    sbi_addr: &str,
    sbi_port: u16,
    cli_advertise: Option<&str>,
    env_advertise: Option<&str>,
) -> Result<String, String> {
    nextgcore_core::sockaddr::SbiEndpoint::resolve_with_env(
        Some(sbi_addr),
        Some(sbi_port),
        cli_advertise,
        env_advertise,
        None,
        None,
        None,
        sbi_port,
    )
    .registration_host()
    .map(str::to_string)
}

/// Register TSCTSF with NRF (PUT /nnrf-nfm/v1/nf-instances/{id}, nwdafd
/// pattern). Missing NRF URI skips registration; failure is non-fatal.
async fn register_with_nrf(
    sbi_ctx: Arc<SbiContext>,
    sbi_addr: &str,
    sbi_port: u16,
    nf_instance_id: &str,
    sbi_scheme: nextgcore_sbi::types::UriScheme,
) -> Result<(), String> {
    let nrf_uri = sbi_ctx.get_nrf_uri().await;
    let nrf_uri = match nrf_uri {
        Some(uri) => uri,
        None => {
            log::debug!("No NRF URI configured, skipping NRF registration");
            return Ok(());
        }
    };

    log::info!("Registering TSCTSF with NRF at {nrf_uri}");

    let (nrf_host, nrf_port) = parse_host_port(&nrf_uri).ok_or("Invalid NRF URI")?;
    let client = sbi_ctx.get_client(&nrf_host, nrf_port).await;

    let nf_profile = build_nf_profile(nf_instance_id, sbi_addr, sbi_port, sbi_scheme);

    let path = format!("/nnrf-nfm/v1/nf-instances/{nf_instance_id}");
    log::debug!("NRF registration: PUT {path}");

    let response = client
        .put_json(&path, &nf_profile)
        .await
        .map_err(|e| format!("NRF registration failed: {e}"))?;

    match response.status {
        200 | 201 => {
            log::info!("TSCTSF registered with NRF successfully (id={nf_instance_id})");
            // #434: what a 404 heartbeat re-registers if the NRF loses us.
            nextgcore_sbi::heartbeat::set_registered_profile(&nf_profile);

            let mut self_instance = nextgcore_sbi::context::NfInstance::new(
                nf_instance_id,
                nextgcore_sbi::types::NfType::Tsctsf,
            );
            nextgcore_sbi::nf_addressing::set_instance_host(&mut self_instance, sbi_addr);
            let mut svc = nextgcore_sbi::context::NfService::new(
                "ntsctsf-time-synchronization",
                nextgcore_sbi::types::SbiServiceType::NtsctsfTimeSynchronization,
            );
            svc.port = sbi_port;
            nextgcore_sbi::nf_addressing::set_service_host(&mut svc, sbi_addr);
            self_instance.add_service(svc);
            sbi_ctx.set_self_instance(self_instance).await;

            Ok(())
        }
        _ => Err(format!(
            "NRF registration returned status {}",
            response.status
        )),
    }
}

/// Parse host and port from a URI string (e.g., "http://localhost:7777")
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
mod tests {
    use super::*;

    /// Serializes tests that touch any process-global in this crate.
    ///
    /// #284 moved the static itself to `context`, beside the context it guards, so
    /// `actuation`'s tests reach the SAME lock: they flip the actuation switch,
    /// which these handlers read. A second lock declared here would be a second
    /// disjoint agreement over one ambient state -- #308's defect, and #276 showed
    /// that shape hangs the suite.
    fn lock_globals() -> std::sync::MutexGuard<'static, ()> {
        crate::context::PROCESS_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    // #1865: these tests act as ONE verified consumer. Under the default
    // (production) SBI profile an anonymous create is refused, and whether a
    // sibling has already set the `dev` override depends on test order. So this
    // wrapper shadows the glob-imported router and gives a request with no
    // identity the verified token of [`TEST_CONSUMER_1865`]; the #1865 tests call
    // `super::tsctsf_sbi_request_handler` directly.
    const TEST_CONSUMER_1865: &str = "cccccccc-1865-4000-8000-00000000000c";

    async fn tsctsf_sbi_request_handler(mut request: SbiRequest) -> SbiResponse {
        if request.oauth2_subject.is_none() && request.peer_cert_nf_instance_id.is_none() {
            request.oauth2_subject = Some(TEST_CONSUMER_1865.to_string());
        }
        super::tsctsf_sbi_request_handler(request).await
    }

    const OWNER_1865: &str = "aaaaaaaa-1865-4000-8000-00000000000a";
    const OTHER_1865: &str = "bbbbbbbb-1865-4000-8000-00000000000b";

    fn owned_1865(mut request: SbiRequest) -> SbiRequest {
        request.oauth2_subject = Some(OWNER_1865.to_string());
        request
    }

    /// Every caller that is not [`OWNER_1865`], each labelled.
    fn strangers_1865(request: impl Fn() -> SbiRequest) -> Vec<(&'static str, SbiRequest)> {
        let mut foreign_cert = request();
        foreign_cert.peer_cert_nf_instance_id = Some(OTHER_1865.to_string());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        foreign_cert.peer_cert_nf_types = vec!["AF".into()];
        let mut foreign_token = request();
        foreign_token.oauth2_subject = Some(OTHER_1865.to_string());
        let mut mismatch = request();
        mismatch.peer_cert_nf_instance_id = Some(OWNER_1865.to_string());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        mismatch.peer_cert_nf_types = vec!["AF".into()];
        mismatch.oauth2_subject = Some(OTHER_1865.to_string());
        vec![
            ("foreign certificate", foreign_cert),
            ("foreign token", foreign_token),
            ("anonymous", request()),
            ("certificate/token mismatch", mismatch),
        ]
    }

    /// #1971: `admin/capability-change` is not served on the SBI listener:
    /// a request there is 404 and pushes no CapsNotify, while the admin
    /// listener's handler still serves it. The admin listener binds loopback
    /// only.
    ///
    /// REVERT-VERIFIED: with the SBI router dispatching the admin path to
    /// `handle_admin_capability_change` again, the SBI request is not 404 and
    /// the first assertion fails; with the loopback check removed from
    /// `admin_listen_addr`, `0.0.0.0` is accepted.
    #[test]
    fn the_admin_capability_change_is_not_on_the_sbi_1971() {
        let _g = lock_globals();
        reset_context();
        let body = serde_json::json!({});
        let sbi = block_on(super::tsctsf_sbi_request_handler(owned_1865(post(
            "/ntsctsf-time-synchronization/v1/admin/capability-change",
            body.clone(),
        ))));
        assert_eq!(sbi.status, 404, "not on the SBI: {:?}", sbi.http.content);
        assert!(
            sbi.http
                .content
                .as_deref()
                .unwrap_or_default()
                .contains("not served on the SBI"),
            "{:?}",
            sbi.http.content
        );
        let admin = block_on(super::tsctsf_admin_request_handler(post(
            "/ntsctsf-time-synchronization/v1/admin/capability-change",
            body,
        )));
        assert_ne!(admin.status, 404, "served on the admin listener");
        let other = block_on(super::tsctsf_admin_request_handler(SbiRequest::get(
            "/ntsctsf-time-synchronization/v1/configuration/x",
        )));
        assert_eq!(other.status, 404, "the admin listener serves nothing else");

        assert!(admin_listen_addr("127.0.0.1", 7791).is_ok());
        assert!(admin_listen_addr("::1", 7791).is_ok());
        for host in ["0.0.0.0", "10.0.0.5", "::"] {
            let err = admin_listen_addr(host, 7791).expect_err(host).to_string();
            assert!(err.contains("loopback"), "{host}: {err}");
        }
    }

    /// #1937: a time-sync configuration, an ASTI configuration and a QoS/TSC
    /// session are each read, updated and removed only by the AF that created
    /// it. Every other caller gets 403 on GET, PATCH, PUT and DELETE, and the
    /// resource is unchanged and still there; the owner then succeeds; a create
    /// whose certificate and token disagree stores nothing. Through the real
    /// router.
    ///
    /// REVERT-VERIFIED separately: with `owned_config`, `owned_asti` or
    /// `owned_qos_tsc` returning the record unchecked, a stranger's GET of that
    /// resource is 200 and the first stranger assertion names it; with
    /// `new_resource_owner` returning `Ok(None)`, the mismatched create is 201.
    #[test]
    fn config_asti_and_qos_tsc_are_managed_by_their_creator_1937() {
        let _g = lock_globals();
        reset_context();
        block_on(async {
            for (collection, body, id_member) in [
                (
                    "/ntsctsf-time-synchronization/v1/configuration",
                    serde_json::json!({
                        "timeDomain": 1, "timeSyncErrorBudget": 250,
                        "notificationTargetAddr": "http://af.example.com/notify",
                        "upNodeId": "upf1.example.com",
                    }),
                    "configId",
                ),
                (
                    "/ntsctsf-asti/v1/configurations",
                    serde_json::json!({
                        "afId": "af-1937", "supi": "imsi-001010000001937",
                        "asTimeDisEnabled": true,
                    }),
                    "configId",
                ),
                (
                    "/ntsctsf-qos-tsctsf/v1/tsc-qos-requests",
                    serde_json::json!({
                        "afId": "af-1937", "gpsi": "msisdn-491700001937",
                        "flowDescriptions": ["permit out ip from any to assigned"],
                        "qosReference": "qos-ref-1937",
                    }),
                    "transactionRefId",
                ),
            ] {
                // A mismatched create stores nothing.
                let mut mismatched = post(collection, body.clone());
                mismatched.peer_cert_nf_instance_id = Some(OWNER_1865.to_string());
                // #2065: typed, as a consumer's certificate is (RFC 9310).
                mismatched.peer_cert_nf_types = vec!["AF".into()];
                mismatched.oauth2_subject = Some(OTHER_1865.to_string());
                let r = super::tsctsf_sbi_request_handler(mismatched).await;
                assert_eq!(
                    r.status, 403,
                    "{collection} mismatched create: {:?}",
                    r.http.content
                );

                let created =
                    super::tsctsf_sbi_request_handler(owned_1865(post(collection, body.clone())))
                        .await;
                assert_eq!(
                    created.status, 201,
                    "{collection}: {:?}",
                    created.http.content
                );
                let created: serde_json::Value =
                    serde_json::from_str(created.http.content.as_deref().unwrap()).unwrap();
                let id = created[id_member].as_str().expect("id").to_string();
                let path = format!("{collection}/{id}");
                let get = || SbiRequest::get(path.clone());
                let still_there = || async {
                    super::tsctsf_sbi_request_handler(owned_1865(get()))
                        .await
                        .status
                        == 200
                };

                for (who, req) in strangers_1865(get) {
                    let r = super::tsctsf_sbi_request_handler(req).await;
                    assert_eq!(r.status, 403, "{path} GET by {who}: {:?}", r.http.content);
                }
                for (who, req) in strangers_1865(|| SbiRequest::delete(path.clone())) {
                    let r = super::tsctsf_sbi_request_handler(req).await;
                    assert_eq!(
                        r.status, 403,
                        "{path} DELETE by {who}: {:?}",
                        r.http.content
                    );
                    assert!(still_there().await, "{path}: still there after {who}");
                }
                for (who, req) in strangers_1865(|| patch(&path, serde_json::json!({}))) {
                    let r = super::tsctsf_sbi_request_handler(req).await;
                    assert_eq!(r.status, 403, "{path} PATCH by {who}: {:?}", r.http.content);
                }
                for (who, req) in strangers_1865(|| put(&path, body.clone())) {
                    let r = super::tsctsf_sbi_request_handler(req).await;
                    assert_eq!(r.status, 403, "{path} PUT by {who}: {:?}", r.http.content);
                }

                let r =
                    super::tsctsf_sbi_request_handler(owned_1865(SbiRequest::delete(path.clone())))
                        .await;
                assert_eq!(
                    r.status, 204,
                    "{path}: the owner deletes: {:?}",
                    r.http.content
                );
            }
        });
    }

    /// #1865: a time-sync capability subscription and a QoS/TSC subscription
    /// are each read and removed only by the consumer that created it; every
    /// other caller gets 403 and the subscription stays; the owner then
    /// succeeds; a create whose certificate and token disagree stores nothing.
    /// Through the real router. REVERT-VERIFIED separately: the CapsUnsubscribe
    /// check removed (a stranger's caps DELETE returns 204); the caps GET check
    /// removed (200); the QoS Unsubscribe check removed (204); the QoS GET check
    /// removed (200); the caps create binding removed (the mismatched create
    /// returns 201); the QoS create binding removed (201).
    #[test]
    fn subscriptions_are_managed_by_their_creator_1865() {
        let _g = lock_globals();
        reset_context();
        block_on(async {
            for (collection, body) in [
                (
                    "/ntsctsf-time-synchronization/v1/subscriptions",
                    serde_json::json!({
                        "notificationTargetAddr": "http://af-1865/notify",
                        "afServiceId": "af-svc-1865",
                    }),
                ),
                (
                    "/ntsctsf-qos-tsctsf/v1/subscriptions",
                    serde_json::json!({
                        "notificationTargetAddr": "http://af-1865/notify",
                        "events": ["QOS_NOT_GUARANTEED"],
                    }),
                ),
            ] {
                let created =
                    super::tsctsf_sbi_request_handler(owned_1865(post(collection, body.clone())))
                        .await;
                assert_eq!(created.status, 201, "{collection}");
                let created: serde_json::Value =
                    serde_json::from_str(created.http.content.as_deref().unwrap()).unwrap();
                let id = created["subscriptionId"].as_str().unwrap().to_string();
                assert!(
                    created.get("owner").is_none(),
                    "the owner never reaches the wire: {created}"
                );
                let uri = format!("{collection}/{id}");
                for (who, req) in strangers_1865(|| SbiRequest::get(uri.clone())) {
                    let resp = super::tsctsf_sbi_request_handler(req).await;
                    assert_eq!(resp.status, 403, "{who} GET {collection}");
                }
                for (who, req) in strangers_1865(|| SbiRequest::delete(uri.clone())) {
                    let resp = super::tsctsf_sbi_request_handler(req).await;
                    assert_eq!(resp.status, 403, "{who} DELETE {collection}");
                }
                let still =
                    super::tsctsf_sbi_request_handler(owned_1865(SbiRequest::get(uri.clone())))
                        .await;
                assert_eq!(
                    still.status, 200,
                    "{collection}: still stored, owner reads it"
                );
                let mut by_cert = SbiRequest::delete(uri.clone());
                by_cert.peer_cert_nf_instance_id = Some(OWNER_1865.to_uppercase());
                // #2065: typed, as a consumer's certificate is (RFC 9310).
                by_cert.peer_cert_nf_types = vec!["AF".into()];
                assert_eq!(super::tsctsf_sbi_request_handler(by_cert).await.status, 204);
                let gone =
                    super::tsctsf_sbi_request_handler(owned_1865(SbiRequest::delete(uri.clone())))
                        .await;
                assert_eq!(gone.status, 404, "{collection}: removed");

                let mut mixed = post(collection, body);
                mixed.peer_cert_nf_instance_id = Some(OWNER_1865.to_string());
                // #2065: typed, as a consumer's certificate is (RFC 9310).
                mixed.peer_cert_nf_types = vec!["AF".into()];
                mixed.oauth2_subject = Some(OTHER_1865.to_string());
                assert_eq!(
                    super::tsctsf_sbi_request_handler(mixed).await.status,
                    403,
                    "{collection}: a mismatched creator"
                );
            }
            let ctx = tsctsf_self();
            let ctx = ctx.read().unwrap();
            assert_eq!(ctx.caps_sub_count(), 0, "no caps subscription stored");
            assert_eq!(ctx.qos_tsc_sub_count(), 0, "no QoS subscription stored");
        });
    }

    /// Create a QoS/TSC session as `who` (`None`: no verified identity) and
    /// return its transaction reference ID.
    async fn qos_session_of(who: Option<&str>) -> String {
        let mut request = post(
            "/ntsctsf-qos-tsctsf/v1/tsc-qos-requests",
            serde_json::json!({
                "afId": "af-1",
                "ueIpv4": "10.45.0.7",
                "flowDescriptions": ["permit out ip from any to assigned"],
                "qosReference": "qos-ref-1",
            }),
        );
        request.oauth2_subject = who.map(str::to_string);
        let created = super::tsctsf_sbi_request_handler(request).await;
        assert_eq!(created.status, 201, "{:?}", created.http.content);
        let body: serde_json::Value =
            serde_json::from_str(created.http.content.as_deref().unwrap()).unwrap();
        body["transactionRefId"].as_str().unwrap().to_string()
    }

    /// Subscribe as `who`; the correlation ID tells the notifications apart.
    async fn qos_subscribe(
        who: Option<&str>,
        target: &str,
        correlation: &str,
        transaction: Option<&str>,
    ) -> SbiResponse {
        let mut body = serde_json::json!({
            "notificationTargetAddr": target,
            "notificationCorrelationId": correlation,
            "events": ["QOS_NOT_GUARANTEED"],
        });
        if let Some(id) = transaction {
            body["transactionRefId"] = serde_json::json!(id);
        }
        let mut request = post("/ntsctsf-qos-tsctsf/v1/subscriptions", body);
        request.oauth2_subject = who.map(str::to_string);
        super::tsctsf_sbi_request_handler(request).await
    }

    /// Update `transaction` as `who`; the correlation IDs notified, sorted.
    async fn notified_on_update(
        who: Option<&str>,
        transaction: &str,
        (target, seen): (&str, &std::sync::Mutex<Vec<(String, serde_json::Value)>>),
    ) -> Vec<String> {
        seen.lock().unwrap().clear();
        let mut request = patch(
            &format!("/ntsctsf-qos-tsctsf/v1/tsc-qos-requests/{transaction}"),
            serde_json::json!({ "periodicity": 1000 }),
        );
        request.oauth2_subject = who.map(str::to_string);
        let updated = super::tsctsf_sbi_request_handler(request).await;
        assert_eq!(updated.status, 200, "{:?}", updated.http.content);
        notifier::settled(target).await;
        let mut got: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|(_, n)| {
                assert_eq!(n["transactionRefId"], serde_json::json!(transaction));
                n["notifyCorrelationId"].as_str().unwrap().to_string()
            })
            .collect();
        got.sort();
        got
    }

    /// A subscription without a `transactionRefId` covers the sessions of the
    /// consumer that made it: an update of one consumer's session is notified to
    /// that consumer only, whichever of the two updates. Through the real router.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn an_unscoped_subscription_covers_its_own_sessions_only() {
        let _g = lock_globals();
        reset_context();
        let (sink, target, seen) = spawn_notification_sink().await;
        let (a, b) = (Some(OWNER_1865), Some(OTHER_1865));
        let of_a = qos_session_of(a).await;
        let of_b = qos_session_of(b).await;
        // The identity is a UUID: another spelling of it is the same consumer.
        let upper_a = OWNER_1865.to_uppercase();
        for (who, name) in [
            (a, "a"),
            (Some(upper_a.as_str()), "a-upper"),
            (b, "b"),
            (None, "anonymous"),
        ] {
            assert_eq!(qos_subscribe(who, &target, name, None).await.status, 201);
        }
        assert_eq!(
            notified_on_update(a, &of_a, (&target, &seen)).await,
            ["a", "a-upper"],
            "A's session"
        );
        assert_eq!(
            notified_on_update(b, &of_b, (&target, &seen)).await,
            ["b"],
            "B's"
        );
        sink.stop().await.expect("stop");
    }

    /// A subscription that names a transaction the caller may not read gets the
    /// answer a read of it gets, and is not stored: 403 for another consumer's,
    /// 404 for one that does not exist. The owner's is served.
    #[test]
    fn a_subscription_to_a_transaction_is_refused_like_a_read_of_it() {
        let _g = lock_globals();
        reset_context();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        block_on(async {
            let target = "http://127.0.0.1:9/notify";
            let of_a = qos_session_of(Some(OWNER_1865)).await;
            let get =
                |id: &str| SbiRequest::get(format!("/ntsctsf-qos-tsctsf/v1/tsc-qos-requests/{id}"));
            let subscribe = |id: &str| {
                post(
                    "/ntsctsf-qos-tsctsf/v1/subscriptions",
                    serde_json::json!({
                        "notificationTargetAddr": target,
                        "transactionRefId": id,
                        "events": ["QOS_NOT_GUARANTEED"],
                    }),
                )
            };
            let problem = |r: &SbiResponse| {
                let body: serde_json::Value =
                    serde_json::from_str(r.http.content.as_deref().unwrap()).unwrap();
                (r.status, body["title"].clone(), body["cause"].clone())
            };
            for (id, status) in [(of_a.as_str(), 403), ("no-such-transaction", 404)] {
                let reads = strangers_1865(|| get(id));
                let subscribes = strangers_1865(|| subscribe(id));
                for ((who, read), (_, sub)) in reads.into_iter().zip(subscribes) {
                    // Identity is checked first on a create, so a caller whose
                    // certificate and token disagree is 403 whatever it names.
                    if who == "certificate/token mismatch" && status == 404 {
                        continue;
                    }
                    let read = super::tsctsf_sbi_request_handler(read).await;
                    let sub = super::tsctsf_sbi_request_handler(sub).await;
                    assert_eq!(read.status, status, "{who} reads {id}");
                    assert_eq!(problem(&sub), problem(&read), "{who} subscribes to {id}");
                }
            }
            assert_eq!(tsctsf_self().read().unwrap().qos_tsc_sub_count(), 0);
            let own = qos_subscribe(Some(OWNER_1865), target, "a", Some(&of_a)).await;
            assert_eq!(own.status, 201, "{:?}", own.http.content);
        });
    }

    /// The owner is compared when a notification is sent, not only at Subscribe:
    /// a stored subscription of B to A's transaction is not notified.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn a_stored_subscription_to_another_consumers_transaction_is_not_notified() {
        let _g = lock_globals();
        reset_context();
        let (sink, target, seen) = spawn_notification_sink().await;
        let a = Some(OWNER_1865);
        let of_a = qos_session_of(a).await;
        assert_eq!(
            qos_subscribe(a, &target, "a", Some(&of_a)).await.status,
            201
        );
        // Subscribe would refuse it, so it is put in the store directly.
        tsctsf_self()
            .read()
            .unwrap()
            .qos_tsc_sub_create(context::QosTscSubscription {
                notification_target_addr: target.clone(),
                notification_correlation_id: Some("b".to_string()),
                transaction_ref_id: Some(of_a.clone()),
                owner: Some(OTHER_1865.to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(notified_on_update(a, &of_a, (&target, &seen)).await, ["a"]);
        sink.stop().await.expect("stop");
    }

    /// An ownerless session under `dev` is readable by anyone, so every
    /// subscriber is notified of it, as an unauthenticated stack expects.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn an_ownerless_session_is_notified_to_every_subscriber_under_dev() {
        let _g = lock_globals();
        reset_context();
        let (sink, target, seen) = spawn_notification_sink().await;
        let ownerless = qos_session_of(None).await;
        for (who, name) in [(None, "anonymous"), (Some(OWNER_1865), "a")] {
            for transaction in [None, Some(ownerless.as_str())] {
                let r = qos_subscribe(who, &target, name, transaction).await;
                assert_eq!(r.status, 201, "{name} {transaction:?}");
            }
        }
        assert_eq!(
            notified_on_update(None, &ownerless, (&target, &seen)).await,
            ["a", "a", "anonymous", "anonymous"]
        );
        sink.stop().await.expect("stop");
    }

    /// The notification rule is the read rule: for every pair of identities and
    /// both profiles, `subscriber_may_read` says what `owner_binding` says to a
    /// read by that subscriber.
    #[test]
    fn a_session_is_notified_exactly_to_those_who_may_read_it() {
        let ids = [None, Some(OWNER_1865), Some(OTHER_1865)];
        for required in [false, true] {
            for owner in ids {
                for subscriber in ids {
                    let mut read = SbiRequest::get("/");
                    read.oauth2_subject = subscriber.map(str::to_string);
                    let may_read =
                        owner_binding::non_owner_refusal_with(owner, &read, required).is_none();
                    assert_eq!(
                        subscriber_may_read(subscriber, owner, required),
                        may_read,
                        "required={required} owner={owner:?} subscriber={subscriber:?}"
                    );
                }
            }
        }
        assert!(!subscriber_may_read(None, None, true), "production: nobody");
    }

    /// Reset the process-global context. Callers must hold [`lock_globals`].
    fn reset_context() {
        tsctsf_context_final();
        tsctsf_context_init(1024);
    }

    /// Drive an async handler on a fresh current-thread runtime (the
    /// handlers under test do no real I/O).
    /// #113: `enable_all` rather than a bare builder. The handlers no longer "do
    /// no real I/O": ConfigUpdate fires ConfigUpdateNotify, whose client sets a
    /// request timeout, and a runtime without timers panics on it. A test that
    /// registers an unreachable notification target still exercises the send.
    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread runtime")
            .block_on(fut)
    }

    /// #113: the required IEs are merged in unless the caller states them, so the
    /// pre-#113 tests below keep testing what they were written to test (the
    /// create/get/delete flow, the capacity cap) rather than re-testing validation.
    /// A caller that wants to exercise validation passes its own value for one.
    /// #1937: direct handler calls act as the same consumer the router wrapper
    /// gives an anonymous request ([`TEST_CONSUMER_1865`]).
    fn as_test_af(mut r: SbiRequest) -> SbiRequest {
        r.oauth2_subject = Some(TEST_CONSUMER_1865.to_string());
        r
    }

    fn create_request(body: serde_json::Value) -> SbiRequest {
        let mut body = body;
        if let Some(obj) = body.as_object_mut() {
            obj.entry("notificationTargetAddr".to_string())
                .or_insert_with(|| serde_json::json!("http://af.example.com/notify"));
            obj.entry("upNodeId".to_string())
                .or_insert_with(|| serde_json::json!("upf1.example.com"));
        }
        // #1937: these tests describe a dev-profile deployment, whose anonymous
        // creates are unbound; ownership is tested with explicit identities in
        // `config_asti_and_qos_tsc_are_managed_by_their_creator_1937`.
        // Declared, not inherited; never reset (#308).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        SbiRequest::post("/ntsctsf-time-synchronization/v1/configuration")
            .with_json_body(&body)
            .expect("serialize test body")
    }

    /// #1308: with no flag the SBI listener binds loopback, not every interface.
    #[test]
    fn sbi_listener_defaults_to_loopback_1308() {
        let args = Args::parse_from(["nextgcore-tsctsf"]);
        assert_eq!(args.sbi_addr, "127.0.0.1");
    }

    #[test]
    fn test_args_default() {
        let args = Args::parse_from(["nextgcore-tsctsf"]);
        assert_eq!(args.config, "/etc/nextgcore/tsctsf.yaml");
        assert_eq!(args.sbi_port, 7819);
        assert_eq!(args.max_configs, 4096);
    }

    // ── NRF registration profile (acceptance: nfType TSCTSF) ────────────────
    #[test]
    fn nf_profile_advertises_tsctsf_and_time_sync_service() {
        let profile = build_nf_profile(
            "tsctsf-test-1",
            "10.0.0.8",
            7819,
            nextgcore_sbi::types::UriScheme::Http,
        );
        assert_eq!(profile["nfType"], "TSCTSF");
        assert_eq!(profile["nfStatus"], "REGISTERED");
        assert_eq!(
            profile["nfServices"][0]["serviceName"],
            "ntsctsf-time-synchronization"
        );
        assert_eq!(
            profile["nfServices"][0]["serviceInstanceId"],
            "tsctsf-test-1-ntsctsf-time-synchronization"
        );
        assert_eq!(profile["nfServices"][0]["ipEndPoints"][0]["port"], 7819);
    }

    // ── Acceptance flow: create → get → delete → 404 ────────────────────────
    #[test]
    fn config_create_get_delete_flow() {
        let _guard = lock_globals();
        reset_context();

        // POST → 201 + Location + configId.
        let created = block_on(handle_config_create(&create_request(serde_json::json!({
            "timeDomain": 1,
            "timeSyncErrorBudget": 250,
        }))));
        assert_eq!(created.status, 201);
        let location = created
            .http
            .get_header("location")
            .expect("201 must carry Location")
            .clone();
        assert!(location.starts_with("/ntsctsf-time-synchronization/v1/configuration/"));
        let config_id = location.rsplit('/').next().unwrap().to_string();
        let body: serde_json::Value =
            serde_json::from_str(created.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["configId"], config_id);
        assert_eq!(body["self"], location);

        // GET → 200 with the stored configuration.
        let fetched = block_on(handle_config_get(
            &config_id,
            &as_test_af(SbiRequest::default()),
        ));
        assert_eq!(fetched.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(fetched.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["timeDomain"], 1);
        assert_eq!(body["configId"], config_id);
        assert_eq!(
            body["self"], location,
            "GET returns the canonical self link"
        );

        // DELETE → 204; the configuration is gone.
        assert_eq!(
            block_on(handle_config_delete(
                &config_id,
                &as_test_af(SbiRequest::default())
            ))
            .status,
            204
        );

        // Subsequent GET → 404 (and DELETE → 404).
        assert_eq!(
            block_on(handle_config_get(
                &config_id,
                &as_test_af(SbiRequest::default())
            ))
            .status,
            404
        );
        assert_eq!(
            block_on(handle_config_delete(
                &config_id,
                &as_test_af(SbiRequest::default())
            ))
            .status,
            404
        );
    }

    #[test]
    fn config_create_validation_400s() {
        // #1937: these requests carry no verified identity, which only the dev
        // profile admits for a create (production binds every resource to its
        // creator). Declared, not inherited; never reset (#308).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let no_body = SbiRequest::post("/ntsctsf-time-synchronization/v1/configuration");
        assert_eq!(block_on(handle_config_create(&no_body)).status, 400);

        let bad_json = SbiRequest::post("/ntsctsf-time-synchronization/v1/configuration")
            .with_body("{not json", "application/json");
        let response = block_on(handle_config_create(&bad_json));
        assert_eq!(response.status, 400);
        let body: serde_json::Value =
            serde_json::from_str(response.http.content.as_deref().unwrap()).unwrap();
        // #113 changed this cause from the bespoke `INVALID_JSON` to the
        // TS 29.500 §5.2.7.2 `INVALID_MSG_FORMAT`, which is the name a conformant
        // consumer knows. The old value was this NF's own invention.
        assert_eq!(body["cause"], "INVALID_MSG_FORMAT");

        let not_object = create_request(serde_json::json!([1, 2, 3]));
        assert_eq!(block_on(handle_config_create(&not_object)).status, 400);

        let bad_domain = create_request(serde_json::json!({"timeDomain": 999}));
        let response = block_on(handle_config_create(&bad_domain));
        assert_eq!(response.status, 400, "timeDomain > 255 must be 400");
        let body: serde_json::Value =
            serde_json::from_str(response.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "MANDATORY_IE_INCORRECT");
    }

    #[test]
    fn config_create_at_capacity_returns_507() {
        let _guard = lock_globals();
        tsctsf_context_final();
        tsctsf_context_init(1);

        let first = block_on(handle_config_create(&create_request(serde_json::json!({}))));
        assert_eq!(first.status, 201);
        let second = block_on(handle_config_create(&create_request(serde_json::json!({}))));
        assert_eq!(second.status, 507, "cap exhaustion must be 507");
        let body: serde_json::Value =
            serde_json::from_str(second.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "MAX_CONFIGS_REACHED");

        // Restore default test capacity.
        tsctsf_context_final();
        tsctsf_context_init(1024);
    }

    // ── Router (create → get → delete through the full dispatcher) ──────────
    #[test]
    fn router_dispatches_and_rejects() {
        // #1937: these requests carry no verified identity, which only the dev
        // profile admits for a create (production binds every resource to its
        // creator). Declared, not inherited; never reset (#308).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = lock_globals();
        reset_context();

        // Full-router create.
        let created = block_on(tsctsf_sbi_request_handler(create_request(
            serde_json::json!({"timeDomain": 0}),
        )));
        assert_eq!(created.status, 201);
        let config_id = created
            .http
            .get_header("location")
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();

        // Full-router get + delete, then the post-delete 404 leg through
        // the router (not just the direct handler).
        let get = SbiRequest::get(format!(
            "/ntsctsf-time-synchronization/v1/configuration/{config_id}"
        ));
        assert_eq!(block_on(tsctsf_sbi_request_handler(get)).status, 200);
        let delete = SbiRequest::delete(format!(
            "/ntsctsf-time-synchronization/v1/configuration/{config_id}"
        ));
        assert_eq!(block_on(tsctsf_sbi_request_handler(delete)).status, 204);
        let get_gone = SbiRequest::get(format!(
            "/ntsctsf-time-synchronization/v1/configuration/{config_id}"
        ));
        assert_eq!(
            block_on(tsctsf_sbi_request_handler(get_gone)).status,
            404,
            "router GET of a deleted config must 404"
        );

        // Wrong method → 405; unknown path → 404.
        let wrong = SbiRequest::get("/ntsctsf-time-synchronization/v1/configuration");
        assert_eq!(block_on(tsctsf_sbi_request_handler(wrong)).status, 405);
        let unknown = SbiRequest::get("/ntsctsf-qos/v1/whatever");
        assert_eq!(block_on(tsctsf_sbi_request_handler(unknown)).status, 404);
    }

    // ====================================================================
    // #113: the three-service control-plane surface
    // ====================================================================

    fn post(path: &str, body: serde_json::Value) -> SbiRequest {
        SbiRequest::post(path).with_body(body.to_string(), "application/json")
    }

    fn patch(path: &str, body: serde_json::Value) -> SbiRequest {
        SbiRequest::patch(path).with_body(body.to_string(), "application/json")
    }

    fn put(path: &str, body: serde_json::Value) -> SbiRequest {
        SbiRequest::put(path).with_body(body.to_string(), "application/json")
    }

    fn valid_time_sync_body(target: &str) -> serde_json::Value {
        serde_json::json!({
            "notificationTargetAddr": target,
            "upNodeId": "upf1.example.com",
            "timeDomain": 24,
            "gmEnable": true,
            "gmPriority": 128,
            // An optional member this build does not model, so the response can be
            // checked for having preserved it.
            "operatorSpecificExtra": { "vendor": "nextgcore" },
        })
    }

    /// Spawn a server that records every notification it receives.
    async fn spawn_notification_sink() -> (
        nextgcore_sbi::server::SbiServer,
        String,
        std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>,
    ) {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        // Drives production notification code against a loopback PLAINTEXT peer,
        // i.e. a dev-profile deployment. The default `SbiProfile` is Production,
        // which would refuse the connection and make every notification test fail
        // for a reason unrelated to what it asserts.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen: std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = seen.clone();
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let server = SbiServer::on_listener(
            SbiServerConfig::new(std::net::SocketAddr::from(([127, 0, 0, 1], port))),
            port_listener,
        );
        server
            .start(move |req: SbiRequest| {
                let sink = sink.clone();
                async move {
                    let body = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|b| serde_json::from_str(b).ok())
                        .unwrap_or(serde_json::Value::Null);
                    let has = |member: &str| serde_json::Value::get(&body, member).is_some();
                    let wanted = if has("timeSyncExposureConfig") {
                        "Ntsctsf_TimeSynchronization_configEventNotification"
                    } else if has("timeSyncCapabilities") {
                        "Ntsctsf_TimeSynchronization_subsEventNotification"
                    } else if has("astiConfig") {
                        "Ntsctsf_ASTI_astiNotification"
                    } else {
                        "Ntsctsf_QoSandTSCAssistance_eventNotification"
                    };
                    nextgcore_sbi::test_support::assert_callback(&req, Some(wanted));
                    sink.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((req.header.uri.clone(), body));
                    SbiResponse::with_status(204)
                }
            })
            .await
            .expect("notification sink start");
        (server, format!("http://127.0.0.1:{port}/notify"), seen)
    }

    // ── #284: the actuation leg, ON and OFF ──

    /// A stand-in PCF that records every request and answers a
    /// `Npcf_PolicyAuthorization_Create` with 201 + Location, so the
    /// `appSessionId` the TSCTSF records comes off the wire.
    async fn spawn_stub_pcf() -> (
        nextgcore_sbi::server::SbiServer,
        u16,
        std::sync::Arc<std::sync::Mutex<Vec<(String, String, serde_json::Value)>>>,
    ) {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen: std::sync::Arc<std::sync::Mutex<Vec<(String, String, serde_json::Value)>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = seen.clone();
        let (server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let sink = sink.clone();
                async move {
                    let body = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|b| serde_json::from_str(b).ok())
                        .unwrap_or(serde_json::Value::Null);
                    let uri = req.header.uri.clone();
                    sink.lock().unwrap_or_else(|e| e.into_inner()).push((
                        req.header.method.clone(),
                        uri.clone(),
                        body,
                    ));
                    if uri == "/npcf-policyauthorization/v1/app-sessions" {
                        return SbiResponse::with_status(201).with_header(
                            "Location",
                            "/npcf-policyauthorization/v1/app-sessions/asc-284".to_string(),
                        );
                    }
                    SbiResponse::with_status(204)
                }
            })
            .await;
        (server, addr.port(), seen)
    }

    /// Take the switch, the PCF pointer and the derived-capability memo back to a
    /// known state. Callers hold [`lock_globals`].
    fn reset_actuation(pcf_port: Option<u16>) {
        actuation::clear_app_sessions_for_test();
        actuation::reset_capabilities_for_test();
        match pcf_port {
            Some(p) => std::env::set_var("PCF_URI", format!("http://127.0.0.1:{p}")),
            None => std::env::remove_var("PCF_URI"),
        }
    }

    /// #284 criterion 2: with the switch ON, a time-sync create issues
    /// `Npcf_PolicyAuthorization_Create` toward the PCF, and the delete issues the
    /// matching delete.
    ///
    /// Asserted by observing the outbound HTTP request -- method, path and body --
    /// which is what the criterion demands instead of a log line.
    #[test]
    fn the_switch_on_issues_policy_authorization_create_and_delete() {
        // #1937: these requests carry no verified identity, which only the dev
        // profile admits for a create (production binds every resource to its
        // creator). Declared, not inherited; never reset (#308).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let (pcf, pcf_port, seen) = spawn_stub_pcf().await;
            reset_actuation(Some(pcf_port));
            actuation::set_for_test(true);

            let created = tsctsf_sbi_request_handler(create_request(serde_json::json!({
                "timeDomain": 24,
                "gmEnable": true,
                "gmPriority": 128,
                "supis": ["imsi-001010000000284"],
                // TS 29.514 requires oneOf [ueIpv4, ueIpv6, ueMac]; a time-sync
                // configuration has no mandatory UE address, so the consumer
                // supplies one or actuation declines.
                "ueMac": "00-11-22-33-44-55",
            })))
            .await;
            assert_eq!(created.status, 201);
            let body: serde_json::Value =
                serde_json::from_str(created.http.content.as_deref().expect("body")).expect("json");
            let config_id = body["configId"].as_str().expect("configId").to_string();

            let requests = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let create = requests
                .iter()
                .find(|(m, u, _)| m == "POST" && u == "/npcf-policyauthorization/v1/app-sessions")
                .expect("a create must reach the PCF; got {requests:?}");
            let asc = &create.2["ascReqData"];
            assert_eq!(
                asc["ueMac"], "00-11-22-33-44-55",
                "the oneOf-required UE address must be present, body was {:?}",
                create.2
            );
            assert_eq!(asc["supi"], "imsi-001010000000284");
            assert!(
                asc["tsnBridgeManCont"]["bridgeManCont"].is_string(),
                "the UMIC must be carried as TS 29.571 Bytes (base64), got {:?}",
                asc["tsnBridgeManCont"]
            );
            assert_eq!(
                asc["tsnPortManContDstt"]["portNum"], 1,
                "the DS-TT port is numbered from 1"
            );
            assert_eq!(
                asc["tsnPortManContNwtts"][0]["portNum"], 0,
                "the N6 termination takes port 0"
            );
            assert_eq!(asc["suppFeat"], "0");
            assert_eq!(
                actuation::app_session_for(&config_id).as_deref(),
                Some("asc-284"),
                "the appSessionId is taken from the PCF's Location header"
            );

            // The delete must retract it, at the TS 29.514 §4.2.5 custom operation
            // rather than as an HTTP DELETE.
            seen.lock().unwrap_or_else(|e| e.into_inner()).clear();
            let deleted = tsctsf_sbi_request_handler(SbiRequest::delete(format!(
                "/ntsctsf-time-synchronization/v1/configuration/{config_id}"
            )))
            .await;
            assert_eq!(deleted.status, 204);
            let requests = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
            assert!(
                requests.iter().any(|(m, u, _)| m == "POST"
                    && u == "/npcf-policyauthorization/v1/app-sessions/asc-284/delete"),
                "the delete must reach the PCF as the custom operation; got {requests:?}"
            );
            assert!(
                actuation::app_session_for(&config_id).is_none(),
                "the recorded app session must be forgotten, or a second delete would repeat it"
            );

            actuation::set_for_test(false);
            reset_actuation(None);
            pcf.stop().await.expect("stop stub PCF");
        });
    }

    /// #1658: with an outbound OAuth2 client installed, Npcf_PolicyAuthorization
    /// Create and Delete carry the NRF-issued token, so an OAuth2-required PCF
    /// serves them. The stand-in PCF is gated by nextgcore-sbi's own producer check
    /// (JWKS and audience PCF), so a request it recorded is one that passed it.
    #[test]
    fn policy_authorization_create_and_delete_pass_an_oauth2_required_pcf_1658() {
        // #1937: these requests carry no verified identity, which only the dev
        // profile admits for a create (production binds every resource to its
        // creator). Declared, not inherited; never reset (#308).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        use nextgcore_sbi::test_support::oauth2 as stand_in;
        let _g = lock_globals();
        reset_context();
        block_on(async {
            nextgcore_sbi::security::set_sbi_profile_override(
                nextgcore_sbi::security::SbiProfile::Dev,
            );
            let sk = nextgcore_sbi::oauth::generate_es256_key();
            let (_nrf, nrf_port) = stand_in::token_nrf(sk.clone()).await;
            let (pcf, pcf_port, seen) = stand_in::oauth2_producer(
                &sk,
                nextgcore_sbi::types::NfType::Pcf,
                |req: &SbiRequest| {
                    if req.header.uri == "/npcf-policyauthorization/v1/app-sessions" {
                        return SbiResponse::with_status(201).with_header(
                            "Location",
                            "/npcf-policyauthorization/v1/app-sessions/asc-1658".to_string(),
                        );
                    }
                    SbiResponse::with_status(204)
                },
            )
            .await;
            reset_actuation(Some(pcf_port));
            actuation::set_for_test(true);
            let oauth2 =
                stand_in::oauth2_client_for(nrf_port, nextgcore_sbi::types::NfType::Tsctsf);

            super::TEST_OAUTH2_CLIENT
                .scope(oauth2, async {
                    let created = tsctsf_sbi_request_handler(create_request(serde_json::json!({
                        "timeDomain": 24,
                        "gmEnable": true,
                        "supis": ["imsi-001010000001658"],
                        "ueMac": "00-11-22-33-44-58",
                    })))
                    .await;
                    assert_eq!(created.status, 201);
                    let body: serde_json::Value =
                        serde_json::from_str(created.http.content.as_deref().expect("body"))
                            .expect("json");
                    let config_id = body["configId"].as_str().expect("configId").to_string();
                    assert_eq!(
                        stand_in::bearer_requests(
                            &seen,
                            "POST",
                            "/npcf-policyauthorization/v1/app-sessions"
                        ),
                        1,
                        "the Create must pass the OAuth2-required PCF: {:?}",
                        seen.lock().unwrap_or_else(|e| e.into_inner())
                    );
                    assert_eq!(
                        actuation::app_session_for(&config_id).as_deref(),
                        Some("asc-1658"),
                        "the appSessionId comes from the gated PCF's 201"
                    );

                    let deleted = tsctsf_sbi_request_handler(SbiRequest::delete(format!(
                        "/ntsctsf-time-synchronization/v1/configuration/{config_id}"
                    )))
                    .await;
                    assert_eq!(deleted.status, 204);
                    assert_eq!(
                        stand_in::bearer_requests(&seen, "POST", "/app-sessions/asc-1658/delete"),
                        1,
                        "the Delete must pass the OAuth2-required PCF: {:?}",
                        seen.lock().unwrap_or_else(|e| e.into_inner())
                    );
                })
                .await;

            actuation::set_for_test(false);
            reset_actuation(None);
            pcf.stop().await.expect("stop stand-in PCF");
        });
    }

    /// #1754: a stand-in PCF whose answers the test scripts. `hold` names one
    /// request kind ("create" or "delete") whose FIRST instance signals `arrived`
    /// and is then held until `release`; `delete_statuses` are the statuses the
    /// successive Deletes get (204 once exhausted). Every request is recorded.
    struct ScriptedPcf {
        seen: std::sync::Mutex<Vec<String>>,
        delete_statuses: std::sync::Mutex<std::collections::VecDeque<u16>>,
        hold: std::sync::Mutex<Option<&'static str>>,
        arrived: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    impl ScriptedPcf {
        fn deletes(&self) -> usize {
            self.seen
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .filter(|u| {
                    u.as_str() == "/npcf-policyauthorization/v1/app-sessions/asc-1754/delete"
                })
                .count()
        }
    }

    async fn spawn_scripted_pcf(
        hold: Option<&'static str>,
        delete_statuses: &[u16],
    ) -> (nextgcore_sbi::server::SbiServer, u16, Arc<ScriptedPcf>) {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let pcf = Arc::new(ScriptedPcf {
            seen: std::sync::Mutex::new(Vec::new()),
            delete_statuses: std::sync::Mutex::new(delete_statuses.iter().copied().collect()),
            hold: std::sync::Mutex::new(hold),
            arrived: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let state = pcf.clone();
        let (server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let state = state.clone();
                async move {
                    let uri = req.header.uri.clone();
                    state
                        .seen
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(uri.clone());
                    let kind = if uri == "/npcf-policyauthorization/v1/app-sessions" {
                        "create"
                    } else {
                        "delete"
                    };
                    let held = {
                        let mut hold = state.hold.lock().unwrap_or_else(|e| e.into_inner());
                        if *hold == Some(kind) {
                            *hold = None;
                            true
                        } else {
                            false
                        }
                    };
                    if held {
                        state.arrived.notify_one();
                        state.release.notified().await;
                    }
                    if kind == "create" {
                        return SbiResponse::with_status(201).with_header(
                            "Location",
                            "/npcf-policyauthorization/v1/app-sessions/asc-1754".to_string(),
                        );
                    }
                    let status = state
                        .delete_statuses
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop_front()
                        .unwrap_or(204);
                    SbiResponse::with_status(status)
                }
            })
            .await;
        (server, addr.port(), pcf)
    }

    /// The single stored time-sync configuration's id (the cancelled create's
    /// consumer never saw its 201).
    fn only_config_id() -> String {
        let list = tsctsf_self().read().expect("context").config_list();
        assert_eq!(list.len(), 1, "one configuration stored");
        list[0].id.clone()
    }

    fn time_sync_create_1754() -> SbiRequest {
        create_request(serde_json::json!({
            "timeDomain": 24,
            "gmEnable": true,
            "supis": ["imsi-001010000001754"],
            "ueMac": "00-11-22-33-44-54",
        }))
    }

    /// Poll `cond` for up to 5 s, yielding to the runtime between checks.
    async fn eventually(what: &str, cond: impl Fn() -> bool) {
        for _ in 0..500 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for: {what}");
    }

    /// #1754 (failure-path check 1): a Delete the PCF refuses keeps the
    /// `appSessionId`, and is retried until the PCF accepts it.
    #[test]
    fn a_failed_delete_keeps_the_app_session_and_is_retried_1754() {
        // #1937: these requests carry no verified identity, which only the dev
        // profile admits for a create (production binds every resource to its
        // creator). Declared, not inherited; never reset (#308).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let (server, port, pcf) = spawn_scripted_pcf(None, &[500, 503]).await;
            reset_actuation(Some(port));
            actuation::set_for_test(true);

            let created = tsctsf_sbi_request_handler(time_sync_create_1754()).await;
            assert_eq!(created.status, 201);
            let config_id = only_config_id();
            let deleted = tsctsf_sbi_request_handler(SbiRequest::delete(format!(
                "/ntsctsf-time-synchronization/v1/configuration/{config_id}"
            )))
            .await;
            assert_eq!(deleted.status, 204);
            assert_eq!(pcf.deletes(), 1);
            assert_eq!(
                actuation::app_session_for(&config_id).as_deref(),
                Some("asc-1754"),
                "a refused Delete must keep the appSessionId, or the PCF session is orphaned"
            );

            eventually("the retried Delete is accepted", || {
                pcf.deletes() == 3 && actuation::app_session_for(&config_id).is_none()
            })
            .await;

            actuation::set_for_test(false);
            reset_actuation(None);
            server.stop().await.expect("stop scripted PCF");
        });
    }

    /// #1817: a PCF that comes back AFTER the Delete's retry budget still gets the
    /// Delete. Every fast retry is refused, the resource is parked with its
    /// `appSessionId` kept, a reconcile pass that is still refused keeps it, and the
    /// next pass delivers it.
    ///
    /// REVERT-VERIFIED: with `crate::reconcile::park(resource_id)` removed from the
    /// retry task, nothing is parked and the "parked after the budget" wait times
    /// out.
    #[test]
    fn a_pcf_back_after_the_retry_budget_still_gets_the_delete_1817() {
        // #1937: these requests carry no verified identity, which only the dev
        // profile admits for a create (production binds every resource to its
        // creator). Declared, not inherited; never reset (#308).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let budget = actuation::DELETE_RETRY_DELAYS.len() + 1;
            let refusals = vec![503u16; budget + 1];
            let (server, port, pcf) = spawn_scripted_pcf(None, &refusals).await;
            reset_actuation(Some(port));
            actuation::set_for_test(true);
            let before = reconcile::RECONCILED.get(&["deleted"]);

            let created = tsctsf_sbi_request_handler(time_sync_create_1754()).await;
            assert_eq!(created.status, 201);
            let config_id = only_config_id();
            let deleted = tsctsf_sbi_request_handler(SbiRequest::delete(format!(
                "/ntsctsf-time-synchronization/v1/configuration/{config_id}"
            )))
            .await;
            assert_eq!(deleted.status, 204);
            eventually("the Delete is parked after the budget", || {
                reconcile::pending_count() == 1
            })
            .await;
            assert_eq!(pcf.deletes(), budget);
            assert_eq!(
                actuation::app_session_for(&config_id).as_deref(),
                Some("asc-1754")
            );

            assert_eq!(reconcile::reconcile_once().await, 0, "still refused");
            assert_eq!(reconcile::pending_count(), 1, "kept, not dropped");
            // #1961: the PCF that refused is backing off; the next pass is after it.
            tokio::time::sleep(reconcile::BACKOFF_BASE + Duration::from_millis(50)).await;

            assert_eq!(reconcile::reconcile_once().await, 1, "the PCF accepts");
            assert_eq!(pcf.deletes(), budget + 2);
            assert_eq!(reconcile::pending_count(), 0);
            assert!(actuation::app_session_for(&config_id).is_none());
            assert_eq!(reconcile::RECONCILED.get(&["deleted"]), before + 1);

            actuation::set_for_test(false);
            reset_actuation(None);
            server.stop().await.expect("stop scripted PCF");
        });
    }

    /// R24 (#1817 review): one pass sends for at most `MAX_PASS`. Against a
    /// blackholed PCF the resources it does not reach are re-parked for the next.
    ///
    /// REVERT-VERIFIED: with the deadline check removed, the pass runs for every
    /// resource's client timeout ("the pass is bounded").
    #[test]
    fn a_pass_against_a_blackholed_pcf_is_bounded_1817() {
        let _g = lock_globals();
        reset_context();
        block_on(async {
            // Accepts connections and never answers.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let hole = tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((s, _)) = listener.accept().await {
                    held.push(s);
                }
            });
            nextgcore_sbi::security::set_sbi_profile_override(
                nextgcore_sbi::security::SbiProfile::Dev,
            );
            reset_actuation(Some(port));
            for n in 0..6 {
                let id = format!("hole-{n}");
                actuation::record_app_session_for_test(&id, &format!("asc-{n}"));
                reconcile::park(id);
            }
            let started = std::time::Instant::now();
            assert_eq!(reconcile::reconcile_once().await, 0);
            assert!(
                started.elapsed() < reconcile::MAX_PASS + Duration::from_secs(4),
                "the pass is bounded: {:?}",
                started.elapsed()
            );
            assert_eq!(reconcile::pending_count(), 6, "every resource re-parked");
            hole.abort();
            reset_actuation(None);
        });
    }

    /// #1754 (check 3): a consumer that disconnects while the PCF holds its Create
    /// does not drop the Create: the late 201 is recorded against the stored
    /// configuration.
    #[test]
    fn a_cancelled_create_is_recorded_on_its_own_task_1754() {
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let (server, port, pcf) = spawn_scripted_pcf(Some("create"), &[]).await;
            reset_actuation(Some(port));
            actuation::set_for_test(true);

            tokio::select! {
                _ = tsctsf_sbi_request_handler(time_sync_create_1754()) => {
                    panic!("the PCF holds the Create; the handler cannot finish")
                }
                _ = pcf.arrived.notified() => {}
            }
            // The handler's future is dropped here: the consumer has gone.
            let config_id = only_config_id();
            pcf.release.notify_one();
            eventually("the late 201 is recorded", || {
                actuation::app_session_for(&config_id).as_deref() == Some("asc-1754")
            })
            .await;

            actuation::set_for_test(false);
            reset_actuation(None);
            server.stop().await.expect("stop scripted PCF");
        });
    }

    /// #1754 (check 3): a Create whose 201 lands after its configuration was deleted
    /// (that Delete found nothing to retract) is retracted when it lands.
    #[test]
    fn a_create_landing_after_its_delete_is_retracted_1754() {
        // #1937: these requests carry no verified identity, which only the dev
        // profile admits for a create (production binds every resource to its
        // creator). Declared, not inherited; never reset (#308).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let (server, port, pcf) = spawn_scripted_pcf(Some("create"), &[]).await;
            reset_actuation(Some(port));
            actuation::set_for_test(true);

            tokio::select! {
                _ = tsctsf_sbi_request_handler(time_sync_create_1754()) => {
                    panic!("the PCF holds the Create; the handler cannot finish")
                }
                _ = pcf.arrived.notified() => {}
            }
            let config_id = only_config_id();
            let deleted = tsctsf_sbi_request_handler(SbiRequest::delete(format!(
                "/ntsctsf-time-synchronization/v1/configuration/{config_id}"
            )))
            .await;
            assert_eq!(deleted.status, 204);
            assert_eq!(pcf.deletes(), 0, "nothing was recorded yet to retract");

            pcf.release.notify_one();
            eventually("the late app session is deleted at the PCF", || {
                pcf.deletes() == 1 && actuation::app_session_for(&config_id).is_none()
            })
            .await;

            actuation::set_for_test(false);
            reset_actuation(None);
            server.stop().await.expect("stop scripted PCF");
        });
    }

    /// #1754 (check 3): a consumer that disconnects while the PCF holds its Delete
    /// does not lose the retraction: the refused Delete is kept and retried.
    #[test]
    fn a_cancelled_delete_is_still_retracted_1754() {
        // #1937: these requests carry no verified identity, which only the dev
        // profile admits for a create (production binds every resource to its
        // creator). Declared, not inherited; never reset (#308).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let (server, port, pcf) = spawn_scripted_pcf(Some("delete"), &[500]).await;
            reset_actuation(Some(port));
            actuation::set_for_test(true);

            let created = tsctsf_sbi_request_handler(time_sync_create_1754()).await;
            assert_eq!(created.status, 201);
            let config_id = only_config_id();
            tokio::select! {
                _ = tsctsf_sbi_request_handler(SbiRequest::delete(format!(
                    "/ntsctsf-time-synchronization/v1/configuration/{config_id}"
                ))) => panic!("the PCF holds the Delete; the handler cannot finish"),
                _ = pcf.arrived.notified() => {}
            }
            pcf.release.notify_one();
            eventually("the Delete is retried and accepted", || {
                pcf.deletes() == 2 && actuation::app_session_for(&config_id).is_none()
            })
            .await;

            actuation::set_for_test(false);
            reset_actuation(None);
            server.stop().await.expect("stop scripted PCF");
        });
    }

    /// #284 criterion 3: with the switch OFF, NO outbound request is made and the
    /// control-plane behaviour is byte-identical.
    ///
    /// The byte-identical half is asserted by comparing the whole 201 body against
    /// the same create with the switch on -- a weaker test would let actuation
    /// quietly add a member to what the consumer gets back.
    #[test]
    fn the_switch_off_makes_no_outbound_request() {
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let (pcf, pcf_port, seen) = spawn_stub_pcf().await;
            reset_actuation(Some(pcf_port));
            actuation::set_for_test(false);

            let req = || {
                create_request(serde_json::json!({
                    "timeDomain": 24,
                    "gmEnable": true,
                    "supis": ["imsi-001010000000284"],
                    "ueMac": "00-11-22-33-44-55",
                }))
            };
            let off = tsctsf_sbi_request_handler(req()).await;
            assert_eq!(off.status, 201);
            assert!(
                seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty(),
                "the switch is off: nothing may leave this process"
            );

            // Same request with the switch on, to compare the consumer-visible body.
            actuation::set_for_test(true);
            let on = tsctsf_sbi_request_handler(req()).await;
            assert_eq!(on.status, on.status);
            let strip_id = |r: &SbiResponse| {
                let mut v: serde_json::Value =
                    serde_json::from_str(r.http.content.as_deref().expect("body")).expect("json");
                // The minted id and self link differ by construction.
                if let Some(o) = v.as_object_mut() {
                    o.remove("configId");
                    o.remove("self");
                }
                v
            };
            assert_eq!(
                strip_id(&off),
                strip_id(&on),
                "actuation must not change one byte of what the consumer is answered"
            );
            assert_eq!(off.status, on.status);

            actuation::set_for_test(false);
            reset_actuation(None);
            pcf.stop().await.expect("stop stub PCF");
        });
    }

    /// A configuration with NO UE address is declined rather than sent: TS 29.514
    /// requires `oneOf [ueIpv4, ueIpv6, ueMac]`, and a time-sync configuration's
    /// mandatory inputs carry none.
    #[test]
    fn a_configuration_with_no_ue_address_is_not_actuated() {
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let (pcf, pcf_port, seen) = spawn_stub_pcf().await;
            reset_actuation(Some(pcf_port));
            actuation::set_for_test(true);

            let created = tsctsf_sbi_request_handler(create_request(serde_json::json!({
                "timeDomain": 24,
                "gmEnable": true,
                "supis": ["imsi-001010000000284"],
            })))
            .await;
            assert_eq!(
                created.status, 201,
                "the control plane still answers: #113's contract is unaffected"
            );
            let posts = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
            assert!(
                !posts
                    .iter()
                    .any(|(_, u, _)| u == "/npcf-policyauthorization/v1/app-sessions"),
                "a body violating oneOf must not be sent; got {posts:?}"
            );

            actuation::set_for_test(false);
            reset_actuation(None);
            pcf.stop().await.expect("stop stub PCF");
        });
    }

    /// A configuration whose clock-quality criteria can never be met is declined:
    /// authorising it would commit the TSCTSF to a service it cannot deliver.
    #[test]
    fn unmeetable_clock_quality_criteria_are_not_actuated() {
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let (pcf, pcf_port, seen) = spawn_stub_pcf().await;
            reset_actuation(Some(pcf_port));
            actuation::set_for_test(true);

            let created = tsctsf_sbi_request_handler(create_request(serde_json::json!({
                "timeDomain": 24,
                "gmEnable": true,
                "supis": ["imsi-001010000000284"],
                "ueMac": "00-11-22-33-44-55",
                // 100 is Reserved in IEEE 1588-2019 Table 4.
                "clockQualityAcceptanceCriteria": { "clockClass": 100 },
            })))
            .await;
            assert_eq!(created.status, 201);
            let posts = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
            assert!(
                !posts
                    .iter()
                    .any(|(_, u, _)| u == "/npcf-policyauthorization/v1/app-sessions"),
                "an impossible criterion must not be authorised; got {posts:?}"
            );

            actuation::set_for_test(false);
            reset_actuation(None);
            pcf.stop().await.expect("stop stub PCF");
        });
    }

    /// #284 criterion 5: a capability change from a REAL source drives CapsNotify.
    ///
    /// The source is the derived capability set, recomputed on every configuration
    /// change. The second create changes nothing about it, and must therefore NOT
    /// notify -- which is what makes this a change trigger rather than a
    /// per-request one, and what distinguishes it from #113's admin poke.
    #[test]
    fn a_derived_capability_change_drives_caps_notify_and_an_unchanged_set_does_not() {
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let (sink, notif_uri, seen) = spawn_notification_sink().await;
            let (pcf, pcf_port, _pcf_seen) = spawn_stub_pcf().await;
            reset_actuation(Some(pcf_port));
            actuation::set_for_test(true);

            // A capability subscriber.
            let sub = tsctsf_sbi_request_handler(post(
                "/ntsctsf-time-synchronization/v1/subscriptions",
                // §5.2.27.2.6 needs a SCOPE as well as a target: either a
                // (DNN, S-NSSAI) pair or an AF-Service-Identifier.
                serde_json::json!({
                    "notificationTargetAddr": notif_uri,
                    "afServiceId": "tsn-284",
                }),
            ))
            .await;
            assert_eq!(sub.status, 201, "CapsSubscribe must be served");
            seen.lock().unwrap_or_else(|e| e.into_inner()).clear();

            // A create that introduces a time domain and a grandmaster.
            let first = tsctsf_sbi_request_handler(create_request(serde_json::json!({
                "timeDomain": 24,
                "gmEnable": true,
                "supis": ["imsi-284-a"],
                "ueMac": "00-11-22-33-44-55",
            })))
            .await;
            assert_eq!(first.status, 201);
            notifier::settled(&notif_uri).await;
            let after_first = seen.lock().unwrap_or_else(|e| e.into_inner()).len();
            assert_eq!(
                after_first, 1,
                "the derived capability set changed, so the subscriber must be told"
            );
            let (_, body) = seen.lock().unwrap_or_else(|e| e.into_inner())[0].clone();
            assert_eq!(
                body["timeSyncCapabilities"]["timeDomains"],
                serde_json::json!([24]),
                "the notification carries the DERIVED set, not whatever an admin route was \
                 handed; body was {body:?}"
            );
            assert_eq!(body["timeSyncCapabilities"]["gmCapable"], true);

            // A second create with the same domain and profile changes nothing.
            let second = tsctsf_sbi_request_handler(create_request(serde_json::json!({
                "timeDomain": 24,
                "gmEnable": true,
                "supis": ["imsi-284-b"],
                "ueMac": "00-11-22-33-44-66",
            })))
            .await;
            assert_eq!(second.status, 201);
            notifier::settled(&notif_uri).await;
            assert_eq!(
                seen.lock().unwrap_or_else(|e| e.into_inner()).len(),
                after_first,
                "an unchanged capability set must not wake the subscriber again"
            );

            actuation::set_for_test(false);
            reset_actuation(None);
            pcf.stop().await.expect("stop stub PCF");
            sink.stop().await.expect("stop sink");
        });
    }

    const QOS: &str = "/ntsctsf-qos-tsctsf/v1/tsc-qos-requests";
    const APP_SESSIONS: &str = "/npcf-policyauthorization/v1/app-sessions";

    fn json_of(response: &SbiResponse) -> serde_json::Value {
        serde_json::from_str(response.http.content.as_deref().expect("body")).expect("json")
    }

    /// Create the resource `body` under `collection`; its path.
    async fn created_at(collection: &str, body: serde_json::Value) -> String {
        let created = tsctsf_sbi_request_handler(post(collection, body)).await;
        assert_eq!(created.status, 201, "{:?}", created.http.content);
        json_of(&created)["self"].as_str().unwrap().to_string()
    }

    async fn read(path: &str) -> serde_json::Value {
        json_of(&tsctsf_sbi_request_handler(SbiRequest::get(path)).await)
    }

    fn qos_body(target: &str) -> serde_json::Value {
        serde_json::json!({
            "afId": "af-1",
            "ueIpv4": "10.45.0.7",
            "flowDescriptions": [
                "permit out ip from 192.0.2.1 to 10.45.0.7",
                "permit in ip from 10.45.0.7 to 192.0.2.1",
            ],
            "qosReference": "qos-1",
            "periodicity": 500,
            "notificationTargetAddr": target,
        })
    }

    /// #3123: a refused update leaves the resource as it was, for each of the
    /// three kinds, and a number that does not fit is refused.
    #[test]
    fn a_refused_update_changes_nothing_3123() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _g = lock_globals();
        reset_context();
        let too_big = u64::from(u32::MAX) + 7;
        block_on(async {
            let config = created_at(
                "/ntsctsf-time-synchronization/v1/configuration",
                valid_time_sync_body("http://127.0.0.1:9/notify"),
            )
            .await;
            let asti = created_at(
                "/ntsctsf-asti/v1/configurations",
                serde_json::json!({ "afId": "af-1", "supi": "imsi-1", "uuErrorBudget": 900 }),
            )
            .await;
            let qos = created_at(QOS, qos_body("http://127.0.0.1:9/notify")).await;
            for (path, refused) in [
                (
                    &config,
                    serde_json::json!({ "gmEnable": false, "notificationTargetAddr": "" }),
                ),
                (
                    &config,
                    serde_json::json!({ "gmEnable": false, "timeDomain": 256 }),
                ),
                (
                    &config,
                    serde_json::json!({ "gmEnable": false, "timeDomain": 65_560 }),
                ),
                (
                    &config,
                    serde_json::json!({ "gmEnable": false, "gmPriority": 300 }),
                ),
                (
                    &config,
                    serde_json::json!({ "gmEnable": false, "supis": "imsi-1" }),
                ),
                (
                    &asti,
                    serde_json::json!({ "asTimeDisEnabled": true, "uuErrorBudget": too_big }),
                ),
                (&asti, serde_json::json!([])),
                (
                    &qos,
                    serde_json::json!({ "qosReference": "qos-2", "flowDescriptions": [] }),
                ),
                (
                    &qos,
                    serde_json::json!({ "qosReference": "qos-2", "flowDescriptions": [""] }),
                ),
                (
                    &qos,
                    serde_json::json!({ "qosReference": "qos-2", "periodicity": too_big }),
                ),
                (
                    &qos,
                    serde_json::json!({ "qosReference": "qos-2", "survivalTime": -1 }),
                ),
            ] {
                let before = read(path).await;
                let answer = tsctsf_sbi_request_handler(patch(path, refused.clone())).await;
                assert_eq!(answer.status, 400, "{refused}");
                assert_eq!(read(path).await, before, "{refused}");
            }
        });
    }

    /// A PCF that answers a Create with a new app session each time, and any
    /// other request with `answer`.
    async fn spawn_pcf_3124(
        answer: std::sync::Arc<std::sync::atomic::AtomicU16>,
    ) -> (
        nextgcore_sbi::server::SbiServer,
        std::sync::Arc<std::sync::Mutex<Vec<(String, String, serde_json::Value)>>>,
    ) {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (sink, sessions) = (seen.clone(), std::sync::atomic::AtomicU32::new(0));
        let sessions = std::sync::Arc::new(sessions);
        let (server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let (sink, sessions, answer) = (sink.clone(), sessions.clone(), answer.clone());
                async move {
                    let uri = req.header.uri.clone();
                    let body = req.http.content.as_deref();
                    let body = body.and_then(|b| serde_json::from_str(b).ok());
                    sink.lock().unwrap().push((
                        req.header.method.clone(),
                        uri.clone(),
                        body.unwrap_or(serde_json::Value::Null),
                    ));
                    if uri == APP_SESSIONS {
                        let n = sessions.fetch_add(1, Ordering::SeqCst) + 1;
                        return SbiResponse::with_status(201)
                            .with_header("Location", format!("{APP_SESSIONS}/asc-{n}"));
                    }
                    let status = answer.load(Ordering::SeqCst);
                    if status == 204 {
                        return SbiResponse::with_status(204);
                    }
                    send_error(status, "Refused", "no", Some("TEST_CAUSE"))
                }
            })
            .await;
        reset_actuation(Some(addr.port()));
        actuation::set_for_test(true);
        (server, seen)
    }

    /// #3124, #3125: a create carries the flows, an update reaches the PCF as one
    /// PATCH with the new values, and one that the PCF refuses changes nothing.
    #[test]
    fn an_update_of_a_qos_session_reaches_the_pcf_3124() {
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let answer = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(204));
            let (pcf, seen) = spawn_pcf_3124(answer.clone()).await;
            let take = || std::mem::take(&mut *seen.lock().unwrap());

            let path = created_at(QOS, qos_body("http://127.0.0.1:9/notify")).await;
            let requests = take();
            assert_eq!(requests.len(), 1, "{requests:?}");
            let media = &requests[0].2["ascReqData"]["medComponents"]["0"];
            assert_eq!(
                media["medSubComps"],
                serde_json::json!({
                    "1": { "fNum": 1, "fDescs": ["permit out ip from 192.0.2.1 to 10.45.0.7"] },
                    "2": { "fNum": 2, "fDescs": ["permit in ip from 10.45.0.7 to 192.0.2.1"] },
                })
            );

            let one_flow = serde_json::json!(["permit out ip from 192.0.2.9 to 10.45.0.7"]);
            let updated = tsctsf_sbi_request_handler(patch(
                &path,
                serde_json::json!({ "maxBrDl": "5 Mbps", "flowDescriptions": one_flow }),
            ))
            .await;
            assert_eq!(updated.status, 200);
            let requests = take();
            assert_eq!(requests.len(), 1, "{requests:?}");
            let (method, uri, body) = &requests[0];
            assert_eq!(
                (method.as_str(), uri),
                ("PATCH", &format!("{APP_SESSIONS}/asc-1"))
            );
            let update = &body["ascReqData"];
            assert_eq!(
                update.get("ueIpv4"),
                None,
                "not in AppSessionContextUpdateData"
            );
            assert_eq!(
                update.get("notifUri"),
                None,
                "not in AppSessionContextUpdateData"
            );
            let media = &update["medComponents"]["0"];
            assert_eq!(media["marBwDl"], "5 Mbps");
            assert_eq!(media["medSubComps"]["1"]["fDescs"], one_flow);
            assert!(
                media["medSubComps"].as_object().unwrap()["2"].is_null(),
                "a flow that is gone is removed with null: {media}"
            );

            // A refusal, and a PCF in trouble: the old values stay.
            for (pcf_status, status) in [(403, 403), (400, 400), (503, 500)] {
                answer.store(pcf_status, Ordering::SeqCst);
                let before = read(&path).await;
                let refused = tsctsf_sbi_request_handler(patch(
                    &path,
                    serde_json::json!({ "qosReference": "qos-9" }),
                ))
                .await;
                assert_eq!(refused.status, status, "{:?}", refused.http.content);
                if status != 500 {
                    assert_eq!(json_of(&refused)["cause"], "TEST_CAUSE");
                }
                assert_eq!(read(&path).await, before);
            }

            // The PCF lost the app session: a new one is made.
            answer.store(404, Ordering::SeqCst);
            take();
            let updated = tsctsf_sbi_request_handler(patch(
                &path,
                serde_json::json!({ "qosReference": "qos-3" }),
            ))
            .await;
            assert_eq!(updated.status, 200);
            let requests = take();
            assert_eq!(requests.len(), 2, "{requests:?}");
            assert_eq!(requests[1].1, APP_SESSIONS);
            assert_eq!(
                requests[1].2["ascReqData"]["medComponents"]["0"]["qosReference"],
                "qos-3"
            );
            let id = path.rsplit('/').next().unwrap();
            assert_eq!(actuation::app_session_for(id).as_deref(), Some("asc-2"));

            // No PCF at all.
            pcf.stop().await.expect("stop PCF");
            let refused = tsctsf_sbi_request_handler(patch(
                &path,
                serde_json::json!({ "qosReference": "qos-4" }),
            ))
            .await;
            assert_eq!(refused.status, 504);
            assert_eq!(read(&path).await["qosReference"], "qos-3");

            actuation::set_for_test(false);
            reset_actuation(None);
        });
    }

    /// #3124: a time-sync configuration that moves to another UE needs a new app
    /// session, and the old one is deleted; one that has no UE address any more
    /// has none.
    #[test]
    fn an_update_of_a_configuration_reaches_the_pcf_3124() {
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let answer = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(204));
            let (pcf, seen) = spawn_pcf_3124(answer).await;
            let requests = || -> Vec<(String, String)> {
                let all = std::mem::take(&mut *seen.lock().unwrap());
                all.into_iter().map(|(m, u, _)| (m, u)).collect()
            };
            let expect = |all: &[(&str, &str)]| -> Vec<(String, String)> {
                all.iter()
                    .map(|(m, id)| (m.to_string(), format!("{APP_SESSIONS}{id}")))
                    .collect()
            };
            let mut body = valid_time_sync_body("http://127.0.0.1:9/notify");
            body["ueMac"] = serde_json::json!("00-11-22-33-44-55");
            let path = created_at(
                "/ntsctsf-time-synchronization/v1/configuration",
                body.clone(),
            )
            .await;
            assert_eq!(requests(), expect(&[("POST", "")]));

            let change = serde_json::json!({ "gmEnable": false });
            assert_eq!(
                tsctsf_sbi_request_handler(patch(&path, change))
                    .await
                    .status,
                200
            );
            assert_eq!(requests(), expect(&[("PATCH", "/asc-1")]));

            body["ueMac"] = serde_json::json!("00-11-22-33-44-66");
            assert_eq!(
                tsctsf_sbi_request_handler(put(&path, body.clone()))
                    .await
                    .status,
                200
            );
            assert_eq!(
                requests(),
                expect(&[("POST", ""), ("POST", "/asc-1/delete")])
            );

            body.as_object_mut().unwrap().remove("ueMac");
            assert_eq!(
                tsctsf_sbi_request_handler(put(&path, body)).await.status,
                200
            );
            assert_eq!(requests(), expect(&[("POST", "/asc-2/delete")]));

            actuation::set_for_test(false);
            reset_actuation(None);
            pcf.stop().await.expect("stop PCF");
        });
    }

    /// #3126: without a notification target nothing is sent to the PCF.
    #[test]
    fn a_session_without_a_target_is_not_actuated_3126() {
        let _g = lock_globals();
        reset_context();
        block_on(async {
            let answer = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(204));
            let (pcf, seen) = spawn_pcf_3124(answer).await;
            let mut body = qos_body("");
            created_at(QOS, body.clone()).await;
            body.as_object_mut()
                .unwrap()
                .remove("notificationTargetAddr");
            let path = created_at(QOS, body).await;
            let change = serde_json::json!({ "qosReference": "qos-2" });
            assert_eq!(
                tsctsf_sbi_request_handler(patch(&path, change))
                    .await
                    .status,
                200
            );
            assert_eq!(*seen.lock().unwrap(), []);

            actuation::set_for_test(false);
            reset_actuation(None);
            pcf.stop().await.expect("stop PCF");
        });
    }

    /// #3125: an application identifier goes into `afAppId`.
    #[test]
    fn an_application_identifier_reaches_the_pcf_3125() {
        let session = context::QosTscSession {
            ue_ipv4: Some("10.45.0.7".to_string()),
            ext_app_id: Some("app-1".to_string()),
            notification_target_addr: Some("http://af/notify".to_string()),
            ..Default::default()
        };
        let body = qos_tsc_app_session(&session).unwrap();
        assert_eq!(body["ascReqData"]["afAppId"], "app-1");
        assert_eq!(
            body["ascReqData"]["medComponents"]["0"].get("medSubComps"),
            None,
            "minProperties is 1"
        );
    }

    /// #3127: the answer to an update does not wait for subscribers that do not
    /// answer, and one that does answer gets its notification.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn silent_subscribers_do_not_hold_up_an_update_3127() {
        let _g = lock_globals();
        reset_context();
        let (sink, target, seen) = spawn_notification_sink().await;
        let path = created_at(QOS, qos_body("http://127.0.0.1:9/notify")).await;
        // Each accepts a connection and never answers.
        let mut silent = Vec::new();
        for _ in 0..5 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            silent.push((listener.local_addr().unwrap(), listener));
        }
        let targets = silent.iter().map(|(a, _)| format!("http://{a}/notify"));
        for target in targets.chain([target.clone()]) {
            let body = serde_json::json!({ "notificationTargetAddr": target });
            let sub =
                tsctsf_sbi_request_handler(post("/ntsctsf-qos-tsctsf/v1/subscriptions", body));
            assert_eq!(sub.await.status, 201);
        }
        let started = std::time::Instant::now();
        let change = serde_json::json!({ "periodicity": 1000 });
        assert_eq!(
            tsctsf_sbi_request_handler(patch(&path, change))
                .await
                .status,
            200
        );
        // One silent subscriber alone took 3 s.
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        notifier::settled(&target).await;
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        sink.stop().await.expect("stop sink");
    }

    /// #3127: one consumer cannot take all subscriptions; another still can.
    #[test]
    fn a_consumer_has_a_share_of_the_subscriptions_3127() {
        let mut ctx = TsctsfContext::new();
        ctx.init(8);
        let qos = |owner: &str| {
            ctx.qos_tsc_sub_create(context::QosTscSubscription {
                owner: Some(owner.to_string()),
                ..Default::default()
            })
            .map(|_| ())
        };
        let caps = |owner: &str| {
            ctx.caps_sub_create(context::CapsSubscription {
                owner: Some(owner.to_string()),
                ..Default::default()
            })
            .map(|_| ())
        };
        let full = Err(TsctsfContextError::MaxPerConsumerReached);
        assert_eq!(
            [qos("a"), qos("a"), qos("a"), qos("b")],
            [Ok(()), Ok(()), full, Ok(())]
        );
        assert_eq!(
            [caps("a"), caps("a"), caps("a"), caps("b")],
            [Ok(()), Ok(()), full, Ok(())]
        );
    }

    /// #3128: no part of the path of a target is logged, where the token is.
    #[test]
    fn a_target_is_logged_without_its_path_3128() {
        for target in [
            "http://af.example.com:8080/notify/s3cr3t-t0ken",
            "https://af.example.com/s3cr3t-t0ken/notify?t=s3cr3t-t0ken",
            "af.example.com/s3cr3t-t0ken",
        ] {
            assert!(!loggable_target(target).contains("s3cr3t"), "{target}");
        }
        assert_eq!(
            loggable_target("http://af.example.com:8080/notify/s3cr3t-t0ken"),
            "http://af.example.com:8080"
        );
    }

    /// #113 criterion 1: PATCH updates a stored configuration and answers 200;
    /// PATCH against a missing configId is 404.
    #[test]
    fn config_update_merges_and_a_missing_config_is_404() {
        let _g = lock_globals();
        reset_context();

        let created = block_on(tsctsf_sbi_request_handler(post(
            "/ntsctsf-time-synchronization/v1/configuration",
            valid_time_sync_body("http://af.example.com/notify"),
        )));
        assert_eq!(created.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(created.http.content.as_deref().expect("body")).expect("json");
        let config_id = body["configId"].as_str().expect("configId").to_string();
        assert_eq!(
            body["operatorSpecificExtra"]["vendor"],
            serde_json::json!("nextgcore"),
            "an unmodelled optional member must survive the round trip"
        );

        let updated = block_on(tsctsf_sbi_request_handler(patch(
            &format!("/ntsctsf-time-synchronization/v1/configuration/{config_id}"),
            serde_json::json!({ "gmEnable": false }),
        )));
        assert_eq!(updated.status, 200, "ConfigUpdate must be served, not 405");
        let body: serde_json::Value =
            serde_json::from_str(updated.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(
            body["gmEnable"],
            serde_json::json!(false),
            "the change applied"
        );
        assert_eq!(
            body["gmPriority"],
            serde_json::json!(128),
            "and a member the update did not mention survived"
        );
        assert_eq!(body["configId"], serde_json::json!(config_id));

        // The stored record actually changed, not just the response.
        let fetched = block_on(tsctsf_sbi_request_handler(SbiRequest::get(format!(
            "/ntsctsf-time-synchronization/v1/configuration/{config_id}"
        ))));
        assert_eq!(fetched.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(fetched.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["gmEnable"], serde_json::json!(false));

        // A missing configId is 404 for both update verbs.
        let absent = "/ntsctsf-time-synchronization/v1/configuration/no-such-config";
        let body = valid_time_sync_body("http://af.example.com/notify");
        for (label, request) in [
            ("PATCH", patch(absent, body.clone())),
            ("PUT", put(absent, body.clone())),
        ] {
            let missing = block_on(tsctsf_sbi_request_handler(request));
            assert_eq!(missing.status, 404, "{label} on a missing config");
        }
    }

    /// PUT replaces rather than merges, and still validates: the two verbs must
    /// differ, or offering both is a lie.
    #[test]
    fn config_replace_does_not_merge() {
        let _g = lock_globals();
        reset_context();

        let created = block_on(tsctsf_sbi_request_handler(post(
            "/ntsctsf-time-synchronization/v1/configuration",
            valid_time_sync_body("http://af.example.com/notify"),
        )));
        let body: serde_json::Value =
            serde_json::from_str(created.http.content.as_deref().expect("body")).expect("json");
        let config_id = body["configId"].as_str().expect("configId").to_string();

        // A replace that omits gmPriority must clear it.
        let replaced = block_on(tsctsf_sbi_request_handler(put(
            &format!("/ntsctsf-time-synchronization/v1/configuration/{config_id}"),
            serde_json::json!({
                "notificationTargetAddr": "http://af.example.com/notify",
                "upNodeId": "upf2.example.com",
            }),
        )));
        assert_eq!(replaced.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(replaced.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["upNodeId"], serde_json::json!("upf2.example.com"));
        assert!(
            body["gmPriority"].is_null(),
            "PUT must replace, not merge -- otherwise it is indistinguishable from PATCH"
        );
    }

    /// #113 criterion 5: a malformed IE is refused with a cause that NAMES the
    /// member, and the absent/incorrect distinction is preserved
    /// (TS 29.500 §5.2.7.2).
    #[test]
    fn a_malformed_configuration_is_refused_with_the_naming_cause() {
        let _g = lock_globals();
        reset_context();

        // Absent required member -> MANDATORY_IE_MISSING.
        let resp = block_on(tsctsf_sbi_request_handler(post(
            "/ntsctsf-time-synchronization/v1/configuration",
            serde_json::json!({ "upNodeId": "upf1" }),
        )));
        assert_eq!(resp.status, 400);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["cause"], serde_json::json!("MANDATORY_IE_MISSING"));
        assert!(
            body["detail"]
                .as_str()
                .is_some_and(|d| d.contains("notificationTargetAddr")),
            "the detail must name the member, got {body:?}"
        );

        // Present but out of range -> MANDATORY_IE_INCORRECT, naming the member.
        let mut over = valid_time_sync_body("http://af/notify");
        over["timeDomain"] = serde_json::json!(300);
        let resp = block_on(tsctsf_sbi_request_handler(post(
            "/ntsctsf-time-synchronization/v1/configuration",
            over,
        )));
        assert_eq!(resp.status, 400);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["cause"], serde_json::json!("MANDATORY_IE_INCORRECT"));
        assert!(body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("timeDomain")));

        // A serde TYPE mismatch is INVALID_MSG_FORMAT, not MANDATORY_IE_*: the
        // consumer's JSON is malformed rather than incomplete, which is a different
        // fix on its side. `serde(default)` covers an absent member and does NOT
        // rescue a mismatched one, so the two causes come from two places.
        let mut wrong_type = valid_time_sync_body("http://af/notify");
        wrong_type["gmEnable"] = serde_json::json!("yes please");
        let resp = block_on(tsctsf_sbi_request_handler(post(
            "/ntsctsf-time-synchronization/v1/configuration",
            wrong_type,
        )));
        assert_eq!(resp.status, 400);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["cause"], serde_json::json!("INVALID_MSG_FORMAT"));
    }

    /// #113 criterion 2: ConfigUpdateNotify reaches the registered notification
    /// URI with the updated body — asserted by observing the HTTP request, not a
    /// log line.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn a_config_update_notifies_the_registered_target() {
        let _g = lock_globals();
        reset_context();
        let (sink, target, seen) = spawn_notification_sink().await;

        let created = tsctsf_sbi_request_handler(post(
            "/ntsctsf-time-synchronization/v1/configuration",
            valid_time_sync_body(&target),
        ))
        .await;
        assert_eq!(created.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(created.http.content.as_deref().expect("body")).expect("json");
        let config_id = body["configId"].as_str().expect("configId").to_string();
        assert!(
            seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty(),
            "a CREATE is not a change, so it must not fire ConfigUpdateNotify"
        );

        let updated = tsctsf_sbi_request_handler(patch(
            &format!("/ntsctsf-time-synchronization/v1/configuration/{config_id}"),
            serde_json::json!({ "gmEnable": false }),
        ))
        .await;
        assert_eq!(updated.status, 200);

        notifier::settled(&target).await;
        let notifications = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(
            notifications.len(),
            1,
            "a config change must fire exactly one ConfigUpdateNotify, got {notifications:?}"
        );
        let (uri, body) = &notifications[0];
        assert_eq!(
            uri, "/notify",
            "posted to the path the target address named"
        );
        assert_eq!(body["configId"], serde_json::json!(config_id));
        assert_eq!(
            body["timeSyncExposureConfig"]["gmEnable"],
            serde_json::json!(false),
            "the notification must carry the UPDATED body, not the original"
        );

        sink.stop().await.expect("stop");
    }

    /// #113 criterion 3: subscribe → notify → unsubscribe. CapsNotify reaches the
    /// subscriber while it is subscribed, and stops when it is not.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn caps_subscribe_notify_unsubscribe() {
        let _g = lock_globals();
        reset_context();
        let (sink, target, seen) = spawn_notification_sink().await;

        let created = tsctsf_sbi_request_handler(post(
            "/ntsctsf-time-synchronization/v1/subscriptions",
            serde_json::json!({
                "notificationTargetAddr": target,
                "notificationCorrelationId": "corr-1",
                "afServiceId": "af-svc-1",
                "ptpInstanceTypes": ["PTP", "GPTP"],
            }),
        ))
        .await;
        assert_eq!(created.status, 201, "CapsSubscribe must be served");
        let body: serde_json::Value =
            serde_json::from_str(created.http.content.as_deref().expect("body")).expect("json");
        let subscription_id = body["subscriptionId"]
            .as_str()
            .expect("Subscription Correlation ID")
            .to_string();
        assert_eq!(
            created.http.get_header("location").map(String::as_str),
            Some(
                format!("/ntsctsf-time-synchronization/v1/subscriptions/{subscription_id}")
                    .as_str()
            )
        );

        // The subscription resource exists.
        let fetched = tsctsf_sbi_request_handler(SbiRequest::get(format!(
            "/ntsctsf-time-synchronization/v1/subscriptions/{subscription_id}"
        )))
        .await;
        assert_eq!(fetched.status, 200);

        // A capability change reaches it.
        let triggered = super::tsctsf_admin_request_handler(post(
            "/ntsctsf-time-synchronization/v1/admin/capability-change",
            serde_json::json!({ "gmCapable": true, "asTimeSource": "GNSS" }),
        ))
        .await;
        assert_eq!(triggered.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(triggered.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["notified"], serde_json::json!(1));
        notifier::settled(&target).await;

        let notifications = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(notifications.len(), 1, "got {notifications:?}");
        let (_, body) = &notifications[0];
        assert_eq!(body["subscriptionId"], serde_json::json!(subscription_id));
        assert_eq!(
            body["timeSyncCapabilities"]["asTimeSource"],
            serde_json::json!("GNSS")
        );
        assert_eq!(
            body["notifyCorrelationId"],
            serde_json::json!("corr-1"),
            "the correlation id the subscriber gave must come back, or it cannot match the \
             notification to its subscription"
        );

        // Unsubscribe, and the fan-out stops.
        let removed = tsctsf_sbi_request_handler(SbiRequest::delete(format!(
            "/ntsctsf-time-synchronization/v1/subscriptions/{subscription_id}"
        )))
        .await;
        assert_eq!(removed.status, 204);
        seen.lock().unwrap_or_else(|e| e.into_inner()).clear();

        let triggered = super::tsctsf_admin_request_handler(post(
            "/ntsctsf-time-synchronization/v1/admin/capability-change",
            serde_json::json!({ "gmCapable": false }),
        ))
        .await;
        let body: serde_json::Value =
            serde_json::from_str(triggered.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(
            body["notified"],
            serde_json::json!(0),
            "an unsubscribed consumer must not be notified"
        );
        assert!(seen.lock().unwrap_or_else(|e| e.into_inner()).is_empty());

        // And a second unsubscribe is 404, not another 204.
        let again = tsctsf_sbi_request_handler(SbiRequest::delete(format!(
            "/ntsctsf-time-synchronization/v1/subscriptions/{subscription_id}"
        )))
        .await;
        assert_eq!(again.status, 404);

        sink.stop().await.expect("stop");
    }

    /// A capability subscription with neither scope is refused: §5.2.27.2.6's
    /// required input is (DNN, S-NSSAI) **or** an AF-Service-Identifier, and a
    /// subscription that names neither could never be matched against anything.
    #[test]
    fn a_caps_subscription_with_no_scope_is_refused() {
        let _g = lock_globals();
        reset_context();
        let resp = block_on(tsctsf_sbi_request_handler(post(
            "/ntsctsf-time-synchronization/v1/subscriptions",
            serde_json::json!({ "notificationTargetAddr": "http://af/notify" }),
        )));
        assert_eq!(resp.status, 400);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["cause"], serde_json::json!("MANDATORY_IE_MISSING"));
    }

    /// #113 criterion 4: `Ntsctsf_ASTI` has routes and handlers, and the
    /// create/read path is non-404.
    #[test]
    fn asti_create_read_update_delete() {
        let _g = lock_globals();
        reset_context();

        let created = block_on(tsctsf_sbi_request_handler(post(
            "/ntsctsf-asti/v1/configurations",
            serde_json::json!({
                "afId": "af-1",
                "supi": "imsi-001010000000001",
                "asTimeDisEnabled": true,
                "uuErrorBudget": 900,
            }),
        )));
        assert_eq!(
            created.status, 201,
            "Ntsctsf_ASTI must be served, not 404 -- it is one of the three mandated services"
        );
        let body: serde_json::Value =
            serde_json::from_str(created.http.content.as_deref().expect("body")).expect("json");
        let config_id = body["configId"].as_str().expect("configId").to_string();

        let fetched = block_on(tsctsf_sbi_request_handler(SbiRequest::get(format!(
            "/ntsctsf-asti/v1/configurations/{config_id}"
        ))));
        assert_eq!(fetched.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(fetched.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["afId"], serde_json::json!("af-1"));
        assert_eq!(body["uuErrorBudget"], serde_json::json!(900));

        let updated = block_on(tsctsf_sbi_request_handler(patch(
            &format!("/ntsctsf-asti/v1/configurations/{config_id}"),
            serde_json::json!({ "asTimeDisEnabled": false }),
        )));
        assert_eq!(updated.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(updated.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["asTimeDisEnabled"], serde_json::json!(false));
        assert_eq!(
            body["afId"],
            serde_json::json!("af-1"),
            "an update must not clear what it did not mention"
        );

        let deleted = block_on(tsctsf_sbi_request_handler(SbiRequest::delete(format!(
            "/ntsctsf-asti/v1/configurations/{config_id}"
        ))));
        assert_eq!(deleted.status, 204);
        let gone = block_on(tsctsf_sbi_request_handler(SbiRequest::get(format!(
            "/ntsctsf-asti/v1/configurations/{config_id}"
        ))));
        assert_eq!(gone.status, 404);
    }

    /// An ASTI configuration with no target would activate time distribution for
    /// nobody.
    #[test]
    fn an_asti_config_with_no_target_is_refused() {
        let _g = lock_globals();
        reset_context();
        let resp = block_on(tsctsf_sbi_request_handler(post(
            "/ntsctsf-asti/v1/configurations",
            serde_json::json!({ "afId": "af-1" }),
        )));
        assert_eq!(resp.status, 400);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["cause"], serde_json::json!("MANDATORY_IE_MISSING"));
        assert!(body["detail"].as_str().is_some_and(|d| d.contains("supi")));
    }

    /// #113 criterion 4: `Ntsctsf_QoSandTSCAssistance` has routes and handlers,
    /// and Notify reaches a subscriber on an Update.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn qos_tsc_create_read_update_notifies_and_delete() {
        let _g = lock_globals();
        reset_context();
        let (sink, target, seen) = spawn_notification_sink().await;

        let created = tsctsf_sbi_request_handler(post(
            "/ntsctsf-qos-tsctsf/v1/tsc-qos-requests",
            serde_json::json!({
                "afId": "af-1",
                "gpsi": "msisdn-491700000001",
                "flowDescriptions": ["permit out ip from any to assigned"],
                "qosReference": "qos-ref-1",
                "periodicity": 500,
            }),
        ))
        .await;
        assert_eq!(
            created.status, 201,
            "Ntsctsf_QoSandTSCAssistance must be served, not 404"
        );
        let body: serde_json::Value =
            serde_json::from_str(created.http.content.as_deref().expect("body")).expect("json");
        let transaction_id = body["transactionRefId"]
            .as_str()
            .expect("Transaction Reference ID")
            .to_string();

        let fetched = tsctsf_sbi_request_handler(SbiRequest::get(format!(
            "/ntsctsf-qos-tsctsf/v1/tsc-qos-requests/{transaction_id}"
        )))
        .await;
        assert_eq!(fetched.status, 200);

        // Subscribe, then update, and the subscriber is notified.
        let sub = tsctsf_sbi_request_handler(post(
            "/ntsctsf-qos-tsctsf/v1/subscriptions",
            serde_json::json!({
                "notificationTargetAddr": target,
                "transactionRefId": transaction_id,
                "events": ["QOS_NOT_GUARANTEED"],
            }),
        ))
        .await;
        assert_eq!(sub.status, 201);

        let updated = tsctsf_sbi_request_handler(patch(
            &format!("/ntsctsf-qos-tsctsf/v1/tsc-qos-requests/{transaction_id}"),
            serde_json::json!({ "periodicity": 1000, "survivalTime": 2000 }),
        ))
        .await;
        assert_eq!(updated.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(updated.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["periodicity"], serde_json::json!(1000));
        assert_eq!(
            body["qosReference"],
            serde_json::json!("qos-ref-1"),
            "an update must not clear what it did not mention"
        );

        notifier::settled(&target).await;
        let notifications = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(notifications.len(), 1, "got {notifications:?}");
        assert_eq!(
            notifications[0].1["transactionRefId"],
            serde_json::json!(transaction_id)
        );
        assert_eq!(
            notifications[0].1["tscQosSession"]["survivalTime"],
            serde_json::json!(2000)
        );

        let deleted = tsctsf_sbi_request_handler(SbiRequest::delete(format!(
            "/ntsctsf-qos-tsctsf/v1/tsc-qos-requests/{transaction_id}"
        )))
        .await;
        assert_eq!(deleted.status, 204);
        let gone = tsctsf_sbi_request_handler(SbiRequest::get(format!(
            "/ntsctsf-qos-tsctsf/v1/tsc-qos-requests/{transaction_id}"
        )))
        .await;
        assert_eq!(gone.status, 404);

        sink.stop().await.expect("stop");
    }

    /// A QoS/TSC request missing one half of each required either/or is refused,
    /// naming which one.
    #[test]
    fn a_qos_tsc_request_missing_a_required_alternative_is_refused() {
        let _g = lock_globals();
        reset_context();
        let resp = block_on(tsctsf_sbi_request_handler(post(
            "/ntsctsf-qos-tsctsf/v1/tsc-qos-requests",
            serde_json::json!({
                "afId": "af-1",
                "gpsi": "msisdn-1",
                "flowDescriptions": ["permit out ip from any to assigned"],
                // No qosReference and no maxBr*.
            }),
        )));
        assert_eq!(resp.status, 400);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["cause"], serde_json::json!("MANDATORY_IE_MISSING"));
        assert!(body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("qosReference")));
    }

    /// The NF profile advertises all THREE mandated services. Advertising one
    /// while serving three makes the other two undiscoverable — which was the
    /// pre-#113 state for the two that did not exist.
    #[test]
    fn the_nf_profile_advertises_all_three_services() {
        let profile = build_nf_profile(
            "tsctsf-1",
            "127.0.0.1",
            7777,
            nextgcore_sbi::types::UriScheme::Http,
        );
        let names: Vec<&str> = profile["nfServices"]
            .as_array()
            .expect("nfServices")
            .iter()
            .filter_map(|s| s["serviceName"].as_str())
            .collect();
        assert!(names.contains(&"ntsctsf-time-synchronization"));
        assert!(names.contains(&"ntsctsf-asti"));
        assert!(names.contains(&"ntsctsf-qos-tsctsf"));
        assert_eq!(
            names.len(),
            3,
            "exactly the three TS 23.501 Table 7.2.26-1 names"
        );
    }

    /// A notification target the TSCTSF cannot use is refused rather than guessed
    /// at: notifying the wrong node is worse than not notifying.
    #[test]
    fn an_unusable_notification_target_is_not_guessed_at() {
        assert!(split_target("").is_none());
        assert!(split_target("http://").is_none());
        assert_eq!(
            split_target("http://af.example.com:8080/cb"),
            Some(("af.example.com".to_string(), 8080, "/cb".to_string()))
        );
        assert_eq!(
            split_target("http://af.example.com/cb"),
            Some(("af.example.com".to_string(), 80, "/cb".to_string())),
            "an http target with no port defaults to 80"
        );
        assert_eq!(
            split_target("https://af.example.com/cb"),
            Some(("af.example.com".to_string(), 443, "/cb".to_string())),
            "and an https target to 443, not 80"
        );
        assert_eq!(
            split_target("af.example.com:9000"),
            Some(("af.example.com".to_string(), 9000, "/".to_string())),
            "a bare authority is accepted, with the root path"
        );
    }
}

/// #1322 review: tsctsf skips NRF registration with a wildcard bind and nothing to
/// advertise, and registers the advertised host otherwise.
#[cfg(test)]
mod tests_nrf_registration_host_1322 {
    use super::nrf_registration_host;

    #[test]
    fn a_wildcard_bind_with_nothing_to_advertise_skips_registration() {
        for wildcard in ["0.0.0.0", "::"] {
            let why = nrf_registration_host(wildcard, 7777, None, None).unwrap_err();
            assert!(why.contains("not registering"), "{why}");
            assert!(nrf_registration_host(wildcard, 7777, Some(""), Some("0.0.0.0")).is_err());
        }
        assert_eq!(
            nrf_registration_host("0.0.0.0", 7777, Some("10.0.0.8"), None).unwrap(),
            "10.0.0.8"
        );
        assert_eq!(
            nrf_registration_host("0.0.0.0", 7777, None, Some("10.0.0.9")).unwrap(),
            "10.0.0.9",
            "NEXTGCORE_SBI_ADVERTISE"
        );
        assert_eq!(
            nrf_registration_host("10.0.0.7", 7777, None, None).unwrap(),
            "10.0.0.7",
            "a bind that is not a wildcard is advertised as itself"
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
            let profile = build_nf_profile("id", host, 7777, nextgcore_sbi::types::UriScheme::Http);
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

    /// Under the `production` profile this TSCTSF installs its token client with
    /// the `sbi.oauth2.require` knob off, so its service requests to the AMF, AUSF,
    /// SMF and UDM (which require a bearer under that profile, #63) carry one
    /// (TS 33.501 §13.4.1.1.2). Before #1665 it installed it only under the knob.
    #[test]
    fn the_production_profile_installs_the_outbound_oauth2_client_without_the_knob() {
        let oauth2 = super::outbound_oauth2_client(SbiProfile::Production, false, Some(NRF))
            .expect("production profile, knob off: the outbound OAuth2 client is installed");
        assert_eq!(oauth2.self_consumer().nf_type, NfType::Tsctsf);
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
            let profile = build_nf_profile("tsctsf-1791", "10.0.0.1", 7777, cfg.scheme);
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
    /// production half serves cleartext and the helper fails naming TSCTSF.
    #[test]
    fn the_listener_follows_the_sbi_profile_1795() {
        nextgcore_sbi::test_support::assert_listener_follows_sbi_profile(
            nextgcore_sbi::types::NfType::Tsctsf,
            super::sbi_listener_config,
        );
    }
}
