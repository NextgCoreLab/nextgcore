//! NextGCore PIN — application-layer Personal IoT Network (PIN) server.
//!
//! TS 23.542 defines the PIN server as an *application-enablement-layer*
//! entity reachable over the PIN reference points PIN-6 (PEMC, §6.4.7),
//! PIN-7 (PEGC, §6.4.8) and PIN-8 (3GPP core, §6.4.9). It is **not** a 5GC
//! SBI Network Function: there is no `PIN` NfType in TS 29.510 and no
//! `Npin_PINManagement` service in 3GPP. This binary therefore exposes a
//! NextGCore-internal RESTful binding for the PIN application — modelling the
//! PIN-6/7/8 procedures — and does **not** register itself as a discoverable
//! 3GPP NF.
//!
//! Responsibilities (TS 23.542):
//! - Personal IoT Network creation and management (PIN-6)
//! - PEGC (PIN Element Gateway Controller) relay (PIN-7)
//! - PIN Element registration, discovery, and communication relay
//! - PIN Element lifecycle management

use anyhow::{Context, Result};
use clap::Parser;
use nextgcore_sbi::message::{ProblemDetails, SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::JwksCache;
use nextgcore_sbi::server::{
    send_bad_request, send_error, send_forbidden, send_method_not_allowed, send_not_found,
    SbiServer, SbiServerConfig as NextgcoreSbiServerConfig,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Whether OAuth2 bearer-token verification is enforced on the SBI server.
/// When true, a request reaching a handler has already had its token
/// cryptographically verified (signature + expiry) at the server layer, so
/// the token's `sub` claim can be trusted as the caller identity (PIND-10).
static OAUTH2_ENABLED: AtomicBool = AtomicBool::new(false);
/// Whether the bespoke, unverified `x-caller-supi` header may be trusted as a
/// caller-identity source. Default false; enabled
/// only via `--trust-caller-supi-header` for mutually-authenticated intra-core
/// transports (PIND-10).
static TRUST_CALLER_SUPI_HEADER: AtomicBool = AtomicBool::new(false);
/// Whether the SBI profile is `production`. The `dev` lab profile lets a caller
/// without an identity add a regular element to a PIN (#3138) and takes any
/// notification address (#3136). Main sets it; until then the strict rules hold.
static PRODUCTION: AtomicBool = AtomicBool::new(true);

/// #1849: `--trust-caller-supi-header` takes the caller's SUPI from a request
/// header nobody verified, so under the `production` SBI profile starting with
/// it is an error: there the caller identity must come from an authenticated
/// source (the verified token `sub`, PIND-10; TS 33.501 §13.4.1, TS 23.542
/// §8). Under `dev` it still works, for lab stacks.
fn refuse_trusted_supi_header_under_production(
    profile: nextgcore_sbi::security::SbiProfile,
    trust_caller_supi_header: bool,
) -> Result<(), String> {
    if profile.is_production() && trust_caller_supi_header {
        return Err(format!(
            "the SBI profile is production, which does not run the lab-only \
             --trust-caller-supi-header: it lets any client that completes TLS claim any \
             SUPI. Take the caller identity from a verified token (--require-oauth2), or \
             select {}=dev explicitly",
            nextgcore_sbi::security::SBI_PROFILE_ENV
        ));
    }
    Ok(())
}

fn oauth2_enabled() -> bool {
    OAUTH2_ENABLED.load(Ordering::Relaxed)
}

fn trust_caller_supi_header() -> bool {
    TRUST_CALLER_SUPI_HEADER.load(Ordering::Relaxed)
}

mod application_server;
mod context;
mod element_services;
mod element_update;
mod notify;
mod role_change;
mod service_continuity;
mod service_switch;
mod subscriptions;

pub use context::*;
use subscriptions::Event;

/// NextGCore PIN Manager - Personal IoT Network Manager
#[derive(Parser, Debug)]
#[command(name = "nextgcore-pind")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core Personal IoT Network Manager (TS 23.542)", long_about = None)]
struct Args {
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/pin.yaml")]
    config: String,

    /// Deprecated, no effect: the log goes to stderr
    #[arg(short = 'l', long)]
    log_file: Option<String>,

    #[arg(short = 'e', long)]
    log_level: Option<String>,

    /// Disable color output
    #[arg(short = 'm', long)]
    no_color: bool,

    /// Without it, `pin.sbi.server[0].address` from the config file, else
    /// 127.0.0.1 (#1308, #1312). The port likewise defaults to the file, else 7815.
    #[arg(long)]
    sbi_addr: Option<String>,

    #[arg(long)]
    sbi_port: Option<u16>,

    #[arg(long)]
    tls: bool,

    #[arg(long)]
    tls_cert: Option<String>,

    #[arg(long)]
    tls_key: Option<String>,

    #[arg(long, default_value = "1024")]
    max_pins: usize,

    #[arg(long, default_value = "http://127.0.0.1:7777")]
    nrf_uri: String,

    /// PIND-10: enforce OAuth2 bearer-token verification on the SBI server.
    /// Default false to preserve intra-core callers that do not yet attach a
    /// token; when true, the NRF JWKS (`--nrf-uri`) verifies every request.
    #[arg(long, default_value = "false")]
    require_oauth2: bool,

    /// PIND-10: trust the bespoke `x-caller-supi` header as a caller-identity
    /// source. LAB USE ONLY. Default false (the header is unverified and
    /// forgeable): with it on, any client that completes TLS can act as any
    /// subscriber. Refused at startup under the `production` SBI profile
    /// (#1849), where the caller identity comes from a verified access token
    /// (`--require-oauth2`).
    #[arg(long, default_value = "false")]
    trust_caller_supi_header: bool,

    /// PIND-03: default PIN lifetime (seconds) assigned as the Expiration time
    /// at PIN create (TS 23.542 Table 8.5.2.3.3-1).
    #[arg(long, default_value = "86400")]
    default_pin_lifetime_secs: u64,

    /// PIND-03: default per-PIN Heartbeat Timer (seconds) assigned at PIN
    /// create (TS 23.542 Table 8.5.2.3.3-1).
    #[arg(long, default_value = "30")]
    default_heartbeat_secs: u64,

    /// PIND-08: require an available PEGC at PIN create. When set, PIN creation
    /// fails with `NO_PEGC_AVAILABLE` (TS 23.542 §8.5.2.2) unless the owner has
    /// a gateway-capable (or PEMC-as-PEGC) element registered. Default false so
    /// a fresh owner can bootstrap their first PIN.
    #[arg(long, default_value = "false")]
    require_pegc_at_create: bool,

    /// PIND-09: liveness reaper interval (seconds). The background reaper marks
    /// PEMCs that miss their heartbeat timer as not available, and deactivates or
    /// deletes PINs past expiration. Set to 0 to disable the reaper.
    #[arg(long, default_value = "30")]
    reaper_interval_secs: u64,

    /// #3139: the most PINs one owner may have.
    #[arg(long, default_value_t = DEFAULT_MAX_PINS_PER_OWNER)]
    max_pins_per_owner: usize,

    /// #3138: the most elements one PIN may have.
    #[arg(long, default_value_t = DEFAULT_MAX_ELEMENTS_PER_PIN)]
    max_elements_per_pin: usize,

    /// #3135: remove an element that was not available for this long (seconds).
    /// 0 keeps it until it is deregistered or its PIN is deleted.
    #[arg(long, default_value = "0")]
    element_removal_secs: u64,

    /// #3373: an identity (the `sub` of its access token) that may register as an
    /// application server (TS 23.542 §8.8). Can be repeated; none by default.
    #[arg(long, value_name = "ID")]
    application_server: Vec<String>,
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

/// #1795: the PIN server's listener under the SBI security profile. pind is
/// not a 5GC SBI NF (module docs): its callers are PIN elements, which hold no
/// NRF-issued token and no operator client certificate. So `production` here
/// means TLS from `policy`'s certificate paths, whatever `--tls` said, and a
/// startup failure naming a missing certificate rather than cleartext. No
/// client certificate is demanded, and access tokens stay with
/// `--require-oauth2` (PIND-10). Under `dev` the config is left as `--tls`
/// made it.
fn sbi_listener_config(
    config: NextgcoreSbiServerConfig,
    profile: nextgcore_sbi::security::SbiProfile,
    policy: &nextgcore_sbi::security::SbiSecurityPolicy,
    nrf_uri: &str,
) -> nextgcore_sbi::SbiResult<NextgcoreSbiServerConfig> {
    nextgcore_sbi::security::apply_sbi_security_policy(
        config,
        profile,
        &policy.server_tls_only(),
        nextgcore_sbi::types::NfType::Af,
        nrf_uri,
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    // #1312: the command line, else `pin.sbi.server[0]` in the config file,
    // else loopback.
    let (sbi_addr, sbi_port) = nextgcore_core::sockaddr::resolve_listen(
        args.sbi_addr.as_deref(),
        args.sbi_port,
        &args.config,
        "pin",
        "sbi",
        7815,
    )
    .map_err(|e| anyhow::anyhow!("SBI listen address: {e}"))?;
    init_logging(&args);
    nextgcore_metrics::otel::log_otel_state();

    log::info!(
        "NextGCore PIN application server v{}",
        env!("CARGO_PKG_VERSION")
    );
    log::info!("Application-layer Personal IoT Network server (TS 23.542; PIN-6/7/8)");

    pin_context_init(
        args.max_pins,
        args.default_pin_lifetime_secs,
        args.default_heartbeat_secs,
    );

    // PIND-08: PEGC-availability policy at PIN create.
    {
        let ctx = pin_self();
        if let Ok(mut context) = ctx.write() {
            context.set_require_pegc_at_create(args.require_pegc_at_create);
            context.set_limits(
                args.max_pins_per_owner,
                args.max_elements_per_pin,
                args.element_removal_secs,
            );
        };
    }

    application_server::init(args.application_server.iter().cloned());

    // PIND-10: caller-identity trust policy. #1849: the forgeable header
    // source is lab-only and does not run under production.
    refuse_trusted_supi_header_under_production(
        nextgcore_sbi::security::SbiProfile::resolve(),
        args.trust_caller_supi_header,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    PRODUCTION.store(
        nextgcore_sbi::security::SbiProfile::resolve().is_production(),
        Ordering::Relaxed,
    );
    OAUTH2_ENABLED.store(args.require_oauth2, Ordering::Relaxed);
    TRUST_CALLER_SUPI_HEADER.store(args.trust_caller_supi_header, Ordering::Relaxed);

    let nf_instance_id =
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Af).to_string();

    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone());

    let addr: SocketAddr = nextgcore_core::sockaddr::parse_listen_addr(&sbi_addr, sbi_port)
        .context("Invalid SBI address")?;
    // #1308: loopback by default; say which setting opens it to remote peers.
    nextgcore_core::sockaddr::warn_if_loopback_listener("SBI", &addr, "--sbi-addr");

    let mut sbi_server_config = NextgcoreSbiServerConfig::new(addr);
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
    // PIND-10: enforce OAuth2 on the application binding when requested. Keys
    // come from the NRF JWKS endpoint (same path other NFs use). No audience
    // check is set: pind is not a TS 29.510 NfType, so there is no NF-type
    // `aud` to assert against.
    if args.require_oauth2 {
        sbi_server_config.require_oauth2 = true;
        sbi_server_config.oauth2_jwks_uri =
            Some(JwksCache::for_nrf(&args.nrf_uri).jwks_uri().to_string());
        log::info!(
            "OAuth2 enforcement enabled (JWKS: {})",
            sbi_server_config
                .oauth2_jwks_uri
                .as_deref()
                .unwrap_or("UNCONFIGURED")
        );
    }

    // #1795: the listener follows the SBI security profile.
    let sbi_profile = nextgcore_sbi::security::SbiProfile::resolve();
    let sbi_server_config = sbi_listener_config(
        sbi_server_config,
        sbi_profile,
        &nextgcore_sbi::security::SbiSecurityPolicy::for_profile(sbi_profile),
        &args.nrf_uri,
    )
    .map_err(|e| anyhow::anyhow!("SBI security profile: {e}"))?;
    let sbi_server = SbiServer::new(sbi_server_config);
    log::info!("Starting PIN application server on {addr}");
    sbi_server
        .start(pin_sbi_request_handler)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI server: {e}"))?;

    // NOTE (PIND-01): pind is an application-layer PIN server (TS 23.542
    // §6.4.7-6.4.9 PIN-6/7/8), NOT a 5GC SBI NF. It deliberately does NOT
    // register with the NRF — there is no `PIN` NfType (TS 29.510) and no
    // `Npin_PINManagement` service (TS 29.500) to advertise. Service
    // discovery for the PIN application is out of band of the 5GC SBA.

    log::info!("NextGCore PIN application server ready (instance: {nf_instance_id})");

    // PIND-09: background liveness reaper: PEMCs that miss their heartbeat, and
    // PINs past expiration, whose PEMCs are told.
    if args.reaper_interval_secs > 0 {
        let reaper_shutdown = shutdown.clone();
        let interval = Duration::from_secs(args.reaper_interval_secs);
        tokio::spawn(async move {
            log::info!(
                "PIN liveness reaper started (interval {}s)",
                interval.as_secs()
            );
            loop {
                tokio::time::sleep(interval).await;
                if reaper_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let ctx = pin_self();
                let stats = match ctx.read() {
                    Ok(context) => context.reap_now(),
                    Err(_) => continue,
                };
                if stats != ReapStats::default() {
                    log::info!(
                        "PIN reaper pass: {} PEMC(s) not available, {} element(s) removed, \
                         {} PIN(s) deactivated, {} deleted",
                        stats.unavailable_pemcs,
                        stats.removed_elements,
                        stats.deactivated_pins,
                        stats.deleted_pins
                    );
                }
                notify::dispatch(stats.notices);
            }
            log::info!("PIN liveness reaper stopped");
        });
    }

    while !shutdown.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    log::info!("Shutting down...");
    sbi_server
        .stop()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to stop SBI server: {e}"))?;
    pin_context_final();
    log::info!("PIN Manager shutdown complete");

    Ok(())
}

/// The caller identity from the access token the SBI server verified
/// (PIND-10; TS 29.500 §5.2.3, TS 33.501 §13.4): [`SbiRequest::oauth2_subject`].
///
/// #1953 (R32 on #1950): this used to re-decode the `Authorization` header
/// itself and trust its `sub` whenever OAuth2 was switched on. The server now
/// records the `sub` of a token it verified (signature, expiry, audience,
/// scope), and nothing else sets the field, so reading it cannot trust an
/// unverified header, whatever the flags say.
fn caller_supi_from_token(request: &SbiRequest) -> Option<String> {
    request
        .oauth2_subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Extract the caller's SUPI / consumer identity from an incoming request.
///
/// Priority order (PIND-10):
///
/// 1. **Verified JWT `sub` claim** — the highest-trust source. Honored only
///    when `trust_token` is set (i.e. OAuth2 enforcement is on, so the token
///    reaching this handler was cryptographically verified at the server
///    layer).
/// 2. **`x-caller-supi`** — a bespoke, unverified intra-core header. Honored
///    only when `trust_header` is set (`--trust-caller-supi-header`, default
///    off), as it is forgeable on an untrusted transport.
///
/// #2103 (R30 on #2095): `3gpp-Sbi-Consumer-Info` is NOT an identity source, under
/// any profile. It is TS 29.500 §5.2.3.3.7 consumer information (supported
/// services, API versions and features, accepted encodings, callback roots), which
/// never names a SUPI; reading it as one let any value there act as the caller.
///
/// With neither trusted source available the caller is anonymous (`None`) and
/// every management/state-changing operation denies it.
fn extract_caller_supi(
    request: &SbiRequest,
    trust_token: bool,
    trust_header: bool,
) -> Option<String> {
    // 1. The token subject the SBI server verified (highest priority).
    // #1953 (R32 on #1967): honoured whenever present. Only the server sets it,
    // after verifying the token, so `--require-oauth2` (`trust_token`) no
    // longer has to be on for it; without it a production deployment was
    // anonymous and every create refused.
    let _ = trust_token;
    if let Some(sub) = caller_supi_from_token(request) {
        return Some(sub);
    }
    // 2. The bespoke header -- only when explicitly trusted (dev only, #1849).
    if trust_header {
        if let Some(v) = request.http.get_header("x-caller-supi") {
            let v = v.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Resolve the caller identity using the process-wide trust policy
/// ([`oauth2_enabled`] + [`trust_caller_supi_header`]). Handlers use this;
/// unit tests call [`extract_caller_supi`] directly with explicit flags.
fn caller_supi(request: &SbiRequest) -> Option<String> {
    extract_caller_supi(request, oauth2_enabled(), trust_caller_supi_header())
}

/// Build a 403 Forbidden `application/problem+json` response for a PIN
/// authorization failure (TS 29.500 §5.2.7).
fn send_pin_forbidden(err: &PinContextError, problem_type: &str) -> SbiResponse {
    let problem = ProblemDetails::with_status(403)
        .with_title("Forbidden")
        .with_detail(err.detail())
        .with_cause(err.cause());
    // Attach the PIN-specific problem type URI.
    let mut response = SbiResponse::with_status(403).with_problem(&problem);
    // Overwrite the body with the type field included.
    let body = serde_json::json!({
        "type": problem_type,
        "title": "Forbidden",
        "status": 403,
        "detail": err.detail(),
        "cause": err.cause(),
    });
    if let Ok(json) = serde_json::to_string(&body) {
        response.http.set_content(json);
        response
            .http
            .set_header("Content-Type", "application/problem+json");
    }
    response
}

/// PIN Manager SBI request handler
async fn pin_sbi_request_handler(request: SbiRequest) -> SbiResponse {
    let method = request.header.method.as_str();
    let uri = &request.header.uri;

    log::debug!(
        "PIN SBI: {method} {uri}",
        uri = nextgcore_sbi::log_redact::redact_callback_tokens(uri)
    );

    let path = uri.split('?').next().unwrap_or(uri);
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    // PIND-01: route prefix `pinapp` denotes the NextGCore-internal,
    // application-layer PIN binding (TS 23.542 PIN-6/7/8 reference points).
    // It is NOT the (non-existent) 3GPP `npin-pinmanagement` SBI service.
    match parts.as_slice() {
        // PIN Management (PIN-6)
        ["pinapp", "v1", "pins"] => match method {
            "POST" => handle_pin_create(&request).await,
            "GET" => handle_pin_list(&request).await,
            _ => send_method_not_allowed(method, "pins"),
        },
        ["pinapp", "v1", "pins", pin_id] => match method {
            "GET" => handle_pin_get(pin_id, &request).await,
            "PATCH" => handle_pin_update(pin_id, &request).await,
            "DELETE" => handle_pin_delete(pin_id, &request).await,
            _ => send_method_not_allowed(method, "pins/{id}"),
        },
        // #3368: another element becomes the PEMC or the PEGC (§8.5.10).
        ["pinapp", "v1", "pins", pin_id, "configuration"] => match method {
            "POST" => role_change::handle(pin_id, &request).await,
            _ => send_method_not_allowed(method, "pins/{id}/configuration"),
        },
        // #3586: an application session goes to another element (§8.7.2.1).
        ["pinapp", "v1", "pins", pin_id, "service-switch"] => match method {
            "POST" => service_switch::handle(pin_id, &request).await,
            _ => send_method_not_allowed(method, "pins/{id}/service-switch"),
        },
        ["pinapp", "v1", "service-switch-subscriptions"] => {
            subscriptions::collection(Event::ServiceSwitch, method, &request)
        }
        ["pinapp", "v1", "service-switch-subscriptions", id] => {
            subscriptions::subscription(Event::ServiceSwitch, method, id, &request)
        }
        // #3137: an application session goes through another PEGC (§8.9.2.1).
        ["pinapp", "v1", "pins", pin_id, "service-continuity"] => match method {
            "POST" => service_continuity::handle(pin_id, &request),
            _ => send_method_not_allowed(method, "pins/{id}/service-continuity"),
        },
        ["pinapp", "v1", "service-continuity-subscriptions"] => {
            subscriptions::collection(Event::ServiceContinuity, method, &request)
        }
        ["pinapp", "v1", "service-continuity-subscriptions", id] => {
            subscriptions::subscription(Event::ServiceContinuity, method, id, &request)
        }
        // #3373: the application servers of the elements (§8.8).
        ["pinapp", "v1", "application-servers"] => application_server::collection(method, &request),
        ["pinapp", "v1", "application-servers", id] => {
            application_server::registration(method, id, &request)
        }
        // PIN Element Management (PIN-6)
        ["pinapp", "v1", "pins", pin_id, "elements"] => match method {
            "POST" => handle_element_register(pin_id, &request).await,
            "GET" => handle_element_discover(pin_id, &request).await,
            _ => send_method_not_allowed(method, "pins/{id}/elements"),
        },
        ["pinapp", "v1", "pins", pin_id, "elements", element_id] => match method {
            "GET" => handle_element_get(element_id, &request).await,
            // #3372: a new address, port or capability (§8.4.2.2.7).
            "PATCH" => element_update::handle(pin_id, element_id, &request).await,
            "DELETE" => handle_element_deregister(element_id, &request).await,
            _ => send_method_not_allowed(method, "pins/{id}/elements/{eid}"),
        },
        // PIND-09: per-element liveness keep-alive (TS 23.542 §8.8).
        ["pinapp", "v1", "pins", pin_id, "elements", element_id, "heartbeat"] => match method {
            "PUT" => handle_element_heartbeat(pin_id, element_id, &request).await,
            _ => send_method_not_allowed(method, "pins/{id}/elements/{eid}/heartbeat"),
        },
        // #3135: a PEMC tells that an element is gone or back (§8.5.12.1).
        ["pinapp", "v1", "pins", pin_id, "elements", element_id, "availability"] => match method {
            "PUT" => handle_element_availability(pin_id, element_id, &request).await,
            _ => send_method_not_allowed(method, "pins/{id}/elements/{eid}/availability"),
        },
        // #3731: the services of an element (§8.5.11).
        ["pinapp", "v1", "pins", pin_id, "elements", element_id, "services"] => match method {
            "POST" => element_services::register(pin_id, element_id, &request),
            _ => send_method_not_allowed(method, "pins/{id}/elements/{eid}/services"),
        },
        ["pinapp", "v1", "pins", pin_id, "elements", element_id, "services", "deregistration"] => {
            match method {
                "POST" => element_services::deregister(pin_id, element_id, &request),
                _ => send_method_not_allowed(
                    method,
                    "pins/{id}/elements/{eid}/services/deregistration",
                ),
            }
        }
        // PIN Element Relay (PIN-7)
        ["pinapp", "v1", "elements", element_id, "relay"] => match method {
            "PUT" => handle_element_relay(element_id, &request).await,
            _ => send_method_not_allowed(method, "elements/{id}/relay"),
        },
        _ => send_not_found(&format!("Resource not found: {path}"), None),
    }
}

/// The query parameter `name`: from `http.params`, where the server puts them decoded, or from
/// the path of a request that did not come through it.
fn uri_param(request: &SbiRequest, name: &str) -> Option<String> {
    if let Some(value) = request.http.get_param(name) {
        return Some(value.clone());
    }
    let (_, query) = request.header.uri.split_once('?')?;
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| nextgcore_sbi::uri_encode::decode_query_value(value))
}

/// The longest list of allowed UEs, and the longest name, of a PIN profile.
const MAX_ALLOWED_UES: usize = 256;
const MAX_NAME_LEN: usize = 256;

/// A member that the PIN server cannot use.
fn bad_member(member: &str, wanted: &str) -> Box<SbiResponse> {
    Box::new(send_bad_request(
        &format!("{member} is not {wanted}"),
        Some("OPTIONAL_IE_INCORRECT"),
    ))
}

/// `notificationUri` of a request: `Some(None)` for null.
fn notification_uri(data: &serde_json::Value) -> Result<Option<Option<String>>, Box<SbiResponse>> {
    match data.get("notificationUri") {
        None => Ok(None),
        Some(serde_json::Value::Null) => Ok(Some(None)),
        Some(v) => v
            .as_str()
            .filter(|uri| notify::uri_is_usable(uri, PRODUCTION.load(Ordering::Relaxed)))
            .map(|uri| Some(Some(uri.to_string())))
            .ok_or_else(|| bad_member("notificationUri", "an address that this server sends to")),
    }
}

/// The members of a PIN profile in a create request or a change (#3136, #3138).
fn pin_profile(data: &serde_json::Value) -> Result<PinProfileChange, Box<SbiResponse>> {
    let name = match data.get("name") {
        None => None,
        Some(v) => Some(
            v.as_str()
                .filter(|name| name.len() <= MAX_NAME_LEN)
                .ok_or_else(|| bad_member("name", "a string of at most 256 bytes"))?
                .to_string(),
        ),
    };
    let allowed_ue_ids = match data.get("allowedUeIds") {
        None => None,
        Some(serde_json::Value::Null) => Some(Vec::new()),
        Some(v) => Some(
            v.as_array()
                .filter(|ids| ids.len() <= MAX_ALLOWED_UES)
                .and_then(|ids| {
                    ids.iter()
                        .map(|id| id.as_str().map(str::trim).filter(|id| !id.is_empty()))
                        .map(|id| id.map(str::to_string))
                        .collect::<Option<Vec<_>>>()
                })
                .ok_or_else(|| {
                    bad_member("allowedUeIds", "an array of at most 256 UE identifiers")
                })?,
        ),
    };
    let validity_duration = match data.get("validityDuration") {
        None => None,
        Some(serde_json::Value::Null) => Some(None),
        Some(v) => Some(Some(v.as_u64().filter(|seconds| *seconds > 0).ok_or_else(
            || bad_member("validityDuration", "a positive number of seconds"),
        )?)),
    };
    Ok(PinProfileChange {
        name,
        notification_uri: notification_uri(data)?,
        allowed_ue_ids,
        validity_duration,
    })
}

/// A PIN as its owner and its PEMCs read it.
fn pin_json(pin: &PersonalIotNetwork) -> serde_json::Value {
    serde_json::json!({
        "pinId": pin.pin_id,
        "name": pin.name,
        "ownerSupi": pin.owner_supi,
        "primaryPemcId": pin.primary_pemc_id,
        "defaultPegcId": pin.default_pegc_id,
        "memberIds": pin.member_ids,
        "active": pin.active,
        "expirationTime": pin.expiration_time,
        "validityEndTime": pin.validity_end,
        "heartbeatTimer": pin.heartbeat_timer,
        "notificationUri": pin.notification_uri,
        "allowedUeIds": pin.allowed_ue_ids,
    })
}

/// An element as itself, the owner of its PIN and the PEMCs read it.
fn element_json(e: &PinElement) -> serde_json::Value {
    serde_json::json!({
                    "elementId": e.element_id,
                    "pinClientId": e.pin_client_id,
                    "elementType": format!("{:?}", e.element_type),
                    "role": format!("{:?}", e.role),
                    "pinId": e.pin_id,
                    "capabilities": e.capabilities,
                    "services": element_services::services_json(e),
                    "status": format!("{:?}", e.status),
                    "available": e.is_available(),
                    "gatewayId": e.gateway_id,
                    "relayPath": e.relay_path,
                    "pineAddress": e.pine_address,
                    "port": e.port,
                    "macAddress": e.mac_address,
                    "vendorName": e.vendor_name,
                    "deviceDescription": e.device_description,
                    "pemcRank": e.pemc_rank.map(|r| format!("{r:?}")),
                    "pegcRank": e.pegc_rank.map(|r| format!("{r:?}")),
                    "heartbeatTimer": e.heartbeat_timer,
                    "lastHeartbeat": e.last_heartbeat,
    })
}

async fn handle_pin_create(request: &SbiRequest) -> SbiResponse {
    let body = match &request.http.content {
        Some(c) => c,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    // PIND-02: mandatory IEs per TS 23.542 Table 8.5.2.3.2-1.
    // UE Identifier (M).
    let ue_id = match data.get("ueId").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => return send_bad_request("Missing UE Identifier (ueId)", Some("MANDATORY_IE_MISSING")),
    };
    // Security credentials (M). Presence + non-empty format check; full
    // authorization validation is tracked under PIND-10.
    match data.get("securityCredentials") {
        Some(v) if !v.is_null() && v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(true) => {}
        _ => {
            return send_bad_request(
                "Missing Security credentials (securityCredentials)",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    }

    // PIND-02: derive the owner from the *authenticated* caller, never the
    // free-form body. An anonymous caller cannot create a PIN.
    let caller = match caller_supi(request) {
        Some(c) => c,
        None => {
            return send_forbidden(
                "Unauthenticated PIN create: no verified caller identity",
                Some("AUTHENTICATION_REQUIRED"),
            )
        }
    };

    // PIND-02: the asserted UE Identifier must match the authenticated caller.
    if ue_id != caller {
        return send_forbidden(
            &format!("ueId '{ue_id}' does not match the authenticated caller"),
            Some("UE_ID_MISMATCH"),
        );
    }

    let profile = match pin_profile(&data) {
        Ok(profile) => profile,
        Err(refusal) => return *refusal,
    };
    let ctx = pin_self();
    let result = if let Ok(context) = ctx.read() {
        // PIND-03: lifecycle defaults assigned inside pin_create.
        // PIND-08: PEGC candidate selection / NO_PEGC_AVAILABLE inside pin_create.
        context.pin_create(&caller, profile)
    } else {
        Err(PinContextError::NotFound)
    };

    match result {
        // PIND-03: 201 carries the mandatory PIN ID, Expiration time and
        // Heartbeat Timer (TS 23.542 Table 8.5.2.3.3-1).
        // PIND-08: 201 also carries the selected PEGC info when available.
        Ok(pin) => {
            // Resolve pegcInfo (identifier + address) from the selected PEGC.
            let pegc_info = pin.default_pegc_id.as_ref().and_then(|id| {
                let elem = ctx.read().ok().and_then(|c| c.element_find(id))?;
                Some(serde_json::json!({
                    "pegcId": elem.element_id,
                    "pegcAddress": elem.pine_address,
                    "port": elem.port,
                }))
            });
            SbiResponse::with_status(201)
                .with_json_body(&serde_json::json!({
                    "pinId": pin.pin_id,
                    "name": pin.name,
                    "ownerSupi": pin.owner_supi,
                    "ueId": ue_id,
                    "active": pin.active,
                    "expirationTime": pin.expiration_time,
                    "validityEndTime": pin.validity_end,
                    "heartbeatTimer": pin.heartbeat_timer,
                    "defaultPegcId": pin.default_pegc_id,
                    "pegcInfo": pegc_info,
                }))
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        // PIND-08: no PEGC candidate qualifies → 409 NO_PEGC_AVAILABLE.
        Err(PinContextError::NoPegcAvailable) => send_error(
            409,
            "Conflict",
            PinContextError::NoPegcAvailable.detail(),
            Some(PinContextError::NoPegcAvailable.cause()),
        ),
        Err(PinContextError::MaxPinsReached) => send_error(
            507,
            "Insufficient Storage",
            PinContextError::MaxPinsReached.detail(),
            Some(PinContextError::MaxPinsReached.cause()),
        ),
        Err(PinContextError::MaxPinsPerOwnerReached) => send_forbidden(
            PinContextError::MaxPinsPerOwnerReached.detail(),
            Some(PinContextError::MaxPinsPerOwnerReached.cause()),
        ),
        Err(_) => send_bad_request("Failed to create PIN", Some("CREATION_FAILED")),
    }
}

/// #3136: change a PIN (TS 23.542 §8.5.10): its name, notification address,
/// allowed UEs and validity, its expiration time, and whether it is active
/// (§8.5.13). Null removes a member of the profile. The answer has the
/// expiration time that the server granted.
async fn handle_pin_update(pin_id: &str, request: &SbiRequest) -> SbiResponse {
    let data: serde_json::Value = match &request.http.content {
        Some(c) => match serde_json::from_str(c) {
            Ok(p) => p,
            Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
        },
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };
    if !data.is_object() {
        return send_bad_request("The body is not an object", Some("INVALID_JSON"));
    }
    let profile = match pin_profile(&data) {
        Ok(profile) => profile,
        Err(refusal) => return *refusal,
    };
    let active = match data.get("active") {
        None => None,
        Some(v) => match v.as_bool() {
            Some(active) => Some(active),
            None => return *bad_member("active", "a boolean"),
        },
    };
    let expiration_time = match data.get("expirationTime") {
        None => None,
        Some(v) => match v.as_u64().filter(|t| *t > now_epoch_secs()) {
            Some(time) => Some(time),
            None => return *bad_member("expirationTime", "a time in the future"),
        },
    };
    let change = PinChange {
        profile,
        active,
        expiration_time,
    };
    let caller = caller_supi(request);
    let result = pin_self()
        .read()
        .map_err(|_| PinContextError::NotFound)
        .and_then(|c| c.pin_update(pin_id, change, caller.as_deref()));
    match result {
        Ok(pin) => SbiResponse::with_status(200)
            .with_json_body(&pin_json(&pin))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e @ PinContextError::PemcRequiresOwner) => {
            send_pin_forbidden(&e, "urn:nextgcore:pin:update-authorization-failed")
        }
        Err(_) => send_not_found(&format!("PIN {pin_id} not found"), Some("PIN_NOT_FOUND")),
    }
}

/// #1953 (R32 on #1967): the caller's own PINs only: those it owns or is a
/// PEMC of (the same rule as PIN GET). The list used to return every PIN and
/// its owner's SUPI to any caller; an anonymous caller now gets an empty list.
async fn handle_pin_list(request: &SbiRequest) -> SbiResponse {
    let caller = caller_supi(request);
    let ctx = pin_self();
    let pins: Vec<serde_json::Value> = if let Ok(context) = ctx.read() {
        context
            .pin_list()
            .iter()
            .filter(|p| {
                context
                    .authorize_pin_reader(&p.pin_id, caller.as_deref())
                    .is_ok()
            })
            .map(|p| {
                serde_json::json!({
                    "pinId": p.pin_id,
                    "name": p.name,
                    "ownerSupi": p.owner_supi,
                    "memberCount": p.member_ids.len(),
                    "primaryPemcId": p.primary_pemc_id,
                    "defaultPegcId": p.default_pegc_id,
                    "active": p.active,
                    "expirationTime": p.expiration_time,
                    "heartbeatTimer": p.heartbeat_timer,
                })
            })
            .collect()
    } else {
        vec![]
    };

    SbiResponse::with_status(200)
        .with_json_body(&serde_json::json!({"pins": pins}))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

async fn handle_pin_get(pin_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1953 (R32 on #1967 M1): only the PIN's owner, a PEMC or a member.
    let refused = pin_self()
        .read()
        .map_err(|_| PinContextError::NotFound)
        .and_then(|c| c.authorize_pin_reader(pin_id, caller_supi(request).as_deref()));
    match refused {
        Ok(()) => {}
        Err(PinContextError::PemcRequiresOwner) => {
            return send_pin_forbidden(
                &PinContextError::PemcRequiresOwner,
                "urn:nextgcore:pin:read-authorization-failed",
            )
        }
        Err(_) => return send_not_found(&format!("PIN {pin_id} not found"), Some("PIN_NOT_FOUND")),
    }
    let ctx = pin_self();
    let pin = if let Ok(context) = ctx.read() {
        context.pin_find(pin_id)
    } else {
        None
    };

    match pin {
        Some(p) => SbiResponse::with_status(200)
            .with_json_body(&pin_json(&p))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(&format!("PIN {pin_id} not found"), Some("PIN_NOT_FOUND")),
    }
}

async fn handle_pin_delete(pin_id: &str, request: &SbiRequest) -> SbiResponse {
    // PIND-04: authorize the destructive delete against the caller identity.
    let caller = caller_supi(request);
    let ctx = pin_self();
    let result = if let Ok(context) = ctx.read() {
        context.pin_delete(pin_id, caller.as_deref())
    } else {
        Err(PinContextError::NotFound)
    };

    match result {
        Ok(_) => SbiResponse::with_status(204),
        Err(PinContextError::NotFound) => {
            send_not_found(&format!("PIN {pin_id} not found"), Some("PIN_NOT_FOUND"))
        }
        Err(PinContextError::PemcRequiresOwner) => send_pin_forbidden(
            &PinContextError::PemcRequiresOwner,
            "urn:nextgcore:pin:delete-authorization-failed",
        ),
        Err(_) => {
            // Other variants are logically impossible on delete.
            send_forbidden("Unexpected role violation", Some("ROLE_VIOLATION"))
        }
    }
}

async fn handle_element_register(pin_id: &str, request: &SbiRequest) -> SbiResponse {
    let body = match &request.http.content {
        Some(c) => c,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    let elem_type_str = data
        .get("elementType")
        .and_then(|v| v.as_str())
        .unwrap_or("ELEMENT");
    let elem_type = match elem_type_str {
        "GATEWAY" => PinElementType::Gateway,
        "MANAGEMENT" => PinElementType::ManagementEntity,
        _ => PinElementType::Element,
    };

    // PIND-05: mandatory PINE registration IEs per TS 23.542 Table 8.4.2.3.2-1.
    // UE Identifier (M).
    let ue_identifier = match data.get("ueIdentifier").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => {
            return send_bad_request(
                "Missing UE Identifier (ueIdentifier)",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    };
    // Security credentials (M). Presence + non-empty format check.
    match data.get("securityCredentials") {
        Some(v) if !v.is_null() && v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(true) => {}
        _ => {
            return send_bad_request(
                "Missing Security credentials (securityCredentials)",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    }
    // PINE Address (M).
    let pine_address = match data.get("pineAddress").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => {
            return send_bad_request(
                "Missing PINE Address (pineAddress)",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    };
    // Port number (M).
    let port = match data.get("port").and_then(|v| v.as_u64()) {
        Some(p) if (1..=u16::MAX as u64).contains(&p) => p as u16,
        _ => {
            return send_bad_request(
                "Missing or invalid Port number (port)",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    };

    let capabilities: Vec<String> = data
        .get("capabilities")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    // #1953 (R32 on #1950, TS 23.542 §8.4): the element's host is the identity
    // that registered it, as the PIN server authenticated it, because that is
    // what heartbeat and relay later match "the element itself" against (both
    // read the same `caller_supi` source). A self-asserted body `hostSupi` was
    // the match key, so any client could register an element "hosted" by
    // another subscriber. With a verified caller, a `hostSupi` naming anyone
    // else is refused. A PEMC registering a non-3GPP PINE on its behalf hosts
    // it, so it heartbeats for it. With no verified caller, which only the `dev`
    // lab profile admits (#3138; TS 23.542 §6.3.5), the body value is kept.
    let caller = caller_supi(request);
    if caller.is_none() && PRODUCTION.load(Ordering::Relaxed) {
        return send_forbidden(
            "Unauthenticated element registration: no verified caller identity",
            Some("AUTHENTICATION_REQUIRED"),
        );
    }
    let notification_uri = match notification_uri(&data) {
        Ok(uri) => uri.flatten(),
        Err(refusal) => return *refusal,
    };
    let body_host = data
        .get("hostSupi")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string());
    let host_supi = match (&caller, body_host) {
        (Some(c), Some(h)) if h != *c => {
            return send_pin_forbidden(
                &PinContextError::PemcRequiresOwner,
                "urn:nextgcore:pin:element-authorization-failed",
            )
        }
        (Some(c), _) => Some(c.clone()),
        (None, h) => Some(h.unwrap_or_else(|| ue_identifier.clone())),
    };
    let string_field = |key: &str| {
        data.get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    };

    let registration = PinElementRegistration::new(elem_type, pine_address, port)
        .with_capabilities(capabilities)
        .with_host_supi(host_supi);
    let registration = PinElementRegistration {
        mac_address: string_field("macAddress"),
        vendor_name: string_field("vendorName"),
        device_description: string_field("deviceDescription"),
        notification_uri,
        ..registration
    };

    let ctx = pin_self();
    let result = if let Ok(context) = ctx.read() {
        context.element_register(pin_id, registration, caller.as_deref())
    } else {
        Err(PinContextError::NotFound)
    };

    match result {
        // PIND-06: 201 carries the newly assigned PIN client ID (M) and echoes
        // Role of PEMC / Role of PEGC only when the role was granted.
        Ok(elem) => SbiResponse::with_status(201)
            .with_json_body(&serde_json::json!({
                "elementId": elem.element_id,
                "pinClientId": elem.pin_client_id,
                "elementType": elem_type_str,
                "pinId": elem.pin_id,
                "status": "REGISTERED",
                "capabilities": elem.capabilities,
                "pineAddress": elem.pine_address,
                "port": elem.port,
                "roleOfPemc": elem.role == PinElementRole::Pemc,
                "roleOfPegc": elem.role == PinElementRole::Pegc,
            }))
            .unwrap_or_else(|_| SbiResponse::with_status(201)),
        Err(PinContextError::NotFound) => {
            send_not_found(&format!("PIN {pin_id} not found"), Some("PIN_NOT_FOUND"))
        }
        Err(
            e @ (PinContextError::PemcRequiresOwner
            | PinContextError::ElementNotAllowed
            | PinContextError::MaxElementsReached),
        ) => send_pin_forbidden(&e, "urn:nextgcore:pin:element-authorization-failed"),
        Err(e @ PinContextError::PinNotActive) => {
            send_error(409, "Conflict", e.detail(), Some(e.cause()))
        }
        Err(_) => {
            // Other variants are logically impossible on register; satisfy match.
            send_forbidden("Unexpected role violation", Some("ROLE_VIOLATION"))
        }
    }
}

async fn handle_element_discover(pin_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1953 (R32 on #1967 M1): only the PIN's owner, a PEMC or a member.
    let refused = pin_self()
        .read()
        .map_err(|_| PinContextError::NotFound)
        .and_then(|c| c.authorize_pin_reader(pin_id, caller_supi(request).as_deref()));
    match refused {
        Ok(()) => {}
        Err(PinContextError::PemcRequiresOwner) => {
            return send_pin_forbidden(
                &PinContextError::PemcRequiresOwner,
                "urn:nextgcore:pin:read-authorization-failed",
            )
        }
        Err(_) => return send_not_found(&format!("PIN {pin_id} not found"), Some("PIN_NOT_FOUND")),
    }
    let capability = uri_param(request, "capability");

    let ctx = pin_self();
    let elements: Vec<serde_json::Value> = if let Ok(context) = ctx.read() {
        context
            .element_discover(pin_id, capability.as_deref())
            .iter()
            .map(|e| {
                serde_json::json!({
                    "elementId": e.element_id,
                    "pinClientId": e.pin_client_id,
                    "elementType": format!("{:?}", e.element_type),
                    "role": format!("{:?}", e.role),
                    "capabilities": e.capabilities,
                    "services": element_services::services_json(e),
                    "status": format!("{:?}", e.status),
                    "available": e.is_available(),
                    "gatewayId": e.gateway_id,
                    "pineAddress": e.pine_address,
                    "port": e.port,
                    "pemcRank": e.pemc_rank.map(|r| format!("{r:?}")),
                    "pegcRank": e.pegc_rank.map(|r| format!("{r:?}")),
                })
            })
            .collect()
    } else {
        vec![]
    };

    SbiResponse::with_status(200)
        .with_json_body(&serde_json::json!({"elements": elements}))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// #1953 (R32 on #1950): an element (its address, port, MAC, relay path) is
/// read only by the element itself, the PIN owner or a PEMC of its PIN, as
/// heartbeat and relay are authorised; anyone else gets 403.
async fn handle_element_get(element_id: &str, request: &SbiRequest) -> SbiResponse {
    let caller = caller_supi(request);
    let ctx = pin_self();
    let elem = match ctx.read() {
        Ok(context) => match context.element_find_for(element_id, caller.as_deref()) {
            Ok(e) => Some(e),
            Err(PinContextError::PemcRequiresOwner) => {
                return send_pin_forbidden(
                    &PinContextError::PemcRequiresOwner,
                    "urn:nextgcore:pin:element-authorization-failed",
                )
            }
            Err(_) => None,
        },
        Err(_) => None,
    };

    match elem {
        Some(e) => SbiResponse::with_status(200)
            .with_json_body(&element_json(&e))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("Element {element_id} not found"),
            Some("ELEMENT_NOT_FOUND"),
        ),
    }
}

/// #3135: a PEMC, which gets the heartbeats of the elements and gateways of its
/// PIN, tells that one is gone or back (`{"available": false}`). A default PEGC
/// that is gone is replaced by another one.
async fn handle_element_availability(
    pin_id: &str,
    element_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    let available = request
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
        .and_then(|v| v.get("available")?.as_bool());
    let Some(available) = available else {
        return send_bad_request("Missing available", Some("MANDATORY_IE_MISSING"));
    };
    let caller = caller_supi(request);
    let result = pin_self()
        .read()
        .map_err(|_| PinContextError::NotFound)
        .and_then(|c| c.element_set_available(pin_id, element_id, available, caller.as_deref()));
    match result {
        Ok(()) => SbiResponse::with_status(204),
        Err(e @ PinContextError::PemcRequiresOwner) => {
            send_pin_forbidden(&e, "urn:nextgcore:pin:element-authorization-failed")
        }
        Err(_) => send_not_found(
            &format!("Element {element_id} not found"),
            Some("ELEMENT_NOT_FOUND"),
        ),
    }
}

/// PIND-09: handle a per-element keep-alive (PUT
/// `.../elements/{id}/heartbeat`): the element is available.
/// PIND-09 keep-alive. #1873: honours `{pinId}` and the caller (the element
/// itself, or the PIN owner / a PEMC), so a stale or foreign PINE cannot keep
/// another owner's element alive.
async fn handle_element_heartbeat(
    pin_id: &str,
    element_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    let caller = caller_supi(request);
    let ctx = pin_self();
    let result = if let Ok(context) = ctx.read() {
        context.element_heartbeat(pin_id, element_id, caller.as_deref())
    } else {
        Err(PinContextError::NotFound)
    };

    match result {
        Ok(()) => SbiResponse::with_status(200)
            .with_json_body(&serde_json::json!({
                "elementId": element_id,
                "result": "HEARTBEAT_ACK",
            }))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(PinContextError::PemcRequiresOwner) => send_pin_forbidden(
            &PinContextError::PemcRequiresOwner,
            "urn:nextgcore:pin:heartbeat-authorization-failed",
        ),
        Err(_) => send_not_found(
            &format!("Element {element_id} not found"),
            Some("ELEMENT_NOT_FOUND"),
        ),
    }
}

async fn handle_element_deregister(element_id: &str, request: &SbiRequest) -> SbiResponse {
    // PIND-04: authorize the destructive deregister against the caller.
    let caller = caller_supi(request);
    let ctx = pin_self();
    let result = if let Ok(context) = ctx.read() {
        context.element_deregister(element_id, caller.as_deref())
    } else {
        Err(PinContextError::NotFound)
    };

    match result {
        Ok(_) => SbiResponse::with_status(204),
        Err(PinContextError::NotFound) => send_not_found(
            &format!("Element {element_id} not found"),
            Some("ELEMENT_NOT_FOUND"),
        ),
        Err(PinContextError::PemcRequiresOwner) => send_pin_forbidden(
            &PinContextError::PemcRequiresOwner,
            "urn:nextgcore:pin:deregister-authorization-failed",
        ),
        Err(_) => {
            // Other variants are logically impossible on deregister.
            send_forbidden("Unexpected role violation", Some("ROLE_VIOLATION"))
        }
    }
}

async fn handle_element_relay(element_id: &str, request: &SbiRequest) -> SbiResponse {
    let body = match &request.http.content {
        Some(c) => c,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    let relay_path: Vec<String> = data
        .get("relayPath")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let ctx = pin_self();
    let result = if let Ok(context) = ctx.read() {
        // #1873: authorized against the caller before anything changes.
        context.element_set_relay(element_id, relay_path, caller_supi(request).as_deref())
    } else {
        Err(PinContextError::NotFound)
    };

    match result {
        Ok(()) => SbiResponse::with_status(200)
            .with_json_body(&serde_json::json!({"elementId": element_id, "result": "RELAY_SET"}))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(PinContextError::NotFound) => send_not_found(
            &format!("Element {element_id} not found"),
            Some("ELEMENT_NOT_FOUND"),
        ),
        Err(PinContextError::RelayOnlyForPegc) => send_pin_forbidden(
            &PinContextError::RelayOnlyForPegc,
            "urn:nextgcore:pin:relay-authorization-failed",
        ),
        Err(e @ PinContextError::PinNotActive) => {
            send_error(409, "Conflict", e.detail(), Some(e.cause()))
        }
        // #1873: the caller is neither the PEGC nor the PIN's owner/PEMC.
        Err(PinContextError::PemcRequiresOwner) => send_pin_forbidden(
            &PinContextError::PemcRequiresOwner,
            "urn:nextgcore:pin:relay-authorization-failed",
        ),
        Err(_) => {
            // Other variants are logically impossible on relay.
            send_forbidden("Unexpected role violation", Some("ROLE_VIOLATION"))
        }
    }
}

// PIND-01: the former `register_with_nrf` / `parse_host_port` helpers were
// removed. They advertised an invented `nfType: "PIN"` and a non-existent
// `npin-pinmanagement` 3GPP service to the NRF. pind is an application-layer
// PIN server (TS 23.542 §6.4.7-6.4.9 PIN-6/7/8), not a discoverable 5GC SBI
// NF, so it no longer registers with the NRF. The `--nrf-uri` flag is now
// used only to locate the NRF JWKS endpoint when OAuth2 is enforced (PIND-10).

#[cfg(test)]
mod supi_header_tests_1849 {
    use super::refuse_trusted_supi_header_under_production;
    use nextgcore_sbi::security::SbiProfile;

    /// REVERT-VERIFIED: with the production arm removed, the header source is
    /// admitted under production and the first assertion fails.
    #[test]
    fn production_refuses_the_trusted_supi_header_1849() {
        let err = refuse_trusted_supi_header_under_production(SbiProfile::Production, true)
            .expect_err("a forgeable caller identity is refused under production");
        assert!(err.contains("--trust-caller-supi-header"), "{err}");
        refuse_trusted_supi_header_under_production(SbiProfile::Production, false)
            .expect("production without the flag starts");
        refuse_trusted_supi_header_under_production(SbiProfile::Dev, true)
            .expect("dev keeps the lab flag");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextgcore_sbi::message::SbiRequest;
    use std::sync::Mutex;

    /// #3373
    mod application_server;
    /// #3731
    mod element_services;
    /// #3372
    mod element_update;
    /// #3368
    mod role_change;
    /// #3137
    mod service_continuity;
    /// #3586
    mod service_switch;

    /// A precomputed, UNSIGNED JWT (`header.payload.sig`) whose payload decodes
    /// to `AccessTokenClaims { sub: "imsi-token-owner-001", .. }`: a header no
    /// server verified, which #1953 makes sure is never read as an identity.
    const TOKEN_OWNER_001: &str = concat!(
        "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogIkpXVCJ9.",
        "eyJpc3MiOiAibnJmIiwgInN1YiI6ICJpbXNpLXRva2VuLW93bmVyLTAwMSIsICJhdWQiOi",
        "AicGluIiwgInNjb3BlIjogIngiLCAiZXhwIjogOTk5OTk5OTk5OX0.",
        "dW52ZXJpZmllZC1zaWduYXR1cmUtYnl0ZXM"
    );

    /// Serializes the tests that mutate the process-wide trust atomics
    /// (`OAUTH2_ENABLED` / `TRUST_CALLER_SUPI_HEADER`) and/or the global PIN
    /// context, so they cannot race. The guard is held across the *synchronous*
    /// `block_on` only (never across an `.await`), so `clippy::await_holding_lock`
    /// does not apply.
    static GLOBAL_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock_globals() -> std::sync::MutexGuard<'static, ()> {
        GLOBAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Drive an async handler to completion on a fresh current-thread runtime.
    /// The handlers do no real I/O, so no timer/IO drivers are needed.
    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("build current-thread runtime")
            .block_on(fut)
    }

    fn json_body(v: serde_json::Value) -> SbiRequest {
        SbiRequest::post("/pinapp/v1/pins")
            .with_json_body(&v)
            .expect("serialize test body")
    }

    /// #1308: with no flag the SBI listener binds loopback, not every interface.
    #[test]
    fn sbi_listener_defaults_to_loopback_1308() {
        let args = Args::parse_from(["nextgcore-pind"]);
        assert_eq!(args.sbi_addr, None);
    }

    #[test]
    fn test_args_default() {
        let args = Args::parse_from(["nextgcore-pind"]);
        assert_eq!(args.config, "/etc/nextgcore/pin.yaml");
        assert_eq!(args.sbi_port, None);
        assert_eq!(args.max_pins, 1024);
        // PIND-10: trust is off by default.
        assert!(!args.require_oauth2);
        assert!(!args.trust_caller_supi_header);
    }

    // ── PIND-10: caller identity extraction (pure, explicit trust flags) ─────

    /// owner-from-token: a verified token's `sub` is the highest-priority
    /// source and wins over a (forgeable) header when both are trusted.
    #[test]
    fn extract_caller_supi_prefers_verified_token_sub() {
        let mut request =
            SbiRequest::post("/pinapp/v1/pins").with_header("x-caller-supi", "imsi-forged-header");
        request.oauth2_subject = Some("imsi-token-owner-001".into());
        assert_eq!(
            extract_caller_supi(&request, true, true).as_deref(),
            Some("imsi-token-owner-001"),
            "verified token sub must take precedence over the header"
        );
    }

    /// #1953 (R32 on #1950): the identity is the `sub` the SBI server recorded
    /// for a token it verified; an `Authorization` header nobody verified (here
    /// an unsigned JWT naming another subscriber) is never decoded.
    /// REVERT-VERIFIED: with the old header re-decode restored, the
    /// unverified-header case returns `imsi-token-owner-001`.
    #[test]
    fn caller_supi_from_token_reads_the_verified_subject_only_1953() {
        let mut request = SbiRequest::post("/pinapp/v1/pins");
        request.oauth2_subject = Some("imsi-token-owner-001".into());
        assert_eq!(
            caller_supi_from_token(&request).as_deref(),
            Some("imsi-token-owner-001")
        );
        let unverified = SbiRequest::post("/pinapp/v1/pins")
            .with_header("authorization", format!("Bearer {TOKEN_OWNER_001}"));
        assert_eq!(caller_supi_from_token(&unverified), None);
        assert_eq!(extract_caller_supi(&unverified, true, false), None);
    }

    /// With OAuth2 off (`trust_token=false`) the token must NOT be trusted.
    #[test]
    fn extract_caller_supi_ignores_token_when_untrusted() {
        let request = SbiRequest::post("/pinapp/v1/pins")
            .with_header("authorization", format!("Bearer {TOKEN_OWNER_001}"));
        assert_eq!(extract_caller_supi(&request, false, false), None);
    }

    #[test]
    fn extract_caller_supi_x_header_when_trusted() {
        let request = SbiRequest::post("/pinapp/v1/pins")
            .with_header("x-caller-supi", "imsi-001010000000007");
        assert_eq!(
            extract_caller_supi(&request, false, true).as_deref(),
            Some("imsi-001010000000007")
        );
    }

    #[test]
    /// #2103 (R30 on #2095): `3gpp-Sbi-Consumer-Info` is consumer information
    /// (TS 29.500 §5.2.3.3.7), never a caller identity, even with the dev-only
    /// header trust on.
    ///
    /// REVERT-VERIFIED: with the Consumer-Info fallback restored, this fails: the
    /// header's value is taken as the caller's SUPI.
    fn consumer_info_is_not_a_caller_identity_2103() {
        let request = SbiRequest::post("/pinapp/v1/pins")
            .with_header("3gpp-Sbi-Consumer-Info", "imsi-001010000000008");
        assert_eq!(extract_caller_supi(&request, false, true), None);
        assert_eq!(extract_caller_supi(&request, false, false), None);
    }

    /// #2122 (R41 on #2118): a trusted `x-caller-supi` is the caller. A
    /// `3gpp-Sbi-Consumer-Info` beside it plays no part; there is no precedence
    /// between them, because Consumer-Info is never an identity (#2103).
    #[test]
    fn a_trusted_x_caller_supi_is_the_caller_whatever_consumer_info_says_2122() {
        let request = SbiRequest::post("/pinapp/v1/pins")
            .with_header("x-caller-supi", "imsi-primary")
            .with_header("3gpp-Sbi-Consumer-Info", "imsi-secondary");
        assert_eq!(
            extract_caller_supi(&request, false, true).as_deref(),
            Some("imsi-primary")
        );
    }

    /// The bespoke header is forgeable and MUST be ignored unless explicitly
    /// trusted via `--trust-caller-supi-header`.
    #[test]
    fn extract_caller_supi_header_ignored_when_not_trusted() {
        let request =
            SbiRequest::post("/pinapp/v1/pins").with_header("x-caller-supi", "imsi-forged");
        assert_eq!(extract_caller_supi(&request, false, false), None);
    }

    #[test]
    fn extract_caller_supi_absent_is_none() {
        let request = SbiRequest::post("/pinapp/v1/pins");
        assert_eq!(extract_caller_supi(&request, true, true), None);
    }

    // ── send_pin_forbidden problem+json shape ───────────────────────────────
    #[test]
    fn test_send_pin_forbidden_problem_shape() {
        let response = send_pin_forbidden(
            &PinContextError::PemcRequiresOwner,
            "urn:nextgcore:pin:element-authorization-failed",
        );
        assert_eq!(response.status, 403);
        let ct = response.http.get_header("content-type").map(String::as_str);
        assert_eq!(ct, Some("application/problem+json"));

        let body: serde_json::Value =
            serde_json::from_str(response.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["status"], 403);
        assert_eq!(body["cause"], "PEMC_REQUIRES_OWNER");
        assert_eq!(
            body["type"],
            "urn:nextgcore:pin:element-authorization-failed"
        );
    }

    #[test]
    fn test_send_pin_forbidden_relay_shape() {
        let response = send_pin_forbidden(
            &PinContextError::RelayOnlyForPegc,
            "urn:nextgcore:pin:relay-authorization-failed",
        );
        assert_eq!(response.status, 403);
        let body: serde_json::Value =
            serde_json::from_str(response.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "RELAY_ONLY_FOR_PEGC");
        assert_eq!(body["type"], "urn:nextgcore:pin:relay-authorization-failed");
    }

    // ── PIND-02: mandatory-IE validation on create (returns before any
    //    global-state read, so these need no lock) ─────────────────────────
    #[test]
    fn handle_pin_create_empty_body_returns_400() {
        let resp = block_on(handle_pin_create(&json_body(serde_json::json!({}))));
        assert_eq!(resp.status, 400, "missing UE Identifier must be 400");
    }

    #[test]
    fn handle_pin_create_missing_credentials_returns_400() {
        let resp = block_on(handle_pin_create(&json_body(
            serde_json::json!({ "ueId": "imsi-x" }),
        )));
        assert_eq!(resp.status, 400, "missing Security credentials must be 400");
    }

    #[test]
    fn handle_pin_create_no_body_returns_400() {
        let resp = block_on(handle_pin_create(&SbiRequest::post("/pinapp/v1/pins")));
        assert_eq!(resp.status, 400);
    }

    // ── PIND-02: anonymous / mismatched caller (touch the trust atomics) ────
    #[test]
    fn handle_pin_create_anonymous_returns_403() {
        let _g = lock_globals();
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);

        let request = json_body(serde_json::json!({
            "ueId": "imsi-x",
            "securityCredentials": "tok",
        }));
        let resp = block_on(handle_pin_create(&request));
        assert_eq!(resp.status, 403, "no verified caller must be 403");
    }

    #[test]
    fn handle_pin_create_ueid_mismatch_returns_403() {
        let _g = lock_globals();
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);

        let request = SbiRequest::post("/pinapp/v1/pins")
            .with_header("x-caller-supi", "imsi-caller-aaa")
            .with_json_body(&serde_json::json!({
                "ueId": "imsi-different-bbb",
                "securityCredentials": "tok",
            }))
            .expect("serialize test body");
        let resp = block_on(handle_pin_create(&request));
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);
        assert_eq!(resp.status, 403, "ueId not matching caller must be 403");
    }

    // ── PIND-03: a successful create returns 201 with Expiration time +
    //    Heartbeat Timer (TS 23.542 Table 8.5.2.3.3-1) ─────────────────────
    #[test]
    fn handle_pin_create_success_returns_201_with_expiry_and_heartbeat() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);

        let caller = "imsi-create-owner-777";
        let request = SbiRequest::post("/pinapp/v1/pins")
            .with_header("x-caller-supi", caller)
            .with_json_body(&serde_json::json!({
                "ueId": caller,
                "securityCredentials": "tok",
                "name": "Home",
            }))
            .expect("serialize test body");
        let resp = block_on(handle_pin_create(&request));
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);

        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(body["pinId"].as_str().is_some(), "201 must carry pinId");
        assert_eq!(
            body["ownerSupi"], caller,
            "owner is the authenticated caller"
        );
        assert!(
            body["expirationTime"].as_u64().unwrap() > 0,
            "201 must carry a mandatory Expiration time"
        );
        assert_eq!(
            body["heartbeatTimer"], 30,
            "201 must carry the mandatory Heartbeat Timer"
        );
    }

    // ── PIND-04: delete / deregister authorization at the HTTP layer ────────
    #[test]
    fn handle_pin_delete_not_found_returns_404() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);

        let request = SbiRequest::post("/pinapp/v1/pins/pin-absent-zzz");
        let resp = block_on(handle_pin_delete("pin-absent-zzz", &request));
        assert_eq!(resp.status, 404);
    }

    #[test]
    fn handle_pin_delete_non_owner_returns_403() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);

        // Seed a PIN owned by someone else directly in the global context.
        let pin_id = {
            let ctx = pin_self();
            let guard = ctx.read().expect("ctx read");
            guard
                .pin_create("imsi-real-owner-del", PinProfileChange::default())
                .expect("seed pin")
                .pin_id
        };

        let request = SbiRequest::post(format!("/pinapp/v1/pins/{pin_id}"))
            .with_header("x-caller-supi", "imsi-attacker-del");
        let resp = block_on(handle_pin_delete(&pin_id, &request));
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);
        assert_eq!(resp.status, 403, "non-owner delete must be 403");
    }

    #[test]
    fn handle_element_deregister_not_found_returns_404() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);

        let request = SbiRequest::post("/pinapp/v1/pins/pin-x/elements/pe-absent-zzz");
        let resp = block_on(handle_element_deregister("pe-absent-zzz", &request));
        assert_eq!(resp.status, 404);
    }

    #[test]
    fn handle_element_deregister_non_owner_returns_403() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);

        let elem_id = {
            let ctx = pin_self();
            let guard = ctx.read().expect("ctx read");
            let pin = guard
                .pin_create("imsi-owner-dereg", PinProfileChange::default())
                .expect("seed pin");
            guard
                .element_register(
                    &pin.pin_id,
                    PinElementRegistration::new(PinElementType::Element, "10.0.0.5", 8000),
                    Some("imsi-owner-dereg"),
                )
                .expect("seed element")
                .element_id
        };

        let request = SbiRequest::post(format!("/pinapp/v1/pins/x/elements/{elem_id}"))
            .with_header("x-caller-supi", "imsi-attacker-dereg");
        let resp = block_on(handle_element_deregister(&elem_id, &request));
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);
        assert_eq!(resp.status, 403, "non-owner deregister must be 403");
    }

    // ── PIND-05: PINE registration mandatory IEs (Address + Port) ───────────
    fn register_request(pin_id: &str, caller: &str, body: serde_json::Value) -> SbiRequest {
        SbiRequest::post(format!("/pinapp/v1/pins/{pin_id}/elements"))
            .with_header("x-caller-supi", caller)
            .with_json_body(&body)
            .expect("serialize test body")
    }

    /// A PIN of `owner` that also takes the elements of `imsi-member`s of the tests.
    fn seed_pin(owner: &str) -> String {
        let ctx = pin_self();
        let guard = ctx.read().expect("ctx read");
        let allowed = PinProfileChange {
            allowed_ue_ids: Some(
                [
                    "imsi-member-r1953",
                    "imsi-pine-1953",
                    "imsi-pine-g1953",
                    "imsi-reg-attacker",
                ]
                .map(String::from)
                .into(),
            ),
            ..Default::default()
        };
        guard.pin_create(owner, allowed).expect("seed pin").pin_id
    }

    /// #1953 (R32 on #1967 M1): a PIN (with its owner's SUPI) and its element
    /// list (with addresses and ports) are read only by the owner or a PEMC; a
    /// stranger, an anonymous caller or a self-registered element gets 403.
    /// REVERT-VERIFIED: with the `authorize_pin_reader` guard removed from
    /// either handler, the stranger's request on it answers 200.
    #[test]
    fn a_pin_and_its_elements_are_read_by_its_own_clients_only_1953() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);
        let pin_id = seed_pin("imsi-owner-r1953");
        let reg = register_request(
            &pin_id,
            "imsi-member-r1953",
            full_registration(serde_json::json!({})),
        );
        assert_eq!(block_on(handle_element_register(&pin_id, &reg)).status, 201);
        let read = |path: String, who: Option<&str>| {
            let mut r = SbiRequest::get(path);
            if let Some(w) = who {
                r = r.with_header("x-caller-supi", w);
            }
            block_on(pin_sbi_request_handler(r)).status
        };
        let pin_path = format!("/pinapp/v1/pins/{pin_id}");
        let list_path = format!("/pinapp/v1/pins/{pin_id}/elements");
        for path in [&pin_path, &list_path] {
            assert_eq!(
                read(path.clone(), Some("imsi-stranger-r1953")),
                403,
                "{path}"
            );
            assert_eq!(read(path.clone(), None), 403, "{path}");
            assert_eq!(read(path.clone(), Some("imsi-owner-r1953")), 200, "{path}");
            // R32 on #1967: a self-registered (Regular) element's host is not a
            // reader. REVERT-VERIFIED: with hosting counted as membership
            // again, this answers 200.
            assert_eq!(read(path.clone(), Some("imsi-member-r1953")), 403, "{path}");
        }
        assert_eq!(
            read(
                "/pinapp/v1/pins/pin-absent".into(),
                Some("imsi-owner-r1953")
            ),
            404
        );
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);
    }

    /// #1953 (R32 on #1967): `GET /pins` lists only the caller's own PINs (owned
    /// or PEMC), never every PIN and its owner's SUPI.
    /// REVERT-VERIFIED: with the filter removed, the stranger's list holds both
    /// PINs.
    #[test]
    fn the_pin_list_holds_only_the_callers_own_pins_1953() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);
        let mine = seed_pin("imsi-lister-l1953");
        let theirs = seed_pin("imsi-other-l1953");
        let list = |who: Option<&str>| -> Vec<String> {
            let mut r = SbiRequest::get("/pinapp/v1/pins");
            if let Some(w) = who {
                r = r.with_header("x-caller-supi", w);
            }
            let resp = block_on(pin_sbi_request_handler(r));
            assert_eq!(resp.status, 200);
            let body: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            body["pins"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p["pinId"].as_str().unwrap().to_string())
                .collect()
        };
        let own = list(Some("imsi-lister-l1953"));
        assert!(own.contains(&mine) && !own.contains(&theirs), "{own:?}");
        let stranger = list(Some("imsi-stranger-l1953"));
        assert!(
            !stranger.contains(&mine) && !stranger.contains(&theirs),
            "{stranger:?}"
        );
        assert!(list(None).is_empty());
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);
    }

    /// #1953 (R32 on #1967): the verified token subject is the caller whether
    /// or not `--require-oauth2` is set (only the SBI server sets it).
    /// REVERT-VERIFIED: with the subject gated on `trust_token` again, the
    /// untrusted-flag case is `None`.
    #[test]
    fn the_verified_subject_is_the_caller_without_the_flag_1953() {
        let mut request = SbiRequest::post("/pinapp/v1/pins");
        request.oauth2_subject = Some("imsi-verified-1953".into());
        assert_eq!(
            extract_caller_supi(&request, false, false).as_deref(),
            Some("imsi-verified-1953")
        );
    }

    fn full_registration(extra: serde_json::Value) -> serde_json::Value {
        let mut body = serde_json::json!({
            "ueIdentifier": "imsi-ue-1953",
            "securityCredentials": "cred",
            "pineAddress": "10.0.0.19",
            "port": 1953,
        });
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        body
    }

    /// #1953 (R32 on #1950) items 1 and 2: an element's host is the identity
    /// that registered it, never a self-asserted body `hostSupi`, so a client
    /// cannot register an element "hosted" by another subscriber, and the
    /// element heartbeats as the same identity it registered with (the one
    /// `caller_supi` source, the verified token `sub` under production).
    /// REVERT-VERIFIED: with the refusal of a foreign `hostSupi` removed, the
    /// forged registration answers 201.
    #[test]
    fn an_elements_host_is_its_authenticated_registrant_1953() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);
        let pin_id = seed_pin("imsi-owner-1953");
        // Claiming another subscriber as host is refused.
        let forged = register_request(
            &pin_id,
            "imsi-attacker-1953",
            full_registration(serde_json::json!({"hostSupi": "imsi-victim-1953"})),
        );
        let resp = block_on(handle_element_register(&pin_id, &forged));
        assert_eq!(resp.status, 403, "{:?}", resp.http.content);
        // Without one, the host is the registrant.
        let own = register_request(
            &pin_id,
            "imsi-pine-1953",
            full_registration(serde_json::json!({})),
        );
        let resp = block_on(handle_element_register(&pin_id, &own));
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let elem = body["elementId"].as_str().unwrap().to_string();
        let host = pin_self()
            .read()
            .unwrap()
            .element_find(&elem)
            .unwrap()
            .host_supi;
        assert_eq!(host.as_deref(), Some("imsi-pine-1953"));
        // So it heartbeats as itself.
        let hb = SbiRequest::put(format!(
            "/pinapp/v1/pins/{pin_id}/elements/{elem}/heartbeat"
        ))
        .with_header("x-caller-supi", "imsi-pine-1953");
        assert_eq!(block_on(pin_sbi_request_handler(hb)).status, 200);
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);
    }

    /// #1953 (R32 on #1950) item 5: GET on an element is answered only to the
    /// element itself, the PIN owner or a PEMC.
    /// REVERT-VERIFIED: with `handle_element_get` reading `element_find`
    /// unchecked again, the stranger and anonymous GETs answer 200.
    #[test]
    fn an_element_is_read_by_its_owner_or_itself_only_1953() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);
        let pin_id = seed_pin("imsi-owner-g1953");
        let reg = register_request(
            &pin_id,
            "imsi-pine-g1953",
            full_registration(serde_json::json!({})),
        );
        let resp = block_on(handle_element_register(&pin_id, &reg));
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let elem = body["elementId"].as_str().unwrap().to_string();
        let get = |who: Option<&str>| {
            let mut r = SbiRequest::get(format!("/pinapp/v1/pins/{pin_id}/elements/{elem}"));
            if let Some(w) = who {
                r = r.with_header("x-caller-supi", w);
            }
            block_on(pin_sbi_request_handler(r)).status
        };
        assert_eq!(get(Some("imsi-stranger-g1953")), 403);
        assert_eq!(get(None), 403);
        assert_eq!(get(Some("imsi-owner-g1953")), 200);
        assert_eq!(get(Some("imsi-pine-g1953")), 200);
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);
    }

    #[test]
    fn handle_element_register_missing_pine_address_returns_400() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);
        let pin_id = seed_pin("imsi-reg-owner-1");

        // ueIdentifier + securityCredentials + port present, pineAddress absent.
        let req = register_request(
            &pin_id,
            "imsi-reg-owner-1",
            serde_json::json!({
                "ueIdentifier": "imsi-reg-owner-1",
                "securityCredentials": "tok",
                "port": 8080,
            }),
        );
        let resp = block_on(handle_element_register(&pin_id, &req));
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);
        assert_eq!(resp.status, 400, "missing PINE Address must be 400");
    }

    #[test]
    fn handle_element_register_missing_port_returns_400() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);
        let pin_id = seed_pin("imsi-reg-owner-2");

        let req = register_request(
            &pin_id,
            "imsi-reg-owner-2",
            serde_json::json!({
                "ueIdentifier": "imsi-reg-owner-2",
                "securityCredentials": "tok",
                "pineAddress": "192.0.2.10",
            }),
        );
        let resp = block_on(handle_element_register(&pin_id, &req));
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);
        assert_eq!(resp.status, 400, "missing Port must be 400");
    }

    #[test]
    fn handle_element_register_missing_ue_identifier_returns_400() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);
        let pin_id = seed_pin("imsi-reg-owner-3");

        let req = register_request(
            &pin_id,
            "imsi-reg-owner-3",
            serde_json::json!({
                "securityCredentials": "tok",
                "pineAddress": "192.0.2.10",
                "port": 8080,
            }),
        );
        let resp = block_on(handle_element_register(&pin_id, &req));
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);
        assert_eq!(resp.status, 400, "missing UE Identifier must be 400");
    }

    // ── PIND-06: full register returns PIN client ID + gated role echo ──────
    #[test]
    fn handle_element_register_owner_pemc_returns_201_with_client_id_and_role() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);
        let owner = "imsi-reg-owner-pemc";
        let pin_id = seed_pin(owner);

        let req = register_request(
            &pin_id,
            owner,
            serde_json::json!({
                "elementType": "MANAGEMENT",
                "ueIdentifier": owner,
                "securityCredentials": "tok",
                "pineAddress": "192.0.2.20",
                "port": 9090,
            }),
        );
        let resp = block_on(handle_element_register(&pin_id, &req));
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);

        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(
            body["pinClientId"].as_str().unwrap().starts_with("pinc-"),
            "201 must carry a PIN client ID"
        );
        assert_eq!(body["pineAddress"], "192.0.2.20");
        assert_eq!(body["port"], 9090);
        // Owner is authorized → roleOfPemc echoed true.
        assert_eq!(body["roleOfPemc"], true);
    }

    #[test]
    fn handle_element_register_unauthorized_pemc_downgraded_no_role_echo() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);
        let pin_id = seed_pin("imsi-reg-real-owner");

        // A non-owner requests a MANAGEMENT (PEMC) role → downgraded to Regular.
        let req = register_request(
            &pin_id,
            "imsi-reg-attacker",
            serde_json::json!({
                "elementType": "MANAGEMENT",
                "ueIdentifier": "imsi-reg-attacker",
                "securityCredentials": "tok",
                "pineAddress": "192.0.2.30",
                "port": 7000,
            }),
        );
        let resp = block_on(handle_element_register(&pin_id, &req));
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);

        assert_eq!(resp.status, 201, "downgrade still registers (no rejection)");
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(!body["pinClientId"].as_str().unwrap().is_empty());
        assert_eq!(body["roleOfPemc"], false, "unauthorized PEMC not echoed");
        assert_eq!(body["roleOfPegc"], false);
    }

    // ── PIND-08: create fails with NO_PEGC_AVAILABLE when required ──────────
    #[test]
    fn handle_pin_create_no_pegc_returns_409_when_required() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);
        {
            let ctx = pin_self();
            ctx.write().unwrap().set_require_pegc_at_create(true);
        }

        let caller = "imsi-no-pegc-owner";
        let request = SbiRequest::post("/pinapp/v1/pins")
            .with_header("x-caller-supi", caller)
            .with_json_body(&serde_json::json!({
                "ueId": caller,
                "securityCredentials": "tok",
                "name": "Home",
            }))
            .expect("serialize test body");
        let resp = block_on(handle_pin_create(&request));
        // Reset shared policy so other tests are unaffected.
        {
            let ctx = pin_self();
            ctx.write().unwrap().set_require_pegc_at_create(false);
        }
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);

        assert_eq!(resp.status, 409, "no PEGC available must be 409");
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "NO_PEGC_AVAILABLE");
    }

    // ── PIND-09: heartbeat handler resets liveness / 404 on unknown ─────────
    #[test]
    fn handle_element_heartbeat_acks_known_and_404_unknown() {
        let _g = lock_globals();
        pin_context_init(1024, 86_400, 30);
        OAUTH2_ENABLED.store(false, Ordering::Relaxed);
        TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);

        let (pin_id, elem_id) = {
            let ctx = pin_self();
            let guard = ctx.read().expect("ctx read");
            let pin = guard
                .pin_create("imsi-hb-owner", PinProfileChange::default())
                .expect("seed pin");
            let elem = guard
                .element_register(
                    &pin.pin_id,
                    PinElementRegistration::new(PinElementType::Element, "10.0.0.8", 8800),
                    None,
                )
                .expect("seed element")
                .element_id;
            (pin.pin_id, elem)
        };
        let heartbeat = |pin: &str, elem: &str, caller: Option<&str>| {
            let mut r = SbiRequest::put(format!("/pinapp/v1/pins/{pin}/elements/{elem}/heartbeat"));
            if let Some(c) = caller {
                r = r.with_header("x-caller-supi", c);
            }
            block_on(pin_sbi_request_handler(r)).status
        };

        assert_eq!(
            heartbeat(&pin_id, &elem_id, Some("imsi-hb-owner")),
            200,
            "the owner's heartbeat on a known element acks"
        );
        assert_eq!(
            heartbeat(&pin_id, "pe-absent-999", Some("imsi-hb-owner")),
            404
        );
        // #1873: the caller and the {pinId} segment are honoured.
        assert_eq!(heartbeat(&pin_id, &elem_id, Some("imsi-hb-stranger")), 403);
        assert_eq!(heartbeat(&pin_id, &elem_id, None), 403);
        assert_eq!(
            heartbeat("pin-elsewhere", &elem_id, Some("imsi-hb-owner")),
            404
        );
        TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);
    }

    /// Handler tests of the PIN's life and of who may join it: over the router, with
    /// the lab header as identity.
    fn call(
        method: &str,
        path: &str,
        caller: Option<&str>,
        body: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let mut request = SbiRequest::get(format!("/pinapp/v1/{path}"));
        request.header.method = method.into();
        if let Some(caller) = caller {
            request = request.with_header("x-caller-supi", caller);
        }
        let request = request.with_json_body(&body).unwrap();
        let answer = block_on(pin_sbi_request_handler(request));
        let body = answer.http.content.as_deref().unwrap_or("null");
        (answer.status, serde_json::from_str(body).unwrap())
    }

    struct Lab<'a> {
        _globals: std::sync::MutexGuard<'a, ()>,
    }

    impl Lab<'_> {
        fn new() -> Self {
            let lab = Self {
                _globals: lock_globals(),
            };
            // A gateway that another test left serves every PIN of its owner.
            pin_context_final();
            pin_context_init(1024, 86_400, 30);
            TRUST_CALLER_SUPI_HEADER.store(true, Ordering::Relaxed);
            lab
        }
    }

    impl Drop for Lab<'_> {
        fn drop(&mut self) {
            TRUST_CALLER_SUPI_HEADER.store(false, Ordering::Relaxed);
            PRODUCTION.store(true, Ordering::Relaxed);
        }
    }

    fn create(owner: &str, extra: serde_json::Value) -> (u16, serde_json::Value) {
        let mut body = serde_json::json!({"ueId": owner, "securityCredentials": "tok"});
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        call("POST", "pins", Some(owner), body)
    }

    /// #3138: outside `dev` nobody joins without an identity, and a verified one
    /// joins only where the PIN allows it.
    #[test]
    fn an_unknown_caller_adds_no_element_3138() {
        let _lab = Lab::new();
        let (status, pin) = create(
            "imsi-owner-3138",
            serde_json::json!({"allowedUeIds": ["imsi-friend-3138"]}),
        );
        assert_eq!(status, 201);
        let path = format!("pins/{}/elements", pin["pinId"].as_str().unwrap());
        let join = |caller| {
            let (status, answer) = call(
                "POST",
                &path,
                caller,
                full_registration(serde_json::json!({})),
            );
            (status, answer["cause"].as_str().unwrap_or("").to_string())
        };
        assert_eq!(join(None), (403, "AUTHENTICATION_REQUIRED".into()));
        assert_eq!(
            join(Some("imsi-stranger-3138")),
            (403, "ELEMENT_NOT_ALLOWED".into())
        );
        assert_eq!(join(Some("imsi-friend-3138")).0, 201);
        assert_eq!(join(Some("imsi-owner-3138")).0, 201);
        PRODUCTION.store(false, Ordering::Relaxed);
        assert_eq!(join(None).0, 201, "the lab profile");

        let limits = |elements| {
            pin_self()
                .write()
                .unwrap()
                .set_limits(DEFAULT_MAX_PINS_PER_OWNER, elements, 0)
        };
        limits(3);
        let full = join(Some("imsi-owner-3138"));
        limits(DEFAULT_MAX_ELEMENTS_PER_PIN);
        assert_eq!(full, (403, "MAX_ELEMENTS_REACHED".into()));
    }

    /// #3139
    #[test]
    fn an_owner_with_too_many_pins_gets_403_3139() {
        let _lab = Lab::new();
        let none = || serde_json::json!({});
        for _ in 0..DEFAULT_MAX_PINS_PER_OWNER {
            assert_eq!(create("imsi-owner-3139", none()).0, 201);
        }
        let (status, answer) = create("imsi-owner-3139", none());
        assert_eq!(status, 403);
        assert_eq!(answer["cause"], "MAX_PINS_PER_OWNER_REACHED");
        assert_eq!(create("imsi-other-3139", none()).0, 201);
    }

    /// #3136: PATCH changes the PIN and answers with what holds now.
    #[test]
    fn a_pin_is_changed_by_its_owner_3136() {
        let _lab = Lab::new();
        let owner = Some("imsi-owner-3136");
        let (status, pin) = create(
            "imsi-owner-3136",
            serde_json::json!({
                "notificationUri": "https://pemc.example/n",
                "validityDuration": 172_800,
            }),
        );
        assert_eq!(status, 201);
        let expiry = pin["expirationTime"].as_u64().unwrap();
        let validity_end = pin["validityEndTime"].as_u64().unwrap();
        assert!((86_398..=86_402).contains(&(validity_end - expiry)));
        let path = format!("pins/{}", pin["pinId"].as_str().unwrap());
        let patch = |caller, body| call("PATCH", &path, caller, body);

        let sooner = expiry - 1000;
        let (status, changed) = patch(
            owner,
            serde_json::json!({
                "name": "Cabin",
                "active": false,
                "expirationTime": sooner,
                "validityDuration": null,
                "allowedUeIds": ["imsi-friend-3136"],
            }),
        );
        assert_eq!(status, 200);
        assert_eq!(changed["name"], "Cabin");
        assert_eq!(changed["active"], false);
        assert_eq!(changed["expirationTime"], sooner);
        assert_eq!(changed["validityEndTime"], serde_json::Value::Null);
        assert_eq!(changed["notificationUri"], "https://pemc.example/n");
        assert_eq!(call("GET", &path, owner, serde_json::json!({})).1, changed);
        let elements = format!("{path}/elements");
        let (status, answer) = call(
            "POST",
            &elements,
            owner,
            full_registration(serde_json::json!({})),
        );
        assert_eq!((status, &answer["cause"]), (409, &"PIN_NOT_ACTIVE".into()));

        for caller in [None, Some("imsi-friend-3136")] {
            assert_eq!(patch(caller, serde_json::json!({"active": true})).0, 403);
        }
        for bad in [
            serde_json::json!({"active": "yes"}),
            serde_json::json!({"expirationTime": 1}),
            serde_json::json!({"expirationTime": -5}),
            serde_json::json!({"validityDuration": 0}),
            serde_json::json!({"allowedUeIds": [7]}),
            serde_json::json!({"allowedUeIds": vec!["imsi-x"; MAX_ALLOWED_UES + 1]}),
            serde_json::json!({"name": "n".repeat(MAX_NAME_LEN + 1)}),
            serde_json::json!({"notificationUri": "https://127.0.0.1/n"}),
            serde_json::json!({"notificationUri": 7}),
            serde_json::json!([]),
        ] {
            assert_eq!(patch(owner, bad.clone()).0, 400, "{bad}");
        }
        assert_eq!(call("GET", &path, owner, serde_json::json!({})).1, changed);
        let gone = call("PATCH", "pins/pin-none", owner, serde_json::json!({}));
        assert_eq!(gone.0, 404);
    }

    /// #3135: the report of a PEMC over HTTP.
    #[test]
    fn an_element_is_reported_gone_3135() {
        let _lab = Lab::new();
        let owner = Some("imsi-owner-3135");
        let (_, pin) = create("imsi-owner-3135", serde_json::json!({}));
        let elements = format!("pins/{}/elements", pin["pinId"].as_str().unwrap());
        let gateway = full_registration(serde_json::json!({"elementType": "GATEWAY"}));
        let (status, element) = call("POST", &elements, owner, gateway);
        assert_eq!(status, 201);
        let element = format!("{elements}/{}", element["elementId"].as_str().unwrap());
        let report = |caller, body| call("PUT", &format!("{element}/availability"), caller, body).0;
        let gone = || serde_json::json!({"available": false});
        assert_eq!(report(None, gone()), 403);
        assert_eq!(report(owner, serde_json::json!({})), 400);
        assert_eq!(report(owner, gone()), 204);
        let read = || call("GET", &element, owner, serde_json::json!({})).1;
        assert_eq!(read()["available"], false);
        let heartbeat = format!("{element}/heartbeat");
        assert_eq!(call("PUT", &heartbeat, owner, serde_json::json!({})).0, 200);
        assert_eq!(read()["available"], true);
        let unknown = format!("{elements}/pe-none/availability");
        assert_eq!(call("PUT", &unknown, owner, gone()).0, 404);
    }
}

/// #1795: the listener `main` builds follows the SBI security profile.
#[cfg(test)]
mod sbi_profile_tests_1795 {
    use super::*;
    use nextgcore_sbi::security::{SbiProfile, SbiSecurityPolicy, TlsPaths};
    use nextgcore_sbi::types::UriScheme;

    /// REVERT-VERIFIED: with `sbi_listener_config` returning its input, the
    /// production case serves cleartext and the first assertion fails.
    #[test]
    fn the_listener_follows_the_sbi_profile_1795() {
        let dir = std::env::temp_dir().join(format!(
            "pind-1795-{}-{}",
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
        // No client certificate on disk: pind must not need one.
        let policy = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: file("pin.crt"),
                key: file("pin.key"),
                // No CA on disk either: a TLS-only server verifies no client (#1848).
                ca_cert: dir.join("absent-ca.crt").display().to_string(),
                client_cert: Some(dir.join("absent-client.crt").display().to_string()),
                client_key: Some(dir.join("absent-client.key").display().to_string()),
            },
            ..SbiSecurityPolicy::production()
        };
        let addr: SocketAddr = "127.0.0.1:7815".parse().unwrap();
        let nrf = "https://127.0.0.10:7777";

        let prod = sbi_listener_config(
            NextgcoreSbiServerConfig::new(addr),
            SbiProfile::Production,
            &policy,
            nrf,
        )
        .expect("production applies");
        assert_eq!(prod.scheme, UriScheme::Https, "production serves TLS");
        assert_eq!(prod.cert.as_deref(), Some(policy.tls_paths.cert.as_str()));
        assert!(
            !prod.verify_client,
            "PIN elements present no operator certificate"
        );
        assert!(!prod.require_oauth2, "nor an NRF-issued token");

        let missing = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: dir.join("absent.crt").display().to_string(),
                ..policy.tls_paths.clone()
            },
            ..SbiSecurityPolicy::production()
        };
        let err = sbi_listener_config(
            NextgcoreSbiServerConfig::new(addr),
            SbiProfile::Production,
            &missing,
            nrf,
        )
        .expect_err("no cleartext fallback");
        assert!(err.to_string().contains("absent.crt"), "{err}");

        let dev = sbi_listener_config(
            NextgcoreSbiServerConfig::new(addr),
            SbiProfile::Dev,
            &policy,
            nrf,
        )
        .unwrap();
        assert_eq!(dev.scheme, UriScheme::Http, "dev stays cleartext");
        let dev_tls = sbi_listener_config(
            NextgcoreSbiServerConfig::new(addr).with_tls("/own.key", "/own.crt"),
            SbiProfile::Dev,
            &policy,
            nrf,
        )
        .unwrap();
        assert_eq!(dev_tls.cert.as_deref(), Some("/own.crt"), "dev keeps --tls");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
