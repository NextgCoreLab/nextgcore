//! NextGCore UDM (Unified Data Management)
//!
//! The UDM is a 5G core network function responsible for:
//! - Subscriber data management
//! - Authentication credential processing
//! - Subscription management
//! - UE context management (AMF/SMF registration)

use crate::sdm_udr::{information, slice_change};
use crate::slice_groups;
use crate::{
    timer_manager, timer_type_to_timer_id, udm_context_final, udm_context_init, udm_sbi_close,
    udm_sbi_open, udm_self, SbiServerConfig, UdmEeSubscription, UdmEvent, UdmSdmSubscription,
    UdmSmContext,
};
use anyhow::{Context, Result};
use clap::Parser;
use nextgcore_sbi::callback::CallbackUri;
use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{
    send_bad_request, SbiServer, SbiServerConfig as NextgcoreSbiServerConfig,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// NextGCore UDM - Unified Data Management
#[derive(Parser, Debug)]
#[command(name = "nextgcore-udmd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core Unified Data Management", long_about = None)]
struct Args {
    /// Configuration file path
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/udm.yaml")]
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

    /// Kill a running instance (NOT SUPPORTED: exits with an error;
    /// stop the NF through its supervisor)
    #[arg(short = 'k', long)]
    kill: bool,

    /// SBI bind address. Without it, `udm.sbi.server[0].address`, else
    /// 127.0.0.1 (#1308, #1312): the command line overrides the config file.
    #[arg(long)]
    sbi_addr: Option<String>,

    /// The SBI host advertised in the NRF NFProfile and callback URIs. Without it,
    /// `NEXTGCORE_SBI_ADVERTISE`, else `udm.sbi.server[0].advertise`, else the
    /// bind address; a wildcard is never advertised (#1312).
    #[arg(long)]
    sbi_advertise: Option<String>,

    /// SBI server port. Without it, `udm.sbi.server[0].port`, else 7777.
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

    /// UE contexts held at once, 1024 by default; beats `global.max.ue` of the
    /// configuration (#2769).
    #[arg(long)]
    max_ue: Option<usize>,

    /// Maximum number of sessions
    #[arg(long, default_value = "4096")]
    max_sess: usize,

    /// The state file (#1836): SDM subscriptions, the UDR am-data subscriptions and
    /// the am-data changes waiting for delivery survive a restart in it, as an
    /// append-only log (#1896; a #1836 snapshot there is migrated). Without it (and
    /// without NEXTGCORE_UDM_STATE_FILE) they are memory-only.
    #[arg(long)]
    state_file: Option<String>,
}

/// The env var naming the UDM state file when `--state-file` is not given (#1836).
pub const STATE_FILE_ENV: &str = "NEXTGCORE_UDM_STATE_FILE";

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

/// #85: the operator-configurable parts of the NRF NFProfile, which used to be
/// literals in the profile builder.
#[derive(Debug, Default, Deserialize)]
struct NfProfileYaml {
    /// Seconds between NF heartbeats (TS 29.510 `heartBeatTimer`).
    heartbeat_timer: Option<u32>,
    /// NF types allowed to consume this UDM (TS 29.510 `allowedNfTypes`).
    allowed_nf_types: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
struct SbiYaml {
    server: Option<Vec<SbiServerYaml>>,
    client: Option<SbiClientYaml>,
    /// #85: `udm.sbi.nrf_profile.{heartbeat_timer,allowed_nf_types}`.
    nrf_profile: Option<NfProfileYaml>,
}

#[derive(Debug, Default, Deserialize)]
struct HnetYaml {
    id: u8,
    scheme: u8,
    key: String,
}

/// Wave-6 F-04: operator Steering-of-Roaming config (TS 33.501 §6.14.2.1).
#[derive(Debug, Default, Deserialize)]
struct SorYaml {
    /// TS 29.509 `SteeringContainer` as a `SteeringInfo[]` array — entries of
    /// `{plmnId: {mcc, mnc}, accessTechList: [..]}`. Quote `mcc`/`mnc` so they
    /// stay strings; the AUSF performs the TS 24.501 §9.11.3.51 wire encoding.
    steering: Option<Vec<serde_json::Value>>,
    /// Request the UE acknowledgement (`SorInfo.ackInd`). Default: true.
    ack_ind: Option<bool>,
}

/// Wave-6 F-05: operator UE-Parameters-Update config (TS 33.501 §6.15.2.1).
#[derive(Debug, Default, Deserialize)]
struct UpuYaml {
    /// TS 29.509 `UpuData[]` — entries of `{routingId}`, `{defaultConfNssai:
    /// [{sst, sd?}]}`, `{secPacket}`, disaster-roaming flags, etc. The AUSF
    /// performs the TS 24.501 §9.11.3.53A wire encoding and MAC.
    data: Option<Vec<serde_json::Value>>,
    /// Request the UE acknowledgement (`UpuInfo.upuAckInd`). Default: true.
    ack_ind: Option<bool>,
}

/// Issue #22 NES sleep-policy block (off by default; only read under the
/// `nes` cargo feature).
#[derive(Debug, Default, Deserialize, Clone)]
pub(crate) struct NesYaml {
    pub(crate) enabled: Option<bool>,
    pub(crate) idle_threshold_secs: Option<u64>,
    pub(crate) drain_timeout_secs: Option<u64>,
    pub(crate) poll_interval_secs: Option<u64>,
    /// "suspend" (PATCH nfStatus=SUSPENDED) or "deregister".
    pub(crate) action: Option<String>,
    pub(crate) metrics_port: Option<u16>,
    /// Synthetic power model knobs (documented in docs/NES.md).
    pub(crate) capacity_rps: Option<f64>,
    pub(crate) idle_power_w: Option<f64>,
    pub(crate) max_power_w: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
struct UdmSection {
    sbi: Option<SbiYaml>,
    /// #3511: the subscribers that the profile at the NRF says this UDM serves.
    served_subscribers: Option<nextgcore_sbi::subscriber::ServedSubscribers>,
    /// Issue #22 NES sleep-policy block (only read under the `nes` feature).
    nes: Option<NesYaml>,
    hnet: Option<Vec<HnetYaml>>,
    /// udmd-11: explicitly enable null-scheme SUCI (default: true).
    allow_null_scheme: Option<bool>,
    /// #3202: authenticate UEs in Disaster Roaming (default: false).
    disaster_roaming: Option<bool>,
    /// Wave-6 F-04: Steering-of-Roaming steering list (default: none →
    /// byte-identical am-data passthrough).
    sor: Option<SorYaml>,
    /// Wave-6 F-05: UE-Parameters-Update data list (default: none →
    /// byte-identical am-data passthrough).
    upu: Option<UpuYaml>,
}

#[derive(Debug, Default, Deserialize)]
struct MaxYaml {
    ue: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
struct GlobalYaml {
    max: Option<MaxYaml>,
}

#[derive(Debug, Default, Deserialize)]
struct UdmYaml {
    udm: Option<UdmSection>,
    /// #2769: `global.max.ue`, unless `--max-ue` is given.
    global: Option<GlobalYaml>,
}

/// #2769: the limit of UE contexts: `--max-ue`, then `global.max.ue`, then the
/// default. 0 is not a limit of no UEs: it is taken as unset.
fn resolve_max_ue(cli: Option<usize>, global: Option<GlobalYaml>) -> usize {
    let yaml = global.and_then(|g| g.max).and_then(|m| m.ue);
    [cli, yaml]
        .into_iter()
        .flatten()
        .find(|limit| {
            if *limit == 0 {
                log::warn!("A limit of 0 UE contexts is taken as not set");
            }
            *limit > 0
        })
        .unwrap_or(crate::context::DEFAULT_MAX_UE)
}

/// Global shutdown flag
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// Issue #22 NES bookkeeping (inert without the `nes` feature): inbound SBI
/// request counter (activity detection) and in-flight tracker (the graceful
/// drain gate).
pub(crate) static NES_REQUESTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(crate) static NES_IN_FLIGHT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

// ---------------------------------------------------------------------------
// OAuth2 rollout (Wave-6 H8): opt-in producer verification + outbound consumer
// token install. Default OFF so the matched-sim E2E path is byte-unchanged;
// the docker `udm-oauth2.yaml` overlay (or NEXTGCORE_SBI_OAUTH2_REQUIRE=1) sets
// `udm.sbi.oauth2.require: true`. TS 33.501 §13.4.1, TS 29.510 §5.4.2.
// ---------------------------------------------------------------------------

/// Process-wide OAuth2 client for automatic Bearer-token acquisition on
/// outbound SBI calls (installed only when OAuth2 enforcement is enabled).
static OAUTH2_CLIENT: std::sync::OnceLock<Option<Arc<nextgcore_sbi::oauth::OAuth2Client>>> =
    std::sync::OnceLock::new();

/// The shared OAuth2 client, if SBI OAuth2 enforcement is enabled (Wave-6 H8
/// Phase A). Outbound SBI clients attach a token via [`peer_client`].
pub(crate) fn oauth2_client() -> Option<Arc<nextgcore_sbi::oauth::OAuth2Client>> {
    #[cfg(test)]
    if let Some(client) = OAUTH2_CLIENT_TEST_OVERRIDE
        .read()
        .ok()
        .and_then(|o| o.clone())
    {
        return Some(client);
    }
    OAUTH2_CLIENT.get().and_then(|opt| opt.clone())
}

/// Tests: an OAuth2 client [`oauth2_client`] returns instead of the once-set
/// production one, so a test can drive the enforcement-on path without turning
/// it on for the whole process. Test lock: `crate::test_support::CONTEXT_GUARD`.
#[cfg(test)]
pub(crate) static OAUTH2_CLIENT_TEST_OVERRIDE: std::sync::RwLock<
    Option<Arc<nextgcore_sbi::oauth::OAuth2Client>>,
> = std::sync::RwLock::new(None);

/// The outbound client for a **service request** to the `target` producer at
/// `host:port` (Wave-6 H8 Phase A, #1659).
///
/// With an outbound OAuth2 client installed, it carries an NRF-issued Bearer
/// token scoped to `target` (TS 33.501 §13.4.1.1.2, TS 29.500 §6.7.3), and is
/// cached per peer so its connection is reused
/// (`global_context().get_tokened_client`). Without one it is the process-wide
/// pooled client. Only for discovered or configured peers: a notification to a
/// callback URI carries no token and does not come through here.
pub(crate) async fn peer_client(
    host: &str,
    port: u16,
    target: nextgcore_sbi::types::NfType,
) -> Arc<nextgcore_sbi::client::SbiClient> {
    let ctx = nextgcore_sbi::context::global_context();
    match oauth2_client() {
        Some(oauth2) => ctx.get_tokened_client(host, port, target, oauth2).await,
        None => ctx.get_client(host, port).await,
    }
}

/// The client for a `producer` of type `target`: [`peer_client`], or one through the SCP
/// that finds the producer and requests the token for it (#2931).
pub(crate) async fn producer_client(
    producer: &nextgcore_sbi::delegated::Producer,
    target: nextgcore_sbi::types::NfType,
) -> Arc<nextgcore_sbi::client::SbiClient> {
    use nextgcore_sbi::delegated::Producer;
    match producer {
        Producer::At(host, port) => peer_client(host, *port, target).await,
        Producer::Delegated(wanted) => Arc::new(wanted.client(oauth2_client())),
    }
}

/// [`peer_client`] for an authority a peer supplied (#1659 review m2): a
/// resource URI the producer handed back, such as an AMF subscription URI. With
/// an outbound OAuth2 client it is a fresh, uncached tokened client, so a peer
/// cannot fill the tokened-client cache; without one, the client shared for such
/// addresses (#2921).
pub(crate) async fn uncached_peer_client(
    host: &str,
    port: u16,
    target: nextgcore_sbi::types::NfType,
) -> Arc<nextgcore_sbi::client::SbiClient> {
    match oauth2_client() {
        Some(oauth2) => Arc::new(
            nextgcore_sbi::client::SbiClient::new(nextgcore_sbi::security::sbi_peer_client_config(
                host, port,
            ))
            .with_oauth2(oauth2, target),
        ),
        None => {
            nextgcore_sbi::context::global_context()
                .get_callback_client(host, port)
                .await
        }
    }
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

/// Apply OAuth2 producer enforcement to `cfg` and install the outbound OAuth2
/// client (Wave-6 H8). The server verifies incoming Bearer tokens against the
/// NRF JWKS and requires `aud` to include NfType::Udm; with no NRF URI
/// configured it fails closed (503, per nextgcore-sbi server.rs).
async fn apply_oauth2_enforcement(mut cfg: NextgcoreSbiServerConfig) -> NextgcoreSbiServerConfig {
    let nrf_uri = nextgcore_sbi::context::global_context().get_nrf_uri().await;
    cfg.require_oauth2 = true;
    cfg.oauth2_jwks_uri = nrf_uri.as_deref().map(|uri| {
        nextgcore_sbi::oauth::JwksCache::for_nrf(uri)
            .jwks_uri()
            .to_string()
    });
    cfg = cfg.with_expected_audience_nf_type(nextgcore_sbi::types::NfType::Udm);
    if let Some(uri) = nrf_uri.as_deref() {
        let nf_instance_id =
            nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Udm)
                .to_string();
        let _ = OAUTH2_CLIENT.set(Some(Arc::new(nextgcore_sbi::oauth::OAuth2Client::new(
            uri,
            nf_instance_id,
            nextgcore_sbi::types::NfType::Udm,
        ))));
        // #1667: the same client gives this NF's own NRF calls their access token.
        nextgcore_sbi::nrf_tls::set_nrf_oauth2_client(OAUTH2_CLIENT.get().cloned().flatten());
    }
    log::info!(
        "OAuth2 enforcement enabled (JWKS: {})",
        cfg.oauth2_jwks_uri.as_deref().unwrap_or("UNCONFIGURED")
    );
    cfg
}

#[tokio::main]
pub async fn run() -> Result<()> {
    let args = Args::parse();

    // Initialize logging
    init_logging(&args)?;
    nextgcore_metrics::otel::log_otel_state();

    log::info!("NextGCore UDM v{} starting...", env!("CARGO_PKG_VERSION"));

    // Issue: `--kill` was advertised as "Kill running instance" and did
    // NOTHING -- it logged an intention and returned success, so the process
    // exited 0 while the instance kept serving. Fail loudly instead.
    if args.kill {
        return Err(nextgcore_core::signal::kill_unsupported().into());
    }

    // Set up signal handlers
    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone())?;

    // Initialize UDM context
    let max_ue = resolve_max_ue(args.max_ue, None);
    udm_context_init(max_ue, args.max_sess);
    log::info!(
        "UDM context initialized (max_ue={max_ue}, max_sess={})",
        args.max_sess
    );

    // Initialize UDM state machine
    let mut udm_sm = UdmSmContext::new();
    udm_sm.init();
    log::info!("UDM state machine initialized");

    // Parse configuration (if file exists) and seed NRF URI
    #[cfg(feature = "nes")]
    let mut nes_yaml: Option<NesYaml> = None;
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
                    let yaml: UdmYaml = serde_yaml::from_str(&content).map_err(|e| {
                        anyhow::anyhow!("configuration file {} does not parse: {e}", args.config)
                    })?;
                    let max_ue = resolve_max_ue(args.max_ue, yaml.global);
                    log::info!("At most {max_ue} UE contexts are held");
                    if let Ok(mut context) = udm_self().write() {
                        context.set_max_ue(max_ue);
                    }
                    if let Some(udm) = yaml.udm {
                        #[cfg(feature = "nes")]
                        {
                            nes_yaml = udm.nes.clone();
                        }
                        let served = udm.served_subscribers.unwrap_or_default();
                        let served = served
                            .info(nextgcore_sbi::types::NfType::Udm)
                            .map_err(|e| anyhow::anyhow!("udm.served_subscribers.{e}"))?;
                        if let Ok(context) = udm_self().read() {
                            let mut config = context.nf_profile_config();
                            config.udm_info = served;
                            context.set_nf_profile_config(config);
                        };
                        if let Some(sbi) = udm.sbi {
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
                                        nextgcore_sbi::context::global_context()
                                            .set_nrf_uri(&nrf.uri)
                                            .await;
                                    }
                                }
                            }
                            // #85: NFProfile knobs from config. An absent block
                            // or member keeps the historical default, so an
                            // unconfigured deployment registers unchanged.
                            if let Some(profile) = sbi.nrf_profile {
                                let mut config = udm_self()
                                    .read()
                                    .map(|c| c.nf_profile_config())
                                    .unwrap_or_default();
                                if let Some(timer) = profile.heartbeat_timer {
                                    config.heart_beat_timer = timer;
                                }
                                if let Some(types) =
                                    profile.allowed_nf_types.filter(|t| !t.is_empty())
                                {
                                    config.allowed_nf_types = types;
                                }
                                let ctx = udm_self();
                                if let Ok(context) = ctx.read() {
                                    log::info!(
                                        "NFProfile configured (heartBeatTimer={}, allowedNfTypes={:?})",
                                        config.heart_beat_timer,
                                        config.allowed_nf_types
                                    );
                                    context.set_nf_profile_config(config);
                                };
                            }
                        }
                        // udmd-11: null-scheme SUCI gating (default: true).
                        if let Some(allow) = udm.allow_null_scheme {
                            let ctx = udm_self();
                            if let Ok(context) = ctx.read() {
                                context.set_allow_null_scheme(allow);
                                log::info!(
                                    "Null-scheme SUCI: {}",
                                    if allow { "allowed" } else { "denied" }
                                );
                            };
                        }

                        // #3202
                        if let Some(allow) = udm.disaster_roaming {
                            if let Ok(context) = udm_self().read() {
                                context.set_allow_disaster_roaming(allow);
                            };
                        }

                        // Wave-6 F-04: provision the Steering-of-Roaming list
                        // (TS 33.501 §6.14.2.1). Absent/empty → am-data
                        // passthrough is byte-identical (default-safe).
                        if let Some(sor) = udm.sor {
                            if let Some(steering) = sor.steering.filter(|s| !s.is_empty()) {
                                let entries = steering.len();
                                let ack_ind = sor.ack_ind.unwrap_or(true);
                                let ctx = udm_self();
                                if let Ok(context) = ctx.read() {
                                    context.set_sor_steering(crate::context::SorSteeringConfig {
                                        steering_container: serde_json::Value::Array(steering),
                                        ack_ind,
                                    });
                                    log::info!(
                                        "SoR steering provisioned ({entries} PLMN \
                                         entries, ackInd={ack_ind})"
                                    );
                                };
                            }
                        }

                        // Wave-6 F-05: provision the UE-Parameters-Update list
                        // (TS 33.501 §6.15.2.1). Absent/empty → am-data
                        // passthrough is byte-identical (default-safe).
                        if let Some(upu) = udm.upu {
                            if let Some(data) = upu.data.filter(|d| !d.is_empty()) {
                                let entries = data.len();
                                let ack_ind = upu.ack_ind.unwrap_or(true);
                                let ctx = udm_self();
                                if let Ok(context) = ctx.read() {
                                    context.set_upu_config(crate::context::UpuConfig {
                                        upu_data_list: serde_json::Value::Array(data),
                                        ack_ind,
                                    });
                                    log::info!(
                                        "UPU data provisioned ({entries} UpuData \
                                         entries, ackInd={ack_ind})"
                                    );
                                };
                            }
                        }

                        // Provision home network keys for SUCI deconcealment
                        // (TS 33.501 §6.12). The `key` value is either a hex
                        // string or a path to a file containing the hex key.
                        if let Some(hnet) = udm.hnet {
                            for entry in hnet {
                                match load_hnet_key(&entry.key) {
                                    Some(key) => {
                                        let ctx = udm_self();
                                        if let Ok(context) = ctx.read() {
                                            context.hnet_key_add(entry.id, entry.scheme, key);
                                        };
                                    }
                                    None => {
                                        log::warn!(
                                            "hnet key id={} scheme={} could not be loaded \
                                             from '{}' (expected 64 hex chars inline or in file); \
                                             SUCIs using this key will be rejected",
                                            entry.id,
                                            entry.scheme,
                                            entry.key
                                        );
                                    }
                                }
                            }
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
    // The configuration of the HTTP/2 SBI listener; it starts below.
    let sbi_addr: SocketAddr = nextgcore_core::sockaddr::parse_listen_addr(&sbi.host, sbi.port)
        .context("Invalid SBI address")?;
    // #1308: loopback by default; say which setting opens it to remote peers.
    nextgcore_core::sockaddr::warn_if_loopback_listener(
        "SBI",
        &sbi_addr,
        "--sbi-addr (or udm.sbi.server[0].address in the config file)",
    );
    let mut sbi_server_config =
        NextgcoreSbiServerConfig::new(sbi_addr).with_advertised_host(sbi.advertise.as_deref());
    // #3689: `--tls` reaches the listener under `dev`. The certificate of the profile wins
    // under `production`.
    if args.tls {
        let or = |path: &Option<String>, default: &str| path.clone().unwrap_or(default.into());
        let key = or(&args.tls_key, "/etc/nextgcore/tls/server.key");
        sbi_server_config =
            sbi_server_config.with_tls(key, or(&args.tls_cert, "/etc/nextgcore/tls/server.crt"));
    }
    // Issue #63: resolve the SBI security profile, PRODUCTION by default. The
    // production profile requires OAuth2, so the outbound token client is
    // installed too -- a producer that demands tokens must also present them.
    let sbi_profile = nextgcore_sbi::security::SbiProfile::resolve();
    if sbi_profile.is_production() || oauth2_required(&args.config) {
        sbi_server_config = apply_oauth2_enforcement(sbi_server_config).await;
    }
    let nrf_uri = nextgcore_sbi::context::global_context()
        .get_nrf_uri()
        .await
        .unwrap_or_default();
    sbi_server_config = nextgcore_sbi::security::apply_sbi_security_profile(
        sbi_server_config,
        sbi_profile,
        nextgcore_sbi::types::NfType::Udm,
        &nrf_uri,
    )?;
    // #1440: the base of the callbacks this UDM gives the AMF (TS 23.502 §4.15.3.2.3 step
    // 3a) and the UDR. None when nothing reachable is advertised: then none is offered,
    // never a wildcard one. #3685: with the scheme of the listener, after the profile, and
    // before the restored state below makes requests.
    let notify_base = sbi
        .registration_host()
        .ok()
        .map(|host| nextgcore_sbi::uri_encode::uri_base(sbi_server_config.scheme, host, sbi.port));
    if let Some(base) = &notify_base {
        log::info!("Callback base: {base}");
    }
    crate::ee_amf::set_notify_base(notify_base);
    // #1836: restore the SDM subscriptions, the UDR legs and the queued am-data
    // changes before the listener opens, so the UDR's first notification on a
    // restored leg is admitted. A state file that cannot be read fails the start:
    // overwriting it would lose what it holds.
    let state_file = args
        .state_file
        .clone()
        .or_else(|| std::env::var(STATE_FILE_ENV).ok())
        .filter(|p| !p.trim().is_empty());
    match &state_file {
        Some(path) => log::info!("UDM state file: {path}"),
        None => log::warn!(
            "no UDM state file (--state-file / {STATE_FILE_ENV}): SDM and EE subscriptions \
             and queued am-data changes are lost on restart"
        ),
    }
    crate::sdm_udr::init_state(state_file.map(std::path::PathBuf::from))
        .await
        .map_err(|e| anyhow::anyhow!("UDM state file: {e}"))?;
    if crate::sdm_udr::started_anew() {
        crate::data_restoration::state_is_lost(crate::context::now_unix_secs());
    }
    let sbi_config = SbiServerConfig {
        addr: sbi.host.clone(),
        port: sbi.port,
        tls_enabled: args.tls,
        tls_cert: args.tls_cert.clone(),
        tls_key: args.tls_key.clone(),
    };

    // Open legacy SBI server (for context initialization)
    udm_sbi_open(Some(sbi_config))
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    // #664: an unreachable cached UDR or AUSF is looked up again at the NRF.
    crate::sbi_path::register_rediscovery_hook();

    // Start actual HTTP/2 SBI server using nextgcore-sbi.
    // #1791: the NFProfile advertises the scheme this listener serves.
    let sbi_scheme = sbi_server_config.scheme;
    // #1421: the callbacks this UDM subscribed for are admitted on their own
    // token when the listener requires OAuth2 (a notification carries no bearer).
    let sbi_server = sbi_server(sbi_server_config);

    sbi_server
        .start(udm_sbi_request_handler)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI server: {e}"))?;

    log::info!("SBI HTTP/2 server listening on {sbi_addr}");
    // #1836: audit the restored UDR legs now, then refresh them periodically.
    crate::sdm_udr::spawn_leg_refresh();
    crate::ee_state::resume();
    // #1877: AMF unsubscribes that failed are retried until delivered.
    drop(crate::ee_amf::spawn_unsubscribe_reconciler());
    // #2125: and EE subscriptions lapse at their granted expiry.
    spawn_ee_expiry_sweep();
    // #2182: the AMF leg renewal, on a task of its own (not the lapse sweep's).
    crate::ee_amf::spawn_amf_leg_renewal();

    // #1334: the Prometheus endpoint, on NEXTGCORE_METRICS_BIND (loopback by default,
    // #837) and UDM_METRICS_PORT (9090). Non-fatal, like smfd's. With the `nes`
    // feature its energy gauges are served here too.
    let _metrics = nextgcore_metrics::nf::serve_nf_metrics(
        "UDM",
        crate::metrics::METRICS_PORT_ENV,
        std::sync::Arc::new(crate::metrics::render_prometheus),
    )
    .await;

    // Register with NRF and start heartbeat worker. #1482: a failed attempt is
    // retried in the background, and the heartbeat (and the NES runtime) start
    // after the one that succeeds.
    match sbi.registration_host() {
        Ok(host) => {
            let (host, port) = (host.to_string(), sbi.port);
            #[cfg(feature = "nes")]
            let nes_settings = nes_yaml
                .as_ref()
                .map(crate::nes_driver::NesSettings::from_yaml);
            #[cfg(feature = "nes")]
            let nes_host = host.clone();
            nextgcore_sbi::heartbeat::register_or_retry(
                "UDM",
                Default::default(),
                move || {
                    let host = host.clone();
                    async move {
                        register_with_nrf(&host, port, sbi_scheme)
                            .await
                            .map(nextgcore_sbi::heartbeat::registered_id)
                    }
                },
                move |nf_instance_id| {
                    tokio::spawn(crate::data_restoration::tell_of_the_lost_state());
                    // Issue #22 NES (off by default): idle->drain->suspend runtime.
                    #[cfg(feature = "nes")]
                    crate::nes_driver::spawn_if_enabled(
                        nes_settings,
                        nf_instance_id.clone(),
                        nes_host,
                        port,
                        sbi_scheme,
                    );
                    // G2-2: PATCH a real NFProfile "/load" gauge to NRF each heartbeat
                    // (registered UEs vs configured capacity; TS 29.510 §5.2.2.3.2).
                    nextgcore_sbi::heartbeat::spawn_heartbeat_worker_with_load(
                        nf_instance_id,
                        5,
                        || {
                            let ctx = udm_self();
                            let load = ctx.read().map(|c| c.get_ue_load()).unwrap_or(0);
                            load.clamp(0, 100) as u8
                        },
                    );
                },
            )
            .await;
        }
        Err(e) => log::warn!("NRF registration not attempted (will operate without NRF): {e}"),
    }

    log::info!("NextGCore UDM ready");

    // Main event loop (async)
    run_event_loop_async(&mut udm_sm, shutdown).await?;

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
    udm_sbi_close().await;
    log::info!("SBI server closed");

    // Cleanup state machine
    udm_sm.fini();
    log::info!("UDM state machine finalized");

    // Cleanup context
    udm_context_final();
    log::info!("UDM context finalized");

    log::info!("NextGCore UDM stopped");
    Ok(())
}

/// SBI request handler for UDM
pub async fn udm_sbi_request_handler(request: SbiRequest) -> SbiResponse {
    // Issue #22 NES bookkeeping (inert without the `nes` feature): count
    // inbound activity and track in-flight work for the graceful drain.
    NES_REQUESTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // RAII guard (issue #22 review fix): the decrement must run on EVERY
    // exit path — normal completion, panic-unwind (caught by the SBI
    // server), and future-drop on client cancellation — or the NES drain
    // gate never reaches zero and sleep is permanently blocked.
    struct InFlightGuard;
    impl Drop for InFlightGuard {
        fn drop(&mut self) {
            NES_IN_FLIGHT.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    NES_IN_FLIGHT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let _guard = InFlightGuard;
    // #1334: Nudm operations, counted by outcome.
    let operation = crate::metrics::classify(&request.header.method, &request.header.uri);
    let response = udm_sbi_route(request).await;
    if let Some(op) = operation {
        crate::metrics::observe(op, response.status);
    }
    response
}

/// Every Nudm service name TS 29.503 §5 defines, in the order of the spec.
///
/// The UDM answers on all ten: SDM, UECM, UEAU, EE, PP and MT are served, and
/// NIDDAuthorisation, RSDS, SSAU and UEID answer `501` on their defined
/// operations. A service name that is not in this list is not a Nudm service, so
/// its URI names no resource here and the answer is `404`
/// `RESOURCE_URI_NOT_FOUND` — never `405`, which would claim the service exists
/// and only the method was wrong (#85).
pub(crate) const NUDM_SERVICE_NAMES: [&str; 10] = [
    "nudm-sdm",
    "nudm-uecm",
    "nudm-ueau",
    "nudm-ee",
    "nudm-pp",
    "nudm-mt",
    "nudm-niddau",
    "nudm-rsds",
    "nudm-ssau",
    "nudm-ueid",
];

/// Answer a request that matched no dispatch arm.
///
/// `allowed` is `Some(methods)` when the URI *does* name a resource this UDM
/// serves — the request only used the wrong method, so the answer is `405` with
/// the mandatory `Allow` header (RFC 9110 §15.5.6, TS 29.500 §5.2.7.1). It is
/// `None` when the URI names nothing, which is `404 RESOURCE_URI_NOT_FOUND`.
///
/// Collapsing both into `405 METHOD_NOT_ALLOWED`, as the router did before #85,
/// tells a consumer that every mistyped path is a supported resource.
fn unmatched(allowed: Option<&[&str]>, method: &str, uri: &str) -> SbiResponse {
    match allowed {
        Some(methods) => {
            log::debug!(
                "UDM: {method} not allowed for {} (allow: {methods:?})",
                nextgcore_sbi::log_redact::redact_callback_tokens(uri)
            );
            nextgcore_sbi::server::send_method_not_allowed_with_allow(method, uri, methods)
        }
        None => {
            log::warn!(
                "UDM: no resource at {}",
                nextgcore_sbi::log_redact::redact_callback_tokens(uri)
            );
            nextgcore_sbi::server::send_resource_uri_not_found(uri)
        }
    }
}

/// The Nudm callback routes admitted without an OAuth2 bearer when the listener
/// requires one (#1421): a notification carries no access token (TS 33.501
/// §13.4.1, TS 29.500 §6.10.7 NOTE). The AMF's Namf_EventExposure subscription-change
/// notification (#1440) is authenticated by the change token this UDM minted into
/// its `subsChangeNotifyUri` instead; the server admits it only when that token
/// is the named leg's current one. Any other request still needs a bearer.
pub fn oauth2_callback_exemptions() -> Vec<nextgcore_sbi::server::OAuth2CallbackExemption> {
    vec![
        nextgcore_sbi::server::OAuth2CallbackExemption::new(
            "POST",
            format!(
                "/nudm-callback/v1/{{var}}/{}/{{token}}",
                crate::ee_amf::SUBS_CHANGE_SEGMENT
            ),
            |cb| {
                cb.vars
                    .first()
                    .is_some_and(|id| crate::ee_amf::token_matches(id, cb.token))
            },
        ),
        // #1775: the UDR's DataChangeNotify on this UDM's am-data leg, admitted by
        // the leg's token (a notification carries no access token, TS 33.501 §13.4.1).
        nextgcore_sbi::server::OAuth2CallbackExemption::new(
            "POST",
            format!(
                "/nudm-callback/v1/{{var}}/{}/{{token}}",
                crate::sdm_udr::UDR_DATA_CHANGE_SEGMENT
            ),
            |cb| {
                cb.vars
                    .first()
                    .is_some_and(|supi| crate::sdm_udr::token_matches(supi, cb.token))
            },
        ),
        // #2979: the UDR's DataRestorationNotification.
        nextgcore_sbi::server::OAuth2CallbackExemption::new(
            "POST",
            format!(
                "/nudm-callback/v1/{}/{{token}}",
                crate::data_restoration::SEGMENT
            ),
            |cb| crate::data_restoration::token_matches(cb.token),
        ),
    ]
}

/// The UDM SBI server for `cfg`, with [`oauth2_callback_exemptions`] registered
/// (#1421). The composition root builds its server here, so a test can see what
/// it registers.
pub fn sbi_server(cfg: NextgcoreSbiServerConfig) -> SbiServer {
    SbiServer::new(cfg.with_oauth2_callback_exemptions(oauth2_callback_exemptions()))
}

/// Route an inbound SBI request to the UDM service handlers.
async fn udm_sbi_route(request: SbiRequest) -> SbiResponse {
    let method = request.header.method.as_str();
    let uri = &request.header.uri;

    // #1421: a callback path carries a token; the log shows it redacted (#940).
    log::debug!(
        "UDM SBI request: {method} {}",
        nextgcore_sbi::log_redact::redact_callback_tokens(uri)
    );

    // Parse the URI path
    let path = uri.split('?').next().unwrap_or(uri);
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    // Route based on service and resource
    // Expected paths:
    // - /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access
    // - /nudm-uecm/v1/{supi}/registrations/smf-registrations/{pduSessionId}
    // - /nudm-sdm/v2/{supi}/am-data          (Nudm_SDM is v2, TS 29.503 6.1.1)
    // - /nudm-sdm/v2/{supi}/smf-select-data
    // - /nudm-sdm/v2/{supi}/sm-data
    // - /nudm-sdm/v2/{ueId}/id-translation-result
    // - /nudm-ueau/v1/{supi}/security-information/generate-auth-data
    // - /nudm-pp/v1/{ueId}/pp-data
    // - /nudm-mt/v1/{supi}

    if parts.len() < 3 {
        return unmatched(None, method, uri);
    }
    // #2656: which UE a name in the other lines stands for; at this level only. The
    // path of a Nudm resource has no token, a callback path does.
    if NUDM_SERVICE_NAMES.contains(&parts[0]) {
        log::debug!("Request for {ue}: {method} {path}", ue = log_ue(parts[2]));
    }

    let service = parts[0];
    let _version = parts[1];

    // Boxed, here and at the handlers, so that a request does not need the stack of all of
    // them together (#3451).
    match service {
        "nudm-uecm" => Box::pin(route_nudm_uecm(&parts, method, &request, uri)).await,
        "nudm-sdm" => Box::pin(route_nudm_sdm(&parts, method, &request, uri)).await,
        "nudm-ueau" => Box::pin(route_nudm_ueau(&parts, method, &request, uri)).await,
        "nudm-ee" => Box::pin(route_nudm_ee(&parts, method, &request, uri)).await,
        "nudm-pp" => Box::pin(route_nudm_pp(&parts, method, &request, uri)).await,
        "nudm-mt" => Box::pin(route_nudm_mt(&parts, method, &request, uri)).await,
        // Callback endpoints this UDM hands its peers; not a Nudm service.
        "nudm-callback" => Box::pin(route_nudm_callback(&parts, method, &request, uri)).await,
        // Defined by TS 29.503 but not implemented here: the operation is
        // recognised and answered 501, so a consumer can tell "this UDM does not
        // do that yet" from "that is not a Nudm operation".
        "nudm-niddau" | "nudm-rsds" | "nudm-ssau" | "nudm-ueid" => {
            route_nudm_unimplemented(service, &parts, method, uri)
        }
        _ => unmatched(None, method, uri),
    }
}

/// Methods the `nudm-uecm` resource at `parts` supports, or `None` when the path
/// names no UECM resource this UDM serves.
fn uecm_allowed_methods(parts: &[&str]) -> Option<&'static [&'static str]> {
    if parts.get(3).copied()? != "registrations" {
        return None;
    }
    let sub = parts.get(4).copied().unwrap_or("");
    let tail = parts.get(5).copied().unwrap_or("");
    if parts.len() > 6 {
        return None;
    }
    match sub {
        "amf-3gpp-access" | "amf-non-3gpp-access" => match tail {
            "" => Some(&["PUT", "PATCH", "GET"]),
            // Of the registration for 3GPP access only (TS 29.503 Table 6.2.3.1-1, #2779).
            "dereg-amf" | "pei-update" | "roaming-info-update" if sub == "amf-3gpp-access" => {
                Some(&["POST"])
            }
            _ => None,
        },
        "smsf-3gpp-access" | "smsf-non-3gpp-access" if tail.is_empty() => {
            Some(&["PUT", "GET", "DELETE"])
        }
        "smf-registrations" => {
            if tail.is_empty() {
                Some(&["GET"])
            } else {
                Some(&["PUT", "GET", "DELETE"])
            }
        }
        "ip-sm-gw" if tail.is_empty() => Some(&["PUT", "GET", "DELETE"]),
        "location" if tail.is_empty() => Some(&["GET"]),
        "send-routing-info-sm" if tail.is_empty() => Some(&["POST"]),
        _ => None,
    }
}

/// The NF type that `method` on the `nudm-uecm` resource at `parts` is for, and what it
/// does; `None` for a read and for what is not supported. A registration is its NF's (TS
/// 23.502 Table 5.2.3.1-1); the HSS ends one of an AMF (TS 29.503 §5.3.2.4) and registers
/// the IP-SM-GW.
fn uecm_writer(
    parts: &[&str],
    method: &str,
) -> Option<(nextgcore_sbi::types::NfType, &'static str)> {
    use nextgcore_sbi::types::NfType;
    if method == "GET" || !uecm_allowed_methods(parts)?.contains(&method) {
        return None;
    }
    let sub = parts.get(4).copied()?;
    match (sub, parts.get(5).copied()) {
        ("amf-3gpp-access", Some("dereg-amf")) => {
            Some((NfType::Hss, "AMF deregistration by the HSS"))
        }
        ("amf-3gpp-access" | "amf-non-3gpp-access", None | Some("")) => {
            Some((NfType::Amf, "AMF registration"))
        }
        ("smf-registrations", _) => Some((NfType::Smf, "SMF registration")),
        ("smsf-3gpp-access" | "smsf-non-3gpp-access", _) => {
            Some((NfType::Smsf, "SMSF registration"))
        }
        ("ip-sm-gw", _) => Some((NfType::Hss, "IP-SM-GW registration")),
        _ => None,
    }
}

/// UE Context Management Service (nudm-uecm, TS 29.503 §5.3).
async fn route_nudm_uecm(
    parts: &[&str],
    method: &str,
    request: &SbiRequest,
    uri: &str,
) -> SbiResponse {
    let supi = parts.get(2).copied().unwrap_or("");
    if parts.get(3).copied() == Some("registrations") && !supi.is_empty() {
        return route_uecm_registrations(supi, parts, method, request, uri).await;
    }
    unmatched(uecm_allowed_methods(parts), method, uri)
}

/// Methods the `nudm-sdm` resource at `parts` supports, or `None` when the path
/// names no SDM resource this UDM serves.
///
/// The many SDM data sets this UDM does not serve (`trace-data`,
/// `lcs-*`, `v2x-data`, ...) are deliberately absent: they are #226's to add as
/// real resources, and until then their URIs name nothing here.
fn sdm_allowed_methods(parts: &[&str]) -> Option<&'static [&'static str]> {
    // #226: the whole-UE resource `/nudm-sdm/v2/{supi}` has no 4th part. It IS a
    // resource this UDM serves, so a non-GET on it must be 405 with an Allow
    // header rather than 404 — the distinction #85 introduced.
    let Some(resource) = parts.get(3).copied() else {
        return if parts.len() == 3 && !parts[2].is_empty() {
            Some(&["GET"])
        } else {
            None
        };
    };
    let tail = parts.get(4).copied().unwrap_or("");
    if parts.len() > 5 {
        return None;
    }
    match resource {
        "am-data" => match tail {
            "" => Some(&["GET"]),
            "sor-ack" | "upu-ack" | "subscribed-snssais-ack" => Some(&["PUT"]),
            _ => None,
        },
        // #226: every TS 29.503 per-SUPI SDM data set this UDM routes. The three
        // with a `udrd` provisioned-data source return data; the rest relay the
        // UDR's 404 rather than a 501 this router invented.
        "smf-select-data"
        | "sm-data"
        | "nssai"
        | "id-translation-result"
        | "ue-context-in-amf-data"
        | "ue-context-in-smf-data"
        | "ue-context-in-smsf-data"
        | "sms-data"
        | "sms-mng-data"
        | "trace-data"
        | "lcs-privacy-data"
        | "lcs-mo-data"
        | "lcs-bca-data"
        | "v2x-data"
        | "prose-data"
        | "mbs-data"
        | "uc-data"
            if tail.is_empty() =>
        {
            Some(&["GET"])
        }
        "sdm-subscriptions" => {
            if tail.is_empty() {
                Some(&["POST"])
            } else {
                Some(&["DELETE", "PATCH"])
            }
        }
        _ => None,
    }
}

/// Subscriber Data Management Service (nudm-sdm, TS 29.503 §5.2).
async fn route_nudm_sdm(
    parts: &[&str],
    method: &str,
    request: &SbiRequest,
    uri: &str,
) -> SbiResponse {
    let supi = parts.get(2).copied().unwrap_or("");
    let resource = parts.get(3).copied().unwrap_or("");
    let tail = parts.get(4).copied().unwrap_or("");

    match (resource, tail, method) {
        // #226 criterion 1: GetSupiInfo / Retrieval of Multiple Data Sets
        // (TS 29.503 §5.2.2.2.9). `/nudm-sdm/v2/{supi}` has only three path parts,
        // so `resource` is empty here — and the query string was already stripped
        // by the router, which is why `dataset-names` must be read through the SBI
        // query accessor rather than from the path.
        ("", "", "GET") if !supi.is_empty() => {
            Box::pin(handle_get_subscription_data_sets(supi, request)).await
        }
        ("am-data", "", "GET") => Box::pin(handle_get_am_data(supi, request)).await,
        // udmd#1: SoR / UPU acknowledgement (TS 29.503 5.2.2.6, PUT).
        ("am-data", "sor-ack", "PUT") => Box::pin(handle_sor_ack(supi, request)).await,
        ("am-data", "upu-ack", "PUT") => Box::pin(handle_upu_ack(supi, request)).await,
        ("am-data", "subscribed-snssais-ack", "PUT") => {
            Box::pin(handle_slices_ack(supi, request)).await
        }
        ("smf-select-data", "", "GET") => Box::pin(handle_get_smf_select_data(supi, request)).await,
        ("sm-data", "", "GET") => Box::pin(handle_get_sm_data(supi, request)).await,
        ("nssai", "", "GET") => Box::pin(handle_get_nssai(supi, request)).await,
        ("sdm-subscriptions", "", "POST") => Box::pin(handle_sdm_subscribe(supi, request)).await,
        ("sdm-subscriptions", subscription_id, "DELETE") if !subscription_id.is_empty() => {
            Box::pin(handle_sdm_unsubscribe(supi, subscription_id, request)).await
        }
        ("sdm-subscriptions", subscription_id, "PATCH") if !subscription_id.is_empty() => {
            Box::pin(handle_sdm_modify(supi, subscription_id, request)).await
        }
        // GetSupiOrGpsi (TS 29.503 §5.2.2.2.14 / §6.1.3.16). This is a Nudm_SDM
        // operation, not a UECM one — it was routed under nudm-uecm before #85,
        // where a conformant consumer would never have looked for it.
        ("id-translation-result", "", "GET") => {
            Box::pin(handle_id_translation_result(supi, request)).await
        }
        // #226 criterion 2: UE context in AMF data. The data is already read from
        // the UDR by the UECM path, so this is a read-through rather than new
        // storage — and it is the data set the #83 SDM notification producer
        // reports on every AMF registration and deregistration, so before this a
        // subscriber was told the resource changed and then could not read it.
        ("ue-context-in-amf-data", "", "GET") => {
            Box::pin(handle_get_ue_context_in_amf_data(supi, request)).await
        }
        // #226 criterion 3: the remaining TS 29.503 per-SUPI SDM data sets. Routed
        // as READ-THROUGHS to the UDR rather than answered with a status this UDM
        // invents: whether the data exists is the data layer's answer, not the
        // router's. Today `udrd` serves three provisioned data sets, so the rest
        // relay its 404 — which is derived rather than asserted, and starts
        // working the moment udrd grows a source. See the spec for why this is not
        // a 501.
        ("ue-context-in-smf-data", "", "GET") => {
            Box::pin(handle_get_ue_context_in_smf_data(supi)).await
        }
        ("ue-context-in-smsf-data", "", "GET") => {
            Box::pin(crate::sms::handle_get_ue_context_in_smsf_data(supi)).await
        }
        (
            "sms-data" | "sms-mng-data" | "trace-data" | "lcs-mo-data" | "lcs-bca-data"
            | "v2x-data" | "prose-data" | "mbs-data",
            "",
            "GET",
        ) => Box::pin(handle_get_sdm_data_set(supi, resource, request)).await,
        // #2260: by SUPI or GPSI, at its own UDR resource (TS 29.505
        // `/subscription-data/{ueId}/lcs-privacy-data`), not under
        // provisioned-data.
        ("lcs-privacy-data", "", "GET") => Box::pin(handle_get_lcs_privacy_data(supi)).await,
        ("uc-data", "", "GET") => Box::pin(handle_get_uc_data(supi, request)).await,
        _ => unmatched(sdm_allowed_methods(parts), method, uri),
    }
}

/// Methods the `nudm-ueau` resource at `parts` supports.
fn ueau_allowed_methods(parts: &[&str]) -> Option<&'static [&'static str]> {
    let resource = parts.get(3).copied()?;
    let tail = parts.get(4).copied().unwrap_or("");
    if parts.len() > 5 {
        return None;
    }
    match (resource, tail) {
        ("security-information", "generate-auth-data") => Some(&["POST"]),
        ("auth-events", "") => Some(&["POST"]),
        // DeleteAuth addresses an individual auth-event resource.
        ("auth-events", _) => Some(&["PUT"]),
        _ => None,
    }
}

/// UE Authentication Service (nudm-ueau, TS 29.503 §5.4).
async fn route_nudm_ueau(
    parts: &[&str],
    method: &str,
    request: &SbiRequest,
    uri: &str,
) -> SbiResponse {
    // #1866: KAUSF goes to the AUSF only. Refused before the SUPI is parsed or
    // the UDR is read, so a refusal has no side effect. #2082: by the shared
    // verified-NF-type rule (CONVENTIONS), so a certificate without NF types,
    // or a relay's alone, is no AUSF under production.
    if let Some(refused) = nextgcore_sbi::owner_binding::nf_type_refusal(
        request,
        nextgcore_sbi::types::NfType::Ausf,
        "nudm-ueau",
    )
    .await
    {
        return refused;
    }
    let supi = parts.get(2).copied().unwrap_or("");
    let resource = parts.get(3).copied().unwrap_or("");
    let action = parts.get(4).copied().unwrap_or("");

    match (resource, action, method) {
        ("security-information", "generate-auth-data", "POST") => {
            handle_generate_auth_data(supi, request).await
        }
        ("auth-events", "", "POST") => handle_auth_event(supi, request).await,
        // DeleteAuth: PUT /{supi}/auth-events/{authEventId}
        // (TS 29.503 §5.4.2.3.3). The identifier is mandatory in the
        // path, so a bare `PUT .../auth-events` is not this operation.
        ("auth-events", auth_event_id, "PUT") if !auth_event_id.is_empty() => {
            handle_delete_auth(supi, auth_event_id, request).await
        }
        _ => unmatched(ueau_allowed_methods(parts), method, uri),
    }
}

/// Methods the `nudm-ee` resource at `parts` supports.
fn ee_allowed_methods(parts: &[&str]) -> Option<&'static [&'static str]> {
    if parts.get(3).copied()? != "ee-subscriptions" || parts.len() > 5 {
        return None;
    }
    if parts.get(4).copied().unwrap_or("").is_empty() {
        Some(&["POST"])
    } else {
        Some(&["DELETE", "PATCH"])
    }
}

/// Event Exposure Service (nudm-ee) - udmd#0, TS 29.503 5.5/6.4
async fn route_nudm_ee(
    parts: &[&str],
    method: &str,
    request: &SbiRequest,
    uri: &str,
) -> SbiResponse {
    let ue_identity = parts.get(2).copied().unwrap_or("");
    let resource = parts.get(3).copied().unwrap_or("");
    let subscription_id = parts.get(4).copied().unwrap_or("");

    match (resource, subscription_id, method) {
        ("ee-subscriptions", "", "POST") => handle_ee_subscribe(ue_identity, request).await,
        ("ee-subscriptions", id, "DELETE") if !id.is_empty() => {
            handle_ee_unsubscribe(ue_identity, id, request).await
        }
        ("ee-subscriptions", id, "PATCH") if !id.is_empty() => {
            handle_ee_modify(ue_identity, id, request).await
        }
        _ => unmatched(ee_allowed_methods(parts), method, uri),
    }
}

/// Callbacks this UDM hands its peers (#1440):
/// - `POST /nudm-callback/v1/{eeSubscriptionId}/ee-amf-subs-change/{token}`, the
///   `subsChangeNotifyUri` of the UDM's Namf_EventExposure subscriptions
///   (TS 23.502 §4.15.3.2.3 step 3a).
///
/// Served on the SBI listener and so behind its OAuth2 gate, like every route;
/// the token additionally ties the call to the AMF this UDM gave the URI to.
async fn route_nudm_callback(
    parts: &[&str],
    method: &str,
    request: &SbiRequest,
    uri: &str,
) -> SbiResponse {
    match (parts, method) {
        ([_, "v1", ee_id, crate::ee_amf::SUBS_CHANGE_SEGMENT, token], "POST") => {
            crate::ee_amf::handle_subs_change(ee_id, token, request).await
        }
        ([_, "v1", _, crate::ee_amf::SUBS_CHANGE_SEGMENT, _], _) => {
            unmatched(Some(&["POST"]), method, uri)
        }
        ([_, "v1", supi, crate::sdm_udr::UDR_DATA_CHANGE_SEGMENT, token], "POST") => {
            crate::sdm_udr::handle_udr_data_change(supi, token, request).await
        }
        ([_, "v1", _, crate::sdm_udr::UDR_DATA_CHANGE_SEGMENT, _], _) => {
            unmatched(Some(&["POST"]), method, uri)
        }
        ([_, "v1", crate::data_restoration::SEGMENT, token], "POST") => {
            crate::data_restoration::handle(token, request)
        }
        ([_, "v1", crate::data_restoration::SEGMENT, _], _) => {
            unmatched(Some(&["POST"]), method, uri)
        }
        _ => unmatched(None, method, uri),
    }
}

/// Methods the `nudm-pp` resource at `parts` supports (TS 29.503 §5.6).
fn pp_allowed_methods(parts: &[&str]) -> Option<&'static [&'static str]> {
    // The group resources are not UE-scoped: /nudm-pp/v1/5g-vn-groups/{id}.
    match parts.get(2).copied()? {
        "5g-vn-groups" | "mbs-group-membership" => {
            return if parts.len() == 4 {
                Some(&["PUT", "PATCH", "GET", "DELETE"])
            } else {
                None
            };
        }
        _ => {}
    }
    let resource = parts.get(3).copied()?;
    let tail = parts.get(4).copied().unwrap_or("");
    if parts.len() > 5 {
        return None;
    }
    match (resource, tail) {
        ("pp-data", "") => Some(&["GET", "PATCH"]),
        ("pp-data-store", af_instance_id) if !af_instance_id.is_empty() => {
            Some(&["PUT", "GET", "DELETE"])
        }
        _ => None,
    }
}

/// Parameter Provision Service (nudm-pp, TS 29.503 §5.6).
async fn route_nudm_pp(
    parts: &[&str],
    method: &str,
    request: &SbiRequest,
    uri: &str,
) -> SbiResponse {
    let ue_id = parts.get(2).copied().unwrap_or("");
    let resource = parts.get(3).copied().unwrap_or("");
    let tail = parts.get(4).copied().unwrap_or("");

    // 5G VN group and MBS group membership management need a group store this
    // UDM does not have; the operations are recognised and refused as such.
    if matches!(ue_id, "5g-vn-groups" | "mbs-group-membership") {
        return match (parts.len(), method) {
            (4, "PUT" | "PATCH" | "GET" | "DELETE") => {
                send_not_implemented(&format!("{ue_id} management is not yet implemented"))
            }
            _ => unmatched(pp_allowed_methods(parts), method, uri),
        };
    }

    match (resource, tail, method) {
        ("pp-data", "", "GET") => handle_get_pp_data(ue_id).await,
        ("pp-data", "", "PATCH") => handle_update_pp_data(ue_id, request).await,
        ("pp-data-store", af_id, "PUT") if !af_id.is_empty() => {
            handle_create_pp_data_entry(ue_id, af_id, request).await
        }
        ("pp-data-store", af_id, "GET") if !af_id.is_empty() => {
            handle_get_pp_data_entry(ue_id, af_id).await
        }
        ("pp-data-store", af_id, "DELETE") if !af_id.is_empty() => {
            handle_delete_pp_data_entry(ue_id, af_id).await
        }
        _ => unmatched(pp_allowed_methods(parts), method, uri),
    }
}

/// Methods the `nudm-mt` resource at `parts` supports (TS 29.503 §5.10).
fn mt_allowed_methods(parts: &[&str]) -> Option<&'static [&'static str]> {
    match parts.len() {
        // /nudm-mt/v1/{supi}
        3 => Some(&["GET"]),
        // /nudm-mt/v1/{supi}/loc-info/provide-loc-info
        5 if parts[3] == "loc-info" && parts[4] == "provide-loc-info" => Some(&["POST"]),
        _ => None,
    }
}

/// MT Service (nudm-mt, TS 29.503 §5.10).
async fn route_nudm_mt(
    parts: &[&str],
    method: &str,
    request: &SbiRequest,
    uri: &str,
) -> SbiResponse {
    let supi = parts.get(2).copied().unwrap_or("");
    match (parts.len(), method) {
        (3, "GET") if !supi.is_empty() => handle_query_ue_info(supi, request).await,
        (5, "POST") if parts[3] == "loc-info" && parts[4] == "provide-loc-info" => {
            // ProvideLocationInfo proxies Namf_Location ProvideLocationInfo
            // (TS 29.518 §5.5.2.3), which no AMF in this tree serves — amfd
            // implements provide-pos-info only. Refusing is honest; answering
            // from the UDM's own data would invent a location.
            send_not_implemented(
                "provide-loc-info requires Namf_Location ProvideLocationInfo, \
                 which the serving AMF does not implement",
            )
        }
        _ => unmatched(mt_allowed_methods(parts), method, uri),
    }
}

/// The operations of the four Nudm services TS 29.503 defines and this UDM does
/// not implement, so a recognised operation can answer `501` while an
/// unrecognised path still answers `404`.
fn unimplemented_service_methods(service: &str, parts: &[&str]) -> Option<&'static [&'static str]> {
    let post: &'static [&'static str] = &["POST"];
    match service {
        // POST /nudm-niddau/v1/{ueIdentity}/authorize
        "nudm-niddau" if parts.len() == 4 && parts[3] == "authorize" => Some(post),
        // POST /nudm-rsds/v1/{ueIdentity}/sm-delivery-status
        "nudm-rsds" if parts.len() == 4 && parts[3] == "sm-delivery-status" => Some(post),
        // POST /nudm-ssau/v1/{ueIdentity}/{serviceType}/{authorize,remove}
        "nudm-ssau" if parts.len() == 5 && matches!(parts[4], "authorize" | "remove") => Some(post),
        // POST /nudm-ueid/v1/deconceal
        "nudm-ueid" if parts.len() == 3 && parts[2] == "deconceal" => Some(post),
        _ => None,
    }
}

/// Answer a defined-but-unimplemented Nudm service.
///
/// `nudm-ueid` Deconceal is the notable one: the SIDF machinery it needs already
/// exists in this UDM (`deconceal_suci`), so it is a small change — but it
/// returns a SUPI for a SUCI to whoever asks, and this repo's SBI OAuth2
/// enforcement is off by default (#187). Serving it before that posture is
/// authenticated would turn the UDM into an unauthenticated SUPI oracle, so it
/// stays a 501 until #187 lands.
fn route_nudm_unimplemented(service: &str, parts: &[&str], method: &str, uri: &str) -> SbiResponse {
    match unimplemented_service_methods(service, parts) {
        Some(allowed) if allowed.contains(&method) => {
            send_not_implemented(&format!("{service} is not yet implemented"))
        }
        allowed => unmatched(allowed, method, uri),
    }
}

// ---------------------------------------------------------------------------
// Nudm_SDM GetSupiOrGpsi (#85, TS 29.503 §5.2.2.2.14)
// ---------------------------------------------------------------------------

/// `GET /nudm-sdm/v2/{ueId}/id-translation-result` — translate between a UE's
/// SUPI and its GPSI, returning an `IdTranslationResult`.
///
/// Both directions are served from the UDR, which is where subscriber identities
/// live:
///
/// * The **identity-data** resource (TS 29.505 §5.2.19) answers either
///   direction, because it is keyed by *any* UE identifier and returns both
///   lists. It is the only source that can resolve a **GPSI to a SUPI**, which is
///   the direction a NEF needs to target a UE named by `msisdn-`/`extid-`
///   (nextgcore #110 refuses such a subscription today precisely because this
///   operation was unrouted).
/// * When identity-data is absent, the **SUPI to GPSI** direction falls back to
///   the `gpsis` member of the UE's `am-data` (TS 29.505 AM subscription data),
///   which this UDM can already read.
///
/// `supi` is mandatory in `IdTranslationResult`, so a translation that cannot
/// establish one is a `404` rather than a partial answer.
pub async fn handle_id_translation_result(ue_id: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("Id Translation Result: {ue}", ue = log_ue(ue_id));
    let requested_gpsi_type = request.http.params.get("requested-gpsi-type").cloned();
    let asked_for_gpsi = ue_id.starts_with("imsi-") || ue_id.starts_with("nai-");

    // 1. identity-data: the only resource that resolves a GPSI to a SUPI.
    match crate::udm_nudr_dr_send_subscription_data_get(ue_id, "identity-data").await {
        Ok(resp) if resp.is_success() => {
            let doc: serde_json::Value = match resp
                .http
                .content
                .as_deref()
                .and_then(|b| serde_json::from_str(b).ok())
            {
                Some(v) => v,
                None => {
                    log::error!(
                        "[{ue}] UDR identity-data returned unparseable body",
                        ue = log_ue(ue_id)
                    );
                    return crate::upstream::failed("UDR", Some(resp.status));
                }
            };
            let list = |key: &str| -> Vec<String> {
                doc.get(key)
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let supis = list("supiList");
            let gpsis = list("gpsiList");
            return match build_id_translation_result(supis, gpsis, requested_gpsi_type.as_deref()) {
                Some(result) => SbiResponse::with_status(200)
                    .with_json_body(&result)
                    .unwrap_or_else(|_| {
                        nextgcore_sbi::server::send_internal_error("serialize failed")
                    }),
                None => send_problem(
                    404,
                    "USER_NOT_FOUND",
                    "identity-data holds no SUPI for this identifier",
                ),
            };
        }
        Ok(resp) if resp.status == 404 => {
            log::debug!("[{ue_id}] UDR has no identity-data; trying am-data gpsis");
        }
        // The UDR refused the identifier itself (e.g. an unsupported ueId type):
        // the consumer's request is at fault, not the UDR.
        Ok(resp) if resp.status == 400 => {
            return send_problem(400, "MANDATORY_IE_INCORRECT", "Unsupported ueId");
        }
        Ok(resp) => {
            log::error!(
                "[{ue}] UDR identity-data GET returned {}",
                resp.status,
                ue = log_ue(ue_id)
            );
            return crate::upstream::failed("UDR", Some(resp.status));
        }
        Err(e) => {
            log::warn!(
                "[{ue}] UDR identity-data GET failed: {e}",
                ue = log_ue(ue_id)
            );
            return crate::upstream::failed("UDR", None);
        }
    }

    // 2. SUPI -> GPSI fallback via am-data. A GPSI-keyed request cannot use it:
    //    am-data is addressed BY the UE identifier, so reading it back would
    //    prove nothing about which SUPI the GPSI belongs to.
    if !asked_for_gpsi {
        return send_problem(
            404,
            "USER_NOT_FOUND",
            "no identity-data for this GPSI (UDR identity-data resource required)",
        );
    }
    match crate::udm_nudr_dr_send_provisioned_data_get(ue_id, "am-data", 0, 0).await {
        Ok(resp) if resp.is_success() => {
            let doc: serde_json::Value = resp
                .http
                .content
                .as_deref()
                .and_then(|b| serde_json::from_str(b).ok())
                .unwrap_or(serde_json::Value::Null);
            let gpsis: Vec<String> = doc
                .get("gpsis")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            match build_id_translation_result(
                vec![ue_id.to_string()],
                gpsis,
                requested_gpsi_type.as_deref(),
            ) {
                Some(result) => SbiResponse::with_status(200)
                    .with_json_body(&result)
                    .unwrap_or_else(|_| {
                        nextgcore_sbi::server::send_internal_error("serialize failed")
                    }),
                None => send_problem(404, "USER_NOT_FOUND", "no identity translation available"),
            }
        }
        Ok(resp) if resp.status == 404 => {
            send_problem(404, "USER_NOT_FOUND", "No subscription data for this UE")
        }
        Ok(resp) => {
            log::error!(
                "[{ue}] UDR am-data GET returned {}",
                resp.status,
                ue = log_ue(ue_id)
            );
            crate::upstream::failed("UDR", Some(resp.status))
        }
        Err(e) => {
            log::warn!("[{ue}] UDR am-data GET failed: {e}", ue = log_ue(ue_id));
            crate::upstream::failed("UDR", None)
        }
    }
}

/// Assemble an `IdTranslationResult` (TS 29.503 §6.1.6.2.x) from the identity
/// lists the UDR holds.
///
/// `supi` is the schema's only required member, so `None` here means the caller
/// must answer 404 rather than emit a result with no SUPI in it. The first entry
/// of each list is the primary identity; the rest go to `additionalSupis` /
/// `additionalGpsis`, which is what those members are for — dropping them would
/// hide the other identities of a multi-GPSI subscriber.
///
/// `requested_gpsi_type` (`MSISDN` or `EXT_ID`) filters the GPSIs, so a consumer
/// that asked for an external identifier is not handed an MSISDN.
pub(crate) fn build_id_translation_result(
    supis: Vec<String>,
    gpsis: Vec<String>,
    requested_gpsi_type: Option<&str>,
) -> Option<serde_json::Value> {
    let prefix = match requested_gpsi_type {
        Some("MSISDN") => Some("msisdn-"),
        Some("EXT_ID") => Some("extid-"),
        _ => None,
    };
    let gpsis: Vec<String> = match prefix {
        Some(p) => gpsis.into_iter().filter(|g| g.starts_with(p)).collect(),
        None => gpsis,
    };
    let supi = supis.first()?.clone();
    let mut result = serde_json::json!({ "supi": supi });
    let obj = result.as_object_mut()?;
    if let Some(gpsi) = gpsis.first() {
        obj.insert("gpsi".to_string(), serde_json::json!(gpsi));
    }
    if supis.len() > 1 {
        obj.insert("additionalSupis".to_string(), serde_json::json!(supis[1..]));
    }
    if gpsis.len() > 1 {
        obj.insert("additionalGpsis".to_string(), serde_json::json!(gpsis[1..]));
    }
    Some(result)
}

// ---------------------------------------------------------------------------
// Nudm_PP — Parameter Provision (#85, TS 29.503 §5.6)
// ---------------------------------------------------------------------------

/// The UDR `subscription-data` resource holding an AF's provisioned parameters.
fn pp_data_store_resource(af_instance_id: &str) -> String {
    format!("pp-data-store/{af_instance_id}")
}

/// Map a UDR read of a provisioning resource onto the Nudm_PP response.
fn pp_read_response(
    ue_id: &str,
    resource: &str,
    result: Result<SbiResponse, String>,
) -> SbiResponse {
    match result {
        Ok(resp) if resp.is_success() => {
            let body = resp.http.content.unwrap_or_else(|| "{}".to_string());
            SbiResponse::with_status(200).with_body(body, "application/json")
        }
        Ok(resp) if resp.status == 404 => send_problem(
            404,
            "DATA_NOT_FOUND",
            &format!("No {resource} provisioned for this UE"),
        ),
        Ok(resp) => {
            log::error!(
                "[{ue}] UDR {resource} GET returned {}",
                resp.status,
                ue = log_ue(ue_id)
            );
            crate::upstream::failed("UDR", Some(resp.status))
        }
        Err(e) => {
            log::warn!("[{ue}] UDR {resource} GET failed: {e}", ue = log_ue(ue_id));
            crate::upstream::failed("UDR", None)
        }
    }
}

/// `GET /nudm-pp/v1/{ueId}/pp-data` — Nudm_PP GetPPData (TS 29.503 §5.6.2.3).
pub async fn handle_get_pp_data(ue_id: &str) -> SbiResponse {
    log::info!("Get PP Data: {ue}", ue = log_ue(ue_id));
    pp_read_response(
        ue_id,
        "pp-data",
        crate::udm_nudr_dr_send_subscription_data_get(ue_id, "pp-data").await,
    )
}

/// `PATCH /nudm-pp/v1/{ueId}/pp-data` — Nudm_PP Update (TS 29.503 §5.6.2.2).
///
/// The provisioned parameters belong in the UDR, not in UDM memory: an AF
/// provisions them once and every later subscription read must see them, so a
/// UDM-local copy would be lost on restart and invisible to a second UDM.
pub async fn handle_update_pp_data(ue_id: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("Update PP Data: {ue}", ue = log_ue(ue_id));
    let patch = match parse_request_json(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    // A `PpData` merge document or a `PatchItem[]` array are both legal here
    // (TS 29.503 §6.6.6.x); anything else cannot be applied.
    if !patch.is_object() && !patch.is_array() {
        return send_bad_request(
            "PpData patch must be an object or a PatchItem array",
            Some("INVALID_MSG_FORMAT"),
        );
    }
    match crate::udm_nudr_dr_send_subscription_data_patch(ue_id, "pp-data", &patch).await {
        Ok(resp) if resp.is_success() => SbiResponse::with_status(204),
        Ok(resp) if resp.status == 404 => send_problem(
            404,
            "USER_NOT_FOUND",
            "No subscription data to provision for this UE",
        ),
        Ok(resp) => {
            log::error!(
                "[{ue}] UDR pp-data PATCH returned {}",
                resp.status,
                ue = log_ue(ue_id)
            );
            crate::upstream::failed("UDR", Some(resp.status))
        }
        Err(e) => {
            log::warn!("[{ue}] UDR pp-data PATCH failed: {e}", ue = log_ue(ue_id));
            crate::upstream::failed("UDR", None)
        }
    }
}

/// `PUT /nudm-pp/v1/{ueId}/pp-data-store/{afInstanceId}` — Create PP Data Entry.
pub async fn handle_create_pp_data_entry(
    ue_id: &str,
    af_instance_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    log::info!(
        "Create PP Data Entry: {ue} af={af_instance_id}",
        ue = log_ue(ue_id)
    );
    let body = match parse_request_json(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    if !body.is_object() {
        return send_bad_request(
            "PpDataEntry must be a JSON object",
            Some("INVALID_MSG_FORMAT"),
        );
    }
    let resource = pp_data_store_resource(af_instance_id);
    match crate::udm_nudr_dr_send_subscription_data_put(ue_id, &resource, &body).await {
        Ok(resp) if resp.is_success() => {
            // 201 on create, 204 on replace: the UDR distinguishes them and the
            // consumer needs the Location of a resource it just created.
            if resp.status == 201 {
                SbiResponse::with_status(201).with_header(
                    "Location",
                    format!("/nudm-pp/v1/{ue_id}/pp-data-store/{af_instance_id}"),
                )
            } else {
                SbiResponse::with_status(204)
            }
        }
        Ok(resp) => {
            log::error!(
                "[{ue}] UDR {resource} PUT returned {}",
                resp.status,
                ue = log_ue(ue_id)
            );
            crate::upstream::failed("UDR", Some(resp.status))
        }
        Err(e) => {
            log::warn!("[{ue}] UDR {resource} PUT failed: {e}", ue = log_ue(ue_id));
            crate::upstream::failed("UDR", None)
        }
    }
}

/// `GET /nudm-pp/v1/{ueId}/pp-data-store/{afInstanceId}` — Get PP Data Entry.
pub async fn handle_get_pp_data_entry(ue_id: &str, af_instance_id: &str) -> SbiResponse {
    let resource = pp_data_store_resource(af_instance_id);
    pp_read_response(
        ue_id,
        &resource,
        crate::udm_nudr_dr_send_subscription_data_get(ue_id, &resource).await,
    )
}

/// `DELETE /nudm-pp/v1/{ueId}/pp-data-store/{afInstanceId}` — Delete PP Data
/// Entry.
pub async fn handle_delete_pp_data_entry(ue_id: &str, af_instance_id: &str) -> SbiResponse {
    log::info!(
        "Delete PP Data Entry: {ue} af={af_instance_id}",
        ue = log_ue(ue_id)
    );
    let resource = pp_data_store_resource(af_instance_id);
    match crate::udm_nudr_dr_send_subscription_data_delete(ue_id, &resource).await {
        Ok(resp) if resp.is_success() => SbiResponse::with_status(204),
        Ok(resp) if resp.status == 404 => send_problem(
            404,
            "DATA_NOT_FOUND",
            "No provisioned entry for this AF instance",
        ),
        Ok(resp) => {
            log::error!(
                "[{ue}] UDR {resource} DELETE returned {}",
                resp.status,
                ue = log_ue(ue_id)
            );
            crate::upstream::failed("UDR", Some(resp.status))
        }
        Err(e) => {
            log::warn!(
                "[{ue}] UDR {resource} DELETE failed: {e}",
                ue = log_ue(ue_id)
            );
            crate::upstream::failed("UDR", None)
        }
    }
}

// ---------------------------------------------------------------------------
// Nudm_MT — QueryUeInfo (#85, TS 29.503 §5.10.2.2)
// ---------------------------------------------------------------------------

/// The `UeInfo` attributes this UDM can actually retrieve.
///
/// `tadsInfo` is the AMF's `UeContextInfo`, fetched with Namf_MT
/// ProvideDomainSelectionInfo. `userState` and `5gSrvccInfo` are NOT served:
/// `userState` is the AMF's CM/RM state, reported through Namf_EventExposure
/// rather than Namf_MT, and `5gSrvccInfo` is SRVCC subscription data no
/// provisioning path in this core populates. Deriving either from the presence
/// of a registration record would be a guess presented as a fact.
const MT_SUPPORTED_FIELDS: [&str; 1] = ["tadsInfo"];

/// `GET /nudm-mt/v1/{supi}?fields=...` — Nudm_MT QueryUeInfo.
///
/// The UDM is a proxy here: it resolves the UE's serving AMF from the stored
/// UECM registration and asks that AMF, because the requested information is the
/// AMF's, not the UDM's.
pub async fn handle_query_ue_info(supi: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("Query UE Info: {ue}", ue = log_ue(supi));

    // `fields` is a REQUIRED query parameter (TS 29.503 §6.10.3.1): without it
    // the request does not say what to retrieve.
    let fields_raw = match request.http.params.get("fields") {
        Some(v) if !v.trim().is_empty() => v.clone(),
        _ => {
            return send_problem(
                400,
                "MANDATORY_IE_MISSING",
                "QueryUeInfo requires the 'fields' query parameter",
            )
        }
    };
    let fields: Vec<&str> = fields_raw
        .split(',')
        .map(|f| f.trim())
        .filter(|f| !f.is_empty())
        .collect();
    let unsupported: Vec<&str> = fields
        .iter()
        .copied()
        .filter(|f| !MT_SUPPORTED_FIELDS.contains(f))
        .collect();
    if !unsupported.is_empty() {
        // Naming the fields is the point: a bare 501 leaves the consumer unable
        // to retry with the subset that does work.
        return send_not_implemented(&format!(
            "QueryUeInfo cannot retrieve {} (supported: {})",
            unsupported.join(", "),
            MT_SUPPORTED_FIELDS.join(", ")
        ));
    }

    // The serving AMF comes from the UE's 3GPP-access registration; a UE with no
    // registration has no AMF to ask.
    let amf_instance_id = match crate::uecm::process_amf_registration_get(
        supi,
        &crate::uecm::UdrClient::Live,
        crate::uecm::UecmAccess::ThreeGpp,
    )
    .await
    {
        resp if resp.status == 200 => resp
            .http
            .content
            .as_deref()
            .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
            .and_then(|v| {
                v.get("amfInstanceId")
                    .and_then(|i| i.as_str())
                    .map(String::from)
            }),
        resp if resp.status == 404 => {
            return send_problem(
                404,
                "CONTEXT_NOT_FOUND",
                "The UE is not registered, so no AMF can be queried",
            )
        }
        resp => return resp,
    };

    match crate::udm_amf_send_mt_ue_context_info(amf_instance_id.as_deref(), supi, "TADS").await {
        Ok(resp) if resp.is_success() => {
            let tads: serde_json::Value = resp
                .http
                .content
                .as_deref()
                .and_then(|b| serde_json::from_str(b).ok())
                .unwrap_or(serde_json::Value::Null);
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::json!({ "tadsInfo": tads }))
                .unwrap_or_else(|_| nextgcore_sbi::server::send_internal_error("serialize failed"))
        }
        Ok(resp) if resp.status == 404 => send_problem(
            404,
            "CONTEXT_NOT_FOUND",
            "The serving AMF holds no context for this UE",
        ),
        Ok(resp) => {
            log::error!("[{ue}] Namf_MT returned {}", resp.status, ue = log_ue(supi));
            crate::upstream::failed("AMF", Some(resp.status))
        }
        Err(e) => {
            log::warn!("[{ue}] Namf_MT request failed: {e}", ue = log_ue(supi));
            crate::upstream::failed("AMF", None)
        }
    }
}

// UE Context Management handlers

/// Parse a request body as JSON, or return the ProblemDetails response.
pub(crate) fn parse_request_json(
    request: &SbiRequest,
) -> Result<serde_json::Value, Box<SbiResponse>> {
    let body = match &request.http.content {
        Some(content) => content,
        None => {
            return Err(Box::new(send_bad_request(
                "Missing request body",
                Some("MISSING_BODY"),
            )))
        }
    };
    serde_json::from_str(body).map_err(|e| {
        Box::new(send_bad_request(
            &format!("Invalid JSON: {e}"),
            Some("INVALID_JSON"),
        ))
    })
}

/// Route the `nudm-uecm` `.../registrations[/...]` resource tree
/// (TS 29.503 §6.2.3).
///
/// Split out of [`udm_sbi_route`] because the tree is two segments deep with
/// six sibling resources, and each of `amf-3gpp-access` and
/// `amf-non-3gpp-access` carries PUT/PATCH/GET plus a custom operation. The
/// access is resolved ONCE here, from the path, and handed to the UECM
/// processors — the router is the only place that knows a resource name.
async fn route_uecm_registrations(
    supi: &str,
    parts: &[&str],
    method: &str,
    request: &SbiRequest,
    uri: &str,
) -> SbiResponse {
    use crate::uecm::UecmAccess;

    let sub = parts.get(4).copied().unwrap_or("");
    let tail = parts.get(5).copied().unwrap_or("");

    if uecm_allowed_methods(parts).is_none() {
        return unmatched(None, method, uri);
    }

    // Before the body or the UDR is read, so a refusal has no effect.
    if let Some((nf_type, what)) = uecm_writer(parts, method) {
        let refused = crate::consumer_gate::registration_refusal(request, nf_type, what).await;
        if let Some(refused) = refused {
            return refused;
        }
    }

    // amf-3gpp-access / amf-non-3gpp-access (+ the dereg-amf custom operation).
    if let Some(access) = UecmAccess::from_amf_resource(sub) {
        // POST .../{amf-resource}/dereg-amf — TS 29.503 §5.3.2.9.2.
        if tail == "dereg-amf" {
            if method != "POST" {
                return unmatched(uecm_allowed_methods(parts), method, uri);
            }
            return Box::pin(handle_dereg_amf(supi, request)).await;
        }
        if !tail.is_empty() {
            // pei-update / roaming-info-update and friends are not implemented.
            return send_not_implemented(&format!("{sub}/{tail} is not yet implemented"));
        }
        return match method {
            "PUT" => Box::pin(handle_amf_registration(supi, request, access)).await,
            "PATCH" => Box::pin(handle_amf_registration_update(supi, request, access)).await,
            "GET" => Box::pin(handle_amf_registration_get(supi, access)).await,
            _ => unmatched(uecm_allowed_methods(parts), method, uri),
        };
    }

    // smsf-3gpp-access / smsf-non-3gpp-access.
    if let Some(access) = UecmAccess::from_smsf_resource(sub) {
        return match method {
            "PUT" => Box::pin(handle_smsf_registration(supi, request, access)).await,
            "GET" => Box::pin(handle_smsf_registration_get(supi, access)).await,
            "DELETE" => Box::pin(handle_smsf_deregistration(supi, request, access)).await,
            _ => unmatched(uecm_allowed_methods(parts), method, uri),
        };
    }

    match sub {
        "smf-registrations" => match (method, tail.is_empty()) {
            // Collection GET -> SmfRegistrationInfo (TS 29.503 §5.3.2.5).
            ("GET", true) => Box::pin(handle_smf_registrations_get(supi)).await,
            ("GET", false) => Box::pin(handle_smf_registration_get(supi, tail)).await,
            ("PUT", false) => Box::pin(handle_smf_registration(supi, tail, request)).await,
            ("DELETE", false) => Box::pin(handle_smf_deregistration(supi, tail, request)).await,
            _ => unmatched(uecm_allowed_methods(parts), method, uri),
        },
        "ip-sm-gw" => match method {
            "PUT" => Box::pin(handle_ip_sm_gw_registration(supi, request)).await,
            "GET" => Box::pin(handle_ip_sm_gw_registration_get(supi)).await,
            "DELETE" => Box::pin(handle_ip_sm_gw_deregistration(supi)).await,
            _ => unmatched(uecm_allowed_methods(parts), method, uri),
        },
        // GET .../registrations/location -> LocationInfo (TS 29.503 §5.3.2.5).
        "location" if method == "GET" => Box::pin(handle_location_info_get(supi)).await,
        "send-routing-info-sm" if method == "POST" => {
            Box::pin(crate::sms::handle_send_routing_info(supi, request)).await
        }
        _ => unmatched(uecm_allowed_methods(parts), method, uri),
    }
}

pub async fn handle_amf_registration(
    supi: &str,
    request: &SbiRequest,
    access: crate::uecm::UecmAccess,
) -> SbiResponse {
    log::info!(
        "AMF Registration ({}): {ue}",
        access.amf_resource(),
        ue = log_ue(supi)
    );

    let reg_data = match parse_request_json(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };

    if let Some(refused) = crate::consumer_gate::not_the_registering_nf(
        request,
        &reg_data,
        "amfInstanceId",
        "AMF registration",
    ) {
        return refused;
    }

    // udmd-03 (validate) -> udmd-01 (persist to UDR) -> udmd-02 (notify old AMF).
    crate::uecm::process_amf_registration(supi, &reg_data, &crate::uecm::UdrClient::Live, access)
        .await
}

pub async fn handle_amf_registration_update(
    supi: &str,
    request: &SbiRequest,
    access: crate::uecm::UecmAccess,
) -> SbiResponse {
    log::info!(
        "AMF Registration Update ({}): {ue}",
        access.amf_resource(),
        ue = log_ue(supi)
    );

    let update_data = match parse_request_json(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };

    // udmd-05: GUAMI ownership check + UDR PATCH (or purge on purgeFlag).
    crate::uecm::process_amf_registration_update(
        supi,
        &update_data,
        request,
        &crate::uecm::UdrClient::Live,
        access,
    )
    .await
}

/// `GET .../registrations/{amf-resource}` — TS 29.503 §5.3.2.5
/// `Get3GppRegistration` / `GetNon3GppRegistration`.
pub async fn handle_amf_registration_get(
    supi: &str,
    access: crate::uecm::UecmAccess,
) -> SbiResponse {
    log::info!(
        "AMF Registration Get ({}): {ue}",
        access.amf_resource(),
        ue = log_ue(supi)
    );
    crate::uecm::process_amf_registration_get(supi, &crate::uecm::UdrClient::Live, access).await
}

/// `POST .../registrations/amf-3gpp-access/dereg-amf` — TS 29.503 §5.3.2.9.2.
pub async fn handle_dereg_amf(supi: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("AMF Deregistration (dereg-amf): {ue}", ue = log_ue(supi));
    let info = match parse_request_json(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    crate::uecm::process_dereg_amf(supi, &info, &crate::uecm::UdrClient::Live).await
}

/// `PUT .../registrations/{smsf-resource}` — SMSF registration.
pub async fn handle_smsf_registration(
    supi: &str,
    request: &SbiRequest,
    access: crate::uecm::UecmAccess,
) -> SbiResponse {
    log::info!(
        "SMSF Registration ({}): {ue}",
        access.smsf_resource(),
        ue = log_ue(supi)
    );
    let reg_data = match parse_request_json(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };

    if let Some(refused) = crate::consumer_gate::not_the_registering_nf(
        request,
        &reg_data,
        "smsfInstanceId",
        "SMSF registration",
    ) {
        return refused;
    }
    crate::uecm::process_smsf_registration(supi, &reg_data, &crate::uecm::UdrClient::Live, access)
        .await
}

/// `GET .../registrations/{smsf-resource}`.
pub async fn handle_smsf_registration_get(
    supi: &str,
    access: crate::uecm::UecmAccess,
) -> SbiResponse {
    crate::uecm::process_smsf_registration_get(supi, &crate::uecm::UdrClient::Live, access).await
}

/// `DELETE .../registrations/{smsf-resource}`.
pub async fn handle_smsf_deregistration(
    supi: &str,
    request: &SbiRequest,
    access: crate::uecm::UecmAccess,
) -> SbiResponse {
    log::info!(
        "SMSF Deregistration ({}): {ue}",
        access.smsf_resource(),
        ue = log_ue(supi)
    );
    let client = crate::uecm::UdrClient::Live;
    crate::uecm::process_smsf_deregistration(supi, request, &client, access).await
}

/// `PUT .../registrations/ip-sm-gw` — IP-SM-GW registration.
pub async fn handle_ip_sm_gw_registration(supi: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("IP-SM-GW Registration: {ue}", ue = log_ue(supi));
    let reg_data = match parse_request_json(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    crate::uecm::process_ip_sm_gw_registration(supi, &reg_data, &crate::uecm::UdrClient::Live).await
}

/// `GET .../registrations/ip-sm-gw`.
pub async fn handle_ip_sm_gw_registration_get(supi: &str) -> SbiResponse {
    crate::uecm::process_ip_sm_gw_registration_get(supi, &crate::uecm::UdrClient::Live).await
}

/// `DELETE .../registrations/ip-sm-gw`.
pub async fn handle_ip_sm_gw_deregistration(supi: &str) -> SbiResponse {
    log::info!("IP-SM-GW Deregistration: {ue}", ue = log_ue(supi));
    crate::uecm::process_ip_sm_gw_deregistration(supi, &crate::uecm::UdrClient::Live).await
}

/// `GET .../registrations/location` — TS 29.503 §5.3.2.5 `GetLocationInfo`.
pub async fn handle_location_info_get(supi: &str) -> SbiResponse {
    log::info!("UECM Location Info Get: {ue}", ue = log_ue(supi));
    crate::uecm::process_location_info_get(supi, &crate::uecm::UdrClient::Live).await
}

/// `GET .../registrations/smf-registrations` — the collection form.
pub async fn handle_smf_registrations_get(supi: &str) -> SbiResponse {
    log::info!(
        "SMF Registrations Get (collection): {ue}",
        ue = log_ue(supi)
    );
    crate::uecm::process_smf_registrations_get(supi, &crate::uecm::UdrClient::Live).await
}

/// `GET .../registrations/smf-registrations/{pduSessionId}`.
pub async fn handle_smf_registration_get(supi: &str, pdu_session_id: &str) -> SbiResponse {
    crate::uecm::process_smf_registration_get(supi, pdu_session_id, &crate::uecm::UdrClient::Live)
        .await
}

pub async fn handle_smf_registration(
    supi: &str,
    pdu_session_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    log::info!(
        "SMF Registration: {ue}, PDU Session={pdu_session_id}",
        ue = log_ue(supi)
    );

    let reg_data = match parse_request_json(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };

    if let Some(refused) = crate::consumer_gate::not_the_registering_nf(
        request,
        &reg_data,
        "smfInstanceId",
        "SMF registration",
    ) {
        return refused;
    }

    // udmd-03 (validate) -> udmd-01 (persist to UDR).
    crate::uecm::process_smf_registration(
        supi,
        pdu_session_id,
        &reg_data,
        &crate::uecm::UdrClient::Live,
    )
    .await
}

pub async fn handle_smf_deregistration(
    supi: &str,
    pdu_session_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    log::info!(
        "SMF Deregistration: {ue}, PDU Session={pdu_session_id}",
        ue = log_ue(supi)
    );

    // udmd-01: DELETE the per-PDU-session UDR context-data before returning 204.
    let client = crate::uecm::UdrClient::Live;
    crate::uecm::process_smf_deregistration(supi, pdu_session_id, request, &client).await
}

// Subscriber Data Management handlers

/// Split an optionally SNPN-scoped SUPI into the base SUPI and the SNPN NID.
///
/// SNPN-scoped identifiers (Rel-17, TS 23.501 §5.30 / TS 23.003) may carry the
/// Network Identifier as a `:nid-<NID>` suffix. UDR is keyed by the base SUPI,
/// so the subscription/credential lookup uses the base while the NID scopes the
/// SNPN. This is the minimal SNPN-aware lookup: it resolves the standard
/// subscription for an SNPN SUPI so registration completes. The full
/// credentials-holder model (separate SNPN credential store / external DCS per
/// TS 33.501 Annex I) is deferred.
fn split_snpn_supi(supi: &str) -> (&str, Option<&str>) {
    match supi.split_once(":nid-") {
        Some((base, nid)) => (base, Some(nid)),
        None => (supi, None),
    }
}

/// Forward SDM query parameters (TS 29.503 §5.2.2) to UDR.
///
/// udmd-08: plmn-id, dataset-names, and supported-features are passed through
/// to the Nudr_DataRepository GET so UDR can filter/scope the response.
fn sdm_query_params(request: &SbiRequest) -> std::collections::HashMap<String, String> {
    let mut params = std::collections::HashMap::new();
    for key in [
        "plmn-id",
        "dataset-names",
        "supported-features",
        "dnn",
        "snssai",
    ] {
        if let Some(v) = request.http.params.get(key) {
            params.insert(key.to_string(), v.clone());
        }
    }
    params
}

/// The `supported-features` of the consumer.
fn features_of(request: &SbiRequest) -> Option<&str> {
    let features = request.http.params.get("supported-features");
    features.map(String::as_str)
}

pub async fn handle_get_am_data(supi: &str, request: &SbiRequest) -> SbiResponse {
    let (supi, snpn_nid) = split_snpn_supi(supi);
    if let Some(nid) = snpn_nid {
        log::info!("Get AM Data: {ue} (SNPN NID={nid})", ue = log_ue(supi));
    } else {
        log::info!("Get AM Data: {ue}", ue = log_ue(supi));
    }

    // udmd-08: forward query params (plmn-id, dataset-names, supported-features).
    let params = sdm_query_params(request);
    let marks = information::marks(supi);
    let udr_result = if params.is_empty() {
        crate::udm_nudr_dr_send_provisioned_data_get(supi, "am-data", 0, 0).await
    } else {
        crate::udm_nudr_dr_send_provisioned_data_get_with_params(supi, "am-data", &params).await
    };

    match udr_result {
        Ok(udr_response) if udr_response.is_success() => {
            // Wave-6 F-04: inject a protected Steering-of-Roaming container when
            // a steering source is configured. TS 33.501 §6.14.2.1 makes
            // Nausf_SoRProtection mandatory whenever steering is sent and defines
            // NO unprotected delivery path, so the injector fail-closes (withholds
            // sorInfo) on any AUSF failure; absence of a steering source leaves the
            // UDR body byte-identical (matched-sim default-safety).
            //
            // Wave-6 F-05: symmetrically inject a protected UE-Parameters-Update
            // payload (upuInfo) when a UPU source is configured, via
            // Nausf_UPUProtection (TS 33.501 §6.15.2.1, same fail-closed rule).
            let mut response = SbiResponse::with_status(200);
            if let Some(body) = udr_response.http.content {
                let body = slice_groups::am_data_for(features_of(request), body);
                let body = information::protected_am_data(supi, body, marks).await;
                response = response.with_body(body, "application/json");
            }
            response
        }
        Ok(udr_response) => {
            log::warn!(
                "[{ue}] UDR am-data query returned status {}",
                udr_response.status,
                ue = log_ue(supi)
            );
            crate::upstream::of_a_read(udr_response.status)
        }
        Err(e) => {
            log::warn!("[{ue}] UDR am-data query failed: {e}", ue = log_ue(supi));
            crate::upstream::failed("UDR", None)
        }
    }
}

/// The TS 29.503 `DataSetName` tokens this UDM recognises, paired with the
/// `SubscriptionDataSets` member each contributes.
///
/// The tokens are the spec's, NOT the path segments. #226's acceptance criterion
/// writes `dataset-names=am-data,sm-data`, but TS 29.503's `DataSetName` enum is
/// `AM`, `SMF_SEL`, `SM`, `UEC_AMF`, … — and `udrd` already implements exactly
/// those tokens for its own combined provisioned-data GET (udrd-03,
/// `parse_dataset_names`). Following the issue's spelling would have created a
/// second, non-conformant vocabulary on the two sides of the same query parameter.
/// An unrecognised token is refused with 400 naming the accepted set, rather than
/// silently dropped — a consumer that asked for a data set and got a body without
/// it would otherwise read the absence as "this subscriber has none".
const SDM_DATA_SET_NAMES: [&str; 5] = ["AM", "SMF_SEL", "SM", "UEC_AMF", "UEC_SMF"];

/// `GET /nudm-sdm/v2/{supi}[?dataset-names=…]` — GetSupiInfo / Retrieval of
/// Multiple Data Sets (TS 29.503 §5.2.2.2.9), answering `SubscriptionDataSets`.
///
/// The provisioned data sets are fetched with ONE combined UDR read rather than a
/// per-data-set fan-out, because `udrd` already implements the same
/// `dataset-names` filtering and member naming (udrd-03). Re-implementing the
/// fan-out here would have made two places decide which member name a data set
/// contributes, and they would eventually disagree.
///
/// `UEC_AMF` and `UEC_SMF` are merged in separately: they live under the UDR's
/// `context-data`, not `provisioned-data`, so the combined read cannot supply them.
pub async fn handle_get_subscription_data_sets(supi: &str, request: &SbiRequest) -> SbiResponse {
    log::info!(
        "Get SubscriptionDataSets (multi-data-set): {ue}",
        ue = log_ue(supi)
    );

    let raw = request.http.params.get("dataset-names").cloned();
    let requested: Option<Vec<String>> = match raw.as_deref() {
        None => None,
        Some(raw) => {
            let names: Vec<String> = raw
                .split(',')
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .collect();
            if names.is_empty() {
                return send_bad_request(
                    "dataset-names was present but named no data set",
                    Some("MANDATORY_QUERY_PARAM_INCORRECT"),
                );
            }
            if let Some(unknown) = names
                .iter()
                .find(|n| !SDM_DATA_SET_NAMES.contains(&n.as_str()))
            {
                return send_bad_request(
                    &format!(
                        "unsupported dataset-names value {unknown:?}; this UDM serves {}",
                        SDM_DATA_SET_NAMES.join(", ")
                    ),
                    Some("MANDATORY_QUERY_PARAM_INCORRECT"),
                );
            }
            Some(names)
        }
    };
    let wants = |name: &str| -> bool {
        requested
            .as_ref()
            .is_none_or(|names| names.iter().any(|n| n == name))
    };

    let mut sets = serde_json::Map::new();

    // The provisioned subset, in one read. `udrd` returns the requested members
    // already keyed by their `SubscriptionDataSets` names.
    let provisioned: Vec<&str> = ["AM", "SMF_SEL", "SM"]
        .into_iter()
        .filter(|n| wants(n))
        .collect();
    if !provisioned.is_empty() {
        let mut params = std::collections::HashMap::new();
        // Always explicit, even when the consumer sent no filter: this UDM serves a
        // subset of the data sets udrd might grow, so forwarding "everything" would
        // silently start returning members this UDM has not agreed to serve.
        params.insert("dataset-names".to_string(), provisioned.join(","));
        let marks = information::marks(supi);
        match crate::udm_nudr_dr_send_provisioned_data_get_with_params(supi, "", &params).await {
            Ok(resp) if resp.is_success() => {
                let body = resp.http.content.as_deref().unwrap_or_default();
                match serde_json::from_str(body) {
                    Ok(serde_json::Value::Object(map)) => {
                        sets.extend(map);
                        // #2790: as in `handle_get_am_data`.
                        if let Some(am_data) = sets.get("amData") {
                            let features = features_of(request);
                            let body = slice_groups::am_data_for(features, am_data.to_string());
                            let body = information::protected_am_data(supi, body, marks).await;
                            sets.insert(
                                "amData".to_string(),
                                serde_json::from_str(&body).unwrap_or_default(),
                            );
                        }
                    }
                    _ => {
                        log::error!(
                            "[{ue}] UDR combined provisioned-data is not an object",
                            ue = log_ue(supi)
                        );
                        return crate::upstream::failed("UDR", Some(resp.status));
                    }
                }
            }
            // A subscriber the UDR does not hold is 404 for the whole request: there
            // is no partial answer to give, and 200 with an empty body would say
            // "this subscriber has no data" rather than "no such subscriber".
            Ok(resp) if resp.status == 404 => {
                return nextgcore_sbi::server::send_not_found(
                    &format!("no subscription data for {supi}"),
                    Some("DATA_NOT_FOUND"),
                );
            }
            Ok(resp) => {
                log::warn!(
                    "[{ue}] UDR combined provisioned-data returned {}",
                    resp.status,
                    ue = log_ue(supi)
                );
                return crate::upstream::failed("UDR", Some(resp.status));
            }
            Err(e) => {
                log::warn!(
                    "[{ue}] UDR combined provisioned-data query failed: {e}",
                    ue = log_ue(supi)
                );
                return crate::upstream::failed("UDR", None);
            }
        }
    }

    // `uecAmfData` comes from context-data, so it is a separate read. Absence is
    // NOT an error here: a UE with no AMF registration legitimately has no such
    // data set, and failing the whole multi-set retrieval for it would deny the
    // consumer the members that are available. A read that failed is (#3163).
    if wants("UEC_AMF") {
        match crate::uecm::ue_context_in_amf_data(supi, &crate::uecm::UdrClient::Live).await {
            Ok(Some(value)) => {
                sets.insert("uecAmfData".to_string(), value);
            }
            Ok(None) => {}
            Err(unavailable) => return unavailable,
        }
    }
    if wants("UEC_SMF") {
        match ue_context_in_smf_data(supi, !provisioned.is_empty()).await {
            Ok(value) => {
                sets.insert("uecSmfData".to_string(), value);
            }
            Err(refused) => return refused,
        }
    }

    SbiResponse::with_status(200)
        .with_json_body(&serde_json::Value::Object(sets))
        .unwrap_or_else(|_| {
            nextgcore_sbi::server::send_internal_error("failed to serialise data sets")
        })
}

/// The `UeContextInSmfData` of `supi` (#2785). It is empty for a UE without a PDU session, and
/// 404 for a subscriber that the UDR does not hold (TS 29.503 §5.2.2.2.8 step 2b), unless it
/// is `known` that the UDR does.
async fn ue_context_in_smf_data(supi: &str, known: bool) -> Result<serde_json::Value, SbiResponse> {
    let data = crate::uecm::ue_context_in_smf_data(supi, &crate::uecm::UdrClient::Live).await?;
    if known || data.as_object().is_some_and(|data| !data.is_empty()) {
        return Ok(data);
    }
    subscriber_is_known(supi).await.map(|()| data)
}

/// `Err` with the answer for the consumer when the UDR does not hold the subscriber, or
/// cannot say.
pub(crate) async fn subscriber_is_known(supi: &str) -> Result<(), SbiResponse> {
    let names = ("dataset-names".to_string(), "AM,SMF_SEL,SM".to_string());
    let params = std::collections::HashMap::from([names]);
    match crate::udm_nudr_dr_send_provisioned_data_get_with_params(supi, "", &params).await {
        Ok(resp) if resp.is_success() => Ok(()),
        Ok(resp) if resp.status == 404 => Err(nextgcore_sbi::server::send_not_found(
            "no subscription data for this SUPI",
            Some("DATA_NOT_FOUND"),
        )),
        Ok(resp) => Err(crate::upstream::failed("UDR", Some(resp.status))),
        Err(e) => {
            log::warn!(
                "[{ue}] UDR combined provisioned-data query failed: {e}",
                ue = log_ue(supi)
            );
            Err(crate::upstream::failed("UDR", None))
        }
    }
}

/// `GET /nudm-sdm/v2/{supi}/ue-context-in-smf-data` (#2785).
async fn handle_get_ue_context_in_smf_data(supi: &str) -> SbiResponse {
    log::info!("Get UE context in SMF data: {ue}", ue = log_ue(supi));
    match ue_context_in_smf_data(supi, false).await {
        Ok(data) => SbiResponse::with_status(200)
            .with_json_body(&data)
            .unwrap_or_else(|_| nextgcore_sbi::server::send_internal_error("serialize failed")),
        Err(refused) => refused,
    }
}

/// `GET /nudm-sdm/v2/{supi}/ue-context-in-amf-data` (#226 criterion 2).
///
/// 404 `DATA_NOT_FOUND` when the UE has no AMF registration — the data set does
/// not exist for that UE, which is different from the operation not existing.
pub async fn handle_get_ue_context_in_amf_data(supi: &str, _request: &SbiRequest) -> SbiResponse {
    log::info!("Get UE context in AMF data: {ue}", ue = log_ue(supi));
    let stored = crate::uecm::ue_context_in_amf_data(supi, &crate::uecm::UdrClient::Live).await;
    match stored {
        Err(unavailable) => unavailable,
        Ok(Some(value)) => SbiResponse::with_status(200)
            .with_json_body(&value)
            .unwrap_or_else(|_| {
                nextgcore_sbi::server::send_internal_error("failed to serialise uecAmfData")
            }),
        Ok(None) => nextgcore_sbi::server::send_not_found(
            &format!("no ue-context-in-amf-data for {supi}"),
            Some("DATA_NOT_FOUND"),
        ),
    }
}

/// The remaining TS 29.503 per-SUPI SDM data sets, as UDR read-throughs (#226
/// criterion 3).
///
/// Deliberately NOT a 501. Whether a data set exists for a subscriber is the data
/// layer's answer, and routing the read means this UDM reports what the UDR says
/// rather than a status the router invented. `udrd` currently serves three
/// provisioned data sets, so the rest relay its 404 as `DATA_NOT_FOUND` — a
/// derived answer that starts returning data the moment udrd grows a source,
/// with no change here.
pub async fn handle_get_sdm_data_set(
    supi: &str,
    resource: &str,
    request: &SbiRequest,
) -> SbiResponse {
    log::info!("Get SDM data set {resource}: {ue}", ue = log_ue(supi));
    let params = sdm_query_params(request);
    let udr_result = if params.is_empty() {
        crate::udm_nudr_dr_send_provisioned_data_get(supi, resource, 0, 0).await
    } else {
        crate::udm_nudr_dr_send_provisioned_data_get_with_params(supi, resource, &params).await
    };
    match udr_result {
        Ok(resp) if resp.is_success() => {
            let mut response = SbiResponse::with_status(200);
            if let Some(body) = resp.http.content {
                response = response.with_body(body, "application/json");
            }
            response
        }
        Ok(resp) if resp.status == 404 => nextgcore_sbi::server::send_not_found(
            &format!("no {resource} for {supi}"),
            Some("DATA_NOT_FOUND"),
        ),
        Ok(resp) => {
            log::warn!(
                "[{ue}] UDR {resource} query returned status {}",
                resp.status,
                ue = log_ue(supi)
            );
            crate::upstream::of_a_read(resp.status)
        }
        Err(e) => {
            log::warn!("[{ue}] UDR {resource} query failed: {e}", ue = log_ue(supi));
            crate::upstream::failed("UDR", None)
        }
    }
}

/// #2260: `GET /nudm-sdm/v2/{ueId}/lcs-privacy-data` (TS 29.503), relayed to
/// the UDR's `subscription-data/{ueId}/lcs-privacy-data` (TS 29.505). `{ueId}`
/// is a SUPI or a GPSI; the NEF reads a UE's Ranging/SL privacy profile by its
/// GPSI before it lets an AF provision that GPSI's UE ID mapping.
pub async fn handle_get_lcs_privacy_data(ue_id: &str) -> SbiResponse {
    let request = SbiRequest::get(format!(
        "/nudr-dr/v2/subscription-data/{ue_id}/lcs-privacy-data"
    ));
    match crate::sbi_path::udm_sbi_discover_and_send_nudr_dr(0, 0, request).await {
        Ok(resp) if resp.is_success() => {
            let mut response = SbiResponse::with_status(200);
            if let Some(body) = resp.http.content {
                response = response.with_body(body, "application/json");
            }
            response
        }
        Ok(resp) if resp.status == 404 => nextgcore_sbi::server::send_not_found(
            &format!("no lcs-privacy-data for {ue_id}"),
            Some("DATA_NOT_FOUND"),
        ),
        Ok(resp) => crate::upstream::of_a_read(resp.status),
        Err(e) => {
            log::warn!(
                "[{ue}] UDR lcs-privacy-data query failed: {e}",
                ue = log_ue(ue_id)
            );
            crate::upstream::failed("UDR", None)
        }
    }
}

/// `GET /nudm-sdm/v2/{supi}/uc-data` (TS 29.503 §5.2.2.2.24, #3355), relayed with its
/// `uc-purpose` to the UDR's `subscription-data/{ueId}/uc-data` (TS 29.505 §5.2.51).
pub async fn handle_get_uc_data(supi: &str, consumer_request: &SbiRequest) -> SbiResponse {
    let mut request = SbiRequest::get(crate::sdm_udr::udr_data_path(supi, "uc-data"));
    if let Some(purpose) = consumer_request.http.params.get("uc-purpose") {
        if purpose.is_empty() {
            return send_bad_request(
                "uc-purpose names no purpose",
                Some("OPTIONAL_QUERY_PARAM_INCORRECT"),
            );
        }
        request = request.with_param("uc-purpose", purpose);
    }
    let failed = |answered| crate::upstream::failed("UDR", answered);
    match crate::sbi_path::udm_sbi_discover_and_send_nudr_dr(0, 0, request).await {
        Ok(resp) if resp.status == 200 => match resp.http.content {
            Some(body) => SbiResponse::with_status(200).with_body(body, "application/json"),
            None => failed(Some(200)),
        },
        Ok(resp) if resp.status == 404 => {
            let problem = resp.http.content.as_deref().unwrap_or_default();
            let problem = serde_json::from_str::<serde_json::Value>(problem).unwrap_or_default();
            let cause = match problem["cause"].as_str() {
                Some("USER_NOT_FOUND") => "USER_NOT_FOUND",
                _ => "DATA_NOT_FOUND",
            };
            nextgcore_sbi::server::send_not_found("no user consent data for this UE", Some(cause))
        }
        Ok(resp) => {
            log::warn!("The UDR answered {} for the user consent", resp.status);
            failed(Some(resp.status))
        }
        Err(e) => {
            log::warn!("The user consent could not be read from the UDR: {e}");
            failed(None)
        }
    }
}

pub async fn handle_get_smf_select_data(supi: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("Get SMF Select Data: {ue}", ue = log_ue(supi));

    // udmd-08: forward query params to UDR.
    let params = sdm_query_params(request);
    let udr_result = if params.is_empty() {
        crate::udm_nudr_dr_send_provisioned_data_get(supi, "smf-selection-subscription-data", 0, 0)
            .await
    } else {
        crate::udm_nudr_dr_send_provisioned_data_get_with_params(
            supi,
            "smf-selection-subscription-data",
            &params,
        )
        .await
    };

    match udr_result {
        Ok(udr_response) if udr_response.is_success() => {
            let mut response = SbiResponse::with_status(200);
            if let Some(body) = udr_response.http.content {
                response = response.with_body(body, "application/json");
            }
            response
        }
        Ok(udr_response) => {
            log::warn!(
                "[{ue}] UDR smf-select query returned status {}",
                udr_response.status,
                ue = log_ue(supi)
            );
            crate::upstream::of_a_read(udr_response.status)
        }
        Err(e) => {
            log::warn!("[{ue}] UDR smf-select query failed: {e}", ue = log_ue(supi));
            crate::upstream::failed("UDR", None)
        }
    }
}

/// The session management subscription data of the slice and the DNN asked for (TS 29.503
/// §5.2.2.2.5), 404 when the subscription has none (#2786).
pub async fn handle_get_sm_data(supi: &str, request: &SbiRequest) -> SbiResponse {
    let param = |name: &str| request.http.params.get(name).cloned();
    let filter = match crate::sm_data::SmDataFilter::new(param) {
        Ok(filter) => filter,
        Err(name) => {
            // TS 29.500 Table 5.2.7.2-1.
            let detail = format!("the query parameter {name} is not of its type");
            return send_bad_request(&detail, Some("OPTIONAL_QUERY_PARAM_INCORRECT"));
        }
    };

    // udmd-08: forward query params (dnn, snssai, plmn-id, supported-features).
    let params = sdm_query_params(request);
    let udr_result = if params.is_empty() {
        crate::udm_nudr_dr_send_provisioned_data_get(supi, "sm-data", 0, 0).await
    } else {
        crate::udm_nudr_dr_send_provisioned_data_get_with_params(supi, "sm-data", &params).await
    };

    match udr_result {
        Ok(udr_response) if udr_response.is_success() => {
            let content = udr_response.http.content.unwrap_or_default();
            let Ok(sm_data) = serde_json::from_str::<serde_json::Value>(&content) else {
                log::warn!("the UDR's sm-data is not JSON");
                return crate::upstream::failed("UDR", Some(udr_response.status));
            };
            let asked = filter.apply(&sm_data);
            if asked.as_array().is_some_and(Vec::is_empty) {
                let detail = "no session management subscription data for this slice and DNN";
                return send_problem(404, "DATA_NOT_FOUND", detail);
            }
            SbiResponse::with_status(200).with_body(asked.to_string(), "application/json")
        }
        Ok(udr_response) => {
            log::warn!(
                "[{ue}] UDR sm-data query returned status {}",
                udr_response.status,
                ue = log_ue(supi)
            );
            crate::upstream::of_a_read(udr_response.status)
        }
        Err(e) => {
            log::warn!("[{ue}] UDR sm-data query failed: {e}", ue = log_ue(supi));
            crate::upstream::failed("UDR", None)
        }
    }
}

pub async fn handle_get_nssai(supi: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("Get NSSAI: {ue}", ue = log_ue(supi));

    // Query UDR for am-data which contains NSSAI
    match crate::udm_nudr_dr_send_provisioned_data_get(supi, "am-data", 0, 0).await {
        Ok(udr_response) if udr_response.is_success() => {
            // Extract NSSAI from am-data response
            if let Some(body) = &udr_response.http.content {
                if let Ok(am_data) = serde_json::from_str::<serde_json::Value>(body) {
                    if let Some(nssai) = am_data.get("nssai") {
                        let nssai = slice_groups::nssai_for(features_of(request), nssai);
                        return SbiResponse::with_status(200)
                            .with_json_body(&nssai)
                            .unwrap_or_else(|_| SbiResponse::with_status(200));
                    }
                }
            }
            SbiResponse::with_status(200)
        }
        Ok(udr_response) => {
            log::warn!(
                "[{ue}] UDR nssai query returned status {}",
                udr_response.status,
                ue = log_ue(supi)
            );
            crate::upstream::of_a_read(udr_response.status)
        }
        Err(e) => {
            log::warn!("[{ue}] UDR nssai query failed: {e}", ue = log_ue(supi));
            crate::upstream::failed("UDR", None)
        }
    }
}

/// #1865: the verified consumer the crate's tests call the subscription
/// handlers as, so a test that creates and then manages a subscription passes
/// under both SBI profiles (`production` refuses an anonymous create).
#[cfg(test)]
pub(crate) const TEST_CONSUMER_1865: &str = "c0c0c0c0-1865-4000-8000-0000000000c0";

/// `request` as [`TEST_CONSUMER_1865`], unless it already names a verified
/// identity.
#[cfg(test)]
pub(crate) fn as_test_consumer(request: &SbiRequest) -> SbiRequest {
    let mut r = request.clone();
    if r.peer_cert_nf_instance_id.is_none() && r.oauth2_subject.is_none() {
        r.oauth2_subject = Some(TEST_CONSUMER_1865.to_string());
    }
    r
}

pub async fn handle_sdm_subscribe(supi: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("SDM Subscribe: {ue}", ue = log_ue(supi));
    // #1865: bound to the consumer's verified identity, refused before anything is read or stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(request, "SDM Subscribe")
    {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };

    let sub_data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    let nf_instance_id = sub_data
        .get("nfInstanceId")
        .and_then(|v| v.as_str())
        .map(String::from);
    let callback_reference = sub_data
        .get("callbackReference")
        .and_then(|v| v.as_str())
        .map(String::from);
    let monitored_resource_uris: Vec<String> = sub_data
        .get("monitoredResourceUris")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    // #83: nfInstanceId, callbackReference and monitoredResourceUris are
    // mandatory in SdmSubscription (TS 29.503 §6.1.6.2.x). This handler used to
    // accept a body missing all three and answer 201 — so a consumer with a bug
    // in its subscribe request got a subscription id back, monitored nothing,
    // and had no way to tell. `nudm_handler.rs` already had these very checks;
    // nothing routed to them.
    //
    // An EMPTY monitoredResourceUris is refused as well as an absent one: the
    // spec's minItems is 1, and an empty list is the shape a consumer produces
    // when its own resource list came out empty — which is a bug to surface, not
    // a whole-UE subscription to infer.
    for (value_is_present, ie) in [
        (nf_instance_id.is_some(), "nfInstanceId"),
        (callback_reference.is_some(), "callbackReference"),
        (!monitored_resource_uris.is_empty(), "monitoredResourceUris"),
    ] {
        if !value_is_present {
            log::warn!(
                "SDM Subscribe for {ue} is missing {ie}; refusing",
                ue = log_ue(supi)
            );
            return send_bad_request(
                &format!("SdmSubscription is missing mandatory {ie}"),
                Some("MANDATORY_IE_MISSING"),
            );
        }
    }

    if let Some(Err(why)) = callback_reference.as_deref().map(CallbackUri::new) {
        let detail = format!("callbackReference is {why}");
        return send_bad_request(&detail, Some("MANDATORY_IE_INCORRECT"));
    }

    let monitored_resource_uris = match supported_uris(supi, monitored_resource_uris) {
        Ok(uris) => uris,
        Err(refused) => return *refused,
    };

    let filter = match crate::sm_data::SdmFilter::of(&sub_data) {
        Ok(filter) => filter,
        Err(member) => {
            let detail = format!("{member} cannot be read");
            return send_bad_request(&detail, Some("OPTIONAL_IE_INCORRECT"));
        }
    };

    // #3567: after a data loss at the UDR the consumer subscribes again.
    let again = match sub_data.get("udrRestartInd") {
        None => false,
        Some(serde_json::Value::Bool(again)) => *again,
        Some(_) => {
            let detail = "udrRestartInd is not a boolean";
            return send_bad_request(detail, Some("OPTIONAL_IE_INCORRECT"));
        }
    };

    let lifetime = match sdm_lifetime(supi, nf_instance_id.as_deref(), &sub_data).await {
        Ok(lifetime) => lifetime,
        Err(refused) => return *refused,
    };

    // udmd-07: persist the subscription in the UDM context.
    let mut sub = UdmSdmSubscription::for_supi(
        supi,
        nf_instance_id.clone(),
        callback_reference.clone(),
        monitored_resource_uris.clone(),
    );
    sub.owner = owner;
    sub.filter = filter;
    sub.slice_groups = slice_groups::are_known(sub_data["supportedFeatures"].as_str());
    sub.implicit = lifetime.implicit;
    sub.expiry = lifetime.expiry;
    let subscription_id = sub.id.clone();
    let made = sub.clone();
    let of_the_udr = crate::sdm_udr::monitors_provisioned_data(&sub);
    let dropped = {
        // #1836: stored and written to the state file before the 201, so a
        // restart after the answer still serves it; neither, or both.
        let held = crate::sdm_udr::state_lock().await;
        let stored = udm_self()
            .read()
            .ok()
            .and_then(|context| context.sdm_subscription_store(sub));
        let Some(dropped) = stored else {
            // TS 29.500 Table 5.2.7.2-1: 500 INSUFFICIENT_RESOURCES.
            return send_problem(
                500,
                "INSUFFICIENT_RESOURCES",
                "the SDM subscription could not be stored",
            );
        };
        let mut recs = vec![crate::sdm_udr::Rec::Sub(&subscription_id)];
        recs.extend(dropped.iter().map(|d| crate::sdm_udr::Rec::Sub(&d.id)));
        if let Err(e) = crate::sdm_udr::persist_locked(&held, &recs).await {
            log::error!(
                "[{ue}] SDM subscription not written to the state file: {e}",
                ue = log_ue(supi)
            );
            if let Ok(context) = udm_self().read() {
                context.sdm_subscription_remove(&subscription_id);
                for back in dropped {
                    context.sdm_subscription_insert(back);
                }
            }
            return send_problem(
                500,
                "INSUFFICIENT_RESOURCES",
                "the SDM subscription could not be stored",
            );
        }
        dropped
    };
    // #1775: a subscription to provisioned data needs this UDM's leg at the UDR, and it is
    // there before the 201: no change after the 201 is missed then. This UDM knows the
    // changes of the UE's contexts itself, whatever the UDR answers.
    if !of_the_udr {
        crate::sdm_udr::spawn_reconcile(supi);
    } else if let Err(answered) = crate::sdm_udr::leg_is_made(supi).await {
        log::error!("SDM subscription refused: the UDR does not tell its changes");
        let held = crate::sdm_udr::state_lock().await;
        if let Ok(context) = udm_self().read() {
            context.sdm_subscription_remove(&subscription_id);
            for back in &dropped {
                context.sdm_subscription_insert(back.clone());
            }
        }
        let mut recs = vec![crate::sdm_udr::Rec::Sub(&subscription_id)];
        recs.extend(dropped.iter().map(|d| crate::sdm_udr::Rec::Sub(&d.id)));
        if let Err(e) = crate::sdm_udr::persist_locked(&held, &recs).await {
            log::error!("refused SDM subscription not removed from the state file: {e}");
        }
        drop(held);
        // A leg that comes too late is of no use.
        crate::sdm_udr::spawn_reconcile(supi);
        return crate::upstream::failed("UDR", answered);
    }
    crate::sdm_udr::note_dropped(&dropped);
    for other in dropped.iter().filter(|d| d.supi != supi) {
        crate::sdm_udr::spawn_reconcile(&other.supi);
    }

    if again {
        end_older_ones_of(&made).await;
    }

    let mut created = serde_json::json!({
        "subscriptionId": subscription_id,
        "nfInstanceId": nf_instance_id,
        "callbackReference": callback_reference,
        "monitoredResourceUris": monitored_resource_uris,
    });
    made.filter.tell(&mut created);
    if let Some(implicit) = sub_data.get("implicitUnsubscribe") {
        created["implicitUnsubscribe"] = implicit.clone();
    }
    if let Some(at) = lifetime.expiry {
        created["expires"] = nextgcore_sbi::datetime::epoch_to_rfc3339(at).into();
    }

    SbiResponse::with_status(201)
        .with_header(
            // TS 29.503 §6.1.1: Nudm_SDM is v2. The Location URI is what the
            // consumer will use for the subsequent DELETE, so a v1 value here
            // hands out a path the spec does not define.
            "Location",
            format!("/nudm-sdm/v2/{supi}/sdm-subscriptions/{subscription_id}"),
        )
        .with_json_body(&created)
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// #3567: `made` takes the place of the subscriptions that its consumer had for the same
/// (TS 23.527 §6.7.2 step 7: the profile is overwritten): this UDM did not lose them with the
/// UDR, and the consumer would be told each change twice.
async fn end_older_ones_of(made: &UdmSdmSubscription) {
    let same = |old: &UdmSdmSubscription| {
        let covered = |uri| made.monitored_resource_uris.contains(uri);
        old.id != made.id
            && old.owner == made.owner
            && old.nf_instance_id == made.nf_instance_id
            && old.callback_reference == made.callback_reference
            && old.monitored_resource_uris.iter().all(covered)
            && made.filter.covers(&old.filter)
    };
    let held = crate::sdm_udr::state_lock().await;
    let ended: Vec<String> = match udm_self().read() {
        Ok(context) => {
            let mut ended = Vec::new();
            for old in context.sdm_subscriptions_for_supi(&made.supi) {
                if same(&old) {
                    context.sdm_subscription_remove(&old.id);
                    ended.push(old.id);
                }
            }
            ended
        }
        Err(_) => return,
    };
    let recs: Vec<_> = ended
        .iter()
        .map(|id| crate::sdm_udr::Rec::Sub(id))
        .collect();
    if let Err(e) = crate::sdm_udr::persist_locked(&held, &recs).await {
        // A restart brings them back until the consumer ends them.
        log::error!("replaced SDM subscriptions not removed from the state file: {e}");
    }
}

/// Those of `uris` whose changes this UDM tells, which are the ones a subscription is
/// accepted for; 501 when it is none of them (#2783, TS 29.503 §5.2.2.3.2).
fn supported_uris(supi: &str, uris: Vec<String>) -> Result<Vec<String>, Box<SbiResponse>> {
    let asked = uris.len();
    let supported: Vec<String> = uris
        .into_iter()
        .filter(|uri| crate::sdm_udr::can_monitor(supi, uri))
        .collect();
    if supported.is_empty() {
        let detail = "changes of none of the monitoredResourceUris are notified";
        return Err(Box::new(send_problem(
            501,
            "UNSUPPORTED_RESOURCE_URI",
            detail,
        )));
    }
    if supported.len() < asked {
        log::info!(
            "SDM subscription to {} of {asked} resources; no change of the others is notified",
            supported.len()
        );
    }
    Ok(supported)
}

/// How long an SDM subscription lasts.
struct SdmLifetime {
    implicit: bool,
    expiry: Option<u64>,
}

/// #2770: the lifetime of the `SdmSubscription` `body` of NF `nf` (TS 29.503 Table
/// 6.1.6.2.3-1). With `implicitUnsubscribe` it lasts as long as the NF is registered
/// for the UE; an NF that is not registered is granted an expiry instead. So is a
/// request with neither member, unless its NF is registered.
async fn sdm_lifetime(
    supi: &str,
    nf: Option<&str>,
    body: &serde_json::Value,
) -> Result<SdmLifetime, Box<SbiResponse>> {
    use crate::uecm::{nf_registration, NfRegistration, UdrClient};
    let incorrect = |detail: &str| {
        Err(Box::new(send_bad_request(
            detail,
            Some("OPTIONAL_IE_INCORRECT"),
        )))
    };
    let asked = match body.get("implicitUnsubscribe") {
        None => None,
        Some(serde_json::Value::Bool(asked)) => Some(*asked),
        Some(_) => return incorrect("implicitUnsubscribe is not a boolean"),
    };
    let proposed = body.get("expires");
    let granted = match crate::context::sdm_grant_expiry(proposed, crate::context::now_unix_secs())
    {
        Ok(granted) => granted,
        Err(detail) => return incorrect(&detail),
    };
    let registration = match (asked, proposed, nf) {
        (Some(true), _, Some(nf)) | (None, None, Some(nf)) => {
            nf_registration(supi, nf, &UdrClient::Live).await
        }
        _ => NfRegistration::NotRegistered,
    };
    let implicit = match registration {
        NfRegistration::Registered => true,
        NfRegistration::NotRegistered => false,
        // Asked for, so it holds; the sweep looks again.
        NfRegistration::Unknown => asked == Some(true),
    };
    Ok(SdmLifetime {
        implicit,
        expiry: (!implicit || proposed.is_some()).then_some(granted),
    })
}

/// #2770: Nudm_SDM_ModifySubscription (TS 29.503 §5.2.2.7.2): a new `expires`, granted
/// as at the subscribe, and a new list of `monitoredResourceUris`. The answer is the
/// subscription as it is held now, with the expiry granted.
pub async fn handle_sdm_modify(
    supi: &str,
    subscription_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    let now = crate::context::now_unix_secs();
    let held = crate::sdm_udr::state_lock().await;
    let found = udm_self()
        .read()
        .ok()
        .and_then(|context| context.sdm_subscription_find_by_id(subscription_id))
        .filter(|sub| sub.supi == supi && !sub.is_expired(now));
    let Some(sub) = found else {
        return send_problem(404, "SUBSCRIPTION_NOT_FOUND", "Subscription not found");
    };
    if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
        sub.owner.as_deref(),
        request,
        "SDM ModifySubscription",
    ) {
        return refused;
    }
    let content = request.http.content.as_deref().unwrap_or_default();
    let Ok(serde_json::Value::Object(patch)) = serde_json::from_str(content) else {
        return send_bad_request("the body is not a JSON object", Some("INVALID_MSG_FORMAT"));
    };
    let fixed = ["nfInstanceId", "callbackReference", "implicitUnsubscribe"];
    if let Some(member) = fixed.iter().find(|member| patch.contains_key(**member)) {
        // TS 29.503 Table 6.1.6.2.31-1 has no such member.
        let detail = format!("{member} cannot be modified");
        return send_problem(403, "MODIFICATION_NOT_ALLOWED", &detail);
    }
    let incorrect = |detail: &str| send_bad_request(detail, Some("OPTIONAL_IE_INCORRECT"));
    let expiry = match patch.get("expires") {
        None => sub.expiry,
        proposed => match crate::context::sdm_grant_expiry(proposed, now) {
            Ok(granted) => Some(granted),
            Err(detail) => return incorrect(&detail),
        },
    };
    let monitored = match patch.get("monitoredResourceUris") {
        None => sub.monitored_resource_uris,
        Some(uris) => match serde_json::from_value::<Vec<String>>(uris.clone()) {
            Ok(uris) if !uris.is_empty() => match supported_uris(supi, uris) {
                Ok(uris) => uris,
                Err(refused) => return *refused,
            },
            _ => return incorrect("monitoredResourceUris is not a list of URIs"),
        },
    };

    let changed = udm_self().read().ok().and_then(|context| {
        context.sdm_subscription_modify(subscription_id, |sub| {
            sub.expiry = expiry;
            if patch.contains_key("expires") {
                // The expiry granted now bounds it.
                sub.unregistered_expiry = None;
            }
            sub.monitored_resource_uris = monitored;
        })
    });
    let Some((before, sub)) = changed else {
        return send_problem(404, "SUBSCRIPTION_NOT_FOUND", "Subscription not found");
    };
    // #1836: in the state file before the answer, or not changed.
    let record = [crate::sdm_udr::Rec::Sub(subscription_id)];
    if let Err(e) = crate::sdm_udr::persist_locked(&held, &record).await {
        log::error!("SDM subscription change not written to the state file: {e}");
        if let Ok(context) = udm_self().read() {
            context.sdm_subscription_modify(subscription_id, |sub| {
                sub.expiry = before.expiry;
                sub.unregistered_expiry = before.unregistered_expiry;
                sub.monitored_resource_uris = before.monitored_resource_uris;
            });
        }
        return send_problem(
            500,
            "INSUFFICIENT_RESOURCES",
            "the SDM subscription change could not be stored",
        );
    }
    drop(held);
    crate::sdm_udr::spawn_reconcile(supi);

    let mut modified = serde_json::json!({
        "subscriptionId": sub.id,
        "nfInstanceId": sub.nf_instance_id,
        "callbackReference": sub.callback_reference,
        "monitoredResourceUris": sub.monitored_resource_uris,
        "implicitUnsubscribe": sub.implicit,
    });
    sub.filter.tell(&mut modified);
    if let Some(at) = sub.ends_at() {
        modified["expires"] = nextgcore_sbi::datetime::epoch_to_rfc3339(at).into();
    }
    SbiResponse::with_status(200)
        .with_json_body(&modified)
        .unwrap_or_else(|_| SbiResponse::with_status(500))
}

pub async fn handle_sdm_unsubscribe(
    supi: &str,
    subscription_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    log::info!(
        "SDM Unsubscribe: {ue}, subscriptionId={subscription_id}",
        ue = log_ue(supi)
    );

    // udmd-07: 404 if the subscription is not found in context. #1865: nor is
    // one that belongs to another SUPI, since the resource is
    // /{supi}/sdm-subscriptions/{subscriptionId}.
    let found = {
        let ctx = udm_self();
        let guard = ctx.read().ok();
        guard
            .as_ref()
            .and_then(|c| c.sdm_subscription_find_by_id(subscription_id))
            .filter(|sub| sub.supi == supi && !sub.is_expired(crate::context::now_unix_secs()))
    };
    let Some(sub) = found else {
        return send_problem(404, "SUBSCRIPTION_NOT_FOUND", "Subscription not found");
    };
    // #1865: only the consumer that created it, checked before any side effect.
    if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
        sub.owner.as_deref(),
        request,
        "SDM Unsubscribe",
    ) {
        return refused;
    }
    // Remove it from context, and from the state file (#1836): neither, or both.
    // A removal that could not be written is undone and answered 500, as the
    // subscribe is: answering 204 would let a restart bring the subscription back,
    // and this UDM would notify a consumer that left. The consumer may retry the
    // DELETE.
    {
        let held = crate::sdm_udr::state_lock().await;
        let removed = udm_self()
            .read()
            .ok()
            .and_then(|context| context.sdm_subscription_remove(subscription_id));
        if let Err(e) =
            crate::sdm_udr::persist_locked(&held, &[crate::sdm_udr::Rec::Sub(subscription_id)])
                .await
        {
            log::error!(
                "[{ue}] SDM unsubscribe not written to the state file: {e}",
                ue = log_ue(supi)
            );
            if let (Some(sub), Ok(context)) = (removed, udm_self().read()) {
                context.sdm_subscription_insert(sub);
            }
            return send_problem(
                500,
                "INSUFFICIENT_RESOURCES",
                "the SDM unsubscribe could not be stored",
            );
        }
    }
    // #1775: the last am-data subscription of the SUPI takes the UDR leg with it.
    crate::sdm_udr::spawn_reconcile(supi);
    SbiResponse::with_status(204)
}

const UNSUPPORTED_EVENT_TYPE: &str = "UNSUPPORTED_MONITORING_EVENT_TYPE";
const UNSUPPORTED_REPORT_OPTIONS: &str = "UNSUPPORTED_MONITORING_REPORT_OPTIONS";

/// Why this UDM cannot monitor `config` for `ue_identity` (TS 29.503 Table 6.4.6.3.11-1).
/// The location comes from the serving AMF, so it is of one UE, and it is reported on each
/// change of the TA or the cell.
fn unsupported_cause(ue_identity: &str, config: &serde_json::Value) -> Option<&'static str> {
    let event = config["eventType"].as_str().unwrap_or_default();
    if !crate::notify::EE_EVENT_TYPES.contains(&event) {
        return Some(UNSUPPORTED_EVENT_TYPE);
    }
    if config["reachabilityForSmsCfg"] == "REACHABILITY_FOR_SMS_OVER_IP" {
        return Some(UNSUPPORTED_REPORT_OPTIONS);
    }
    if event != crate::notify::LOCATION {
        return None;
    }
    if ue_identity == "anyUE" {
        return Some(UNSUPPORTED_EVENT_TYPE);
    }
    let location = &config["locationReportingConfiguration"];
    let on_change = location["currentLocation"] == true
        && location["oneTime"] != true
        && ["TA_LEVEL", "CELL_LEVEL"].contains(&location["accuracy"].as_str().unwrap_or_default());
    (!on_change).then_some(UNSUPPORTED_REPORT_OPTIONS)
}

/// Take the configurations that this UDM cannot monitor out of `ee_sub`, whose
/// `monitoringConfigurations` is a valid map: the `FailedMonitoringConfiguration` of each,
/// by its referenceId. `Err`: no other one is in it (TS 29.503 Table 6.4.3.2.3.1-3, 501).
fn take_unsupported_events(
    ue_identity: &str,
    ee_sub: &mut serde_json::Value,
) -> Result<serde_json::Map<String, serde_json::Value>, Box<SbiResponse>> {
    let mut unsupported = serde_json::Map::new();
    if let Some(configs) = ee_sub["monitoringConfigurations"].as_object_mut() {
        let mut first_cause = UNSUPPORTED_EVENT_TYPE;
        for (reference_id, config) in std::mem::take(configs) {
            let Some(cause) = unsupported_cause(ue_identity, &config) else {
                configs.insert(reference_id, config);
                continue;
            };
            if unsupported.is_empty() {
                first_cause = cause;
            }
            let failed = serde_json::json!({
                "eventType": config["eventType"],
                "failedCause": cause,
            });
            unsupported.insert(reference_id, failed);
        }
        if configs.is_empty() {
            return Err(Box::new(send_problem(
                501,
                first_cause,
                &format!(
                    "this UDM reports {}; LOCATION_REPORTING of one UE, on a change of TA_LEVEL \
                     or CELL_LEVEL",
                    crate::notify::EE_EVENT_TYPES.join(", ")
                ),
            )));
        }
    }
    Ok(unsupported)
}

/// #2789: the UE an EE subscription for `ue_identity` is about, `None` for any UE. A
/// GPSI is translated at the UDR. A group is refused: its members are not known here.
async fn ee_subscribed_supi(ue_identity: &str) -> Result<Option<String>, Box<SbiResponse>> {
    let unknown = || Box::new(send_problem(404, "USER_NOT_FOUND", "no such UE"));
    if ue_identity == "anyUE" {
        return Ok(None);
    }
    if ue_identity.starts_with("extgroupid-") {
        let detail = "event exposure for a group of UEs is not supported";
        return Err(Box::new(send_problem(501, "NOT_SUPPORTED", detail)));
    }
    if !crate::notify::is_gpsi(ue_identity) {
        let supi = ["imsi-", "nai-", "gci-", "gli-"];
        let is_supi = supi.iter().any(|form| ue_identity.starts_with(form));
        return is_supi
            .then(|| Some(ue_identity.to_string()))
            .ok_or_else(unknown);
    }
    let failed = |answered: Option<u16>, why: String| {
        log::error!("EE Subscribe: UDR identity-data GET: {why}");
        Box::new(crate::upstream::failed("UDR", answered))
    };
    match crate::udm_nudr_dr_send_subscription_data_get(ue_identity, "identity-data").await {
        Ok(resp) if resp.is_success() => {
            let body = resp.http.content.as_deref().unwrap_or_default();
            let data: serde_json::Value =
                serde_json::from_str(body).map_err(|e| failed(Some(resp.status), e.to_string()))?;
            match data["supiList"][0].as_str() {
                Some(supi) => Ok(Some(supi.to_string())),
                None => Err(unknown()),
            }
        }
        Ok(resp) if [400, 404].contains(&resp.status) => Err(unknown()),
        Ok(resp) => Err(failed(Some(resp.status), format!("status {}", resp.status))),
        Err(e) => Err(failed(None, e)),
    }
}

/// #3628: put `again` in the place of the subscription that it restores, if this UDM still has
/// that. It keeps its ID, and what the AMF has for it.
async fn replace_ee_subscription(
    again: &UdmEeSubscription,
    old_id: Option<&str>,
) -> Result<Option<String>, crate::ee_state::NotWritten> {
    let find = || {
        let udm = udm_self();
        let udm = udm.read().ok()?;
        udm.ee_subscription_held(again, old_id)
    };
    let Some(held) = again.restored.then(find).flatten() else {
        return Ok(None);
    };
    let id = held.id;
    let again = UdmEeSubscription {
        id: id.clone(),
        restored: held.amf_leg.is_none(),
        ..again.clone()
    };
    Ok(crate::ee_state::update(again).await?.then_some(id))
}

/// The answer when an EE subscription has no room, or cannot be written to the state file
/// (TS 29.500 Table 5.2.7.2-1, #2788).
fn ee_not_stored() -> SbiResponse {
    let detail = "the EE subscription could not be stored";
    send_problem(500, "INSUFFICIENT_RESOURCES", detail)
}

/// Store a new EE subscription, which had `old_id` before a data loss. Returns its ID, or the
/// answer when there is no room.
async fn store_ee_subscription(
    sub: UdmEeSubscription,
    old_id: Option<&str>,
) -> Result<String, Box<SbiResponse>> {
    let Ok(Some((id, lapsed))) = crate::ee_state::store(sub, old_id).await else {
        return Err(Box::new(ee_not_stored()));
    };
    for sub in lapsed {
        crate::ee_amf::release_with(&sub, false).await;
    }
    Ok(id)
}

/// udmd#0: Nudm_EE CreateEeSubscription (TS 29.503 5.5.2.2 / 6.4).
pub async fn handle_ee_subscribe(ue_identity: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("EE Subscribe: {ue}", ue = log_ue(ue_identity));
    // #1865: bound to the consumer's verified identity, refused before anything is read or stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(request, "EE Subscribe")
    {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };
    let mut ee_sub: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };
    // #3628: whether the consumer gives a subscription again after a data loss, and which.
    let restored = match crate::uecm::Reason::of(&ee_sub) {
        Ok(reason) => reason != crate::uecm::Reason::New,
        Err(problem) => return problem.into_response(),
    };
    let old_id = match ee_sub.as_object_mut() {
        Some(members) => {
            members.retain(|member, _| !crate::uecm::REQUEST_ONLY.contains(&member.as_str()));
            members.remove("subscriptionId")
        }
        None => None,
    };
    // #2125: the expiry asked for, granted (capped) before anything is stored;
    // the granted one is what is stored and echoed (TS 29.503 §5.5.2.2.2).
    if let Err(detail) =
        crate::context::ee_grant_expiry(&mut ee_sub, crate::context::now_unix_secs())
    {
        return send_bad_request(&detail, Some("MANDATORY_IE_INCORRECT"));
    }
    // EeSubscription mandatory IEs: callbackReference + monitoringConfigurations (TS29503_Nudm_EE.yaml:472-474).
    let callback_reference = match ee_sub.get("callbackReference").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            return send_bad_request(
                "callbackReference is mandatory",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    };
    if let Err(why) = CallbackUri::new(&callback_reference) {
        let detail = format!("callbackReference is {why}");
        return send_bad_request(&detail, Some("MANDATORY_IE_INCORRECT"));
    }
    // #1438: monitoringConfigurations (M, 1..N, TS 29.503 §6.4.6.2.2) and each
    // configuration's eventType (M, §6.4.6.2.3) decide which events this
    // subscriber is sent; one check for both, shared with PATCH.
    if let Err(detail) = crate::context::ee_monitoring_configurations(&ee_sub) {
        return send_bad_request(&detail, Some("MANDATORY_IE_MISSING"));
    }
    // #2792: only what this UDM can report is subscribed.
    let unsupported = match take_unsupported_events(ue_identity, &mut ee_sub) {
        Ok(unsupported) => unsupported,
        Err(refused) => return *refused,
    };
    let supi = match ee_subscribed_supi(ue_identity).await {
        Ok(supi) => supi,
        Err(refused) => return *refused,
    };
    let mut sub = UdmEeSubscription::for_ue(ue_identity, callback_reference, ee_sub.to_string());
    sub.supi = supi;
    sub.owner = owner;
    sub.restored = restored;
    let old_id = old_id.as_ref().and_then(|id| id.as_str());
    let subscription_id = match replace_ee_subscription(&sub, old_id).await {
        Err(_) => return ee_not_stored(),
        Ok(Some(id)) => id,
        Ok(None) => match store_ee_subscription(sub, old_id.filter(|_| restored)).await {
            Ok(id) => id,
            Err(refused) => return *refused,
        },
    };
    // #1440 (TS 23.502 §4.15.3.2.3 step 3a): an AMF-detected event is subscribed
    // at the UE's serving AMF, after this answers, so the consumer's timeout is
    // never spent on the AMF; until the AMF confirms, the UDM reports it itself.
    crate::ee_amf::spawn_reconcile(&subscription_id);
    // CreatedEeSubscription requires the echoed eeSubscription (yaml:409-413).
    let mut echoed = ee_sub;
    if let Some(obj) = echoed.as_object_mut() {
        obj.insert(
            "subscriptionId".to_string(),
            serde_json::json!(subscription_id),
        );
    }
    let mut created = serde_json::json!({ "eeSubscription": echoed });
    if !unsupported.is_empty() {
        // FailedMonitoringConfiguration (TS 29.503 Table 6.4.6.2.10-1).
        created["failedMonitoringConfigs"] = unsupported.into();
    }
    SbiResponse::with_status(201)
        .with_header(
            "Location",
            format!("/nudm-ee/v1/{ue_identity}/ee-subscriptions/{subscription_id}"),
        )
        .with_json_body(&created)
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// udmd#0: Nudm_EE DeleteEeSubscription (TS 29.503 5.5.2.3).
pub async fn handle_ee_unsubscribe(
    ue_identity: &str,
    subscription_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    log::info!(
        "EE Unsubscribe: {ue}, subscriptionId={subscription_id}",
        ue = log_ue(ue_identity)
    );
    // #1865: a subscription under another ueIdentity is not this resource.
    let found = {
        let ctx = udm_self();
        let guard = ctx.read().ok();
        guard
            .as_ref()
            .and_then(|c| c.ee_subscription_find_by_id(subscription_id))
            .filter(|sub| sub.ue_identity == ue_identity)
    };
    let Some(sub) = found else {
        return send_problem(404, "NOT_FOUND", "Subscription not found");
    };
    // #2149 (R42 on #2144): a lapsed subscription no longer exists, so its
    // DELETE is 404, as its modify is. It is taken out now and its AMF leg
    // released (on its own task, #1877) rather than left for the sweep.
    if sub.is_expired(crate::context::now_unix_secs()) {
        let _ = remove_ee_subscription(subscription_id).await;
        return send_problem(404, "NOT_FOUND", "Subscription not found");
    }
    // #1865: only the consumer that created it, checked before any side effect.
    if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
        sub.owner.as_deref(),
        request,
        "EE Unsubscribe",
    ) {
        return refused;
    }
    match remove_ee_subscription(subscription_id).await {
        Ok(()) => SbiResponse::with_status(204),
        Err(_) => ee_not_stored(),
    }
}

/// Remove an EE subscription, and the one this UDM held at the AMF for it (#1440). #1877: on a
/// task of its own, so a request dropped meanwhile (the consumer went away) cannot leave the
/// AMF reporting for a subscription the UDM no longer holds; once the record is gone, nothing
/// else would release it.
async fn remove_ee_subscription(id: &str) -> Result<(), crate::ee_state::NotWritten> {
    let id = id.to_string();
    let task = tokio::spawn(async move {
        if let Some(sub) = crate::ee_state::remove(&id).await? {
            crate::ee_amf::release(&sub).await;
        }
        Ok(())
    });
    task.await.unwrap_or(Ok(()))
}

/// #2125: remove every EE subscription lapsed at `now` (its granted
/// `reportingOptions.expiry` passed) and release the subscription this UDM held
/// at the AMF for it (#1440). Returns how many were removed.
pub async fn sweep_expired_ee_subscriptions(now: u64) -> usize {
    let expired = crate::ee_state::take_expired(now).await;
    let count = expired.len();
    // #2149 (R42 on #2144), the #2128 shape, now the shared sweep (#2186):
    // releases are grouped by the AMF holding each leg, one at a time per AMF, up
    // to EE_SWEEP_MAX_AMFS AMFs at once. An AMF that fails one release (no
    // answer, a 5xx) is parked for the rest of the pass, and so is anything the
    // pass's budget does not reach: those legs go to the unsubscribe reconciler
    // at once (the records are already gone, so nothing else would release them).
    // So a blackholed AMF costs one request timeout per sweep, and the other
    // AMFs' legs are released regardless.
    //
    // #2186 (R44 minor 3): cancel-safe. The records are already gone, so a leg
    // whose release had not finished (or not started) when the pass is dropped
    // (shutdown) would be lost: `unsettled` holds every leg until its release
    // settles it (delivered or parked), and its drop parks the rest for the
    // reconciler.
    let unsettled = std::sync::Arc::new(UnsettledLegs::default());
    let items: Vec<_> = expired
        .into_iter()
        .map(|sub| {
            log::info!("EE subscription {} lapsed at its expiry; removed", sub.id);
            if let Some(leg) = &sub.amf_leg {
                unsettled.hold(&sub.id, &leg.subscription_uri);
            }
            (crate::ee_amf::leg_authority(&sub), sub)
        })
        .collect();
    let settle = unsettled.clone();
    let limits = nextgcore_sbi::sweep::SweepLimits {
        per_peer: 1,
        global: EE_SWEEP_MAX_AMFS,
        budget: EE_EXPIRY_SWEEP,
    };
    let report = nextgcore_sbi::sweep::sweep(
        limits,
        items,
        || (),
        move |_amf, sub: UdmEeSubscription, ()| {
            let settle = settle.clone();
            async move {
                let delivered = crate::ee_amf::release_with(&sub, true).await;
                settle.settled(&sub.id);
                let verdict = if delivered {
                    nextgcore_sbi::sweep::Verdict::Answered
                } else {
                    nextgcore_sbi::sweep::Verdict::PeerDown
                };
                (verdict, ())
            }
        },
    )
    .await;
    for (_, sub, _) in report.skipped {
        crate::ee_amf::release_with(&sub, false).await;
        unsettled.settled(&sub.id);
    }
    count
}

/// #2186: the AMF legs of a release sweep not yet settled (delivered or
/// parked); dropped with any left, it parks them for the unsubscribe reconciler.
#[derive(Default)]
struct UnsettledLegs(std::sync::Mutex<std::collections::HashMap<String, String>>);

impl UnsettledLegs {
    fn hold(&self, id: &str, uri: &str) {
        if let Ok(mut m) = self.0.lock() {
            m.insert(id.to_string(), uri.to_string());
        }
    }

    fn settled(&self, id: &str) {
        if let Ok(mut m) = self.0.lock() {
            m.remove(id);
        }
    }
}

impl Drop for UnsettledLegs {
    fn drop(&mut self) {
        let left: Vec<String> = match self.0.lock() {
            Ok(mut m) => m.drain().map(|(_, uri)| uri).collect(),
            Err(_) => return,
        };
        for uri in left {
            log::warn!("EE release sweep cancelled: {uri} parked for the unsubscribe reconciler");
            crate::ee_amf::park_unsubscribe(&uri);
        }
    }
}

/// #2149: at most this many AMFs are released at once in one sweep.
const EE_SWEEP_MAX_AMFS: usize = 8;

/// #2125: how often lapsed EE subscriptions are swept.
const EE_EXPIRY_SWEEP: std::time::Duration = std::time::Duration::from_secs(30);

/// #2769: end the UE contexts without an AMF registration that are not used any more.
fn release_idle_ue_contexts() {
    let ended = udm_self()
        .read()
        .map(|c| c.ue_release_idle(crate::context::UNREGISTERED_IDLE))
        .unwrap_or(0);
    if ended > 0 {
        log::info!("{ended} idle UE contexts without an AMF registration ended");
    }
}

/// #2125: sweep lapsed EE subscriptions every [`EE_EXPIRY_SWEEP`], and the idle UE
/// contexts (#2769).
fn spawn_ee_expiry_sweep() {
    tokio::spawn(async {
        let mut tick = tokio::time::interval(EE_EXPIRY_SWEEP);
        tick.tick().await;
        loop {
            tick.tick().await;
            release_idle_ue_contexts();
            let now = crate::context::now_unix_secs();
            crate::sdm_udr::sweep(now, &crate::uecm::UdrClient::Live).await;
            sweep_expired_ee_subscriptions(now).await;
        }
    });
}

/// Nudm_EE UpdateEeSubscription (TS 29.503 §5.5.2.4.2).
///
/// #83: this used to answer 204 and discard the patch, so a consumer could
/// "modify" `monitoringConfigurations` forever while the stored subscription
/// never changed — subscription lifecycle management that reports success and
/// diverges from state.
pub async fn handle_ee_modify(
    ue_identity: &str,
    subscription_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    log::info!(
        "EE Modify: {ue}, subscriptionId={subscription_id}",
        ue = log_ue(ue_identity)
    );

    let Some(mut sub) = ({
        let ctx = udm_self();
        let guard = ctx.read().ok();
        guard
            .as_ref()
            .and_then(|c| c.ee_subscription_find_by_id(subscription_id))
            // #1865: a subscription under another ueIdentity is not this resource.
            .filter(|sub| sub.ue_identity == ue_identity)
            // #2125: nor is one that has lapsed; a refresh after the expiry
            // finds it gone (the sweep releases it).
            .filter(|sub| !sub.is_expired(crate::context::now_unix_secs()))
    }) else {
        return send_problem(404, "NOT_FOUND", "Subscription not found");
    };
    // #1865: only the consumer that created it, checked before the body is read.
    if let Some(refused) =
        nextgcore_sbi::owner_binding::refuse_non_owner(sub.owner.as_deref(), request, "EE Modify")
    {
        return refused;
    }

    let Some(body) = request.http.content.as_deref() else {
        return send_bad_request("Missing request body", Some("MISSING_BODY"));
    };
    let patch: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    let mut stored: serde_json::Value = match serde_json::from_str(&sub.raw) {
        Ok(v) => v,
        Err(e) => {
            log::error!("Stored EeSubscription {subscription_id} is not valid JSON: {e}");
            return send_problem(500, "INTERNAL_ERROR", "stored subscription is corrupt");
        }
    };

    let before = stored["monitoringConfigurations"].clone();
    if let Err(detail) = apply_ee_patch(&mut stored, &patch) {
        return send_bad_request(&detail, Some("INVALID_MSG_FORMAT"));
    }
    // #2125: a patched expiry (the consumer's refresh) is granted, capped, as on
    // create; nothing is stored when it is refused.
    // #2149 (R42 on #2144): what the patch asked for, to tell a shortened grant.
    let asked = crate::context::ee_requested_expiry(&stored).ok().flatten();
    let granted =
        match crate::context::ee_grant_expiry(&mut stored, crate::context::now_unix_secs()) {
            Ok(granted) => granted,
            Err(detail) => return send_bad_request(&detail, Some("MANDATORY_IE_INCORRECT")),
        };

    // The callbackReference is cached alongside the raw body, so a patch that
    // changes it must update both or the next notification goes to the old URI.
    if let Some(cb) = stored.get("callbackReference").and_then(|v| v.as_str()) {
        if let (true, Err(why)) = (cb != sub.callback_reference, CallbackUri::new(cb)) {
            let detail = format!("callbackReference is {why}");
            return send_bad_request(&detail, Some("MANDATORY_IE_INCORRECT"));
        }
        sub.callback_reference = cb.to_string();
    }
    // #1438: the monitored event types are cached too, so a patched
    // monitoringConfigurations must re-derive them, and must stay valid. The
    // patch leaves a mandatory IE missing, so the cause is the one create uses
    // for the same body, MANDATORY_IE_MISSING (400, TS 29.500 §5.2.7.2).
    // §5.5.2.5.2 offers 403 for a modification that "cannot be accepted"; a
    // patch whose result is malformed is a protocol error rather than a policy
    // refusal, so 400 is kept and create and PATCH answer alike.
    if let Err(detail) = crate::context::ee_monitoring_configurations(&stored) {
        return send_bad_request(&detail, Some("MANDATORY_IE_MISSING"));
    }
    // #2792: as on create. A configuration that cannot be monitored stays as it was.
    let unsupported = match take_unsupported_events(ue_identity, &mut stored) {
        Ok(unsupported) => unsupported,
        Err(refused) => return *refused,
    };
    for reference_id in unsupported.keys() {
        if let Some(config) = before.get(reference_id) {
            stored["monitoringConfigurations"][reference_id] = config.clone();
        }
    }
    sub.set_raw(stored.to_string());

    match crate::ee_state::update(sub).await {
        Ok(true) => {}
        Ok(false) => return send_problem(404, "NOT_FOUND", "Subscription not found"),
        Err(_) => return ee_not_stored(),
    }
    // #1440: the patch may add or drop an AMF-detected event, or move the
    // callback the AMF notifies. #2149: or move the expiry its AMF leg carries.
    crate::ee_amf::spawn_reconcile(subscription_id);
    ee_modify_answer(asked, granted, unsupported.iter())
}

/// #2149 (R42 on #2144): the answer to a Nudm_EE modify. 204 when the patch was
/// applied as asked. When the UDM granted a shorter expiry than the patch asked
/// for (its lifetime cap), 200 with a TS 29.571 `PatchResult` (the TS 29.503
/// UpdateEeSubscription 200 body) whose ReportItem names
/// `/reportingOptions/expiry` and, as its `reason`, the granted DateTime: the
/// patch was only partly applied, and a consumer refreshing on its own
/// schedule must learn when the subscription now lapses. So is a configuration in
/// `unsupported`, by its referenceId, that was not taken (#2792).
fn ee_modify_answer<'a>(
    asked: Option<u64>,
    granted: Option<u64>,
    unsupported: impl Iterator<Item = (&'a String, &'a serde_json::Value)>,
) -> SbiResponse {
    let mut report: Vec<serde_json::Value> = unsupported
        .map(|(reference_id, failed)| {
            serde_json::json!({
                "path": format!("/monitoringConfigurations/{reference_id}"),
                "reason": failed["failedCause"],
            })
        })
        .collect();
    if let (Some(asked), Some(granted)) = (asked, granted) {
        if granted < asked {
            let at = nextgcore_sbi::datetime::epoch_to_rfc3339(granted);
            report.push(serde_json::json!({
                "path": "/reportingOptions/expiry",
                "reason": format!("granted {at}"),
            }));
        }
    }
    if report.is_empty() {
        return SbiResponse::with_status(204);
    }
    SbiResponse::with_status(200)
        .with_json_body(&serde_json::json!({ "report": report }))
        .unwrap_or_else(|_| SbiResponse::with_status(204))
}

/// Apply an `EeSubscription` patch in place.
///
/// TS 29.503 §5.5.2.4.2 uses a JSON `PatchItem` array (RFC 6902-shaped, as the
/// rest of this codebase's SBI PATCH endpoints do). A merge-patch object is also
/// accepted, because lenient peers send one and refusing it buys nothing.
///
/// `remove` and `replace` on an absent member are errors rather than silent
/// no-ops: a consumer patching a path that is not there has a wrong idea of the
/// stored subscription, and answering 204 would confirm it.
fn apply_ee_patch(stored: &mut serde_json::Value, patch: &serde_json::Value) -> Result<(), String> {
    let Some(ops) = patch.as_array() else {
        // Merge patch (RFC 7396): top-level members replace their counterparts.
        let Some(members) = patch.as_object() else {
            return Err("patch must be a PatchItem array or a merge-patch object".to_string());
        };
        let Some(target) = stored.as_object_mut() else {
            return Err("stored subscription is not a JSON object".to_string());
        };
        for (key, value) in members {
            if value.is_null() {
                target.remove(key);
            } else {
                target.insert(key.clone(), value.clone());
            }
        }
        return Ok(());
    };

    if ops.is_empty() {
        return Err("patch carries no operations".to_string());
    }
    // #2133: applied to a copy and committed only when every op applied, so a
    // patch refused at its third op changes nothing.
    let mut working = stored.clone();
    for op in ops {
        let op_name = op
            .get("op")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "PatchItem is missing op".to_string())?;
        let path = op
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "PatchItem is missing path".to_string())?;
        // #2133 (R42 on #2128): a JSON Pointer of any depth (RFC 6901), so a
        // consumer can set `/reportingOptions/expiry` without replacing the
        // whole `reportingOptions` (RFC 6902 `add` on an existing member
        // replaces it). The parent must exist, as RFC 6902 §4.1 requires.
        let tokens = json_pointer_tokens(path)?;
        let (last, parents) = tokens
            .split_last()
            .ok_or_else(|| format!("path {path:?} must address an EeSubscription member"))?;
        let mut parent = &mut working;
        for t in parents {
            parent = match parent {
                serde_json::Value::Object(m) => m.get_mut(t),
                serde_json::Value::Array(a) => json_pointer_index(t).and_then(|i| a.get_mut(i)),
                _ => None,
            }
            .ok_or_else(|| format!("path {path:?}: no member {t:?} to descend into"))?;
        }
        let value = || {
            op.get("value")
                .cloned()
                .ok_or_else(|| format!("{op_name} on {path:?} has no value"))
        };
        match (op_name, parent) {
            ("add", serde_json::Value::Object(m)) => {
                m.insert(last.clone(), value()?);
            }
            ("replace", serde_json::Value::Object(m)) => {
                let slot = m
                    .get_mut(last.as_str())
                    .ok_or_else(|| format!("cannot replace absent member {path:?}"))?;
                *slot = value()?;
            }
            ("remove", serde_json::Value::Object(m)) => {
                if m.remove(last.as_str()).is_none() {
                    return Err(format!("cannot remove absent member {path:?}"));
                }
            }
            ("add", serde_json::Value::Array(a)) => {
                let at = if last == "-" {
                    a.len()
                } else {
                    json_pointer_index(last)
                        .filter(|i| *i <= a.len())
                        .ok_or_else(|| format!("path {path:?}: index out of range"))?
                };
                a.insert(at, value()?);
            }
            ("replace" | "remove", serde_json::Value::Array(a)) => {
                let at = json_pointer_index(last)
                    .filter(|i| *i < a.len())
                    .ok_or_else(|| format!("path {path:?}: index out of range"))?;
                if op_name == "replace" {
                    a[at] = value()?;
                } else {
                    a.remove(at);
                }
            }
            ("add" | "replace" | "remove", _) => {
                return Err(format!(
                    "path {path:?}: its parent is not an object or array"
                ));
            }
            (other, _) => return Err(format!("unsupported patch op {other:?}")),
        }
    }
    *stored = working;
    Ok(())
}

/// #2154 (R42 on #2152): a JSON Pointer array index, RFC 6901 §4: `0`, or a
/// digit 1-9 followed by digits. A leading zero (`01`) or a sign (`+1`, which
/// `str::parse` would take) is no index.
fn json_pointer_index(token: &str) -> Option<usize> {
    let well_formed = token == "0"
        || (token
            .as_bytes()
            .first()
            .is_some_and(|b| (b'1'..=b'9').contains(b))
            && token.bytes().all(|b| b.is_ascii_digit()));
    well_formed.then(|| token.parse().ok()).flatten()
}

/// The reference tokens of RFC 6901 JSON Pointer `path`, unescaped (`~1` is
/// `/`, `~0` is `~`). The whole document (`""`) is refused: a patch replaces
/// members, not the subscription.
fn json_pointer_tokens(path: &str) -> Result<Vec<String>, String> {
    let Some(rest) = path.strip_prefix('/') else {
        return Err(format!("path {path:?} is not a JSON Pointer (RFC 6901)"));
    };
    rest.split('/')
        .map(|t| {
            if t.is_empty() && rest.is_empty() {
                return Err(format!(
                    "path {path:?} must address an EeSubscription member"
                ));
            }
            Ok(t.replace("~1", "/").replace("~0", "~"))
        })
        .collect()
}

/// udmd#1: Nudm_Sdm SoRAckInfo (TS 29.503 5.2.2.6, PUT /am-data/sor-ack).
pub async fn handle_sor_ack(supi: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("SoR Ack: {ue}", ue = log_ue(supi));
    handle_ack_info(supi, request, "SoR")
}

/// udmd#1: Nudm_Sdm UpuAck (TS 29.503 5.2.2.6, PUT /am-data/upu-ack).
pub async fn handle_upu_ack(supi: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("UPU Ack: {ue}", ue = log_ue(supi));
    let context = udm_self().read().ok().and_then(|c| c.ue_find_by_supi(supi));
    let sent = context.and_then(|ue| ue.upu_sent);
    let answer = handle_ack_info(supi, request, "UPU");
    // A 204 with an acknowledgement outstanding: it was verified, or the UE not reached.
    let body = request.http.content.as_deref().unwrap_or_default();
    let ack: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    if let (Some(sent), 204, false) = (sent, answer.status, ack["ueNotReachable"] == true) {
        information::acknowledged(supi, sent).await;
    }
    answer
}

/// The acknowledgement of a change of the subscribed slices (TS 29.503 §5.2.2.6.4, #3959).
/// Without a provisioningTime that is a DateTime it is refused. The UDR has the change: one of an
/// older change, or one that is repeated, ends nothing there.
pub async fn handle_slices_ack(supi: &str, request: &SbiRequest) -> SbiResponse {
    let (supi, _) = split_snpn_supi(supi);
    let Some(body) = request.http.content.as_deref() else {
        return send_bad_request("Missing request body", Some("MISSING_BODY"));
    };
    let ack: serde_json::Value = match serde_json::from_str(body) {
        Ok(ack) => ack,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };
    let time = match ack.get("provisioningTime").map(serde_json::Value::as_str) {
        Some(Some(time)) if nextgcore_sbi::datetime::rfc3339_to_epoch(time).is_some() => time,
        Some(_) => {
            return send_bad_request(
                "provisioningTime is not a DateTime",
                Some("MANDATORY_IE_INCORRECT"),
            )
        }
        None => {
            return send_bad_request(
                "provisioningTime is mandatory",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    };
    let is_reached = ack["ueNotReachable"] != true;
    log::info!(
        "Acknowledgement of the subscribed slices: {ue}, reached={is_reached}",
        ue = log_ue(supi)
    );
    let refused = match is_reached {
        true => slice_change::acknowledge(supi, time).await,
        false => None,
    };
    refused.unwrap_or_else(|| SbiResponse::with_status(204))
}

/// Constant-time byte-slice comparison (fold-XOR over all bytes), the same
/// pattern as the ausfd `compare_res_star` (TS 33.501 requires the MAC compare
/// be constant-time so a mismatching MAC cannot be told from a matching one by
/// timing). A length mismatch (public information) short-circuits to `false`;
/// otherwise no early return leaks which byte differed. Used by
/// [`handle_ack_info`] — the secret XMAC is NEVER compared with a plain `==`.
fn ct_compare(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Extract the UE-supplied 16-byte SoR/UPU-MAC-I_UE from an `AcknowledgeInfo`
/// (TS 29.503 §5.2.2.6). Two wire forms are accepted:
/// - the direct `sorMacIue` / `upuMacIue` field: a 32-hex-char `SorMac`/`UpuMac`
///   (TS 29.509 pattern `^[A-Fa-f0-9]{32}$` = 16 octets);
/// - the `sorTransparentContainer` / `upuTransparentContainer` `Bytes`
///   (base64): the MAC is octets 5-20 (0-indexed `[4..20]`) of the SOR/UPU
///   transparent container per TS 24.501 §9.11.3.51 / §9.11.3.53A.
///
/// Returns `None` when neither form carries a syntactically valid 16-byte MAC
/// (fail-closed: a malformed MAC field is treated as absent, never a match).
fn extract_received_iue_mac(ack: &serde_json::Value, kind: &str) -> Option<Vec<u8>> {
    let (mac_field, container_field) = if kind == "SoR" {
        ("sorMacIue", "sorTransparentContainer")
    } else {
        ("upuMacIue", "upuTransparentContainer")
    };

    // Preferred form: the 32-hex-char SorMac/UpuMac field.
    if let Some(hex) = ack.get(mac_field).and_then(|v| v.as_str()) {
        if hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            let bytes = crate::nudm_handler::hex_to_bytes(hex);
            if bytes.len() == 16 {
                return Some(bytes);
            }
        }
        // A malformed MAC field is a fail-closed miss (never a false match).
        return None;
    }

    // Transparent-container form: octets 5-20 (0-indexed [4..20]) hold the MAC.
    if let Some(b64) = ack.get(container_field).and_then(|v| v.as_str()) {
        let raw = nextgcore_crypt::base64::decode(b64)?;
        if raw.len() >= 20 {
            return Some(raw[4..20].to_vec());
        }
    }
    None
}

/// Record a verified (or `ueNotReachable`) SoR/UPU ack on the process context
/// and CLEAR the outstanding expected XMAC (single-use). Done under a short
/// guard scope, never across another lock (nf-context-lock-deadlocks learning).
fn record_ack(
    kind: &str,
    supi: &str,
    provisioning_time: &str,
    counter: Option<u16>,
    ue_not_reachable: bool,
) {
    let ctx = udm_self();
    let guard = match ctx.read() {
        Ok(g) => g,
        Err(_) => return,
    };
    let recorded = if kind == "SoR" {
        guard.sor_record_ack(supi, provisioning_time, counter, ue_not_reachable)
    } else {
        guard.upu_record_ack(supi, provisioning_time, counter, ue_not_reachable)
    };
    drop(guard);
    if !recorded {
        log::debug!("[{supi}] {kind} ack: no UE context to persist ack state (best-effort)");
    }
}

/// AcknowledgeInfo handling for SoR/UPU acks (TS29503_Nudm_SDM.yaml:4398;
/// TS 33.501 §6.14.2.1 steps 13-15 / §6.15.2.1 step 9).
///
/// Mandatory IE: `provisioningTime`. When the UDM holds a temporarily-stored
/// expected SoR/UPU-XMAC-I_UE for this SUPI (pinned at injection time by
/// F-04/F-05), the UE-supplied SoR/UPU-MAC-I_UE is REQUIRED and compared
/// **constant-time** (`ct_compare`) against that XMAC:
/// - match → 204, record the ack, and CLEAR the expected XMAC — single-use, so a
///   replayed ack is subsequently rejected;
/// - mismatch / absent MAC → 400 and the ack is NOT recorded (an attacker in the
///   VPLMN can no longer 'acknowledge' a steering/parameter update the UE never
///   verified).
///
/// With NO outstanding XMAC a plain `AcknowledgeInfo` (no MAC) stays 204
/// (backward-compatible with the pre-F-06 contract and the matched sim, which
/// never sends SoR/UPU acks); a MAC supplied with nothing to compare against is
/// an unexpected ack → 400. `ueNotReachable=true` is honoured (AMF-reported): the
/// ack is recorded without a MAC check.
pub fn handle_ack_info(supi: &str, request: &SbiRequest, kind: &str) -> SbiResponse {
    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };
    let ack: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };
    let provisioning_time = match ack.get("provisioningTime").and_then(|v| v.as_str()) {
        Some(t) => t.to_string(),
        None => {
            return send_bad_request(
                "provisioningTime is mandatory",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    };

    // Peek the outstanding expected XMAC (read-only; the single-use clear is in
    // the record step). Guard is dropped before any write.
    let expected: Option<([u8; 16], u16)> = {
        let ctx = udm_self();
        let peeked = match ctx.read() {
            Ok(guard) => {
                if kind == "SoR" {
                    guard.sor_expected_xmac(supi)
                } else {
                    guard.upu_expected_xmac(supi)
                }
            }
            Err(_) => None,
        };
        peeked
    };

    let mac_field = if kind == "SoR" {
        "sorMacIue"
    } else {
        "upuMacIue"
    };
    let mac_fail_cause = if kind == "SoR" {
        "SOR_MAC_FAILURE"
    } else {
        "UPU_MAC_FAILURE"
    };

    // §6.14.2.1 / §6.15.2.1: an AMF-reported ueNotReachable is a terminal ack
    // event — record without a MAC check and consume any outstanding pin.
    let ue_not_reachable = ack
        .get("ueNotReachable")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if ue_not_reachable {
        let counter = expected.map(|(_, c)| c);
        record_ack(kind, supi, &provisioning_time, counter, true);
        log::info!(
            "[{ue}] {kind} ack recorded (ueNotReachable)",
            ue = log_ue(supi)
        );
        return SbiResponse::with_status(204);
    }

    let received = extract_received_iue_mac(&ack, kind);

    match (expected, received) {
        // Outstanding XMAC + a supplied MAC → constant-time verify.
        (Some((xmac, counter)), Some(mac)) => {
            if ct_compare(&mac, &xmac) {
                // Single-use: record the ack AND clear the expected XMAC so a
                // replayed identical ack finds nothing to compare and is rejected.
                record_ack(kind, supi, &provisioning_time, Some(counter), false);
                log::info!(
                    "[{ue}] {kind}-MAC-I_UE verified — ack recorded",
                    ue = log_ue(supi)
                );
                SbiResponse::with_status(204)
            } else {
                log::warn!(
                    "[{ue}] {kind}-MAC-I_UE mismatch — ack rejected, state unchanged",
                    ue = log_ue(supi)
                );
                send_problem(
                    400,
                    mac_fail_cause,
                    &format!("{kind}-MAC-I_UE verification failed"),
                )
            }
        }
        // Outstanding XMAC but the UE sent no MAC → REQUIRE it.
        (Some(_), None) => {
            log::warn!(
                "[{ue}] {kind} ack missing {mac_field} for a protected update — rejected",
                ue = log_ue(supi)
            );
            send_bad_request(
                &format!("{mac_field} is required to acknowledge a protected {kind} update"),
                Some("MANDATORY_IE_MISSING"),
            )
        }
        // No outstanding XMAC but a MAC was supplied → unexpected ack.
        (None, Some(_)) => {
            log::warn!(
                "[{ue}] unexpected {kind} ack MAC with no outstanding update — rejected",
                ue = log_ue(supi)
            );
            send_problem(
                400,
                "UNEXPECTED_MESSAGE",
                &format!("no outstanding {kind} update to acknowledge"),
            )
        }
        // Plain ack, nothing outstanding → 204 (backward-compatible).
        (None, None) => {
            log::info!(
                "[{ue}] {kind} acknowledgement accepted (no outstanding MAC)",
                ue = log_ue(supi)
            );
            SbiResponse::with_status(204)
        }
    }
}

// UE Authentication handlers

/// Build an RFC 7807 / TS 29.500 ProblemDetails response.
pub(crate) fn send_problem(status: u16, cause: &str, detail: &str) -> SbiResponse {
    SbiResponse::with_status(status)
        .with_json_body(&serde_json::json!({
            "status": status,
            "cause": cause,
            "detail": detail
        }))
        .unwrap_or_else(|_| SbiResponse::with_status(status))
}

/// Build a 501 Not Implemented ProblemDetails response (udmd-12).
fn send_not_implemented(detail: &str) -> SbiResponse {
    send_problem(501, "NOT_IMPLEMENTED", detail)
}

/// Advance a 48-bit SQN per TS 33.102 Annex C.3.2 (udmd-10).
///
/// SQN layout: SEQ[47:5] || IND[4:0].  SEQ increments by 1 each call;
/// IND is kept fixed (the caller always uses the same AV slot).  The result
/// is masked to 48 bits and returned as a 6-byte big-endian array.
pub(crate) fn advance_sqn_ind(sqn_bytes: [u8; 6]) -> [u8; 6] {
    let mut val: u64 = 0;
    for &b in &sqn_bytes {
        val = (val << 8) | (b as u64);
    }
    let seq = val >> 5;
    let ind = val & 0x1F;
    let new_val = (((seq + 1) << 5) | ind) & 0x0000_FFFF_FFFF_FFFF;
    let mut out = [0u8; 6];
    for (i, b) in out.iter_mut().enumerate() {
        *b = ((new_val >> ((5 - i) * 8)) & 0xFF) as u8;
    }
    out
}

/// Validate the serving network name format (TS 24.501 §9.12.1 / TS 33.501
/// §6.1.1.4): `5G:mnc<3-digit MNC>.mcc<3-digit MCC>.3gppnetwork.org`.
fn validate_serving_network_name(snn: &str) -> bool {
    let rest = match snn.strip_prefix("5G:mnc") {
        Some(r) => r,
        None => return false,
    };
    let (mnc, rest) = match rest.split_once(".mcc") {
        Some(p) => p,
        None => return false,
    };
    // Allow an optional NID suffix for SNPN (TS 33.501 §5.30):
    // "...3gppnetwork.org:NID"
    let (mcc, tail) = match rest.split_once('.') {
        Some(p) => p,
        None => return false,
    };
    let tail_ok = tail == "3gppnetwork.org" || tail.starts_with("3gppnetwork.org:");
    mnc.len() == 3
        && mcc.len() == 3
        && mnc.bytes().all(|b| b.is_ascii_digit())
        && mcc.bytes().all(|b| b.is_ascii_digit())
        && tail_ok
}

/// Load a home network private key: either a 64-hex-char string inline or a
/// path to a file containing the hex key.
fn load_hnet_key(value: &str) -> Option<Vec<u8>> {
    let parse_hex = |s: &str| -> Option<Vec<u8>> {
        let s = s.trim();
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
            .collect()
    };
    if let Some(key) = parse_hex(value) {
        return Some(key);
    }
    let content = std::fs::read_to_string(value).ok()?;
    parse_hex(&content)
}

/// The answer when the subscriber's algorithm could not run, for a vector or an AUTS.
fn av_error_response(
    algorithm: crate::av_algorithm::AvAlgorithm,
    error: crate::av_algorithm::AvError,
) -> SbiResponse {
    match error {
        crate::av_algorithm::AvError::MissingOperatorField { field } => {
            log::error!(
                "Generate Auth Data: algorithmId selects {algorithm:?} but {field} is not provisioned; \
                 refusing rather than running an algorithm the UE does not use"
            );
            send_problem(
                500,
                "UNSPECIFIED",
                &format!("subscriber has no {field} provisioned for {algorithm:?}"),
            )
        }
        crate::av_algorithm::AvError::Algorithm(msg) => {
            log::error!("Generate Auth Data: {msg}");
            nextgcore_sbi::server::send_internal_error("authentication vector computation failed")
        }
    }
}

/// What an `AuthenticationInfoRequest` says about the access of the UE (TS 29.503 Table
/// 6.3.6.2.2-1), besides the serving network.
struct UeAccess<'a> {
    /// `cellCagInfo`; empty without it.
    cell_cags: Vec<&'a str>,
    disaster_roaming: bool,
    /// Non-seamless WLAN offload (TS 33.501 Annex S).
    nswo: bool,
}

impl<'a> UeAccess<'a> {
    /// The answer is a refusal when a member has not its type, or asks for an authentication
    /// that this UDM does not have: AUN3 and N5GC devices.
    fn of(auth_info: &'a serde_json::Value) -> Result<Self, Box<SbiResponse>> {
        let incorrect = |member: &str| {
            let detail = format!("AuthenticationInfoRequest.{member} is not valid");
            Box::new(send_problem(400, "OPTIONAL_IE_INCORRECT", &detail))
        };
        let is_set = |member: &str| match auth_info.get(member) {
            None => Ok(false),
            Some(value) => value.as_bool().ok_or_else(|| incorrect(member)),
        };
        let disaster_roaming = is_set("disasterRoamingInd")?;
        let nswo = is_set("nswoInd")?;
        for member in ["aun3Ind", "n5gcInd"] {
            if is_set(member)? {
                return Err(Box::new(send_problem(
                    501,
                    "UNSUPPORTED_AUTHENTICATION_METHOD",
                    &format!("{member} is not supported"),
                )));
            }
        }
        let is_cag = |id: &&str| id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit());
        let cell_cags = match auth_info.get("cellCagInfo") {
            None => Vec::new(),
            Some(cags) => cags
                .as_array()
                .filter(|cags| !cags.is_empty())
                .and_then(|cags| cags.iter().map(|id| id.as_str().filter(is_cag)).collect())
                .ok_or_else(|| incorrect("cellCagInfo"))?,
        };
        Ok(Self {
            cell_cags,
            disaster_roaming,
            nswo,
        })
    }
}

/// Whether the subscription `am_data` (TS 29.503 `AccessAndMobilitySubscriptionData`) allows
/// one of the `cell_cags` in the serving network `snn`. A CAG that is allowed for some time
/// only is subscribed too: the AMF knows the time.
fn allows_a_cag(am_data: &serde_json::Value, snn: &str, cell_cags: &[&str]) -> bool {
    // "5G:mnc<MNC>.mcc<MCC>.", with 3 digits each: MNC 01 and MNC 001 are the same there.
    let (Some(mnc), Some(mcc)) = (snn.get(6..9), snn.get(13..16)) else {
        return false;
    };
    let serves = |plmn: &str| {
        plmn.split_once('-')
            .is_some_and(|(c, n)| c == mcc && !n.is_empty() && format!("{n:0>3}") == mnc)
    };
    ["cagInfos", "conditionalCagInfos"]
        .iter()
        .filter_map(|infos| am_data["cagData"][infos].as_object())
        .flatten()
        .filter(|(plmn, _)| serves(plmn))
        .filter_map(|(_, info)| info["allowedCagList"].as_array())
        .flatten()
        .filter_map(|id| id.as_str())
        .any(|id| cell_cags.iter().any(|cag| cag.eq_ignore_ascii_case(id)))
}

/// [`allows_a_cag`] with the subscription data of the UDR; the answer to
/// the AUSF when none is allowed, or the UDR gives no data.
async fn cag_refusal(supi: &str, snn: &str, cell_cags: &[&str]) -> Option<SbiResponse> {
    let am_data = match crate::udm_nudr_dr_send_provisioned_data_get(supi, "am-data", 0, 0).await {
        Ok(resp) if resp.status == 404 => serde_json::Value::Null,
        Ok(resp) if resp.is_success() => {
            let body = resp.http.content.as_deref().unwrap_or_default();
            serde_json::from_str(body).unwrap_or_default()
        }
        other => {
            log::error!("Generate Auth Data: the UDR gives no am-data to check the CAG cell");
            let answered = other.ok().map(|resp| resp.status);
            return Some(crate::upstream::failed("UDR", answered));
        }
    };
    if allows_a_cag(&am_data, snn, cell_cags) {
        return None;
    }
    Some(send_problem(
        403,
        "AUTHENTICATION_REJECTED",
        "the subscription allows no CAG of the cell",
    ))
}

/// How often a vector is computed when each time another UDM took the SQN for its own.
const SQN_ATTEMPTS: usize = 5;

pub async fn handle_generate_auth_data(supi_or_suci: &str, request: &SbiRequest) -> SbiResponse {
    let mut attempts = 0;
    loop {
        attempts += 1;
        let mut sqn_refused = false;
        let answer = generate_auth_data(supi_or_suci, request, &mut sqn_refused).await;
        if !sqn_refused || attempts == SQN_ATTEMPTS {
            return answer;
        }
    }
}

/// One attempt to answer `request`. `sqn_refused` is set when the UDR did not take the new
/// SQN: it may have another one now than the one this vector was made with (#2782).
async fn generate_auth_data(
    supi_or_suci: &str,
    request: &SbiRequest,
    sqn_refused: &mut bool,
) -> SbiResponse {
    // #2656: the subscriber is in debug lines only, the SUCI and its SUPI in none.
    log::debug!("Generate Auth Data: supiOrSuci={supi_or_suci}");

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };

    let auth_info: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    // TS 29.503: servingNetworkName and ausfInstanceId are mandatory in
    // AuthenticationInfoRequest.
    let serving_network_name = match auth_info.get("servingNetworkName").and_then(|v| v.as_str()) {
        Some(snn) if !snn.is_empty() => snn,
        _ => {
            return send_problem(
                400,
                "MANDATORY_IE_MISSING",
                "AuthenticationInfoRequest.servingNetworkName is missing",
            )
        }
    };
    let ausf_instance_id = match auth_info.get("ausfInstanceId").and_then(|v| v.as_str()) {
        Some(id) if !id.is_empty() => id,
        _ => {
            return send_problem(
                400,
                "MANDATORY_IE_MISSING",
                "AuthenticationInfoRequest.ausfInstanceId is missing",
            )
        }
    };

    // #3202: before anything is read for the UE.
    let access = match UeAccess::of(&auth_info) {
        Ok(access) => access,
        Err(refusal) => return *refusal,
    };
    // TS 33.501 §6.1.2: verify the serving network name is well-formed before
    // generating any authentication material (anti-bidding-down: a malformed
    // or non-5G SNN must not yield a 5G AV). For NSWO it is the Access Network Identity
    // (Annex S.3.2 step 5), which is for nothing else.
    let is_valid = if access.nswo {
        serving_network_name == "5G:NSWO"
    } else {
        validate_serving_network_name(serving_network_name)
    };
    if !is_valid {
        return send_problem(
            403,
            "SERVING_NETWORK_NOT_AUTHORIZED",
            &format!("Invalid serving network name '{serving_network_name}'"),
        );
    }
    if access.disaster_roaming
        && !udm_self()
            .read()
            .is_ok_and(|ctx| ctx.allows_disaster_roaming())
    {
        return send_problem(
            403,
            "AUTHENTICATION_REJECTED",
            "Disaster Roaming is not allowed",
        );
    }

    log::info!("Generate Auth Data: SNN={serving_network_name}");

    // SUCI deconcealment (TS 33.501 §6.12.5): resolve the SUPI before any UDR
    // interaction. Null scheme and imsi- passthrough need no key material.
    let supi = {
        let ctx = udm_self();
        let context = ctx.read().unwrap();
        context.deconceal_suci(supi_or_suci)
    };
    let supi = match supi {
        Ok(s) => s,
        // #3201: only a UE that is refused itself is AUTHENTICATION_REJECTED.
        Err(why) => {
            let (status, cause) = why.problem();
            return send_problem(status, cause, "the SUCI gives no SUPI");
        }
    };
    if supi != supi_or_suci {
        log::info!("SIDF de-concealed SUCI to its SUPI");
    }
    log::debug!("Generate Auth Data: SUPI={supi}");

    // #2782: one vector of a UE at a time, from the read of its SQN to the write.
    static LOCKS: crate::uecm::UeLocks = crate::uecm::UeLocks::new();
    let _one_at_a_time = LOCKS.lock(&supi).await;

    // Step 1: Query UDR for authentication subscription data (by SUPI)
    let udr_response = match crate::udm_nudr_dr_send_auth_subscription_get(&supi, 0, 0).await {
        Ok(resp) if resp.is_success() => resp,
        Ok(resp) if resp.status == 404 => {
            return send_problem(404, "USER_NOT_FOUND", "No authentication subscription");
        }
        Ok(resp) => {
            log::error!(
                "Generate Auth Data: UDR auth subscription query failed: status={}",
                resp.status
            );
            return crate::upstream::failed("UDR", Some(resp.status));
        }
        Err(e) => {
            log::error!("Generate Auth Data: UDR auth subscription query failed: {e}");
            return crate::upstream::failed("UDR", None);
        }
    };

    // Step 2: Parse authentication subscription from UDR response
    let auth_sub_json: serde_json::Value = match udr_response
        .http
        .content
        .as_deref()
        .and_then(|b| serde_json::from_str(b).ok())
    {
        Some(v) => v,
        None => {
            log::error!("Generate Auth Data: Failed to parse UDR auth subscription response");
            return send_problem(500, "UNSPECIFIED", "Invalid UDR response");
        }
    };

    // Authentication method selects 5G-AKA or EAP-AKA' (TS 33.501 §6.1.2)
    let auth_method = auth_sub_json
        .get("authenticationMethod")
        .and_then(|v| v.as_str())
        .unwrap_or("5G_AKA");
    // TS 33.501 Annex S.3.2 step 7; TS 29.505 Table 5.4.2.2-1: absent is not allowed.
    if access.nswo && auth_sub_json["nswoAllowed"] != true {
        return send_problem(
            403,
            "AUTHENTICATION_REJECTED",
            "the subscription does not allow NSWO",
        );
    }
    let auth_method = if access.nswo {
        "EAP_AKA_PRIME"
    } else {
        auth_method
    };
    if auth_method != "5G_AKA" && auth_method != "EAP_AKA_PRIME" {
        return send_problem(
            501,
            "UNSUPPORTED_AUTHENTICATION_METHOD",
            &format!("Authentication method '{auth_method}' is not supported"),
        );
    }

    // TS 29.503 §5.4.2.2.2 step 2b. Without the CAG IDs nothing is assumed about the cell.
    if !access.cell_cags.is_empty() {
        let refusal = cag_refusal(&supi, serving_network_name, &access.cell_cags).await;
        if let Some(refusal) = refusal {
            return refusal;
        }
    }

    // Mandatory subscription material (TS 29.505 AuthenticationSubscription)
    let k_hex = auth_sub_json
        .get("encPermanentKey")
        .and_then(|v| v.as_str());
    let opc_hex = auth_sub_json.get("encOpcKey").and_then(|v| v.as_str());
    // #115: TS 29.505 `algorithmId` and `encTopcKey`. Both optional — absent for every
    // MILENAGE subscriber, which is every subscriber provisioned before #115.
    let algorithm_id = auth_sub_json
        .get("algorithmId")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let topc_hex = auth_sub_json
        .get("encTopcKey")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let amf_hex = auth_sub_json
        .get("authenticationManagementField")
        .and_then(|v| v.as_str());
    let sqn_hex = auth_sub_json
        .get("sequenceNumber")
        .and_then(|v| v.get("sqn"))
        .and_then(|v| v.as_str());
    let (k_hex, opc_hex, amf_hex, sqn_hex) = match (k_hex, opc_hex, amf_hex, sqn_hex) {
        (Some(k), Some(o), Some(a), Some(s)) => (k, o, a, s),
        _ => {
            log::error!("Generate Auth Data: Authentication subscription missing mandatory fields");
            return send_problem(
                500,
                "UNSPECIFIED",
                "Authentication subscription incomplete (K/OPc/AMF/SQN)",
            );
        }
    };

    // Step 3: Create/update UE in context with subscriber keys from UDR
    let mut ue = {
        let ctx = udm_self();
        let context = ctx.read().unwrap();
        let ue = match context
            .ue_find_by_suci(supi_or_suci)
            .or_else(|| context.ue_find_by_supi(&supi))
            .or_else(|| context.ue_add_known(supi_or_suci, Some(supi.clone())))
        {
            Some(ue) => ue,
            None => {
                log::error!("Generate Auth Data: Failed to create/find UE in context");
                return nextgcore_sbi::server::send_service_unavailable(
                    "UE context creation failed",
                );
            }
        };
        ue.clone()
    };

    ue.supi = Some(supi.clone());
    // #115
    ue.algorithm_id = algorithm_id.clone();
    ue.topc = topc_hex.as_deref().and_then(|hex| {
        let bytes = crate::nudm_handler::hex_to_bytes(hex);
        // Exactly 32 bytes, not "at least": a short TOPc zero-padded to length is a key
        // that authenticates against nothing, and the failure would surface at the UE as
        // a MAC failure rather than here as the provisioning error it is.
        match <[u8; 32]>::try_from(bytes.as_slice()) {
            Ok(topc) => Some(topc),
            Err(_) => {
                log::error!(
                    "Generate Auth Data: encTopcKey decoded to {} bytes, not the 32 a TUAK TOPc \
                     needs; treating the subscriber as having none",
                    bytes.len()
                );
                None
            }
        }
    });
    // TS 33.501 §6.14.2.1 / §6.15.2.1: SoR and UPU protection must be computed
    // by the AUSF that holds this UE's K_AUSF, i.e. the one that authenticated
    // it. That is the AUSF named here, so record it now — before #84 the IE was
    // validated and then dropped, leaving sor.rs / upu.rs to pick an arbitrary
    // AUSF and produce a MAC the UE cannot verify.
    // After NSWO no AUSF has a KAUSF of it: the earlier one still counts (#2657).
    if !access.nswo {
        ue.serving_network_name = Some(serving_network_name.to_string());
        ue.ausf_instance_id = Some(ausf_instance_id.to_string());
    }

    let k_bytes = crate::nudm_handler::hex_to_bytes(k_hex);
    let opc_bytes = crate::nudm_handler::hex_to_bytes(opc_hex);
    let amf_bytes = crate::nudm_handler::hex_to_bytes(amf_hex);
    let sqn_bytes = crate::nudm_handler::hex_to_bytes(sqn_hex);
    if k_bytes.len() < 16 || opc_bytes.len() < 16 || amf_bytes.len() < 2 || sqn_bytes.len() < 6 {
        return send_problem(500, "UNSPECIFIED", "Malformed subscription key material");
    }
    ue.k.copy_from_slice(&k_bytes[..16]);
    ue.opc.copy_from_slice(&opc_bytes[..16]);
    ue.amf.copy_from_slice(&amf_bytes[..2]);
    ue.sqn.copy_from_slice(&sqn_bytes[..6]);

    // TS 33.501 §6.1.3 / TS 33.102 Annex H: the AMF "separation bit" (bit 0 of
    // the Authentication Management Field) shall be set to 1 for AVs usable in
    // 5G (EPS/5GS separation). Refuse to generate 5G AVs otherwise.
    if ue.amf[0] & 0x80 == 0 {
        log::error!(
            "Generate Auth Data: AMF separation bit not set in subscription (amf={amf_hex})"
        );
        return send_problem(
            403,
            "AUTHENTICATION_REJECTED",
            "AMF separation bit (TS 33.102 Annex H) not set for 5G authentication",
        );
    }

    // #115: the subscriber's own algorithm (TS 33.501 §6.1.3), chosen from the
    // TS 29.505 `algorithmId` the UDR served. MILENAGE when nothing says otherwise, so
    // every subscriber provisioned before #115 is unaffected.
    let algorithm = crate::av_algorithm::AvAlgorithm::from_algorithm_id(ue.algorithm_id.as_deref());

    // Resynchronization (TS 33.102 §6.3.5): verify AUTS with f1*/f5* and
    // resume from SQN_MS.
    if let Some(resync) = auth_info.get("resynchronizationInfo") {
        let rand_hex = resync.get("rand").and_then(|v| v.as_str());
        let auts_hex = resync.get("auts").and_then(|v| v.as_str());
        let (rand_hex, auts_hex) = match (rand_hex, auts_hex) {
            (Some(r), Some(a)) if !r.is_empty() && !a.is_empty() => (r, a),
            _ => {
                return send_problem(
                    400,
                    "MANDATORY_IE_MISSING",
                    "resynchronizationInfo requires both rand and auts",
                )
            }
        };
        let rand_bytes = crate::nudm_handler::hex_to_bytes(rand_hex);
        let auts_bytes = crate::nudm_handler::hex_to_bytes(auts_hex);
        if rand_bytes.len() != 16
            || auts_bytes.len() != nextgcore_crypt::milenage::NEXTGCORE_AUTS_LEN
        {
            return send_problem(400, "INVALID_FORMAT", "Invalid RAND/AUTS length");
        }
        // #2781: the RAND is the one the AUSF names (TS 33.501 §6.1.3.3.2), not one
        // remembered here: the challenge may have come from another UDM instance, or
        // from this one before a restart. MAC-S is computed over it, so an AUTS that
        // does not belong to it fails below.
        let rand_arr: [u8; 16] = rand_bytes.as_slice().try_into().expect("len checked");
        let mut conc_sqn_ms = [0u8; 6];
        conc_sqn_ms.copy_from_slice(&auts_bytes[..6]);
        let inputs = crate::av_algorithm::AvInputs {
            k: &ue.k,
            opc: &ue.opc,
            topc: ue.topc.as_ref(),
            amf: &ue.amf,
            sqn: &ue.sqn,
            rand: &rand_arr,
        };
        // #2652: f1* and f5* of the subscriber's own algorithm.
        let (sqn_ms, mac_s) = match crate::av_algorithm::auts_sqn(algorithm, &inputs, &conc_sqn_ms)
        {
            Ok(r) => r,
            Err(e) => return av_error_response(algorithm, e),
        };
        if !nextgcore_crypt::ct::ct_eq(&mac_s, &auts_bytes[6..]) {
            log::error!("Generate Auth Data: AUTS MAC-S verification failed");
            return send_problem(
                403,
                "AUTHENTICATION_REJECTED",
                "AUTS MAC-S verification failed",
            );
        }
        ue.sqn = crate::av_algorithm::sqn_after_resync(ue.sqn, sqn_ms);
        // The SQN value is authentication state: never logged.
        log::info!("Generate Auth Data: SQN resynchronized");
    }

    // Step 4: Generate RAND and compute the AV
    let mut rand = [0u8; 16];
    nextgcore_core::rand::nextgcore_random(&mut rand);
    ue.rand = rand;

    // The choice and the computation both live in `av_algorithm`, which is the single
    // decision point — inlining the `match` here would put the rule somewhere no test can
    // reach without an SBI server and a UDR.
    let av_inputs = crate::av_algorithm::AvInputs {
        k: &ue.k,
        opc: &ue.opc,
        topc: ue.topc.as_ref(),
        amf: &ue.amf,
        sqn: &ue.sqn,
        rand: &rand,
    };
    let (autn, ik, ck, _ak, res) = match crate::av_algorithm::generate_av(algorithm, &av_inputs) {
        Ok(result) => result,
        Err(e) => return av_error_response(algorithm, e),
    };
    log::info!("Generate Auth Data: authentication vector generated with {algorithm:?}");

    // Step 5: Update UE context
    {
        let ctx = udm_self();
        let context = ctx.read().unwrap();
        if !context.ue_update(&ue) {
            // #2769: it made room for another one meanwhile.
            if let Some(again) = context.ue_add_known(supi_or_suci, Some(supi.clone())) {
                ue.id = again.id;
                ue.ctx_id = again.ctx_id;
                context.ue_update(&ue);
            }
        }
        context.ue_set_supi(ue.id, &supi);
    }

    // Step 6: Advance SQN per TS 33.102 Annex C.3.2 (udmd-10) and persist to
    // UDR. If UDR PATCH fails we cannot issue the AV (it would replay).
    let sqn_arr: [u8; 6] = ue.sqn.as_slice().try_into().expect("sqn is 6 bytes");
    let new_sqn_arr = advance_sqn_ind(sqn_arr);
    let new_sqn_hex: String = new_sqn_arr.iter().map(|b| format!("{b:02x}")).collect();
    match crate::udm_nudr_dr_send_auth_subscription_patch(&supi, sqn_hex, &new_sqn_hex, 0, 0).await
    {
        Ok(r) if r.is_success() || r.status == 204 => {
            log::debug!("[{supi}] SQN advanced");
        }
        Ok(r) => {
            // ANY failed advance withholds the AV, not only a 5xx (#84).
            //
            // The stored SQN is re-read from UDR on every call, so an
            // unpersisted advance means the NEXT authentication computes an AV
            // from the SAME SQN — the reuse TS 33.102 §6.3.2 exists to prevent,
            // and a replay window for anyone holding the earlier AV. A 404 is
            // the likeliest such status and the least alarming-looking, which
            // is exactly why it was the one being tolerated.
            log::error!(
                "Generate Auth Data: UDR SQN PATCH returned {}: refusing to issue AV (SQN not advanced)",
                r.status
            );
            *sqn_refused = matches!(r.status, 400 | 409 | 412);
            return crate::upstream::failed("UDR", Some(r.status));
        }
        Err(e) => {
            // Transport failure: refuse to issue AV to prevent SQN replay.
            log::error!("Generate Auth Data: UDR SQN PATCH failed: {e} — refusing to issue AV");
            return crate::upstream::failed("UDR", None);
        }
    }

    // Step 7: Build the AuthenticationInfoResult (TS 29.503 §6.3.6.2.2)
    use crate::nudm_handler::bytes_to_hex;
    match auth_method {
        "EAP_AKA_PRIME" => {
            // TS 33.501 §6.1.3.1: the UDM/ARPF derives CK'/IK' and returns the
            // transformed AV (RAND, AUTN, XRES, CK', IK') to the AUSF.
            let mut sqn_xor_ak = [0u8; 6];
            sqn_xor_ak.copy_from_slice(&autn[..6]);
            let (ck_prime, ik_prime) = nextgcore_crypt::kdf::nextgcore_kdf_ck_ik_prime(
                &ck,
                &ik,
                serving_network_name,
                &sqn_xor_ak,
            );
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::json!({
                    "authType": "EAP_AKA_PRIME",
                    "authenticationVector": {
                        "avType": "EAP_AKA_PRIME",
                        "rand": bytes_to_hex(&rand),
                        "autn": bytes_to_hex(&autn),
                        "xres": bytes_to_hex(&res),
                        "ckPrime": bytes_to_hex(&ck_prime),
                        "ikPrime": bytes_to_hex(&ik_prime)
                    },
                    "supi": supi
                }))
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        _ => {
            // 5G-AKA: derive KAUSF and XRES* (TS 33.501 Annex A.2/A.4)
            let kausf =
                nextgcore_crypt::kdf::nextgcore_kdf_kausf(&ck, &ik, serving_network_name, &autn);
            let xres_star = nextgcore_crypt::kdf::nextgcore_kdf_xres_star(
                &ck,
                &ik,
                serving_network_name,
                &rand,
                &res,
            );
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::json!({
                    "authType": "5G_AKA",
                    "authenticationVector": {
                        "avType": "5G_HE_AKA",
                        "rand": bytes_to_hex(&rand),
                        "autn": bytes_to_hex(&autn),
                        "xresStar": bytes_to_hex(&xres_star),
                        "kausf": bytes_to_hex(&kausf)
                    },
                    "supi": supi
                }))
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
    }
}

/// The serving network that `event`, an `AuthEvent`, names, and the ID of its resource.
///
/// TS 29.503 §5.4.2.3.2: a UE has one `AuthEvent` per serving network. Its ID is made of
/// the two, so any UDM knows it, also after a restart (#2787). `None` when the name is
/// not one of a serving network.
fn auth_event_of<'a>(supi: &str, event: &'a serde_json::Value) -> Option<(&'a str, String)> {
    let network = event.get("servingNetworkName")?.as_str()?;
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '-');
    if !validate_serving_network_name(network) || !network.chars().all(plain) {
        return None;
    }
    let digest = nextgcore_crypt::sha::sha256(format!("{supi}\n{network}").as_bytes());
    let id = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    Some((network, id))
}

/// Whether the `AuthEvent` `stored` is of a later authentication than `event`.
fn is_newer(stored: &serde_json::Value, event: &serde_json::Value) -> bool {
    let time = |event: &serde_json::Value| {
        nextgcore_sbi::datetime::rfc3339_to_epoch_signed(event.get("timeStamp")?.as_str()?)
    };
    matches!((time(stored), time(event)), (Some(stored), Some(event)) if stored > event)
}

fn wrong_serving_network() -> SbiResponse {
    let detail = "AuthEvent.servingNetworkName does not name a serving network";
    send_problem(400, "MANDATORY_IE_INCORRECT", detail)
}

pub async fn handle_auth_event(supi: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("Auth Event: {ue}", ue = log_ue(supi));

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };

    let mut auth_event: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    // TS 29.503: AuthEvent mandatory attributes are nfInstanceId, success,
    // timeStamp, authType and servingNetworkName.
    for attr in [
        "nfInstanceId",
        "timeStamp",
        "authType",
        "servingNetworkName",
    ] {
        if auth_event
            .get(attr)
            .and_then(|v| v.as_str())
            .map(|s| s.is_empty())
            .unwrap_or(true)
        {
            return send_problem(
                400,
                "MANDATORY_IE_MISSING",
                &format!("AuthEvent.{attr} is missing"),
            );
        }
    }
    let success = match auth_event.get("success").and_then(|v| v.as_bool()) {
        Some(s) => s,
        None => return send_problem(400, "MANDATORY_IE_MISSING", "AuthEvent.success is missing"),
    };

    log::info!("Auth Event: success={success}");

    // #3628: whether the AUSF gives a result again after a data loss.
    let restored = match crate::uecm::Reason::of(&auth_event) {
        Ok(reason) => reason != crate::uecm::Reason::New,
        Err(problem) => return problem.into_response(),
    };
    if let Some(members) = auth_event.as_object_mut() {
        members.retain(|member, _| !crate::uecm::REQUEST_ONLY.contains(&member.as_str()));
    }
    let Some((network, event_id)) = auth_event_of(supi, &auth_event) else {
        return wrong_serving_network();
    };
    if restored {
        // The UE may have been authenticated by another AUSF since.
        match crate::sbi_path::udm_nudr_dr_query_auth_status(supi, network).await {
            Ok(r) if r.is_success() => {
                let stored = r.http.content.as_deref().unwrap_or_default();
                let stored = serde_json::from_str(stored).unwrap_or_default();
                if is_newer(&stored, &auth_event) {
                    let detail = "a later authentication is stored";
                    return send_problem(403, "MODIFICATION_NOT_ALLOWED", detail);
                }
            }
            Ok(r) if r.status == 404 => {}
            Ok(r) => return crate::upstream::failed("UDR", Some(r.status)),
            Err(_) => return crate::upstream::failed("UDR", None),
        }
    }

    // Record the auth event in the local UE context.
    {
        let ctx = udm_self();
        if let Ok(context) = ctx.read() {
            if let Some(mut ue) = context.ue_find_by_supi(supi) {
                ue.set_auth_event(crate::AuthEvent {
                    nf_instance_id: auth_event
                        .get("nfInstanceId")
                        .and_then(|v| v.as_str())
                        .map(String::from),
                    success,
                    time_stamp: auth_event
                        .get("timeStamp")
                        .and_then(|v| v.as_str())
                        .map(String::from),
                    auth_type: None,
                    serving_network_name: Some(network.to_string()),
                });
                context.ue_update(&ue);
            }
        };
    }

    // udmd-09: PUT the AuthEvent to UDR authentication-status (TS 29.505
    // §6.3.3 / TS 29.503 §5.4.2). Best-effort: log but do not fail the
    // 201 if UDR is unavailable (matched-sim has no udrd auth-status resource).
    // One that is restored is there for the UDR only, and the AUSF tries it again.
    match crate::udm_nudr_dr_send_auth_status_put(supi, &auth_event).await {
        Ok(r) if r.is_success() => {
            log::debug!("[{supi}] Auth status persisted to UDR ({})", r.status);
        }
        Ok(r) => {
            log::warn!(
                "[{ue}] UDR auth-status PUT returned {} (degraded)",
                r.status,
                ue = log_ue(supi)
            );
            if restored {
                return crate::upstream::failed("UDR", Some(r.status));
            }
        }
        Err(e) => {
            log::warn!(
                "[{ue}] UDR auth-status PUT failed: {e} (degraded)",
                ue = log_ue(supi)
            );
            if restored {
                return crate::upstream::failed("UDR", None);
            }
        }
    }

    SbiResponse::with_status(201)
        .with_header(
            "Location",
            format!("/nudm-ueau/v1/{supi}/auth-events/{event_id}"),
        )
        .with_json_body(&serde_json::json!({
            "nfInstanceId": auth_event.get("nfInstanceId"),
            "success": success,
            "timeStamp": auth_event.get("timeStamp"),
            "authType": auth_event.get("authType"),
            "servingNetworkName": auth_event.get("servingNetworkName"),
        }))
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// `PUT /nudm-ueau/v1/{supi}/auth-events/{authEventId}` — TS 29.503 §5.4.2.3.3
/// `DeleteAuth`: the AUSF revokes the authentication result the UDM stored on
/// `ConfirmAuth`.
///
/// `authEventId` must be the one of the SUPI and the `servingNetworkName` in the body
/// (`auth_event_of`), and the UDR must hold that status: else it is a **404**.
pub async fn handle_delete_auth(
    supi: &str,
    auth_event_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    log::info!(
        "Delete Auth: {ue} authEventId={auth_event_id}",
        ue = log_ue(supi)
    );

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };
    let auth_event: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };
    // The request body is a mandatory AuthEvent, so it is validated to the same
    // standard as ConfirmAuth's rather than accepted unread.
    for attr in [
        "nfInstanceId",
        "timeStamp",
        "authType",
        "servingNetworkName",
    ] {
        if auth_event
            .get(attr)
            .and_then(|v| v.as_str())
            .map(|s| s.is_empty())
            .unwrap_or(true)
        {
            return send_problem(
                400,
                "MANDATORY_IE_MISSING",
                &format!("AuthEvent.{attr} is missing"),
            );
        }
    }
    if auth_event
        .get("success")
        .and_then(|v| v.as_bool())
        .is_none()
    {
        return send_problem(400, "MANDATORY_IE_MISSING", "AuthEvent.success is missing");
    }

    let Some((network, event_id)) = auth_event_of(supi, &auth_event) else {
        return wrong_serving_network();
    };
    let unknown = || {
        log::warn!("DeleteAuth for an authEventId that is not known: 404");
        send_problem(
            404,
            "CONTEXT_NOT_FOUND",
            "No authentication event with this authEventId",
        )
    };
    if auth_event_id != event_id {
        return unknown();
    }

    // The status is in the UDR (TS 29.505), and gone when the UDR says so, not before: the
    // AUSF may ask again. A result that came after the one that is revoked stays.
    let failed = |what: &str, result: Result<SbiResponse, String>| {
        let answered = result.map(|r| r.status);
        log::error!("UDR auth-status {what} failed: {answered:?}");
        crate::upstream::failed("UDR", answered.ok())
    };
    match crate::sbi_path::udm_nudr_dr_query_auth_status(supi, network).await {
        Ok(r) if r.is_success() => {
            let stored = r.http.content.as_deref().unwrap_or_default();
            let stored = serde_json::from_str(stored).unwrap_or_default();
            if is_newer(&stored, &auth_event) {
                return unknown();
            }
        }
        Ok(r) if r.status == 404 => return unknown(),
        other => return failed("GET", other),
    }
    match crate::udm_nudr_dr_send_auth_status_delete(supi, network).await {
        Ok(r) if r.is_success() => {}
        Ok(r) if r.status == 404 => return unknown(),
        other => return failed("DELETE", other),
    }
    {
        let ctx = udm_self();
        if let Ok(context) = ctx.read() {
            let held = context.ue_find_by_supi(supi).filter(|ue| {
                let event = ue.auth_event.as_ref();
                event.and_then(|e| e.serving_network_name.as_deref()) == Some(network)
            });
            if let Some(mut ue) = held {
                ue.clear_auth_event();
                context.ue_update(&ue);
            }
        };
    }

    SbiResponse::with_status(204)
}

/// Initialize logging based on command line arguments
fn init_logging(args: &Args) -> Result<()> {
    // RUST_LOG if set, else --log-level: the same for every NF (#691).
    nextgcore_core::log::nf_log_init(
        &nextgcore_core::log::nf_log_level(args.log_level.as_deref(), Some(&args.config)),
        args.no_color,
    );
    nextgcore_core::no_effect::LOG_FILE.warn_if(args.log_file.is_some());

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
async fn run_event_loop_async(udm_sm: &mut UdmSmContext, shutdown: Arc<AtomicBool>) -> Result<()> {
    log::debug!("Entering async main event loop");

    let timer_mgr = timer_manager();

    while !shutdown.load(Ordering::SeqCst) && !SHUTDOWN.load(Ordering::SeqCst) {
        // Poll with a reasonable interval
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Process timer expirations and dispatch to state machine
        let expired = timer_mgr.process_expired();
        for entry in expired {
            log::debug!(
                "UDM timer expired: id={} type={:?} data={:?}",
                entry.id,
                entry.timer_type,
                entry.data
            );

            // Convert UdmTimerType to UdmTimerId for event dispatch
            if let Some(timer_id) = timer_type_to_timer_id(entry.timer_type) {
                let mut event = UdmEvent::sbi_timer(timer_id);
                if let Some(nf_data) = entry.data {
                    event = event.with_nf_instance(nf_data.to_string());
                }

                udm_sm.dispatch(&mut event);
            }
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

/// Register UDM with NRF.
///
/// Returns the NF instance ID on success so the caller can start a heartbeat
/// worker.
async fn register_with_nrf(
    sbi_addr: &str,
    sbi_port: u16,
    sbi_scheme: nextgcore_sbi::types::UriScheme,
) -> Result<String, String> {
    let nf_instance_id =
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Udm)
            .to_string();
    register_with_nrf_id(&nf_instance_id, sbi_addr, sbi_port, sbi_scheme).await
}

/// Register — or, for the issue #22 NES resume path, RE-register — the UDM
/// with the NRF under a caller-supplied NF instance ID. Returns the ID
/// actually registered, or an empty string when no NRF is configured
/// (registration skipped, matching the historical behavior).
/// Build the UDM's NFProfile for NRF registration (TS 29.510 §6.1.6.2.2).
///
/// Delegates to [`crate::sbi_path::build_udm_nf_profile`], which is the single
/// source of truth for the advertised service list: #85 removed the second,
/// divergent builder that lived here (it advertised `nudm-sdm` at one version
/// while `sbi_path.rs` used another, and neither advertised `nudm-ee`). Kept as a
/// wrapper because the operator knobs come from the process-global context,
/// which the callers here already have and the library builder should not reach
/// into.
pub(crate) fn build_udm_nf_profile(
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    scheme: nextgcore_sbi::types::UriScheme,
) -> serde_json::Value {
    let config = udm_self()
        .read()
        .map(|ctx| ctx.nf_profile_config())
        .unwrap_or_default();
    crate::data_restoration::subscribed(crate::sbi_path::build_udm_nf_profile(
        nf_instance_id,
        sbi_addr,
        sbi_port,
        scheme,
        &config,
    ))
}

pub(crate) async fn register_with_nrf_id(
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    sbi_scheme: nextgcore_sbi::types::UriScheme,
) -> Result<String, String> {
    let sbi_ctx = nextgcore_sbi::context::global_context();

    let nrf_uri = sbi_ctx.get_nrf_uri().await;
    let nrf_uri = match nrf_uri {
        Some(uri) => uri,
        None => {
            log::debug!("No NRF URI configured, skipping NRF registration");
            return Ok(String::new());
        }
    };

    log::info!("Registering UDM with NRF at {nrf_uri}");

    let (nrf_host, nrf_port) = parse_nrf_host_port(&nrf_uri).ok_or("Invalid NRF URI")?;
    let client = sbi_ctx.get_client(&nrf_host, nrf_port).await;

    let nf_profile = build_udm_nf_profile(nf_instance_id, sbi_addr, sbi_port, sbi_scheme);

    let path = format!("/nnrf-nfm/v1/nf-instances/{nf_instance_id}");
    let response = client
        .put_json(&path, &nf_profile)
        .await
        .map_err(|e| format!("NRF registration request failed: {e}"))?;

    match response.status {
        200 | 201 => {
            log::info!("UDM registered with NRF successfully (id={nf_instance_id})");
            // #434: what a 404 heartbeat re-registers if the NRF loses us.
            nextgcore_sbi::heartbeat::set_registered_profile(&nf_profile);
            Ok(nf_instance_id.to_string())
        }
        _ => Err(format!(
            "NRF registration returned status {}",
            response.status
        )),
    }
}

/// Parse host and port from a URI string (e.g., "http://localhost:7777").
pub(crate) fn parse_nrf_host_port(uri: &str) -> Option<(String, u16)> {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Pull the advertised `apiVersionInUri` for one service out of an NFProfile.
    fn advertised_version(profile: &serde_json::Value, service_name: &str) -> String {
        profile["nfServices"]
            .as_array()
            .expect("nfServices must be an array")
            .iter()
            .find(|s| s["serviceName"] == service_name)
            .unwrap_or_else(|| panic!("{service_name} must be registered"))["versions"][0]
            ["apiVersionInUri"]
            .as_str()
            .expect("apiVersionInUri must be a string")
            .to_string()
    }

    /// #1866: the NRF grants an `nudm-ueau` token only to the types listed on the
    /// NFService (TS 29.510 Table 6.1.6.2.3-1), so the profile must carry
    /// `["AUSF"]` there. #2772: every other service names its own consumers.
    #[test]
    fn the_profile_offers_nudm_ueau_to_the_ausf_only_1866() {
        let profile = build_udm_nf_profile(
            "udm-test-instance",
            "10.45.0.10",
            7777,
            nextgcore_sbi::types::UriScheme::Http,
        );
        let services = profile["nfServices"].as_array().expect("nfServices");
        let ueau = services
            .iter()
            .find(|s| s["serviceName"] == "nudm-ueau")
            .expect("nudm-ueau registered");
        assert_eq!(ueau["allowedNfTypes"], serde_json::json!(["AUSF"]));
        for s in services.iter().filter(|s| s["serviceName"] != "nudm-ueau") {
            let name = s["serviceName"].as_str().unwrap();
            let consumers = crate::consumer_gate::service_consumers(name);
            assert_eq!(s["allowedNfTypes"], serde_json::json!(consumers), "{s}");
        }
        // The profile-level list must still admit the AUSF, or nothing could
        // authenticate (the NRF ANDs both levels).
        assert!(profile["allowedNfTypes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "AUSF"));
    }

    /// #1866: the NRF's own grant decision over this profile. The access token
    /// has no consumer-type claim, so this is what makes a verified `nudm-ueau`
    /// scope mean "an AUSF".
    #[test]
    fn the_nrf_grants_nudm_ueau_to_the_ausf_only_1866() {
        let profile = build_udm_nf_profile(
            "5a4e8f2c-0000-4000-8000-000000000001",
            "10.45.0.10",
            7777,
            nextgcore_sbi::types::UriScheme::Http,
        );
        let nrf_view = nextgcore_nrfd::NfProfile::from_json(&profile).expect("NRF accepts it");
        assert_eq!(
            nrf_view.authorizes_service("AUSF", "nudm-ueau"),
            (true, true)
        );
        for t in ["SMF", "PCF", "AMF", "SCP"] {
            assert_eq!(
                nrf_view.authorizes_service(t, "nudm-ueau"),
                (true, false),
                "{t}"
            );
        }
        // #2772: each consumer gets its services (TS 23.502 Table 5.2.3.1-1), no others.
        for (nf_type, services) in [
            ("NEF", &["nudm-sdm", "nudm-uecm", "nudm-ee", "nudm-pp"][..]),
            ("AMF", &["nudm-sdm", "nudm-uecm", "nudm-pp"]),
            ("SMF", &["nudm-sdm", "nudm-uecm"]),
            ("SMSF", &["nudm-sdm", "nudm-uecm", "nudm-ee"]),
            ("LMF", &["nudm-sdm"]),
            ("NWDAF", &["nudm-sdm", "nudm-uecm", "nudm-ee"]),
            ("HSS", &["nudm-uecm", "nudm-mt"]),
            ("AUSF", &["nudm-ueau"]),
            ("UDR", &[]),
        ] {
            for (name, ..) in crate::sbi_path::UDM_ADVERTISED_SERVICES {
                assert_eq!(
                    nrf_view.authorizes_service(nf_type, name),
                    (true, services.contains(&name)),
                    "{nf_type} {name}"
                );
            }
        }
        assert!(!nrf_view.authorizes_service("PCF", "nudm-sdm").1);
        assert_eq!(nrf_view.authorizes_service("SMF", "nudm-sdm"), (true, true));
        assert_eq!(
            nrf_view.authorizes_service("AMF", "nudm-uecm"),
            (true, true)
        );
    }

    /// #1866: through the real router, a peer whose verified certificate names
    /// another NF type gets 403 on every Nudm_UEAU operation, before the body is
    /// read; the AUSF reaches the handler (its 400 names the missing IE, which
    /// only the handler produces).
    ///
    /// #2082: the gate is the shared `owner_binding::nf_type_refusal`, so the
    /// certificates carry their NF Instance ID as a verified one does. The
    /// router reads the process profile; this test asserts the dev routing
    /// (Dev set and left set, CONVENTIONS), and the production refusals of an
    /// untyped or relay-only certificate are pinned in sbi
    /// `the_nf_type_gate_admits_only_a_verified_type_2082`.
    #[tokio::test]
    async fn nudm_ueau_is_refused_to_a_non_ausf_certificate_1866() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        const SUPI: &str = "imsi-001010000000001";
        let gen = format!("/nudm-ueau/v1/{SUPI}/security-information/generate-auth-data");
        let request = |method: &str, uri: &str, types: &[&str], body: serde_json::Value| {
            let mut r = SbiRequest {
                header: nextgcore_sbi::message::SbiHeader::with_method_uri(method, uri),
                ..SbiRequest::default()
            };
            r.http.set_content(body.to_string());
            r.http.set_header("Content-Type", "application/json");
            r.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
            r.peer_cert_nf_instance_id = Some("dddddddd-1866-4000-8000-00000000000d".to_string());
            r
        };
        let full = serde_json::json!({
            "servingNetworkName": "5G:mnc001.mcc001.3gppnetwork.org",
            "ausfInstanceId": "c0ffee00-0000-4000-8000-000000000001",
        });
        for (method, uri) in [
            ("POST", gen.clone()),
            ("POST", format!("/nudm-ueau/v1/{SUPI}/auth-events")),
            ("PUT", format!("/nudm-ueau/v1/{SUPI}/auth-events/1")),
        ] {
            for t in ["SMF", "PCF", "AMF"] {
                let resp = udm_sbi_request_handler(request(method, &uri, &[t], full.clone())).await;
                let body = resp.http.content.clone().unwrap_or_default();
                assert_eq!(resp.status, 403, "{t} {method} {uri}: {body}");
                let pd: serde_json::Value = serde_json::from_str(&body).expect("ProblemDetails");
                let detail = pd["detail"].as_str().unwrap_or_default();
                assert!(
                    detail.contains("nudm-ueau")
                        && detail.contains(t)
                        && detail.contains("not AUSF"),
                    "{body}"
                );
                assert!(
                    !body.contains("kausf") && !body.contains("xresStar"),
                    "{body}"
                );
            }
        }
        // The AUSF (and an SCP relaying for it) gets past the gate into the handler.
        for t in ["AUSF", "SCP"] {
            let resp = udm_sbi_request_handler(request(
                "POST",
                &gen,
                &[t],
                serde_json::json!({"ausfInstanceId": "c0ffee00-0000-4000-8000-000000000001"}),
            ))
            .await;
            let body = resp.http.content.clone().unwrap_or_default();
            assert_eq!(resp.status, 400, "{t}: {body}");
            assert!(body.contains("MANDATORY_IE_MISSING"), "{t}: {body}");
        }
    }

    #[test]
    fn test_nrf_profile_advertises_nudm_sdm_at_v2() {
        // TS 29.503 §6.1.1: "The <apiVersion> shall be v2" for Nudm_SDM, while
        // Nudm_UECM and Nudm_UEAU are v1.
        //
        // Regression: this profile advertised nudm-sdm at v1. Because the live
        // router discards the version segment (`let _version = parts[1]`), the
        // mismatch was invisible between our own NFs but would 404 against a
        // strict v2 producer, and discovery handed consumers the wrong URI.
        let profile = build_udm_nf_profile(
            "udm-test-instance",
            "10.45.0.10",
            7777,
            nextgcore_sbi::types::UriScheme::Http,
        );

        assert_eq!(
            advertised_version(&profile, "nudm-sdm"),
            "v2",
            "Nudm_SDM must be advertised at v2 per TS 29.503 6.1.1"
        );
        assert_eq!(advertised_version(&profile, "nudm-uecm"), "v1");
        assert_eq!(advertised_version(&profile, "nudm-ueau"), "v1");

        // apiFullVersion must agree with the URI version, not lag it.
        let sdm = profile["nfServices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["serviceName"] == "nudm-sdm")
            .unwrap();
        assert_eq!(sdm["versions"][0]["apiFullVersion"], "2.0.0");
    }

    /// #392: the ONE registration this UDM performs advertises every Nudm service
    /// it really implements, and nothing it only answers 501 for.
    ///
    /// Positive on each name. `udmd` is the crate whose `sbi_path.rs` comment #392
    /// asks about ("ONE list, consumed by both..."): the comment was accurate and
    /// the list IS shared, so the self instance and the profile agree by
    /// construction. What #392 removed here was a DEAD second registration function
    /// (`sbi_path::udm_nrf_register`) that nothing called — the startup path is
    /// `register_with_nrf` -> `register_with_nrf_id`.
    ///
    /// The four services routed only to answer 501 must NOT be advertised:
    /// advertising a 501 makes a consumer discover the service, dial it and fail,
    /// where otherwise it finds no producer and says so.
    #[test]
    fn the_udm_profile_advertises_every_implemented_nudm_service() {
        let profile = build_udm_nf_profile(
            "udm-test-instance",
            "10.45.0.10",
            7777,
            nextgcore_sbi::types::UriScheme::Http,
        );
        let names: Vec<&str> = profile["nfServices"]
            .as_array()
            .expect("nfServices")
            .iter()
            .map(|s| s["serviceName"].as_str().expect("serviceName"))
            .collect();

        for expected in [
            "nudm-sdm",
            "nudm-uecm",
            "nudm-ueau",
            "nudm-ee",
            "nudm-pp",
            "nudm-mt",
        ] {
            assert!(
                names.contains(&expected),
                "the UDM routes {expected} but does not advertise it; the NRF filters \
                 discovery on serviceName. Advertised: {names:?}"
            );
        }

        for unimplemented in ["nudm-niddau", "nudm-rsds", "nudm-ssau", "nudm-ueid"] {
            assert!(
                !names.contains(&unimplemented),
                "{unimplemented} is routed only to answer 501, so advertising it would make a \
                 consumer discover it and then fail. Advertised: {names:?}"
            );
        }

        assert_eq!(
            names.len(),
            crate::sbi_path::UDM_ADVERTISED_SERVICES.len(),
            "every entry of UDM_ADVERTISED_SERVICES must reach the profile, and nothing else"
        );

        for svc in profile["nfServices"].as_array().expect("nfServices") {
            let name = svc["serviceName"].as_str().unwrap_or_default();
            let eps = svc["ipEndPoints"]
                .as_array()
                .unwrap_or_else(|| panic!("{name} carries no ipEndPoints"));
            assert_eq!(eps[0]["port"].as_u64(), Some(7777), "{name} port");
        }
    }

    #[test]
    fn test_split_snpn_supi() {
        // SNPN (Rel-17, TS 23.501 §5.30): a NID-scoped SUPI splits into the
        // base SUPI (UDR key) and the NID; a plain SUPI is unchanged.
        assert_eq!(
            split_snpn_supi("imsi-999700000000001:nid-7AB01234567"),
            ("imsi-999700000000001", Some("7AB01234567"))
        );
        assert_eq!(
            split_snpn_supi("imsi-999700000000001"),
            ("imsi-999700000000001", None)
        );
    }

    /// #1308: with no flag the SBI listener binds loopback, not every interface.
    #[test]
    fn sbi_listener_defaults_to_loopback_1308() {
        let args = Args::parse_from(["nextgcore-udmd"]);
        assert_eq!(args.sbi_addr, None);
    }

    #[test]
    fn test_args_default() {
        let args = Args::parse_from(["nextgcore-udmd"]);
        assert_eq!(args.config, "/etc/nextgcore/udm.yaml");
        assert_eq!(args.log_level, None);
        assert_eq!(args.sbi_addr, None);
        assert_eq!(args.sbi_port, None);
        assert!(!args.tls);
        assert_eq!(args.max_ue, None);
        assert_eq!(args.max_sess, 4096);
    }

    #[test]
    fn test_args_custom() {
        let args = Args::parse_from([
            "nextgcore-udmd",
            "-c",
            "/custom/udm.yaml",
            "-e",
            "debug",
            "--sbi-addr",
            "0.0.0.0",
            "--sbi-port",
            "8080",
            "--max-ue",
            "2048",
            "--max-sess",
            "8192",
        ]);
        assert_eq!(args.config, "/custom/udm.yaml");
        assert_eq!(args.log_level.as_deref(), Some("debug"));
        assert_eq!(args.sbi_addr.as_deref(), Some("0.0.0.0"));
        assert_eq!(args.sbi_port, Some(8080));
        assert_eq!(args.max_ue, Some(2048));
        assert_eq!(args.max_sess, 8192);
    }

    /// #2769: `--max-ue`, then `global.max.ue`, then the default; 0 is not set.
    #[test]
    fn the_ue_limit_is_taken_from_the_configuration_2769() {
        let global = |yaml: &str| serde_yaml::from_str::<UdmYaml>(yaml).unwrap().global;
        let four = "global: {max: {ue: 4, peer: 64}}";
        assert_eq!(resolve_max_ue(None, global(four)), 4);
        assert_eq!(resolve_max_ue(Some(9), global(four)), 9);
        assert_eq!(resolve_max_ue(Some(0), global(four)), 4);
        let default = crate::context::DEFAULT_MAX_UE;
        for yaml in ["udm: {}", "global: {max: {ue: 0}}", "global: {}"] {
            assert_eq!(resolve_max_ue(None, global(yaml)), default, "{yaml}");
        }
        let shipped = include_str!("../../../../docker/rust/configs/5gc/udm.yaml");
        assert!(global(shipped).and_then(|g| g.max).unwrap().ue.is_some());
    }

    #[test]
    fn test_args_tls() {
        let args = Args::parse_from([
            "nextgcore-udmd",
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
    fn test_validate_serving_network_name() {
        assert!(validate_serving_network_name(
            "5G:mnc001.mcc001.3gppnetwork.org"
        ));
        assert!(!validate_serving_network_name(
            "mnc001.mcc001.3gppnetwork.org"
        ));
        assert!(!validate_serving_network_name(
            "5G:mnc01.mcc001.3gppnetwork.org"
        ));
        assert!(!validate_serving_network_name("5G:mnc001.mcc001.evil.org"));
    }

    #[test]
    fn test_load_hnet_key() {
        // Inline hex
        let key = load_hnet_key("c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d")
            .unwrap();
        assert_eq!(key.len(), 32);
        // Bad hex / wrong length / missing file
        assert!(load_hnet_key("deadbeef").is_none());
        assert!(load_hnet_key("/nonexistent/path/key.hex").is_none());
        // Hex in file
        let dir = std::env::temp_dir().join("udm-hnet-test");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("k1.key");
        std::fs::write(
            &f,
            "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d\n",
        )
        .unwrap();
        assert_eq!(load_hnet_key(f.to_str().unwrap()).unwrap().len(), 32);
    }

    // ========================================================================
    // HTTP-level UDM auth flow against a spec-shaped mock UDR
    // (TS 29.503 generate-auth-data; SUCI deconcealment; resync; ProblemDetails)
    // ========================================================================

    const TEST_K_HEX: &str = "465B5CE8B199B49FAA5F0A2EE238A6BC";
    const TEST_OPC_HEX: &str = "E8ED289DEBA952E4283B54E88E6183CA";
    const SUPI_AKA: &str = "imsi-001010000000001";
    const SUPI_EAP: &str = "imsi-001010000000002";
    const SUPI_BAD_AMF: &str = "imsi-001010000000003";
    const TEST_SNN: &str = "5G:mnc001.mcc001.3gppnetwork.org";

    /// Mock UDR: serves authentication-subscription GET/PATCH per TS 29.505.
    async fn mock_udr_handler(request: SbiRequest) -> SbiResponse {
        let method = request.header.method.clone();
        let uri = request.header.uri.clone();
        let path = uri.split('?').next().unwrap_or(&uri).to_string();

        if !path.contains("authentication-subscription") {
            return SbiResponse::with_status(404);
        }
        if method == "PATCH" {
            return SbiResponse::with_status(204);
        }

        // /nudr-dr/v2/subscription-data/{supi}/authentication-data/...
        let supi = path
            .trim_start_matches('/')
            .split('/')
            .nth(3)
            .unwrap_or("")
            .to_string();
        if !supi.starts_with("imsi-00101") {
            return SbiResponse::with_status(404);
        }

        let auth_method = if supi == SUPI_EAP {
            "EAP_AKA_PRIME"
        } else {
            "5G_AKA"
        };
        // SUPI_BAD_AMF is provisioned without the AMF separation bit
        let amf = if supi == SUPI_BAD_AMF { "0000" } else { "8000" };

        SbiResponse::with_status(200)
            .with_json_body(&serde_json::json!({
                "authenticationMethod": auth_method,
                "encPermanentKey": TEST_K_HEX,
                "encOpcKey": TEST_OPC_HEX,
                "authenticationManagementField": amf,
                "sequenceNumber": { "sqn": "000000000021", "sqnScheme": "NON_TIME_BASED" }
            }))
            .unwrap_or_else(|_| SbiResponse::with_status(500))
    }

    fn unhex(s: &str) -> Vec<u8> {
        crate::nudm_handler::hex_to_bytes(s)
    }

    /// The SQN each PATCH stored at [`resync_udr`].
    static RESYNC_STORED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    const TUAK_TOPC_HEX: &str = "bd04d9530e87513c5d837ac2ad954623a8e2330c115305a73eb45d1f40cccbff";
    const SUPI_TUAK: &str = "imsi-001010000002652";
    const SUPI_TUAK_NO_TOPC: &str = "imsi-001010000002653";
    const SUPI_AHEAD: &str = "imsi-001010000002781";
    const SUPI_TOO_FAR: &str = "imsi-001010000002782";

    /// A UDR for the resynchronisation test: two TUAK subscribers and two whose stored
    /// SQN is ahead of the USIM's. It records the SQN each PATCH stores.
    async fn resync_udr(request: SbiRequest) -> SbiResponse {
        if request.header.method == "PATCH" {
            let body: serde_json::Value =
                serde_json::from_str(request.http.content.as_deref().unwrap_or("[]")).unwrap();
            RESYNC_STORED
                .lock()
                .unwrap()
                .push(body[1]["value"].as_str().unwrap_or("").to_string());
            return SbiResponse::with_status(204);
        }
        let supi = request
            .header
            .uri
            .split('/')
            .nth(4)
            .unwrap_or("")
            .to_string();
        let sqn = match supi.as_str() {
            SUPI_AHEAD => "000000001000",
            SUPI_TOO_FAR => "7fffffffffe0",
            _ => "000000000021",
        };
        let mut body = serde_json::json!({
            "authenticationMethod": "5G_AKA",
            "encPermanentKey": TEST_K_HEX,
            "encOpcKey": TEST_OPC_HEX,
            "authenticationManagementField": "8000",
            "sequenceNumber": { "sqn": sqn, "sqnScheme": "NON_TIME_BASED" }
        });
        if supi == SUPI_TUAK || supi == SUPI_TUAK_NO_TOPC {
            body["algorithmId"] = "tuak".into();
        }
        if supi == SUPI_TUAK {
            body["encTopcKey"] = TUAK_TOPC_HEX.into();
        }
        SbiResponse::with_status(200).with_json_body(&body).unwrap()
    }

    /// The AUTS a USIM of `algorithm` with `sqn_ms` answers a challenge `rand` with.
    fn usim_auts(tuak: bool, rand: &[u8; 16], sqn_ms: [u8; 6]) -> Vec<u8> {
        let k: [u8; 16] = unhex(TEST_K_HEX).try_into().unwrap();
        let (ak, mac) = if tuak {
            let topc: [u8; 32] = unhex(TUAK_TOPC_HEX).try_into().unwrap();
            (
                nextgcore_crypt::tuak::tuak_f5star(&topc, &k, rand, 1).unwrap(),
                nextgcore_crypt::tuak::tuak_f1star(&topc, &k, rand, &sqn_ms, &[0, 0], 8, 1)
                    .unwrap(),
            )
        } else {
            let opc: [u8; 16] = unhex(TEST_OPC_HEX).try_into().unwrap();
            let (_, _, _, _, ak) =
                nextgcore_crypt::milenage::milenage_f2345(&opc, &k, rand).unwrap();
            let (_, mac) =
                nextgcore_crypt::milenage::milenage_f1(&opc, &k, rand, &sqn_ms, &[0, 0]).unwrap();
            (ak, mac.to_vec())
        };
        let mut auts: Vec<u8> = sqn_ms.iter().zip(ak).map(|(s, a)| s ^ a).collect();
        auts.extend_from_slice(&mac);
        auts
    }

    /// #2652, #2781: an AUTS is checked with the subscriber's own algorithm over the
    /// RAND the request names, so this UDM need not have issued the challenge; and an AUTS
    /// from before the stored SQN does not take that back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_resynchronisation_needs_no_earlier_challenge_here_2652_2781() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let udr = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), listener);
        udr.start(resync_udr).await.expect("udr start");
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", addr.port().to_string());

        // The UDM has no context of any of these subscribers, as after a restart.
        let resync = |supi: &'static str, tuak: bool, sqn_ms: [u8; 6], flip: bool| async move {
            let rand = [0x5au8; 16];
            let mut auts = usim_auts(tuak, &rand, sqn_ms);
            if flip {
                auts[13] ^= 0xff;
            }
            RESYNC_STORED.lock().unwrap().clear();
            let request = SbiRequest::post("/")
                .with_json_body(&serde_json::json!({
                    "servingNetworkName": TEST_SNN,
                    "ausfInstanceId": "ausf-2781",
                    "resynchronizationInfo": {
                        "rand": crate::nudm_handler::bytes_to_hex(&rand),
                        "auts": crate::nudm_handler::bytes_to_hex(&auts),
                    }
                }))
                .unwrap();
            let status = handle_generate_auth_data(supi, &request).await.status;
            (status, RESYNC_STORED.lock().unwrap().pop())
        };
        let stored = |sqn: &str| (200, Some(sqn.to_string()));
        let usim = [0, 0, 0, 0, 0x02, 0x00];

        // The vector uses the SEQ after the USIM's (0x220), and the stored value is one
        // SEQ on from that.
        let milenage = resync(SUPI_AKA, false, usim, false).await;
        let tuak = resync(SUPI_TUAK, true, usim, false).await;
        let tuak_forged = resync(SUPI_TUAK, true, usim, true).await;
        let tuak_with_milenage = resync(SUPI_TUAK, false, usim, false).await;
        let no_topc = resync(SUPI_TUAK_NO_TOPC, true, usim, false).await;
        let forged = resync(SUPI_AKA, false, usim, true).await;
        let ahead = resync(SUPI_AHEAD, false, usim, false).await;
        let too_far = resync(SUPI_TOO_FAR, false, usim, false).await;
        std::env::remove_var("UDR_SBI_ADDR");
        std::env::remove_var("UDR_SBI_PORT");

        assert_eq!(milenage, stored("000000000240"));
        assert_eq!(tuak, stored("000000000240"));
        assert_eq!(tuak_forged, (403, None));
        assert_eq!(tuak_with_milenage, (403, None));
        assert_eq!(no_topc, (500, None));
        assert_eq!(forged, (403, None));
        assert_eq!(
            ahead,
            stored("000000001020"),
            "the stored SQN is not taken back"
        );
        assert_eq!(too_far, stored("000000000240"), "the USIM would refuse it");
    }

    /// Full HTTP-level UDM auth flow: strict rejections, null-scheme + Profile
    /// A SUCI deconcealment, 5G-AKA + EAP-AKA' AV generation, AMF separation
    /// bit enforcement, and AUTS resynchronization.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn test_http_generate_auth_data_flows() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        // Drives production peer-call code against a loopback PLAINTEXT peer, i.e. a
        // dev-profile deployment (issue #63). Declared rather than inherited.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        // Serialize on udmd's global-context/UDR-env guard: this test re-inits
        // the process-global UDM context and/or sets UDR_SBI_* env vars, which
        // races any other udmd test doing the same (the CI-flaky AUTS-resync).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_core::test_log::init();
        tokio::time::timeout(Duration::from_secs(60), async {
            udm_context_init(64, 64);

            // Provision a Profile A home network key (id=1)
            let hn_priv = [0x42u8; 32];
            {
                let ctx = udm_self();
                let context = ctx.read().unwrap();
                context.hnet_key_add(1, 1, hn_priv.to_vec());
            }

            // --- mock UDR on an ephemeral port ---
            let (udr_listener, udr_addr) =
                nextgcore_sbi::test_support::bound_listener().into_parts();
            let udr_port = udr_addr.port();
            let udr_server = SbiServer::on_listener(
                NextgcoreSbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], udr_port))),
                udr_listener,
            );
            udr_server.start(mock_udr_handler).await.expect("udr start");
            std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
            std::env::set_var("UDR_SBI_PORT", udr_port.to_string());

            // --- real UDM handler on an ephemeral port ---
            let (udm_listener, udm_addr) =
                nextgcore_sbi::test_support::bound_listener().into_parts();
            let udm_port = udm_addr.port();
            let udm_server = SbiServer::on_listener(
                NextgcoreSbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], udm_port))),
                udm_listener,
            );
            udm_server
                .start(udm_sbi_request_handler)
                .await
                .expect("udm start");

            let client = nextgcore_sbi::client::SbiClient::with_host_port("127.0.0.1", udm_port);
            let gen_path =
                |id: &str| format!("/nudm-ueau/v1/{id}/security-information/generate-auth-data");
            // #1334: the UDM's /metrics follows this test's generate-auth-data calls.
            let (metrics_addr, metrics_task) = nextgcore_metrics::nes_energy::serve_metrics(
                "127.0.0.1:0".parse().unwrap(),
                std::sync::Arc::new(crate::metrics::render_prometheus),
            )
            .await
            .expect("metrics endpoint");
            let metric = |b: &str, s: &str| nextgcore_metrics::nf::sample_value(b, s).unwrap_or(0.0);
            let gen_ok = r#"udm_operations_total{service="nudm-ueau",operation="generate_auth_data",result="success"}"#;
            let gen_failed = r#"udm_operations_total{service="nudm-ueau",operation="generate_auth_data",result="failure"}"#;
            let before = nextgcore_metrics::nf::scrape_for_test(metrics_addr).await;
            let (ok0, failed0) = (metric(&before, gen_ok), metric(&before, gen_failed));

            // ---- strict-peer rejections ----
            // Missing servingNetworkName -> 400 MANDATORY_IE_MISSING
            let resp = client
                .post_json(
                    &gen_path(SUPI_AKA),
                    &serde_json::json!({"ausfInstanceId": "test-ausf"}),
                )
                .await
                .expect("send");
            assert_eq!(resp.status, 400);
            let pd: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap();
            assert_eq!(
                pd.get("cause").and_then(|v| v.as_str()),
                Some("MANDATORY_IE_MISSING")
            );

            // Missing ausfInstanceId -> 400 MANDATORY_IE_MISSING
            let resp = client
                .post_json(
                    &gen_path(SUPI_AKA),
                    &serde_json::json!({"servingNetworkName": TEST_SNN}),
                )
                .await
                .expect("send");
            assert_eq!(resp.status, 400);

            // Malformed SNN -> 403 SERVING_NETWORK_NOT_AUTHORIZED
            let resp = client
                .post_json(
                    &gen_path(SUPI_AKA),
                    &serde_json::json!({
                        "servingNetworkName": "5G:mnc001.mcc001.evil.org",
                        "ausfInstanceId": "test-ausf"
                    }),
                )
                .await
                .expect("send");
            assert_eq!(resp.status, 403);
            let pd: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap();
            assert_eq!(
                pd.get("cause").and_then(|v| v.as_str()),
                Some("SERVING_NETWORK_NOT_AUTHORIZED")
            );

            let good_body = serde_json::json!({
                "servingNetworkName": TEST_SNN,
                "ausfInstanceId": "test-ausf"
            });

            // ---- 5G-AKA via null-scheme SUCI ----
            let null_suci = "suci-0-001-01-0000-0-0-0000000001";
            let resp = client
                .post_json(&gen_path(null_suci), &good_body)
                .await
                .expect("send");
            assert_eq!(resp.status, 200);
            let air: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().expect("body")).unwrap();
            assert_eq!(air.get("authType").and_then(|v| v.as_str()), Some("5G_AKA"));
            assert_eq!(
                air.get("supi").and_then(|v| v.as_str()),
                Some(SUPI_AKA),
                "null-scheme SUCI must deconceal to the SUPI"
            );
            let av = air.get("authenticationVector").expect("av");
            assert_eq!(av.get("avType").and_then(|v| v.as_str()), Some("5G_HE_AKA"));
            for field in ["rand", "autn", "xresStar", "kausf"] {
                assert!(av.get(field).is_some(), "missing {field}");
            }

            // Cross-check XRES*: recompute from RAND with the same credentials
            let rand_v = unhex(av.get("rand").and_then(|v| v.as_str()).unwrap());
            let mut rand = [0u8; 16];
            rand.copy_from_slice(&rand_v);
            let mut k = [0u8; 16];
            k.copy_from_slice(&unhex(TEST_K_HEX));
            let mut opc = [0u8; 16];
            opc.copy_from_slice(&unhex(TEST_OPC_HEX));
            let (res, ck, ik, _ak, _akstar) =
                nextgcore_crypt::milenage::milenage_f2345(&opc, &k, &rand).unwrap();
            let xres_star =
                nextgcore_crypt::kdf::nextgcore_kdf_xres_star(&ck, &ik, TEST_SNN, &rand, &res);
            assert_eq!(
                av.get("xresStar").and_then(|v| v.as_str()),
                Some(crate::nudm_handler::bytes_to_hex(&xres_star).as_str())
            );

            // ---- AUTS resynchronization (uses the RAND from the AV above) ----
            // UE side: SQN_MS=0x000000000050, AUTS = (SQN_MS xor AK*) || MAC-S
            let sqn_ms = [0u8, 0, 0, 0, 0, 0x50];
            let (_r, _c, _i, _a, akstar) =
                nextgcore_crypt::milenage::milenage_f2345(&opc, &k, &rand).unwrap();
            let mut conc = [0u8; 6];
            for i in 0..6 {
                conc[i] = sqn_ms[i] ^ akstar[i];
            }
            let (_mac_a, mac_s) =
                nextgcore_crypt::milenage::milenage_f1(&opc, &k, &rand, &sqn_ms, &[0, 0]).unwrap();
            let mut auts = Vec::new();
            auts.extend_from_slice(&conc);
            auts.extend_from_slice(&mac_s);

            let resync_body = serde_json::json!({
                "servingNetworkName": TEST_SNN,
                "ausfInstanceId": "test-ausf",
                "resynchronizationInfo": {
                    "rand": crate::nudm_handler::bytes_to_hex(&rand),
                    "auts": crate::nudm_handler::bytes_to_hex(&auts)
                }
            });
            let resp = client
                .post_json(&gen_path(null_suci), &resync_body)
                .await
                .expect("send");
            assert_eq!(resp.status, 200, "valid AUTS resync must succeed");

            // Tampered AUTS (MAC-S broken) -> 403 AUTHENTICATION_REJECTED
            // (use the new RAND from the resync response)
            let air2: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            let rand2 = unhex(
                air2.pointer("/authenticationVector/rand")
                    .and_then(|v| v.as_str())
                    .unwrap(),
            );
            // The first and the last byte of MAC-S (#2654).
            for at in [6, 13] {
                let mut bad_auts = auts.clone();
                bad_auts[at] ^= 0xFF;
                let bad_resync = serde_json::json!({
                    "servingNetworkName": TEST_SNN,
                    "ausfInstanceId": "test-ausf",
                    "resynchronizationInfo": {
                        "rand": crate::nudm_handler::bytes_to_hex(&rand2),
                        "auts": crate::nudm_handler::bytes_to_hex(&bad_auts)
                    }
                });
                let resp = client
                    .post_json(&gen_path(null_suci), &bad_resync)
                    .await
                    .expect("send");
                assert_eq!(resp.status, 403, "broken AUTS MAC-S must be rejected");
            }

            // ---- Profile A concealed SUCI ----
            // Conceal MSIN 0000000001 with the provisioned key (TBCD nibbles)
            let msin_bcd = [0x00u8, 0x00, 0x00, 0x00, 0x10]; // "0000000001" swapped nibbles
            let hn_pub = nextgcore_crypt::ecies::x25519_public_key(&hn_priv);
            let (eph_pub, ct, tag) =
                nextgcore_crypt::ecies::ecies_profile_a_encrypt(&hn_pub, &msin_bcd).unwrap();
            let mut scheme_output = Vec::new();
            scheme_output.extend_from_slice(&eph_pub);
            scheme_output.extend_from_slice(&ct);
            scheme_output.extend_from_slice(&tag);
            let so_hex = crate::nudm_handler::bytes_to_hex(&scheme_output);
            let prof_a_suci = format!("suci-0-001-01-0000-1-1-{so_hex}");

            let resp = client
                .post_json(&gen_path(&prof_a_suci), &good_body)
                .await
                .expect("send");
            assert_eq!(resp.status, 200);
            let air: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            assert_eq!(
                air.get("supi").and_then(|v| v.as_str()),
                Some(SUPI_AKA),
                "Profile A SUCI must deconceal to the SUPI"
            );

            // Unknown key id -> 403 AUTHENTICATION_REJECTED
            let unknown_key_suci = format!("suci-0-001-01-0000-1-9-{so_hex}");
            let resp = client
                .post_json(&gen_path(&unknown_key_suci), &good_body)
                .await
                .expect("send");
            assert_eq!(resp.status, 403);

            // ---- EAP-AKA' AV ----
            let resp = client
                .post_json(&gen_path(SUPI_EAP), &good_body)
                .await
                .expect("send");
            assert_eq!(resp.status, 200);
            let air: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            assert_eq!(
                air.get("authType").and_then(|v| v.as_str()),
                Some("EAP_AKA_PRIME")
            );
            let av = air.get("authenticationVector").expect("av");
            assert_eq!(
                av.get("avType").and_then(|v| v.as_str()),
                Some("EAP_AKA_PRIME")
            );
            for field in ["rand", "autn", "xres", "ckPrime", "ikPrime"] {
                assert!(av.get(field).is_some(), "missing {field}");
            }
            // Cross-check CK': recompute from RAND/AUTN
            let rand_v = unhex(av.get("rand").and_then(|v| v.as_str()).unwrap());
            let autn_v = unhex(av.get("autn").and_then(|v| v.as_str()).unwrap());
            let mut rand = [0u8; 16];
            rand.copy_from_slice(&rand_v);
            let (_res, ck, ik, _ak, _akstar) =
                nextgcore_crypt::milenage::milenage_f2345(&opc, &k, &rand).unwrap();
            let mut sqn_xor_ak = [0u8; 6];
            sqn_xor_ak.copy_from_slice(&autn_v[..6]);
            let (ck_prime, _ik_prime) =
                nextgcore_crypt::kdf::nextgcore_kdf_ck_ik_prime(&ck, &ik, TEST_SNN, &sqn_xor_ak);
            assert_eq!(
                av.get("ckPrime").and_then(|v| v.as_str()),
                Some(crate::nudm_handler::bytes_to_hex(&ck_prime).as_str())
            );

            // ---- AMF separation bit not set -> 403 ----
            let resp = client
                .post_json(&gen_path(SUPI_BAD_AMF), &good_body)
                .await
                .expect("send");
            assert_eq!(
                resp.status, 403,
                "subscription without AMF separation bit must be rejected"
            );

            // ---- auth-events strict validation ----
            let resp = client
                .post_json(
                    &format!("/nudm-ueau/v1/{SUPI_AKA}/auth-events"),
                    &serde_json::json!({
                        "nfInstanceId": "test-ausf",
                        "success": true,
                        "authType": "5G_AKA",
                        "servingNetworkName": TEST_SNN
                        // timeStamp missing
                    }),
                )
                .await
                .expect("send");
            assert_eq!(resp.status, 400, "AuthEvent without timeStamp -> 400");

            let resp = client
                .post_json(
                    &format!("/nudm-ueau/v1/{SUPI_AKA}/auth-events"),
                    &serde_json::json!({
                        "nfInstanceId": "test-ausf",
                        "success": true,
                        "timeStamp": "2026-01-01T00:00:00Z",
                        "authType": "5G_AKA",
                        "servingNetworkName": TEST_SNN
                    }),
                )
                .await
                .expect("send");
            assert_eq!(resp.status, 201);

            // #1334: the rejections and the generated vectors above are counted
            // (REVERT-VERIFIED: without `crate::metrics::observe` in
            // `udm_sbi_request_handler` both stay where they were).
            // #1334 review: an operation label is admitted on a 2xx, so a made-up resource
            // of every service this NF serves must be answered with an error, or a client
            // could mint label values.
            for (service, version) in [("nudm-sdm", "v2"), ("nudm-uecm", "v1"), ("nudm-ueau", "v1"), ("nudm-ee", "v1"), ("nudm-pp", "v1"), ("nudm-mt", "v1"), ("nudm-niddau", "v1"), ("nudm-rsds", "v1"), ("nudm-ssau", "v1"), ("nudm-ueid", "v1")] {
                for path in [
                    format!("/{service}/{version}/madeup-resource-1334"),
                    format!("/{service}/{version}/imsi-001010000000001/madeup-resource-1334"),
                ] {
                    for request in [
                        nextgcore_sbi::message::SbiRequest::get(&path),
                        nextgcore_sbi::message::SbiRequest::post(&path).with_body("{}", "application/json"),
                    ] {
                        let resp = client.send_request(request).await.expect("answered");
                        assert!(resp.status >= 400, "{path} answered {}", resp.status);
                    }
                }
            }
            let after = nextgcore_metrics::nf::scrape_for_test(metrics_addr).await;
            assert!(!after.contains("madeup"), "no made-up resource in a label: {after}");
            assert!(metric(&after, gen_ok) >= ok0 + 1.0, "{after}");
            assert!(metric(&after, gen_failed) >= failed0 + 2.0, "{after}");
            for name in [
                "udm_ue_contexts",
                "udm_amf_registered_ues",
                "udm_pdu_sessions",
                "udm_sdm_subscriptions",
                "nextgcore_sbi_request_total",
                "nextgcore_nrf_registered",
                "nextgcore_uptime_seconds",
                "process_resident_memory_bytes",
            ] {
                assert!(nextgcore_metrics::nf::has_series(&after, name), "{name}:\n{after}");
            }
            assert!(!after.contains("imsi-"), "no SUPI in the exposition");
            metrics_task.abort();

            udm_server.stop().await.expect("stop udm");
            udr_server.stop().await.expect("stop udr");
        })
        .await
        .expect("test timed out");
    }

    // ========================================================================
    // udmd-10: SQN SEQ/IND-split advance (TS 33.102 Annex C.3.2)
    // ========================================================================

    #[test]
    fn test_advance_sqn_ind_seq_increments_ind_preserved() {
        // Zero SQN → SEQ=0,IND=0 → advance → SEQ=1,IND=0 = 0x20
        assert_eq!(
            advance_sqn_ind([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
            [0x00, 0x00, 0x00, 0x00, 0x00, 0x20]
        );

        // SEQ=1,IND=0 (0x20=32) → SEQ=2,IND=0 (0x40=64)
        assert_eq!(
            advance_sqn_ind([0x00, 0x00, 0x00, 0x00, 0x00, 0x20]),
            [0x00, 0x00, 0x00, 0x00, 0x00, 0x40]
        );

        // SEQ=1,IND=5 (0x25=37) → SEQ=2,IND=5 (0x45=69); IND preserved
        assert_eq!(
            advance_sqn_ind([0x00, 0x00, 0x00, 0x00, 0x00, 0x25]),
            [0x00, 0x00, 0x00, 0x00, 0x00, 0x45]
        );

        // Typical SQN 0x000000000021 (SQN from test UDR: "000000000021"):
        // SEQ=1, IND=1 → advance → SEQ=2,IND=1 = 0x41
        let mut sqn = [0u8; 6];
        let v: u64 = 0x000000000021;
        for (i, b) in sqn.iter_mut().enumerate() {
            *b = ((v >> ((5 - i) * 8)) & 0xFF) as u8;
        }
        let adv = advance_sqn_ind(sqn);
        let result: u64 = adv.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64);
        // SEQ advances by 1 (bit 5+), IND stays the same.
        let orig_ind = v & 0x1F;
        let adv_seq = (v >> 5) + 1;
        assert_eq!(result, (adv_seq << 5) | orig_ind);
    }

    /// #2656: the request log. At info level a UE has a name; the line at debug level
    /// says whose it is.
    #[tokio::test]
    async fn the_log_of_a_request_names_the_ue_at_debug_only_2656() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        assert!(
            nextgcore_core::test_log::init(),
            "premise: the capture logger"
        );
        const SUPI: &str = "imsi-001010000926560";
        let lines = nextgcore_core::test_log::watch(log_ue(SUPI));
        let identities = nextgcore_core::test_log::watch(SUPI);
        let path = format!("/nudm-ueau/v1/{SUPI}/auth-events");
        let answer = udm_sbi_request_handler(SbiRequest::post(&path)).await;
        assert_eq!(answer.status, 400, "no body");
        let lines = lines.records();
        assert!(
            lines.iter().any(|line| line.contains("Auth Event: ue-")),
            "{lines:?}"
        );
        let whose = format!("Request for {}: POST {path}", log_ue(SUPI));
        assert!(lines.iter().any(|line| line.contains(&whose)), "{lines:?}");
        assert_eq!(identities.records().len(), 1, "{:?}", identities.records());

        // A callback path has a token, so it gets no such line.
        let token = nextgcore_core::test_log::watch("tok-2656");
        let path = format!("/nudm-callback/v1/{SUPI}/udr-data-change/tok-2656");
        udm_sbi_request_handler(SbiRequest::post(&path)).await;
        assert_eq!(token.records().len(), 0, "{:?}", token.records());
    }

    // ========================================================================
    // udmd-12: send_not_implemented helper
    // ========================================================================

    #[test]
    fn test_send_not_implemented_returns_501_with_cause() {
        let resp = send_not_implemented("test resource not implemented");
        assert_eq!(resp.status, 501);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap();
        assert_eq!(
            body.get("cause").and_then(|v| v.as_str()),
            Some("NOT_IMPLEMENTED")
        );
        assert_eq!(body.get("status").and_then(|v| v.as_u64()), Some(501));
    }

    // ========================================================================
    // udmd-08: sdm_query_params extracts only known SDM keys
    // ========================================================================

    #[test]
    fn test_sdm_query_params_extracts_known_keys_ignores_others() {
        use nextgcore_sbi::message::{SbiHeader, SbiHttpMessage, SbiRequest};

        let mut request = SbiRequest {
            header: SbiHeader::with_method_uri("GET", "/nudm-sdm/v2/imsi-x/am-data"),
            http: SbiHttpMessage::default(),
            ..Default::default()
        };

        // No params → empty map.
        assert!(sdm_query_params(&request).is_empty());

        // Known SDM keys are forwarded; unknown keys are not.
        request.http.params.insert(
            "plmn-id".to_string(),
            r#"{"mcc":"001","mnc":"01"}"#.to_string(),
        );
        request
            .http
            .params
            .insert("supported-features".to_string(), "ff".to_string());
        request
            .http
            .params
            .insert("irrelevant-param".to_string(), "ignored".to_string());

        let params = sdm_query_params(&request);
        assert_eq!(
            params.get("plmn-id").map(String::as_str),
            Some(r#"{"mcc":"001","mnc":"01"}"#)
        );
        assert_eq!(
            params.get("supported-features").map(String::as_str),
            Some("ff")
        );
        assert!(
            !params.contains_key("irrelevant-param"),
            "non-SDM params must not be forwarded to UDR"
        );
    }

    // ========================================================================
    // #1748: both peers of the AMF's SDM data change notification
    // ========================================================================

    /// #1748, both peers: the UDM stores the AMF's tokened `callbackReference`
    /// (`.../sdmsubscription-notify/{token}`, built by amfd) verbatim, and a
    /// `ModificationNotification` the UDM delivers there through its real callback
    /// client (`udm_sbi_send_callback_notification`) is applied by amfd's REAL
    /// router: 204, and the UE's GPSI is the new one. The same delivery with a token
    /// the UE does not hold is 404 and changes nothing.
    ///
    /// REVERT-VERIFIED: with amfd's `sdmsubscription-notify` route removed, the
    /// delivery answers 404 and the 204 assertion fails.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn the_amf_s_tokened_sdm_callback_is_stored_and_its_notification_applied_1748() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        use nextgcore_sbi::message::{SbiHeader, SbiHttpMessage, SbiRequest};
        udm_context_init(64, 64);
        let supi = "imsi-001010000017492";
        let token = "0123456789abcdef0123456789ab1748";

        // amfd's REAL Namf router, and a UE it holds with that SDM token.
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let amf = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), listener);
        amf.start(nextgcore_amfd::namf_request_handler)
            .await
            .expect("amfd starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        nextgcore_amfd::test_support::init_context();
        {
            let ctx = nextgcore_amfd::context::amf_self();
            let guard = ctx.read().expect("amf ctx");
            let ran = guard.ran_ue_add(900_748, 61_748).expect("ran_ue_add");
            let mut ue = guard.amf_ue_add(ran.id).expect("amf_ue_add");
            ue.supi = Some(supi.to_string());
            ue.sdm_notify_token = Some(token.to_string());
            guard.amf_ue_publish(&ue, 61_748, 900_748);
            guard.amf_ue_update(&ue);
        }
        // amfd's own callbackReference shape, at this listener.
        let built = nextgcore_amfd::sbi_path::sdm_callback_reference(supi, Some(token));
        let callback = format!(
            "http://127.0.0.1:{}{}",
            addr.port(),
            &built[built.find("/namf-callback").expect("path")..]
        );

        // No address for the UDR to call, so it is not asked.
        crate::ee_amf::set_notify_base(None);
        let request = SbiRequest {
            header: SbiHeader::with_method_uri(
                "POST",
                format!("/nudm-sdm/v2/{supi}/sdm-subscriptions"),
            ),
            http: SbiHttpMessage {
                content: Some(
                    serde_json::json!({
                        "nfInstanceId": "amf-1748",
                        "callbackReference": callback,
                        "monitoredResourceUris": [format!("/nudm-sdm/v2/{supi}/am-data")],
                    })
                    .to_string(),
                ),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            handle_sdm_subscribe(supi, &crate::app::as_test_consumer(&request))
                .await
                .status,
            201
        );
        // #1775: the UDR-leg reconcile it spawned finishes under this test's locks.
        crate::sdm_udr::wait_idle().await;
        let stored = {
            let ctx = udm_self();
            let context = ctx.read().expect("udm ctx");
            context.sdm_subscriptions_for_supi(supi)
        };
        assert_eq!(stored.len(), 1);
        let stored_cb = stored[0].callback_reference.clone().expect("stored");
        assert_eq!(stored_cb, callback, "the token is kept verbatim");

        let notification = serde_json::json!({
            "subscriptionId": stored[0].id,
            "notifyItems": [{
                "resourceId": format!("/nudm-sdm/v2/{supi}/am-data"),
                "changes": [{"op": "REPLACE", "path": "/gpsis", "newValue": ["msisdn-4917492"]}],
            }],
        });
        let forged = format!("{}{}", &stored_cb[..stored_cb.len() - 4], "0000");
        let refused = crate::sbi_path::udm_sbi_send_callback_notification(
            nextgcore_sbi::callback::Callback::NUDM_UECM_DEREGISTRATION,
            &forged,
            None,
            &notification,
        )
        .await
        .expect("delivered");
        let gpsi = || {
            nextgcore_amfd::context::amf_self()
                .read()
                .expect("amf ctx")
                .amf_ue_find_by_supi(supi)
                .and_then(|ue| ue.gpsi.clone())
        };
        assert_eq!(refused.status, 404, "another token");
        assert_eq!(gpsi(), None, "nothing applied");
        let applied = crate::sbi_path::udm_sbi_send_callback_notification(
            nextgcore_sbi::callback::Callback::NUDM_UECM_DEREGISTRATION,
            &stored_cb,
            None,
            &notification,
        )
        .await
        .expect("delivered");
        amf.stop().await.expect("stop");
        assert_eq!(applied.status, 204, "{:?}", applied.http.content);
        assert_eq!(gpsi().as_deref(), Some("msisdn-4917492"));
    }

    // ========================================================================
    // udmd-07: SDM subscribe persists; unsubscribe 404-on-missing
    // ========================================================================

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn test_sdm_subscribe_persists_and_unsubscribe_is_idempotent() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        // Serialize on udmd's global-context/UDR-env guard: this test re-inits
        // the process-global UDM context and/or sets UDR_SBI_* env vars, which
        // races any other udmd test doing the same (the CI-flaky AUTS-resync).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_core::test_log::init();
        use nextgcore_sbi::message::{SbiHeader, SbiHttpMessage, SbiRequest};

        udm_context_init(64, 64);
        // No address for the UDR to call, so it is not asked.
        crate::ee_amf::set_notify_base(None);
        let supi = "imsi-udmd07-0001";

        let request = SbiRequest {
            header: SbiHeader::with_method_uri(
                "POST",
                format!("/nudm-sdm/v2/{supi}/sdm-subscriptions"),
            ),
            http: SbiHttpMessage {
                content: Some(
                    serde_json::json!({
                        "nfInstanceId": "amf-test-001",
                        "callbackReference": "http://amf.example.org/sdm-notify",
                        "monitoredResourceUris": [
                            format!("/nudm-sdm/v2/{supi}/am-data")
                        ]
                    })
                    .to_string(),
                ),
                ..Default::default()
            },
            ..Default::default()
        };

        // Subscribe → 201 + Location header.
        let resp = handle_sdm_subscribe(supi, &crate::app::as_test_consumer(&request)).await;
        assert_eq!(resp.status, 201, "subscribe must return 201");
        // #1775: the UDR-leg reconcile it spawned finishes under this test's locks.
        crate::sdm_udr::wait_idle().await;
        // set_header lowercases header keys (HTTP/2 convention).
        let loc = resp
            .http
            .headers
            .get("location")
            .cloned()
            .unwrap_or_default();
        assert!(loc.contains(supi), "Location must contain SUPI");
        assert!(
            loc.contains("sdm-subscriptions"),
            "Location must reference sdm-subscriptions"
        );

        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap();
        let sub_id = body
            .get("subscriptionId")
            .and_then(|v| v.as_str())
            .expect("subscriptionId must be present in body")
            .to_string();

        // Subscription must be findable in context.
        {
            let ctx = udm_self();
            let context = ctx.read().unwrap();
            assert!(
                context.sdm_subscription_find_by_id(&sub_id).is_some(),
                "subscription must be stored in context after subscribe"
            );
        }

        // Unsubscribe with a bad id → 404.
        let resp = handle_sdm_unsubscribe(
            supi,
            "nonexistent-uuid-0000",
            &crate::app::as_test_consumer(&SbiRequest::default()),
        )
        .await;
        assert_eq!(resp.status, 404, "missing subscription must be 404");
        let pd: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap();
        assert_eq!(
            pd.get("cause").and_then(|v| v.as_str()),
            Some("SUBSCRIPTION_NOT_FOUND"),
            "TS 29.503 Table 6.1.3.4.3.1-3"
        );

        // Unsubscribe with the real id → 204.
        let resp = handle_sdm_unsubscribe(
            supi,
            &sub_id,
            &crate::app::as_test_consumer(&SbiRequest::default()),
        )
        .await;
        assert_eq!(resp.status, 204, "valid unsubscribe must return 204");
        // #1775: the UDR-leg reconcile it spawned finishes under this test's locks.
        crate::sdm_udr::wait_idle().await;

        // Must be removed from context.
        {
            let ctx = udm_self();
            let context = ctx.read().unwrap();
            assert!(
                context.sdm_subscription_find_by_id(&sub_id).is_none(),
                "subscription must be removed from context after unsubscribe"
            );
        }
    }

    // ========================================================================
    // udmd-09: auth-event handler returns 201 + Location header (TS 29.503 §5.4)
    // ========================================================================

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn test_auth_event_returns_201_with_location_header() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        // Serialize on udmd's global-context/UDR-env guard: this test re-inits
        // the process-global UDM context and/or sets UDR_SBI_* env vars, which
        // races any other udmd test doing the same (the CI-flaky AUTS-resync).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_core::test_log::init();
        use nextgcore_sbi::message::{SbiHeader, SbiHttpMessage, SbiRequest};

        udm_context_init(64, 64);
        let supi = "imsi-udmd09-0001";

        let request = SbiRequest {
            header: SbiHeader::with_method_uri("POST", format!("/nudm-ueau/v1/{supi}/auth-events")),
            http: SbiHttpMessage {
                content: Some(
                    serde_json::json!({
                        "nfInstanceId": "ausf-0001",
                        "success": true,
                        "timeStamp": "2026-01-01T00:00:00Z",
                        "authType": "5G_AKA",
                        "servingNetworkName": "5G:mnc001.mcc001.3gppnetwork.org"
                    })
                    .to_string(),
                ),
                ..Default::default()
            },
            ..Default::default()
        };

        let resp = handle_auth_event(supi, &request).await;
        assert_eq!(resp.status, 201, "auth-event must return 201");

        // udmd-09: Location header must reference the auth-events sub-resource.
        // set_header lowercases all keys (HTTP/2 convention).
        let loc = resp
            .http
            .headers
            .get("location")
            .cloned()
            .unwrap_or_default();
        assert!(
            loc.contains("auth-events"),
            "Location must reference auth-events resource; got: {loc}"
        );
        assert!(
            loc.starts_with("/nudm-ueau/v1/"),
            "Location must use nudm-ueau service path; got: {loc}"
        );
    }

    // ========================================================================
    // udmd#0: EE subscribe persists; unsubscribe 404-on-missing then 204
    // ========================================================================

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn test_ee_subscribe_persists_and_unsubscribe_404_then_204() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        // Serialize on udmd's global-context/UDR-env guard: this test re-inits
        // the process-global UDM context and/or sets UDR_SBI_* env vars, which
        // races any other udmd test doing the same (the CI-flaky AUTS-resync).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_core::test_log::init();
        use nextgcore_sbi::message::{SbiHeader, SbiHttpMessage, SbiRequest};
        udm_context_init(64, 64);
        let ue = "imsi-udmdee-0001";
        // Missing monitoringConfigurations -> 400 MANDATORY_IE_MISSING.
        let bad = SbiRequest {
            header: SbiHeader::with_method_uri(
                "POST",
                format!("/nudm-ee/v1/{ue}/ee-subscriptions"),
            ),
            http: SbiHttpMessage {
                content: Some(
                    serde_json::json!({"callbackReference":"http://nef.example.org/ee-notify"})
                        .to_string(),
                ),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            handle_ee_subscribe(ue, &crate::app::as_test_consumer(&bad))
                .await
                .status,
            400
        );
        // Valid -> 201 + Location + echoed eeSubscription.subscriptionId.
        let req = SbiRequest {
            header: SbiHeader::with_method_uri(
                "POST",
                format!("/nudm-ee/v1/{ue}/ee-subscriptions"),
            ),
            http: SbiHttpMessage {
                content: Some(
                    serde_json::json!({
                        "callbackReference": "http://nef.example.org/ee-notify",
                        "monitoringConfigurations": {"1": {"eventType": "LOSS_OF_CONNECTIVITY"}}
                    })
                    .to_string(),
                ),
                ..Default::default()
            },
            ..Default::default()
        };
        let resp = handle_ee_subscribe(ue, &crate::app::as_test_consumer(&req)).await;
        assert_eq!(resp.status, 201);
        let loc = resp
            .http
            .headers
            .get("location")
            .cloned()
            .unwrap_or_default();
        assert!(loc.contains(ue) && loc.contains("ee-subscriptions"));
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap();
        let sub_id = body
            .get("eeSubscription")
            .and_then(|s| s.get("subscriptionId"))
            .and_then(|v| v.as_str())
            .expect("subscriptionId echoed")
            .to_string();
        assert_eq!(
            handle_ee_unsubscribe(
                ue,
                "nope-uuid",
                &crate::app::as_test_consumer(&SbiRequest::default())
            )
            .await
            .status,
            404
        );
        assert_eq!(
            handle_ee_unsubscribe(
                ue,
                &sub_id,
                &crate::app::as_test_consumer(&SbiRequest::default())
            )
            .await
            .status,
            204
        );
    }

    // ========================================================================
    // udmd#1: SoR/UPU ack requires provisioningTime, returns 204 on valid
    // ========================================================================

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state (current-thread test)
    async fn test_sor_upu_ack_requires_provisioning_time_then_204() {
        // Serialize on udmd's global-context/UDR-env guard: this test re-inits
        // the process-global UDM context and/or sets UDR_SBI_* env vars, which
        // races any other udmd test doing the same (the CI-flaky AUTS-resync).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use nextgcore_sbi::message::{SbiHeader, SbiHttpMessage, SbiRequest};
        let supi = "imsi-udmdsor-0001";
        // Missing provisioningTime -> 400.
        let bad = SbiRequest {
            header: SbiHeader::with_method_uri(
                "PUT",
                format!("/nudm-sdm/v2/{supi}/am-data/sor-ack"),
            ),
            http: SbiHttpMessage {
                content: Some("{}".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(handle_sor_ack(supi, &bad).await.status, 400);
        // Valid SoR ack -> 204.
        let ok = SbiRequest {
            header: SbiHeader::with_method_uri(
                "PUT",
                format!("/nudm-sdm/v2/{supi}/am-data/sor-ack"),
            ),
            http: SbiHttpMessage {
                content: Some(
                    serde_json::json!({"provisioningTime": "2026-01-01T00:00:00Z"}).to_string(),
                ),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(handle_sor_ack(supi, &ok).await.status, 204);
        // Valid UPU ack -> 204.
        let ok_upu = SbiRequest {
            header: SbiHeader::with_method_uri(
                "PUT",
                format!("/nudm-sdm/v2/{supi}/am-data/upu-ack"),
            ),
            http: SbiHttpMessage {
                content: Some(
                    serde_json::json!({"provisioningTime": "2026-01-01T00:00:00Z"}).to_string(),
                ),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(handle_upu_ack(supi, &ok_upu).await.status, 204);
    }

    // ========================================================================
    // Wave-6 F-06: SoR/UPU ack MAC verification (TS 33.501 §6.14.2.1 steps
    // 13-15 / §6.15.2.1 step 9) — constant-time compare + single-use replay
    // defence + fail-closed on mismatch/unexpected ack. The ack MACs are
    // produced by the REAL F-01 KDF (nextgcore_crypt), never a canned string.
    // ========================================================================

    /// A known KAUSF the UE and the (test-seeded) UDM both hold.
    fn f06_kausf(seed: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = seed ^ (i as u8);
        }
        k
    }

    fn put_ack(supi: &str, resource: &str, body: serde_json::Value) -> SbiRequest {
        use nextgcore_sbi::message::{SbiHeader, SbiHttpMessage};
        SbiRequest {
            header: SbiHeader::with_method_uri(
                "PUT",
                format!("/nudm-sdm/v2/{supi}/am-data/{resource}"),
            ),
            http: SbiHttpMessage {
                content: Some(body.to_string()),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// ct_compare is a genuine constant-time-style fold-XOR: equal → true,
    /// any single-bit difference → false, and a length mismatch → false.
    #[test]
    fn f06_ct_compare_behaviour() {
        let a = [0xAAu8; 16];
        assert!(ct_compare(&a, &a));
        let mut b = a;
        b[7] ^= 0x01;
        assert!(!ct_compare(&a, &b), "one flipped bit must fail");
        assert!(!ct_compare(&a[..8], &a), "length mismatch must fail");
        assert!(!ct_compare(&[], &a));
    }

    /// The handler compares the secret MAC with `ct_compare` (never a plain
    /// `==` on the byte slices) and clears the expected XMAC single-use — a
    /// mechanical grep-assert of the falsifiable acceptance line.
    #[test]
    fn f06_handler_uses_ct_compare_and_single_use_clear() {
        let src = include_str!("app.rs");
        assert!(
            src.contains("fn ct_compare("),
            "ct_compare helper must exist"
        );
        assert!(
            src.contains("ct_compare(&mac, &xmac)"),
            "handle_ack_info must compare via ct_compare, not =="
        );
        assert!(
            src.contains("Single-use: record the ack AND clear the expected XMAC"),
            "the single-use XMAC clear must be documented at the match site"
        );
    }

    /// SoR happy path: expected XMAC seeded (F-04 path) + correct SoR-MAC-I_UE
    /// (F-01 KDF) → 204, ack recorded, expected XMAC consumed; a SECOND identical
    /// PUT → 400 (single-use / replay defence).
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn f06_sor_ack_happy_then_replay_rejected() {
        // Serialize on the shared context guard: this test mutates the
        // process-global UDM context (udm_context_init/udm_self) and must
        // not interleave with other guarded tests (CI flake root cause).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-f06sor-0001";
        let kausf = f06_kausf(0xB1);
        let counter = 0x0001u16;
        // The network's SoR-XMAC-I_UE == the UE's SoR-MAC-I_UE (both Annex A.18).
        let xmac = nextgcore_crypt::kdf::nextgcore_kdf_sor_mac_iue(&kausf, counter);
        assert!(udm_self()
            .read()
            .unwrap()
            .sor_store_expected_xmac(supi, xmac, counter));

        let mac_hex = crate::nudm_handler::bytes_to_hex(&xmac);
        let ok = put_ack(
            supi,
            "sor-ack",
            serde_json::json!({
                "provisioningTime": "2026-07-01T00:00:00Z",
                "sorMacIue": mac_hex,
            }),
        );
        assert_eq!(
            handle_sor_ack(supi, &ok).await.status,
            204,
            "valid MAC → 204"
        );

        // Ack state recorded + expected XMAC consumed (single-use).
        let ue = udm_self().read().unwrap().ue_find_by_supi(supi).unwrap();
        assert!(ue.sor_ack.is_some(), "ack state must be persisted");
        assert_eq!(ue.sor_ack.as_ref().unwrap().counter, Some(counter));
        assert!(!ue.sor_ack.as_ref().unwrap().ue_not_reachable);
        assert!(
            ue.expected_sor_xmac_iue.is_none(),
            "expected XMAC must be cleared"
        );

        // Replayed identical ack → 400 (nothing outstanding to compare).
        assert_eq!(
            handle_sor_ack(supi, &ok).await.status,
            400,
            "replayed ack must be rejected (single-use)"
        );
    }

    /// SoR wrong MAC: one flipped hex digit → 400 and NO ack state recorded,
    /// expected XMAC preserved (a 204 on a mismatched MAC would be a fail).
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn f06_sor_ack_wrong_mac_rejected_state_unchanged() {
        // Serialize on the shared context guard: this test mutates the
        // process-global UDM context (udm_context_init/udm_self) and must
        // not interleave with other guarded tests (CI flake root cause).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-f06sor-0002";
        let kausf = f06_kausf(0x5C);
        let counter = 0x0002u16;
        let xmac = nextgcore_crypt::kdf::nextgcore_kdf_sor_mac_iue(&kausf, counter);
        assert!(udm_self()
            .read()
            .unwrap()
            .sor_store_expected_xmac(supi, xmac, counter));

        // Flip one bit of the MAC the UE sends.
        let mut wrong = xmac;
        wrong[0] ^= 0x01;
        let bad = put_ack(
            supi,
            "sor-ack",
            serde_json::json!({
                "provisioningTime": "2026-07-01T00:00:00Z",
                "sorMacIue": crate::nudm_handler::bytes_to_hex(&wrong),
            }),
        );
        assert_eq!(
            handle_sor_ack(supi, &bad).await.status,
            400,
            "wrong MAC → 400"
        );

        let ue = udm_self().read().unwrap().ue_find_by_supi(supi).unwrap();
        assert!(ue.sor_ack.is_none(), "mismatch must NOT record ack state");
        assert!(
            ue.expected_sor_xmac_iue.is_some(),
            "expected XMAC must survive a failed verify (still awaiting a valid ack)"
        );
    }

    /// Outstanding XMAC but the UE omits the MAC → 400 (the MAC is required to
    /// acknowledge a protected update); no ack recorded.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn f06_sor_ack_missing_mac_when_outstanding_rejected() {
        // Serialize on the shared context guard: this test mutates the
        // process-global UDM context (udm_context_init/udm_self) and must
        // not interleave with other guarded tests (CI flake root cause).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-f06sor-0003";
        let xmac = nextgcore_crypt::kdf::nextgcore_kdf_sor_mac_iue(&f06_kausf(0x21), 0x0001);
        assert!(udm_self()
            .read()
            .unwrap()
            .sor_store_expected_xmac(supi, xmac, 0x0001));
        let bare = put_ack(
            supi,
            "sor-ack",
            serde_json::json!({"provisioningTime": "2026-07-01T00:00:00Z"}),
        );
        assert_eq!(handle_sor_ack(supi, &bare).await.status, 400);
        let ue = udm_self().read().unwrap().ue_find_by_supi(supi).unwrap();
        assert!(ue.sor_ack.is_none());
        assert!(ue.expected_sor_xmac_iue.is_some());
    }

    /// A MAC supplied with NO outstanding update → 400 (unexpected ack).
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn f06_sor_ack_unexpected_mac_rejected() {
        // Serialize on the shared context guard: this test mutates the
        // process-global UDM context (udm_context_init/udm_self) and must
        // not interleave with other guarded tests (CI flake root cause).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-f06sor-0004";
        let mac = crate::nudm_handler::bytes_to_hex(&[0xAB; 16]);
        let req = put_ack(
            supi,
            "sor-ack",
            serde_json::json!({
                "provisioningTime": "2026-07-01T00:00:00Z",
                "sorMacIue": mac,
            }),
        );
        assert_eq!(handle_sor_ack(supi, &req).await.status, 400);
    }

    /// Legacy plain ack (no MAC, nothing outstanding) → 204 — the pre-F-06
    /// contract and the matched sim (which never sends SoR acks) stay green.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn f06_legacy_plain_ack_still_204() {
        // Serialize on the shared context guard: this test mutates the
        // process-global UDM context (udm_context_init/udm_self) and must
        // not interleave with other guarded tests (CI flake root cause).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-f06legacy-0001";
        let req = put_ack(
            supi,
            "sor-ack",
            serde_json::json!({"provisioningTime": "2026-07-01T00:00:00Z"}),
        );
        assert_eq!(handle_sor_ack(supi, &req).await.status, 204);
    }

    /// ueNotReachable=true (AMF-reported) → 204 without a MAC check; ack state
    /// recorded and the outstanding XMAC consumed.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn f06_sor_ack_ue_not_reachable_records_without_mac() {
        // Serialize on the shared context guard: this test mutates the
        // process-global UDM context (udm_context_init/udm_self) and must
        // not interleave with other guarded tests (CI flake root cause).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-f06sor-0005";
        let xmac = nextgcore_crypt::kdf::nextgcore_kdf_sor_mac_iue(&f06_kausf(0x33), 0x0001);
        assert!(udm_self()
            .read()
            .unwrap()
            .sor_store_expected_xmac(supi, xmac, 0x0001));
        let req = put_ack(
            supi,
            "sor-ack",
            serde_json::json!({
                "provisioningTime": "2026-07-01T00:00:00Z",
                "ueNotReachable": true,
            }),
        );
        assert_eq!(handle_sor_ack(supi, &req).await.status, 204);
        let ue = udm_self().read().unwrap().ue_find_by_supi(supi).unwrap();
        assert!(ue.sor_ack.as_ref().unwrap().ue_not_reachable);
        assert!(ue.expected_sor_xmac_iue.is_none());
    }

    /// Transparent-container-form ack (TS 24.501 §9.11.3.51): the SoR-MAC-I_UE
    /// occupies octets 5-20 (0-indexed `[4..20]`) of the base64 `Bytes`
    /// container. Golden container vector locks the octet-slice rule.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn f06_sor_ack_transparent_container_form_verifies() {
        // Serialize on the shared context guard: this test mutates the
        // process-global UDM context (udm_context_init/udm_self) and must
        // not interleave with other guarded tests (CI flake root cause).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-f06sor-0006";
        let counter = 0x0001u16;
        let xmac = nextgcore_crypt::kdf::nextgcore_kdf_sor_mac_iue(&f06_kausf(0x44), counter);
        assert!(udm_self()
            .read()
            .unwrap()
            .sor_store_expected_xmac(supi, xmac, counter));

        // Hand-built SOR transparent container: octet 4 (index 3) = SOR header
        // (ack, list-type bits), octets 5-20 (index [4..20]) = SoR-MAC-I_UE.
        let mut container = vec![0x00, 0x00, 0x00, 0x08]; // 4-octet lead-in incl. header
        container.extend_from_slice(&xmac); // 16 MAC octets
        assert_eq!(container.len(), 20, "container is exactly 20 octets");
        let b64 = nextgcore_crypt::base64::encode(&container);

        let req = put_ack(
            supi,
            "sor-ack",
            serde_json::json!({
                "provisioningTime": "2026-07-01T00:00:00Z",
                "sorTransparentContainer": b64,
            }),
        );
        assert_eq!(handle_sor_ack(supi, &req).await.status, 204);
        assert!(udm_self()
            .read()
            .unwrap()
            .ue_find_by_supi(supi)
            .unwrap()
            .expected_sor_xmac_iue
            .is_none());
    }

    /// UPU mirror: happy path (correct UPU-MAC-I_UE via F-01 A.20 KDF) → 204,
    /// then replay → 400; a wrong MAC → 400 with state preserved.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn f06_upu_ack_happy_replay_and_wrong_mac() {
        // Serialize on the shared context guard: this test mutates the
        // process-global UDM context (udm_context_init/udm_self) and must
        // not interleave with other guarded tests (CI flake root cause).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-f06upu-0001";
        let counter = 0x0001u16;
        let xmac = nextgcore_crypt::kdf::nextgcore_kdf_upu_mac_iue(&f06_kausf(0x77), counter);
        assert!(udm_self()
            .read()
            .unwrap()
            .upu_store_expected_xmac(supi, xmac, counter));

        let ok = put_ack(
            supi,
            "upu-ack",
            serde_json::json!({
                "provisioningTime": "2026-07-01T00:00:00Z",
                "upuMacIue": crate::nudm_handler::bytes_to_hex(&xmac),
            }),
        );
        assert_eq!(handle_upu_ack(supi, &ok).await.status, 204);
        let ue = udm_self().read().unwrap().ue_find_by_supi(supi).unwrap();
        assert!(ue.upu_ack.is_some());
        assert!(ue.expected_upu_xmac_iue.is_none());
        // Replay → 400.
        assert_eq!(handle_upu_ack(supi, &ok).await.status, 400);

        // Fresh outstanding XMAC, wrong MAC → 400, state preserved.
        let supi2 = "imsi-f06upu-0002";
        let xmac2 = nextgcore_crypt::kdf::nextgcore_kdf_upu_mac_iue(&f06_kausf(0x88), 0x0002);
        assert!(udm_self()
            .read()
            .unwrap()
            .upu_store_expected_xmac(supi2, xmac2, 0x0002));
        let mut wrong = xmac2;
        wrong[15] ^= 0x80;
        let bad = put_ack(
            supi2,
            "upu-ack",
            serde_json::json!({
                "provisioningTime": "2026-07-01T00:00:00Z",
                "upuMacIue": crate::nudm_handler::bytes_to_hex(&wrong),
            }),
        );
        assert_eq!(handle_upu_ack(supi2, &bad).await.status, 400);
        let ue2 = udm_self().read().unwrap().ue_find_by_supi(supi2).unwrap();
        assert!(ue2.upu_ack.is_none());
        assert!(ue2.expected_upu_xmac_iue.is_some());
    }

    // ==================================================================
    // #83: SDM Subscribe validates its mandatory IEs; EE Modify applies
    // the patch it used to discard.
    // ==================================================================

    fn sdm_subscribe_request(body: serde_json::Value) -> SbiRequest {
        let mut req = SbiRequest::post("/nudm-sdm/v2/imsi-001010000000001/sdm-subscriptions");
        req.http.content = Some(body.to_string());
        req
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize process-global UDM state (context, UDM_NOTIFY_DISABLE, SBI profile)
    async fn sdm_subscribe_refuses_a_subscription_missing_a_mandatory_ie() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-001010000000001";

        let full = serde_json::json!({
            "nfInstanceId": "nf-1",
            "callbackReference": "http://consumer.example.com/cb",
            "monitoredResourceUris": ["/nudm-sdm/v2/imsi-001010000000001/am-data"],
        });

        // Each mandatory IE removed in turn must be a 400 with a
        // MANDATORY_IE_MISSING cause naming it. This handler used to answer 201
        // for a body missing all three, so a consumer with a broken subscribe
        // request got a subscription id back and monitored nothing.
        for ie in ["nfInstanceId", "callbackReference", "monitoredResourceUris"] {
            let mut body = full.clone();
            body.as_object_mut().expect("object").remove(ie);
            let resp = handle_sdm_subscribe(
                supi,
                &crate::app::as_test_consumer(&sdm_subscribe_request(body)),
            )
            .await;
            assert_eq!(
                resp.status, 400,
                "a subscription missing {ie} must be refused"
            );
            let problem: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("JSON");
            assert_eq!(problem["cause"], "MANDATORY_IE_MISSING", "for {ie}");
            assert!(
                problem["detail"].as_str().expect("detail").contains(ie),
                "the refusal must name the missing IE: {problem}"
            );
        }

        // An EMPTY monitoredResourceUris is refused too: minItems is 1, and an
        // empty list is what a consumer produces when its own resource list came
        // out empty — a bug to surface, not a whole-UE subscription to infer.
        let mut empty = full.clone();
        empty["monitoredResourceUris"] = serde_json::json!([]);
        let resp = handle_sdm_subscribe(
            supi,
            &crate::app::as_test_consumer(&sdm_subscribe_request(empty)),
        )
        .await;
        assert_eq!(resp.status, 400);

        // A complete body is still accepted, with the v2 Location.
        let resp = handle_sdm_subscribe(
            supi,
            &crate::app::as_test_consumer(&sdm_subscribe_request(full)),
        )
        .await;
        assert_eq!(resp.status, 201);
        // #1775: the UDR-leg reconcile it spawned finishes under this test's locks.
        crate::sdm_udr::wait_idle().await;
        let location = resp
            .http
            .get_header("location")
            .expect("Location header")
            .clone();
        assert!(
            location.contains("/nudm-sdm/v2/"),
            "Nudm_SDM is v2; a v1 Location hands out an undefined path: {location}"
        );

        // Clean up so the notify tests are not perturbed by this subscription.
        clear_sdm_subscriptions_for(supi);
    }

    /// Drop every SDM subscription for `supi`.
    ///
    /// A plain fn rather than inline in the async test: the read guard must not be
    /// held across the test's remaining awaits, and keeping the borrow inside one
    /// synchronous frame is the simplest way to guarantee that.
    fn clear_sdm_subscriptions_for(supi: &str) {
        let ctx = udm_self();
        let Ok(context) = ctx.read() else { return };
        for sub in context.sdm_subscriptions_for_supi(supi) {
            context.sdm_subscription_remove(&sub.id);
        }
    }

    /// #2125 (TS 29.503 §5.5.2.2.2, §6.4.6.2.2 ReportingOptions.expiry): an EE
    /// subscription's expiry is granted, capped at `ee_max_lifetime_secs`, and
    /// echoed; an expiry already passed is refused 400 and nothing is stored; a
    /// PATCH moves it (the consumer's refresh), capped the same way, and a past one
    /// leaves the stored expiry alone. Once lapsed, a subscription is reported
    /// nothing, a refresh finds it gone (404), and the sweep removes it and
    /// deletes the subscription it held at the AMF. One without an expiry stays.
    ///
    /// REVERT-VERIFIED: with the cap dropped in `ee_grant_expiry`, the `capped`
    /// assertion fails; with the `is_expired` filter dropped from
    /// `ee_subscriptions_for_supi`, the `lapsed is reported nothing` assertion
    /// fails; with `ee_subscriptions_take_expired` taking nothing, the `swept`
    /// assertion fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize process-global UDM state
    async fn an_ee_subscription_lapses_at_its_granted_expiry_2125() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let ue = "imsi-001010000002125";
        let at = |secs: u64| nextgcore_sbi::datetime::epoch_to_rfc3339(secs);
        let body = |expiry: Option<String>| {
            let mut b = serde_json::json!({
                "callbackReference": "http://nef.example.org/ee-notify",
                "monitoringConfigurations": {"1": {"eventType": "LOSS_OF_CONNECTIVITY"}}
            });
            if let Some(e) = expiry {
                b["reportingOptions"] = serde_json::json!({ "expiry": e });
            }
            b
        };
        let subscribe = |b: serde_json::Value| async move {
            let mut req = SbiRequest::post(format!("/nudm-ee/v1/{ue}/ee-subscriptions"));
            req.http.content = Some(b.to_string());
            handle_ee_subscribe(ue, &crate::app::as_test_consumer(&req)).await
        };
        let modify = |id: String, patch: serde_json::Value| async move {
            let mut req = SbiRequest::patch(format!("/nudm-ee/v1/{ue}/ee-subscriptions/{id}"));
            req.http.content = Some(patch.to_string());
            handle_ee_modify(ue, &id, &crate::app::as_test_consumer(&req)).await
        };
        let json = |r: &SbiResponse| -> serde_json::Value {
            serde_json::from_str(r.http.content.as_deref().unwrap_or("{}")).unwrap_or_default()
        };
        let stored = |id: &str| udm_self().read().unwrap().ee_subscription_find_by_id(id);
        let max = crate::context::ee_max_lifetime_secs();
        let now = crate::context::now_unix_secs();

        // Asked ten years ahead: granted at most the cap, echoed.
        let far = subscribe(body(Some(at(now + 10 * 365 * 86_400)))).await;
        assert_eq!(far.status, 201, "{:?}", far.http.content);
        let far_echo = json(&far);
        let far_id = far_echo["eeSubscription"]["subscriptionId"]
            .as_str()
            .expect("id")
            .to_string();
        let granted = far_echo
            .pointer("/eeSubscription/reportingOptions/expiry")
            .and_then(|v| v.as_str())
            .and_then(nextgcore_sbi::datetime::rfc3339_to_epoch)
            .expect("the granted expiry is echoed");
        assert!(
            (now + max..=crate::context::now_unix_secs() + max).contains(&granted),
            "capped: {granted} vs {now}+{max}"
        );
        assert_eq!(stored(&far_id).and_then(|s| s.expiry), Some(granted));

        // Already passed: refused, nothing stored.
        let before = udm_self()
            .read()
            .unwrap()
            .ee_subscriptions_for_supi(ue)
            .len();
        let past = subscribe(body(Some(at(now - 1)))).await;
        assert_eq!(past.status, 400, "{:?}", past.http.content);
        assert_eq!(
            udm_self()
                .read()
                .unwrap()
                .ee_subscriptions_for_supi(ue)
                .len(),
            before
        );

        // Short-lived, and one with no expiry at all.
        let short = subscribe(body(Some(at(now + 120)))).await;
        assert_eq!(short.status, 201);
        let short_id = json(&short)["eeSubscription"]["subscriptionId"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(stored(&short_id).and_then(|s| s.expiry), Some(now + 120));
        let open = subscribe(body(None)).await;
        assert_eq!(open.status, 201);
        let open_id = json(&open)["eeSubscription"]["subscriptionId"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(stored(&open_id).and_then(|s| s.expiry), None);

        // The refresh: moved, capped; a past one changes nothing.
        let refresh = |e: String| serde_json::json!([{ "op": "add", "path": "/reportingOptions", "value": { "expiry": e } }]);
        let r = modify(short_id.clone(), refresh(at(now + 300))).await;
        assert_eq!(r.status, 204, "{:?}", r.http.content);
        assert_eq!(stored(&short_id).and_then(|s| s.expiry), Some(now + 300));
        let r = modify(short_id.clone(), refresh(at(now + 10 * 365 * 86_400))).await;
        let capped = stored(&short_id).and_then(|s| s.expiry).unwrap();
        assert!(
            capped <= crate::context::now_unix_secs() + max,
            "capped on refresh"
        );
        // #2149: a shortened grant is answered 200 with a PatchResult naming
        // the expiry and the DateTime granted, so the consumer learns it.
        assert_eq!(r.status, 200, "{:?}", r.http.content);
        assert_eq!(
            json(&r),
            serde_json::json!({ "report": [{
                "path": "/reportingOptions/expiry",
                "reason": format!("granted {}", at(capped)),
            }]}),
            "the shortened grant is reported"
        );
        let r = modify(short_id.clone(), refresh(at(now - 1))).await;
        assert_eq!(r.status, 400);
        assert_eq!(stored(&short_id).and_then(|s| s.expiry), Some(capped));

        // A lapsed one (stored with an expiry a second ago, with an AMF leg).
        let deletes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = deletes.clone();
        let (amf, amf_addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let seen = seen.clone();
                async move {
                    if req.header.method == "DELETE" {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    SbiResponse::with_status(204)
                }
            })
            .await;
        let mut lapsed = crate::context::UdmEeSubscription::for_ue(
            ue,
            "http://nef.example.org/ee-notify",
            body(Some(at(now - 1))).to_string(),
        );
        lapsed.owner = Some(TEST_CONSUMER_1865.to_string());
        lapsed.amf_leg = Some(crate::context::AmfEeLeg {
            subscription_uri: format!(
                "http://127.0.0.1:{}/namf-evts/v1/subscriptions/s-2125",
                amf_addr.port()
            ),
            change_token: "t".to_string(),
            amf_instance_id: Some("amf-2125".to_string()),
            notify_uri: "http://nef.example.org/ee-notify".to_string(),
            events: vec![serde_json::json!({ "type": "LOSS_OF_CONNECTIVITY_REPORT" })],
            expiry: None,
            amf_expiry: None,
        });
        let lapsed_id = lapsed.id.clone();
        udm_self().read().unwrap().ee_subscription_insert(lapsed);
        let reported: Vec<String> = udm_self()
            .read()
            .unwrap()
            .ee_subscriptions_for_supi(ue)
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert!(
            !reported.contains(&lapsed_id),
            "lapsed is reported nothing: {reported:?}"
        );
        assert!(reported.contains(&open_id) && reported.contains(&short_id));
        let r = modify(lapsed_id.clone(), refresh(at(now + 300))).await;
        assert_eq!(r.status, 404, "a refresh after the expiry finds it gone");
        // #2149 (R42 on #2144): and so does a DELETE, which releases its AMF
        // leg now rather than at the sweep.
        let mut del = SbiRequest::delete(format!("/nudm-ee/v1/{ue}/ee-subscriptions/{lapsed_id}"));
        del.http.content = None;
        let r = handle_ee_unsubscribe(ue, &lapsed_id, &crate::app::as_test_consumer(&del)).await;
        assert_eq!(r.status, 404, "a DELETE after the expiry finds it gone");
        assert!(stored(&lapsed_id).is_none(), "and it is removed");
        assert_eq!(
            deletes.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "its AMF subscription is deleted by the DELETE"
        );

        let swept = sweep_expired_ee_subscriptions(crate::context::now_unix_secs()).await;
        amf.stop().await.ok();
        assert_eq!(swept, 0, "the DELETE already removed it");
        assert_eq!(
            deletes.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "and its AMF subscription is deleted once"
        );
        for id in [&far_id, &short_id, &open_id] {
            assert!(stored(id).is_some(), "{id} is not swept");
        }
        for id in [far_id, short_id, open_id] {
            udm_self().read().unwrap().ee_subscription_remove(&id);
        }
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize process-global UDM state (context, UDM_NOTIFY_DISABLE, SBI profile)
    async fn ee_modify_applies_the_patch_and_the_change_is_readable_back() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let ue = "imsi-001010000000083";

        let original = serde_json::json!({
            "callbackReference": "http://consumer.example.com/ee",
            "monitoringConfigurations": { "1": { "eventType": "LOSS_OF_CONNECTIVITY" } },
        });
        let mut sub = crate::context::UdmEeSubscription::for_ue(
            ue,
            "http://consumer.example.com/ee",
            original.to_string(),
        );
        // #1865: owned by the consumer the PATCHes below come from, so the test
        // does not depend on a sibling having selected the dev profile.
        sub.owner = Some(TEST_CONSUMER_1865.to_string());
        let sub_id = sub.id.clone();
        {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            context.ee_subscription_insert(sub);
        }

        // PatchItem array form.
        let patch = serde_json::json!([{
            "op": "replace",
            "path": "/monitoringConfigurations",
            "value": { "2": { "eventType": "UE_REACHABILITY_FOR_DATA" } },
        }]);
        let mut req = SbiRequest::patch(format!("/nudm-ee/v1/{ue}/ee-subscriptions/{sub_id}"));
        req.http.content = Some(patch.to_string());
        let resp = handle_ee_modify(ue, &sub_id, &crate::app::as_test_consumer(&req)).await;
        assert_eq!(resp.status, 204);

        // Read back: the stored subscription must actually have changed. This is
        // the assertion the old handler could never satisfy — it returned 204 and
        // discarded the patch, so lifecycle management reported success while
        // diverging from state.
        let stored = {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            context.ee_subscription_find_by_id(&sub_id).expect("stored")
        };
        let raw: serde_json::Value = serde_json::from_str(&stored.raw).expect("stored JSON");
        assert_eq!(
            raw["monitoringConfigurations"]["2"]["eventType"],
            "UE_REACHABILITY_FOR_DATA"
        );
        assert!(
            raw["monitoringConfigurations"].get("1").is_none(),
            "replace must replace the member, not merge into it: {raw}"
        );

        // A patch that changes the callbackReference updates the cached copy too,
        // or the next notification goes to the old URI.
        let repoint = serde_json::json!([{
            "op": "replace",
            "path": "/callbackReference",
            "value": "http://elsewhere.example.com/ee",
        }]);
        let mut req = SbiRequest::patch(format!("/nudm-ee/v1/{ue}/ee-subscriptions/{sub_id}"));
        req.http.content = Some(repoint.to_string());
        assert_eq!(
            handle_ee_modify(ue, &sub_id, &crate::app::as_test_consumer(&req))
                .await
                .status,
            204
        );
        let stored = {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            context.ee_subscription_find_by_id(&sub_id).expect("stored")
        };
        assert_eq!(stored.callback_reference, "http://elsewhere.example.com/ee");

        // An unknown subscription is still 404, and a malformed patch is a 400
        // rather than a silent success.
        let mut req = SbiRequest::patch("/nudm-ee/v1/x/ee-subscriptions/absent");
        req.http.content = Some("[]".to_string());
        assert_eq!(
            handle_ee_modify(ue, "absent", &crate::app::as_test_consumer(&req))
                .await
                .status,
            404
        );

        for bad in [
            serde_json::json!([]),
            serde_json::json!([{ "op": "replace", "path": "/notThere", "value": 1 }]),
            serde_json::json!([{ "op": "remove", "path": "/notThere" }]),
            serde_json::json!([{ "op": "bogus", "path": "/callbackReference", "value": 1 }]),
            serde_json::json!([{ "op": "replace", "path": "/a/b", "value": 1 }]),
            serde_json::json!(42),
        ] {
            let mut req = SbiRequest::patch(format!("/nudm-ee/v1/{ue}/ee-subscriptions/{sub_id}"));
            req.http.content = Some(bad.to_string());
            assert_eq!(
                handle_ee_modify(ue, &sub_id, &crate::app::as_test_consumer(&req))
                    .await
                    .status,
                400,
                "patch {bad} must be refused"
            );
        }

        clear_ee_subscription(&sub_id);
    }

    /// Drop one EE subscription by id (see `clear_sdm_subscriptions_for`).
    fn clear_ee_subscription(id: &str) {
        let ctx = udm_self();
        let Ok(context) = ctx.read() else { return };
        context.ee_subscription_remove(id);
    }

    /// **#2133** (R42 on #2128): a PatchItem may address a nested member, so
    /// `add /reportingOptions/expiry` sets the expiry and keeps the object's
    /// other members, where `add /reportingOptions` replaces the whole object
    /// (RFC 6902 §4.1). A missing parent, a bad index or a failing op refuses
    /// the patch and changes nothing.
    ///
    /// REVERT-VERIFIED: with the pre-#2133 top-level-only rule, the nested add
    /// is refused and `expect("nested add")` panics.
    #[test]
    fn ee_patch_sets_a_nested_member_and_keeps_its_siblings_2133() {
        let mut stored = serde_json::json!({
            "callbackReference": "http://nef/cb",
            "reportingOptions": { "maxNumOfReports": 5, "expiry": "2026-01-01T00:00:00Z" },
            "monitoringConfigurations": { "1": { "eventType": "LOSS_OF_CONNECTIVITY" } },
            "list": [1, 2]
        });
        apply_ee_patch(
            &mut stored,
            &serde_json::json!([{
                "op": "add", "path": "/reportingOptions/expiry", "value": "2099-01-01T00:00:00Z"
            }]),
        )
        .expect("nested add");
        assert_eq!(
            stored["reportingOptions"],
            serde_json::json!({ "maxNumOfReports": 5, "expiry": "2099-01-01T00:00:00Z" }),
            "maxNumOfReports survives"
        );
        // The object form replaces the object, as RFC 6902 says.
        let mut whole = stored.clone();
        apply_ee_patch(
            &mut whole,
            &serde_json::json!([{
                "op": "add", "path": "/reportingOptions", "value": { "expiry": "x" }
            }]),
        )
        .expect("object add");
        assert_eq!(
            whole["reportingOptions"],
            serde_json::json!({ "expiry": "x" })
        );
        // Array members and escaped tokens.
        apply_ee_patch(
            &mut stored,
            &serde_json::json!([
                { "op": "add", "path": "/list/-", "value": 3 },
                { "op": "replace", "path": "/list/0", "value": 9 },
                { "op": "add", "path": "/monitoringConfigurations/a~1b", "value": {} }
            ]),
        )
        .expect("array and escaped ops");
        assert_eq!(stored["list"], serde_json::json!([9, 2, 3]));
        assert!(stored["monitoringConfigurations"].get("a/b").is_some());
        // Refused, and nothing applied: a missing parent after a good op.
        let before = stored.clone();
        for bad in [
            serde_json::json!([
                { "op": "add", "path": "/reportingOptions/expiry", "value": "y" },
                { "op": "add", "path": "/absent/expiry", "value": "z" }
            ]),
            serde_json::json!([{ "op": "replace", "path": "/list/7", "value": 1 }]),
            serde_json::json!([{ "op": "add", "path": "", "value": {} }]),
            serde_json::json!([{ "op": "add", "path": "/callbackReference/x", "value": 1 }]),
        ] {
            assert!(apply_ee_patch(&mut stored, &bad).is_err(), "{bad}");
            assert_eq!(stored, before, "{bad}: nothing applied");
        }
    }

    /// **#2154** (R42 on #2152): an array index is `0` or has no leading zero
    /// (RFC 6901 §4), and has no sign: `01`, `00` and `+1` are refused and
    /// change nothing; `0` and `10` are indices.
    ///
    /// REVERT-VERIFIED: with the index parsed by `str::parse` again, `/list/01`
    /// and `/list/+1` apply and the `is_err` assertion fails.
    #[test]
    fn ee_patch_refuses_an_array_index_with_a_leading_zero_2154() {
        let mut stored = serde_json::json!({ "list": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10] });
        let before = stored.clone();
        for bad in ["/list/01", "/list/00", "/list/+1", "/list/1a"] {
            assert!(
                apply_ee_patch(
                    &mut stored,
                    &serde_json::json!([{ "op": "replace", "path": bad, "value": "x" }])
                )
                .is_err(),
                "{bad}"
            );
            assert_eq!(stored, before, "{bad}: nothing applied");
        }
        apply_ee_patch(
            &mut stored,
            &serde_json::json!([
                { "op": "replace", "path": "/list/0", "value": "zero" },
                { "op": "replace", "path": "/list/10", "value": "ten" }
            ]),
        )
        .expect("well-formed indices");
        assert_eq!(stored["list"][0], "zero");
        assert_eq!(stored["list"][10], "ten");
    }

    #[test]
    fn ee_patch_accepts_the_merge_patch_form_and_refuses_nonsense() {
        let mut stored = serde_json::json!({ "callbackReference": "a", "keepMe": 1 });
        // Merge patch (RFC 7396): members replace, an explicit null removes.
        apply_ee_patch(
            &mut stored,
            &serde_json::json!({ "callbackReference": "b", "keepMe": null, "added": 2 }),
        )
        .expect("merge patch applies");
        assert_eq!(stored["callbackReference"], "b");
        assert!(stored.get("keepMe").is_none());
        assert_eq!(stored["added"], 2);

        // `add` creates a member that was not there; `replace` on the same
        // absent member does not.
        let mut fresh = serde_json::json!({});
        apply_ee_patch(
            &mut fresh,
            &serde_json::json!([{ "op": "add", "path": "/new", "value": 1 }]),
        )
        .expect("add applies");
        assert_eq!(fresh["new"], 1);
        assert!(apply_ee_patch(
            &mut serde_json::json!({}),
            &serde_json::json!([{ "op": "replace", "path": "/new", "value": 1 }])
        )
        .is_err());
    }

    // ========================================================================
    // #84: the Nudm_UECM registration surface over the WIRE
    //
    // These drive the REAL router (`udm_sbi_request_handler`) over HTTP against
    // a mock UDR that stores `context-data` resources, because the criteria are
    // routing claims: "returns the stored resource rather than 405". A
    // handler-level test cannot fail when a route arm is missing.
    // ========================================================================

    // ========================================================================
    // #226: the SDM multi-data-set GET and the absent data-set resources
    //
    // Routing claims, so they drive the REAL router over HTTP against the mock
    // UDR. A handler-level test cannot fail when a route arm is missing — which is
    // exactly the defect: `GET /nudm-sdm/v2/{supi}` reached the default handler.
    // ========================================================================

    /// Criterion 1: the whole-UE multi-data-set GET is routed and fans out.
    ///
    /// Before #226 this had only three path parts, so `route_nudm_sdm` saw an empty
    /// resource, fell to the catch-all and answered 404 `RESOURCE_URI_NOT_FOUND`.
    ///
    /// The `dataset-names` values are the TS 29.503 `DataSetName` tokens (`AM`,
    /// `SM`, …), NOT the path segments. #226's criterion writes
    /// `dataset-names=am-data,sm-data`; that spelling is not what a conformant
    /// consumer sends, and `udrd` already implements the spec tokens for the same
    /// query parameter on its own combined GET (udrd-03). The deviation is
    /// deliberate — see the spec.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn sdm_multi_data_set_get_is_routed_and_fans_out() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);

        let (udr_server, store) = start_mock_udr_context_data().await;
        let (udm_server, client) = start_real_udm().await;

        let supi = "imsi-001010000000226";
        // The combined provisioned-data document, keyed as udmd asks for it. This
        // stands in for udrd's own `dataset-names` filtering, which udrd tests.
        store.lock().unwrap_or_else(|e| e.into_inner()).insert(
            // #1934: the combined resource, with no trailing `/`.
            format!("/nudr-dr/v2/subscription-data/{supi}/provisioned-data"),
            serde_json::json!({
                "amData": {"subscribedUeAmbr": {"uplink": "1 Gbps", "downlink": "1 Gbps"}},
                "smfSelData": {"subscribedSnssaiInfos": {}},
                "smData": [{"singleNssai": {"sst": 1}}],
            }),
        );

        // No filter: every data set this UDM serves that has data.
        let resp = client
            .get(&format!("/nudm-sdm/v2/{supi}"))
            .await
            .expect("multi-data-set GET");
        assert_eq!(
            resp.status, 200,
            "the whole-UE form must be ROUTED, not fall through to the default handler"
        );
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).expect("JSON body");
        assert!(body.get("amData").is_some(), "amData present: {body}");
        assert!(
            body.get("smfSelData").is_some(),
            "smfSelData present: {body}"
        );
        assert!(body.get("smData").is_some(), "smData present: {body}");

        // An explicit filter reaches the UDR as the same tokens.
        let resp = client
            .get(&format!("/nudm-sdm/v2/{supi}?dataset-names=AM,SM"))
            .await
            .expect("filtered multi-data-set GET");
        assert_eq!(resp.status, 200);

        // An unrecognised token is REFUSED rather than silently dropped: a consumer
        // that asked for a data set and got a body without it would read the absence
        // as "this subscriber has none".
        let resp = client
            .get(&format!("/nudm-sdm/v2/{supi}?dataset-names=am-data"))
            .await
            .expect("bad token GET");
        assert_eq!(
            resp.status, 400,
            "the path-segment spelling is not a DataSetName and must be refused"
        );
        let problem: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).expect("ProblemDetails");
        assert!(
            problem["detail"].as_str().is_some_and(|d| d.contains("AM")),
            "the refusal names the accepted values: {problem}"
        );

        // A non-GET on the whole-UE resource is 405 WITH an Allow header, not 404:
        // the URI does name a resource this UDM serves (#85's distinction).
        let resp = client
            .delete(&format!("/nudm-sdm/v2/{supi}"))
            .await
            .expect("DELETE on the whole-UE resource");
        assert_eq!(resp.status, 405);
        assert!(
            resp.http
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("allow") && v.contains("GET")),
            "405 must carry Allow: GET"
        );

        udm_server.stop().await.expect("udm stops");
        udr_server.stop().await.expect("udr stops");
    }

    /// Criterion 2: `ue-context-in-amf-data` returns the stored AMF registration.
    ///
    /// This is the data set the #83 SDM notification producer reports on every AMF
    /// registration and deregistration, so before #226 a subscriber was told the
    /// resource changed and then could not read it — the asymmetry the issue calls
    /// the strongest argument for doing this one first. Both halves are asserted:
    /// the read after a registration, and the 404 `DATA_NOT_FOUND` before one, so
    /// the test cannot pass by returning 200 unconditionally.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn ue_context_in_amf_data_reads_the_stored_registration() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        std::env::set_var("UDM_NOTIFY_DISABLE", "1");

        let (udr_server, store) = start_mock_udr_context_data().await;
        let (udm_server, client) = start_real_udm().await;

        let supi = "imsi-001010000000227";
        let sdm = format!("/nudm-sdm/v2/{supi}/ue-context-in-amf-data");

        // Before any registration: the data set does not exist for this UE. 404
        // DATA_NOT_FOUND, which is different from the operation not existing —
        // and specifically not the 405 this answered before #226.
        let resp = client.get(&sdm).await.expect("GET before registration");
        assert_eq!(
            resp.status, 404,
            "no registration yet: {:?}",
            resp.http.content
        );
        let problem: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).expect("ProblemDetails");
        assert_eq!(problem["cause"], "DATA_NOT_FOUND");

        // Register over the real UECM route, which is what writes the UDR resource.
        let resp = client
            .put_json(
                &format!("/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access"),
                &amf_reg_body("amf-226", "NR"),
            )
            .await
            .expect("UECM registration");
        assert_eq!(resp.status, 201);
        assert!(
            store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&format!(
                    "/nudr-dr/v2/subscription-data/{supi}/context-data/amf-3gpp-access"
                )),
            "the registration reached the UDR, so the read below has something to find"
        );

        // Now the SDM data set reads it back.
        let resp = client.get(&sdm).await.expect("GET after registration");
        assert_eq!(resp.status, 200, "the stored registration must be readable");
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).expect("JSON body");
        // #2784: `amfInfo`, and nothing else of the registration.
        let guami = serde_json::json!({"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "cafe00"});
        let amf_info = |id: &str, access: &str| serde_json::json!({"amfInstanceId": id, "guami": guami, "accessType": access});
        let over_3gpp = amf_info("amf-226", "3GPP_ACCESS");
        assert_eq!(body, serde_json::json!({ "amfInfo": [over_3gpp] }));

        // Over both accesses, also in the multi-data-set retrieval.
        let mut non_3gpp = amf_reg_body("amf-227", "WLAN");
        non_3gpp["purgeFlag"] = false.into();
        let resp = client
            .put_json(
                &format!("/nudm-uecm/v1/{supi}/registrations/amf-non-3gpp-access"),
                &non_3gpp,
            )
            .await
            .expect("UECM registration");
        assert_eq!(resp.status, 201);
        let over_non_3gpp = amf_info("amf-227", "NON_3GPP_ACCESS");
        let sets = format!("/nudm-sdm/v2/{supi}?dataset-names=UEC_AMF");
        let read = |uri: String| {
            let client = &client;
            async move {
                let resp = client.get(&uri).await.expect("an answer");
                let body = resp.http.content.unwrap_or_default();
                let body = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
                (resp.status, body)
            }
        };
        let both = serde_json::json!({ "amfInfo": [over_3gpp, over_non_3gpp] });
        assert_eq!(read(sdm.clone()).await, (200, both.clone()));
        assert_eq!(
            read(sets.clone()).await,
            (200, serde_json::json!({ "uecAmfData": both }))
        );

        // Over non-3GPP access alone.
        store.lock().unwrap().remove(&format!(
            "/nudr-dr/v2/subscription-data/{supi}/context-data/amf-3gpp-access"
        ));
        let one = serde_json::json!({ "amfInfo": [over_non_3gpp] });
        assert_eq!(read(sdm.clone()).await, (200, one));

        // #3163: a UDR that fails, and one that is gone, are not "no registration".
        udr_server.stop().await.expect("udr stops");
        for udr_answers in [true, false] {
            let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
            std::env::set_var("UDR_SBI_PORT", addr.port().to_string());
            let failing = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), listener);
            if udr_answers {
                failing
                    .start(|_| async { SbiResponse::with_status(503) })
                    .await
                    .expect("the UDR listens");
            } else {
                drop(failing);
            }
            for uri in [
                &sdm,
                &sets,
                &format!("/nudm-sdm/v2/{supi}?dataset-names=AM"),
            ] {
                let status = if udr_answers { 502 } else { 504 };
                assert_eq!(read(uri.clone()).await.0, status, "{uri} {udr_answers}");
            }
        }

        std::env::remove_var("UDM_NOTIFY_DISABLE");
        udm_server.stop().await.expect("udm stops");
    }

    /// `(status, body)` of an EE subscription for `ue` that `consumer` asks for.
    async fn ee_create(ue: &str, consumer: &str, events: &[&str]) -> (u16, serde_json::Value) {
        let configs: serde_json::Map<_, _> = events
            .iter()
            .enumerate()
            .map(|(i, event)| (i.to_string(), serde_json::json!({ "eventType": event })))
            .collect();
        let mut req = SbiRequest::post(format!("/nudm-ee/v1/{ue}/ee-subscriptions"));
        req.oauth2_subject = Some(consumer.to_string());
        req.http.content = Some(
            serde_json::json!({
                "callbackReference": "http://127.0.0.1:1/ee",
                "monitoringConfigurations": configs,
            })
            .to_string(),
        );
        let resp = handle_ee_subscribe(ue, &req).await;
        let body = resp.http.content.unwrap_or_default();
        (resp.status, serde_json::from_str(&body).unwrap_or_default())
    }

    /// #2792: an event this UDM does not report is refused, on create and on PATCH.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn an_event_that_is_not_reported_is_not_subscribed() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let ue = "imsi-001010000002792";
        let of_ue = || {
            let ctx = udm_self();
            let context = ctx.read().unwrap();
            context.ee_subscriptions_for_supi(ue)
        };
        let unsupported = "UNSUPPORTED_MONITORING_EVENT_TYPE";
        let events = ["COMMUNICATION_FAILURE", "LOSS_OF_CONECTIVITY"];
        let (status, body) = ee_create(ue, "nef", &events).await;
        assert_eq!((status, &body["cause"]), (501, &unsupported.into()));
        assert!(of_ue().is_empty());

        let events = ["PDN_CONNECTIVITY_STATUS", "ROAMING_STATUS"];
        let (status, body) = ee_create(ue, "nef", &events).await;
        assert_eq!(status, 201);
        let monitored = &body["eeSubscription"]["monitoringConfigurations"];
        let pdn = serde_json::json!({"0": {"eventType": "PDN_CONNECTIVITY_STATUS"}});
        assert_eq!(*monitored, pdn);
        let failed = serde_json::json!({
            "1": {"eventType": "ROAMING_STATUS", "failedCause": unsupported}
        });
        assert_eq!(body["failedMonitoringConfigs"], failed);
        let id = of_ue()[0].id.clone();

        let patch = |body: serde_json::Value| {
            let uri = format!("/nudm-ee/v1/{ue}/ee-subscriptions/{id}");
            let mut req = SbiRequest::patch(uri);
            req.oauth2_subject = Some("nef".to_string());
            req.http.content = Some(body.to_string());
            let id = &id;
            async move {
                let resp = handle_ee_modify(ue, id, &req).await;
                let body = resp.http.content.unwrap_or_default();
                let body: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                (resp.status, body)
            }
        };
        let stored = || {
            let raw: serde_json::Value = serde_json::from_str(&of_ue()[0].raw).unwrap();
            raw["monitoringConfigurations"].clone()
        };
        // One more, and one in place of the one that is there: both stay out.
        for reference_id in ["2", "0"] {
            let path = format!("/monitoringConfigurations/{reference_id}");
            let (status, body) = patch(serde_json::json!([
                {"op": "add", "path": "/monitoringConfigurations/3",
                    "value": {"eventType": "LOSS_OF_CONNECTIVITY"}},
                {"op": "add", "path": path, "value": {"eventType": "CN_TYPE_CHANGE"}},
            ]))
            .await;
            let report = serde_json::json!([{"path": path, "reason": unsupported}]);
            assert_eq!((status, &body["report"]), (200, &report));
            let both = serde_json::json!({
                "0": {"eventType": "PDN_CONNECTIVITY_STATUS"},
                "3": {"eventType": "LOSS_OF_CONNECTIVITY"},
            });
            assert_eq!(stored(), both);
        }
        let before = stored();
        let (status, body) = patch(serde_json::json!({
            "monitoringConfigurations": {"0": {"eventType": "CN_TYPE_CHANGE"}}
        }))
        .await;
        assert_eq!((status, &body["cause"]), (501, &unsupported.into()));
        assert_eq!(stored(), before);
        clear_ee_subscription(&id);
    }

    /// The reachability for SMS is the one over NAS.
    #[test]
    fn what_a_subscription_for_sms_can_ask_for_3865() {
        for (cfg, cause) in [
            (None, None),
            (Some("REACHABILITY_FOR_SMS_OVER_NAS"), None),
            (
                Some("REACHABILITY_FOR_SMS_OVER_IP"),
                Some(UNSUPPORTED_REPORT_OPTIONS),
            ),
        ] {
            let mut config = serde_json::json!({ "eventType": "UE_REACHABILITY_FOR_SMS" });
            if let Some(cfg) = cfg {
                config["reachabilityForSmsCfg"] = cfg.into();
            }
            assert_eq!(unsupported_cause("imsi-1", &config), cause, "{cfg:?}");
        }
    }

    /// #3023: the location is subscribed for one UE and on change; anything else is refused.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn what_a_location_subscription_can_ask_for_3023() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let subscribe = |ue: &'static str, location: serde_json::Value| async move {
            let mut req = SbiRequest::post(format!("/nudm-ee/v1/{ue}/ee-subscriptions"));
            req.oauth2_subject = Some("nef".to_string());
            let body = serde_json::json!({
                "callbackReference": "http://127.0.0.1:1/ee",
                "monitoringConfigurations": { "1": {
                    "eventType": "LOCATION_REPORTING",
                    "locationReportingConfiguration": location,
                } },
            });
            req.http.content = Some(body.to_string());
            let resp = handle_ee_subscribe(ue, &req).await;
            let body = resp.http.content.unwrap_or_default();
            let body: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let cause = body["cause"].as_str().unwrap_or_default().to_string();
            (resp.status, cause)
        };
        let ue = "imsi-001010000023023";
        let options = |cause: &str| (501, cause.to_string());
        for (ue, location, wanted) in [
            (
                ue,
                serde_json::json!({"currentLocation": true, "accuracy": "TA_LEVEL"}),
                (201, String::new()),
            ),
            (
                ue,
                serde_json::json!({"currentLocation": true, "accuracy": "CELL_LEVEL", "oneTime": false}),
                (201, String::new()),
            ),
            (
                ue,
                serde_json::json!({"currentLocation": true, "accuracy": "PLMN_LEVEL"}),
                options(UNSUPPORTED_REPORT_OPTIONS),
            ),
            (
                ue,
                serde_json::json!({"currentLocation": true}),
                options(UNSUPPORTED_REPORT_OPTIONS),
            ),
            (
                ue,
                serde_json::json!({"currentLocation": true, "accuracy": "TA_LEVEL", "oneTime": true}),
                options(UNSUPPORTED_REPORT_OPTIONS),
            ),
            (
                ue,
                serde_json::json!({"currentLocation": false, "accuracy": "TA_LEVEL"}),
                options(UNSUPPORTED_REPORT_OPTIONS),
            ),
            (
                "anyUE",
                serde_json::json!({"currentLocation": true, "accuracy": "TA_LEVEL"}),
                options(UNSUPPORTED_EVENT_TYPE),
            ),
            (
                ue,
                serde_json::json!({"accuracy": "TA_LEVEL"}),
                (400, "MANDATORY_IE_MISSING".to_string()),
            ),
            (
                ue,
                serde_json::Value::Null,
                (400, "MANDATORY_IE_MISSING".to_string()),
            ),
        ] {
            assert_eq!(
                subscribe(ue, location.clone()).await,
                wanted,
                "{ue} {location}"
            );
        }
        let ctx = udm_self();
        let context = ctx.read().unwrap();
        for sub in context.ee_subscriptions_for_supi(ue) {
            context.ee_subscription_remove(&sub.id);
        }
    }

    /// #2789: a GPSI stands for its UE; an unknown one and a group are refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn an_ee_subscription_for_a_gpsi_is_for_its_ue() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let (udr_server, store) = start_mock_udr_context_data().await;
        let (supi, gpsi) = ("imsi-001010000002789", "msisdn-4912789");
        store.lock().unwrap().insert(
            format!("/nudr-dr/v2/subscription-data/{gpsi}/identity-data"),
            serde_json::json!({"supiList": [supi], "gpsiList": [gpsi]}),
        );
        let loss = ["LOSS_OF_CONNECTIVITY"];
        let (status, body) = ee_create(gpsi, "nef", &loss).await;
        assert_eq!(status, 201);
        let of_ue = |supi: &str| {
            let ctx = udm_self();
            let context = ctx.read().unwrap();
            context.ee_subscriptions_for_supi(supi)
        };
        let subs = of_ue(supi);
        let id = body["eeSubscription"]["subscriptionId"].as_str().unwrap();
        assert_eq!(subs.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), [id]);
        assert!(of_ue("imsi-001010000002790").is_empty());
        clear_ee_subscription(id);

        for (ue, want) in [
            ("extid-nobody@example.org", (404, "USER_NOT_FOUND")),
            ("4912789", (404, "USER_NOT_FOUND")),
            ("extgroupid-fleet@example.org", (501, "NOT_SUPPORTED")),
        ] {
            let (status, body) = ee_create(ue, "nef", &loss).await;
            assert_eq!((status, body["cause"].as_str().unwrap()), want, "{ue}");
        }
        udr_server.stop().await.expect("udr stops");
        assert_eq!(ee_create(gpsi, "nef", &loss).await.0, 504);
        assert!(of_ue(supi).is_empty());
    }

    /// #2788: the request over the limit is refused, for the consumer that is at it.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn ee_subscriptions_are_limited() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        udm_self().write().unwrap().set_max_ue(1);
        let ue = "imsi-001010000002788";
        let event = ["PDN_CONNECTIVITY_STATUS"];
        for (consumer, status) in [("a", 201), ("a", 201), ("a", 500), ("b", 201)] {
            assert_eq!(
                ee_create(ue, consumer, &event).await.0,
                status,
                "{consumer}"
            );
        }
        assert_eq!(
            ee_create(ue, "a", &event).await.1["cause"],
            "INSUFFICIENT_RESOURCES"
        );
        let held = udm_self().read().unwrap().ee_subscriptions_for_supi(ue);
        assert_eq!(held.len(), 3);
        for sub in held {
            clear_ee_subscription(&sub.id);
        }
        udm_context_init(64, 64);
        udm_self().write().unwrap().set_max_ue(64);
    }

    /// The UE context in SMF data is read (#2785, TS 29.503 §5.2.2.2.8), alone and as the data
    /// set `UEC_SMF`: 404 for a UE that the UDR does not know, empty without a PDU session.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn the_ue_context_in_smf_data_is_read_2785() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let (udr_server, store) = start_mock_udr_context_data().await;
        let supi = "imsi-001010000002785";
        let read = async |rest: &str| {
            let request = SbiRequest::get(format!("/nudm-sdm/v2/{supi}{rest}"));
            let resp = Box::pin(udm_sbi_request_handler(request)).await;
            (resp.status, json_body(&resp))
        };
        let (alone, set) = ("/ue-context-in-smf-data", "?dataset-names=UEC_SMF");
        for path in [alone, set] {
            let (status, problem) = read(path).await;
            assert_eq!(
                (status, &problem["cause"]),
                (404, &"DATA_NOT_FOUND".into()),
                "{path}"
            );
        }
        let ue = format!("/nudr-dr/v2/subscription-data/{supi}");
        let put = |path: &str, doc| store.lock().unwrap().insert(format!("{ue}/{path}"), doc);
        put("provisioned-data", serde_json::json!({}));
        assert_eq!(read(alone).await, (200, serde_json::json!({})));
        let wrapped = serde_json::json!({ "uecSmfData": {} });
        assert_eq!(read(set).await, (200, wrapped));

        let plmn = serde_json::json!({ "mcc": "001", "mnc": "01" });
        let session = serde_json::json!({
            "smfInstanceId": "smf-1", "singleNssai": { "sst": 1 }, "dnn": "internet",
            "plmnId": plmn,
        });
        let mut registration = session.clone();
        registration["pduSessionId"] = 5.into();
        registration["deregCallbackUri"] = "http://smf.example.org/dereg".into();
        put("context-data/smf-registrations/5", registration);
        let data = serde_json::json!({ "pduSessions": { "5": session } });
        assert_eq!(read(alone).await, (200, data.clone()));
        let wrapped = serde_json::json!({ "uecSmfData": data });
        assert_eq!(read(set).await, (200, wrapped));
        udr_server.stop().await.expect("stop udr");
        let (status, _) = read(alone).await;
        assert_eq!(status, 504, "no answer of the UDR is no empty context");
    }

    /// #3451: a request does not have the futures of all handlers on the stack.
    #[test]
    fn the_future_of_a_request_is_small_3451() {
        let supi = "imsi-001010000003451";
        let request = SbiRequest::get(format!("/nudm-uecm/v1/{supi}/registrations"));
        let parts = ["nudm-uecm", "v1", supi, "registrations"];
        let uecm = route_uecm_registrations(supi, &parts, "GET", &request, "");
        assert!(std::mem::size_of_val(&uecm) < 8_000);
        let sdm = route_nudm_sdm(&parts, "GET", &request, "");
        assert!(std::mem::size_of_val(&sdm) < 1_000);
        drop((uecm, sdm));
        assert!(std::mem::size_of_val(&udm_sbi_request_handler(request)) < 4_000);
    }

    /// The AMF gets the reason of the HSS (#2779), although its registration is still stored.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn the_amf_hears_why_the_hss_ends_its_registration_2779() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let (udr_server, store) = start_mock_udr_context_data().await;
        let told = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = told.clone();
        let (amf, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let body = req.http.content.as_deref().unwrap_or("null");
                let body: serde_json::Value = serde_json::from_str(body).expect("json");
                sink.lock().unwrap().push((req.header.uri.clone(), body));
                async { SbiResponse::with_status(204) }
            })
            .await;

        let supi = "imsi-001010000002779";
        let mut body = amf_reg_body("amf-hss", "NR");
        body["deregCallbackUri"] = format!("http://{addr}/dereg").into();
        let send = async |write: (&str, &str, &serde_json::Value)| {
            let request = uecm_request(write, supi, None, None);
            let resp = Box::pin(udm_sbi_request_handler(request)).await;
            crate::notify_queue::wait_idle(supi).await;
            resp.status
        };
        assert_eq!(send(("PUT", "amf-3gpp-access", &body)).await, 201);
        let reason = "5GS_TO_EPS_MOBILITY_UE_INITIAL_REGISTRATION";
        let info = serde_json::json!({ "deregReason": reason });
        assert_eq!(
            send(("POST", "amf-3gpp-access/dereg-amf", &info)).await,
            204
        );
        let data = serde_json::json!({ "deregReason": reason, "accessType": "3GPP_ACCESS" });
        assert_eq!(*told.lock().unwrap(), [("/dereg".to_string(), data)]);
        let path = format!("/nudr-dr/v2/subscription-data/{supi}/context-data/amf-3gpp-access");
        assert_eq!(store.lock().unwrap()[&path]["purgeFlag"], true);
        let read = SbiRequest::get(format!("/nudm-sdm/v2/{supi}/ue-context-in-amf-data"));
        let resp = Box::pin(udm_sbi_request_handler(read)).await;
        assert_eq!(resp.status, 404, "no AMF serves the UE");
        amf.stop().await.expect("stop amf");
        udr_server.stop().await.expect("stop udr");
    }

    /// The registration for non-3GPP access has no custom operation (#2779, TS 29.503 Table
    /// 6.2.3.1-1).
    #[tokio::test]
    async fn the_hss_ends_no_non_3gpp_registration_2779() {
        let none = serde_json::Value::Null;
        for (operation, status) in [
            ("dereg-amf", 405),
            ("pei-update", 501),
            ("roaming-info-update", 501),
        ] {
            for (access, status) in [("amf-non-3gpp-access", 404), ("amf-3gpp-access", status)] {
                let resource = format!("{access}/{operation}");
                let request = uecm_request(("GET", &resource, &none), "imsi-1", None, None);
                let resp = Box::pin(udm_sbi_request_handler(request)).await;
                assert_eq!(resp.status, status, "{resource}");
            }
        }
        let body = serde_json::json!({ "deregReason": "5GS_TO_EPS_MOBILITY" });
        let write = ("POST", "amf-non-3gpp-access/dereg-amf", &body);
        let resp = Box::pin(udm_sbi_request_handler(uecm_request(
            write, "imsi-1", None, None,
        )))
        .await;
        assert_eq!(
            (resp.status, &json_body(&resp)["cause"]),
            (404, &"RESOURCE_URI_NOT_FOUND".into())
        );
    }

    /// #3865 (TS 29.503 §5.3.2.13): where a short message for a UE goes, by SUPI and by GPSI,
    /// for an SMSF and an HSS. A subscriber who cannot receive is told before a UE without an
    /// SMSF is, and the callback URI of an SMSF is not told. The AMF reads the SMSF too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn routing_information_for_a_short_message_3865() {
        use nextgcore_sbi::{owner_binding::seed_nf_type_for_test, types::NfType};
        use serde_json::json;
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let (udr, store) = start_mock_udr_context_data().await;
        const CALLER: &str = "38650000-0000-4000-8000-00000000000a";
        let (supi, gpsi) = ("imsi-001010000003865", "msisdn-491700003865");
        let udr_path = |ue: &str, rest: &str| format!("/nudr-dr/v2/subscription-data/{ue}/{rest}");
        let keep = |ue: &str, rest: &str, doc: serde_json::Value| {
            let mut store = store.lock().expect("store");
            store.insert(udr_path(ue, rest), doc);
        };
        let ask_as = async |cert, token: Option<String>, ue: &str, body: serde_json::Value| {
            let what = ("POST", "send-routing-info-sm", &body);
            let request = uecm_request(what, ue, cert, token.as_deref());
            let resp = udm_sbi_request_handler(request).await;
            (resp.status, json_body(&resp))
        };
        let ask = async |ue: &str| ask_as(Some((CALLER, "SMSF")), None, ue, json!({})).await;
        let refused = async |ue: &str, status: u16, cause: &str| {
            let (got, body) = ask(ue).await;
            assert_eq!((got, &body["cause"]), (status, &json!(cause)), "{ue}");
        };
        let sdm = async || {
            let path = format!("/nudm-sdm/v2/{supi}/ue-context-in-smsf-data");
            let mut request = SbiRequest::get(path);
            request.peer_cert_nf_instance_id = Some(CALLER.to_string());
            request.peer_cert_nf_types = vec!["AMF".to_string()];
            let resp = udm_sbi_request_handler(request).await;
            (resp.status, json_body(&resp))
        };

        let identity = json!({"supiList": [supi], "gpsiList": [gpsi]});
        keep(gpsi, "identity-data", identity);
        refused("msisdn-491700003866", 404, "USER_NOT_FOUND").await;
        // No SMS, no SMS to receive, and barred: each goes before "no SMSF".
        refused(supi, 403, "SERVICE_NOT_PROVISIONED").await;
        let (status, body) = sdm().await;
        assert_eq!((status, &body["cause"]), (404, &json!("DATA_NOT_FOUND")));
        let sms = |mt: bool, barred: bool| {
            json!({"moSmsSubscribed": true, "moSmsBarringAll": false,
                "mtSmsSubscribed": mt, "mtSmsBarringAll": barred})
        };
        let of_sms = "provisioned-data/sms-mng-data";
        for (mt, barred, cause) in [
            (false, false, "SERVICE_NOT_PROVISIONED"),
            (false, true, "SERVICE_NOT_PROVISIONED"),
            (true, true, "SERVICE_NOT_ALLOWED"),
        ] {
            keep(supi, of_sms, sms(mt, barred));
            refused(supi, 403, cause).await;
        }
        keep(supi, of_sms, sms(true, false));
        refused(supi, 404, "ABSENT_SUBSCRIBER_SM").await;
        refused(gpsi, 404, "ABSENT_SUBSCRIBER_SM").await;
        keep(supi, "provisioned-data", json!({"amData": {}}));
        assert_eq!(
            sdm().await,
            (200, json!({})),
            "a subscriber without an SMSF"
        );

        let smsf = |id: &str| json!({"smsfInstanceId": id, "plmnId": {"mcc": "001", "mnc": "01"}});
        let mut stored = smsf("smsf-a");
        stored["dataRestorationCallbackUri"] = "http://smsf-a/private".into();
        keep(supi, "context-data/smsf-3gpp-access", stored);
        let found = json!({"supi": supi, "smsf3Gpp": smsf("smsf-a")});
        for ue in [supi, gpsi] {
            assert_eq!(ask(ue).await, (200, found.clone()), "{ue}");
        }
        assert_eq!(
            sdm().await,
            (200, json!({"smsfInfo3GppAccess": smsf("smsf-a")}))
        );
        keep(supi, "context-data/smsf-non-3gpp-access", smsf("smsf-b"));
        let both = json!({"supi": supi, "smsf3Gpp": smsf("smsf-a"), "smsfNon3Gpp": smsf("smsf-b")});
        assert_eq!(ask(supi).await, (200, both.clone()));

        // Who may ask, by certificate and by token.
        let tokened = |t: NfType| format!("38650000-0000-4000-8000-{:012}", t as u32 + 100);
        for (nf_type, may) in [
            (NfType::Smsf, true),
            (NfType::Hss, true),
            (NfType::Amf, false),
            (NfType::Nef, false),
        ] {
            let token = tokened(nf_type);
            seed_nf_type_for_test(&token, nf_type);
            let cert = Some((CALLER, nf_type.to_str()));
            for (cert, token) in [(cert, None), (None, Some(token))] {
                let (status, body) = ask_as(cert, token, supi, json!({})).await;
                assert_eq!(status, if may { 200 } else { 403 }, "{nf_type:?}");
                assert_eq!(body == both, may, "{nf_type:?}");
            }
        }
        let cert = Some((CALLER, "SMSF"));
        for wrong in [json!([]), json!("x")] {
            assert_eq!(ask_as(cert, None, supi, wrong).await.0, 400);
        }
        udr.stop().await.expect("stop udr");
        // A UDR that does not answer is no subscriber without SMS.
        assert!(ask(supi).await.0 >= 500);
    }

    /// Criterion 3: every remaining TS 29.503 per-SUPI SDM data set is ROUTED, and
    /// answers a data-derived status rather than 405 or 501.
    ///
    /// The assertion is deliberately `!= 405 && != 501` plus "is a 404 whose cause
    /// says why", because that is the criterion: the router no longer claims these
    /// resources do not exist, and no longer answers with a status it invented. The
    /// three data sets with a `udrd` source return 200; the rest relay the UDR's
    /// 404, which starts returning data if udrd grows a source.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn every_routed_sdm_data_set_answers_a_derived_status() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);

        let (udr_server, _store) = start_mock_udr_context_data().await;
        let (udm_server, client) = start_real_udm().await;

        let supi = "imsi-001010000000228";
        for resource in [
            "ue-context-in-smsf-data",
            "sms-data",
            "sms-mng-data",
            "trace-data",
            "lcs-privacy-data",
            "lcs-mo-data",
            "lcs-bca-data",
            "v2x-data",
            "prose-data",
            "mbs-data",
            "uc-data",
        ] {
            let resp = client
                .get(&format!("/nudm-sdm/v2/{supi}/{resource}"))
                .await
                .unwrap_or_else(|e| panic!("GET {resource} failed: {e}"));
            assert_ne!(
                resp.status, 405,
                "{resource} must be ROUTED, not answered method-not-allowed"
            );
            assert_ne!(
                resp.status, 501,
                "{resource} must not be answered with a status the router invented"
            );
            assert_eq!(
                resp.status, 404,
                "with no UDR source, {resource} relays the UDR's not-found"
            );
            let problem: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap())
                    .unwrap_or_else(|e| panic!("{resource} ProblemDetails: {e}"));
            assert_eq!(
                problem["cause"], "DATA_NOT_FOUND",
                "{resource} says WHY it has nothing: {problem}"
            );
        }

        // The complement: a resource that is genuinely not a Nudm_SDM data set is
        // still 404 RESOURCE_URI_NOT_FOUND, so routing those above did not
        // turn the router into an accept-anything.
        let resp = client
            .get(&format!("/nudm-sdm/v2/{supi}/not-a-data-set"))
            .await
            .expect("GET unknown resource");
        assert_eq!(resp.status, 404);
        let problem: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).expect("ProblemDetails");
        assert_eq!(
            problem["cause"], "RESOURCE_URI_NOT_FOUND",
            "an unknown path names no resource, which is a different 404: {problem}"
        );

        udm_server.stop().await.expect("udm stops");
        udr_server.stop().await.expect("udr stops");
    }

    /// Shared in-memory `context-data` store for the mock UDR below, keyed by
    /// the full Nudr resource path.
    type CtxStore = Arc<std::sync::Mutex<std::collections::HashMap<String, serde_json::Value>>>;

    /// Mock UDR implementing the TS 29.505 `subscription-data` resources
    /// generically: GET / PUT / PATCH / DELETE on any resource under
    /// `/nudr-dr/v2/subscription-data/{ueId}/...`, plus the `smf-registrations`
    /// collection GET that answers with a bare array (the shape the real udrd
    /// returns, which the UDM has to wrap).
    async fn mock_udr_context_data(store: CtxStore, request: SbiRequest) -> SbiResponse {
        let method = request.header.method.clone();
        let uri = request.header.uri.clone();
        let path = uri.split('?').next().unwrap_or(&uri).to_string();
        if !path.starts_with("/nudr-dr/v2/subscription-data/") {
            return SbiResponse::with_status(404);
        }
        let body = || -> Option<serde_json::Value> {
            request
                .http
                .content
                .as_deref()
                .and_then(|b| serde_json::from_str(b).ok())
        };
        let mut map = store.lock().expect("ctx store");
        match method.as_str() {
            "GET" => {
                if path.ends_with("/smf-registrations") {
                    let prefix = format!("{path}/");
                    let list: Vec<serde_json::Value> = map
                        .iter()
                        .filter(|(k, _)| k.starts_with(&prefix))
                        .map(|(_, v)| v.clone())
                        .collect();
                    if list.is_empty() {
                        return SbiResponse::with_status(404);
                    }
                    return SbiResponse::with_status(200)
                        .with_json_body(&serde_json::Value::Array(list))
                        .unwrap_or_else(|_| SbiResponse::with_status(500));
                }
                match map.get(&path) {
                    Some(doc) => SbiResponse::with_status(200)
                        .with_json_body(doc)
                        .unwrap_or_else(|_| SbiResponse::with_status(500)),
                    None => SbiResponse::with_status(404),
                }
            }
            "PUT" => match body() {
                Some(doc) => {
                    let created = map.insert(path, doc).is_none();
                    SbiResponse::with_status(if created { 201 } else { 204 })
                }
                None => SbiResponse::with_status(400),
            },
            "PATCH" => {
                let Some(patch) = body() else {
                    return SbiResponse::with_status(400);
                };
                let Some(doc) = map.get_mut(&path) else {
                    return SbiResponse::with_status(404);
                };
                if let (Some(target), Some(items)) = (doc.as_object_mut(), patch.as_object()) {
                    for (k, v) in items {
                        target.insert(k.clone(), v.clone());
                    }
                }
                SbiResponse::with_status(204)
            }
            "DELETE" => {
                map.remove(&path);
                SbiResponse::with_status(204)
            }
            _ => SbiResponse::with_status(405),
        }
    }

    /// Start the mock UDR and point udmd's UDR client at it. Returns the server
    /// (the CALLER must keep it alive: dropping it closes the listener) and the
    /// backing store.
    async fn start_mock_udr_context_data() -> (SbiServer, CtxStore) {
        let store: CtxStore = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let server = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), port_listener);
        let handler_store = Arc::clone(&store);
        server
            .start(move |req: SbiRequest| {
                let store = Arc::clone(&handler_store);
                async move { mock_udr_context_data(store, req).await }
            })
            .await
            .expect("mock UDR starts");
        // SbiServer::start spawns its accept loop, so returning from it does not
        // mean the port accepts yet (the recorded stub-listener lesson).
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", port.to_string());
        (server, store)
    }

    /// #2260: the NEF reads a UE's Ranging/SL privacy profile by its GPSI
    /// (`/nudm-sdm/v2/{gpsi}/lcs-privacy-data`). The UDM relays it to the UDR's
    /// TS 29.505 resource `subscription-data/{ueId}/lcs-privacy-data`, not to
    /// `provisioned-data`, and returns the profile.
    ///
    /// REVERT-VERIFIED: with lcs-privacy-data back on the provisioned-data
    /// relay, the UDR stub sees `provisioned-data/lcs-privacy-data` and the UDM
    /// answers 404.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn lcs_privacy_data_is_read_by_gpsi_from_its_udr_resource_2260() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let profile = serde_json::json!({"rangingSlPrivacyData": {"rangingSlUnrelatedClass":
            {"rangingSlDefaultUnrelatedClass": {}}}});
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let udr = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), listener);
        let body = profile.to_string();
        udr.start(move |req: SbiRequest| {
            let body = body.clone();
            async move {
                if req.header.uri.split('?').next()
                    == Some("/nudr-dr/v2/subscription-data/msisdn-4912260/lcs-privacy-data")
                {
                    SbiResponse::with_status(200).with_body(body, "application/json")
                } else {
                    SbiResponse::with_status(404)
                }
            }
        })
        .await
        .expect("UDR stub");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", addr.port().to_string());
        let (udm, client) = start_real_udm().await;
        let resp = client
            .get("/nudm-sdm/v2/msisdn-4912260/lcs-privacy-data")
            .await
            .expect("GET");
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        assert_eq!(json_body(&resp), profile);
        let _ = udm.stop().await;
        let _ = udr.stop().await;
    }

    /// Start the real UDM SBI server and return it with a client for it.
    async fn start_real_udm() -> (SbiServer, nextgcore_sbi::client::SbiClient) {
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let server = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), port_listener);
        server
            .start(udm_sbi_request_handler)
            .await
            .expect("udm starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        (
            server,
            nextgcore_sbi::client::SbiClient::with_host_port("127.0.0.1", port),
        )
    }

    /// A `GET` of a resource that has only `POST` is answered 405, without the UDR.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_service_scope_follows_the_router() {
        let served = nextgcore_sbi::test_support::oauth2::assert_service_scope_follows_the_router(
            nextgcore_sbi::types::NfType::Udm,
            udm_sbi_request_handler,
            "/nudm-sdm/v2/imsi-001019900067890/sdm-subscriptions",
            "nudm-uecm",
        )
        .await;
        assert_eq!(served, 405);
    }

    fn json_body(resp: &SbiResponse) -> serde_json::Value {
        serde_json::from_str(resp.http.content.as_deref().unwrap_or("null"))
            .unwrap_or(serde_json::Value::Null)
    }

    fn amf_reg_body(instance: &str, rat: &str) -> serde_json::Value {
        serde_json::json!({
            "amfInstanceId": instance,
            "deregCallbackUri":
                format!("http://{instance}.example.org:7777/namf-callback/v1/imsi-x/dereg-notify"),
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
            "ratType": rat,
            "imsVoPs": "HOMOGENEOUS_NON_SUPPORT"
        })
    }

    /// The whole #84 UECM surface, driven through the real router:
    /// dual-access registration without overwrite (criterion 1), every mandatory
    /// GET answering 2xx instead of 405 (criterion 3), and both spec
    /// deregistrations (criterion 4).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn test_http_uecm_registration_surface() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_core::test_log::init();
        udm_context_init(64, 64);
        std::env::remove_var("UDM_NOTIFY_DISABLE");

        let (udr_server, store) = start_mock_udr_context_data().await;
        let (udm_server, client) = start_real_udm().await;

        let supi = "imsi-001010000000846";
        let reg = |r: &str| format!("/nudm-uecm/v1/{supi}/registrations/{r}");
        let udr_key = |r: &str| format!("/nudr-dr/v2/subscription-data/{supi}/context-data/{r}");

        // --- criterion 1: dual-access registration, no overwrite ------------
        let three_gpp = amf_reg_body("amf-3gpp", "NR");
        let resp = client
            .put_json(&reg("amf-3gpp-access"), &three_gpp)
            .await
            .expect("3gpp PUT");
        assert_eq!(resp.status, 201, "3GPP registration created");

        let non_3gpp = amf_reg_body("amf-n3gpp", "VIRTUAL");
        let resp = client
            .put_json(&reg("amf-non-3gpp-access"), &non_3gpp)
            .await
            .expect("non-3gpp PUT");
        assert_eq!(
            resp.status, 201,
            "the non-3GPP resource is created, not found: a 200 would mean the \
             handler read the 3GPP registration"
        );
        assert_eq!(
            resp.http.headers.get("location").map(String::as_str),
            Some(reg("amf-non-3gpp-access").as_str())
        );
        {
            let map = store.lock().expect("store");
            assert_eq!(
                map.get(&udr_key("amf-3gpp-access"))
                    .cloned()
                    .map(crate::uecm::as_sent),
                Some(three_gpp),
                "the 3GPP UDR record must be untouched by the non-3GPP registration"
            );
            assert_eq!(
                map.get(&udr_key("amf-non-3gpp-access"))
                    .cloned()
                    .map(crate::uecm::as_sent),
                Some(non_3gpp),
                "the non-3GPP registration lives in its own UDR resource"
            );
        }

        // --- criterion 3: the mandatory GETs are ROUTED (not 405) ----------
        for (resource, expect_instance) in [
            ("amf-3gpp-access", "amf-3gpp"),
            ("amf-non-3gpp-access", "amf-n3gpp"),
        ] {
            let resp = client.get(&reg(resource)).await.expect("GET");
            assert_eq!(resp.status, 200, "GET {resource} must be routed");
            assert_eq!(
                json_body(&resp)["amfInstanceId"],
                expect_instance,
                "GET {resource} returned the wrong access's registration"
            );
        }

        // SMF registration + the collection and individual GETs.
        let smf = serde_json::json!({
            "smfInstanceId": "smf-1",
            "pduSessionId": 5,
            "singleNssai": { "sst": 1, "sd": "000001" },
            "dnn": "internet",
            "plmnId": { "mcc": "001", "mnc": "01" }
        });
        let resp = client
            .put_json(&reg("smf-registrations/5"), &smf)
            .await
            .expect("smf PUT");
        assert_eq!(resp.status, 201);
        let resp = client
            .get(&reg("smf-registrations"))
            .await
            .expect("smf collection GET");
        assert_eq!(resp.status, 200, "GetSmfRegistration must be routed");
        assert_eq!(
            json_body(&resp)["smfRegistrationList"][0]["smfInstanceId"],
            "smf-1",
            "the collection is wrapped as SmfRegistrationInfo"
        );
        let resp = client
            .get(&reg("smf-registrations/5"))
            .await
            .expect("smf individual GET");
        assert_eq!(resp.status, 200);
        assert_eq!(json_body(&resp)["smfInstanceId"], "smf-1");

        // Location information, composed from both AMF registrations.
        let resp = client.get(&reg("location")).await.expect("location GET");
        assert_eq!(resp.status, 200, "GetLocationInfo must be routed");
        let loc = json_body(&resp);
        let entries = loc["registrationLocationInfoList"]
            .as_array()
            .expect("registrationLocationInfoList")
            .clone();
        assert_eq!(entries.len(), 2, "one entry per serving AMF: {entries:?}");
        assert_eq!(loc["supi"], supi);

        // SMSF and IP-SM-GW registrations round-trip.
        let smsf = serde_json::json!({
            "smsfInstanceId": "smsf-1",
            "plmnId": { "mcc": "001", "mnc": "01" }
        });
        let resp = client
            .put_json(&reg("smsf-3gpp-access"), &smsf)
            .await
            .expect("smsf PUT");
        assert_eq!(resp.status, 201);
        let resp = client
            .get(&reg("smsf-3gpp-access"))
            .await
            .expect("smsf GET");
        assert_eq!(resp.status, 200, "Get3GppSmsfRegistration must be routed");
        assert_eq!(json_body(&resp)["smsfInstanceId"], "smsf-1");

        let ipsmgw = serde_json::json!({ "ipsmgwFqdn": "ipsmgw.example.org" });
        let resp = client
            .put_json(&reg("ip-sm-gw"), &ipsmgw)
            .await
            .expect("ip-sm-gw PUT");
        assert_eq!(resp.status, 201);
        let resp = client.get(&reg("ip-sm-gw")).await.expect("ip-sm-gw GET");
        assert_eq!(resp.status, 200, "GetIpSmGwRegistration must be routed");
        assert_eq!(json_body(&resp)["ipsmgwFqdn"], "ipsmgw.example.org");

        // --- criterion 4: the two spec deregistrations ---------------------
        // POST .../amf-3gpp-access/dereg-amf, not DELETE on the resource.
        let resp = client
            .post_json(
                &reg("amf-3gpp-access/dereg-amf"),
                &serde_json::json!({ "deregReason": "SUBSCRIPTION_WITHDRAWN" }),
            )
            .await
            .expect("dereg-amf POST");
        assert_eq!(resp.status, 204, "dereg-amf must be routed");
        let resp = client
            .get(&reg("amf-3gpp-access"))
            .await
            .expect("GET after dereg");
        assert_eq!(
            (resp.status, &json_body(&resp)["purgeFlag"]),
            (200, &true.into()),
            "the 3GPP registration is over"
        );
        let resp = client
            .get(&reg("amf-non-3gpp-access"))
            .await
            .expect("GET non-3gpp after 3gpp dereg");
        assert_eq!(
            resp.status, 200,
            "deregistering 3GPP access must leave the non-3GPP registration"
        );

        // purgeFlag on the update PATCH deregisters (the shape amfd sends).
        let guami = amf_reg_body("amf-n3", "VIRTUAL")["guami"].clone();
        let resp = client
            .patch_json(
                &reg("amf-non-3gpp-access"),
                &serde_json::json!({ "guami": guami, "purgeFlag": true }),
            )
            .await
            .expect("purge PATCH");
        assert_eq!(resp.status, 204, "PATCH amf-non-3gpp-access must be routed");
        let resp = client
            .get(&reg("amf-non-3gpp-access"))
            .await
            .expect("GET after purge");
        assert_eq!(resp.status, 404, "purgeFlag deregistered the UE");

        udm_server.stop().await.expect("stop udm");
        udr_server.stop().await.expect("stop udr");
    }

    /// A request to `reg` of `supi` from a caller with this certificate (instance, NF type)
    /// and this verified token subject.
    fn uecm_request(
        (method, resource, body): (&str, &str, &serde_json::Value),
        supi: &str,
        cert: Option<(&str, &str)>,
        token: Option<&str>,
    ) -> SbiRequest {
        let uri = format!("/nudm-uecm/v1/{supi}/registrations/{resource}");
        let mut r = SbiRequest {
            header: nextgcore_sbi::message::SbiHeader::with_method_uri(method, uri),
            ..SbiRequest::default()
        };
        if !body.is_null() {
            r.http.set_content(body.to_string());
        }
        if let Some((id, nf_type)) = cert {
            r.peer_cert_nf_instance_id = Some(id.to_string());
            r.peer_cert_nf_types = vec![nf_type.to_string()];
        }
        r.oauth2_subject = token.map(str::to_string);
        r
    }

    /// TS 23.502 Table 5.2.3.1-1: a registration is written by the NF it is about, under
    /// its own instance ID. Any other caller gets 403 and changes nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_registration_is_written_by_its_own_nf_2775() {
        use nextgcore_sbi::{owner_binding::seed_nf_type_for_test, types::NfType};
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        std::env::remove_var("UDM_NOTIFY_DISABLE");
        let (udr_server, store) = start_mock_udr_context_data().await;
        const OWN: &str = "27750000-0000-4000-8000-00000000000a";
        const OTHER: &str = "27750000-0000-4000-8000-00000000000b";
        let supi = "imsi-001010000002775";

        let amf = amf_reg_body(OWN, "NR");
        let purge = serde_json::json!({"guami": amf["guami"], "purgeFlag": true});
        let withdrawn = serde_json::json!({"deregReason": "SUBSCRIPTION_WITHDRAWN"});
        let plmn = serde_json::json!({"mcc": "001", "mnc": "01"});
        let smf = serde_json::json!({
            "smfInstanceId": OWN, "pduSessionId": 5, "singleNssai": {"sst": 1},
            "dnn": "internet", "plmnId": plmn,
        });
        let smsf = serde_json::json!({"smsfInstanceId": OWN, "plmnId": plmn});
        let gateway = serde_json::json!({"ipsmgwFqdn": "ipsmgw.example.org"});
        let none = serde_json::Value::Null;
        // In an order in which each one succeeds.
        let writes = [
            (NfType::Amf, ("PUT", "amf-3gpp-access", &amf)),
            (NfType::Amf, ("PATCH", "amf-3gpp-access", &purge)),
            (NfType::Amf, ("PUT", "amf-3gpp-access", &amf)),
            (
                NfType::Hss,
                ("POST", "amf-3gpp-access/dereg-amf", &withdrawn),
            ),
            (NfType::Amf, ("PUT", "amf-non-3gpp-access", &amf)),
            (NfType::Smf, ("PUT", "smf-registrations/5", &smf)),
            (NfType::Smf, ("DELETE", "smf-registrations/5", &none)),
            (NfType::Smsf, ("PUT", "smsf-3gpp-access", &smsf)),
            (NfType::Smsf, ("DELETE", "smsf-3gpp-access", &none)),
            (NfType::Smsf, ("PUT", "smsf-non-3gpp-access", &smsf)),
            (NfType::Hss, ("PUT", "ip-sm-gw", &gateway)),
            (NfType::Hss, ("DELETE", "ip-sm-gw", &none)),
        ];
        let types = [
            NfType::Amf,
            NfType::Smf,
            NfType::Smsf,
            NfType::Hss,
            NfType::Pcf,
        ];
        // An instance of each type that is known by its token only.
        let tokened = |t: NfType| format!("27750000-0000-4000-8000-{:012}", t as u32 + 100);
        for t in types {
            seed_nf_type_for_test(&tokened(t), t);
        }
        let stored = || store.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for (writer, write) in writes {
            let before = stored();
            let what = format!("{} {}", write.0, write.1);
            for other in types.into_iter().filter(|t| *t != writer) {
                let by_cert = uecm_request(write, supi, Some((OWN, other.to_str())), None);
                let by_token = uecm_request(write, supi, None, Some(&tokened(other)));
                let by_scp = uecm_request(write, supi, Some((OTHER, "SCP")), Some(&tokened(other)));
                for request in [by_cert, by_token, by_scp] {
                    let resp = udm_sbi_request_handler(request).await;
                    assert_eq!(resp.status, 403, "{other:?} {what}");
                }
            }
            if write.0 == "PUT" && writer != NfType::Hss {
                let another = uecm_request(write, supi, Some((OTHER, writer.to_str())), None);
                assert_eq!(udm_sbi_request_handler(another).await.status, 403, "{what}");
                let another = uecm_request(write, supi, None, Some(&tokened(writer)));
                assert_eq!(udm_sbi_request_handler(another).await.status, 403, "{what}");
            }
            assert_eq!(stored(), before, "{what}: nothing changed");
            // UUIDs are compared without case.
            let own = OWN.to_uppercase();
            let resp = udm_sbi_request_handler(uecm_request(
                write,
                supi,
                Some((&own, writer.to_str())),
                None,
            ))
            .await;
            assert!(resp.is_success(), "{writer:?} {what}: {}", resp.status);
            assert_ne!(stored(), before, "{what}");
        }

        // A token through the SCP names the NF. No instance ID is for the validation.
        let mut by_token = amf.clone();
        by_token["amfInstanceId"] = tokened(NfType::Amf).into();
        let put = |body| ("PUT", "amf-3gpp-access", body);
        let scp = Some((OTHER, "SCP"));
        let request = uecm_request(put(&by_token), supi, scp, Some(&tokened(NfType::Amf)));
        assert_eq!(udm_sbi_request_handler(request).await.status, 201);
        let mut unnamed = amf.clone();
        unnamed["amfInstanceId"] = none.clone();
        let request = uecm_request(put(&unnamed), supi, scp, Some(&tokened(NfType::Amf)));
        assert_eq!(udm_sbi_request_handler(request).await.status, 400);
        // The reads are for more consumers, and an unknown method is no write.
        let read = ("GET", "amf-3gpp-access", &none);
        let request = uecm_request(read, supi, Some((OWN, "NEF")), None);
        assert_eq!(udm_sbi_request_handler(request).await.status, 200);
        let request = uecm_request(("DELETE", read.1, &none), supi, Some((OWN, "NEF")), None);
        assert_eq!(udm_sbi_request_handler(request).await.status, 405);
        udr_server.stop().await.expect("stop udr");
    }

    /// The SEPP relays the registration of an AMF of another PLMN, which the NRF here does
    /// not list: its inter-PLMN token counts, for its own instance ID.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_amf_of_another_plmn_registers_through_the_sepp_2775() {
        use base64::Engine;
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let (udr_server, _store) = start_mock_udr_context_data().await;
        const AMF: &str = "27750000-0000-4000-8000-00000000000c";
        const SEPP: &str = "27750000-0000-4000-8000-00000000000d";
        let supi = "imsi-001010000002776";
        let plmn = |mnc: &str| serde_json::json!({"mcc": "001", "mnc": mnc});
        let inter = serde_json::json!({"consumerPlmnId": plmn("02"), "producerPlmnId": plmn("01")});
        let same = serde_json::json!({"consumerPlmnId": plmn("01"), "producerPlmnId": plmn("01")});
        let half = serde_json::json!({"consumerPlmnId": plmn("02")});
        let (own, other) = (amf_reg_body(AMF, "NR"), amf_reg_body(SEPP, "NR"));
        let withdrawn = serde_json::json!({"deregReason": "SUBSCRIPTION_WITHDRAWN"});
        let put = |body| ("PUT", "amf-3gpp-access", body);
        let dereg = ("POST", "amf-3gpp-access/dereg-amf", &withdrawn);
        for (relay, claims, write, status) in [
            ("SEPP", &inter, put(&own), 201),
            ("SEPP", &inter, put(&other), 403),
            ("SEPP", &same, put(&own), 403),
            ("SEPP", &half, put(&own), 403),
            ("SCP", &inter, put(&own), 403),
            ("SMF", &inter, put(&own), 403),
            ("SEPP", &inter, dereg, 403),
        ] {
            let mut request = uecm_request(write, supi, Some((SEPP, relay)), Some(AMF));
            let part = |v: &serde_json::Value| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
            };
            let token = format!(
                "{}.{}.c2ln",
                part(&serde_json::json!({"alg": "ES256"})),
                part(claims)
            );
            request
                .http
                .set_header("Authorization", format!("Bearer {token}"));
            let resp = udm_sbi_request_handler(request).await;
            assert_eq!(resp.status, status, "{relay} {claims} {write:?}");
        }
        udr_server.stop().await.expect("stop udr");
    }

    /// An NRF that lists the `(instance, profile members)` in `profiles`, whatever NF type
    /// is asked for.
    async fn nrf_with_profiles(profiles: Vec<(&'static str, serde_json::Value)>) -> SbiServer {
        let (nrf, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let asked = req.http.get_param("target-nf-instance-id").cloned();
                let found: Vec<_> = profiles
                    .iter()
                    .filter(|(id, _)| asked.as_deref() == Some(id))
                    .map(|(id, members)| {
                        let mut profile = members.clone();
                        profile["nfInstanceId"] = serde_json::json!(id);
                        profile
                    })
                    .collect();
                // Another instance first, in the sets of all.
                let sets: Vec<_> = profiles.iter().map(|(_, p)| &p["nfSetIdList"]).collect();
                let sets = sets.into_iter().filter_map(|s| s.as_array()).flatten();
                let mut listed = vec![serde_json::json!({
                    "nfInstanceId": "27751000-0000-4000-8000-0000000000fe",
                    "nfSetIdList": sets.collect::<Vec<_>>(),
                })];
                listed.extend(found);
                let answer = serde_json::json!({"validityPeriod": 60, "nfInstances": listed});
                async move { SbiResponse::ok().with_json_body(&answer).expect("json") }
            })
            .await;
        let ctx = nextgcore_sbi::context::global_context();
        ctx.set_nrf_uri(format!("http://{addr}")).await;
        nrf
    }

    /// #2777, TS 29.503 §5.3.2.2.4 step 2b: the SMF that had the PDU session is told,
    /// unless the new one is the same or one of its SMF set.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_smf_that_had_the_pdu_session_is_told_2777() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let (udr_server, _store) = start_mock_udr_context_data().await;
        const OLD: &str = "27770000-0000-4000-8000-00000000000a";
        const SAME_SET: &str = "27770000-0000-4000-8000-00000000000b";
        const OTHER_SET: &str = "27770000-0000-4000-8000-00000000000c";
        const UNLISTED: &str = "27770000-0000-4000-8000-00000000000d";
        let set = "set1.smfset.5gc.mnc001.mcc001";
        let other_set = "set2.smfset.5gc.mnc001.mcc001";
        let in_set = |set: &str| serde_json::json!({"nfSetIdList": [set]});
        let nrf = nrf_with_profiles(vec![
            (OLD, in_set(set)),
            (SAME_SET, in_set(set)),
            (OTHER_SET, in_set(other_set)),
        ])
        .await;
        let told = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = told.clone();
        let (smf, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let body = req.http.content.as_deref().unwrap_or("null");
                let body: serde_json::Value = serde_json::from_str(body).expect("json");
                sink.lock().unwrap().push((req.header.uri.clone(), body));
                async { SbiResponse::with_status(204) }
            })
            .await;

        let supi = "imsi-001010000002778";
        let registration = |id: &str, members: serde_json::Value| {
            let mut body = serde_json::json!({
                "smfInstanceId": id, "pduSessionId": 5, "singleNssai": {"sst": 1},
                "dnn": "internet", "plmnId": {"mcc": "001", "mnc": "01"},
                "deregCallbackUri": format!("http://{addr}/{id}"),
            });
            for (name, value) in members.as_object().expect("members") {
                body[name] = value.clone();
            }
            body
        };
        let put = async |psi: u8, body: &serde_json::Value| {
            let resource = format!("smf-registrations/{psi}");
            let mut body = body.clone();
            body["pduSessionId"] = psi.into();
            let request = uecm_request(("PUT", &resource, &body), supi, None, None);
            let status = Box::pin(udm_sbi_request_handler(request)).await.status;
            crate::notify_queue::wait_idle(supi).await;
            status
        };
        let none = || serde_json::json!({});
        let duplicate = Some("DUPLICATE_PDU_SESSION");
        let upper = OLD.to_uppercase();
        for (old, new, members, reason) in [
            (none(), OTHER_SET, none(), duplicate),
            (none(), UNLISTED, none(), duplicate),
            (none(), SAME_SET, none(), None),
            (none(), OLD, none(), None),
            (none(), upper.as_str(), none(), None),
            // The registrations say more than the NRF.
            (none(), UNLISTED, serde_json::json!({"smfSetId": set}), None),
            (
                none(),
                SAME_SET,
                serde_json::json!({"smfSetId": other_set}),
                duplicate,
            ),
            (
                serde_json::json!({"smfSetId": other_set}),
                OTHER_SET,
                none(),
                None,
            ),
            // The other reasons (§5.3.2.3.2).
            (
                none(),
                OTHER_SET,
                serde_json::json!({"registrationReason": "SMF_CONTEXT_TRANSFERRED"}),
                Some("SMF_CONTEXT_TRANSFERRED"),
            ),
            (
                none(),
                OTHER_SET,
                serde_json::json!({"epdgInd": true}),
                Some("DUPLICATE_PDU_SESSION_EPDG"),
            ),
            (
                none(),
                OTHER_SET,
                serde_json::json!({"epdgInd": false}),
                duplicate,
            ),
            // No callback to tell it at.
            (
                serde_json::json!({"deregCallbackUri": null}),
                OTHER_SET,
                none(),
                None,
            ),
            (
                serde_json::json!({"deregCallbackUri": ""}),
                OTHER_SET,
                none(),
                None,
            ),
        ] {
            let case = format!("{old} {new} {members}");
            let old = registration(OLD, old);
            put(5, &old).await;
            told.lock().unwrap().clear();
            assert_eq!(put(5, &registration(new, members)).await, 200, "{case}");
            let told = told.lock().unwrap().clone();
            let expected: Vec<_> = reason
                .map(|reason| {
                    let body = serde_json::json!({
                        "deregReason": reason, "newSmfInstanceId": new, "pduSessionId": 5,
                    });
                    (format!("/{OLD}"), body)
                })
                .into_iter()
                .collect();
            assert_eq!(told, expected, "{case}");
        }
        // Another PDU session is another registration.
        assert_eq!(put(6, &registration(OTHER_SET, none())).await, 201);
        assert_eq!(put(7, &registration(OLD, none())).await, 201);
        assert!(told.lock().unwrap().is_empty());
        // What the UDR did not store changes nothing for the old SMF.
        let invalid = serde_json::json!({"smfInstanceId": OTHER_SET});
        assert_eq!(put(7, &invalid).await, 400);
        assert!(told.lock().unwrap().is_empty());
        nextgcore_sbi::context::global_context()
            .clear_nrf_uri()
            .await;
        nrf.stop().await.expect("stop nrf");
        smf.stop().await.expect("stop smf");
        udr_server.stop().await.expect("stop udr");
    }

    /// A registration is changed and ended by the NF it names, or by one of its NF set.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_registration_is_ended_by_its_nf_or_its_nf_set() {
        use base64::Engine;
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let (udr_server, store) = start_mock_udr_context_data().await;
        const OWN: &str = "27751000-0000-4000-8000-00000000000a";
        const SAME_SET: &str = "27751000-0000-4000-8000-00000000000b";
        const OTHER_SET: &str = "27751000-0000-4000-8000-00000000000c";
        const NO_SET: &str = "27751000-0000-4000-8000-00000000000d";
        const UNLISTED: &str = "27751000-0000-4000-8000-00000000000e";
        const BY_GUAMI: &str = "27751000-0000-4000-8000-00000000000f";
        const SEPP: &str = "27751000-0000-4000-8000-000000000010";
        let plmn = serde_json::json!({"mcc": "001", "mnc": "01"});
        // The NF sets of the GUAMI cafe00, and one that SMF and SMSF use here.
        let amf_set = "SET3f8.regionCA.amfset.5gc.mnc001.mcc001";
        let set = "set1.smfset.5gc.mnc001.mcc001";
        let guami = |id: &str| serde_json::json!({"plmnId": plmn, "amfId": id});
        let by_guami = |id: &str| serde_json::json!({"amfInfo": {"guamiList": [guami(id)]}});
        let nrf = nrf_with_profiles(vec![
            (OWN, serde_json::json!({"nfSetIdList": [set]})),
            (
                SAME_SET,
                serde_json::json!({"nfSetIdList": [amf_set, set.to_uppercase()]}),
            ),
            (
                OTHER_SET,
                serde_json::json!({"nfSetIdList": ["set2.smfset.5gc.mnc001.mcc001"],
                "amfInfo": {"guamiList": [guami("ca0040")]}}),
            ),
            (NO_SET, serde_json::json!({})),
            (BY_GUAMI, by_guami("cafe01")),
        ])
        .await;

        let supi = "imsi-001010000002777";
        let amf = amf_reg_body(OWN, "NR");
        let purge = serde_json::json!({"guami": amf["guami"], "purgeFlag": true});
        let update = serde_json::json!({"guami": amf["guami"], "pei": "imei-012345678901237"});
        // One names its NF set, the other leaves it to the NRF.
        let smf = serde_json::json!({
            "smfInstanceId": OWN, "pduSessionId": 5, "singleNssai": {"sst": 1},
            "dnn": "internet", "plmnId": plmn,
        });
        let mut smf_in_set = smf.clone();
        smf_in_set["smfInstanceId"] = "27751000-0000-4000-8000-0000000000ff".into();
        smf_in_set["smfSetId"] = set.into();
        let smsf = serde_json::json!({"smsfInstanceId": OWN, "plmnId": plmn});
        let none = serde_json::Value::Null;
        let stored = || store.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let send = |write, cert: Option<(&str, &str)>| {
            Box::pin(udm_sbi_request_handler(uecm_request(
                write, supi, cert, None,
            )))
        };
        for (nf_type, resource, body, end) in [
            ("AMF", "amf-3gpp-access", &amf, ("PATCH", &purge)),
            ("AMF", "amf-non-3gpp-access", &amf, ("PATCH", &purge)),
            ("SMF", "smf-registrations/5", &smf, ("DELETE", &none)),
            ("SMF", "smf-registrations/5", &smf_in_set, ("DELETE", &none)),
            ("SMSF", "smsf-3gpp-access", &smsf, ("DELETE", &none)),
            ("SMSF", "smsf-non-3gpp-access", &smsf, ("DELETE", &none)),
        ] {
            let end = (end.0, resource, end.1);
            let id_member = format!("{}InstanceId", nf_type.to_lowercase());
            let registered = body[id_member].as_str().expect("an ID").to_string();
            let others = [OTHER_SET, NO_SET, UNLISTED];
            let also_other = if nf_type == "AMF" {
                None
            } else {
                Some(BY_GUAMI)
            };
            let of_the_set = if nf_type == "AMF" {
                Some(BY_GUAMI)
            } else {
                None
            };
            let ends = [Some(registered.as_str()), Some(SAME_SET), of_the_set];
            for by in ends.into_iter().flatten() {
                let put = ("PUT", resource, body);
                let resp = send(put, Some((&registered, nf_type))).await;
                assert!(resp.is_success(), "{resource}: {}", resp.status);
                let before = stored();
                for other in others.into_iter().chain(also_other) {
                    let resp = send(end, Some((other, nf_type))).await;
                    assert_eq!(resp.status, 403, "{resource} {other}");
                    if nf_type == "AMF" {
                        let update = ("PATCH", resource, &update);
                        let resp = send(update, Some((other, nf_type))).await;
                        assert_eq!(resp.status, 403, "{resource} {other}");
                    }
                }
                assert_eq!(stored(), before, "{resource}: nothing changed");
                let resp = send(end, Some((by, nf_type))).await;
                assert_eq!(resp.status, 204, "{resource} {by}");
                assert_ne!(stored(), before, "{resource} {by}");
            }
            // Without a registration there is nothing to match.
            let resp = send(end, Some((OTHER_SET, nf_type))).await;
            let gone = if nf_type == "AMF" { 404 } else { 204 };
            assert_eq!(resp.status, gone, "{resource}");
        }

        // The SEPP relays an SMF of another PLMN: its instance ID only, whatever its set.
        let put = ("PUT", "smf-registrations/5", &smf);
        let end = ("DELETE", "smf-registrations/5", &none);
        assert!(send(put, Some((OWN, "SMF"))).await.is_success());
        let part = |v: serde_json::Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
        };
        let claims = serde_json::json!({
            "consumerPlmnId": {"mcc": "001", "mnc": "02"}, "producerPlmnId": plmn,
        });
        let token = format!(
            "{}.{}.c2ln",
            part(serde_json::json!({"alg": "ES256"})),
            part(claims)
        );
        for (smf, status) in [(SAME_SET, 403), (OWN, 204)] {
            let mut request = uecm_request(end, supi, Some((SEPP, "SEPP")), Some(smf));
            let token = format!("Bearer {token}");
            request.http.set_header("Authorization", token);
            let resp = Box::pin(udm_sbi_request_handler(request)).await;
            assert_eq!(resp.status, status, "{smf} of another PLMN");
        }

        // Without a verified identity (dev), what the SMF says of itself.
        for (put, query, status) in [
            (Some(&smf), &[("smf-instance-id", SAME_SET)][..], 403),
            (None, &[("smf-instance-id", OWN)], 204),
            (
                Some(&smf_in_set),
                &[("smf-set-id", "set2.smfset.5gc.mnc001.mcc001")],
                403,
            ),
            (None, &[("smf-set-id", set), ("smf-instance-id", OWN)], 204),
            (Some(&smf), &[], 204),
        ] {
            if let Some(body) = put {
                assert!(send(("PUT", end.1, body), None).await.is_success());
            }
            let mut request = uecm_request(end, supi, None, None);
            for (name, value) in query {
                request.http.set_param(*name, *value);
            }
            let resp = Box::pin(udm_sbi_request_handler(request)).await;
            assert_eq!(resp.status, status, "{query:?}");
        }

        // The NRF does not answer: only the registered NF is known.
        assert!(send(put, Some((OWN, "SMF"))).await.is_success());
        nrf.stop().await.expect("stop nrf");
        assert_eq!(send(end, Some((SAME_SET, "SMF"))).await.status, 403);
        assert_eq!(send(end, Some((OWN, "SMF"))).await.status, 204);
        nextgcore_sbi::context::global_context()
            .clear_nrf_uri()
            .await;
        udr_server.stop().await.expect("stop udr");
    }

    /// #2079: the UDM's real writes of its context data -- UECM registrations
    /// (amf-3gpp-access, smf-registrations PUT and DELETE, smsf-3gpp-access,
    /// ip-sm-gw) and the ConfirmAuth AuthEvent (authentication-status) -- against
    /// a UDR whose listener is configured as udrd's: OAuth2 required, audience
    /// UDR, and the TS 29.505 resource scopes enforced by nextgcore-sbi's gate
    /// (`resource_scope::required_resource_scope`, which now covers these
    /// writes). udmd's client asks the NRF for `nudr-dr` plus the scope each
    /// write needs (`registrations:write` or `subscription-data`), so every
    /// write is stored; with no token client the gate refuses them and nothing
    /// is stored.
    ///
    /// REVERT-VERIFIED: with the client's `request_access_scope` returning the
    /// service scope alone, the UDR refuses each write 403 insufficient_scope
    /// and the `stored past the gate` assertion fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_udm_context_writes_pass_a_udr_enforcing_their_scopes_2079() {
        use nextgcore_sbi::test_support::oauth2 as stand_in;
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_core::test_log::init();
        udm_context_init(64, 64);
        let sbi_ctx = nextgcore_sbi::context::global_context();
        for inst in sbi_ctx
            .find_nf_instances_by_type(nextgcore_sbi::types::NfType::Udr)
            .await
        {
            sbi_ctx.remove_nf_instance(&inst.id).await;
        }

        let sk = nextgcore_sbi::oauth::generate_es256_key();
        let (_nrf, nrf_port) = stand_in::token_nrf(sk.clone()).await;
        let store: CtxStore = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let (udr_listener, udr_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let mut cfg = NextgcoreSbiServerConfig::new(udr_addr)
            .with_expected_audience_nf_type(nextgcore_sbi::types::NfType::Udr)
            .with_oauth2_resource_scopes(nextgcore_sbi::resource_scope::required_resource_scope);
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(stand_in::jwks_for(&sk, stand_in::TEST_NRF_KID));
        let udr_server = SbiServer::on_listener(cfg, udr_listener);
        let handler_store = Arc::clone(&store);
        udr_server
            .start(move |req: SbiRequest| {
                let store = Arc::clone(&handler_store);
                async move { mock_udr_context_data(store, req).await }
            })
            .await
            .expect("gated UDR starts");
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", udr_addr.port().to_string());

        let (udm_server, client) = start_real_udm().await;
        let smf = serde_json::json!({
            "smfInstanceId": "smf-2079",
            "pduSessionId": 5,
            "singleNssai": { "sst": 1, "sd": "000001" },
            "dnn": "internet",
            "plmnId": { "mcc": "001", "mnc": "01" }
        });
        let smsf = serde_json::json!({
            "smsfInstanceId": "smsf-2079",
            "plmnId": { "mcc": "001", "mnc": "01" }
        });
        let ipsmgw = serde_json::json!({ "ipsmgwFqdn": "ipsmgw.example.org" });
        let auth_event = serde_json::json!({
            "nfInstanceId": "ausf-2079",
            "success": true,
            "timeStamp": "2026-11-19T00:00:00Z",
            "authType": "5G_AKA",
            "servingNetworkName": TEST_SNN
        });
        let drive = |supi: &'static str| {
            let client = &client;
            let (smf, smsf, ipsmgw, auth_event) = (
                smf.clone(),
                smsf.clone(),
                ipsmgw.clone(),
                auth_event.clone(),
            );
            async move {
                let reg = |r: &str| format!("/nudm-uecm/v1/{supi}/registrations/{r}");
                let mut statuses = Vec::new();
                for (path, body) in [
                    (reg("amf-3gpp-access"), amf_reg_body("amf-2079", "NR")),
                    (reg("smf-registrations/5"), smf),
                    (reg("smsf-3gpp-access"), smsf),
                    (reg("ip-sm-gw"), ipsmgw),
                ] {
                    statuses.push(client.put_json(&path, &body).await.expect("PUT").status);
                }
                statuses.push(
                    client
                        .post_json(&format!("/nudm-ueau/v1/{supi}/auth-events"), &auth_event)
                        .await
                        .expect("auth-events")
                        .status,
                );
                statuses
            }
        };
        let key = |supi: &str, r: &str| format!("/nudr-dr/v2/subscription-data/{supi}/{r}");
        let written = |supi: &str| {
            let map = store.lock().unwrap_or_else(|e| e.into_inner());
            [
                "context-data/amf-3gpp-access",
                "context-data/smf-registrations/5",
                "context-data/smsf-3gpp-access",
                "context-data/ip-sm-gw",
                "authentication-data/authentication-status",
            ]
            .iter()
            .filter(|r| map.contains_key(&key(supi, r)))
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
        };

        let (bare, tokened) = ("imsi-001010000020794", "imsi-001010000020795");
        drive(bare).await;
        let bare_written = written(bare);
        *OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(
            stand_in::oauth2_client_for(nrf_port, nextgcore_sbi::types::NfType::Udm),
        );
        let statuses = drive(tokened).await;
        let tokened_written = written(tokened);
        let delete = client
            .delete(&format!(
                "/nudm-uecm/v1/{tokened}/registrations/smf-registrations/5"
            ))
            .await
            .expect("smf DELETE");
        let smf_after_delete = written(tokened);
        *OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        std::env::remove_var("UDR_SBI_ADDR");
        std::env::remove_var("UDR_SBI_PORT");
        udm_server.stop().await.expect("stop udm");
        udr_server.stop().await.expect("stop udr");

        assert!(
            bare_written.is_empty(),
            "no token: the UDR's gate stores nothing: {bare_written:?}"
        );
        assert_eq!(
            tokened_written,
            vec![
                "context-data/amf-3gpp-access",
                "context-data/smf-registrations/5",
                "context-data/smsf-3gpp-access",
                "context-data/ip-sm-gw",
                "authentication-data/authentication-status",
            ],
            "stored past the gate (UECM/UEAU answered {statuses:?})"
        );
        assert_eq!(statuses[..4], [201, 201, 201, 201], "{statuses:?}");
        assert_eq!(delete.status, 204, "{:?}", delete.http.content);
        assert!(
            !smf_after_delete.contains(&"context-data/smf-registrations/5".to_string()),
            "the UDM's smf-registrations DELETE passes the gate: {smf_after_delete:?}"
        );
    }

    // ========================================================================
    // #84: UEAU — the authenticating AUSF is pinned, DeleteAuth is routed, and
    // a failed SQN advance withholds the AV.
    // ========================================================================

    /// Mock UDR for the UEAU flow: serves authentication-subscription GET,
    /// answers the SQN PATCH with a caller-controlled status, keeps the authentication
    /// status of each serving network, and counts its deletes.
    #[derive(Default)]
    struct UeauUdrState {
        patch_status: std::sync::atomic::AtomicU16,
        status_deletes: std::sync::atomic::AtomicUsize,
        /// By the last path segment (these tests have one subscriber each).
        statuses: std::sync::Mutex<std::collections::BTreeMap<String, serde_json::Value>>,
        /// The UDR answers every authentication-status request 503.
        status_down: std::sync::atomic::AtomicBool,
        /// The UDR takes no authentication-status, but gives those that it has.
        status_read_only: std::sync::atomic::AtomicBool,
    }

    async fn mock_udr_ueau(state: Arc<UeauUdrState>, request: SbiRequest) -> SbiResponse {
        let method = request.header.method.clone();
        let uri = request.header.uri.clone();
        let path = uri.split('?').next().unwrap_or(&uri).to_string();
        if path.contains("authentication-status") {
            use std::sync::atomic::Ordering::SeqCst;
            let refused = method == "PUT" && state.status_read_only.load(SeqCst);
            if refused || state.status_down.load(SeqCst) {
                return SbiResponse::with_status(503);
            }
            let network = path.rsplit('/').next().unwrap_or_default();
            let mut statuses = state.statuses.lock().unwrap();
            let found = match method.as_str() {
                "PUT" => {
                    let event = request.http.content.as_deref().unwrap_or_default();
                    let event: serde_json::Value = serde_json::from_str(event).unwrap();
                    let network = event["servingNetworkName"].as_str().unwrap();
                    statuses.insert(network.to_string(), event.clone());
                    return SbiResponse::with_status(204);
                }
                "DELETE" => {
                    state.status_deletes.fetch_add(1, SeqCst);
                    statuses.remove(network).map(|_| None)
                }
                _ => statuses.get(network).cloned().map(Some),
            };
            return match found {
                Some(Some(event)) => SbiResponse::ok().with_json_body(&event).unwrap(),
                Some(None) => SbiResponse::with_status(204),
                None => SbiResponse::with_status(404),
            };
        }
        if !path.contains("authentication-subscription") {
            return SbiResponse::with_status(404);
        }
        if method == "PATCH" {
            return SbiResponse::with_status(
                state.patch_status.load(std::sync::atomic::Ordering::SeqCst),
            );
        }
        SbiResponse::with_status(200)
            .with_json_body(&serde_json::json!({
                "authenticationMethod": "5G_AKA",
                "encPermanentKey": TEST_K_HEX,
                "encOpcKey": TEST_OPC_HEX,
                "authenticationManagementField": "8000",
                "sequenceNumber": { "sqn": "000000000021", "sqnScheme": "NON_TIME_BASED" }
            }))
            .unwrap_or_else(|_| SbiResponse::with_status(500))
    }

    /// #2787: a UE has one authentication event per serving network. DeleteAuth ends the
    /// one it names, also at a UDM without a context of the UE, and no later one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_authentication_event_is_of_one_serving_network_2787() {
        use std::sync::atomic::Ordering::SeqCst;
        const OTHER_SNN: &str = "5G:mnc070.mcc999.3gppnetwork.org";
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let state = Arc::new(UeauUdrState::default());
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let udr = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), listener);
        let of_udr = Arc::clone(&state);
        udr.start(move |req| mock_udr_ueau(Arc::clone(&of_udr), req))
            .await
            .expect("mock UDR starts");
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", addr.port().to_string());

        let supi = "imsi-001010000027870";
        let event = |network: &str, second: u32| {
            let mut event = auth_event();
            event["servingNetworkName"] = network.into();
            event["timeStamp"] = format!("2026-01-01T00:00:{second:02}Z").into();
            event
        };
        let confirm = |event: serde_json::Value| async move {
            let request = SbiRequest::post("/").with_json_body(&event).unwrap();
            let answer = handle_auth_event(supi, &request).await;
            let location = answer.http.headers.get("location");
            let id = location.map(|l| l.rsplit('/').next().unwrap().to_string());
            (answer.status, id.unwrap_or_default())
        };
        let delete = |id: String, event: serde_json::Value| async move {
            let request = SbiRequest::put("/").with_json_body(&event).unwrap();
            handle_delete_auth(supi, &id, &request).await.status
        };
        let networks = || state.statuses.lock().unwrap().keys().cloned().collect();

        let (created, id) = confirm(event(TEST_SNN, 1)).await;
        assert_eq!(created, 201);
        let (_, other_id) = confirm(event(OTHER_SNN, 1)).await;
        assert_ne!(id, other_id);
        assert_eq!(confirm(event(TEST_SNN, 3)).await, (201, id.clone()));

        // The ID of the other network, one nobody has, and an older result.
        assert_eq!(delete(other_id.clone(), event(TEST_SNN, 3)).await, 404);
        assert_eq!(delete("none".into(), event(TEST_SNN, 3)).await, 404);
        assert_eq!(delete(id.clone(), event(TEST_SNN, 1)).await, 404);
        assert_eq!(state.status_deletes.load(SeqCst), 0);
        // The UDR is down: the AUSF is to ask again.
        state.status_down.store(true, SeqCst);
        assert_eq!(delete(id.clone(), event(TEST_SNN, 3)).await, 502);
        state.status_down.store(false, SeqCst);

        // A UDM that does not hold the UE.
        {
            let ctx = udm_self();
            let context = ctx.read().unwrap();
            if let Some(ue) = context.ue_find_by_supi(supi) {
                context.ue_remove(ue.id);
            };
        }
        assert_eq!(delete(id.clone(), event(TEST_SNN, 3)).await, 204);
        let left: Vec<String> = networks();
        assert_eq!(left, [OTHER_SNN]);
        assert_eq!(delete(id, event(TEST_SNN, 3)).await, 404);
        assert_eq!(delete(other_id.clone(), event(OTHER_SNN, 1)).await, 204);

        // The name goes into the path of a request to the UDR.
        for name in [
            "5G:other",
            "5G:mnc070.mcc999.3gppnetwork.org:/../../x",
            "5G:mnc070.mcc999.3gppnetwork.org:1?x",
        ] {
            assert_eq!(confirm(event(name, 1)).await.0, 400, "{name}");
            assert_eq!(delete(other_id.clone(), event(name, 1)).await, 400);
        }
        std::env::remove_var("UDR_SBI_ADDR");
        std::env::remove_var("UDR_SBI_PORT");
    }

    /// #3628: after a data loss the AUSF gives a result again. It does not replace a later one,
    /// and the AUSF learns when the UDR did not take it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_restored_authentication_event_replaces_no_later_one_3628() {
        use std::sync::atomic::Ordering::SeqCst;
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let state = Arc::new(UeauUdrState::default());
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let udr = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), listener);
        let of_udr = Arc::clone(&state);
        udr.start(move |req| mock_udr_ueau(Arc::clone(&of_udr), req))
            .await
            .expect("mock UDR starts");
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", addr.port().to_string());

        let give = |second: u32, mark: serde_json::Value| async move {
            let mut event = auth_event();
            event["timeStamp"] = format!("2026-01-01T00:00:{second:02}Z").into();
            if !mark.is_null() {
                event["udrRestartInd"] = mark;
                event["lastSynchronizationTime"] = "2026-01-01T00:01:00Z".into();
            }
            let request = SbiRequest::post("/").with_json_body(&event).unwrap();
            let answer = handle_auth_event("imsi-001010000036280", &request).await;
            let body = answer.http.content.as_deref().unwrap_or("null");
            let body: serde_json::Value = serde_json::from_str(body).unwrap();
            let cause = body["cause"].as_str().unwrap_or_default().to_string();
            (answer.status, cause)
        };
        let stored = || state.statuses.lock().unwrap().values().next().cloned();
        let time = || stored().map(|event| event["timeStamp"].clone());

        // The UDR lost it.
        assert_eq!(give(1, true.into()).await.0, 201);
        let mut expected = auth_event();
        expected["timeStamp"] = "2026-01-01T00:00:01Z".into();
        assert_eq!(stored(), Some(expected), "without the marks of the request");
        // The same one is there, or a later one.
        assert_eq!(give(1, true.into()).await.0, 201);
        assert_eq!(give(5, serde_json::Value::Null).await.0, 201);
        let refused = (403, "MODIFICATION_NOT_ALLOWED".to_string());
        assert_eq!(give(1, true.into()).await, refused);
        assert_eq!(time(), Some("2026-01-01T00:00:05Z".into()));
        assert_eq!(give(7, "yes".into()).await.0, 400);
        // The UDR is down, or does not store: that is an error for a restoration only.
        for fails in [&state.status_down, &state.status_read_only] {
            fails.store(true, SeqCst);
            assert_eq!(give(8, true.into()).await.0, 502);
            assert_eq!(give(8, serde_json::Value::Null).await.0, 201);
            fails.store(false, SeqCst);
        }
        assert_eq!(time(), Some("2026-01-01T00:00:05Z".into()));
        std::env::remove_var("UDR_SBI_ADDR");
        std::env::remove_var("UDR_SBI_PORT");
    }

    /// #2769: with room for two UE contexts, every one of five subscribers gets a
    /// vector. The first one's context went; its steering list is still protected by
    /// the AUSF that authenticated it, and its authentication can still be revoked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn more_subscribers_than_the_limit_are_all_served_2769() {
        use std::sync::atomic::Ordering::SeqCst;
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let limit = udm_self().read().unwrap().max_ue();
        let set_limit = |n| udm_self().write().unwrap().set_max_ue(n);

        // The UDR knows the last authentication of each subscriber, by ausf-b.
        let state = Arc::new(UeauUdrState::default());
        state.patch_status.store(204, SeqCst);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let udr = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), listener);
        udr.start(move |req: SbiRequest| {
            let state = Arc::clone(&state);
            async move {
                let status = req.header.uri.contains("authentication-status");
                if status && req.header.method == "GET" {
                    let event = serde_json::json!({"nfInstanceId": "ausf-b", "success": true});
                    return SbiResponse::ok().with_json_body(&event).unwrap();
                }
                mock_udr_ueau(state, req).await
            }
        })
        .await
        .expect("mock UDR starts");
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", addr.port().to_string());
        remove_stub_ausfs().await;
        let (_ausf_a, a_hits) = start_stub_ausf("ausf-a").await;
        let (_ausf_b, b_hits) = start_stub_ausf("ausf-b").await;

        set_limit(2);
        let supi = |i: usize| format!("imsi-00101000027692{i}");
        let mut statuses = Vec::new();
        let mut event_id = String::new();
        for i in 0..5 {
            let ausf = if i == 0 { "ausf-b" } else { "ausf-a" };
            let request = SbiRequest::post("/")
                .with_json_body(&serde_json::json!({
                    "servingNetworkName": TEST_SNN, "ausfInstanceId": ausf
                }))
                .unwrap();
            statuses.push(handle_generate_auth_data(&supi(i), &request).await.status);
            if i == 0 {
                let request = SbiRequest::post("/").with_json_body(&auth_event()).unwrap();
                let created = handle_auth_event(&supi(0), &request).await;
                let location = created.http.headers.get("location").cloned();
                event_id = location.unwrap().rsplit('/').next().unwrap().to_string();
            }
        }
        let held = udm_self().read().unwrap().ue_count();

        let steering = serde_json::json!({
            "sorInfo": { "steeringContainer": [{ "plmnId": { "mcc": "001", "mnc": "01" } }],
                         "ackInd": false }
        })
        .to_string();
        let _ = crate::sor::maybe_inject_sor_info(&supi(0), steering.clone()).await;
        let after_eviction = (a_hits.load(SeqCst), b_hits.load(SeqCst));
        let request = SbiRequest::put("/").with_json_body(&auth_event()).unwrap();
        let revoked = handle_delete_auth(&supi(0), &event_id, &request).await;

        // Nothing at all is left here: the UDR names the AUSF.
        {
            let ctx = udm_self();
            let context = ctx.read().unwrap();
            let ue = context.ue_find_by_supi(&supi(0)).unwrap();
            context.ue_remove(ue.id);
            assert!(context.ue_find_by_supi(&supi(0)).is_none());
        }
        let _ = crate::sor::maybe_inject_sor_info(&supi(0), steering).await;
        let from_the_udr = (a_hits.load(SeqCst), b_hits.load(SeqCst));

        set_limit(limit);
        remove_stub_ausfs().await;
        std::env::remove_var("UDR_SBI_ADDR");
        std::env::remove_var("UDR_SBI_PORT");
        assert_eq!(statuses, [200; 5]);
        assert_eq!(held, 2);
        assert_eq!(after_eviction, (0, 1));
        assert_eq!(revoked.status, 204);
        assert_eq!(from_the_udr, (0, 2));
    }

    fn auth_event() -> serde_json::Value {
        serde_json::json!({
            "nfInstanceId": "ausf-b",
            "success": true,
            "timeStamp": "2026-01-01T00:00:00Z",
            "authType": "5G_AKA",
            "servingNetworkName": TEST_SNN
        })
    }

    /// A stub AUSF that counts every Nausf_SoRProtection / UPUProtection request
    /// it receives. Registered in the process-wide SBI NF cache under
    /// `instance_id` so udmd's AUSF selection can resolve it, so the caller must
    /// hold `CONTEXT_GUARD` and remove it again (`remove_stub_ausfs`).
    ///
    /// #2210: it counts all requests, not only its test's SUPI. The stray hit
    /// #2082 saw on `ausf-a` (shuffle seed 9001) came from sor.rs's
    /// "AUSF unreachable" tests reading the cache without the guard. They take
    /// it now, so isolation needs no filter.
    async fn start_stub_ausf(
        instance_id: &str,
    ) -> (SbiServer, Arc<std::sync::atomic::AtomicUsize>) {
        use nextgcore_sbi::context::{global_context, NfInstance, NfService};
        use nextgcore_sbi::types::{NfType, SbiServiceType};

        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let server = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), port_listener);
        server
            .start(move |req: SbiRequest| {
                let counter = Arc::clone(&counter);
                async move {
                    if req.header.uri.contains("/nausf-") {
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    // 204 with no SorSecurityInfo: the injector then withholds
                    // (fail-closed). WHICH AUSF was asked is the whole question
                    // here, so a successful protection is not needed.
                    SbiResponse::with_status(204)
                }
            })
            .await
            .expect("stub AUSF starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut instance = NfInstance::new(instance_id, NfType::Ausf);
        instance.ipv4_addresses.push("127.0.0.1".to_string());
        let mut svc = NfService::new("nausf-sorprotection", SbiServiceType::NausfAuth);
        svc.versions = vec!["v1".to_string()];
        svc.port = port;
        instance.add_service(svc);
        global_context().add_nf_instance(instance).await;
        (server, hits)
    }

    /// #2210: take every AUSF out of the process-wide NF cache. The pinning test
    /// calls it first, so the "any cached AUSF" fallback can only find its own
    /// stand-ins, and last, so no sibling reaches a stopped stand-in through
    /// that fallback. The caller holds `CONTEXT_GUARD`.
    async fn remove_stub_ausfs() {
        let ctx = nextgcore_sbi::context::global_context();
        for inst in ctx
            .find_nf_instances_by_type(nextgcore_sbi::types::NfType::Ausf)
            .await
        {
            ctx.remove_nf_instance(&inst.id).await;
        }
    }

    /// A UDR with one subscriber, for the tests of the authentication information request.
    #[derive(Default)]
    struct OneUeUdr {
        sqn: std::sync::Mutex<u64>,
        /// So many PATCHes find that another UDM stored an SQN just before.
        overtaken: std::sync::atomic::AtomicUsize,
        /// The answer to a GET of the am-data.
        am_data: std::sync::Mutex<(u16, serde_json::Value)>,
        am_data_reads: std::sync::atomic::AtomicUsize,
        /// `nswoAllowed` of the authentication subscription.
        nswo_allowed: std::sync::Mutex<serde_json::Value>,
    }

    impl OneUeUdr {
        async fn answer(self: Arc<Self>, request: SbiRequest) -> SbiResponse {
            use std::sync::atomic::Ordering::SeqCst;
            let hex = |v: &serde_json::Value| u64::from_str_radix(v.as_str().unwrap(), 16).unwrap();
            // Long enough for the requests that run at the same time to read as well.
            tokio::time::sleep(Duration::from_millis(5)).await;
            if request.header.uri.contains("/provisioned-data/am-data") {
                self.am_data_reads.fetch_add(1, SeqCst);
                let (status, body) = self.am_data.lock().unwrap().clone();
                return SbiResponse::with_status(status)
                    .with_json_body(&body)
                    .unwrap();
            }
            let mut sqn = self.sqn.lock().unwrap();
            if request.header.method == "PATCH" {
                let items = request.http.content.as_deref().unwrap();
                let items: serde_json::Value = serde_json::from_str(items).unwrap();
                let left = self.overtaken.load(SeqCst);
                if left > 0 {
                    self.overtaken.store(left - 1, SeqCst);
                    *sqn += 0x20;
                }
                assert_eq!(
                    (&items[0]["op"], &items[1]["op"]),
                    (&"test".into(), &"replace".into())
                );
                if hex(&items[0]["value"]) != *sqn {
                    return SbiResponse::with_status(400);
                }
                *sqn = hex(&items[1]["value"]);
                return SbiResponse::with_status(204);
            }
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::json!({
                    "authenticationMethod": "5G_AKA",
                    "encPermanentKey": TEST_K_HEX,
                    "encOpcKey": TEST_OPC_HEX,
                    "authenticationManagementField": "8000",
                    "sequenceNumber": { "sqn": format!("{:012x}", *sqn) },
                    "nswoAllowed": *self.nswo_allowed.lock().unwrap(),
                }))
                .unwrap()
        }

        async fn start(self: &Arc<Self>) -> SbiServer {
            let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
            let server = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), listener);
            let udr = Arc::clone(self);
            server
                .start(move |request: SbiRequest| Arc::clone(&udr).answer(request))
                .await
                .expect("UDR starts");
            std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
            std::env::set_var("UDR_SBI_PORT", addr.port().to_string());
            server
        }
    }

    /// (status, cause or SQN of the vector) of an AuthenticationInfoRequest with `more`.
    async fn ask_for_a_vector(supi: &str, more: serde_json::Value) -> (u16, String) {
        let mut body = serde_json::json!({
            "servingNetworkName": TEST_SNN,
            "ausfInstanceId": "ausf-3202",
        });
        let members = more.as_object().unwrap().clone();
        body.as_object_mut().unwrap().extend(members);
        let request = SbiRequest::post("/").with_json_body(&body).unwrap();
        let answer = handle_generate_auth_data(supi, &request).await;
        let body = json_body(&answer);
        if answer.status != 200 {
            return (answer.status, body["cause"].as_str().unwrap_or("").into());
        }
        let bytes = |member: &str| unhex(body["authenticationVector"][member].as_str().unwrap());
        let k: [u8; 16] = unhex(TEST_K_HEX).try_into().unwrap();
        let opc: [u8; 16] = unhex(TEST_OPC_HEX).try_into().unwrap();
        let rand: [u8; 16] = bytes("rand").try_into().unwrap();
        let (_, _, _, ak, _) = nextgcore_crypt::milenage::milenage_f2345(&opc, &k, &rand).unwrap();
        let sqn: Vec<u8> = (bytes("autn").iter().zip(ak)).map(|(a, k)| a ^ k).collect();
        (200, crate::nudm_handler::bytes_to_hex(&sqn))
    }

    /// #3202: the members of an AuthenticationInfoRequest that say how the UE gets access.
    /// A refused request takes no SQN.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_access_of_the_ue_is_checked_before_a_vector_3202() {
        use serde_json::json;
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let udr = Arc::new(OneUeUdr::default());
        let server = udr.start().await;
        let supi = "imsi-001010000032021";
        let cag = |ids: &[&str]| json!({ "cellCagInfo": ids });
        let subscribed = |infos: serde_json::Value| (200, json!({ "cagData": infos }));
        let one = subscribed(json!({ "cagInfos": {
            "001-01": { "allowedCagList": ["0000000A", "0000000b"] },
            "001-02": { "allowedCagList": ["0000000C"] },
        }}));
        let conditional = subscribed(json!({ "cagInfos": {}, "conditionalCagInfos": {
            "001-001": { "allowedCagList": ["0000000A"], "validTimePeriod": {} },
        }}));
        let none = (200, json!({}));
        const REJECTED: (u16, &str) = (403, "AUTHENTICATION_REJECTED");
        const UNSUPPORTED: (u16, &str) = (501, "UNSUPPORTED_AUTHENTICATION_METHOD");
        const INCORRECT: (u16, &str) = (400, "OPTIONAL_IE_INCORRECT");
        const SERVED: (u16, &str) = (200, "");
        let allow = |allow| udm_self().read().unwrap().set_allow_disaster_roaming(allow);

        for (am_data, more, expected) in [
            // Without `cellCagInfo` nothing is assumed, and the subscription is not asked.
            ((503, json!({})), json!({}), SERVED),
            (one.clone(), cag(&["0000000a"]), SERVED),
            (one.clone(), cag(&["00000001", "0000000B"]), SERVED),
            (one.clone(), cag(&["00000001"]), REJECTED),
            // Allowed in another PLMN only.
            (one.clone(), cag(&["0000000C"]), REJECTED),
            (conditional, cag(&["0000000A"]), SERVED),
            (none, cag(&["0000000A"]), REJECTED),
            ((404, json!({})), cag(&["0000000A"]), REJECTED),
            (
                (503, json!({})),
                cag(&["0000000A"]),
                (502, "INBOUND_SERVER_ERROR"),
            ),
            (one.clone(), json!({ "cellCagInfo": [] }), INCORRECT),
            (one.clone(), json!({ "cellCagInfo": null }), INCORRECT),
            (one.clone(), json!({ "cellCagInfo": "0000000A" }), INCORRECT),
            (one.clone(), cag(&["0000000A", "A"]), INCORRECT),
            (one.clone(), cag(&["0000000g"]), INCORRECT),
            (one.clone(), json!({ "aun3Ind": true }), UNSUPPORTED),
            (one.clone(), json!({ "n5gcInd": true }), UNSUPPORTED),
            (one.clone(), json!({ "nswoInd": "true" }), INCORRECT),
            (one.clone(), json!({ "disasterRoamingInd": 1 }), INCORRECT),
            (one.clone(), json!({ "disasterRoamingInd": true }), REJECTED),
            (
                one.clone(),
                json!({ "disasterRoamingInd": false, "nswoInd": false, "aun3Ind": false, "n5gcInd": false }),
                SERVED,
            ),
        ] {
            *udr.am_data.lock().unwrap() = am_data;
            let before = *udr.sqn.lock().unwrap();
            let (status, cause) = ask_for_a_vector(supi, more.clone()).await;
            assert_eq!(status, expected.0, "{more}: {cause}");
            if status != 200 {
                assert_eq!(cause, expected.1, "{more}");
            }
            let taken = *udr.sqn.lock().unwrap() != before;
            assert_eq!(taken, status == 200, "{more}: the SQN");
        }
        let reads = &udr.am_data_reads;
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 8);

        allow(true);
        let roaming = ask_for_a_vector(supi, json!({ "disasterRoamingInd": true })).await;
        allow(false);
        assert_eq!(roaming.0, 200, "the operator allows it");
        std::env::remove_var("UDR_SBI_ADDR");
        std::env::remove_var("UDR_SBI_PORT");
        server.stop().await.expect("stop");
    }

    /// TS 33.501 Annex S.3.2 steps 6 and 7: a WLAN gets an EAP-AKA' vector for the network
    /// "5G:NSWO", if the subscription allows it, whatever method the UE has in the 5GS. The
    /// AUSF with the KAUSF stays the one of the 5GS.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_wlan_gets_a_vector_of_its_own_2657() {
        use serde_json::json;
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let udr = Arc::new(OneUeUdr::default());
        let server = udr.start().await;
        let supi = "imsi-001010000026571";
        assert_eq!(ask_for_a_vector(supi, json!({})).await.0, 200);
        let nswo = json!({ "servingNetworkName": "5G:NSWO", "nswoInd": true, "ausfInstanceId": "ausf-wlan" });
        let other = (403, "SERVING_NETWORK_NOT_AUTHORIZED");
        let rejected = (403, "AUTHENTICATION_REJECTED");
        for (allowed, more, expected) in [
            (json!(null), nswo.clone(), rejected),
            (json!(false), nswo.clone(), rejected),
            (json!("true"), nswo.clone(), rejected),
            (json!(true), json!({ "nswoInd": true }), other),
            (
                json!(true),
                json!({ "servingNetworkName": "5G:NSWO" }),
                other,
            ),
            (
                json!(true),
                json!({ "servingNetworkName": "5G:NSWO", "nswoInd": false }),
                other,
            ),
        ] {
            *udr.nswo_allowed.lock().unwrap() = allowed;
            let before = *udr.sqn.lock().unwrap();
            let (status, cause) = ask_for_a_vector(supi, more.clone()).await;
            assert_eq!((status, &cause[..]), expected, "{more}");
            assert_eq!(*udr.sqn.lock().unwrap(), before, "{more}: the SQN");
        }

        let request = SbiRequest::post("/").with_json_body(&nswo).unwrap();
        let body = json_body(&handle_generate_auth_data(supi, &request).await);
        assert_eq!(body["authType"], "EAP_AKA_PRIME");
        assert_eq!(body["supi"], supi);
        let vector = &body["authenticationVector"];
        assert_eq!(vector["avType"], "EAP_AKA_PRIME");
        assert!(vector.get("kausf").is_none());
        let bytes = |member: &str| unhex(vector[member].as_str().unwrap());
        let k: [u8; 16] = unhex(TEST_K_HEX).try_into().unwrap();
        let opc: [u8; 16] = unhex(TEST_OPC_HEX).try_into().unwrap();
        let rand: [u8; 16] = bytes("rand").try_into().unwrap();
        let (_, ck, ik, ..) = nextgcore_crypt::milenage::milenage_f2345(&opc, &k, &rand).unwrap();
        let sqn_ak: [u8; 6] = bytes("autn")[..6].try_into().unwrap();
        let (ck, ik) =
            nextgcore_crypt::kdf::nextgcore_kdf_ck_ik_prime(&ck, &ik, "5G:NSWO", &sqn_ak);
        assert_eq!((bytes("ckPrime"), bytes("ikPrime")), (ck.into(), ik.into()));

        let ue = udm_self().read().unwrap().ue_find_by_supi(supi).unwrap();
        assert_eq!(ue.ausf_instance_id.as_deref(), Some("ausf-3202"));
        assert_eq!(ue.serving_network_name.as_deref(), Some(TEST_SNN));
        std::env::remove_var("UDR_SBI_ADDR");
        std::env::remove_var("UDR_SBI_PORT");
        server.stop().await.expect("stop");
    }

    /// #2782: requests for one subscriber at the same time get vectors with different SQNs,
    /// also when another UDM stores one in between; when that never ends there is no vector.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn vectors_of_the_same_time_have_different_sqns_2782() {
        use std::sync::atomic::Ordering::SeqCst;
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let udr = Arc::new(OneUeUdr::default());
        let server = udr.start().await;
        let supi = "imsi-001010000027821";
        let ask = || ask_for_a_vector(supi, serde_json::json!({}));

        let requests = (0..20).map(|_| tokio::spawn(ask_for_a_vector(supi, serde_json::json!({}))));
        let requests: Vec<_> = requests.collect();
        let mut sqns = std::collections::BTreeSet::new();
        for request in requests {
            let (status, sqn) = request.await.expect("answered");
            assert_eq!(status, 200);
            sqns.insert(sqn);
        }
        assert_eq!(sqns.len(), 20, "each SQN once");
        assert_eq!(*udr.sqn.lock().unwrap(), 20 * 0x20);

        *udr.sqn.lock().unwrap() = 0x1000;
        udr.overtaken.store(4, SeqCst);
        let taken = 0x1000 + 4 * 0x20;
        assert_eq!(ask().await, (200, format!("{taken:012x}")));
        udr.overtaken.store(usize::MAX, SeqCst);
        assert_eq!(ask().await.0, 500);
        assert_eq!(udr.overtaken.load(SeqCst), usize::MAX - 5);
        std::env::remove_var("UDR_SBI_ADDR");
        std::env::remove_var("UDR_SBI_PORT");
        server.stop().await.expect("stop");
    }

    /// #1811: the UDM's real 5G AKA (Nudm_UEAU generate-auth-data: the
    /// authentication-subscription GET, then the SQN PATCH) against a UDR whose
    /// listener is udrd's: OAuth2 required, audience UDR, and the TS 29.505
    /// resource scopes enforced by nextgcore-sbi's gate
    /// (`resource_scope::required_resource_scope`). The UDM asks the NRF for
    /// `nudr-dr` plus the resource scope each request needs, so the AV is issued;
    /// with no token client the gate refuses the GET and no AV is issued.
    ///
    /// REVERT-VERIFIED: with the client's `request_access_scope` returning the
    /// service scope alone, the UDR refuses the GET 403 insufficient_scope and the
    /// tokened generate-auth-data is not 200.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn the_aka_passes_a_udr_enforcing_the_auth_subscription_scope_1811() {
        use nextgcore_sbi::test_support::oauth2 as stand_in;
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_core::test_log::init();
        udm_context_init(64, 64);
        let sbi_ctx = nextgcore_sbi::context::global_context();
        for inst in sbi_ctx
            .find_nf_instances_by_type(nextgcore_sbi::types::NfType::Udr)
            .await
        {
            sbi_ctx.remove_nf_instance(&inst.id).await;
        }

        let sk = nextgcore_sbi::oauth::generate_es256_key();
        let (_nrf, nrf_port) = stand_in::token_nrf(sk.clone()).await;
        let state = Arc::new(UeauUdrState::default());
        state
            .patch_status
            .store(204, std::sync::atomic::Ordering::SeqCst);
        let (udr_listener, udr_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let mut cfg = NextgcoreSbiServerConfig::new(udr_addr)
            .with_expected_audience_nf_type(nextgcore_sbi::types::NfType::Udr)
            .with_oauth2_resource_scopes(nextgcore_sbi::resource_scope::required_resource_scope);
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(stand_in::jwks_for(&sk, stand_in::TEST_NRF_KID));
        let udr_server = SbiServer::on_listener(cfg, udr_listener);
        let handler_state = Arc::clone(&state);
        udr_server
            .start(move |req: SbiRequest| {
                let state = Arc::clone(&handler_state);
                async move { mock_udr_ueau(state, req).await }
            })
            .await
            .expect("gated UDR starts");
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", udr_addr.port().to_string());

        let (udm_server, client) = start_real_udm().await;
        let gen = |supi: &str| {
            let path = format!("/nudm-ueau/v1/{supi}/security-information/generate-auth-data");
            let client = &client;
            async move {
                client
                    .post_json(
                        &path,
                        &serde_json::json!({
                            "servingNetworkName": TEST_SNN,
                            "ausfInstanceId": "ausf-1811"
                        }),
                    )
                    .await
                    .expect("generate-auth-data")
            }
        };
        let bare = gen("imsi-001010000018111").await;
        *OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(
            stand_in::oauth2_client_for(nrf_port, nextgcore_sbi::types::NfType::Udm),
        );
        let tokened = gen("imsi-001010000018112").await;
        *OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        std::env::remove_var("UDR_SBI_ADDR");
        std::env::remove_var("UDR_SBI_PORT");
        udm_server.stop().await.expect("stop udm");
        udr_server.stop().await.expect("stop udr");

        assert_ne!(
            bare.status, 200,
            "no token: the UDR's gate refuses the GET: {:?}",
            bare.http.content
        );
        assert_eq!(
            tokened.status, 200,
            "the AV is issued past the resource-scope gate: {:?}",
            tokened.http.content
        );
        assert!(
            json_body(&tokened)["authenticationVector"]["autn"].is_string(),
            "{:?}",
            tokened.http.content
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn test_http_ueau_ausf_pinning_delete_auth_and_sqn_withholding() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_core::test_log::init();
        udm_context_init(64, 64);

        let state = Arc::new(UeauUdrState::default());
        state
            .patch_status
            .store(204, std::sync::atomic::Ordering::SeqCst);
        let (udr_listener, udr_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let udr_port = udr_addr.port();
        let udr_server =
            SbiServer::on_listener(NextgcoreSbiServerConfig::new(udr_addr), udr_listener);
        let handler_state = Arc::clone(&state);
        udr_server
            .start(move |req: SbiRequest| {
                let state = Arc::clone(&handler_state);
                async move { mock_udr_ueau(state, req).await }
            })
            .await
            .expect("mock UDR starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(udr_addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", udr_port.to_string());

        let (udm_server, client) = start_real_udm().await;
        let supi = "imsi-001010000002082";
        let gen_path = format!("/nudm-ueau/v1/{supi}/security-information/generate-auth-data");

        // --- criterion 5a: the request's ausfInstanceId is PERSISTED ---------
        // #2210: isolated, not filtered. Under CONTEXT_GUARD, with every other
        // AUSF taken out of the cache, exactly two AUSFs exist; "ausf-a" is
        // registered first, so it is what the "any cached AUSF" fallback would
        // pick. Both stand-ins count every request they get.
        remove_stub_ausfs().await;
        let (ausf_a_server, ausf_a_hits) = start_stub_ausf("ausf-a").await;
        let (ausf_b_server, ausf_b_hits) = start_stub_ausf("ausf-b").await;

        let resp = client
            .post_json(
                &gen_path,
                &serde_json::json!({
                    "servingNetworkName": TEST_SNN,
                    "ausfInstanceId": "ausf-b"
                }),
            )
            .await
            .expect("generate-auth-data");
        assert_eq!(
            resp.status, 200,
            "the AV is issued: {:?}",
            resp.http.content
        );
        {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            let ue = context.ue_find_by_supi(supi).expect("UE created");
            assert_eq!(
                ue.ausf_instance_id.as_deref(),
                Some("ausf-b"),
                "the authenticating AUSF must be recorded on the live path \
                 (TS 33.501 §6.14.2.1: it holds K_AUSF)"
            );
        }

        // --- criterion 5b: SoR and UPU select the RECORDED AUSF -------------
        let am_data_sor = serde_json::json!({
            "sorInfo": { "steeringContainer": [{ "plmnId": { "mcc": "001", "mnc": "01" } }],
                         "ackInd": false }
        })
        .to_string();
        let _ = crate::sor::maybe_inject_sor_info(supi, am_data_sor).await;
        let am_data_upu = serde_json::json!({
            "upuInfo": { "upuDataList": [{ "secPacket": "00" }], "upuAckInd": false }
        })
        .to_string();
        let _ = crate::upu::maybe_inject_upu_info(supi, am_data_upu).await;

        assert_eq!(
            ausf_b_hits.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "both SoR and UPU protection must go to the AUSF that authenticated \
             the UE, so the MAC is computed with the K_AUSF the UE holds"
        );
        assert_eq!(
            ausf_a_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the arbitrary-first-instance fallback must not fire when the \
             authenticating AUSF is known"
        );

        // --- criterion 6: DeleteAuth round-trips the ConfirmAuth id ----------
        let auth_event = serde_json::json!({
            "nfInstanceId": "ausf-b",
            "success": true,
            "timeStamp": "2026-01-01T00:00:00Z",
            "authType": "5G_AKA",
            "servingNetworkName": TEST_SNN
        });
        let resp = client
            .post_json(&format!("/nudm-ueau/v1/{supi}/auth-events"), &auth_event)
            .await
            .expect("ConfirmAuth");
        assert_eq!(resp.status, 201);
        let location = resp
            .http
            .headers
            .get("location")
            .cloned()
            .expect("ConfirmAuth Location");
        let event_id = location
            .rsplit('/')
            .next()
            .expect("authEventId segment")
            .to_string();
        assert!(!event_id.is_empty());

        // An id this UDM never issued is a 404, not a silent success.
        let resp = client
            .put_json(
                &format!("/nudm-ueau/v1/{supi}/auth-events/not-the-issued-id"),
                &auth_event,
            )
            .await
            .expect("DeleteAuth wrong id");
        assert_eq!(resp.status, 404, "an unknown authEventId must not 204");

        let before = state
            .status_deletes
            .load(std::sync::atomic::Ordering::SeqCst);
        let resp = client
            .put_json(
                &format!("/nudm-ueau/v1/{supi}/auth-events/{event_id}"),
                &auth_event,
            )
            .await
            .expect("DeleteAuth");
        assert_eq!(
            resp.status, 204,
            "DeleteAuth on the issued id must be routed and accepted"
        );
        assert_eq!(
            state
                .status_deletes
                .load(std::sync::atomic::Ordering::SeqCst),
            before + 1,
            "the revocation must reach the UDR authentication-status resource"
        );
        // Single-use: the pinned id is consumed.
        let resp = client
            .put_json(
                &format!("/nudm-ueau/v1/{supi}/auth-events/{event_id}"),
                &auth_event,
            )
            .await
            .expect("DeleteAuth replay");
        assert_eq!(resp.status, 404, "a replayed DeleteAuth finds nothing");

        // --- criterion 7: a failed SQN advance withholds the AV -------------
        state
            .patch_status
            .store(404, std::sync::atomic::Ordering::SeqCst);
        let resp = client
            .post_json(
                &gen_path,
                &serde_json::json!({
                    "servingNetworkName": TEST_SNN,
                    "ausfInstanceId": "ausf-b"
                }),
            )
            .await
            .expect("generate-auth-data with failing SQN PATCH");
        assert_eq!(
            resp.status, 500,
            "a 404 on the SQN advance must withhold the AV: the stored SQN is \
             re-read every call, so issuing would reuse it (TS 33.102 §6.3.2)"
        );
        let body = json_body(&resp);
        assert!(
            body.get("authenticationVector").is_none(),
            "no authentication vector may be returned: {body}"
        );

        udm_server.stop().await.expect("stop udm");
        udr_server.stop().await.expect("stop udr");
        ausf_a_server.stop().await.expect("stop ausf-a");
        ausf_b_server.stop().await.expect("stop ausf-b");
        remove_stub_ausfs().await;
        assert!(
            nextgcore_sbi::context::global_context()
                .find_nf_instances_by_type(nextgcore_sbi::types::NfType::Ausf)
                .await
                .is_empty(),
            "no stand-in AUSF is left for a sibling's fallback"
        );
    }

    // ========================================================================
    // #85: the Nudm service surface — error semantics, the ten services, and a
    // single NF profile.
    // ========================================================================

    /// Build a request with an arbitrary method, for the method-not-allowed
    /// assertions (the typed constructors only cover the verbs a handler uses).
    fn request_with_method(method: &str, uri: &str) -> SbiRequest {
        SbiRequest {
            header: nextgcore_sbi::message::SbiHeader::with_method_uri(method, uri),
            http: nextgcore_sbi::message::SbiHttpMessage::new(),
            ..SbiRequest::default()
        }
    }

    /// TS 29.500 §5.2.7.1: an unknown URI is `404 RESOURCE_URI_NOT_FOUND`, and a
    /// known resource addressed with the wrong method is `405` **with** `Allow`.
    /// Before #85 both were `405 METHOD_NOT_ALLOWED` with no `Allow`, so every
    /// mistyped path looked like a supported resource.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn test_http_nudm_error_semantics() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_core::test_log::init();
        udm_context_init(64, 64);
        let (udm_server, client) = start_real_udm().await;

        // --- 404 RESOURCE_URI_NOT_FOUND ------------------------------------
        for uri in [
            // Unknown resource under a known service.
            "/nudm-sdm/v2/imsi-001010000000001/not-a-resource",
            "/nudm-uecm/v1/imsi-001010000000001/registrations/not-a-resource",
            "/nudm-ueau/v1/imsi-001010000000001/not-a-resource",
            "/nudm-ee/v1/imsi-001010000000001/not-a-resource",
            // Entirely unknown service.
            "/nudm-nonsense/v1/imsi-001010000000001/am-data",
            // Too short to name anything.
            "/nudm-sdm/v2",
        ] {
            let resp = client.get(uri).await.expect("GET");
            assert_eq!(resp.status, 404, "{uri} must be 404, not 405");
            assert_eq!(
                json_body(&resp)["cause"],
                "RESOURCE_URI_NOT_FOUND",
                "{uri} cause"
            );
            assert!(
                !resp.http.headers.contains_key("allow"),
                "{uri}: a 404 must not advertise a method set"
            );
        }

        // --- 405 + Allow ---------------------------------------------------
        // Each of these resources exists; only the method is wrong.
        for (method, uri, expect_allow) in [
            (
                "DELETE",
                "/nudm-uecm/v1/imsi-001010000000001/registrations/amf-3gpp-access",
                "PUT, PATCH, GET",
            ),
            ("POST", "/nudm-sdm/v2/imsi-001010000000001/am-data", "GET"),
            (
                "GET",
                "/nudm-sdm/v2/imsi-001010000000001/sdm-subscriptions",
                "POST",
            ),
            (
                "DELETE",
                "/nudm-ueau/v1/imsi-001010000000001/auth-events",
                "POST",
            ),
            (
                "GET",
                "/nudm-ee/v1/imsi-001010000000001/ee-subscriptions/sub-1",
                "DELETE, PATCH",
            ),
            (
                "DELETE",
                "/nudm-pp/v1/imsi-001010000000001/pp-data",
                "GET, PATCH",
            ),
            ("POST", "/nudm-mt/v1/imsi-001010000000001", "GET"),
            ("GET", "/nudm-ueid/v1/deconceal", "POST"),
        ] {
            let req = request_with_method(method, uri);
            let resp = client.send_request(req).await.expect("send");
            assert_eq!(resp.status, 405, "{method} {uri} must be 405");
            assert_eq!(
                json_body(&resp)["cause"],
                "METHOD_NOT_ALLOWED",
                "{method} {uri} cause"
            );
            assert_eq!(
                resp.http.headers.get("allow").map(String::as_str),
                Some(expect_allow),
                "{method} {uri}: Allow header is mandatory on a 405"
            );
        }

        // --- 501 for the four defined-but-unimplemented services -----------
        for (method, uri) in [
            ("POST", "/nudm-niddau/v1/imsi-001010000000001/authorize"),
            (
                "POST",
                "/nudm-rsds/v1/imsi-001010000000001/sm-delivery-status",
            ),
            ("POST", "/nudm-ssau/v1/imsi-001010000000001/PROSE/authorize"),
            ("POST", "/nudm-ueid/v1/deconceal"),
        ] {
            let req = request_with_method(method, uri)
                .with_json_body(&serde_json::json!({}))
                .expect("json");
            let resp = client.send_request(req).await.expect("send");
            assert_eq!(
                resp.status, 501,
                "{uri} is a defined Nudm operation, so 501 not 405/404"
            );
            assert_eq!(json_body(&resp)["cause"], "NOT_IMPLEMENTED", "{uri} cause");
        }
        // ...but an undefined path under those services is still a 404.
        let resp = client
            .get("/nudm-ueid/v1/not-deconceal")
            .await
            .expect("GET");
        assert_eq!(resp.status, 404);
        assert_eq!(json_body(&resp)["cause"], "RESOURCE_URI_NOT_FOUND");

        udm_server.stop().await.expect("stop udm");
    }

    /// One profile builder, one advertised surface: `nudm-ee` is present (it was
    /// routed but undiscoverable), `nudm-sdm` is at v2, and the operator knobs
    /// come from configuration.
    #[test]
    fn test_nrf_profile_is_single_sourced_and_configurable() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            context.set_nf_profile_config(crate::context::NfProfileConfig::default());
        }

        let profile = build_udm_nf_profile(
            "udm-1",
            "10.45.0.10",
            7777,
            nextgcore_sbi::types::UriScheme::Http,
        );
        let names: Vec<String> = profile["nfServices"]
            .as_array()
            .expect("nfServices")
            .iter()
            .map(|s| s["serviceName"].as_str().unwrap_or_default().to_string())
            .collect();
        for expected in [
            "nudm-sdm",
            "nudm-uecm",
            "nudm-ueau",
            "nudm-ee",
            "nudm-pp",
            "nudm-mt",
        ] {
            assert!(
                names.contains(&expected.to_string()),
                "{expected} must be advertised or no consumer can discover it: {names:?}"
            );
        }
        assert_eq!(advertised_version(&profile, "nudm-sdm"), "v2");
        assert_eq!(advertised_version(&profile, "nudm-ee"), "v1");
        let ueau = profile["nfServices"]
            .as_array()
            .and_then(|s| s.iter().find(|s| s["serviceName"] == "nudm-ueau"));
        assert_eq!(
            ueau.map(|s| &s["allowedNfTypes"]),
            Some(&serde_json::json!(["AUSF"])),
            "the default narrows nothing (#2570)"
        );
        // Defaults reproduce the pre-#85 literals, plus (#2123, R41 M2) the UDR:
        // nrfd hides a profile from a requester its allowedNfTypes leaves out,
        // and the UDR types a UDM caller by discovering it
        // (`owner_binding::verified_nf_type`), so without UDR here every
        // UDM-only write the UDR gates through the NRF is refused.
        assert_eq!(profile["heartBeatTimer"], 10);
        assert_eq!(
            profile["allowedNfTypes"],
            serde_json::json!(crate::consumer_gate::profile_consumers()),
            "with the NWDAF, which gets the UDM's status (#2699)"
        );

        // Configured knobs reach the wire.
        {
            let ctx = udm_self();
            let context = ctx.read().expect("context");
            context.set_nf_profile_config(crate::context::NfProfileConfig {
                heart_beat_timer: 42,
                allowed_nf_types: vec!["NEF".to_string()],
                udm_info: None,
            });
        }
        let profile = build_udm_nf_profile(
            "udm-1",
            "10.45.0.10",
            7777,
            nextgcore_sbi::types::UriScheme::Http,
        );
        assert_eq!(profile["heartBeatTimer"], 42);
        assert_eq!(profile["allowedNfTypes"], serde_json::json!(["NEF"]));
        // #2570: no AUSF at the NF level, so nudm-ueau (AUSF only) is withheld;
        // left in, the NRF would grant it to the AUSF (NOTE 5). Nor is nudm-mt, which
        // only the HSS uses.
        let narrowed: Vec<&str> = profile["nfServices"]
            .as_array()
            .expect("nfServices")
            .iter()
            .map(|s| s["serviceName"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(narrowed, ["nudm-sdm", "nudm-uecm", "nudm-ee", "nudm-pp"]);

        // The service table is the ONE source: the typed self-instance built by
        // sbi_path and this JSON profile enumerate the same services in the same
        // order, so the two registration paths cannot advertise different
        // surfaces (the #85 v1-vs-v2 divergence).
        let table: Vec<String> = crate::sbi_path::UDM_ADVERTISED_SERVICES
            .iter()
            .map(|(name, _, _)| name.to_string())
            .collect();
        assert_eq!(names, table);

        // Restore the default so later tests see an unconfigured profile.
        let ctx = udm_self();
        if let Ok(context) = ctx.read() {
            context.set_nf_profile_config(crate::context::NfProfileConfig::default());
        };
    }

    /// `IdTranslationResult` assembly: `supi` is the only required member, the
    /// first identity of each list is primary, and `requested-gpsi-type` filters.
    #[test]
    fn test_build_id_translation_result_shapes() {
        // No SUPI -> no result at all (the caller must 404).
        assert!(build_id_translation_result(vec![], vec!["msisdn-1".into()], None).is_none());

        let r = build_id_translation_result(
            vec!["imsi-1".into(), "imsi-2".into()],
            vec!["msisdn-1".into(), "extid-a@example.org".into()],
            None,
        )
        .expect("result");
        assert_eq!(r["supi"], "imsi-1");
        assert_eq!(r["gpsi"], "msisdn-1");
        assert_eq!(r["additionalSupis"], serde_json::json!(["imsi-2"]));
        assert_eq!(
            r["additionalGpsis"],
            serde_json::json!(["extid-a@example.org"])
        );

        // requested-gpsi-type=EXT_ID must not hand back an MSISDN.
        let r = build_id_translation_result(
            vec!["imsi-1".into()],
            vec!["msisdn-1".into(), "extid-a@example.org".into()],
            Some("EXT_ID"),
        )
        .expect("result");
        assert_eq!(r["gpsi"], "extid-a@example.org");
        assert!(r.get("additionalGpsis").is_none());
    }

    /// #85 + the id-translation backlog item: `id-translation-result` is a
    /// **Nudm_SDM** operation (it was routed under nudm-uecm, where a conformant
    /// consumer would never look), and both directions are served from the UDR.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn test_http_id_translation_result_both_directions() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_core::test_log::init();
        udm_context_init(64, 64);
        let (udr_server, store) = start_mock_udr_context_data().await;
        let (udm_server, client) = start_real_udm().await;

        let supi = "imsi-001010000000850";
        let gpsi = "msisdn-491721075423";
        store.lock().expect("store").insert(
            format!("/nudr-dr/v2/subscription-data/{gpsi}/identity-data"),
            serde_json::json!({ "supiList": [supi], "gpsiList": [gpsi] }),
        );

        // GPSI -> SUPI: the direction a NEF needs to target a UE by msisdn.
        let resp = client
            .get(&format!("/nudm-sdm/v2/{gpsi}/id-translation-result"))
            .await
            .expect("GET");
        assert_eq!(
            resp.status, 200,
            "GPSI->SUPI translation must be routed under nudm-sdm: {:?}",
            resp.http.content
        );
        let body = json_body(&resp);
        assert_eq!(body["supi"], supi);
        assert_eq!(body["gpsi"], gpsi);

        // The old (wrong) location must NOT answer it.
        let resp = client
            .get(&format!("/nudm-uecm/v1/{gpsi}/id-translation-result"))
            .await
            .expect("GET");
        assert_eq!(
            resp.status, 404,
            "id-translation-result is not a UECM resource"
        );
        assert_eq!(json_body(&resp)["cause"], "RESOURCE_URI_NOT_FOUND");

        // SUPI -> GPSI without identity-data: the am-data `gpsis` fallback.
        store.lock().expect("store").insert(
            format!("/nudr-dr/v2/subscription-data/{supi}/provisioned-data/am-data"),
            serde_json::json!({ "gpsis": [gpsi] }),
        );
        let resp = client
            .get(&format!("/nudm-sdm/v2/{supi}/id-translation-result"))
            .await
            .expect("GET");
        assert_eq!(resp.status, 200, "SUPI->GPSI falls back to am-data");
        let body = json_body(&resp);
        assert_eq!(body["supi"], supi);
        assert_eq!(body["gpsi"], gpsi);

        // An unknown GPSI has no identity-data and cannot fall back, so 404 —
        // never a fabricated SUPI.
        let resp = client
            .get("/nudm-sdm/v2/msisdn-000000000000/id-translation-result")
            .await
            .expect("GET");
        assert_eq!(resp.status, 404);
        assert_eq!(json_body(&resp)["cause"], "USER_NOT_FOUND");

        udm_server.stop().await.expect("stop udm");
        udr_server.stop().await.expect("stop udr");
    }

    /// A ueId the UDR refuses as malformed is the consumer's error: 400, not 5xx.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn id_translation_unsupported_ue_id_is_bad_request() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_core::test_log::init();
        udm_context_init(64, 64);

        // A UDR that answers identity-data as the real one does for an
        // identifier whose type it cannot look up.
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let udr_server = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), port_listener);
        udr_server
            .start(|_req: SbiRequest| async move {
                nextgcore_sbi::server::send_bad_request(
                    "Unsupported ueId type",
                    Some("MANDATORY_IE_INCORRECT"),
                )
            })
            .await
            .expect("mock UDR starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        std::env::set_var("UDR_SBI_ADDR", "127.0.0.1");
        std::env::set_var("UDR_SBI_PORT", port.to_string());
        let (udm_server, client) = start_real_udm().await;

        let resp = client
            .get("/nudm-sdm/v2/foo-491721075423/id-translation-result")
            .await
            .expect("GET");
        assert_eq!(resp.status, 400, "{:?}", resp.http.content);
        assert_eq!(json_body(&resp)["cause"], "MANDATORY_IE_INCORRECT");

        udm_server.stop().await.expect("stop udm");
        udr_server.stop().await.expect("stop udr");
    }

    /// Nudm_PP round-trips through the UDR, and Nudm_MT QueryUeInfo is proved
    /// against amfd's **real** Namf_MT producer rather than a mock: the
    /// information the operation returns is the AMF's, so a mock would only pin
    /// this UDM's idea of the AMF's response shape.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn test_http_nudm_pp_and_mt_are_served() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        use nextgcore_sbi::context::{NfInstance, NfService};
        use nextgcore_sbi::types::{NfType, SbiServiceType};

        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // #1822 item 6: removes the AMF this test caches when it ends (dropped
        // before `_guard`, so under it).
        let _cached = crate::test_support::CachedNfCleanup;
        nextgcore_core::test_log::init();
        udm_context_init(64, 64);
        let (udr_server, store) = start_mock_udr_context_data().await;
        let (udm_server, client) = start_real_udm().await;

        let supi = "imsi-001010000000851";
        let af = "af-1";

        // --- Nudm_PP ------------------------------------------------------
        // Provision an AF entry, read it back, then delete it.
        let entry = serde_json::json!({
            "communicationCharacteristics": { "ppSubsRegTimer": { "subsRegTimer": 3600 } }
        });
        let resp = client
            .put_json(&format!("/nudm-pp/v1/{supi}/pp-data-store/{af}"), &entry)
            .await
            .expect("PP entry PUT");
        assert_eq!(resp.status, 201, "PP data entry created");
        let resp = client
            .get(&format!("/nudm-pp/v1/{supi}/pp-data-store/{af}"))
            .await
            .expect("PP entry GET");
        assert_eq!(resp.status, 200);
        assert_eq!(json_body(&resp), entry);

        // PATCH pp-data provisions the UE-level parameters.
        store.lock().expect("store").insert(
            format!("/nudr-dr/v2/subscription-data/{supi}/pp-data"),
            serde_json::json!({}),
        );
        let resp = client
            .patch_json(
                &format!("/nudm-pp/v1/{supi}/pp-data"),
                &serde_json::json!({ "expectedUeBehaviourParameters": { "stationaryIndication": "STATIONARY" } }),
            )
            .await
            .expect("pp-data PATCH");
        assert_eq!(resp.status, 204, "Nudm_PP Update must be routed");
        let resp = client
            .get(&format!("/nudm-pp/v1/{supi}/pp-data"))
            .await
            .expect("pp-data GET");
        assert_eq!(resp.status, 200);
        assert_eq!(
            json_body(&resp)["expectedUeBehaviourParameters"]["stationaryIndication"],
            "STATIONARY",
            "the provisioned parameters must be readable back from the UDR"
        );

        let resp = client
            .delete(&format!("/nudm-pp/v1/{supi}/pp-data-store/{af}"))
            .await
            .expect("PP entry DELETE");
        assert_eq!(resp.status, 204);
        let resp = client
            .get(&format!("/nudm-pp/v1/{supi}/pp-data-store/{af}"))
            .await
            .expect("PP entry GET after delete");
        assert_eq!(resp.status, 404);

        // 5G VN group management is recognised and refused as unimplemented.
        let resp = client
            .get("/nudm-pp/v1/5g-vn-groups/extgroupid-1")
            .await
            .expect("VN group GET");
        assert_eq!(resp.status, 501);

        // --- Nudm_MT (strict peer: udmd -> amfd's REAL Namf_MT) ------------
        // `fields` is mandatory.
        let resp = client
            .get(&format!("/nudm-mt/v1/{supi}"))
            .await
            .expect("QueryUeInfo without fields");
        assert_eq!(resp.status, 400, "QueryUeInfo requires 'fields'");
        assert_eq!(json_body(&resp)["cause"], "MANDATORY_IE_MISSING");

        // A field this UDM cannot retrieve is named, not silently omitted.
        let resp = client
            .get(&format!("/nudm-mt/v1/{supi}?fields=userState"))
            .await
            .expect("QueryUeInfo unsupported field");
        assert_eq!(resp.status, 501);
        assert!(
            json_body(&resp)["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("userState"),
            "the 501 must name the field so the consumer can retry"
        );

        // An unregistered UE has no AMF to ask.
        let resp = client
            .get(&format!("/nudm-mt/v1/{supi}?fields=tadsInfo"))
            .await
            .expect("QueryUeInfo unregistered");
        assert_eq!(resp.status, 404);
        assert_eq!(json_body(&resp)["cause"], "CONTEXT_NOT_FOUND");

        // Stand up amfd's REAL Namf handler and register it as the serving AMF.
        let amf_instance_id = "amf-for-mt-test";
        let (amf_listener, amf_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let amf_port = amf_addr.port();
        let amf_server =
            SbiServer::on_listener(NextgcoreSbiServerConfig::new(amf_addr), amf_listener);
        amf_server
            .start(nextgcore_amfd::namf_request_handler)
            .await
            .expect("amfd Namf server starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(amf_addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut instance = NfInstance::new(amf_instance_id, NfType::Amf);
        instance.ipv4_addresses.push("127.0.0.1".to_string());
        let mut svc = NfService::new("namf-mt", SbiServiceType::NamfMt);
        svc.versions = vec!["v1".to_string()];
        svc.port = amf_port;
        instance.add_service(svc);
        crate::test_support::cache_nf_instance_for_test(instance).await;

        // Seed amfd's UE context so its real handler resolves the SUPI.
        nextgcore_amfd::test_support::init_context();
        {
            let ctx = nextgcore_amfd::context::amf_self();
            let guard = ctx.read().expect("amf ctx");
            let ran = guard.ran_ue_add(900_500, 60_200).expect("ran_ue_add");
            let ue = guard.amf_ue_add(ran.id).expect("amf_ue_add");
            let mut ue = ue;
            ue.supi = Some(supi.to_string());
            // #341: publish into amfd's LIVE UE store (see uecm.rs).
            guard.amf_ue_publish(&ue, 60_200, 900_500);
            guard.amf_ue_update(&ue);
        }
        // Register the UE in the UDM's UECM store so the serving AMF is known.
        store.lock().expect("store").insert(
            format!("/nudr-dr/v2/subscription-data/{supi}/context-data/amf-3gpp-access"),
            serde_json::json!({
                "amfInstanceId": amf_instance_id,
                "deregCallbackUri": "http://amf.example.org:7777/namf-callback/v1/x/dereg-notify",
                "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
                "ratType": "NR"
            }),
        );

        let resp = client
            .get(&format!("/nudm-mt/v1/{supi}?fields=tadsInfo"))
            .await
            .expect("QueryUeInfo");
        assert_eq!(
            resp.status, 200,
            "QueryUeInfo must proxy to the serving AMF: {:?}",
            resp.http.content
        );
        let body = json_body(&resp);
        assert_eq!(
            body["tadsInfo"]["accessType"], "3GPP_ACCESS",
            "the UeContextInfo amfd's REAL Namf_MT producer returned must be \
             carried through verbatim: {body}"
        );

        // provide-loc-info is recognised and refused: no AMF here serves
        // Namf_Location ProvideLocationInfo.
        let resp = client
            .post_json(
                &format!("/nudm-mt/v1/{supi}/loc-info/provide-loc-info"),
                &serde_json::json!({ "req5gsLoc": true }),
            )
            .await
            .expect("provide-loc-info");
        assert_eq!(resp.status, 501);

        udm_server.stop().await.expect("stop udm");
        udr_server.stop().await.expect("stop udr");
        amf_server.stop().await.expect("stop amf");
    }
}

#[cfg(test)]
mod oauth2_h8_tests {
    //! Wave-6 H8 (Phase B) strict-peer OAuth2 enforcement triplet: the real
    //! `udm_sbi_request_handler` is mounted behind nextgcore-sbi's server-side
    //! OAuth2 verification (TS 33.501 §13.4.1). A missing or wrong-audience
    //! Bearer is rejected (401) before the handler runs; a valid NRF-audience
    //! token (aud=UDM, ES256-signed against the served JWKS) passes through.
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
            "iss": "NRF", "sub": "udm-1", "aud": aud,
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
        super::udm_context_init(64, 64);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let mut cfg = SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], port)));
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(jwks);
        cfg = cfg.with_expected_audience_nf_type(NfType::Udm);
        let server = SbiServer::on_listener(cfg, port_listener);
        server
            .start(super::udm_sbi_request_handler)
            .await
            .expect("server start");
        (server, port)
    }

    #[test]
    fn test_oauth2_require_knob_parses_and_defaults_off() {
        let dir = std::env::temp_dir();
        let off = dir.join(format!("udm-h8-off-{}.yaml", std::process::id()));
        std::fs::write(
            &off,
            "udm:\n  sbi:\n    server:\n      - address: 127.0.0.1\n",
        )
        .unwrap();
        assert!(!super::oauth2_required(off.to_str().unwrap()));
        let on = dir.join(format!("udm-h8-on-{}.yaml", std::process::id()));
        std::fs::write(&on, "udm:\n  sbi:\n    oauth2:\n      require: true\n").unwrap();
        assert!(super::oauth2_required(on.to_str().unwrap()));
        let _ = std::fs::remove_file(off);
        let _ = std::fs::remove_file(on);
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn test_oauth2_missing_token_rejected_401() {
        // Serialize on the shared context guard: this test mutates the
        // process-global UDM context (udm_context_init/udm_self) and must
        // not interleave with other guarded tests (CI flake root cause).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let (server, port) = start_server(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            client.get("/nudm-sdm/v2/imsi-001/am-data"),
        )
        .await
        .expect("bounded")
        .expect("response");
        assert_eq!(resp.status, 401, "unauthenticated request must be 401");
        server.stop().await.expect("stop");
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn test_oauth2_wrong_audience_rejected_403() {
        // Serialize on the shared context guard: this test mutates the
        // process-global UDM context (udm_context_init/udm_self) and must
        // not interleave with other guarded tests (CI flake root cause).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let (server, port) = start_server(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let token = build_es256_token(&sk, "nrf-es256", "AMF", "nudm-sdm");
        let req = SbiRequest::get("/nudm-sdm/v2/imsi-001/am-data")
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

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn test_oauth2_valid_token_reaches_handler() {
        // Serialize on the shared context guard: this test mutates the
        // process-global UDM context (udm_context_init/udm_self) and must
        // not interleave with other guarded tests (CI flake root cause).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let (server, port) = start_server(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let token = build_es256_token(&sk, "nrf-es256", "UDM", "nudm-sdm");
        let req = SbiRequest::get("/nudm-sdm/v2/imsi-001/am-data")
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

/// #1313 review: a config that does not parse now fails startup, so every
/// shipped config of this daemon must parse with its typed structs.
#[cfg(test)]
mod shipped_config_tests {
    #[test]
    fn the_shipped_configs_parse() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        {
            let rel = "docker/rust/configs/5gc/udm.yaml";
            let text = std::fs::read_to_string(root.join(rel)).unwrap();
            serde_yaml::from_str::<super::UdmYaml>(&text).unwrap_or_else(|e| panic!("{rel}: {e}"));
        }
        let cm: serde_yaml::Value = serde_yaml::from_str(
            &std::fs::read_to_string(root.join("k8s/manifests/configmap.yaml")).unwrap(),
        )
        .unwrap();
        let text = cm["data"]["udm.yaml"]
            .as_str()
            .expect("the ConfigMap's udm.yaml");
        serde_yaml::from_str::<super::UdmYaml>(text).expect("k8s udm.yaml");
        // #1312 (#1317 review): and as the Helm chart renders it (CI installs helm
        // and sets NEXTGCORE_HELM_REQUIRED, so this is never skipped there).
        if let Some(text) = nextgcore_core::helm_render::helm_rendered_config(&root, "udm.yaml") {
            serde_yaml::from_str::<super::UdmYaml>(&text).expect("Helm udm.yaml");
        }
    }
}

#[cfg(test)]
#[path = "callback_uri_tests.rs"]
mod callback_uri_tests;

/// #1865: an SDM or EE subscription is managed only by the consumer that
/// created it, and only under the SUPI / ueIdentity it was created for. Every
/// request goes through the real router.
#[cfg(test)]
mod subscription_owner_tests_1865 {
    use super::*;
    use crate::context::udm_context_init;

    const OWNER: &str = "aaaaaaaa-1865-4000-8000-0000000000a1";
    const OTHER: &str = "bbbbbbbb-1865-4000-8000-0000000000b2";

    fn with(mut r: SbiRequest, cert: Option<&str>, token: Option<&str>) -> SbiRequest {
        r.peer_cert_nf_instance_id = cert.map(str::to_string);
        if cert.is_some() {
            // #2065: a consumer's certificate names its NF type (RFC 9310); an
            // untyped one is no identity under the production profile.
            r.peer_cert_nf_types = vec!["NEF".into()];
        }
        r.oauth2_subject = token.map(str::to_string);
        r
    }
    /// A foreign certificate, a foreign token, the owner's certificate with a
    /// foreign token, and nobody.
    fn intruders(r: impl Fn() -> SbiRequest) -> Vec<(&'static str, SbiRequest)> {
        vec![
            ("foreign certificate", with(r(), Some(OTHER), None)),
            ("foreign token", with(r(), None, Some(OTHER))),
            ("mismatched pair", with(r(), Some(OWNER), Some(OTHER))),
            ("anonymous", r()),
        ]
    }
    fn body(resp: &SbiResponse) -> serde_json::Value {
        serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap_or_default()
    }

    /// REVERT-VERIFIED: with the EE Modify check removed an intruder's PATCH
    /// rewrites callbackReference; with the ueIdentity filter removed the PATCH
    /// under another UE's path does; with the EE Unsubscribe check removed the
    /// intruder's DELETE answers 204.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_ee_subscription_is_managed_by_its_creator_under_its_own_ue_only_1865() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let ue = "imsi-001010000001865";
        let mut create = SbiRequest::post(format!("/nudm-ee/v1/{ue}/ee-subscriptions"));
        create.http.content = Some(
            serde_json::json!({
                "callbackReference": "http://nef.example.org/ee-1865",
                "monitoringConfigurations": {"1": {"eventType": "LOSS_OF_CONNECTIVITY"}}
            })
            .to_string(),
        );
        let resp = udm_sbi_request_handler(with(create, Some(OWNER), None)).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let id = body(&resp)["eeSubscription"]["subscriptionId"]
            .as_str()
            .unwrap()
            .to_string();
        let callback = || {
            udm_self()
                .read()
                .unwrap()
                .ee_subscription_find_by_id(&id)
                .map(|s| (s.owner.clone(), s.callback_reference.clone()))
        };
        let original = Some((
            Some(OWNER.to_string()),
            "http://nef.example.org/ee-1865".to_string(),
        ));
        assert_eq!(callback(), original);
        let uri = format!("/nudm-ee/v1/{ue}/ee-subscriptions/{id}");
        let patch = |uri: &str| {
            let mut r = SbiRequest::patch(uri.to_string());
            r.http.content = Some(
                r#"[{"op":"replace","path":"/callbackReference","value":"http://evil/cb"}]"#
                    .to_string(),
            );
            r
        };
        for (who, req) in intruders(|| patch(&uri)) {
            assert_eq!(
                udm_sbi_request_handler(req).await.status,
                403,
                "PATCH by {who}"
            );
        }
        // The owner itself, under another UE's path: not this resource.
        let elsewhere = format!("/nudm-ee/v1/imsi-001010000009999/ee-subscriptions/{id}");
        let resp = udm_sbi_request_handler(with(patch(&elsewhere), Some(OWNER), None)).await;
        assert_eq!(resp.status, 404, "the ueIdentity path segment is honoured");
        let resp = udm_sbi_request_handler(with(
            SbiRequest::delete(elsewhere.clone()),
            Some(OWNER),
            None,
        ))
        .await;
        assert_eq!(resp.status, 404);
        for (who, req) in intruders(|| SbiRequest::delete(uri.clone())) {
            assert_eq!(
                udm_sbi_request_handler(req).await.status,
                403,
                "DELETE by {who}"
            );
        }
        assert_eq!(callback(), original, "nothing an intruder sent was applied");
        let resp = udm_sbi_request_handler(with(patch(&uri), None, Some(OWNER))).await;
        assert_eq!(resp.status, 204, "{:?}", resp.http.content);
        assert_eq!(
            callback().unwrap().1,
            "http://evil/cb",
            "the owner's PATCH applies"
        );
        let resp =
            udm_sbi_request_handler(with(SbiRequest::delete(uri.clone()), Some(OWNER), None)).await;
        assert_eq!(resp.status, 204);
        assert_eq!(callback(), None);
    }

    /// REVERT-VERIFIED: with the SDM Unsubscribe check removed the intruder's
    /// DELETE answers 204; with the SUPI filter removed the owner's DELETE under
    /// another SUPI's path removes it.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn an_sdm_subscription_is_cancelled_by_its_creator_under_its_own_supi_only_1865() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let supi = "imsi-001010000011865";
        let mut create = SbiRequest::post(format!("/nudm-sdm/v2/{supi}/sdm-subscriptions"));
        create.http.content = Some(
            serde_json::json!({
                "nfInstanceId": OTHER, // self-declared; never the owner
                "callbackReference": "http://amf.example.org/sdm-1865",
                "monitoredResourceUris": [format!("/nudm-sdm/v2/{supi}/sm-data")],
            })
            .to_string(),
        );
        let resp = udm_sbi_request_handler(with(create, None, Some(OWNER))).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        crate::sdm_udr::wait_idle().await;
        let id = body(&resp)["subscriptionId"].as_str().unwrap().to_string();
        let held = || {
            udm_self()
                .read()
                .unwrap()
                .sdm_subscription_find_by_id(&id)
                .map(|s| s.owner)
        };
        assert_eq!(held(), Some(Some(OWNER.to_string())));
        let uri = format!("/nudm-sdm/v2/{supi}/sdm-subscriptions/{id}");
        for (who, req) in intruders(|| SbiRequest::delete(uri.clone())) {
            assert_eq!(
                udm_sbi_request_handler(req).await.status,
                403,
                "DELETE by {who}"
            );
        }
        let elsewhere = format!("/nudm-sdm/v2/imsi-001010000009999/sdm-subscriptions/{id}");
        let resp =
            udm_sbi_request_handler(with(SbiRequest::delete(elsewhere), None, Some(OWNER))).await;
        assert_eq!(resp.status, 404, "the SUPI path segment is honoured");
        assert!(held().is_some(), "still subscribed");
        let resp =
            udm_sbi_request_handler(with(SbiRequest::delete(uri.clone()), None, Some(OWNER))).await;
        assert_eq!(resp.status, 204);
        crate::sdm_udr::wait_idle().await;
        assert!(held().is_none());
    }

    /// REVERT-VERIFIED: with the create binding removed (`owner_for_new_resource`
    /// skipped) the mismatched create answers 201.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
    async fn a_certificate_and_token_that_disagree_create_nothing_1865() {
        let _udr_env = crate::sbi_path::UDR_ENV_TEST_LOCK.lock().await;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        udm_context_init(64, 64);
        let ue = "imsi-001010000021865";
        let mut create = SbiRequest::post(format!("/nudm-ee/v1/{ue}/ee-subscriptions"));
        create.http.content = Some(
            serde_json::json!({
                "callbackReference": "http://nef.example.org/ee-x-1865",
                "monitoringConfigurations": {"1": {"eventType": "LOSS_OF_CONNECTIVITY"}}
            })
            .to_string(),
        );
        let resp = udm_sbi_request_handler(with(create, Some(OWNER), Some(OTHER))).await;
        assert_eq!(resp.status, 403);
        let mut create = SbiRequest::post(format!("/nudm-sdm/v2/{ue}/sdm-subscriptions"));
        create.http.content = Some(
            serde_json::json!({
                "nfInstanceId": OWNER,
                "callbackReference": "http://amf.example.org/sdm-x-1865",
                "monitoredResourceUris": [format!("/nudm-sdm/v2/{ue}/sm-data")],
            })
            .to_string(),
        );
        let resp = udm_sbi_request_handler(with(create, Some(OWNER), Some(OTHER))).await;
        assert_eq!(resp.status, 403);
        let ctx = udm_self();
        let ctx = ctx.read().unwrap();
        assert!(
            ctx.sdm_subscriptions_for_supi(ue).is_empty(),
            "nothing stored"
        );
    }
}
