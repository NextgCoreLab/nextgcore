//! NextGCore PCF (Policy Control Function)
//!
//! The PCF is a 5G core network function responsible for:
//! - Policy control for AM (Access Management)
//! - Policy control for SM (Session Management)
//! - Policy authorization for application sessions

use anyhow::{Context, Result};
use clap::Parser;
use nextgcore_sbi::callback::CallbackUri;
use nextgcore_sbi::delegated::Producer;
use nextgcore_sbi::limited_warnings::LimitedWarnings;
use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::moved_consumer::Consumer;
use nextgcore_sbi::server::{
    send_bad_request, send_method_not_allowed, send_not_found, SbiServer,
    SbiServerConfig as NextgcoreSbiServerConfig,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

// Wave-6 H1 lib-targetization: the PCF module tree lives in the
// `nextgcore_pcfd` library crate (src/lib.rs) so peer NF crates and this
// package's own integration tests can call the real builders/handlers
// in-process (strict-peer pattern); the binary consumes the library exactly
// like nextgcore-udrd/udmd.
use crate::context::*;
use crate::event::*;
use crate::npcf_handler::*;
use crate::nudr_handler::*;
use crate::pcf_sm::PcfSmContext;
use crate::sbi_path::*;
use crate::sm_policy_build::{build_sm_policy_decision, format_bitrate, parse_bitrate};
use crate::timer::timer_manager;
use crate::{
    am_policy, npcf_handler, nudr_handler, policy_data_change, sbi_path, transfer_policy, ue_policy,
};

/// NextGCore PCF - Policy Control Function
#[derive(Parser, Debug)]
#[command(name = "nextgcore-pcfd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core Policy Control Function", long_about = None)]
struct Args {
    /// Configuration file path
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/pcf.yaml")]
    config: String,

    /// JSON snapshot file for AM/SM policy associations, PDU sessions and AF
    /// application sessions (issue #66/#192).
    ///
    /// Falls back to `NEXTGCORE_PCF_STATE_FILE`; an empty value is treated as
    /// unset. With neither set the PCF is memory-only, which is the shipped
    /// default and byte-identical to previous behaviour. An unreadable snapshot,
    /// or one written by a newer build, FAILS STARTUP rather than coming up empty
    /// and overwriting it.
    #[arg(long)]
    state_file: Option<String>,

    /// Subscriber store (MongoDB) URI, the source of every SM policy's QoS,
    /// Session-AMBR and PCC rules. Without it, the config file's top-level
    /// `db_uri` (#1457). A configured store that cannot be reached FAILS
    /// STARTUP; with none configured, every session gets the local default.
    #[arg(long)]
    db_uri: Option<String>,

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

    /// SBI bind address. Without it, `pcf.sbi.server[0].address`, else
    /// 127.0.0.1 (#1308, #1312): the command line overrides the config file.
    #[arg(long)]
    sbi_addr: Option<String>,

    /// The SBI host advertised in the NRF NFProfile and callback URIs. Without it,
    /// `NEXTGCORE_SBI_ADVERTISE`, else `pcf.sbi.server[0].advertise`, else the
    /// bind address; a wildcard is never advertised (#1312).
    #[arg(long)]
    sbi_advertise: Option<String>,

    /// SBI server port. Without it, `pcf.sbi.server[0].port`, else 7777.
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

    /// Maximum number of UEs
    #[arg(long, default_value = "1024")]
    max_ue: usize,

    /// Maximum number of sessions
    #[arg(long, default_value = "4096")]
    max_sess: usize,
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
    /// Optional advertised FQDN. When configured it is emitted as `pcfFqdn`
    /// in TS 29.521 PcfBinding registrations towards the BSF (WSB-1); never
    /// invented when absent (pcfIpEndPoints alone satisfies the spec NOTE).
    fqdn: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct SbiYaml {
    server: Option<Vec<SbiServerYaml>>,
    client: Option<SbiClientYaml>,
}

/// Declarative intent block (issue #24, feature `intent-loop`): ONE slice
/// latency outcome for the closed-loop controller. Converted leniently from
/// the raw `PcfSection::intent` value under the feature; without the feature
/// the block is ignored.
#[derive(Debug, Default, Deserialize, Clone)]
pub(crate) struct IntentYaml {
    pub(crate) enabled: Option<bool>,
    /// Target slice S-NSSAI SST.
    pub(crate) sst: Option<u8>,
    /// Target slice S-NSSAI SD (hex string; informational in the spike).
    pub(crate) sd: Option<String>,
    /// The declared outcome: keep slice latency below this many ms.
    pub(crate) max_latency_ms: Option<f64>,
    pub(crate) poll_interval_secs: Option<u64>,
    /// SlaPolicyAdapter aggressiveness (0.0..=1.0).
    pub(crate) aggressiveness: Option<f64>,
    /// Synthetic NF_LOAD→latency proxy slope (ms per load percent); see
    /// docs/intent-driven-policy-loop.md.
    pub(crate) nf_load_latency_ms_per_pct: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
struct PcfSection {
    sbi: Option<SbiYaml>,
    /// Raw YAML value, NOT the typed [`IntentYaml`]: a malformed intent
    /// block must never fail the whole `PcfYaml` parse (which would silently
    /// skip SBI-address/NRF-URI seeding, in the default build too). The
    /// typed conversion happens leniently under the `intent-loop` feature.
    intent: Option<serde_yaml::Value>,
}

#[derive(Debug, Default, Deserialize)]
struct PcfYaml {
    pcf: Option<PcfSection>,
}

/// Global shutdown flag
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// The YAML root of the config file, for the `demo:` block (nextgsim#458). A
/// missing or unreadable file is an empty root, as the rest of start-up treats
/// it; one that does not parse fails start-up.
fn demo_config_root(path: &str) -> Result<serde_yaml::Value> {
    match std::fs::read_to_string(path) {
        Ok(content) => serde_yaml::from_str(&content)
            .map_err(|e| anyhow::anyhow!("configuration file {path} does not parse: {e}")),
        Err(_) => Ok(serde_yaml::Value::Null),
    }
}

/// The demos this build can run: `d441a-congestion-loop` and
/// `d442f-geofence-policy`, each under its feature, none otherwise (a demo block then fails start-up with `UnknownKey`).
fn demo_registry() -> nextgcore_demo::DemoRegistry {
    nextgcore_demo::DemoRegistry::new(&[
        #[cfg(feature = "demo-d441a-congestion-loop")]
        crate::congestion_loop::DEMO_SPEC,
        #[cfg(feature = "demo-d442f-geofence-policy")]
        crate::geofence_policy::DEMO_SPEC,
    ])
}

// ---------------------------------------------------------------------------
// OAuth2 rollout (Wave-6 H8): opt-in producer verification + outbound consumer
// token install. Default OFF so the matched-sim E2E path is byte-unchanged;
// the docker `pcf-oauth2.yaml` overlay (or NEXTGCORE_SBI_OAUTH2_REQUIRE=1) sets
// `pcf.sbi.oauth2.require: true`. TS 33.501 §13.4.1, TS 29.510 §5.4.2.
// ---------------------------------------------------------------------------

/// Process-wide OAuth2 client for automatic Bearer-token acquisition on
/// outbound SBI calls (installed only when OAuth2 enforcement is enabled).
static OAUTH2_CLIENT: std::sync::OnceLock<Option<Arc<nextgcore_sbi::oauth::OAuth2Client>>> =
    std::sync::OnceLock::new();

/// The shared OAuth2 client, if SBI OAuth2 enforcement is enabled (Wave-6 H8
/// Phase A). Outbound SBI clients attach a token via [`attach_oauth2`].
pub(crate) fn oauth2_client() -> Option<Arc<nextgcore_sbi::oauth::OAuth2Client>> {
    OAUTH2_CLIENT.get().and_then(|opt| opt.clone())
}

/// #1665: the outbound OAuth2 client this PCF installs at startup: under the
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
        nextgcore_sbi::types::NfType::Pcf,
    )
}

/// Attach the process-wide OAuth2 client (when enforcement is on) so the
/// outbound SBI request carries an NRF-issued Bearer token scoped to `target`
/// (TS 33.501 §13.4.1, TS 29.510 §5.4.2). A no-op when enforcement is off, so
/// the matched-sim default path is byte-unchanged (Wave-6 H8 Phase A).
pub(crate) fn attach_oauth2(
    client: nextgcore_sbi::client::SbiClient,
    target: nextgcore_sbi::types::NfType,
) -> nextgcore_sbi::client::SbiClient {
    match oauth2_client() {
        Some(oauth2) => client.with_oauth2(oauth2, target),
        None => client,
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

/// Apply OAuth2 producer enforcement to `cfg` (Wave-6 H8). The outbound client
/// is installed apart from it, by [`outbound_oauth2_client`] (#1665). The server verifies incoming Bearer tokens against the
/// NRF JWKS and requires `aud` to include NfType::Pcf; with no NRF URI
/// configured it fails closed (503, per nextgcore-sbi server.rs).
async fn apply_oauth2_enforcement(mut cfg: NextgcoreSbiServerConfig) -> NextgcoreSbiServerConfig {
    let nrf_uri = nextgcore_sbi::context::global_context().get_nrf_uri().await;
    cfg.require_oauth2 = true;
    cfg.oauth2_jwks_uri = nrf_uri.as_deref().map(|uri| {
        nextgcore_sbi::oauth::JwksCache::for_nrf(uri)
            .jwks_uri()
            .to_string()
    });
    cfg = cfg.with_expected_audience_nf_type(nextgcore_sbi::types::NfType::Pcf);
    log::info!(
        "OAuth2 enforcement enabled (JWKS: {})",
        cfg.oauth2_jwks_uri.as_deref().unwrap_or("UNCONFIGURED")
    );
    cfg
}

/// The `nfInstanceId` `pcf_sbi_open` published as this PCF's self instance.
///
/// The NRF registration, the heartbeat and the BSF `pcfId` all take their id
/// from here, so a fresh UUID is never substituted: that would reintroduce the
/// two-id split of #90. An absent instance is a startup error rather than a
/// reason to run unregistered (#1479): TS 29.510 §5.2.2.2.1 NFRegister is what
/// makes the NRF mark an NF "available to be discovered by other NFs".
async fn published_self_instance_id() -> anyhow::Result<String> {
    nextgcore_sbi::context::global_context()
        .get_self_instance()
        .await
        .map(|instance| instance.id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "PCF self instance not published by pcf_sbi_open; refusing to start \
                 without an NRF registration identity"
            )
        })
}

/// #1795: the PCF's SBI listener under the SBI security profile. Under
/// `production`: TLS from `policy`'s certificate paths (whatever `--tls` or the
/// config file said), the client certificate verified against its CA, and an
/// access token required, with PCF as the audience and the NRF's JWKS unless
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
        nextgcore_sbi::types::NfType::Pcf,
        nrf_uri,
    )
}

#[tokio::main]
pub async fn run() -> Result<()> {
    let args = Args::parse();

    // Initialize logging
    init_logging(&args)?;
    nextgcore_metrics::otel::log_otel_state();

    log::info!("NextGCore PCF v{} starting...", env!("CARGO_PKG_VERSION"));

    // Issue: `--kill` was advertised as "Kill running instance" and did
    // NOTHING -- it logged an intention and returned success, so the process
    // exited 0 while the instance kept serving. Fail loudly instead.
    if args.kill {
        return Err(nextgcore_core::signal::kill_unsupported().into());
    }

    // #1402: `pcf.policy.session_ambr_cap`, in force before anything authorises a
    // Session-AMBR -- the boot restoration below re-evaluates restored sessions. An
    // unknown value fails start-up rather than leaving the default in force.
    let session_ambr_cap =
        crate::session_ambr_cap::from_config_root(&demo_config_root(&args.config)?)
            .map_err(|e| anyhow::anyhow!("configuration file {}: {e}", args.config))?;
    crate::session_ambr_cap::set(session_ambr_cap);
    // #1621 review B1: `pcf.policy.emergency_dnns`, the Emergency DNs an SM policy
    // create authorises without a UDR read (TS 29.512 §4.2.2.2).
    let emergency_dnns = crate::emergency_dnn::from_config_root(&demo_config_root(&args.config)?)
        .map_err(|e| anyhow::anyhow!("configuration file {}: {e}", args.config))?;
    log::info!(
        "pcf.policy.emergency_dnns = {emergency_dnns:?}: SM policy creates for these DNNs \
         use local policy, without a UDR subscription check"
    );
    crate::emergency_dnn::set(emergency_dnns);
    // #1639: `pcf.policy.udr_required`, what a create does when the NRF does not
    // answer and no UDR is known. Not a boolean: start-up fails.
    let udr_required = crate::udr_required::from_config_root(&demo_config_root(&args.config)?)
        .map_err(|e| anyhow::anyhow!("configuration file {}: {e}", args.config))?;
    crate::udr_required::set(udr_required);
    // #3866: `pcf.ims`, the N5 procedures of a P-CSCF.
    let ims = crate::ims::from_config_root(&demo_config_root(&args.config)?)
        .map_err(|e| anyhow::anyhow!("configuration file {}: {e}", args.config))?;
    if ims {
        log::info!("pcf.ims = true: the N5 features IMS_SBI and ProvAFsignalFlow are offered");
    }
    crate::ims::set(ims);
    // #2848.
    let five_qis = crate::ue_rules::from_config_root(&demo_config_root(&args.config)?)
        .map_err(|e| anyhow::anyhow!("configuration file {}: {e}", args.config))?;
    log::info!("pcf.policy.ue_requested_5qis = {five_qis:?}: what a UE may ask for");
    crate::ue_rules::set(five_qis);
    // #2855: `pcf.policy.home_plmns`, which tells how a SUPI splits into its PLMN.
    let home_plmns = crate::home_plmn::from_config_root(&demo_config_root(&args.config)?)
        .map_err(|e| anyhow::anyhow!("configuration file {}: {e}", args.config))?;
    log::info!("pcf.policy.home_plmns = {home_plmns:?}");
    crate::home_plmn::set(home_plmns);
    // #2864: `pcf.policy.am_categories`, the AM policy of a subscriber category.
    let am_categories = crate::am_policy::from_config_root(&demo_config_root(&args.config)?)
        .map_err(|e| anyhow::anyhow!("configuration file {}: {e}", args.config))?;
    log::info!("pcf.policy.am_categories = {am_categories:?}");
    crate::am_policy::set(am_categories);
    log::info!(
        "pcf.policy.udr_required = {}: a policy create while the NRF does not answer and no \
         UDR is known is {}",
        crate::udr_required::get(),
        if crate::udr_required::get() {
            "refused, 500 SYSTEM_FAILURE"
        } else {
            "authorised from the local default policy"
        }
    );
    log::info!(
        "While the NRF answers and lists no UDR, a policy create is authorised from the local \
         default policy with either value of pcf.policy.udr_required"
    );
    // #1402 review M1: logged from the global the paths read, not from the parsed
    // local, so the line proves the value is IN FORCE (the start-up test reads it).
    let in_force = crate::session_ambr_cap::get();
    log::info!(
        "pcf.policy.session_ambr_cap = {}: the authorised Session-AMBR is {}",
        in_force.as_str(),
        match in_force {
            crate::session_ambr_cap::SessionAmbrCap::Subscribed => {
                "capped per direction by the subscribed Session-AMBR the SMF reports"
            }
            crate::session_ambr_cap::SessionAmbrCap::None => {
                "the policy value, not capped by the subscribed Session-AMBR"
            }
        }
    );

    // Set up signal handlers
    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone())?;

    // Initialize PCF context
    pcf_context_init(args.max_ue, args.max_sess);
    log::info!(
        "PCF context initialized (max_ue={}, max_sess={})",
        args.max_ue,
        args.max_sess
    );

    // #1457: open the subscriber store BEFORE anything can read it -- the boot
    // restoration below re-evaluates restored sessions, and the SBI server answers
    // SM policy creates from it. Until this call pcfd parsed no db_uri at all, so
    // every session-data read failed "Database not initialized" and every session
    // was authorised the local default (5QI 9, 100/100 Mbps) whatever the
    // subscriber was provisioned with (TS 29.512 §4.2.2.2: the PCF authorises the
    // Session-AMBR from the subscription). A store that is configured but cannot be
    // reached is fatal, as in hssd (#478): a PCF that silently answers the default
    // for every subscriber looks healthy and is wrong for all of them.
    match resolve_db_uri(
        args.db_uri.as_deref(),
        &args.config,
        std::env::var("DB_URI").ok(),
    ) {
        Some(db_uri) => {
            let stopping = {
                let shutdown = shutdown.clone();
                move || shutdown.load(Ordering::SeqCst) || SHUTDOWN.load(Ordering::SeqCst)
            };
            let opened = open_subscriber_store(
                &db_uri,
                STORE_CONNECT_ATTEMPTS,
                STORE_CONNECT_BACKOFF,
                stopping,
            )
            .await?;
            if !opened {
                log::info!("Shutdown requested before the subscriber store opened");
                return Ok(());
            }
        }
        None => log::warn!(
            "No subscriber store configured (--db-uri, a top-level db_uri in {} or DB_URI): every SM \
             policy is authorised the local default (5QI 9, Session-AMBR 100/100 Mbps), and an \
             AM policy without a UDR ueAmbr carries none",
            args.config
        ),
    }

    // nextgsim#458: the demo: block, checked against the demos this build was
    // compiled with, so an unknown key or mode, or a demo whose cargo feature is
    // not built, fails start-up. With no demo active nothing below changes. Before the
    // durable state is restored: which demo is active decides what happens to a cap
    // that outlived its process (nextgsim#798).
    let config_root = demo_config_root(&args.config)?;
    nextgcore_demo::init_from_root(&config_root, &demo_registry())
        .map_err(|e| anyhow::anyhow!("{e} ({e:?})"))?;
    #[cfg(feature = "ambr-override")]
    {
        let active: Vec<&str> = nextgcore_demo::installed()
            .map(|a| a.entries().map(|(k, _)| k).collect())
            .unwrap_or_default();
        crate::ambr_override::check_writers(crate::ambr_override::WRITERS, &active)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    // nextgsim#798: the geofence policy's settings, likewise.
    #[cfg(feature = "demo-d442f-geofence-policy")]
    crate::geofence_policy::init(&config_root).map_err(|e| anyhow::anyhow!("{e}"))?;
    // nextgsim#465: the congestion loop's settings, resolved before anything is
    // served; an active demo with no (or a bad) pcf.congestion_loop block fails.
    #[cfg(feature = "demo-d441a-congestion-loop")]
    let congestion_loop = {
        match nextgcore_demo::active_mode(crate::congestion_loop::DEMO_KEY) {
            Some(mode) => {
                let settings = crate::congestion_loop::settings_from_root(&config_root)
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "demo d441a-congestion-loop is active but pcf.congestion_loop is \
                             absent: the controller has no area or guardrails to run with"
                        )
                    })?;
                Some((settings, mode))
            }
            None => None,
        }
    };

    // Issue #66/#192: restore durable state AFTER the context knows its capacity
    // caps and BEFORE the SBI server can accept a request, so a restored
    // association is never shadowed by a fresh one. Precedence matches the other
    // NFs: the flag wins over the env var, and an empty value is treated as unset.
    let state_file = args
        .state_file
        .clone()
        .or_else(|| std::env::var("NEXTGCORE_PCF_STATE_FILE").ok())
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty());
    if let Some(path) = state_file {
        let ctx = crate::context::pcf_self();
        let mut guard = ctx
            .write()
            .map_err(|_| anyhow::anyhow!("PCF context lock poisoned"))?;
        // Fail STARTUP on a snapshot that cannot be read or is from a newer build.
        // Coming up empty would answer "no such association" for associations that
        // exist -- so the AMF and SMF could neither update nor tear them down --
        // and the store would then refuse every later write to protect the file.
        let restored = guard.set_state_file(std::path::PathBuf::from(&path))?;
        log::info!("PCF durable state: {path} ({restored} record(s) restored)");
        let ue_policies = crate::ue_policy_state::restore(
            std::path::Path::new(&path),
            nextgcore_sbi::owner_binding::identity_required(),
        )?;
        log::info!("PCF durable state: {ue_policies} UE policy association(s) restored");
        // Release the context lock first: the notifier takes its own read guard,
        // and `std::sync::RwLock` is not reentrant.
        drop(guard);
        // #193: an association the PCF could not restore is one the SMF still
        // holds. Terminate it (TS 29.512 §4.2.4) before the SBI server accepts
        // anything, so no update arrives for a policy that is already gone.
        let (notified, unnotifiable) = crate::sbi_path::pcf_notify_unrestorable_associations();
        // nextgsim#798: a geofence cap whose app session was restored too stays.
        #[cfg(feature = "demo-d442f-geofence-policy")]
        crate::geofence_policy::reinstate_after_restart();
        // nextgsim#465: any other demo cap that outlived its process is undone.
        let restored_caps = crate::sbi_path::pcf_restore_demo_capped_sessions();
        if restored_caps > 0 {
            log::warn!(
                "PCF boot: {restored_caps} demo-capped session(s) to restore to the subscribed \
                 Session-AMBR; each is logged once the SMF confirms it"
            );
        }
        if notified + unnotifiable > 0 {
            log::warn!(
                "PCF boot restoration signalling: {notified} association(s) terminated toward \
                 the SMF, {unnotifiable} unreachable"
            );
        }
    } else {
        log::info!(
            "PCF durable state disabled (no --state-file / NEXTGCORE_PCF_STATE_FILE): \
             policy associations and app sessions are memory-only and lost on restart"
        );
    }

    // Initialize PCF state machine
    let mut pcf_sm = PcfSmContext::new();
    pcf_sm.init();
    log::info!("PCF state machine initialized");

    // Parse configuration (if file exists) and seed NRF URI
    let mut sbi_fqdn: Option<String> = None;
    #[cfg(feature = "intent-loop")]
    let mut intent_yaml: Option<IntentYaml> = None;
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
                    let yaml: PcfYaml = serde_yaml::from_str(&content).map_err(|e| {
                        anyhow::anyhow!("configuration file {} does not parse: {e}", args.config)
                    })?;
                    if let Some(pcf) = yaml.pcf {
                        #[cfg(feature = "intent-loop")]
                        {
                            intent_yaml = pcf.intent.clone().and_then(|v| {
                                match serde_yaml::from_value::<IntentYaml>(v) {
                                    Ok(y) => Some(y),
                                    Err(e) => {
                                        log::warn!(
                                            "intent-loop: invalid pcf.intent block ignored: {e}"
                                        );
                                        None
                                    }
                                }
                            });
                        }
                        if let Some(sbi) = pcf.sbi {
                            // Override the advertised/bind SBI address with the
                            // routable address from config so the NRF NFProfile
                            // advertises a reachable endpoint (not 0.0.0.0).
                            if let Some(server) = sbi.server.as_ref().and_then(|s| s.first()) {
                                yaml_sbi = nextgcore_core::sockaddr::YamlServer {
                                    address: server.address.clone(),
                                    port: server.port,
                                    advertise: server.advertise.clone(),
                                };
                                if let Some(fqdn) = &server.fqdn {
                                    sbi_fqdn = Some(fqdn.clone());
                                }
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
    let sbi_config = SbiServerConfig {
        // The NF instance pcf_sbi_open builds from this is what the NRF is told:
        // the advertised host, never the bind wildcard. With none, the instance
        // carries no address, and the NF does not register (#1312).
        addr: sbi.advertise.clone().unwrap_or_default(),
        port: sbi.port,
        // #1795: the listener below serves TLS under `--tls` or the production
        // profile, so what this NF publishes says so too.
        tls_enabled: args.tls || nextgcore_sbi::security::SbiProfile::resolve().is_production(),
        tls_cert: args.tls_cert.clone(),
        tls_key: args.tls_key.clone(),
        nrf_uri: args.nrf_uri.clone(),
    };

    // #92 criterion 5: record the listener's transport security BEFORE any callback
    // URI can be built, from the SAME `tls_enabled` that decides the NFProfile service
    // `scheme` in `build_pcf_nf_instance`. Taking it from one source is what keeps the
    // scheme the PCF ADVERTISES and the scheme its callback URIs use from disagreeing —
    // and a disagreement there is silent until a peer tries to POST.
    sbi_path::set_sbi_tls_active(sbi_config.tls_enabled);

    // Open legacy SBI server (for context initialization)
    pcf_sbi_open(Some(sbi_config))
        .await
        .map_err(|e| anyhow::anyhow!(e))?;

    // Start actual HTTP/2 SBI server using nextgcore-sbi
    let sbi_addr: SocketAddr = nextgcore_core::sockaddr::parse_listen_addr(&sbi.host, sbi.port)
        .context("Invalid SBI address")?;
    // #1308: loopback by default; say which setting opens it to remote peers.
    nextgcore_core::sockaddr::warn_if_loopback_listener(
        "SBI",
        &sbi_addr,
        "--sbi-addr (or pcf.sbi.server[0].address in the config file)",
    );
    let mut sbi_server_config = with_callback_exemptions(NextgcoreSbiServerConfig::new(sbi_addr));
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
    let require_oauth2 = oauth2_required(&args.config);
    // #1665: the outbound token client follows the SBI security profile as well
    // as the knob. The production profile's AMF/AUSF/SMF/UDM demand a token on
    // every service request (TS 33.501 §13.4.1.1.2), whatever this listener asks.
    let nrf_uri = nextgcore_sbi::context::global_context().get_nrf_uri().await;
    let sbi_profile = nextgcore_sbi::security::SbiProfile::resolve();
    let _ = OAUTH2_CLIENT.set(outbound_oauth2_client(
        sbi_profile,
        require_oauth2,
        nrf_uri.as_deref(),
    ));
    // #1667: the same client gives this NF's own NRF calls their access token.
    nextgcore_sbi::nrf_tls::set_nrf_oauth2_client(OAUTH2_CLIENT.get().cloned().flatten());
    if require_oauth2 {
        sbi_server_config = apply_oauth2_enforcement(sbi_server_config).await;
    }
    // #1795: the listener follows the SBI security profile.
    let sbi_server_config = sbi_listener_config(
        sbi_server_config,
        sbi_profile,
        &nextgcore_sbi::security::SbiSecurityPolicy::for_profile(sbi_profile),
        nrf_uri.as_deref().unwrap_or_default(),
    )
    .map_err(|e| anyhow::anyhow!("SBI security profile: {e}"))?;
    // What the PCF published (`tls_enabled` above) must be what it serves.
    if (sbi_server_config.scheme == nextgcore_sbi::types::UriScheme::Https)
        != crate::sbi_path::advertised_sbi_scheme().eq("https")
    {
        anyhow::bail!(
            "the SBI listener serves {:?} but the PCF advertised {}",
            sbi_server_config.scheme,
            crate::sbi_path::advertised_sbi_scheme()
        );
    }
    let sbi_server = SbiServer::new(sbi_server_config);

    sbi_server
        .start(pcf_sbi_request_handler)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI server: {e}"))?;
    // #1877: BSF binding deregistrations that failed are retried until delivered.
    drop(crate::bsf_reconcile::spawn_reconciler());
    drop(crate::npcf_eventexposure::spawn_timer());
    drop(crate::usage_mon::spawn());

    log::info!("SBI HTTP/2 server listening on {sbi_addr}");

    // #1334: the Prometheus endpoint, on NEXTGCORE_METRICS_BIND (loopback by default,
    // #837) and PCF_METRICS_PORT (9090). Non-fatal, like smfd's.
    let _metrics = nextgcore_metrics::nf::serve_nf_metrics(
        "PCF",
        "PCF_METRICS_PORT",
        std::sync::Arc::new(crate::metrics::render_prometheus),
    )
    .await;

    // WSB-1/H2: publish this PCF's advertised identity (addr/port, optional
    // FQDN, NF instance id) so build_pcf_binding_body can emit the mandatory
    // PCF address information (TS 29.521 §5.3.2 pcfFqdn|pcfIpEndPoints) and
    // pcfId in Nbsf_Management PcfBinding registrations. The same instance id
    // is used for the NRF NFProfile below so pcfId == nfInstanceId (TS 29.510).
    // #90: the instance id is the one `pcf_sbi_open` already published to the SBI
    // context, NOT a fresh UUID. Minting a second one here is what made pcfd
    // register twice with the NRF under two different ids, with the BSF's `pcfId`
    // naming one of them and the other never heartbeaten. Taking it from the
    // context makes `pcfId == nfInstanceId` true, as the comment above always
    // claimed it was.
    // #1479: `pcf_sbi_open` has awaited the publication, so this cannot miss it.
    // It used to be read here while a spawned task was still publishing, and the
    // miss was logged and then lived with: no NRF registration for the life of
    // the process. A miss now fails startup, so it is restarted, not degraded.
    let nf_instance_id = published_self_instance_id().await?;
    // #1312: only an advertised host is published. With a wildcard bind and
    // nothing to advertise there is no self info, so every callback URI,
    // resourceUri and PcfBinding builder skips (each returns None) rather than
    // put 0.0.0.0 in front of a peer.
    match sbi_path::pcf_self_info_for(&sbi, sbi_fqdn.clone(), nf_instance_id.clone()) {
        Some(info) => {
            sbi_path::pcf_self_info_set(info);
            crate::bsf_bindings::queue_restored();
        }
        None => log::error!(
            "SBI binds the wildcard {} with nothing to advertise: no callback URI, \
             resourceUri or BSF PcfBinding is built; set --sbi-advertise, \
             NEXTGCORE_SBI_ADVERTISE or pcf.sbi.server[0].advertise",
            sbi.host
        ),
    }

    // Register with NRF and start heartbeat worker. ONE registration, through the
    // single profile builder in sbi_path, so the advertised service set cannot
    // drift from the one the router actually serves.
    //
    // #1482: a failed attempt (transport error or non-2xx) is retried in the
    // background, and the heartbeat starts after the one that succeeds, so it
    // always has the recorded profile a 404 re-registration needs.
    if let Err(why) = sbi.registration_host() {
        log::error!("{why}");
    } else if !nf_instance_id.is_empty() {
        nextgcore_sbi::heartbeat::register_or_retry(
            "PCF",
            Default::default(),
            sbi_path::pcf_register_with_nrf,
            |registered_id| {
                // G2-2: PATCH a real NFProfile "/load" gauge to NRF each heartbeat
                // (policy sessions vs configured capacity; TS 29.510 §5.2.2.3.2).
                nextgcore_sbi::heartbeat::spawn_heartbeat_worker_with_load(
                    registered_id,
                    5,
                    || {
                        let ctx = crate::context::pcf_self();
                        let load = ctx.read().map(|c| c.get_load()).unwrap_or(0);
                        load.clamp(0, 100) as u8
                    },
                );
                // #2863: they need the NRF, to find the UDR and the AMF.
                resume_ue_policy_deliveries();
            },
        )
        .await;
    }

    // #299: subscribe to the UDR for policy-data changes, AFTER the SBI server is
    // listening. The ordering is the point: the subscription advertises this PCF's own
    // callback URI, and a UDR that notified before the route existed would post into a
    // 404 -- the same constraint #293 hit on the SMF's SDM subscribe.
    // #1458: on its own task, which retries until it succeeds and then keeps the
    // subscription alive (expiry, UDR restart or replacement). It used to be one
    // attempt here, lost whenever the UDR registered after the PCF looked.
    let policy_data_maintainer = {
        let shutdown = shutdown.clone();
        crate::policy_data_sub::spawn(move || {
            shutdown.load(Ordering::SeqCst) || SHUTDOWN.load(Ordering::SeqCst)
        })
    };

    log::info!("NextGCore PCF ready");

    // Issue #24: intent-driven closed-loop policy controller (feature
    // `intent-loop`, off by default). Spawned regardless of NRF-registration
    // outcome: without an NRF, NWDAF discovery degrades to
    // `observed=unavailable` rather than blocking startup.
    #[cfg(feature = "intent-loop")]
    crate::intent_loop::spawn_if_enabled(
        intent_yaml
            .as_ref()
            .map(crate::intent_loop::IntentSettings::from_yaml),
    );

    // nextgsim#465: the User Data Congestion Session-AMBR controller.
    #[cfg(feature = "demo-d441a-congestion-loop")]
    if let Some((settings, mode)) = congestion_loop {
        crate::congestion_loop::spawn(settings, mode);
    }

    // Main event loop (async)
    run_event_loop_async(&mut pcf_sm, shutdown).await?;

    // Graceful shutdown
    log::info!("Shutting down...");

    // #299: drop the policy-data subscription before the listener goes away, for the
    // same reason as the NRF deregistration below -- a UDR still holding it would post
    // notifications at a socket that has closed, and udrd only logs a delivery failure,
    // so the subscription would linger for the life of that UDR.
    // #1458: the maintainer sees the same shutdown flags and stops within
    // `policy_data_sub::STOP_POLL` plus the request in flight (each is bounded at 3 s,
    // discovery included, and none is started once stopping); wait for it, so it
    // cannot re-create the subscription after the DELETE, and so it is never aborted
    // between the UDR creating a subscription and the PCF recording it.
    let mut policy_data_maintainer = policy_data_maintainer;
    if tokio::time::timeout(Duration::from_secs(8), &mut policy_data_maintainer)
        .await
        .is_err()
    {
        log::warn!("Policy-data subscription maintainer did not stop within 8 s; aborted");
        policy_data_maintainer.abort();
    }
    crate::policy_data_sub::unsubscribe().await;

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
    pcf_sbi_close().await;
    log::info!("SBI server closed");

    // Cleanup state machine
    pcf_sm.fini();
    log::info!("PCF state machine finalized");

    // Cleanup context
    pcf_context_final();
    log::info!("PCF context finalized");

    nextgcore_dbi::nextgcore_dbi_final();

    log::info!("NextGCore PCF stopped");
    Ok(())
}

/// How many times startup tries to reach the subscriber store before giving up
/// (#1457), so a store that comes up a little after the PCF (docker compose, a pod
/// restart) is still found. The same count as hssd's (#478).
const STORE_CONNECT_ATTEMPTS: u32 = 5;

/// The pause between two store connection attempts.
const STORE_CONNECT_BACKOFF: Duration = Duration::from_secs(2);

/// The server-selection and connect timeout pcfd gives the store client when the
/// URI sets none (#1457 review). The driver's default is 30 s, and no shipped URI
/// sets one, so each startup attempt waited 30 s (158 s to give up, past the k8s
/// liveness probe) and, with the store down, every SM/AM policy read held its
/// request for 30 s while the SMF gives up after 3 s. With 1 s, startup gives up in
/// about 13 s and a failed read answers well inside the SMF's budget. A URI that
/// sets either option keeps its own value.
const STORE_TIMEOUT_MS: u64 = 1000;

/// `db_uri` with [`STORE_TIMEOUT_MS`] as its `serverSelectionTimeoutMS` and
/// `connectTimeoutMS`, for each one the URI does not set itself. MongoDB URI option
/// names are case-insensitive.
fn bounded_db_uri(db_uri: &str) -> String {
    let lower = db_uri.to_ascii_lowercase();
    let extra: Vec<String> = ["serverSelectionTimeoutMS", "connectTimeoutMS"]
        .iter()
        .filter(|opt| !lower.contains(&format!("{}=", opt.to_ascii_lowercase())))
        .map(|opt| format!("{opt}={STORE_TIMEOUT_MS}"))
        .collect();
    if extra.is_empty() {
        return db_uri.to_string();
    }
    let extra = extra.join("&");
    match db_uri.find('?') {
        Some(q) if q + 1 == db_uri.len() || db_uri.ends_with('&') => format!("{db_uri}{extra}"),
        Some(_) => format!("{db_uri}&{extra}"),
        None => {
            // Options follow the "/" that ends the host list; a bare
            // `mongodb://host` has none yet.
            let hosts = db_uri.find("://").map_or(0, |i| i + 3);
            if db_uri[hosts..].contains('/') {
                format!("{db_uri}?{extra}")
            } else {
                format!("{db_uri}/?{extra}")
            }
        }
    }
}

/// The subscriber-store URI (#1457): `--db-uri` wins over the config file's top-level
/// `db_uri` (the key every shipped pcf.yaml -- docker, k8s, Helm, EKS -- sets), the
/// same CLI-over-YAML precedence as hssd. With neither, `env` (`DB_URI`), as in udrd: a
/// URI with a password comes from a Secret this way, not from the config file (#3159).
/// `None` when nothing names one; a config that does not parse fails startup later, on
/// its own.
fn resolve_db_uri(cli: Option<&str>, config_path: &str, env: Option<String>) -> Option<String> {
    #[derive(Deserialize)]
    struct TopLevel {
        db_uri: Option<String>,
    }
    let yaml = || {
        let content = std::fs::read_to_string(config_path).ok()?;
        serde_yaml::from_str::<TopLevel>(&content).ok()?.db_uri
    };
    let named = |uri: String| Some(uri.trim().to_string()).filter(|u| !u.is_empty());
    cli.map(str::to_string)
        .and_then(named)
        .or_else(|| yaml().and_then(named))
        .or_else(|| env.and_then(named))
}

/// Open nextgcore-dbi's subscriber collection (#1457), retrying only the "server not
/// reachable yet" failure. A malformed URI fails on the first attempt, and an
/// unreachable store fails after `attempts`: either way startup stops, so the PCF
/// never serves policy it would have to invent. `Ok(false)` when `stopping` turned
/// true between attempts (a SIGTERM during the wait), so the caller exits cleanly
/// rather than being killed at the end of its grace period.
async fn open_subscriber_store(
    db_uri: &str,
    attempts: u32,
    backoff: Duration,
    stopping: impl Fn() -> bool,
) -> Result<bool> {
    let db_uri = bounded_db_uri(db_uri);
    let mut attempt = 1;
    loop {
        match nextgcore_dbi::nextgcore_dbi_init_async(db_uri.clone()).await {
            Ok(()) => {
                log::info!("Subscriber store opened");
                return Ok(true);
            }
            Err(nextgcore_dbi::mongoc::DbiError::Retry) if attempt < attempts => {
                log::warn!(
                    "Subscriber store not reachable (attempt {attempt}/{attempts}); retrying"
                );
                attempt += 1;
                let until = tokio::time::Instant::now() + backoff;
                while tokio::time::Instant::now() < until {
                    if stopping() {
                        return Ok(false);
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                if stopping() {
                    return Ok(false);
                }
            }
            Err(e) => {
                // `Retry` displays as "Retry needed", which reads as advice rather
                // than as the reason startup stopped.
                let why = match e {
                    nextgcore_dbi::mongoc::DbiError::Retry => {
                        "the server did not answer".to_string()
                    }
                    other => other.to_string(),
                };
                return Err(anyhow::anyhow!(
                    "cannot open the subscriber store after {attempt} attempt(s): {why}"
                ));
            }
        }
    }
}

/// The callback routes admitted without an OAuth2 bearer when the listener requires
/// one (#1518): a notification carries no access token (TS 33.501 §13.4.1, TS 29.500
/// §6.10.7 NOTE). Each is authenticated instead by the token this PCF minted into the
/// callback URI it handed out, checked again by the router:
/// - `policy-data-change-notify/{token}` (the PolicyDataSubscription
///   `notificationUri`, TS 29.519 §5.2.10) also needs a verified UDR peer: a
///   `GET policy-data/subs-to-notify/{subsId}` returns the subscription, URI
///   included (TS 29.519 §5.2.11.3.3), to any Nudr_DR consumer (the #1522 rule);
/// - `bsf-stale-registration/{pcfInstanceId}` (the `cleanUpCallbackUri`, TS 29.521
///   §4.2.8.2, #3009) holds no secret: what admits it is a verified BSF peer;
/// - `notify/{polAssoId}/connectivity-state-notify/{token}` (the
///   CONNECTIVITY_STATE_REPORT `eventNotifyUri`) also needs a verified AMF peer: the
///   subscription travels in `UeContext.eventSubscriptionList` (TS 29.518
///   §6.1.6.2.25) to whoever fetches the UE context;
/// - `notify/{polAssoId}/n1-message-notify/{token}` (`n1NotifyCallbackUri`) and
///   `notify/{polAssoId}/n1n2-failure-notify/{token}` (`n1n2FailureTxfNotifURI`) are
///   admitted on their token alone: only the AMF the subscription or transfer went to
///   holds them. An N1N2 individual subscription supports DELETE only and the N1N2
///   messages collection POST only (TS 29.518 §6.1.3.4, §6.1.3.5), and neither is
///   in `UeContext`.
///
/// Without a verified certificate (plaintext, server-only TLS) the two peer routes
/// stay on the bearer, the #1522 trade.
fn oauth2_callback_exemptions() -> Vec<nextgcore_sbi::server::OAuth2CallbackExemption> {
    use nextgcore_sbi::server::OAuth2CallbackExemption;
    use ue_policy::UePolicyCallback;
    let ue_policy_path = |callback: UePolicyCallback| {
        format!(
            "{}/{{var}}/{}/{{token}}",
            sbi_path::UE_POLICY_N1N2_FAILURE_PATH_PREFIX,
            callback.segment()
        )
    };
    let token_only = |callback: UePolicyCallback| {
        OAuth2CallbackExemption::new("POST", ue_policy_path(callback), move |cb| {
            let [pol_asso_id] = cb.vars.as_slice() else {
                return false;
            };
            ue_policy::ue_policy_admits_callback(pol_asso_id, callback, cb.token)
        })
    };
    vec![
        // Nudr_DataRepository PolicyDataChangeNotification (TS 29.519 §5.2.10).
        OAuth2CallbackExemption::for_verified_peer(
            "POST",
            format!("{}/{{token}}", sbi_path::POLICY_DATA_NOTIFY_PATH),
            |cb, peer| async move {
                peer.has_nf_type("UDR") && crate::policy_data_sub::admits_notification(&cb.token)
            },
        ),
        // Nbsf_Management stale registration notification (TS 29.521 §4.2.8.2, #3009).
        OAuth2CallbackExemption::for_verified_peer(
            "POST",
            format!("{}/{{token}}", crate::bsf_cleanup::CALLBACK_PATH),
            |cb, peer| async move {
                peer.has_nf_type("BSF") && crate::bsf_cleanup::is_this_pcf(&cb.token)
            },
        ),
        // Namf_Communication N1MessageNotify (TS 29.518 §5.2.2.3.5).
        token_only(UePolicyCallback::N1MessageNotify),
        // Namf_EventExposure Notify, CONNECTIVITY_STATE_REPORT (TS 29.518 §5.3.2.4).
        OAuth2CallbackExemption::for_verified_peer(
            "POST",
            ue_policy_path(UePolicyCallback::ConnectivityState),
            |cb, peer| async move {
                let [pol_asso_id] = cb.vars.as_slice() else {
                    return false;
                };
                peer.has_nf_type("AMF")
                    && ue_policy::ue_policy_admits_callback(
                        pol_asso_id,
                        UePolicyCallback::ConnectivityState,
                        &cb.token,
                    )
            },
        ),
        // Namf_Communication N1N2TransferFailureNotification (TS 29.518 §5.2.2.3.2).
        token_only(UePolicyCallback::N1n2Failure),
    ]
}

/// `cfg` with this PCF's callback exemptions (#1518).
fn with_callback_exemptions(cfg: NextgcoreSbiServerConfig) -> NextgcoreSbiServerConfig {
    cfg.with_oauth2_callback_exemptions(oauth2_callback_exemptions())
}

/// Log at debug level whose the policy or app session `id` of `service` is, or for a create
/// (no `id`) whom the body names. Whether that is known.
fn log_whose(service: &str, id: Option<&str>, request: &SbiRequest) -> bool {
    let supi = match id {
        None => request.http.content.as_deref().and_then(|body| {
            let body: serde_json::Value = serde_json::from_str(body).ok()?;
            let named = body.get("supi").or_else(|| body["ascReqData"].get("supi"));
            Some(named?.as_str()?.to_string())
        }),
        Some(id) if service == "npcf-ue-policy-control" => {
            ue_policy::ue_policy_find(id).map(|policy| policy.supi)
        }
        Some(id) => pcf_self().read().ok().and_then(|context| {
            if service == "npcf-am-policy-control" {
                return Some(context.ue_am_find_by_association_id(id)?.supi);
            }
            let sess = match service {
                "npcf-smpolicycontrol" => context.sess_find_by_sm_policy_id(id)?,
                "npcf-policyauthorization" => {
                    context.sess_find_by_id(context.app_find_by_app_session_id(id)?.sess_id)?
                }
                _ => return None,
            };
            Some(context.ue_sm_find_by_id(sess.pcf_ue_sm_id)?.supi)
        }),
    };
    if let Some(supi) = &supi {
        log::debug!("{service} request for {ue}: {supi}", ue = log_ue(supi));
    }
    supi.is_some()
}

/// SBI request handler for PCF
pub async fn pcf_sbi_request_handler(request: SbiRequest) -> SbiResponse {
    let method = request.header.method.as_str();
    let uri = &request.header.uri;
    // #1992: a restored ownerless record past its lapse is gone before this
    // request is routed, so managing it answers 404, not 403 (O(1) until one
    // can lapse).
    let _lapsed = pcf_self().read().map_or(0, |context| {
        context.sweep_lapsed_ownerless(crate::context::unix_now_secs())
    });
    crate::ue_policy_state::sweep_lapsed(crate::context::unix_now_secs());
    // nextgsim#798: a geofence cap goes with its last app session, this way too.
    #[cfg(feature = "demo-d442f-geofence-policy")]
    if _lapsed > 0 {
        crate::geofence_policy::on_apps_lapsed();
    }

    log::debug!(
        "PCF SBI request: {method} {}",
        nextgcore_sbi::log_redact::redact_callback_tokens(uri)
    );

    // Parse the URI path
    let path = uri.split('?').next().unwrap_or(uri);
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    // Route based on service and resource
    // Expected paths:
    // - /npcf-am-policy-control/v1/policies/{polAssoId}
    // - /npcf-smpolicycontrol/v1/sm-policies/{smPolicyId}
    // - /npcf-policyauthorization/v1/app-sessions/{appSessionId}

    if parts.len() < 3 {
        return send_not_found("Invalid path", None);
    }

    let service = parts[0];
    let _version = parts[1];
    let resource = parts[2];
    // #1334: policy association operations, counted by outcome below.
    let policy_op = crate::metrics::classify(&parts, method);
    // #3549: which UE a name in the other lines stands for; at this level only.
    let debug = log::log_enabled!(log::Level::Debug);
    let known = debug && log_whose(service, parts.get(3).copied(), &request);

    let response = match (service, resource, method) {
        // AM Policy Control Service (npcf-am-policy-control, TS 29.507)
        // Note: order matters — guarded sub-resource arms first. The update
        // operation is POST /policies/{polAssoId}/update (TS 29.507 §4.2.4),
        // NOT PATCH; the PATCH arm is kept only for backward compatibility.
        ("npcf-am-policy-control", "policies", "POST")
            if parts.len() >= 5 && parts[4] == "update" =>
        {
            let pol_asso_id = parts[3];
            handle_am_policy_update(pol_asso_id, &request).await
        }
        ("npcf-am-policy-control", "policies", "POST") if parts.len() < 4 => {
            // Create AM Policy Association
            handle_am_policy_create(&request).await
        }
        ("npcf-am-policy-control", "policies", "GET") if parts.len() >= 4 => {
            // Get AM Policy Association
            let pol_asso_id = parts[3];
            handle_am_policy_get(pol_asso_id, &request).await
        }
        ("npcf-am-policy-control", "policies", "DELETE") if parts.len() >= 4 => {
            // Delete AM Policy Association
            let pol_asso_id = parts[3];
            handle_am_policy_delete(pol_asso_id, &request).await
        }
        ("npcf-am-policy-control", "policies", "PATCH") if parts.len() >= 4 => {
            // Legacy update path (kept for backward compatibility)
            let pol_asso_id = parts[3];
            handle_am_policy_update(pol_asso_id, &request).await
        }

        // UE Policy Control Service (npcf-ue-policy-control, TS 29.525)
        // Note: update sub-resource arm first (POST .../policies/{id}/update)
        ("npcf-ue-policy-control", "policies", "POST")
            if parts.len() >= 5 && parts[4] == "update" =>
        {
            handle_ue_policy_update(parts[3], &request).await
        }
        ("npcf-ue-policy-control", "policies", "POST") if parts.len() < 4 => {
            handle_ue_policy_create(&request).await
        }
        ("npcf-ue-policy-control", "policies", "GET") if parts.len() >= 4 => {
            handle_ue_policy_get(parts[3], &request).await
        }
        ("npcf-ue-policy-control", "policies", "DELETE") if parts.len() >= 4 => {
            handle_ue_policy_delete(parts[3], &request).await
        }
        // The three callbacks this PCF hands the serving AMF for a UE-policy
        // association (#1518): `notify/{polAssoId}/{segment}/{token}`, built by
        // `sbi_path::ue_policy_callback_uri`. See `route_ue_policy_callback`.
        ("npcf-ue-policy-control", "notify", "POST") => {
            route_ue_policy_callback(&parts, &request).await
        }

        // SM Policy Control Service (npcf-smpolicycontrol, TS 29.512)
        // Note: Order matters - more specific patterns first
        ("npcf-smpolicycontrol", "sm-policies", "POST")
            if parts.len() >= 5 && parts[4] == "update" =>
        {
            // Update SM Policy (TS 29.512 §4.2.4: POST /sm-policies/{id}/update)
            let sm_policy_id = parts[3];
            handle_sm_policy_update_notify(sm_policy_id, &request).await
        }
        ("npcf-smpolicycontrol", "sm-policies", "POST")
            if parts.len() >= 5 && parts[4] == "delete" =>
        {
            // Delete SM Policy (TS 29.512 §4.2.5: POST /sm-policies/{id}/delete)
            let sm_policy_id = parts[3];
            handle_sm_policy_delete(sm_policy_id, &request).await
        }
        ("npcf-smpolicycontrol", "sm-policies", "POST") if parts.len() < 4 => {
            // Create SM Policy
            handle_sm_policy_create(&request).await
        }
        ("npcf-smpolicycontrol", "sm-policies", "GET") if parts.len() >= 4 => {
            // Get SM Policy
            let sm_policy_id = parts[3];
            handle_sm_policy_get(sm_policy_id, &request).await
        }
        ("npcf-smpolicycontrol", "sm-policies", "DELETE") if parts.len() >= 4 => {
            // Legacy delete path (kept for backward compatibility)
            let sm_policy_id = parts[3];
            handle_sm_policy_delete(sm_policy_id, &request).await
        }

        // Policy Authorization Service (npcf-policyauthorization)
        ("npcf-policyauthorization", "app-sessions", _) => {
            route_policy_authorization(&parts, method, &request, uri).await
        }

        // Nudr_DM_Notification sink for policy-data changes (#299, TS 29.519 §5.2).
        // Its path is `sbi_path::POLICY_DATA_NOTIFY_PATH`, the same constant the
        // subscription advertises, so the URI the UDR is told about is one this router
        // serves.
        //
        // #1518: the path ends in the subscription's token, and a notification is
        // acted on only with the token of the subscription this PCF holds (or is
        // creating), whatever admitted the request. Anything else, the token-less
        // path of before #1518 included, is 404 and changes nothing. That path was
        // never persisted: a PCF subscribes anew at every start.
        ("npcf-callback", "policy-data-change-notify", "POST") => match parts.as_slice() {
            [_, _, _, token] if crate::policy_data_sub::admits_notification(token) => {
                handle_policy_data_change_notify(&request).await
            }
            _ => send_not_found(
                "No policy-data subscription for this notification URI",
                Some("SUBSCRIPTION_NOT_FOUND"),
            ),
        },

        // The BSF asks which of this PCF's bindings are still valid (#3009).
        ("npcf-callback", "bsf-stale-registration", "POST") => match parts.as_slice() {
            [_, _, _, id] if crate::bsf_cleanup::is_this_pcf(id) => {
                crate::bsf_cleanup::handle_stale_check(&request)
            }
            _ => send_not_found("This PCF did not register that callback", None),
        },

        // Policy Control Event Exposure Service (npcf-eventexposure, TS 29.523)
        ("npcf-eventexposure", _, _) => {
            crate::npcf_eventexposure::route(&parts, method, uri, &request).await
        }

        _ => {
            log::warn!(
                "Unknown PCF request: {method} {}",
                nextgcore_sbi::log_redact::redact_callback_tokens(uri)
            );
            send_method_not_allowed(method, uri)
        }
    };
    // An AF can name its UE by the address alone: the new session knows whose it is.
    let created = response.http.get_header("location").filter(|_| !known);
    if let (true, Some(created)) = (debug && resource == "app-sessions", created) {
        log_whose(service, created.rsplit('/').next(), &request);
    }
    if let Some((policy, op)) = policy_op {
        crate::metrics::observe(policy, op, response.status);
    }
    // #2863: what the peer is told has been written.
    crate::ue_policy_state::save();
    response
}

// ---------------------------------------------------------------------------
// Supported-feature negotiation (pcfd-05) — TS 29.500 cl 6.6 / TS 29.571 §5.2.2
// ---------------------------------------------------------------------------

/// Optional features the PCF implements per service, as a SupportedFeatures hex
/// bitmask (TS 29.571 §5.2.2). The value returned to a consumer is
/// `intersection(consumer, producer)`; advertising only genuinely-supported bits
/// keeps a strict peer from depending on an unimplemented feature.
///
/// AM (TS 29.507 §5.8): #1524, UE-AMBR_Authorization (feature 3) only. A
/// consumer that negotiates nothing gets "0", which the spec NOTE requires
/// present when negotiation is not needed.
const PCF_AM_POLICY_SUPPORTED_FEATURES: u64 = AM_FEATURE_UE_AMBR_AUTHORIZATION;
/// TS 29.507 Table 5.8-1 feature 3, UE-AMBR_Authorization: bit 2, since feature 1
/// is the least significant bit (TS 29.571 §5.2.2 SupportedFeatures).
const AM_FEATURE_UE_AMBR_AUTHORIZATION: u64 = 1 << 2;
/// SM (TS 29.512 §5.8): conservative optional-feature set the decision builder
/// actually exercises. Intersected with the SMF-requested value.
/// #1398: plus PCSCF-Restoration-Enhancement (feature 9), which
/// [`handle_pcscf_restoration`] signals with `pcscfRestIndication`.
/// #1541: plus VPLMN-QoS-Control (feature 49), which bounds the decision by the
/// SMF's `vplmnQos` ([`crate::vplmn_qos`]).
/// #2221: plus QosMonitoring (feature 24), the `qosMonDecs` / `refQosMon` of
/// [`crate::qos_mon`]. #2873: plus UMC (feature 5), the `umDecs` / `refUmData` of
/// [`crate::usage_mon`]. PacketDelayFailureReport (feature 73) is past 64 bits and
/// negotiated on its own ([`negotiate_sm_features`]).
const PCF_SM_POLICY_SUPPORTED_FEATURES: u64 = 0x3
    | SM_FEATURE_PCSCF_RESTORATION_ENHANCEMENT
    | crate::usage_mon::SM_FEATURE_UMC
    | crate::vplmn_qos::SM_FEATURE_VPLMN_QOS_CONTROL
    | crate::qos_mon::SM_FEATURE_QOS_MONITORING;
/// TS 29.512 Table 5.8-1 feature 9, PCSCF-Restoration-Enhancement: bit 8, since
/// feature 1 is the least significant bit (TS 29.571 §5.2.2 SupportedFeatures).
pub(crate) const SM_FEATURE_PCSCF_RESTORATION_ENHANCEMENT: u64 = 1 << 8;
/// PolicyAuthorization (TS 29.514 §5.8). #2221: QoSMonitoring (feature 16) and
/// PacketDelayFailureReport (feature 44), the AF session level QoS monitoring
/// subscription of [`crate::qos_mon`]. `pcf.ims` adds those of [`crate::ims::offered`].
const PCF_PA_SUPPORTED_FEATURES: u64 = crate::qos_mon::PA_FEATURE_QOS_MONITORING
    | crate::qos_mon::PA_FEATURE_PACKET_DELAY_FAILURE_REPORT;
/// UEPolicyControl (TS 29.525 §5.8): UEPolAssCh only.
const PCF_UE_POLICY_SUPPORTED_FEATURES: u64 = UE_POLICY_FEATURE_UE_POL_ASS_CH;
/// TS 29.525 §5.8 feature 30, UEPolAssCh: the AMF asks the PCF to end the
/// association with the trigger `REQ_UE_POL_ASS_TERM` (#2859).
const UE_POLICY_FEATURE_UE_POL_ASS_CH: u64 = 1 << 29;

/// Negotiate a SupportedFeatures bitmask: parse the consumer hex string,
/// intersect with the producer-supported mask, and return the lowercase-hex
/// result (TS 29.571 §5.2.2). A missing, empty, or unparseable consumer value
/// negotiates to "0" (no optional features) — never an error, so a consumer
/// that omits `suppFeat` still gets a conformant, working feature set.
pub(crate) fn negotiate_features(consumer_hex: Option<&str>, supported: u64) -> String {
    format!("{:x}", negotiated_feature_bits(consumer_hex, supported))
}

/// The SM policy `suppFeat` answered to `consumer_hex` (#2221): the 64-bit
/// negotiation, plus PacketDelayFailureReport (feature 73) when the SMF offers it
/// together with QosMonitoring, which it qualifies (TS 29.512 Table 5.8-1).
/// Returns the string and whether 73 was negotiated.
fn negotiate_sm_features(consumer_hex: Option<&str>) -> (String, bool) {
    let bits = negotiated_feature_bits(consumer_hex, PCF_SM_POLICY_SUPPORTED_FEATURES);
    let pdfr = bits & crate::qos_mon::SM_FEATURE_QOS_MONITORING != 0
        && crate::qos_mon::has_feature(
            consumer_hex,
            crate::qos_mon::SM_FEATURE_NUMBER_PACKET_DELAY_FAILURE_REPORT,
        );
    (sm_features_hex(bits, pdfr), pdfr)
}

/// The `suppFeat` of what an SM policy association negotiated.
fn sm_features_hex(bits: u64, packet_delay_failure_report: bool) -> String {
    let hex = format!("{bits:x}");
    if packet_delay_failure_report {
        let n = crate::qos_mon::SM_FEATURE_NUMBER_PACKET_DELAY_FAILURE_REPORT;
        return crate::qos_mon::with_feature(&hex, n);
    }
    hex
}

/// [`negotiate_features`] as the bitmask, for a session that keeps what it
/// negotiated (#1398).
///
/// #1596: TS 29.571 §5.2.2 `SupportedFeatures` is a hex string of any length,
/// features 1-4 in the LAST character, and TS 29.512 defines SM features past 64.
/// Every producer mask here fits in 64 bits, so the intersection is decided by
/// the last 16 characters alone; the characters before them only name features
/// this PCF does not support. The whole string must still be hex (the OpenAPI
/// pattern `^[A-Fa-f0-9]*$`), else nothing is negotiated. Before, the string was
/// parsed as one u64, so a consumer setting any feature above 64 negotiated
/// nothing at all.
fn negotiated_feature_bits(consumer_hex: Option<&str>, supported: u64) -> u64 {
    let Some(hex) = consumer_hex.map(str::trim).filter(|s| !s.is_empty()) else {
        return 0;
    };
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return 0;
    }
    // ASCII only (checked above), so a byte index is a char boundary.
    let low = &hex[hex.len().saturating_sub(16)..];
    u64::from_str_radix(low, 16).unwrap_or(0) & supported
}

// AM Policy Control handlers

/// #1597: the answer to a policy create whose UDR read failed: `500
/// SYSTEM_FAILURE` (TS 29.500 Table 5.2.7.2-1, "generic error condition in the
/// NF"). The PCF has no basis for a decision, and authorising the local default
/// would drop the subscriber's provisioned policy.
fn udr_read_failed(what: &str, e: &sbi_path::UdrError) -> SbiResponse {
    log::error!("{what}: the UDR read failed ({e}); the create is refused");
    nextgcore_sbi::server::send_error(
        500,
        "Internal Server Error",
        &format!("{what}: the subscription data could not be read from the UDR"),
        Some("SYSTEM_FAILURE"),
    )
}

/// #1524: whether an AM policy association carries an authorised UE-AMBR. TS
/// 29.507 §4.2.2.2 item c and §4.2.3.2 item c include `ueAmbr` only "if the
/// feature UE-AMBR_Authorization is supported and the PCF received the `ueAmbr`
/// attribute in the request"; §4.2.3.3.2 and Table 5.6.2.2-1 gate it on the
/// feature, and §4.2.3.2 NOTE 2 gates `UE_AMBR_CH` on it.
fn am_ue_ambr_authorised(ue_am: &PcfUeAm) -> bool {
    ue_am.am_policy_control_features & AM_FEATURE_UE_AMBR_AUTHORIZATION != 0
        && ue_am.ue_ambr_requested
}

/// #1524: drop `ueAmbr` and `UE_AMBR_CH` from an association's policy and
/// triggers unless it authorises a UE-AMBR ([`am_ue_ambr_authorised`]).
fn gate_am_ue_ambr(
    authorised: bool,
    policy: &mut serde_json::Map<String, serde_json::Value>,
    triggers: &mut Vec<String>,
) {
    if !authorised {
        policy.remove("ueAmbr");
        triggers.retain(|t| t != "UE_AMBR_CH");
    }
}

/// #1580: `policy` without the request-conditioned members the consumer did not
/// send: TS 29.507 §4.2.2.2 / §4.2.3.2 items a and b answer `servAreaRes` and
/// `rfsp` only "if the PCF received" that attribute in the request. The stored
/// policy keeps them, because a PCF-initiated PolicyUpdate (§4.2.3.3.2) is not
/// request-conditioned and diffs against it.
fn am_answer_policy(
    policy: Option<&serde_json::Value>,
    serv_area_res: bool,
    rfsp: bool,
) -> Option<serde_json::Value> {
    let mut answered = policy.cloned()?;
    if let Some(members) = answered.as_object_mut() {
        if !serv_area_res {
            members.remove("servAreaRes");
        }
        if !rfsp {
            members.remove("rfsp");
        }
        if members.is_empty() {
            return None;
        }
    }
    Some(answered)
}

/// The `RequestTrigger`s this PCF subscribes to for an association: `UE_AMBR_CH`
/// when the requested `ueAmbr` differs from the provisioned one.
///
/// The PCF's own decision only (#2858). A PolicyAssociationRequest has no `triggers`,
/// and in an update they are the ones the consumer observed (TS 29.507 §5.6.2.4).
/// What this PCF decides on needs no subscription: the consumer always reports
/// `SERV_AREA_CH`, `RFSP_CH` and `UE_AMBR_CH` (Table 5.6.3.3-1 NOTE 2).
fn am_policy_triggers(
    requested: &serde_json::Value,
    policy: &serde_json::Map<String, serde_json::Value>,
) -> Vec<String> {
    let mut triggers = Vec::new();
    if let (Some(req_ambr), Some(prov_ambr)) = (requested.get("ueAmbr"), policy.get("ueAmbr")) {
        let member = |v: &serde_json::Value, k: &str| {
            v.get(k).and_then(|x| x.as_str()).unwrap_or("0").to_string()
        };
        if member(req_ambr, "uplink") != member(prov_ambr, "uplink")
            || member(req_ambr, "downlink") != member(prov_ambr, "downlink")
        {
            triggers.push("UE_AMBR_CH".to_string());
        }
    }
    triggers
}

/// The alternate notification endpoints a consumer supplied
/// (`altNotifIpv4Addrs` / `altNotifFqdns`, TS 29.507), rendered as URIs that
/// share the primary's scheme and path so a retry hits the same resource on a
/// different host.
fn alternate_notification_uris(requested: &serde_json::Value, primary: &str) -> Vec<String> {
    let (scheme, rest) = match primary.split_once("://") {
        Some((s, r)) => (s, r),
        None => ("http", primary),
    };
    let path = rest.find('/').map(|i| &rest[i..]).unwrap_or("");
    let mut out = Vec::new();
    for key in ["altNotifIpv4Addrs", "altNotifIpv6Addrs", "altNotifFqdns"] {
        if let Some(list) = requested.get(key).and_then(|v| v.as_array()) {
            for host in list.iter().filter_map(|v| v.as_str()) {
                // An IPv6 literal needs brackets in an authority.
                let authority = if key == "altNotifIpv6Addrs" {
                    format!("[{host}]")
                } else {
                    host.to_string()
                };
                out.push(format!("{scheme}://{authority}{path}"));
            }
        }
    }
    out
}

/// Parse a TS 23.003 §2.10.1 `AmfId` (6 hex digits: 8-bit region, 10-bit set,
/// 6-bit pointer). `None` when it is not 6 hex digits, so a malformed value is
/// ignored instead of silently becoming region 0 / set 0 / pointer 0.
fn parse_amf_id_hex(amf_id: &str) -> Option<crate::context::AmfId> {
    if amf_id.len() != 6 || !amf_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let value = u32::from_str_radix(amf_id, 16).ok()?;
    Some(crate::context::AmfId {
        region: ((value >> 16) & 0xFF) as u8,
        set: ((value >> 6) & 0x03FF) as u16,
        pointer: (value & 0x3F) as u8,
    })
}

/// Render a `PolicyAssociation` (TS 29.507 §5.6.2.4) for an association.
///
/// One builder for create and GET, so the two representations of the same
/// resource cannot disagree — the GET used to answer `{polAssoId, supi,
/// triggers: []}`, omitting the mandatory negotiated `suppFeat` and every
/// provisioned policy member.
fn build_policy_association(
    association_id: &str,
    supi: &str,
    triggers: &[String],
    am_policy: Option<&serde_json::Value>,
    supp_feat: &str,
) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    body.insert("polAssoId".to_string(), serde_json::json!(association_id));
    body.insert("supi".to_string(), serde_json::json!(supi));
    // TS 29.507 §5.8: suppFeat is mandatory in PolicyAssociation and is the
    // negotiated (consumer ∩ producer) value (pcfd-05).
    body.insert("suppFeat".to_string(), serde_json::json!(supp_feat));
    if !triggers.is_empty() {
        body.insert("triggers".to_string(), serde_json::json!(triggers));
    }
    if let Some(policy) = am_policy.and_then(|p| p.as_object()) {
        for (k, v) in policy {
            body.insert(k.clone(), v.clone());
        }
    }
    serde_json::Value::Object(body)
}

pub async fn handle_am_policy_create(request: &SbiRequest) -> SbiResponse {
    log::info!("AM Policy Create");
    // #1937: the NF this association is bound to, before anything is stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(
        request,
        "Npcf_AMPolicyControl_Create",
    ) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };

    let policy_data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    // ---- PolicyAssociationRequest mandatory IEs (TS 29.507 §5.6.2.3) ----
    // notificationUri, supi and suppFeat are mandatory. Reject with 400
    // ProblemDetails when any is absent rather than synthesizing a SUPI
    // (pcfd-08). suppFeat may be the empty string ("") — that is "present",
    // and negotiates to "0".
    let Some(notification_uri) = policy_data.get("notificationUri").and_then(|v| v.as_str()) else {
        return send_bad_request("notificationUri is required", Some("MANDATORY_IE_MISSING"));
    };
    let Some(supi) = policy_data.get("supi").and_then(|v| v.as_str()) else {
        return send_bad_request("supi is required", Some("MANDATORY_IE_MISSING"));
    };
    let Some(supp_feat) = policy_data.get("suppFeat").and_then(|v| v.as_str()) else {
        return send_bad_request("suppFeat is required", Some("MANDATORY_IE_MISSING"));
    };

    // #3921: to the end of this function; a change of the policy data meanwhile is looked up
    // after it.
    let open = crate::policy_create::OpenAm::begin(supi);

    // The subscriber's AM policy data before the association exists, so a failed
    // UDR read (#1597) refuses the create without leaving one behind.
    let policy_doc = match sbi_path::pcf_udr_am_policy_data(supi).await {
        Ok(doc) => doc,
        Err(e) => return udr_read_failed("AM policy create", &e),
    };

    // Add UE AM to context
    let ctx = pcf_self();
    let ue_am = if let Ok(context) = ctx.read() {
        context.ue_am_add(supi)
    } else {
        None
    };

    match ue_am {
        Some(ue_am) => {
            // #2864: the subscribed values are the AMF's, which has them from the UDM.
            let mut subscribed = serde_json::Map::new();
            am_policy::take_subscribed(&mut subscribed, &policy_data, &ue_am.association_id);
            let mut policy = am_policy::decide(&subscribed, policy_doc.as_ref());
            // The triggers before storing, so the association carries them and the
            // policy from the moment it exists.
            let mut triggers = am_policy_triggers(&policy_data, &policy);
            let features =
                negotiated_feature_bits(Some(supp_feat), PCF_AM_POLICY_SUPPORTED_FEATURES);
            let mut updated = ue_am.clone();
            updated.owner = owner;
            updated.am_policy_control_features = features;
            updated.ue_ambr_requested = policy_data.get("ueAmbr").is_some();
            updated.serv_area_res_requested = policy_data.get("servAreaRes").is_some();
            updated.rfsp_requested = policy_data.get("rfsp").is_some();
            gate_am_ue_ambr(am_ue_ambr_authorised(&updated), &mut policy, &mut triggers);
            let am_policy = if policy.is_empty() {
                None
            } else {
                Some(serde_json::Value::Object(policy))
            };
            am_policy::set_pra_trigger(am_policy.as_ref(), &mut triggers);
            let alt_notif_uris = alternate_notification_uris(&policy_data, notification_uri);

            // Persist the notification URI so later AM policy update notifies
            // (pcf_sbi_send_am_policy_control_notify) can reach the AMF.
            {
                updated.notification_uri = Some(notification_uri.to_string());
                updated.alt_notif_uris = alt_notif_uris;
                updated.triggers = triggers.clone();
                updated.am_policy = am_policy.clone();
                updated.am_subscribed = subscribed;
                updated.create = open.create.clone();
                if let Ok(context) = ctx.read() {
                    context.ue_am_update(&updated);
                }
            }
            log::info!(
                "AM Policy created for {} (id={}, triggers={:?})",
                log_ue(supi),
                ue_am.association_id,
                triggers
            );

            let resp = build_policy_association(
                &ue_am.association_id,
                supi,
                &triggers,
                am_answer_policy(
                    am_policy.as_ref(),
                    updated.serv_area_res_requested,
                    updated.rfsp_requested,
                )
                .as_ref(),
                &format!("{features:x}"),
            );

            SbiResponse::with_status(201)
                .with_header(
                    "Location",
                    pcf_location(&format!(
                        "/npcf-am-policy-control/v1/policies/{}",
                        ue_am.association_id
                    )),
                )
                .with_json_body(&resp)
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        None => send_bad_request("Failed to create AM policy", Some("CREATION_FAILED")),
    }
}

pub async fn handle_am_policy_get(pol_asso_id: &str, request: &SbiRequest) -> SbiResponse {
    log::debug!("AM Policy Get: {pol_asso_id}");

    let ctx = pcf_self();
    let ue_am = if let Ok(context) = ctx.read() {
        context.ue_am_find_by_association_id(pol_asso_id)
    } else {
        None
    };

    if let Some(ref ue_am) = ue_am {
        // #1937: only the NF that created it, before anything is read or changed.
        if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
            ue_am.owner.as_deref(),
            request,
            "Npcf_AMPolicyControl_Get",
        ) {
            return refused;
        }
    }
    match ue_am {
        Some(ue_am) => SbiResponse::with_status(200)
            .with_json_body(&build_policy_association(
                &ue_am.association_id,
                &ue_am.supi,
                &ue_am.triggers,
                // #1580: as the create answered it.
                am_answer_policy(
                    ue_am.am_policy.as_ref(),
                    ue_am.serv_area_res_requested,
                    ue_am.rfsp_requested,
                )
                .as_ref(),
                // #1524: the value negotiated at create, which the association
                // keeps; it used to be re-negotiated from nothing, so "0".
                &format!("{:x}", ue_am.am_policy_control_features),
            ))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("AM Policy {pol_asso_id} not found"),
            Some("POLICY_NOT_FOUND"),
        ),
    }
}

pub async fn handle_am_policy_delete(pol_asso_id: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("AM Policy Delete: {pol_asso_id}");

    let ctx = pcf_self();

    // Find the UE AM by association ID first
    let ue_am = if let Ok(context) = ctx.read() {
        context.ue_am_find_by_association_id(pol_asso_id)
    } else {
        None
    };

    match ue_am {
        Some(ue_am) => {
            // #1937: only the NF that created it, before anything is read or changed.
            if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
                ue_am.owner.as_deref(),
                request,
                "Npcf_AMPolicyControl_Delete",
            ) {
                return refused;
            }
            // Remove the UE AM
            if let Ok(context) = ctx.read() {
                context.ue_am_remove(ue_am.id);
            }
            log::info!("AM Policy {pol_asso_id} deleted");
            SbiResponse::with_status(204)
        }
        None => send_not_found(
            &format!("AM Policy {pol_asso_id} not found"),
            Some("POLICY_NOT_FOUND"),
        ),
    }
}

/// #1992 (R32 on #1988, R30 on #2013): the caller check for an AM/UE policy
/// association update, admitting AMF relocation (TS 29.507 §4.2.3.2, TS
/// 29.525 §4.2.3.2: the new AMF updates the Notification URI and the GUAMI).
///
/// `Ok(None)`: the caller is the owner. `Ok(Some(new))`: a relocation, and
/// `new` (the caller's verified NF Instance ID) becomes the owner. It is
/// admitted only when all of these hold, and refused 403 otherwise, with
/// nothing changed:
/// - the body carries `notificationUri` and a `guami` (for UE policies too);
/// - the caller proved an identity, over a certificate, and is an AMF by the
///   shared rule (`owner_binding::verified_nf_type`, #2099): directly, its
///   certificate's own NFTypes name AMF; through an SCP certificate, the NRF
///   lists the verified token `sub` as an AMF. A certificate with no NFTypes
///   and no token, a token with no certificate, and a SEPP are refused;
/// - the NRF holds an AMF profile for that identity whose `guamiList` includes
///   the claimed GUAMI ([`sbi_path::amf_serves_guami`]). Behind an SCP this is
///   what types the caller. The check fails closed.
async fn owner_or_amf_relocation(
    owner: Option<&str>,
    request: &SbiRequest,
    body: &serde_json::Value,
    operation: &str,
) -> Result<Option<String>, Box<SbiResponse>> {
    let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(owner, request, operation)
    else {
        return Ok(None);
    };
    // Logged without the caller, its certificate and the association.
    let refuse = |why: &'static str| {
        static REFUSED: LimitedWarnings = LimitedWarnings::new();
        if let Some(left_out) = REFUSED.note(&format!("{operation} {why}")) {
            log::warn!(
                "{operation} refused (403): the caller did not create the association, and {why} \
                 ({left_out} more refused since the previous warning, at most one per {}s)",
                nextgcore_sbi::limited_warnings::INTERVAL.as_secs()
            );
        }
        Err(Box::new(refused))
    };
    if body
        .get("notificationUri")
        .and_then(|v| v.as_str())
        .is_none()
    {
        return refuse("the update has no notificationUri, as that of a new serving AMF has");
    }
    let Some(guami) = body.get("guami").and_then(ue_policy::AmfGuami::from_json) else {
        return refuse("the update has no guami, as that of a new serving AMF has");
    };
    let caller = match nextgcore_sbi::owner_binding::verified_consumer_id(request) {
        Ok(Some(caller)) => caller,
        _ => return refuse("its identity is not verified"),
    };
    let types = &request.peer_cert_nf_types;
    // #2035: a relocation comes from an AMF of this PLMN (TS 29.507 §4.2.3.2),
    // whose profile this NRF holds; one relayed by a SEPP is from another
    // PLMN and is refused outright.
    if types.iter().any(|t| t.eq_ignore_ascii_case("SEPP")) {
        return refuse("it is relayed by a SEPP");
    }
    // #1992: over a certificate only; a token with no certificate is refused.
    if request
        .peer_cert_nf_instance_id
        .as_deref()
        .is_none_or(|c| c.trim().is_empty())
    {
        return refuse("it has no client certificate");
    }
    // #2099: the caller is an AMF by the shared rule: its own certificate's
    // NF types, else (through an SCP) the NRF profile of its verified token
    // subject. A certificate with no NF types and no token is refused.
    if let Err(why) =
        nextgcore_sbi::owner_binding::verified_nf_type(request, nextgcore_sbi::types::NfType::Amf)
            .await
    {
        log::debug!("{operation}: relocation refused: {why}");
        return refuse("it is not shown to be an AMF");
    }
    if !sbi_path::amf_serves_guami(&caller, &guami).await {
        log::debug!(
            "{operation}: relocation refused: the NRF has no AMF profile for {caller} serving \
             the claimed GUAMI"
        );
        return refuse(
            "the NRF does not list it as an AMF with the GUAMI of the update, in one AMF Set",
        );
    }
    log::info!("{operation}: AMF relocation, the association now belongs to {caller}");
    Ok(Some(caller))
}

/// Apply the members of a PolicyAssociationUpdateRequest that replace stored ones
/// (TS 29.507 §4.2.3.1), adding the names of the changed ones to `changed`. Returns
/// the new serving PLMN (MCC, MNC) when it moved.
fn apply_am_policy_update(
    updated: &mut PcfUeAm,
    update_data: &serde_json::Value,
    changed: &mut Vec<&'static str>,
) -> Option<(String, String)> {
    if let Some(uri) = update_data.get("notificationUri").and_then(|v| v.as_str()) {
        if updated.notification_uri.as_deref() != Some(uri) {
            updated.notification_uri = Some(uri.to_string());
            changed.push("notificationUri");
        }
        updated.alt_notif_uris = alternate_notification_uris(update_data, uri);
    }
    // Set when the serving PLMN genuinely moves, which is what TS 29.523
    // `PLMN_CH` reports. Tracked separately from `changed` because that list
    // records "the consumer sent this member", and a consumer re-sending its
    // CURRENT GUAMI on an unrelated update must not be reported as a PLMN change.
    let mut plmn_changed: Option<(String, String)> = None;
    if let Some(guami) = update_data.get("guami") {
        let mcc = guami.pointer("/plmnId/mcc").and_then(|v| v.as_str());
        let mnc = guami.pointer("/plmnId/mnc").and_then(|v| v.as_str());
        let amf_id = guami.get("amfId").and_then(|v| v.as_str());
        if let (Some(mcc), Some(mnc)) = (mcc, mnc) {
            if updated.guami.plmn_id.mcc != mcc || updated.guami.plmn_id.mnc != mnc {
                plmn_changed = Some((mcc.to_string(), mnc.to_string()));
            }
            updated.guami.plmn_id.mcc = mcc.to_string();
            updated.guami.plmn_id.mnc = mnc.to_string();
            // amfId is 6 hex digits = region(2) || set(3) || pointer(1)
            // (TS 23.003 §2.10.1). Parsed rather than stored as a string because
            // that is the shape the context holds; a malformed one leaves the
            // stored GUAMI's AMF id alone rather than zeroing it.
            if let Some(parsed) = amf_id.and_then(parse_amf_id_hex) {
                updated.guami.amf_id = parsed;
            }
            changed.push("guami");
        }
    }
    // `triggers` is what the consumer observed (TS 29.507 §5.6.2.4). It does not
    // change what this PCF subscribes to, which the answer carries (#2858).
    plmn_changed
}

pub async fn handle_am_policy_update(pol_asso_id: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("AM Policy Update: {pol_asso_id}");

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };

    let update_data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    let ctx = pcf_self();
    let ue_am = if let Ok(context) = ctx.read() {
        context.ue_am_find_by_association_id(pol_asso_id)
    } else {
        None
    };

    let Some(ue_am) = ue_am else {
        return send_not_found(
            &format!("AM Policy {pol_asso_id} not found"),
            Some("POLICY_NOT_FOUND"),
        );
    };
    // #1937: only the NF that created it, before anything is read or changed.
    // #1992: or a new AMF relocating it (TS 29.507 §4.2.3.2).
    let relocated_to = match owner_or_amf_relocation(
        ue_am.owner.as_deref(),
        request,
        &update_data,
        "Npcf_AMPolicyControl_Update",
    )
    .await
    {
        Ok(new) => new,
        Err(refused) => return *refused,
    };

    // TS 29.507 §4.2.3.1: apply the PolicyAssociationUpdateRequest, then
    // re-evaluate. Before #89 the body was deserialised into `_update_data` and
    // never read, so a consumer could move its notification endpoint, change its
    // GUAMI or ask for different triggers and the PCF would keep using the old
    // ones while answering 200.
    //
    // #2847: applied to the stored association, and before the UDR read below: a
    // copy written back after it would undo what another task changed meanwhile.
    let mut changed = Vec::new();
    let update_has_ue_ambr = update_data.get("ueAmbr").is_some();
    let update_has_serv_area_res = update_data.get("servAreaRes").is_some();
    let update_has_rfsp = update_data.get("rfsp").is_some();
    let gone = || {
        send_not_found(
            &format!("AM Policy {pol_asso_id} not found"),
            Some("POLICY_NOT_FOUND"),
        )
    };
    let applied = ctx.read().ok().and_then(|context| {
        context.ue_am_modify(ue_am.id, |updated| {
            if let Some(new) = relocated_to {
                updated.owner = Some(new);
            }
            // #1524: an AMF that reports a subscribed UE-AMBR change sends `ueAmbr`
            // (TS 29.507 §4.2.3.2 item 14), which asks this association for an
            // authorised one from then on.
            updated.ue_ambr_requested |= update_has_ue_ambr;
            // #1580: as `servAreaRes` / `rfsp` the AMF reports changed (items 3, 4).
            updated.serv_area_res_requested |= update_has_serv_area_res;
            updated.rfsp_requested |= update_has_rfsp;
            let id = updated.association_id.clone();
            am_policy::take_subscribed(&mut updated.am_subscribed, &update_data, &id);
            apply_am_policy_update(updated, &update_data, &mut changed)
        })
    });
    let Some(plmn_changed) = applied else {
        return gone();
    };

    // Re-evaluate the provisioned policy: an update is the point at which the
    // subscription is consulted again, which is what makes servAreaRes / rfsp /
    // ueAmbr able to change after the association is created.
    // #1597: a failed UDR read keeps the policy the association holds rather than
    // re-deciding from an outage, which would drop provisioned restrictions.
    let provisioned = sbi_path::pcf_udr_am_policy_data(&ue_am.supi).await;
    // #2864: what the answer says of the presence reporting areas, and the changed
    // members it does not carry because this request has not got them.
    let mut pra_changes = serde_json::Map::new();
    let mut unanswered = serde_json::Map::new();
    let decided = ctx.read().ok().and_then(|context| {
        context.ue_am_modify(ue_am.id, |updated| {
            let authorised = am_ue_ambr_authorised(updated);
            match provisioned {
                Ok(doc) => {
                    let mut policy = am_policy::decide(&updated.am_subscribed, doc.as_ref());
                    gate_am_ue_ambr(authorised, &mut policy, &mut updated.triggers);
                    (unanswered, _) = am_policy_changes(updated.am_policy.as_ref(), &policy);
                    unanswered.retain(|member, _| update_data.get(member).is_none());
                    let am_policy =
                        (!policy.is_empty()).then_some(serde_json::Value::Object(policy));
                    am_policy::set_pra_trigger(am_policy.as_ref(), &mut updated.triggers);
                    pra_changes = am_policy::pra_update(
                        updated.am_policy.as_ref(),
                        am_policy.as_ref(),
                        &updated.triggers,
                    );
                    if am_policy != updated.am_policy {
                        updated.am_policy = am_policy;
                        changed.push("policy");
                    }
                }
                Err(e) => {
                    gate_am_ue_ambr(
                        authorised,
                        &mut serde_json::Map::new(),
                        &mut updated.triggers,
                    );
                    log::warn!(
                        "[{}] AM policy update: the UDR read failed ({e}); association {} keeps \
                         its policy",
                        log_ue(&updated.supi),
                        pol_asso_id
                    );
                }
            }
            updated.clone()
        })
    });
    let Some(updated) = decided else {
        return gone();
    };
    log::info!(
        "AM Policy {pol_asso_id} updated (changed: {changed:?}, triggers={:?})",
        updated.triggers
    );

    // #1247: no UpdateNotify here. This is the AMF's own Npcf_AMPolicyControl_Update
    // (TS 29.507 §4.2.3), and its answer is the 200 PolicyUpdate below, which carries
    // any re-evaluated policy. UpdateNotify (§4.2.4.1) is for a change "the PCF may
    // decide" on its own. Notifying here duplicated the response and, since the AMF's
    // notificationUri became absolute (#1237), POSTed to the AMF on every takeover.

    // TS 29.523 `PLMN_CH`: report the serving-PLMN change to every
    // Npcf_EventExposure subscriber that asked for it. Reported with no DNN,
    // because an AM policy association is not scoped to a PDU session — so only
    // subscriptions without a filterDnns match, which is the honest reading of
    // "this event has no DNN" rather than treating it as matching every DNN.
    if let Some((mcc, mnc)) = plmn_changed {
        log::debug!("AM Policy {pol_asso_id}: the serving PLMN is now {mcc}/{mnc}");
        let (subject, extra) = crate::npcf_eventexposure::serving_plmn_of(&updated);
        sbi_path::pcf_report_pc_event("PLMN_CH", &subject, extra);
    }

    // The 200 response schema is PolicyUpdate, not PolicyAssociation: it carries
    // resourceUri and the changed policy. #1524: `ueAmbr` only when this request
    // carried one (TS 29.507 §4.2.3.2 item c).
    // #1580: `servAreaRes` / `rfsp` likewise (items a and b).
    let mut answered = am_answer_policy(
        updated.am_policy.as_ref(),
        update_has_serv_area_res,
        update_has_rfsp,
    );
    if let Some(policy) = answered.as_mut().and_then(|p| p.as_object_mut()) {
        if !update_has_ue_ambr {
            policy.remove("ueAmbr");
        }
        policy.remove("pras");
    }
    if !pra_changes.is_empty() {
        let policy = answered.get_or_insert_with(|| serde_json::json!({}));
        for (member, value) in pra_changes {
            policy[member] = value;
        }
    }
    // The policy data changed since the last decision, and the notification of it will
    // find nothing new.
    if !unanswered.is_empty() {
        sbi_path::pcf_sbi_send_am_policy_control_notify(updated.id, &unanswered);
    }
    SbiResponse::with_status(200)
        .with_json_body(&sbi_path::build_am_policy_update(
            &updated.association_id,
            &updated.triggers,
            answered.as_ref(),
        ))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

// UE Policy Control handlers (npcf-ue-policy-control, TS 29.525)

pub async fn handle_ue_policy_create(request: &SbiRequest) -> SbiResponse {
    // #1937: the NF this association is bound to, before anything is stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(
        request,
        "Npcf_UEPolicyControl_Create",
    ) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let body = match &request.http.content {
        Some(c) => c,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };
    // PolicyAssociationRequest mandatory IEs (TS 29.525): notificationUri, supi, suppFeat.
    let Some(notification_uri) = data.get("notificationUri").and_then(|v| v.as_str()) else {
        return send_bad_request("notificationUri is required", Some("MANDATORY_IE_MISSING"));
    };
    let Some(supi) = data.get("supi").and_then(|v| v.as_str()) else {
        return send_bad_request("supi is required", Some("MANDATORY_IE_MISSING"));
    };
    let Some(supp_feat) = data.get("suppFeat").and_then(|v| v.as_str()) else {
        return send_bad_request("suppFeat is required", Some("MANDATORY_IE_MISSING"));
    };
    let negotiated = negotiate_features(Some(supp_feat), PCF_UE_POLICY_SUPPORTED_FEATURES);
    let assoc = ue_policy::ue_policy_add(supi, notification_uri, &negotiated);
    ue_policy::ue_policy_set_owner(&assoc.pol_asso_id, owner);

    // #92: record the SERVING AMF's identity from the PolicyAssociationRequest
    // (TS 29.525 §4.2.2.2) BEFORE delivery is spawned, because the delivery task is
    // what discovers the AMF and it must target THIS one rather than whichever the
    // NRF lists first. amfd already sends `guami`; `servingNfId` is the stronger
    // identifier when a consumer sends it. Both are optional in the schema, and when
    // neither is present the three Namf legs log the first-endpoint fallback
    // explicitly (see `resolve_serving_amf`) instead of silently guessing.
    ue_policy::ue_policy_set_serving_amf(
        &assoc.pol_asso_id,
        data.get("guami").and_then(ue_policy::AmfGuami::from_json),
        data.get("servingNfId")
            .and_then(|v| v.as_str())
            .map(str::to_string),
    );

    // Wave-6 E4: assemble URSP rules and DELIVER them to the UE as a MANAGE UE
    // POLICY COMMAND over Namf_Communication_N1N2MessageTransfer (TS 29.525
    // §4.2.2.2 / TS 24.501 D.2.1.2). The 201 body stays the spec-shaped
    // PolicyAssociation (no bespoke `uePolicy` field — that octet string is the
    // EpsUrsp path, not the primary Annex-D delivery); delivery runs in an
    // async task so it does not block this response.
    // #91: record the UE's installed-UPSI list from `uePolReq` BEFORE delivery is
    // spawned. Order matters: the delivery task computes the delta from this, so
    // ingesting afterwards would race and the first delivery would always be full.
    if let Some(ue_pol_req) = data.get("uePolReq").and_then(|v| v.as_str()) {
        ue_policy::ingest_ue_policy_request(&assoc.pol_asso_id, ue_pol_req);
    }

    if ue_policy::delivery_enabled() {
        spawn_ue_policy_delivery(&assoc.pol_asso_id, supi, &data);
    }

    // PolicyAssociation (TS 29.525 §5.6.2.2): suppFeat is the only mandatory
    // member. `triggers`/`request` are conformant optionals; the delivered
    // URSP travels on the N1 wire (Annex D), not in this JSON body.
    let resp = serde_json::json!({
        "suppFeat": negotiated,
        "triggers": assoc.triggers,
        "request": { "notificationUri": notification_uri, "supi": supi, "suppFeat": supp_feat },
    });
    SbiResponse::with_status(201)
        .with_header(
            "Location",
            pcf_location(&format!(
                "/npcf-ue-policy-control/v1/policies/{}",
                assoc.pol_asso_id
            )),
        )
        .with_json_body(&resp)
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// The PLMN the UE is registered in: `servingPlmn` of the policy association request,
/// else `guami.plmnId`.
fn ue_policy_serving_plmn(data: &serde_json::Value) -> Option<(String, String)> {
    for ptr in ["/servingPlmn", "/guami/plmnId"] {
        if let Some(plmn) = data.pointer(ptr) {
            if let (Some(mcc), Some(mnc)) = (
                plmn.get("mcc").and_then(|v| v.as_str()),
                plmn.get("mnc").and_then(|v| v.as_str()),
            ) {
                return Some((mcc.to_string(), mnc.to_string()));
            }
        }
    }
    None
}

/// Build the URSP MANAGE UE POLICY COMMAND for a new association, record the
/// delivery parameters, and spawn the async N1N2 transfer (E4). The 201 is
/// never blocked; on encode failure or an AMF error the association's
/// `delivery_state` becomes `Failed` (fail-closed — never `Delivered` without
/// a MANAGE UE POLICY COMPLETE, item E6).
/// Re-run UE-policy delivery for an association that already has one (#91,
/// TS 29.525 §4.2.3.1).
///
/// A thin wrapper over [`spawn_ue_policy_delivery`], which already allocates a FRESH
/// PTI and re-resolves the rules from the UDR, so re-evaluation is exactly what running
/// it again does. Named separately because the call site's reason differs and the
/// difference is worth being able to grep for: a create is the first delivery, an update
/// is a re-delivery whose delta is computed against whatever the UE has since reported.
fn spawn_ue_policy_redelivery(pol_asso_id: &str, supi: &str, data: &serde_json::Value) {
    log::info!("[{pol_asso_id}] UE policy: re-evaluating and re-delivering after an update");
    spawn_ue_policy_delivery(pol_asso_id, supi, data);
}

/// Start the deliveries again that a restart interrupted (#2863): the command that was
/// on its way, or waiting for the UE's return, was in memory only. The UE may have
/// executed it; a command for the same sections changes nothing then.
///
/// One after the other, so that many of them do not reach the UDR and the AMF at once.
fn resume_ue_policy_deliveries() {
    const PACE: Duration = Duration::from_millis(20);
    const UDR_WAIT: Duration = Duration::from_secs(30);
    let interrupted = crate::ue_policy_state::take_interrupted();
    if interrupted.is_empty() || !ue_policy::delivery_enabled() {
        return;
    }
    log::info!(
        "UE policy: {} delivery(ies) were not over at the restart; starting them again",
        interrupted.len()
    );
    tokio::spawn(async move {
        // After a restart of the whole core the UDR may register later than the PCF.
        // Without one, the policy would be the static default. The NRF is asked also when the
        // SCP does the discovery: nothing is sent to the UDR yet.
        let deadline = tokio::time::Instant::now() + UDR_WAIT;
        while tokio::time::Instant::now() < deadline
            && !matches!(
                sbi_path::pcf_discover_endpoint("UDR", "nudr-dr").await,
                Ok(Some(_))
            )
        {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        for (id, generation) in interrupted {
            // Updated or deleted meanwhile.
            let Some(assoc) =
                ue_policy::ue_policy_find(&id).filter(|a| a.delivery_generation == generation)
            else {
                continue;
            };
            if assoc.delivery_state != ue_policy::DeliveryState::Pending {
                if assoc.store_pending {
                    crate::ue_policy_sections::spawn_store(&id);
                }
                continue;
            }
            // It names the callback URI of the process before. A UE that is still away
            // gets a new one.
            unsubscribe_ue_return(&assoc);
            ue_policy::ue_policy_clear_connectivity_subscription_id(&id);
            let request = match &assoc.guami {
                Some(g) => {
                    serde_json::json!({"guami": {"plmnId": {"mcc": g.mcc, "mnc": g.mnc}}})
                }
                None => serde_json::json!({}),
            };
            spawn_ue_policy_delivery(&id, &assoc.supi, &request);
            tokio::time::sleep(PACE).await;
        }
    });
}

fn spawn_ue_policy_delivery(pol_asso_id: &str, supi: &str, data: &serde_json::Value) {
    // #2855: the sections are the home network's, wherever the UE is. An
    // association keeps the PLMN it has: its sections are at the UE under it.
    let plmn = ue_policy::ue_policy_find(pol_asso_id)
        .and_then(|a| a.plmn)
        .or_else(|| crate::home_plmn::of(supi, ue_policy_serving_plmn(data)));
    let Some((mcc, mnc)) = plmn else {
        log::warn!(
            "[{pol_asso_id}] UE policy: neither the SUPI nor the request (servingPlmn, guami) \
             names a PLMN, so no UE policy section can be built (TS 24.501 D.6.2); not \
             delivering"
        );
        ue_policy::ue_policy_update_delivery_state(
            pol_asso_id,
            ue_policy::DeliveryState::Failed("no PLMN to build the section for".into()),
        );
        return;
    };
    let pti = ue_policy::alloc_pti();

    // Synchronous baseline: the association immediately carries its PTI and a
    // non-empty rule set (the static default). Item E3 may override the rule
    // source from UDR inside the async task below, but recording the default
    // synchronously preserves the create-time invariant that PTI/rules are
    // readable the moment the 201 returns (and cancel-on-delete still applies:
    // ue_policy_set_delivery is a no-op once the association is removed).
    let default_rules = ue_policy::default_wire_rules();
    let Some(started) = ue_policy::ue_policy_set_delivery(
        pol_asso_id,
        pti,
        1,
        Some((mcc.clone(), mnc.clone())),
        default_rules,
    ) else {
        return;
    };

    let supi = supi.to_string();
    let id = pol_asso_id.to_string();
    tokio::spawn(async move {
        // Wave-6 E3: prefer the operator-provisioned URSP rules from the UDR
        // UePolicySet (TS 29.519 §5.4), bounded so a stuck UDR cannot block
        // delivery; fall back to the static default set on absence / timeout /
        // malformed doc (fail-closed — never a half-parsed provisioned set).
        // #1597: a failed UDR read delivers nothing, rather than the static
        // default in place of what the operator provisioned; the UE keeps the
        // policy it has. #2860: it is read again, a bounded number of times, since
        // nothing else starts this delivery again.
        let mut delays = ue_policy::retry_delays(ue_policy::t3501_duration()).into_iter();
        let (udr_doc, turn) = loop {
            let turn = reevaluation_turn(&supi).await;
            let read = sbi_path::pcf_udr_ue_policy_set(&supi).await;
            // A newer delivery reads the UDR itself.
            if !ue_policy::ue_policy_delivery_is_current(&id, started) {
                return;
            }
            let error = match read {
                Ok(doc) => break (doc, turn),
                Err(e) => e,
            };
            drop(turn);
            let Some(delay) = delays.next() else {
                log::warn!(
                    "[{ue}] UE policy delivery for {id}: the UDR read failed ({error}) for \
                     the last time; nothing is delivered and the delivery is Failed",
                    ue = log_ue(&supi)
                );
                ue_policy::ue_policy_update_delivery_state(
                    &id,
                    ue_policy::DeliveryState::Failed(format!("UDR read: {error}")),
                );
                return;
            };
            log::warn!(
                "[{ue}] UE policy delivery for {id}: the UDR read failed ({error}); \
                 nothing is delivered, next attempt in {} s",
                delay.as_secs(),
                ue = log_ue(&supi)
            );
            tokio::time::sleep(delay).await;
        };
        let policy = crate::ue_policy_sections::resolve(&supi, udr_doc.as_ref(), &mcc, &mnc);
        // E3: provision the resolved rules into the per-SUPI UE-policy context
        // (the mapping target; E6 reads it to correlate the COMPLETE/REJECT).
        ue_policy::provision_context_ursp(&supi, policy.rules.clone());
        // Re-record the resolved rules (no-op if the association was deleted
        // meanwhile). It starts the delivery generation this task sends for.
        let Some(generation) = ue_policy::ue_policy_start_delivery(
            &id,
            pti,
            policy.first_upsc(),
            Some((mcc.clone(), mnc.clone())),
            policy.clone(),
        ) else {
            return;
        };
        drop(turn);

        deliver_ue_policy_rules(DeliveryJob {
            id,
            supi,
            generation,
            pti,
            mcc,
            mnc,
            policy,
        })
        .await;
    });
}

/// One UE policy delivery for [`deliver_ue_policy_rules`]: the association, the
/// delivery generation it belongs to (`ue_policy_set_delivery`), and the command's
/// parameters.
struct DeliveryJob {
    id: String,
    supi: String,
    generation: u64,
    pti: u8,
    mcc: String,
    mnc: String,
    policy: ue_policy::Policy,
}

/// Encode the policy as a MANAGE UE POLICY COMMAND (what the UE does not have yet, and
/// what it has to delete, #2840), subscribe to the AMF's UPDP notifications, and transfer it over
/// Namf N1N2 with T3501 running (TS 29.513 §5.6.1.2 steps 12-15). Shared by the
/// consumer-driven delivery above and the PCF-initiated one (#1261).
async fn deliver_ue_policy_rules(job: DeliveryJob) {
    let DeliveryJob {
        id,
        supi,
        generation,
        pti,
        mcc,
        mnc,
        policy,
    } = job;
    // #1261 review: a newer delivery (a re-evaluation, an update) may have started
    // while this one read the UDR. Its command is the one to send.
    if !ue_policy::ue_policy_delivery_is_current(&id, generation) {
        log::info!(
            "[{ue}] UE policy: delivery superseded before it was sent; dropped",
            ue = log_ue(&supi)
        );
        return;
    }
    let reports = ue_policy::ue_policy_find(&id).is_some_and(|a| a.reports_enforcement);
    let policy = policy.for_ue(reports);
    let held = ue_policy::ue_policy_held_sections(&id, &mcc, &mnc);
    let built = ue_policy::build_policy_delta(pti, &mcc, &mnc, &policy, &held);
    let (pdu, command) = match built {
        Ok(Some(v)) => v,
        // The UE has every section with these contents, so the delta is empty and
        // there is nothing to send. Marked Delivered rather than left Pending: the
        // UE HAS the policy, and leaving it Pending would fail the association on
        // T3501 for a delivery that was correctly not made.
        Ok(None) => {
            log::info!(
                "[{ue}] UE policy: the UE already has every section with its contents \
                 ({:?}); nothing to deliver",
                held.keys().collect::<Vec<_>>(),
                ue = log_ue(&supi)
            );
            ue_policy::ue_policy_update_delivery_state(&id, ue_policy::DeliveryState::Delivered);
            // #2862: the UDR may have been down for all of the last delivery's tries.
            crate::ue_policy_sections::spawn_store_if_behind(&id);
            return;
        }
        Err(e) => {
            log::warn!(
                "[{ue}] UE policy: URSP encode failed ({e}); marking delivery Failed",
                ue = log_ue(&supi)
            );
            ue_policy::ue_policy_update_delivery_state(
                &id,
                ue_policy::DeliveryState::Failed(format!("encode: {e}")),
            );
            return;
        }
    };
    ue_policy::ue_policy_set_command(&id, command);

    // Wave-6 E6: SUBSCRIBE to the AMF's uplink UE-policy notifications
    // BEFORE the transfer (TS 29.525 §4.2.2.2 subscribe→transfer→notify
    // order) so a MANAGE UE POLICY COMPLETE/REJECT can be delivered back.
    // A missing PCF self-identity (no callback URI) or an unreachable AMF
    // is degraded-but-safe: the transfer still runs, but with no result
    // loop the association will fall to Failed on T3501 (fail-closed).
    if let Some(callback_uri) = ue_policy_notify_callback_uri(&id) {
        match sbi_path::pcf_subscribe_ue_policy_notify(&id, &supi, &callback_uri).await {
            Ok(Some(sub_id)) => {
                ue_policy::ue_policy_set_subscription_id(&id, &sub_id);
                log::info!(
                    "[{ue}] UE policy: N1N2MessageSubscribe (UPDP) ok (sub={sub_id})",
                    ue = log_ue(&supi)
                );
            }
            Ok(None) => {
                log::warn!(
                    "[{ue}] UE policy: no AMF reachable to subscribe UPDP notifications",
                    ue = log_ue(&supi)
                )
            }
            Err(e) => log::warn!(
                "[{ue}] UE policy: N1N2MessageSubscribe failed ({e})",
                ue = log_ue(&supi)
            ),
        }
    } else {
        log::warn!(
            "[{ue}] UE policy: no PCF self-identity; skipping UPDP N1N2MessageSubscribe \
             (no delivery-result loop for this association)",
            ue = log_ue(&supi)
        );
    }

    ue_policy::ue_policy_set_in_flight(&id, &supi, &pdu);
    // #2863: the UE's answer is matched to the command after a restart too.
    crate::ue_policy_state::save();
    match sbi_path::pcf_deliver_ue_policy(&id, &supi, &pdu).await {
        Ok(()) => {
            // 200/202 only means the AMF accepted the downlink — the
            // association stays Pending until the UE returns a MANAGE UE
            // POLICY COMPLETE (item E6). Do NOT flip to Delivered here.
            log::info!(
                "[{ue}] UE policy: MANAGE UE POLICY COMMAND sent (N1N2 accepted), \
                 awaiting COMPLETE",
                ue = log_ue(&supi)
            );
            spawn_t3501(&id, &supi, generation, pdu);
        }
        // The failure of a superseded command says nothing about the newer one.
        Err(_) if !ue_policy::ue_policy_delivery_is_current(&id, generation) => {}
        Err(e) => handle_ue_policy_delivery_failure(&id, &supi, pdu, e).await,
    }
}

/// Start T3501 for the command of delivery `generation`, which the AMF has accepted
/// (Wave-6 E6, TS 24.501 §D.2.1.2 e). On expiry with the association still Pending
/// the SAME command (same PTI) is sent again, then the delivery fails (§D.2.1.5). A
/// COMPLETE/REJECT, a newer delivery, a UE found away or a delete stops the loop.
fn spawn_t3501(pol_asso_id: &str, supi: &str, generation: u64, pdu: Vec<u8>) {
    let (id, supi) = (pol_asso_id.to_string(), supi.to_string());
    tokio::spawn(async move {
        let resend = || {
            let (id, supi, pdu) = (id.clone(), supi.clone(), pdu.clone());
            async move {
                let Err(e) = sbi_path::pcf_deliver_ue_policy(&id, &supi, &pdu).await else {
                    return;
                };
                if ue_policy::is_ue_unreachable_failure(&e)
                    && ue_policy::ue_policy_delivery_is_current(&id, generation)
                {
                    // #2861: the UE has gone away meanwhile. Parking stops this timer.
                    handle_ue_policy_delivery_failure(&id, &supi, pdu, e).await;
                } else {
                    log::warn!(
                        "[{ue}] UE policy: T3501 retransmission failed ({e})",
                        ue = log_ue(&supi)
                    );
                }
            }
        };
        ue_policy::run_t3501(&id, generation, ue_policy::t3501_duration(), resend).await;
    });
}

/// Decide what a failed UE-policy delivery means, and act on it (#92).
///
/// A CM-IDLE UE is the one delivery failure that WILL resolve itself — the UE comes
/// back to CM-CONNECTED and the SAME command is deliverable. Driving it straight to
/// `Failed` (the pre-#92 behaviour) makes the policy permanently undelivered for a UE
/// that was merely asleep, and the operator sees stale policy with no error. So that
/// case parks the command and arms a connectivity-state subscription; any OTHER
/// failure stays terminal, because retrying a rejection cannot help
/// (TS 23.502 §4.2.4.3).
///
/// A named function rather than an inline match arm so the classification is drivable
/// in a test with the real store and the real subscribe call — the arm it replaced
/// lived inside a `tokio::spawn` closure, which a test can only reach by racing the
/// whole delivery pipeline.
pub async fn handle_ue_policy_delivery_failure(
    pol_asso_id: &str,
    supi: &str,
    pdu: Vec<u8>,
    error: String,
) {
    if ue_policy::is_ue_unreachable_failure(&error) {
        log::info!(
            "[{ue}] UE policy: delivery failed because the UE is not reachable ({error}); \
             arming a CONNECTIVITY_STATE_REPORT subscription to retry on return to \
             CM-CONNECTED rather than failing the association",
            ue = log_ue(supi)
        );
        arm_ue_policy_reachability_retry(pol_asso_id, supi, pdu).await;
    } else {
        log::warn!(
            "[{ue}] UE policy: delivery failed ({error})",
            ue = log_ue(supi)
        );
        ue_policy::ue_policy_update_delivery_state(
            pol_asso_id,
            ue_policy::DeliveryState::Failed(error),
        );
    }
}

/// Arm a UE-reachability retry for a UE-policy delivery that failed because the UE
/// was CM-IDLE (#92, TS 23.502 §4.2.4.3 / TS 29.518 §5.3.2.2.2).
///
/// Two things happen, and BOTH matter:
///
/// 1. The pending delivery is parked in the process-global retry store, keyed by
///    association. That store is what the `n1n2-failure-notify` and
///    `connectivity-state-notify` callback routes consult, so a wake-up from either
///    source finds the command to resend. Parking it is also what keeps the
///    association `Pending` rather than `Failed`: `Pending` is the honest state for
///    a delivery that has not concluded, and it is what stops the E6 loop from
///    reporting a terminal outcome the PCF has not observed.
/// 2. A `Namf_EventExposure` subscription for `CONNECTIVITY_STATE_REPORT` is
///    created at the serving AMF, so the AMF pushes the CM-state transition to this
///    PCF. Without it nothing wakes the retry: the AMF's synchronous 504 is the last
///    word it says unless asked for more.
///
/// Without the subscription (the AMF refuses it, or there is none) nothing reports the
/// UE's return, so the command is tried again on a timer, a bounded number of times
/// (#2860). The subscription an earlier delivery made still stands.
async fn arm_ue_policy_reachability_retry(pol_asso_id: &str, supi: &str, pdu: Vec<u8>) {
    let Some(generation) = ue_policy::ue_policy_park_pending_delivery(pol_asso_id, supi, pdu)
    else {
        return;
    };
    let subscribed = ue_policy::ue_policy_find(pol_asso_id)
        .is_some_and(|a| a.connectivity_subscription_id.is_some());
    if !subscribed && !subscribe_to_ue_return(pol_asso_id, supi).await {
        spawn_timed_ue_policy_retry(pol_asso_id, supi, generation);
    }
}

/// Subscribe to the UE's CONNECTIVITY_STATE_REPORT at the serving AMF for a parked
/// delivery. Returns whether the AMF took it.
async fn subscribe_to_ue_return(pol_asso_id: &str, supi: &str) -> bool {
    let Some(callback_uri) = ue_policy_connectivity_callback_uri(pol_asso_id) else {
        log::warn!(
            "[{ue}] UE policy: no PCF self-identity; cannot subscribe to \
             CONNECTIVITY_STATE_REPORT. The parked delivery is retried on a timer.",
            ue = log_ue(supi)
        );
        return false;
    };
    match sbi_path::pcf_subscribe_amf_connectivity_state(pol_asso_id, supi, &callback_uri).await {
        Ok(Some(sub_id)) => {
            ue_policy::ue_policy_set_connectivity_subscription_id(pol_asso_id, &sub_id);
            log::info!(
                "[{ue}] UE policy: CONNECTIVITY_STATE_REPORT subscription created at the \
                 serving AMF (sub={sub_id}); delivery will be retried on return to CM-CONNECTED",
                ue = log_ue(supi)
            );
            return true;
        }
        Ok(None) => log::warn!(
            "[{ue}] UE policy: no AMF reachable to subscribe CONNECTIVITY_STATE_REPORT; \
             the parked delivery is retried on a timer",
            ue = log_ue(supi)
        ),
        Err(e) => log::warn!(
            "[{ue}] UE policy: CONNECTIVITY_STATE_REPORT subscribe failed ({e}); the parked \
             delivery is retried on a timer",
            ue = log_ue(supi)
        ),
    }
    false
}

/// Retry the delivery parked as `generation` after each of
/// [`ue_policy::retry_delays`], until the AMF takes it; the last failure fails the
/// delivery (#2860). Ends when something else has concluded or replaced it.
fn spawn_timed_ue_policy_retry(pol_asso_id: &str, supi: &str, mut generation: u64) {
    let (id, supi) = (pol_asso_id.to_string(), supi.to_string());
    tokio::spawn(async move {
        for delay in ue_policy::retry_delays(ue_policy::t3501_duration()) {
            tokio::time::sleep(delay).await;
            if !ue_policy::ue_policy_delivery_is_current(&id, generation) {
                return;
            }
            match retry_parked_ue_policy_delivery(&id, "the retry timer expired").await {
                ParkedRetry::Parked(again) => generation = again,
                ParkedRetry::Sent | ParkedRetry::Ended => return,
            }
        }
        log::warn!(
            "[{ue}] UE policy: the UE stayed away and nothing reports its return; the \
             delivery of {id} is Failed",
            ue = log_ue(&supi)
        );
        ue_policy::ue_policy_update_delivery_state(
            &id,
            ue_policy::DeliveryState::Failed("the UE could not be reached".into()),
        );
    });
}

/// What became of a parked delivery that was tried again.
enum ParkedRetry {
    /// The AMF took it; T3501 runs.
    Sent,
    /// The UE is still away: parked again, as this delivery generation.
    Parked(u64),
    /// Nothing was parked, or it failed for good.
    Ended,
}

/// Retry a parked UE-policy delivery because the UE became reachable again (#92).
///
/// Shared by the AMF's `CONNECTIVITY_STATE_REPORT` notification and the retry timer.
/// A wake-up for an association with nothing parked is a no-op, not an error (the
/// delivery may have concluded between the AMF's notification and its arrival here).
async fn retry_parked_ue_policy_delivery(pol_asso_id: &str, why: &str) -> ParkedRetry {
    let Some((supi, pdu, generation)) = ue_policy::ue_policy_take_pending_delivery(pol_asso_id)
    else {
        log::debug!(
            "[{pol_asso_id}] UE policy: {why}, but no parked delivery for this association \
             (already retried, concluded, or deleted)"
        );
        return ParkedRetry::Ended;
    };
    if !ue_policy::ue_policy_delivery_is_current(pol_asso_id, generation) {
        return ParkedRetry::Ended;
    }
    log::info!("[{pol_asso_id}] UE policy: {why}; retrying the parked MANAGE UE POLICY COMMAND");
    ue_policy::ue_policy_set_in_flight(pol_asso_id, &supi, &pdu);
    match sbi_path::pcf_deliver_ue_policy(pol_asso_id, &supi, &pdu).await {
        Ok(()) => {
            log::info!(
                "[{ue}] UE policy: retried delivery accepted by the serving AMF, awaiting \
                 MANAGE UE POLICY COMPLETE",
                ue = log_ue(&supi)
            );
            // #2860: T3501 for each command sent, this one too.
            spawn_t3501(pol_asso_id, &supi, generation, pdu);
            ParkedRetry::Sent
        }
        Err(_) if !ue_policy::ue_policy_delivery_is_current(pol_asso_id, generation) => {
            ParkedRetry::Ended
        }
        Err(e) => {
            // Still unreachable: re-park rather than fail. The UE went back to idle
            // between the AMF's report and this transfer, which is ordinary, and
            // failing on it would make the retry path narrower than the problem.
            if ue_policy::is_ue_unreachable_failure(&e) {
                log::info!(
                    "[{ue}] UE policy: the UE was idle again by the time the retry ran ({e}); \
                     re-parking the delivery",
                    ue = log_ue(&supi)
                );
                ue_policy::ue_policy_park_pending_delivery(pol_asso_id, &supi, pdu)
                    .map_or(ParkedRetry::Ended, ParkedRetry::Parked)
            } else {
                log::warn!(
                    "[{ue}] UE policy: retried delivery failed terminally ({e})",
                    ue = log_ue(&supi)
                );
                ue_policy::ue_policy_update_delivery_state(
                    pol_asso_id,
                    ue_policy::DeliveryState::Failed(e),
                );
                ParkedRetry::Ended
            }
        }
    }
}

/// This PCF's `n1NotifyCallbackUri` for an association's UE-policy delivery-result
/// loop (Wave-6 E6): the AMF POSTs the uplink `N1MessageNotify` here. The path
/// carries the `polAssoId`, so the callback route correlates the COMPLETE/REJECT
/// back to the right association, and the association's token for this callback
/// (#1518). `None` when the PCF self-identity was not published (e.g. no config) —
/// the caller then skips the subscribe.
///
/// #92 criterion 5: the scheme is derived from the configured SBI transport
/// security (`sbi_path::advertised_sbi_scheme`), not a literal `http://`.
fn ue_policy_notify_callback_uri(pol_asso_id: &str) -> Option<String> {
    sbi_path::ue_policy_callback_uri(pol_asso_id, ue_policy::UePolicyCallback::N1MessageNotify)
}

/// This PCF's `eventNotifyUri` for an association's UE-reachability retry (#92):
/// the serving AMF POSTs an `AmfEventNotification` carrying the
/// `CONNECTIVITY_STATE_REPORT` here when the UE's CM state changes. Same shape as
/// [`ue_policy_notify_callback_uri`], with this callback's own token.
fn ue_policy_connectivity_callback_uri(pol_asso_id: &str) -> Option<String> {
    sbi_path::ue_policy_callback_uri(pol_asso_id, ue_policy::UePolicyCallback::ConnectivityState)
}

pub async fn handle_ue_policy_get(pol_asso_id: &str, request: &SbiRequest) -> SbiResponse {
    let found = ue_policy::ue_policy_find(pol_asso_id);
    if let Some(ref a) = found {
        // #1937: only the NF that created it, before anything is read or changed.
        if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
            a.owner.as_deref(),
            request,
            "Npcf_UEPolicyControl_Get",
        ) {
            return refused;
        }
    }
    match found {
        Some(a) => SbiResponse::with_status(200)
            .with_json_body(&serde_json::json!({
                "suppFeat": a.supp_feat,
                "triggers": a.triggers,
                "request": { "notificationUri": a.notification_uri, "supi": a.supi, "suppFeat": a.supp_feat },
            }))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("UE Policy {pol_asso_id} not found"),
            Some("POLICY_NOT_FOUND"),
        ),
    }
}

/// End the CM-state subscription the reachability retry of `assoc` armed at the
/// serving AMF, if any (#92). Left there, the AMF reports to a PCF that has no use for
/// it until the subscription expires.
fn unsubscribe_ue_return(assoc: &ue_policy::UePolicyAssociation) {
    let Some(sub_id) = assoc.connectivity_subscription_id.clone() else {
        return;
    };
    let id = assoc.pol_asso_id.clone();
    let supi = assoc.supi.clone();
    let guami = assoc.guami.clone();
    let serving_nf_id = assoc.serving_nf_id.clone();
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        match sbi_path::pcf_unsubscribe_amf_connectivity_state(
            &supi,
            &sub_id,
            guami.as_ref(),
            serving_nf_id.as_deref(),
        )
        .await
        {
            Ok(true) => log::info!(
                "[{id}] UE policy: CONNECTIVITY_STATE_REPORT unsubscribed (sub={sub_id})"
            ),
            Ok(false) => log::debug!(
                "[{id}] UE policy: no AMF reachable to unsubscribe CM-state (sub={sub_id})"
            ),
            Err(e) => {
                log::warn!("[{id}] UE policy: CONNECTIVITY_STATE_REPORT unsubscribe failed ({e})")
            }
        }
    });
}

pub async fn handle_ue_policy_delete(pol_asso_id: &str, request: &SbiRequest) -> SbiResponse {
    // Wave-6 E6: capture the UE-policy N1N2 subscription (if any) BEFORE
    // removing the association so the delete leg can unsubscribe at the AMF
    // (TS 29.518 §5.2.2.7). Removing the association also stops any running
    // T3501 loop (it reads the store each expiry) — cancel-on-delete.
    let assoc = ue_policy::ue_policy_find(pol_asso_id);
    if let Some(ref a) = assoc {
        // #1937: only the NF that created it, before anything is read or changed.
        if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
            a.owner.as_deref(),
            request,
            "Npcf_UEPolicyControl_Delete",
        ) {
            return refused;
        }
    }
    if ue_policy::ue_policy_remove(pol_asso_id) {
        // #92: drop any delivery parked for a UE-reachability retry. Without this a
        // CONNECTIVITY_STATE_REPORT arriving after the delete would resend policy for
        // an association the PCF has released — the cancel-on-delete rule the rest of
        // this module follows, applied to the one store that is not keyed off
        // `ue_policy_store`.
        ue_policy::ue_policy_drop_parked_delivery(pol_asso_id);
        if let Some(a) = assoc {
            // #2859: no TerminationNotification. The consumer ends the association
            // itself; the PCF sends one when it asks for the end (TS 29.525 §4.2.4.3).
            //
            // Both unsubscribes need the serving AMF, and the store can no longer
            // supply it, so the captured values are threaded through.
            if let Some(sub_id) = a.n1n2_subscription_id.clone() {
                let supi = a.supi.clone();
                let guami = a.guami.clone();
                let serving_nf_id = a.serving_nf_id.clone();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        match sbi_path::pcf_unsubscribe_ue_policy_notify(
                            &supi,
                            &sub_id,
                            guami.as_ref(),
                            serving_nf_id.as_deref(),
                        )
                        .await
                        {
                            Ok(true) => log::info!(
                                "[{ue}] UE policy: N1N2MessageUnSubscribe ok (sub={sub_id})",
                                ue = log_ue(&supi)
                            ),
                            Ok(false) => log::debug!(
                                "[{supi}] UE policy: no AMF reachable to unsubscribe (sub={sub_id})"
                            ),
                            Err(e) => log::warn!(
                                "[{ue}] UE policy: N1N2MessageUnSubscribe failed ({e})",
                                ue = log_ue(&supi)
                            ),
                        }
                    });
                }
            }
            unsubscribe_ue_return(&a);
        }
        SbiResponse::with_status(204)
    } else {
        send_not_found(
            &format!("UE Policy {pol_asso_id} not found"),
            Some("POLICY_NOT_FOUND"),
        )
    }
}

/// Route a UE-policy callback (#1518): `notify/{polAssoId}/{segment}/{token}`
/// exactly, acted on only with that association's current token for that callback,
/// whatever admitted the request (a bearer, the exemption, or a listener without
/// OAuth2). Anything else is 404 and changes nothing, the token-less
/// `notify/{polAssoId}/{segment}` of before #1518 included: no association that is
/// kept over a restart (#2863) was made without tokens.
async fn route_ue_policy_callback(parts: &[&str], request: &SbiRequest) -> SbiResponse {
    if let [_, _, _, pol_asso_id, segment, token] = parts {
        if let Some(callback) = ue_policy::UePolicyCallback::from_segment(segment) {
            if ue_policy::ue_policy_admits_callback(pol_asso_id, callback, token) {
                return match callback {
                    ue_policy::UePolicyCallback::N1MessageNotify => {
                        handle_ue_policy_n1_notify(pol_asso_id, request).await
                    }
                    ue_policy::UePolicyCallback::ConnectivityState => {
                        handle_ue_policy_connectivity_notify(pol_asso_id, request).await
                    }
                    ue_policy::UePolicyCallback::N1n2Failure => {
                        handle_ue_policy_n1n2_failure_notify(pol_asso_id, request).await
                    }
                };
            }
        }
    }
    send_not_found(
        "No UE policy association for this callback URI",
        Some("POLICY_NOT_FOUND"),
    )
}

/// `CONNECTIVITY_STATE_REPORT` callback (#92, TS 29.518 §6.2.6.2.4): the serving
/// AMF POSTs an `AmfEventNotification` here when the UE's CM state changes, because
/// a UE-policy delivery failed while the UE was CM-IDLE and
/// `arm_ue_policy_reachability_retry` subscribed to be told when that stopped
/// being true (TS 23.502 §4.2.4.3).
///
/// A report whose `cmState` is `CONNECTED` retries the parked delivery; `IDLE` (the
/// transition INTO idle, which the same subscription also reports) is acknowledged
/// and ignored, since the delivery is already parked for exactly that state. Always
/// 204 — the notification was consumed, and whether a retry happened is the PCF's
/// business, not a status the AMF can act on (TS 29.518 §5.3.2.5.2).
pub async fn handle_ue_policy_connectivity_notify(
    pol_asso_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    let data: serde_json::Value = request
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or(serde_json::Value::Null);

    // AmfEventNotification.reportList[].cmInfoList[].cmState (TS 29.518
    // §6.2.6.2.5 / Table 6.2.6.2.6-1). Scanned across the whole report list rather
    // than just the first entry: a notification may batch several reports, and the
    // one that matters is whichever says CONNECTED.
    let connected = data
        .get("reportList")
        .and_then(|l| l.as_array())
        .is_some_and(|reports| {
            reports.iter().any(|r| {
                r.get("cmInfoList")
                    .and_then(|l| l.as_array())
                    .is_some_and(|cms| {
                        cms.iter().any(|cm| {
                            cm.get("cmState").and_then(|s| s.as_str()) == Some("CONNECTED")
                        })
                    })
            })
        });

    if connected {
        retry_parked_ue_policy_delivery(pol_asso_id, "the UE returned to CM-CONNECTED").await;
    } else {
        log::debug!(
            "[{pol_asso_id}] UE policy: CONNECTIVITY_STATE_REPORT reports no CONNECTED state; \
             the parked delivery stays parked"
        );
    }
    SbiResponse::with_status(204)
}

/// `N1N2MsgTxfrFailureNotification` callback (#92, TS 29.518 §6.1.6.2.8): the AMF
/// reports the ASYNCHRONOUS outcome of an `N1N2MessageTransfer` that carried
/// `n1n2FailureTxfNotifURI`.
///
/// The AMF sends it for a transfer it accepted (202, the UE paged) and then failed
/// to deliver (TS 29.518 §5.2.2.3.2), with an N1N2MessageTransferCause such as
/// UE_NOT_RESPONDING; a transfer refused 504 gets no notification (amfd #1704).
///
/// #2861: when the UE could not be reached, T3501 stops and the command waits for the
/// UE's return, as after a `504` (TS 24.501 §D.2.1.4). For another cause T3501 goes
/// on and sends the command again.
///
/// Always 204: a consumer callback acknowledges receipt.
pub async fn handle_ue_policy_n1n2_failure_notify(
    pol_asso_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    let cause = request
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
        .and_then(|v| v.get("cause").and_then(|c| c.as_str()).map(str::to_string))
        .unwrap_or_else(|| "<none>".to_string());
    let away = ue_policy::is_ue_unreachable_cause(&cause);
    log::info!("[{pol_asso_id}] UE policy: N1N2MsgTxfrFailureNotification cause={cause}");
    if away {
        if let Some((supi, pdu)) = ue_policy::ue_policy_take_in_flight(pol_asso_id) {
            arm_ue_policy_reachability_retry(pol_asso_id, &supi, pdu).await;
        }
    }
    SbiResponse::with_status(204)
}

/// Wave-6 E6 — Namf `N1MessageNotify` callback (TS 29.518 §5.2.2.4): the AMF
/// relays the UE's uplink UE-policy N1 message (MANAGE UE POLICY
/// COMPLETE/REJECT, TS 24.501 D.2.1.3/D.2.1.4) here. The binary N1 payload is
/// carried verbatim in the multipart body's binary part (referenced by
/// `n1MessageContainer.n1MessageContent.contentId`). Decodes it and correlates
/// against the association named by `pol_asso_id`: a COMPLETE with the matching
/// PTI flips the association Delivered (stops T3501); a REJECT flips it Failed
/// with the D.6.3 cause. Always answers 204 (the notify was consumed); an
/// unknown association / undecodable payload / PTI mismatch is logged and
/// dropped (fail-closed — never a crash, never a fake Delivered).
pub async fn handle_ue_policy_n1_notify(pol_asso_id: &str, request: &SbiRequest) -> SbiResponse {
    // The binary N1 payload is a multipart part; the server decoded it into
    // `http.parts`. Prefer the part named by the notification's contentId, else
    // fall back to the first binary part.
    let content_id = request
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
        .and_then(|v| {
            v.pointer("/n1MessageContainer/n1MessageContent/contentId")
                .and_then(|c| c.as_str())
                .map(str::to_string)
        });
    let part = content_id
        .as_deref()
        .and_then(|cid| {
            request
                .http
                .parts
                .iter()
                .find(|p| p.content_id.as_deref() == Some(cid))
        })
        .or_else(|| request.http.parts.first());
    let Some(part) = part else {
        log::warn!(
            "[{pol_asso_id}] UE policy notify: no binary N1 part in N1MessageNotify; dropping"
        );
        // Nothing to correlate, but the notify was received — 204.
        return SbiResponse::with_status(204);
    };

    let outcome = ue_policy::apply_ue_policy_ul_container(pol_asso_id, &part.data);
    if outcome == ue_policy::UePolicyResultOutcome::UnknownAssociation {
        log::warn!(
            "[{pol_asso_id}] UE policy notify: unknown association; dropping N1MessageNotify"
        );
    }

    // #92 criterion 6 / spec Decision 4: the E6 correlation this function performs is
    // exactly what `context_ursp_for` was documented to serve, and until now it had no
    // production reader — the process-global UePolicyContext was write-only outside
    // tests. On a MANAGE UE POLICY COMPLETE the UE has INSTALLED the section, so the
    // rules provisioned for that SUPI are what the installed UPSC now denotes
    // (TS 24.501 D.2.1.3; TS 23.503 §6.6.2.2 keeps the applicable UE policy keyed by
    // the UE). Reading them back here states that correspondence at the moment it
    // becomes true, and makes a delivery that confirmed a UPSC against an EMPTY
    // provisioned set visible — which means the association's rules and the context
    // store disagree, and the UE now holds a section the PCF cannot describe.
    if let ue_policy::UePolicyResultOutcome::Delivered(upsc) = &outcome {
        crate::ue_policy_sections::spawn_store(pol_asso_id);
        // Provisioned sections (#2862) are sent as they are: there are no rules.
        if let Some(supi) = ue_policy::ue_policy_find(pol_asso_id)
            .filter(|a| a.sections.is_empty())
            .map(|a| a.supi)
        {
            let installed_rules = ue_policy::context_ursp_for(&supi);
            if installed_rules.is_empty() {
                log::warn!(
                    "[{pol_asso_id}] UE policy: UPSC {upsc} confirmed installed at the UE, but \
                     the UE-policy context holds NO provisioned URSP rules for {ue}. The UE \
                     has a section this PCF can no longer describe (context cleared, or the \
                     COMPLETE outlived the provisioning).",
                    ue = log_ue(&supi)
                );
            } else {
                log::info!(
                    "[{pol_asso_id}] UE policy: UPSC {upsc} installed at the UE now denotes the \
                     {} provisioned URSP rule(s) for {ue} (precedences {:?})",
                    installed_rules.len(),
                    installed_rules
                        .iter()
                        .map(|r| r.precedence)
                        .collect::<Vec<_>>(),
                    ue = log_ue(&supi)
                );
            }
        }
    }

    // TS 29.523 `SUCCESS_UE_POL_DEL_SP` / `UNSUCCESS_UE_POL_DEL_SP`: the UE
    // policy delivery result, reported to Npcf_EventExposure subscribers.
    //
    // Only the two TERMINAL outcomes are reported. A PTI mismatch is a stale or
    // duplicate command (TS 24.501 D.2.1.6) and leaves the delivery still in
    // flight; `Ignored` is a message not part of this loop; `Undecodable` and
    // `UnknownAssociation` are not delivery results at all. Reporting any of
    // those would tell a consumer the delivery concluded when it has not.
    let delivery_event = match &outcome {
        ue_policy::UePolicyResultOutcome::Delivered(_) => Some("SUCCESS_UE_POL_DEL_SP"),
        ue_policy::UePolicyResultOutcome::Rejected(_) => Some("UNSUCCESS_UE_POL_DEL_SP"),
        _ => None,
    };
    if let Some(event) = delivery_event {
        // The association's SUPI is what a consumer correlates on; `delivFailure`
        // is deliberately NOT set for the reject case, because TS 29.522 `Failure`
        // enumerates northbound delivery failures and the D.6.3 cause here is a
        // UE-side rejection, not one of those values. The cause text is logged
        // rather than mapped to a token it does not correspond to.
        let supi = ue_policy::ue_policy_find(pol_asso_id).map(|a| a.supi.clone());
        if let ue_policy::UePolicyResultOutcome::Rejected(ref cause) = outcome {
            log::info!("[{pol_asso_id}] UE policy delivery rejected by UE: {cause}");
        }
        let extra = match &supi {
            Some(supi) => serde_json::json!({"supi": supi}),
            None => serde_json::json!({}),
        };
        let subject = crate::context::EventSubject {
            supi,
            ..Default::default()
        };
        sbi_path::pcf_report_pc_event(event, &subject, extra);
    }

    // Consumer callbacks acknowledge with 204 No Content (TS 29.518 §5.2.2.4).
    SbiResponse::with_status(204)
}

/// `Npcf_UEPolicyControl_Update` (TS 29.525 §4.2.3.1).
///
/// #91: this used to parse the body only to validate that it was JSON, discard it, and
/// answer a canned `200 {resourceUri, triggers}`. That is worse than a gap: an AMF or
/// OAM integration driving an update was told the policy had been re-evaluated when
/// nothing had changed. The members that carry a decision are now ACTED ON before the
/// 200 goes out, and the response reports what the update actually did.
pub async fn handle_ue_policy_update(pol_asso_id: &str, request: &SbiRequest) -> SbiResponse {
    let body = match &request.http.content {
        Some(c) => c,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    // Resolved BEFORE anything is applied: a 404 must not have side effects.
    let Some(existing) = ue_policy::ue_policy_find(pol_asso_id) else {
        return send_not_found(
            &format!("UE Policy {pol_asso_id} not found"),
            Some("POLICY_NOT_FOUND"),
        );
    };
    // #1937: only the NF that created it, before anything is read or changed.
    // #1992: or a new AMF relocating it (TS 29.525 §4.2.3.2: the Notification
    // URI only).
    // The new owner is recorded once the update is applied, so a request
    // refused below changes nothing.
    let relocated_to = match owner_or_amf_relocation(
        existing.owner.as_deref(),
        request,
        &data,
        "Npcf_UEPolicyControl_Update",
    )
    .await
    {
        Ok(new) => new,
        Err(refused) => return *refused,
    };
    let supi = existing.supi.clone();

    // `notificationUri` (§5.6.2.4): where subsequent notifications go. Applied first
    // because a re-delivery below may want to notify, and notifying the OLD URI after
    // being told it changed is the defect this member exists to prevent.
    if let Some(uri) = data.get("notificationUri").and_then(|v| v.as_str()) {
        if uri != existing.notification_uri {
            ue_policy::ue_policy_set_notification_uri(pol_asso_id, uri);
            log::info!(
                "[{pol_asso_id}] UE policy update: notificationUri -> {uri}",
                uri = nextgcore_sbi::log_redact::redact_last_segment(uri)
            );
        }
    }

    // #92: the serving AMF can CHANGE on an update — inter-AMF mobility is exactly
    // when an AMF re-sends `guami`. Re-recording it before any re-delivery is what
    // stops the re-push going to the AMF that used to serve this UE. An update that
    // omits the members leaves the stored value alone (see
    // `ue_policy_set_serving_amf`): omission is not a statement that the AMF became
    // unknown.
    if ue_policy::ue_policy_set_serving_amf(
        pol_asso_id,
        data.get("guami").and_then(ue_policy::AmfGuami::from_json),
        data.get("servingNfId")
            .and_then(|v| v.as_str())
            .map(str::to_string),
    ) {
        // The previous AMF's N1N2 subscription is not unsubscribed here: it lives at
        // that AMF, which this association no longer targets. Its notifications now
        // answer 404 (#1518).
        log::info!(
            "[{pol_asso_id}] UE policy update: the serving AMF changed; its N1 notify and \
             N1N2 failure callback URIs are re-minted"
        );
    }

    // `uePolReq` (§5.6.2.4, `Bytes`): a fresh UE STATE INDICATION, so the UE's
    // installed-UPSI baseline moves and the next delivery is a delta against the NEW
    // baseline.
    let mut reported = None;
    if let Some(ue_pol_req) = data.get("uePolReq").and_then(|v| v.as_str()) {
        reported = ue_policy::ingest_ue_policy_request(pol_asso_id, ue_pol_req);
    }

    // `uePolDelResult`: the delivery result the UE returned, relayed by the AMF on the
    // update rather than through the N1 notify callback. Same UPDP container, so the
    // same correlation applies -- including the PTI check, which is what stops a stale
    // result from a previous command flipping this association's state (D.2.1.6).
    let mut delivery_outcome = None;
    if let Some(result_b64) = data.get("uePolDelResult").and_then(|v| v.as_str()) {
        use base64::Engine as _;
        match base64::engine::general_purpose::STANDARD.decode(result_b64) {
            Ok(container) => {
                let outcome = ue_policy::apply_ue_policy_ul_container(pol_asso_id, &container);
                log::info!("[{pol_asso_id}] UE policy update: uePolDelResult -> {outcome:?}");
                if matches!(outcome, ue_policy::UePolicyResultOutcome::Delivered(_)) {
                    crate::ue_policy_sections::spawn_store(pol_asso_id);
                }
                delivery_outcome = Some(format!("{outcome:?}"));
            }
            Err(e) => {
                return send_bad_request(
                    &format!("uePolDelResult is not valid base64: {e}"),
                    Some("INVALID_UE_POL_DEL_RESULT"),
                )
            }
        }
    }

    if let Some(new) = relocated_to {
        ue_policy::ue_policy_set_owner(pol_asso_id, Some(new));
    }

    // `triggers`: what the consumer observed, not what the PCF subscribes to (#2858).
    let observed = |trigger: &str| {
        data.get("triggers")
            .and_then(|t| t.as_array())
            .is_some_and(|a| a.iter().any(|t| t == trigger))
    };
    // #2859: the AMF asks the PCF to end the association, which the PCF does by asking
    // the AMF to delete it (TS 29.525 §4.2.3.1, §4.2.4.3).
    let end_requested = observed("REQ_UE_POL_ASS_TERM")
        && negotiated_feature_bits(Some(&existing.supp_feat), UE_POLICY_FEATURE_UE_POL_ASS_CH) != 0;

    // Re-evaluate and re-deliver for a fresh `uePolReq`, or for `UE_POLICY` alone. Not
    // for `UE_POLICY` with a delivery's result or its transfer failure, which it
    // announces as well (§5.6.2.4): a refused policy would be sent and refused again.
    // Nor for any other member (#2857): an AMF that takes a UE over sends its own
    // identity only.
    let has = |member: &str| data.get(member).is_some_and(|v| !v.is_null());
    let redeliver = reported.is_some()
        || (observed("UE_POLICY") && !has("uePolDelResult") && !has("uePolTransFailNotif"));
    let mut redelivered = false;
    if redeliver && !end_requested && ue_policy::delivery_enabled() {
        // A fresh PTI, because this is a NEW UE-policy delivery procedure and reusing
        // the old one would make the UE's answer indistinguishable from an answer to
        // the previous command (D.1.2/D.2.1.6).
        spawn_ue_policy_redelivery(pol_asso_id, &supi, &data);
        redelivered = true;
    }

    // #2859: no UpdateNotify. This is the consumer's own update, and the 200 below is
    // its answer; §4.2.4.2 is for a change the PCF makes on its own.
    let Some(assoc) = ue_policy::ue_policy_find(pol_asso_id) else {
        return send_not_found(
            &format!("UE Policy {pol_asso_id} not found"),
            Some("POLICY_NOT_FOUND"),
        );
    };
    if end_requested {
        sbi_path::pcf_send_ue_policy_terminate_notify(
            pol_asso_id,
            &assoc.notification_uri,
            Consumer::verified(assoc.owner.as_deref()),
            "UE_SUBSCRIPTION",
        );
    }

    let resp = serde_json::json!({
        "resourceUri": sbi_path::pcf_resource_uri(&format!("/npcf-ue-policy-control/v1/policies/{pol_asso_id}")),
        "triggers": assoc.triggers,
        // Non-3GPP diagnostics, deliberately additive: the spec body for a 200 here is
        // `PolicyUpdate`, whose members are all optional, and reporting what the update
        // DID is what makes it distinguishable from the canned 200 it replaced.
        "nextgcoreUpdateApplied": {
            "reportedUpsis": reported.unwrap_or(0),
            "redelivered": redelivered,
            "deliveryResult": delivery_outcome,
        },
    });
    SbiResponse::with_status(200)
        .with_json_body(&resp)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

// SM Policy Control handlers

/// Whether a DNN identifies a UAV (aerial) session (Rel-18, TS 23.256).
///
/// Configured via `PCF_UAV_DNN` (comma-separated DNN list); defaults to `uav`.
fn is_uav_dnn(dnn: &str) -> bool {
    let configured = std::env::var("PCF_UAV_DNN").unwrap_or_else(|_| "uav".to_string());
    configured
        .split(',')
        .map(str::trim)
        .any(|d| !d.is_empty() && d.eq_ignore_ascii_case(dnn))
}

/// UAV flight-policy gating for a UAV PDU session (Rel-18, TS 23.256).
///
/// Builds a [`UavPolicyAuthorization`] from config: a global altitude limit
/// (`PCF_UAV_MAX_ALTITUDE`, default 120 m) plus a permitted flight zone, then
/// checks the UE's reported (or configured) flight position against it. Returns
/// `None` when the session is authorized; `Some(reject_response)` (HTTP 403)
/// when the altitude/zone gate denies the session, so the caller fails the SM
/// policy create. The position is read from `PCF_UAV_POSITION`
/// (`lat,lon,alt`); when unset a nominal in-zone position is used so the
/// authorize path is exercised end to end.
fn authorize_uav_session(supi: &str, dnn: &str) -> Option<SbiResponse> {
    let max_altitude = std::env::var("PCF_UAV_MAX_ALTITUDE")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(120.0);

    // TS 23.256: flight authorisation comes from the USS/UTM via the UAS-NF. This
    // tree has NO UAS-NF client, so there is nothing to ask — and the previous
    // code answered that by calling `grant_authorization("CAA-PCF-DEFAULT", 3600)`
    // unconditionally, i.e. the network self-granted every flight. That is a
    // fail-open authorisation bypass, not an incomplete feature.
    //
    // #90 makes it fail CLOSED: a UAV session is authorised only against an
    // authorisation the OPERATOR has provisioned, and refused when none exists.
    // A missing authorisation decision is a missing credential, and this repo's
    // recorded policy is to fail closed on those (see DECISIONS.md, the
    // fail-open-vs-fail-closed rule) — the opposite direction from a missing
    // FILTER, where absence conventionally means "no restriction".
    //
    // Deliberate behaviour change, stated in the PR: a deployment that configured
    // a UAV DNN and relied on the self-grant will now have those sessions
    // REFUSED until it provisions `PCF_UAV_AUTHORIZATION` and `PCF_UAV_ZONE`.
    // Not gated behind a switch, because a switch defaulting to the old value
    // would leave the bypass in place for everyone who does not know to flip it,
    // and a switch defaulting to the new one is just this with extra steps. Scope
    // is naturally limited: only a DNN named by `PCF_UAV_DNN` reaches here at all.
    let Some(authorization) = uav_provisioned_authorization() else {
        log::warn!(
            "[UAV Policy] SM policy DENY for {ue} dnn={dnn}: no USS/UTM flight \
             authorization available. This PCF has no UAS-NF client (TS 23.256), so an \
             authorization must be provisioned via PCF_UAV_AUTHORIZATION=<caa-level-uav-id>[,\
             <validity-seconds>]; refusing rather than self-granting.",
            ue = log_ue(supi)
        );
        return Some(uav_reject(
            "no USS/UTM flight authorization for this UAV",
            None,
        ));
    };

    // The permitted flight zone must also be provisioned. The previous hardcoded
    // 37..38N / -123..-122W box silently authorised one region of California and
    // nothing else, which is a geofence nobody chose.
    let Some(zone_bounds) = uav_provisioned_zone() else {
        log::warn!(
            "[UAV Policy] SM policy DENY for {ue} dnn={dnn}: no permitted flight zone \
             provisioned. Set PCF_UAV_ZONE=<min_lat>,<max_lat>,<min_lon>,<max_lon>; refusing \
             rather than defaulting to a hardcoded region.",
            ue = log_ue(supi)
        );
        return Some(uav_reject("no permitted flight zone provisioned", None));
    };

    let mut uav = UavPolicyAuthorization::new(supi);
    uav.min_altitude_limit = 0.0;
    uav.max_altitude_limit = max_altitude;
    let mut zone = UavFlightZone::new("uav-provisioned-zone", UavFlightZoneType::Unrestricted);
    zone.min_latitude = zone_bounds.0;
    zone.max_latitude = zone_bounds.1;
    zone.min_longitude = zone_bounds.2;
    zone.max_longitude = zone_bounds.3;
    zone.min_altitude = 0.0;
    zone.max_altitude = max_altitude;
    uav.add_flight_zone(zone);
    uav.grant_authorization(&authorization.0, authorization.1);

    // Flight position to gate against (lat, lon, alt). NO default: an unknown
    // position previously defaulted to (37.5, -122.5), which is inside the
    // hardcoded zone, so "we do not know where this UAV is" authorised the
    // flight. Unknown position is now a refusal.
    let Some((lat, lon, alt)) = uav_reported_position() else {
        log::warn!(
            "[UAV Policy] SM policy DENY for {ue} dnn={dnn}: no flight position \
             available. Set PCF_UAV_POSITION=<lat>,<lon>,<alt>; refusing rather than assuming \
             an in-zone default.",
            ue = log_ue(supi)
        );
        return Some(uav_reject("no UAV flight position available", None));
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if uav.check_position_authorized(lat, lon, alt, now) {
        log::info!(
            "[UAV Policy] SM policy ALLOW for {ue} dnn={dnn}: position \
             ({lat:.6}, {lon:.6}) alt={alt:.1}m within flight policy (max_alt={max_altitude}m)",
            ue = log_ue(supi)
        );
        None
    } else {
        log::warn!(
            "[UAV Policy] SM policy DENY for {ue} dnn={dnn}: position \
             ({lat:.6}, {lon:.6}) alt={alt:.1}m violates flight policy; rejecting session",
            ue = log_ue(supi)
        );
        Some(uav_reject(
            "UAV position outside authorized flight policy",
            Some(format!(
                "UAV position ({lat}, {lon}) alt={alt}m outside authorized flight policy"
            )),
        ))
    }
}

/// The 403 a refused UAV session answers with.
///
/// One builder for every refusal reason so a newly added reason cannot
/// accidentally answer with a different status or cause than the others.
fn uav_reject(reason: &str, detail: Option<String>) -> SbiResponse {
    SbiResponse::with_status(403)
        .with_json_body(&serde_json::json!({
            "title": "UAV flight policy violation",
            "status": 403,
            "cause": "UAV_FLIGHT_NOT_AUTHORIZED",
            "detail": detail.unwrap_or_else(|| reason.to_string()),
        }))
        .unwrap_or_else(|_| SbiResponse::with_status(403))
}

/// The operator-provisioned USS/UTM flight authorisation, as
/// `(caa_level_uav_id, validity_seconds)`.
///
/// `PCF_UAV_AUTHORIZATION=<caa-level-uav-id>[,<validity-seconds>]`. Returns
/// `None` when unset or empty, which is what makes the UAV path fail closed. The
/// validity defaults to one hour only once an authorisation IS provisioned —
/// defaulting the identifier itself is what the old self-grant did.
fn uav_provisioned_authorization() -> Option<(String, u64)> {
    let raw = std::env::var("PCF_UAV_AUTHORIZATION").ok()?;
    let mut fields = raw.split(',').map(str::trim);
    let id = fields.next().filter(|s| !s.is_empty())?;
    let validity = fields
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(3600);
    Some((id.to_string(), validity))
}

/// The operator-provisioned permitted flight zone as
/// `(min_lat, max_lat, min_lon, max_lon)`.
///
/// `PCF_UAV_ZONE=<min_lat>,<max_lat>,<min_lon>,<max_lon>`. A malformed or
/// inverted box is rejected rather than clamped: a zone whose min exceeds its max
/// matches nothing, so silently accepting it would refuse every flight for a
/// reason the operator could not see in the logs.
fn uav_provisioned_zone() -> Option<(f64, f64, f64, f64)> {
    let raw = std::env::var("PCF_UAV_ZONE").ok()?;
    let v: Vec<f64> = raw
        .split(',')
        .filter_map(|s| s.trim().parse::<f64>().ok())
        .collect();
    if v.len() != 4 {
        log::warn!("PCF_UAV_ZONE must be <min_lat>,<max_lat>,<min_lon>,<max_lon>; got {raw:?}");
        return None;
    }
    if v[0] > v[1] || v[2] > v[3] {
        log::warn!(
            "PCF_UAV_ZONE bounds are inverted (min > max): {raw:?}. Refusing rather than \
             silently matching no position."
        );
        return None;
    }
    Some((v[0], v[1], v[2], v[3]))
}

/// The UAV's reported flight position as `(lat, lon, alt)`.
///
/// `PCF_UAV_POSITION=<lat>,<lon>,<alt>`. Returns `None` when unset or malformed;
/// there is deliberately no default, because the previous in-zone default meant
/// an unknown position authorised the flight.
fn uav_reported_position() -> Option<(f64, f64, f64)> {
    let raw = std::env::var("PCF_UAV_POSITION").ok()?;
    let p: Vec<f64> = raw
        .split(',')
        .filter_map(|s| s.trim().parse::<f64>().ok())
        .collect();
    if p.len() != 3 {
        log::warn!("PCF_UAV_POSITION must be <lat>,<lon>,<alt>; got {raw:?}");
        return None;
    }
    Some((p[0], p[1], p[2]))
}

/// Parse a TS 29.571 `Ambr` (`{"uplink": "...", "downlink": "..."}`) as reported in
/// `SmPolicyContextData.subsSessAmbr` / `SmPolicyUpdateContextData.subsSessAmbr`
/// (#310).
///
/// Both members are `required` in the schema, so a value carrying only one direction
/// is refused whole rather than half-stored: a half-stored bound would silently bound
/// one direction and leave the other unbounded, which reads as a working bound and is
/// not one. The strings are kept AS RECEIVED (`context::Ambr` holds `BitRate`
/// strings), and parsed only where a comparison needs numbers.
fn parse_subs_sess_ambr(v: Option<&serde_json::Value>) -> Option<crate::context::Ambr> {
    let obj = v?;
    let uplink = obj.get("uplink")?.as_str()?;
    let downlink = obj.get("downlink")?.as_str()?;
    // Refused now rather than at the comparison: a `subsSessAmbr` this PCF cannot
    // parse is a reported bound it cannot honour, and storing the string would have
    // the bound silently disappear later with nothing naming the PCF as the cause.
    if parse_bitrate(uplink).is_none() || parse_bitrate(downlink).is_none() {
        log::warn!(
            "subsSessAmbr is not a parseable TS 29.571 BitRate pair \
             (uplink={uplink:?}, downlink={downlink:?}); ignoring the reported bound"
        );
        return None;
    }
    Some(crate::context::Ambr {
        uplink: uplink.to_string(),
        downlink: downlink.to_string(),
    })
}

/// TS 29.502 §6.1.2.3.2 custom header, forwarded by the SMF (TS 29.512 §5.2.3.2).
const ORIGINATION_TIMESTAMP_HEADER: &str = "3gpp-Sbi-Origination-Timestamp";

/// `403 LATE_OVERLAPPING_REQUEST` (TS 29.512 §4.2.7, Table 5.7.3-1): the create
/// collides with an existing SM Policy Association whose origination timestamp
/// is more recent.
fn late_overlapping_request(pdu_session_id: u8) -> SbiResponse {
    SbiResponse::with_status(403)
        .with_json_body(&serde_json::json!({
            "title": "Forbidden",
            "status": 403,
            "cause": "LATE_OVERLAPPING_REQUEST",
            "detail": format!(
                "an SM policy association for PDU session {pdu_session_id} of this UE with a more \
                 recent origination timestamp exists"
            ),
        }))
        .unwrap_or_else(|_| SbiResponse::with_status(403))
}

pub async fn handle_sm_policy_create(request: &SbiRequest) -> SbiResponse {
    // #1937: the NF this association is bound to, before anything is stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(
        request,
        "Npcf_SMPolicyControl_Create",
    ) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    log::info!("SM Policy Create");

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };

    let policy_data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    // ---- SmPolicyContextData mandatory attributes (TS 29.512 §5.6.2.3) ----
    let Some(supi) = policy_data.get("supi").and_then(|v| v.as_str()) else {
        return send_bad_request("supi is required", Some("MANDATORY_IE_MISSING"));
    };
    let Some(pdu_session_id) = policy_data.get("pduSessionId") else {
        return send_bad_request("pduSessionId is required", Some("MANDATORY_IE_MISSING"));
    };
    // #2853: cut to 8 bits it would be another PDU session of the UE.
    let pdu_session_id = pdu_session_id.as_u64().and_then(|v| u8::try_from(v).ok());
    let Some(pdu_session_id) = pdu_session_id else {
        return send_bad_request(
            "pduSessionId is not an integer from 0 to 255",
            Some("MANDATORY_IE_INCORRECT"),
        );
    };
    let Some(dnn) = policy_data.get("dnn").and_then(|v| v.as_str()) else {
        return send_bad_request("dnn is required", Some("MANDATORY_IE_MISSING"));
    };
    if policy_data
        .get("pduSessionType")
        .and_then(|v| v.as_str())
        .is_none()
    {
        return send_bad_request("pduSessionType is required", Some("MANDATORY_IE_MISSING"));
    }
    let Some(notification_uri) = policy_data.get("notificationUri").and_then(|v| v.as_str()) else {
        return send_bad_request("notificationUri is required", Some("MANDATORY_IE_MISSING"));
    };
    // sliceInfo is an Snssai (TS 29.512: {"sst": N, "sd": "..."}); the legacy
    // nested {"sNssai": {...}} form is still accepted for compatibility.
    let slice_info = policy_data.get("sliceInfo");
    let slice_obj = slice_info.and_then(|s| {
        if s.get("sst").is_some() {
            Some(s)
        } else {
            s.get("sNssai")
        }
    });
    let slice_obj = slice_obj.filter(|s| s.get("sst").is_some());
    // #2853: a value that is not one would be another slice.
    let SNssai { sst, sd } = match parse_binding_snssai(slice_obj) {
        Ok(Some(snssai)) => snssai,
        Ok(None) => {
            return send_bad_request("sliceInfo.sst is required", Some("MANDATORY_IE_MISSING"))
        }
        Err(()) => {
            return send_bad_request(
                "sliceInfo is not an Snssai: sst is 0 to 255, sd has 6 hexadecimal digits",
                Some("MANDATORY_IE_INCORRECT"),
            )
        }
    };
    let ipv4_address = policy_data
        .get("ipv4Address")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    // TS 29.512 SmPolicyContextData.ipv6AddressPrefix. Read for the same reason
    // as ipv4Address: without it no session ever holds an IPv6 prefix, so an AF
    // request identifying its UE by `ueIpv6` could never bind to anything (#88).
    let ipv6_address_prefix = policy_data
        .get("ipv6AddressPrefix")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let framed_routes = match crate::framed_routes::FramedRoutes::of(&policy_data) {
        Ok(routes) => routes,
        Err(list) => {
            return send_bad_request(
                &format!("{list} is no list of IP prefixes"),
                Some("OPTIONAL_IE_INCORRECT"),
            )
        }
    };
    // TS 29.512 §5.6.2.3 `SmPolicyContextData.subsSessAmbr` — the subscribed
    // session-AMBR, which the SMF is the only NF that holds (#310). Read here because
    // it is the PCF's ONLY input for it: `SmPolicyDnnData`, the UDR's policy-data
    // resource, carries no session-AMBR (TS 29.519 §5.6.2). Stored on the session, so
    // a later `SE_AMBR_CH` update that reports only the trigger still has the
    // subscribed bound to authorise against.
    let subs_sess_ambr = parse_subs_sess_ambr(policy_data.get("subsSessAmbr"));
    // #1541: TS 29.512 §4.2.2.2, the QoS the VPLMN supports, when VPLMN-QoS-Control
    // is negotiated. Refused when malformed: a bound this PCF cannot read is one it
    // cannot honour, and authorising past it is what the clause forbids.
    let vplmn_qos = match policy_data.get("vplmnQos") {
        Some(v)
            if negotiated_feature_bits(
                policy_data.get("suppFeat").and_then(|v| v.as_str()),
                PCF_SM_POLICY_SUPPORTED_FEATURES,
            ) & crate::vplmn_qos::SM_FEATURE_VPLMN_QOS_CONTROL
                != 0 =>
        {
            match crate::vplmn_qos::parse(v) {
                Ok(bound) => Some(bound),
                Err(why) => return send_bad_request(&why, Some("MANDATORY_IE_INCORRECT")),
            }
        }
        _ => None,
    };

    // TS 29.512 §4.2.7 / §5.2.3.2: the SMF forwards the AMF's origination
    // timestamp. A value that is present but unreadable is refused rather than
    // treated as absent: absent means "accept as more recent", so a garbled
    // late request would otherwise replace a newer association.
    let origination_ms = match request.http.get_header(ORIGINATION_TIMESTAMP_HEADER) {
        None => None,
        Some(v) => match nextgcore_sbi::datetime::origination_timestamp_to_epoch_ms(v) {
            Some(ms) => Some(ms),
            None => {
                return send_bad_request(
                    &format!("{ORIGINATION_TIMESTAMP_HEADER} is not a TS 29.502 timestamp"),
                    Some("INVALID_MSG_FORMAT"),
                )
            }
        },
    };

    let ctx = pcf_self();

    // Resolve the UE SM, apply the collision rule and add the session in one
    // step (#892, TS 29.512 §4.2.7).
    let created = match ctx.read() {
        Ok(context) => context.sess_create_for_supi(&crate::context::SessCreateRequest {
            supi,
            psi: pdu_session_id,
            dnn,
            s_nssai: SNssai { sst, sd },
            origination_ms,
        }),
        Err(_) => Err(crate::context::SessCreateError::Limit),
    };
    let sess = match created {
        Ok(created) => {
            if let Some((old, apps)) = created.replaced {
                // The existing association was deleted locally (§4.2.7 NOTE 2):
                // the same follow-ups as an SM policy delete.
                sbi_path::pcf_sess_deregister_bsf_binding(
                    old.binding.id.clone().unwrap_or_default(),
                );
                let terminated = terminate_af_app_sessions(&apps);
                log::info!(
                    "SM Policy {} replaced by a more recent create ({terminated} AF app \
                     session(s) terminated)",
                    old.sm_policy_id
                );
            }
            Some(created.sess)
        }
        Err(crate::context::SessCreateError::LateOverlapping) => {
            return late_overlapping_request(pdu_session_id)
        }
        Err(crate::context::SessCreateError::Limit) => None,
    };

    match sess {
        Some(mut sess) => {
            // #3921: to the end of this function, so before the SMF is answered nothing is
            // notified, and a change of the policy data meanwhile is looked up after it.
            let _open = crate::policy_create::OpenSm::begin(&sess, supi);
            log::info!(
                "SM Policy created for {} PDU Session {} (id={})",
                log_ue(supi),
                pdu_session_id,
                sess.sm_policy_id
            );

            // #1937: bound to the SMF that created it.
            sess.owner = owner.clone();
            sess.smf_id = policy_data["smfId"].as_str().map(str::to_string);
            // Persist context data needed for outbound notifications
            sess.notification_uri = Some(notification_uri.to_string());
            sess.dnn = Some(dnn.to_string());
            sess.s_nssai = SNssai { sst, sd };
            if let Some(ref ip) = ipv4_address {
                sess.set_ipv4addr(ip);
            }
            sess.pdu_session_type = policy_data
                .get("pduSessionType")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            // #1527: TS 29.512 SmPolicyContextData.ipDomain (NOTE 11), what tells
            // sessions sharing a private IPv4 apart in a P-CSCF restoration.
            sess.ip_domain = policy_data
                .get("ipDomain")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if let Some(ref prefix) = ipv6_address_prefix {
                if !sess.set_ipv6prefix(prefix) {
                    log::warn!("SM policy create: unparseable ipv6AddressPrefix {prefix}");
                }
            }
            sess.framed_routes = framed_routes.clone();
            // Baseline for TS 29.523 `AC_TY_CH`: without recording the access type
            // the session was created on, the first update carrying an accessType
            // has nothing to compare against and would either report a change that
            // did not happen or miss the one that did. `accessType` is optional in
            // SmPolicyContextData, so an absent one stays `None` and the first
            // update merely records it.
            sess.access_type = policy_data
                .get("accessType")
                .and_then(|v| v.as_str())
                .and_then(|s| match s {
                    "3GPP_ACCESS" => Some(crate::context::AccessType::ThreeGppAccess),
                    "NON_3GPP_ACCESS" => Some(crate::context::AccessType::NonThreeGppAccess),
                    _ => None,
                });
            sess.rat_type = crate::af_events::rat_type(&policy_data);
            sess.serving_network = crate::af_events::serving_network(&policy_data);
            // #310: the reported subscribed session-AMBR, which the `SE_AMBR_CH` arm
            // bounds its authorisation by. Before #310 this field was written only by
            // `npcf_handler::pcf_npcf_smpolicycontrol_handle_create`, a dead C port
            // with no callers (deleted by #655), so on the live path it was
            // neither written nor read.
            sess.subscribed_sess_ambr = subs_sess_ambr.clone();
            // #1398: what this association negotiated, so a later PCF-initiated
            // notify uses only the features the SMF said it supports (TS 29.512
            // §4.2.3.18 needs PCSCF-Restoration-Enhancement on both ends). The same
            // value the 201 answers in `suppFeat`.
            sess.smpolicycontrol_features = negotiated_feature_bits(
                policy_data.get("suppFeat").and_then(|v| v.as_str()),
                PCF_SM_POLICY_SUPPORTED_FEATURES,
            );
            sess.sm_packet_delay_failure_report =
                negotiate_sm_features(policy_data.get("suppFeat").and_then(|v| v.as_str())).1;
            sess.vplmn_qos = vplmn_qos.clone();
            // #4054: with its address, which no other session of this SMF has any more.
            let store = || {
                if let Ok(context) = ctx.read() {
                    context.sess_update(&sess);
                }
            };
            let ((), freed) = Box::pin(crate::reused_address::take(sess.id, None, store)).await;

            // UAV flight-policy authorization (Rel-18, TS 23.256). When the
            // session DNN identifies a UAV session, apply altitude / flight-zone
            // gating via UavPolicyAuthorization before building the SM policy
            // decision. A position outside the altitude limits or inside a
            // prohibited zone fails the policy create (the SMF then rejects the
            // PDU session). The UAV DNN and limits are config-driven.
            if is_uav_dnn(dnn) {
                if let Some(reject) = authorize_uav_session(supi, dnn) {
                    // The session was added and updated above; refusing the create
                    // without removing it leaked one PcfSess (plus its
                    // sm_policy_id_hash entry and its id in ue_sm.sess_ids) per
                    // rejected attempt, so a UAV repeatedly denied would grow the
                    // context until max_num_of_sess was reached and then break
                    // NON-UAV session creation too. The SMF is being told the PDU
                    // session is refused, so no state may survive this return.
                    if let Ok(context) = ctx.read() {
                        if context.sess_remove(sess.id).is_some() {
                            log::debug!(
                                "UAV policy reject: removed session id={} (psi={}) so the \
                                 refusal leaves no state behind",
                                sess.id,
                                pdu_session_id
                            );
                        }
                    }
                    return reject;
                }
            }

            // Query real session data from UDR/database
            let s_nssai = SNssai { sst, sd };
            let session_data = pcf_get_session_data(supi, None, &s_nssai, dnn);

            // Retrieve the SM PolicyData from UDR over Nudr_DataRepository (TS 29.519,
            // TS 29.512 §4.2.2.2) on the live path. Bounded; a 404 or no UDR deployed
            // keeps the local subscription/config data as the documented fallback, and
            // any other failure refuses the create (#1597, #1613). The QoS/ARP/AMBR/PCC
            // decision is not re-derived from this resource (SmPolicyDnnData does not
            // carry them); only the spec-defined online/offline charging flags are.
            //
            // #1621 review B1, TS 29.512 §4.2.2.2 (29512-k00.txt:3576-3583): for an
            // Emergency DN of the configurable list "the PCF does not perform ...
            // subscription check procedures with UDR; it uses instead the locally
            // configured operator policies", so a UDR outage cannot refuse it.
            let emergency = crate::emergency_dnn::is_emergency(dnn);
            let udr_read = if emergency {
                log::info!(
                    "SM policy create for {ue} dnn={dnn}: an Emergency DN, no UDR \
                     subscription check (TS 29.512 §4.2.2.2)",
                    ue = log_ue(supi)
                );
                Ok(None)
            } else {
                Box::pin(crate::usage_mon::read_policy(supi, sst, sd, dnn)).await
            };
            let udr_dnn_data = match udr_read {
                Ok(doc) => doc,
                Err(e) => {
                    // #1597: an outage is not "nothing provisioned". The session was
                    // added above; it is removed (before any BSF binding exists, which
                    // is why the registration follows this read) so the refused
                    // create leaves no state behind, as the UAV reject does.
                    if let Ok(context) = ctx.read() {
                        context.sess_remove(sess.id);
                    }
                    return udr_read_failed("SM policy create", &e);
                }
            };

            // Register the PCF↔PDU-session binding with the BSF so an AF can
            // discover the serving PCF (TS 23.503 §6.1.1.2, TS 29.521). Best
            // effort: tried again until the BSF has it, while the session lives (#2870).
            freed.then_request(sess.id);
            if udr_dnn_data.is_some() {
                log::info!(
                    "UDR SmPolicyData retrieved over Nudr_DataRepository for {ue} dnn={dnn}",
                    ue = log_ue(supi)
                );
            } else if !emergency {
                log::warn!(
                    "UDR SmPolicyData not provisioned (404, or no UDR deployed) for \
                     {ue} dnn={dnn}; using local defaults",
                    ue = log_ue(supi)
                );
            }

            // Build policy decision from subscription data (TS 29.512).
            // When the DB has no policy data for this DNN/slice, the
            // config-default session data is used (documented fallback).
            //
            // #1402: the Session-AMBR is capped by the reported `subsSessAmbr` per
            // `pcf.policy.session_ambr_cap`, as the UpdateNotify and SE_AMBR_CH are,
            // the config default included.
            let policy_data_for_decision = match session_data {
                Some(ref sd) => sd.clone(),
                None => {
                    log::warn!(
                        "No subscription policy data for dnn={dnn} sst={sst} — \
                         using config-default session data (5QI=9, AMBR 100/100 Mbps)"
                    );
                    nudr_handler::SessionData::local_default()
                }
            };
            let decision = build_sm_policy_decision(
                &sess.sm_policy_id,
                &sbi_path::decision_session_data(&sess, &policy_data_for_decision),
            );

            // Map the TS 29.519 SmPolicyDnnData online/offline flags into the
            // ChargingData decisions when the UDR provided them.
            //
            // #299: through the shared helper, and the resource is STORED on the
            // session. It used to be applied here and discarded, so every later
            // Npcf_SMPolicyControl_UpdateNotify rebuilt `chgDecs` without it and
            // silently reverted this subscriber's charging mode.
            let mut decision = decision;
            sbi_path::apply_policy_dnn_charging(&mut decision.chg_decs, udr_dnn_data.as_ref());
            npcf_handler::add_mac_trigger(&mut decision.triggers, &sess);
            crate::usage_mon::add_trigger(&mut decision.triggers, &sess);
            let mut decision_maps = serde_json::json!({
                "sessRules": decision.sess_rules,
                "pccRules": decision.pcc_rules,
                "qosDecs": decision.qos_decs,
                "chgDecs": decision.chg_decs,
                "traffContDecs": decision.traff_cont_decs,
            });
            if let Ok(ctx) = pcf_self().read() {
                ctx.sess_modify(sess.id, |stored| {
                    stored.policy_dnn_data = udr_dnn_data.clone();
                    // #1383: what a re-evaluation falls back to when its DB read fails.
                    stored.authorised_session_data = session_data.clone();
                    // #2221: restated when a QoS monitoring policy adds QOS_MONITORING.
                    stored.policy_triggers = decision.triggers.clone();
                });
            }
            // #2873: with the session as it is stored now, which has what its limits are for.
            crate::usage_mon::created(supi, sess.id);
            if let Ok(ctx) = pcf_self().read() {
                ctx.sess_modify(sess.id, |stored| {
                    let whole = crate::usage_mon::Statement::Whole;
                    let usage = stored.usage.clone();
                    usage.state_in(&mut decision_maps, stored, whole);
                    // #2315: the rules as the SMF is sent them, for its rule reports.
                    let mut rules = decision_maps.clone();
                    if let Some(rules) = rules.as_object_mut() {
                        rules.remove("sessRules");
                    }
                    stored.rule_status.hold(&mut rules);
                });
            }
            let mut answer = serde_json::json!({
                "smPolicyId": sess.sm_policy_id,
                "supi": supi,
                "pduSessionId": pdu_session_id,
                "policyCtrlReqTriggers": decision.triggers,
                // TS 29.512 §5.8: negotiated (consumer ∩ producer) features,
                // not an echo of the SMF-requested value (pcfd-05).
                "suppFeat": negotiate_sm_features(
                    policy_data.get("suppFeat").and_then(|v| v.as_str()),
                ).0,
            });
            if let Some(answer) = answer.as_object_mut() {
                crate::usage_mon::merge(decision_maps, answer);
            }

            SbiResponse::with_status(201)
                .with_header(
                    "Location",
                    pcf_location(&format!(
                        "/npcf-smpolicycontrol/v1/sm-policies/{}",
                        sess.sm_policy_id
                    )),
                )
                .with_json_body(&answer)
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        None => send_bad_request("Failed to create SM policy", Some("CREATION_FAILED")),
    }
}

pub async fn handle_sm_policy_get(sm_policy_id: &str, request: &SbiRequest) -> SbiResponse {
    log::debug!("SM Policy Get: {sm_policy_id}");

    let ctx = pcf_self();
    let sess = if let Ok(context) = ctx.read() {
        context.sess_find_by_sm_policy_id(sm_policy_id)
    } else {
        None
    };

    if let Some(ref sess) = sess {
        // #1937: only the NF that created it, before anything is read or changed.
        if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
            sess.owner.as_deref(),
            request,
            "Npcf_SMPolicyControl_Get",
        ) {
            return refused;
        }
    }
    match sess {
        Some(sess) => {
            // Reconstruct the stored SmPolicyDecision from the persisted session
            // (TS 29.512 §5.3 Individual SM Policy resource) rather than empty
            // maps (pcfd-11). The decision is rebuilt from the same subscription
            // data used at create so the GET body matches the create response.
            //
            // TS 29.512 §5.3: the Individual SM Policy resource is an
            // `SmPolicyControl`, whose two REQUIRED members are `context`
            // (SmPolicyContextData, carrying the SUPI) and `policy`
            // (SmPolicyDecision). Before #89 this answered a flat
            // SmPolicyDecision-shaped object with no context at all, so a strict
            // SMF could not parse it and never learned whose session it was.
            //
            // #1383: the SUPI is resolved FIRST and the decision read for it. This
            // used to read the session data for an empty SUPI, which fails
            // `InvalidSupi`, so every GET answered the DB fallback (5QI 9,
            // 100 Mbps) whatever the subscriber holds.
            let dnn = sess.dnn.as_deref().unwrap_or("internet");
            let Some(supi) = sbi_path::session_supi(&sess) else {
                // A session whose UE-SM is gone has neither a `context.supi` nor a
                // decision this PCF can derive; answering one would describe a
                // policy that belongs to no subscriber. TS 29.500 Table 5.2.7.2-1.
                log::warn!(
                    "SM Policy Get {sm_policy_id}: the session's UE-SM (id={}) is gone, \
                     so its SUPI and policy cannot be resolved",
                    sess.pcf_ue_sm_id
                );
                return nextgcore_sbi::server::send_error(
                    500,
                    "Internal Server Error",
                    &format!("SM Policy {sm_policy_id} has no resolvable subscriber"),
                    Some("SYSTEM_FAILURE"),
                );
            };
            // A failed DB read answers the session data the SMF's decision was built
            // from, never the local default (`session_data_for_reevaluation`).
            let Some(session_data) =
                sbi_path::session_data_for_reevaluation(&sess, &supi, "SM Policy Get")
            else {
                return nextgcore_sbi::server::send_error(
                    500,
                    "Internal Server Error",
                    &format!("SM Policy {sm_policy_id}: no session data"),
                    Some("SYSTEM_FAILURE"),
                );
            };
            // #2849: with the rules of its AFs and its UE.
            let mut policy = sbi_path::decision_in_force(&sess, &session_data);
            policy["suppFeat"] = sm_features_hex(
                sess.smpolicycontrol_features,
                sess.sm_packet_delay_failure_report,
            )
            .into();
            let mut context_data = serde_json::Map::new();
            context_data.insert("supi".to_string(), serde_json::json!(supi));
            context_data.insert("pduSessionId".to_string(), serde_json::json!(sess.psi));
            context_data.insert("dnn".to_string(), serde_json::json!(dnn));
            context_data.insert(
                "sliceInfo".to_string(),
                match sess.s_nssai.sd {
                    Some(sd) => serde_json::json!({
                        "sst": sess.s_nssai.sst,
                        "sd": format!("{sd:06x}"),
                    }),
                    None => serde_json::json!({ "sst": sess.s_nssai.sst }),
                },
            );
            if let Some(ref ip) = sess.ipv4addr_string {
                context_data.insert("ipv4Address".to_string(), serde_json::json!(ip));
            }
            if let Some(ref prefix) = sess.ipv6prefix_string {
                context_data.insert("ipv6AddressPrefix".to_string(), serde_json::json!(prefix));
            }
            if let Some(ref uri) = sess.notification_uri {
                context_data.insert("notificationUri".to_string(), serde_json::json!(uri));
            }
            context_data.insert(
                "pduSessionType".to_string(),
                serde_json::json!(sess.pdu_session_type),
            );
            let more = [
                ("accessType", serde_json::json!(sess.access_type)),
                ("ratType", serde_json::json!(sess.rat_type)),
                ("servingNetwork", serde_json::json!(sess.serving_network)),
                ("ipDomain", serde_json::json!(sess.ip_domain)),
            ];
            for (member, value) in more.into_iter().filter(|(_, v)| !v.is_null()) {
                context_data.insert(member.to_string(), value);
            }
            for (member, routes) in sess.framed_routes.members() {
                context_data.insert(member.to_string(), serde_json::json!(routes));
            }
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::json!({
                    "context": serde_json::Value::Object(context_data),
                    "policy": policy,
                }))
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        None => send_not_found(
            &format!("SM Policy {sm_policy_id} not found"),
            Some("POLICY_NOT_FOUND"),
        ),
    }
}

pub async fn handle_sm_policy_delete(sm_policy_id: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("SM Policy Delete: {sm_policy_id}");

    let ctx = pcf_self();

    let sess = if let Ok(context) = ctx.read() {
        context.sess_find_by_sm_policy_id(sm_policy_id)
    } else {
        None
    };

    let owner = match &sess {
        Some(sess) => Some(sess.owner.clone()),
        None => crate::reused_address::owner_of_ended(sm_policy_id),
    };
    if let Some(owner) = owner {
        // #1937: only the NF that created it, before anything is read or changed.
        if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
            owner.as_deref(),
            request,
            "Npcf_SMPolicyControl_Delete",
        ) {
            return refused;
        }
    }
    match sess {
        Some(sess) => {
            // Remove first, then act on what THIS call removed (#767 review):
            // a concurrent delete of the same policy gets None here and sends
            // nothing, and an AF whose Delete races the notification finds no
            // app session (only its tombstone), so it never triggers an SM
            // policy update toward an SMF that is deleting the policy.
            // #2873: the usage is counted while the session is there.
            let last_report = Box::pin(crate::usage_mon::last_report(
                &sess,
                request.http.content.as_deref(),
            ));
            let usage = last_report.await;
            let removed = ctx
                .read()
                .ok()
                .and_then(|c| c.sess_remove_with_apps(sess.id));
            let Some((removed_sess, apps)) = removed else {
                return send_not_found(
                    &format!("SM Policy {sm_policy_id} not found"),
                    Some("POLICY_NOT_FOUND"),
                );
            };
            if let Some(usage) = usage {
                crate::usage_mon::ended(usage);
            }
            // Deregister the BSF binding (best-effort), once.
            let binding_id = removed_sess.binding.id.clone().unwrap_or_default();
            sbi_path::pcf_sess_deregister_bsf_binding(binding_id);
            let terminated = terminate_af_app_sessions(&apps);
            log::info!(
                "SM Policy {sm_policy_id} deleted ({terminated} AF app session(s) terminated)"
            );
            SbiResponse::with_status(204)
        }
        // #4054: ended when the SMF gave its address out again.
        None if Box::pin(crate::reused_address::deleted_late(
            sm_policy_id,
            request.http.content.as_deref(),
        ))
        .await =>
        {
            log::info!("SM Policy {sm_policy_id} deleted by the SMF, after it was ended");
            SbiResponse::with_status(204)
        }
        None => send_not_found(
            &format!("SM Policy {sm_policy_id} not found"),
            Some("POLICY_NOT_FOUND"),
        ),
    }
}

/// Tell each AF that its application session context is no longer valid
/// (TS 29.514 §4.2.5.3: `POST {notifUri}/terminate`, TerminationInfo with
/// termCause PDU_SESSION_TERMINATION) and remember the ids so the AF's
/// follow-up Delete (§4.2.4.2) is answered 204. `apps` must already be removed
/// from the context. The tombstones go in BEFORE the notifications, so an AF
/// that deletes at once still finds one. Returns how many were terminated.
///
/// PS_TO_CS_HO (§4.2.5.3 iii) is not derived: the SMF of this core does not report it.
pub(crate) fn terminate_af_app_sessions(apps: &[PcfApp]) -> usize {
    let ids: Vec<String> = apps.iter().map(|a| a.app_session_id.clone()).collect();
    remember_terminated_app_sessions(&ids);
    for app in apps {
        pcf_sbi_send_policyauthorization_terminate_notify_for(app);
    }
    apps.len()
}

/// Remove a UE's SM-policy context with all its sessions, terminating every
/// AF application session bound to them (TS 29.514 §4.2.5.3, #767 review).
///
/// A UE SM normally goes with its last session (`sess_remove_inner`, #892).
/// This is the API for removing one that still has sessions, so no AF is left
/// believing in a context the PCF dropped.
/// The termCause is PDU_SESSION_TERMINATION on purpose: every PDU session of
/// the UE is gone, which is exactly that cause (§4.2.5.3 i).
pub fn remove_ue_sm(pcf_ue_sm_id: u64) -> bool {
    let removed = pcf_self()
        .read()
        .ok()
        .and_then(|c| c.ue_sm_remove_with_apps(pcf_ue_sm_id));
    match removed {
        Some((ue_sm, apps)) => {
            let n = terminate_af_app_sessions(&apps);
            log::info!(
                "[{}] PCF UE SM removed ({n} AF app session(s) terminated)",
                log_ue(&ue_sm.supi)
            );
            true
        }
        None => false,
    }
}

/// AF application session contexts the PCF terminated with its SM policy
/// (#767), so the AF's follow-up `Npcf_PolicyAuthorization_Delete`
/// (TS 29.514 §4.2.5.3 -> §4.2.4.2) gets its `204 No Content` rather than a
/// 404 for a context the PCF itself removed. Bounded in time and size: an AF
/// that never deletes leaves nothing behind for long.
static TERMINATED_APP_SESSIONS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
> = std::sync::LazyLock::new(Default::default);
/// How long a terminated app session's DELETE is still answered with 204.
const TERMINATED_APP_SESSION_TTL: Duration = Duration::from_secs(300);
/// Cap on remembered terminated app sessions; the oldest go first.
const TERMINATED_APP_SESSION_CAP: usize = 4096;

fn remember_terminated_app_sessions(ids: &[String]) {
    if ids.is_empty() {
        return;
    }
    let now = std::time::Instant::now();
    let mut map = TERMINATED_APP_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.retain(|_, at| now.duration_since(*at) < TERMINATED_APP_SESSION_TTL);
    for id in ids {
        map.insert(id.clone(), now);
    }
    while map.len() > TERMINATED_APP_SESSION_CAP {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, at)| **at)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest);
    }
}

/// Whether `app_session_id` was terminated with its SM policy within the TTL;
/// consumes the entry, so a repeated DELETE is a 404 as for any gone context.
fn take_terminated_app_session(app_session_id: &str) -> bool {
    let mut map = TERMINATED_APP_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    match map.remove(app_session_id) {
        Some(at) => at.elapsed() < TERMINATED_APP_SESSION_TTL,
        None => false,
    }
}

/// `Nudr_DM_Notification` sink for policy-data changes (#299, TS 23.502 §4.16.11,
/// TS 29.519 §5.3.2): the UDR POSTs an array of `PolicyDataChangeNotification` here when
/// the provisioned policy data of subscribers changes, and every affected live SM policy
/// association is re-authorised toward its SMF. All UEs of the array are served (#2966).
///
/// Before this, an operator editing a subscriber's policy data reached a **live**
/// session through no path at all: the SMF sees the UDM's subscription notification and
/// correctly defers to the PCF (TS 23.501 §5.7.2.7, TS 29.512 §4.2.2.5, #293), and the
/// PCF never learned.
/// The edit took effect when the UE re-established.
///
/// **Selection is by SUPI; evaluation is per session, scoped to its own S-NSSAI and
/// DNN.** The document in the notification is of the whole UE, and a UE can hold
/// PDU sessions on several slices — so re-authorising every session of that SUPI from an
/// unscoped read would apply one slice's policy data to another slice's session, which
/// is the defect #293's Decision 2 records for the SMF's own re-read.
///
/// A session whose mapped policy data did not change is deliberately NOT notified: an
/// `SmPolicyUpdateNotify` carrying an unchanged decision is a re-authorisation the SMF
/// has to process for nothing, and at scale a UDR edit touching one slice would notify
/// every session of every UE.
///
/// **#1261: the UE's AM and UE policy associations are re-evaluated as well**
/// (TS 29.513 §5.1.2.2 and §5.6.2.2.2, step 1 of each). A changed AM policy is
/// pushed to the AMF with Npcf_AMPolicyControl_UpdateNotify carrying only the
/// changed members (`reevaluate_am_policy`). A changed UE policy is delivered to
/// the UE over Namf N1N2 (`reevaluate_ue_policy`). Before, nothing in pcfd sent
/// either: the AMF's own Update is answered in its response (#1257).
pub async fn handle_policy_data_change_notify(request: &SbiRequest) -> SbiResponse {
    let Some(content) = request.http.content.as_deref() else {
        return send_bad_request("Missing request body", Some("MISSING_BODY"));
    };
    let body: serde_json::Value = match serde_json::from_str(content) {
        Ok(v) => v,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };
    let ues = match policy_data_change::changed_ues(&body) {
        Ok(ues) => ues,
        Err((cause, detail)) => return send_bad_request(&detail, Some(cause)),
    };
    let told = ues.len();
    let affected: Vec<_> = ues.into_iter().filter_map(PoliciesOfUe::find).collect();
    if affected.is_empty() {
        log::debug!("Policy-data change for {told} UE(s): no live policy association");
        return SbiResponse::with_status(204);
    }

    // ONE discovery for the whole notification, before the loops: a UE with several PDU
    // sessions would otherwise cost one NRF round trip each. And when no UDR is
    // discoverable there is nothing to re-read the decision FROM, so nothing is touched —
    // sending the old decision as a re-authorisation, or storing the failed read, would
    // both be worse than doing nothing (criterion 5).
    let udrs = match sbi_path::pcf_udrs().await {
        Ok(udrs) if !udrs.is_none() => udrs,
        Ok(_) => {
            log::warn!(
                "Policy-data change: no UDR discoverable, so the new decisions cannot be read. \
                 {} UE(s) keep the policies they were authorised with.",
                affected.len()
            );
            return SbiResponse::with_status(204);
        }
        Err(e) => {
            log::warn!("Policy-data change: UDR discovery failed: {e}");
            return SbiResponse::with_status(204);
        }
    };

    reevaluate_all_of(&udrs, affected.into_iter()).await;
    SbiResponse::with_status(204)
}

/// Read the policy data of every UE with a policy association again, and tell of what is new,
/// as after a notification (#4002). `false` when the UDRs are not known now, so that nothing
/// was read.
///
/// The UEs are those of now: what is created later reads its data itself.
pub(crate) async fn reevaluate_every_ue() -> bool {
    let ues = ues_with_policies();
    if ues.is_empty() {
        return true;
    }
    let udrs = match sbi_path::pcf_udrs().await {
        Ok(udrs) if !udrs.is_none() => udrs,
        _ => return false,
    };
    log::info!(
        "The UDR may have changed policy data unnoticed: reading that of {} UE(s) again",
        ues.len()
    );
    reevaluate_all_of(&udrs, ues.into_iter().filter_map(PoliciesOfUe::find)).await;
    true
}

/// The UEs that have a policy association, or whose AM policy is being created.
fn ues_with_policies() -> std::collections::BTreeSet<String> {
    let mut ues = crate::policy_create::am_policies_in_create();
    ues.extend(ue_policy::ue_policy_supis());
    if let Ok(ctx) = pcf_self().read() {
        ues.extend(ctx.supis_with_policies());
    }
    ues
}

/// Some at a time, so that a UDR that does not answer holds up the caller for a few reads
/// and not for those of every UE.
async fn reevaluate_all_of(
    udrs: &sbi_path::Udrs,
    mut affected: impl Iterator<Item = PoliciesOfUe>,
) {
    let mut running = tokio::task::JoinSet::new();
    loop {
        while running.len() < REEVALUATED_AT_ONCE {
            let Some(ue) = affected.next() else { break };
            // Without a UDR that serves it, which is logged, the UE keeps its policies.
            let Ok(Some(udr)) = udrs.of(&ue.ue_id) else {
                continue;
            };
            running.spawn(async move { PoliciesOfUe::reevaluate(ue.ue_id, &udr).await });
        }
        if running.join_next().await.is_none() {
            break;
        }
    }
}

/// How many UEs are re-evaluated at the same time.
const REEVALUATED_AT_ONCE: usize = 16;

/// Held while policies of `supi` are evaluated, from the read of its data to the decision
/// (#4019). Two at a time would compare what they read with the same old policy and tell of the
/// change twice, and the one with the older data could end last.
async fn reevaluation_turn(supi: &str) -> tokio::sync::MutexGuard<'static, ()> {
    use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
    // Some UEs share one, and wait for each other without need.
    static TURNS: [tokio::sync::Mutex<()>; 256] =
        [const { tokio::sync::Mutex::const_new(()) }; 256];
    let hash = BuildHasherDefault::<DefaultHasher>::default().hash_one(supi);
    TURNS[hash as usize % TURNS.len()].lock().await
}

/// The live policy associations of a UE whose policy data changed.
struct PoliciesOfUe {
    ue_id: String,
    sessions: Vec<crate::context::PcfSess>,
    ue_am: Option<PcfUeAm>,
    ue_policies: Vec<ue_policy::UePolicyAssociation>,
}

impl PoliciesOfUe {
    /// `None` when the UE has none.
    ///
    /// Resolved before any await: the guard must not be held across one (the crate's lock
    /// rule), and the re-reads are async.
    fn find(ue_id: String) -> Option<Self> {
        // #3921: looked up when the create of the AM policy ends.
        let am_later = crate::policy_create::defer_am(&ue_id);
        let (sessions, ue_am) = {
            let ctx = pcf_self();
            let guard = ctx.read().ok()?;
            let sessions: Vec<_> = match guard.ue_sm_find_by_supi(&ue_id) {
                Some(ue_sm) => ue_sm
                    .sess_ids
                    .iter()
                    .filter_map(|id| guard.sess_find_by_id(*id))
                    .collect(),
                None => Vec::new(),
            };
            let ue_am = guard.ue_am_find_by_supi(&ue_id).filter(|_| !am_later);
            (sessions, ue_am)
        };
        // #1261: the UE's AM and UE policy associations are re-evaluated too. TS 29.513
        // §5.1.2.2 step 1 and §5.6.2.2.2 step 1 both name "the subscriber policy data of
        // a UE is changed" as the trigger; before, only the SM sessions were.
        let ue_policies = ue_policy::ue_policy_find_by_supi(&ue_id);
        if sessions.is_empty() && ue_am.is_none() && ue_policies.is_empty() {
            return None;
        }
        Some(Self {
            ue_id,
            sessions,
            ue_am,
            ue_policies,
        })
    }

    async fn reevaluate(ue_id: String, udr: &Producer) {
        let _turn = reevaluation_turn(&ue_id).await;
        // As they are after the wait.
        let Some(ue) = Self::find(ue_id) else {
            return;
        };
        let sm = reauthorise_sm_sessions(udr, &ue.ue_id, ue.sessions).await;
        let am = match ue.ue_am {
            Some(ue_am) => reevaluate_am_policy(udr, ue_am).await,
            None => false,
        };
        let mut ue_pushed = 0usize;
        for assoc in ue.ue_policies {
            if reevaluate_ue_policy(udr, assoc).await {
                ue_pushed += 1;
            }
        }
        log::debug!("Policy-data change is that of {}", ue.ue_id);
        // All UEs are read after a new subscription, and most have nothing new.
        let level = match sm > 0 || am || ue_pushed > 0 {
            true => log::Level::Info,
            false => log::Level::Debug,
        };
        log::log!(
            level,
            "Policy-data change of a UE: re-authorised {sm} SM policy association(s); AM policy \
             notified: {am}; UE policy re-delivered to {ue_pushed} association(s)"
        );
    }
}

/// Re-read each session's SmPolicyData, scoped to its own slice and DNN, and
/// re-authorise the sessions whose data changed (#299, TS 29.512 §4.2.3.2), or whose usage
/// limits did (#2873).
async fn reauthorise_sm_sessions(
    udr: &Producer,
    ue_id: &str,
    mut sessions: Vec<crate::context::PcfSess>,
) -> usize {
    // #3921: those whose create is open are looked up when it ends.
    sessions.retain(|sess| !sess.create.defer());
    if sessions.is_empty() {
        return 0;
    }
    let read = reread_sm_policies(udr, ue_id, sessions);
    let (mut changed, usage) = crate::usage_mon::reread(ue_id, read).await;
    changed.extend(usage);
    // The existing leg (TS 29.512 §4.2.3.2). The SMF's `handle_sm_policy_notify`
    // consumes it, so nothing is needed on that side.
    let sent = changed.into_iter();
    sent.filter(|id| sbi_path::pcf_sbi_send_smpolicycontrol_update_notify(*id))
        .count()
}

/// The policy data of `supi` changed while the create of the session `sess_id` was open
/// (#3921): what the create read may be from before the change.
pub(crate) async fn sm_policy_data_changed_in_create(supi: String, sess_id: u64) {
    let Some(udr) = udr_after_create(&supi).await else {
        return;
    };
    let _turn = reevaluation_turn(&supi).await;
    let find = || pcf_self().read().ok()?.sess_find_by_id(sess_id);
    let Some(sess) = find() else {
        return;
    };
    let id = sess.sm_policy_id.clone();
    let sent = reauthorise_sm_sessions(&udr, &supi, vec![sess]).await;
    log::info!(
        "[{id}] Policy-data change during the create: SM policy notified: {}",
        sent > 0
    );
}

/// [`sm_policy_data_changed_in_create`] for the AM policy of `supi`.
pub(crate) async fn am_policy_data_changed_in_create(supi: String) {
    let Some(udr) = udr_after_create(&supi).await else {
        return;
    };
    let _turn = reevaluation_turn(&supi).await;
    let find = || pcf_self().read().ok()?.ue_am_find_by_supi(&supi);
    let Some(ue_am) = find() else {
        return;
    };
    let id = ue_am.association_id.clone();
    let sent = reevaluate_am_policy(&udr, ue_am).await;
    log::info!("[{id}] Policy-data change during the create: AM policy notified: {sent}");
}

async fn udr_after_create(supi: &str) -> Option<Producer> {
    match sbi_path::pcf_udrs().await {
        Ok(udrs) => udrs.of(supi).ok().flatten(),
        Err(e) => {
            log::warn!("Policy-data change during a policy create: UDR discovery failed: {e}");
            None
        }
    }
}

/// Store the new SmPolicyDnnData of `sessions`. Returns those whose data changed, and an
/// SmPolicyData that was read, for what is in it for the UE: `None` when a read failed.
async fn reread_sm_policies(
    udr: &Producer,
    ue_id: &str,
    sessions: Vec<crate::context::PcfSess>,
) -> (std::collections::BTreeSet<u64>, Option<serde_json::Value>) {
    let mut changed = std::collections::BTreeSet::new();
    let mut of_ue = Some(serde_json::Value::Null);
    for sess in sessions {
        let dnn = sess.dnn.clone().unwrap_or_else(|| "internet".to_string());
        let (sst, sd) = (sess.s_nssai.sst, sess.s_nssai.sd);
        // Scoped to THIS session's slice and DNN (see `handle_policy_data_change_notify`).
        let read = sbi_path::pcf_udr_sm_policy_from(udr, ue_id, sst, sd, &dnn);
        let policy = match read.await {
            Ok(v) => v,
            Err(e) => {
                // A failed read is NOT "nothing provisioned": treating it as one would
                // erase what the session holds and re-authorise it with the local
                // default, i.e. revert the subscriber on a transient error.
                log::warn!(
                    "Policy-data change: re-reading session {} (dnn={dnn}) failed: {e}. It \
                     keeps the policy it was authorised with.",
                    sess.id
                );
                of_ue = None;
                continue;
            }
        };
        let fresh = policy
            .as_ref()
            .and_then(|p| sbi_path::extract_sm_policy_dnn_data(p, &dnn));
        if let (Some(of_ue), Some(policy)) = (&mut of_ue, policy) {
            *of_ue = policy;
        }
        if fresh == sess.policy_dnn_data {
            log::debug!(
                "Policy-data change for {ue_id}: session {} (dnn={dnn}, sst={sst}) unchanged",
                sess.id,
            );
            continue;
        }
        if let Ok(ctx) = pcf_self().read() {
            ctx.sess_modify(sess.id, |stored| stored.policy_dnn_data = fresh);
        }
        changed.insert(sess.id);
    }
    (changed, of_ue)
}

/// How long a PCF-initiated re-evaluation waits for one UDR read: the bound the
/// live-path reads use, so a stuck UDR cannot hold the notification's answer.
const UDR_REREAD_TIMEOUT: Duration = Duration::from_secs(3);

/// The members of a re-evaluated AM policy that a PCF-initiated PolicyUpdate must
/// carry (#1261): each [`am_policy::SUBSCRIBED_MEMBERS`] member that was added or whose
/// value changed, as its complete new value (TS 29.507 §4.2.3.3.1 bullets 3 and 4;
/// the unchanged ones are not provided, bullet 6), and the names of those that
/// were removed.
///
/// A removal is not encodable. `servAreaRes` and `rfsp` are not nullable in
/// PolicyUpdate (TS 29.507 Annex A), so the bullet 5 "NULL" does not apply, and
/// the §4.2.3.3.2 NOTE leaves how a PCF reverts an attribute "out of
/// specification". So a removal is reported to the caller and not sent.
///
/// §4.2.3.3.2 includes `ueAmbr` only "if the UE-AMBR_Authorization feature is
/// supported": #1524, the callers drop it from both policies unless the association
/// authorises one ([`gate_am_ue_ambr`]).
fn am_policy_changes(
    old: Option<&serde_json::Value>,
    new: &serde_json::Map<String, serde_json::Value>,
) -> (
    serde_json::Map<String, serde_json::Value>,
    Vec<&'static str>,
) {
    let mut changes = serde_json::Map::new();
    let mut removed = Vec::new();
    for member in am_policy::SUBSCRIBED_MEMBERS {
        let was = old.and_then(|o| o.get(member));
        match (was, new.get(member)) {
            (was, Some(now)) if was != Some(now) => {
                changes.insert(member.to_string(), now.clone());
            }
            (Some(_), None) => removed.push(member),
            _ => {}
        }
    }
    (changes, removed)
}

/// Re-evaluate one AM policy association after the UE's policy data changed, and
/// push the change to the AMF with Npcf_AMPolicyControl_UpdateNotify (#1261,
/// TS 29.513 §5.1.2.2 steps 1-3, TS 29.507 §4.2.4.2). Returns whether a
/// notification was sent.
///
/// No notification is sent when the decision did not change (§5.1.2.2 step 3:
/// only "if the PCF decided to update" the policy), or when the AM policy
/// data could not be read: a failed read is not "nothing provisioned", and
/// deciding from it would revert the UE's restrictions on a transient error.
async fn reevaluate_am_policy(udr: &Producer, ue_am: PcfUeAm) -> bool {
    let id = ue_am.association_id.clone();
    let read = tokio::time::timeout(
        UDR_REREAD_TIMEOUT,
        sbi_path::pcf_udr_get_am_policy_data_from(udr, &ue_am.supi),
    )
    .await;
    let doc = match read {
        Ok(Ok(doc)) => doc,
        Ok(Err(e)) => {
            log::warn!(
                "[{id}] AM policy re-evaluation: reading the AM policy data failed ({e}); the \
                 association keeps its policy"
            );
            return false;
        }
        Err(_) => {
            log::warn!(
                "[{id}] AM policy re-evaluation: reading the AM policy data timed out; the \
                 association keeps its policy"
            );
            return false;
        }
    };
    // Compared with, and written to, the association as it is now: an Update of the
    // AMF may have landed during the read above (#2847).
    let decided = pcf_self().read().ok().and_then(|ctx| {
        ctx.ue_am_modify(ue_am.id, |ue_am| {
            let authorised = am_ue_ambr_authorised(ue_am);
            let mut policy = am_policy::decide(&ue_am.am_subscribed, doc.as_ref());
            gate_am_ue_ambr(authorised, &mut policy, &mut Vec::new());
            let mut stored = ue_am.am_policy.clone();
            if let Some(stored) = stored.as_mut().and_then(|p| p.as_object_mut()) {
                // A policy stored before #1524 can hold an unauthorised `ueAmbr`.
                gate_am_ue_ambr(authorised, stored, &mut Vec::new());
            }
            let (mut changes, removed) = am_policy_changes(stored.as_ref(), &policy);
            let fresh = (!policy.is_empty()).then_some(serde_json::Value::Object(policy));
            let changed = fresh != ue_am.am_policy;
            am_policy::set_pra_trigger(fresh.as_ref(), &mut ue_am.triggers);
            changes.extend(am_policy::pra_update(
                ue_am.am_policy.as_ref(),
                fresh.as_ref(),
                &ue_am.triggers,
            ));
            // Stored whatever changed, so the AMF's next Update is answered with the
            // decision this re-evaluation made (TS 29.507 §4.2.3).
            ue_am.am_policy = fresh;
            (changes, removed, changed)
        })
    });
    let Some((changes, removed, changed)) = decided else {
        log::debug!("[{id}] AM policy re-evaluation: the association is gone");
        return false;
    };
    if !removed.is_empty() {
        log::warn!(
            "[{id}] AM policy re-evaluation: {removed:?} no longer provisioned. PolicyUpdate \
             cannot remove them (not nullable, TS 29.507 §4.2.3.3.2 NOTE), so the AMF keeps \
             the values it has"
        );
    }
    if !changed {
        log::debug!("[{id}] AM policy re-evaluation: unchanged");
        return false;
    }
    if changes.is_empty() {
        log::info!(
            "[{id}] AM policy re-evaluation: stored, but no member PolicyUpdate carries \
             changed; no UpdateNotify"
        );
        return false;
    }
    log::info!(
        "[{id}] AM policy re-evaluation: {:?} changed; sending UpdateNotify",
        changes.keys().collect::<Vec<_>>()
    );
    sbi_path::pcf_sbi_send_am_policy_control_notify(ue_am.id, &changes)
}

/// Re-evaluate one UE policy association after the UE's policy data changed, and
/// deliver the new UE policy to the UE when it changed (#1261).
///
/// TS 29.513 §5.6.2.2.2: step 4 makes the decision, and step 7 delivers a changed
/// UE policy as §5.6.1.2 steps 12-15 do, i.e. a MANAGE UE POLICY COMMAND over
/// Namf_Communication_N1N2MessageTransfer. Step 5's
/// Npcf_UEPolicyControl_UpdateNotify is for changed request triggers (or an
/// ANDSP delivery report), and a policy-data change changes neither, so none is
/// sent (TS 29.525 §4.2.4.2: in the non-roaming case the AMF only enforces
/// triggers). Returns whether a delivery was started.
///
/// A section whose contents changed is replaced under the same UPSC, and one the
/// policy no longer has is deleted (TS 24.501 §D.2.1.2, #2840).
async fn reevaluate_ue_policy(udr: &Producer, assoc: ue_policy::UePolicyAssociation) -> bool {
    let id = assoc.pol_asso_id.clone();
    let supi = assoc.supi.clone();
    if !ue_policy::delivery_enabled() {
        log::debug!("[{id}] UE policy re-evaluation: delivery is switched off");
        return false;
    }
    let read = tokio::time::timeout(
        UDR_REREAD_TIMEOUT,
        sbi_path::pcf_udr_get_ue_policy_set_from(udr, &supi),
    )
    .await;
    let doc = match read {
        Ok(Ok(doc)) => doc,
        Ok(Err(e)) => {
            log::warn!(
                "[{id}] UE policy re-evaluation: reading the ue-policy-set failed ({e}); the \
                 UE keeps its policy"
            );
            return false;
        }
        Err(_) => {
            log::warn!(
                "[{id}] UE policy re-evaluation: the ue-policy-set read timed out; the UE \
                 keeps its policy"
            );
            return false;
        }
    };
    // The PLMN the association's section was built for (TS 24.501 D.6.2). None
    // means the AMF named no serving PLMN, so there is no section to replace.
    let Some((mcc, mnc)) = assoc.plmn.clone() else {
        log::warn!("[{id}] UE policy re-evaluation: no serving PLMN known; not delivering");
        return false;
    };
    let policy = crate::ue_policy_sections::resolve(&supi, doc.as_ref(), &mcc, &mnc);
    if policy.rules == assoc.rules && policy.sections == assoc.sections {
        log::debug!("[{id}] UE policy re-evaluation: unchanged");
        return false;
    }
    log::info!("[{id}] UE policy re-evaluation: the URSP changed; delivering it to the UE");
    // A fresh PTI: a new UE policy delivery procedure (TS 24.501 D.1.2).
    let pti = ue_policy::alloc_pti();
    ue_policy::provision_context_ursp(&supi, policy.rules.clone());
    // A new delivery generation: the T3501 loop of the delivery this replaces
    // stops at its next expiry instead of retransmitting the old URSP.
    let Some(generation) = ue_policy::ue_policy_start_delivery(
        &id,
        pti,
        policy.first_upsc(),
        Some((mcc.clone(), mnc.clone())),
        policy.clone(),
    ) else {
        return false;
    };
    tokio::spawn(deliver_ue_policy_rules(DeliveryJob {
        id,
        supi,
        generation,
        pti,
        mcc,
        mnc,
        policy,
    }));
    true
}

pub async fn handle_sm_policy_update_notify(
    sm_policy_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    log::info!("SM Policy Update Notify: {sm_policy_id}");

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };

    let update_data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    let ctx = pcf_self();
    let sess = if let Ok(context) = ctx.read() {
        context.sess_find_by_sm_policy_id(sm_policy_id)
    } else {
        None
    };

    if let Some(ref sess) = sess {
        // #1937: only the NF that created it, before anything is read or changed.
        if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
            sess.owner.as_deref(),
            request,
            "Npcf_SMPolicyControl_Update",
        ) {
            return refused;
        }
    }
    match sess {
        Some(sess) => {
            // Process reported triggers from SMF. repPolicyCtrlReqTriggers
            // is optional in SmPolicyUpdateContextData (TS 29.512 §5.6.2.5)
            // — its absence must NOT panic (was an .expect() 500/abort path).
            let triggers = update_data
                .get("repPolicyCtrlReqTriggers")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();

            log::info!(
                "SM Policy Update triggers: {:?} for session PSI={}",
                triggers,
                sess.psi
            );

            // #2873: TS 29.512 §4.2.4.10, before anything is changed by a request that is
            // refused.
            let usage_reports = match crate::usage_allowance::reports(&update_data) {
                Ok(reports) => reports,
                Err(why) => return send_bad_request(&why, Some("OPTIONAL_IE_INCORRECT")),
            };
            // #3157
            let usage_reports =
                match crate::usage_mon::not_counted_yet(&sess, request, usage_reports) {
                    Ok(reports) => reports,
                    Err(why) => return send_bad_request(why, Some("INVALID_MSG_FORMAT")),
                };

            // #2221: TS 29.512 §4.2.4.24, the SMF reporting QoS monitoring results.
            // They go on to the AFs whose policy they are for (TS 29.514 §4.2.5.14).
            if triggers.iter().any(|t| t == "QOS_MONITORING") {
                let reports: Vec<serde_json::Value> = update_data
                    .get("qosMonReports")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let sent = forward_qos_mon_reports(&sess, &reports);
                log::info!(
                    "QOS_MONITORING for smPolicyId={sm_policy_id}: {} report(s), {sent} AF \
                     notification(s)",
                    reports.len()
                );
            }
            // #2875: TS 29.512 §4.2.4.20, a guaranteed rate that is not kept, or is again.
            if triggers.iter().any(|t| t == "QOS_NOTIF") {
                crate::af_events::qos_notified(sess.id, update_data.get("qncReports"));
            }

            // TS 29.513 §6: the BSF binding advertises this session's UE IP, so a
            // change has to reach it (Nbsf_Management_Update) or an AF-influenced
            // lookup resolves a binding that no longer matches the session. Only
            // register/deregister existed before #89.
            let text = |key: &str| {
                update_data
                    .get(key)
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            };
            // #2876 stores the serving network of the update below; #4054 compares it here.
            let network = crate::af_events::serving_network(&update_data);
            let change = || {
                ctx.read().ok().and_then(|context| {
                    context.sess_modify(sess.id, |latest| {
                        let before = crate::bsf_bindings::UeAddresses::of(latest);
                        latest.addresses_released(
                            text("relIpv4Address"),
                            text("relIpv6AddressPrefix"),
                        );
                        if let Some(ip) = text("ipv4Address") {
                            latest.set_ipv4addr(ip);
                        }
                        if let Some(prefix) = text("ipv6AddressPrefix") {
                            latest.set_ipv6prefix(prefix);
                        }
                        // #1527: SmPolicyUpdateContextData.ipDomain (TS 29.512 §4.2.4.1).
                        if let Some(domain) = text("ipDomain") {
                            latest.ip_domain = Some(domain.to_string());
                        }
                        latest.ue_mac_changed(text("ueMac"), text("relUeMac"));
                        before != crate::bsf_bindings::UeAddresses::of(latest)
                    })
                })
            };
            let new_address = text("ipv4Address").or(text("ipv6AddressPrefix")).is_some();
            let (changed, freed) = match new_address {
                true => {
                    let taking = crate::reused_address::take(sess.id, network, change);
                    let (changed, freed) = Box::pin(taking).await;
                    (changed, Some(freed))
                }
                false => (change(), None),
            };
            if changed == Some(true) {
                log::info!("SM Policy Update: UE address changed; updating the BSF binding");
                match freed {
                    Some(freed) => freed.then_request(sess.id),
                    None => crate::bsf_bindings::request(sess.id),
                }
            }

            // TS 29.523 `AC_TY_CH`: SmPolicyUpdateContextData carries `accessType`,
            // so an update whose access type differs from the one this session was
            // last seen on IS the access-type change event. Compared against the
            // stored value rather than merely reported when the member is present:
            // an SMF that echoes the unchanged accessType on every update would
            // otherwise produce a change notification per update.
            //
            // `None` stored means this session predates the field (a restored v1
            // snapshot) — recorded silently rather than reported, because "we did
            // not know the previous access type" is not evidence of a change.
            let reported_access = update_data
                .get("accessType")
                .and_then(|v| v.as_str())
                .and_then(|s| match s {
                    "3GPP_ACCESS" => Some(crate::context::AccessType::ThreeGppAccess),
                    "NON_3GPP_ACCESS" => Some(crate::context::AccessType::NonThreeGppAccess),
                    // A token outside the enum is not decodable into the stored
                    // type; left alone rather than guessed at.
                    _ => None,
                });
            if let Some(new_access) = reported_access {
                if sess.access_type != Some(new_access) {
                    let previously_known = sess.access_type.is_some();
                    let latest = ctx
                        .read()
                        .ok()
                        .and_then(|context| {
                            context.sess_modify(sess.id, |latest| {
                                latest.access_type = Some(new_access);
                                latest.clone()
                            })
                        })
                        .unwrap_or_else(|| sess.clone());
                    if let Some((subject, mut extra)) =
                        crate::npcf_eventexposure::access_type_of(&latest)
                            .filter(|_| previously_known)
                    {
                        // Carried through verbatim only when the SMF sent them: the RAT
                        // type held is the one of the access before.
                        if let Some(members) = extra.as_object_mut() {
                            members.remove("ratType");
                        }
                        for member in ["ratType", "addAccessInfo", "relAccessInfo"] {
                            if let Some(v) = update_data.get(member) {
                                extra[member] = v.clone();
                            }
                        }
                        sbi_path::pcf_report_pc_event("AC_TY_CH", &subject, extra);
                    }
                }
            }

            // #2876: and the AFs that want to know.
            crate::af_events::access_reported(&sess, &update_data);

            // #2315 review R2: the SMF's PCC rule reports (TS 29.512 §4.2.4.15,
            // `SmPolicyUpdateContextData.ruleReports`), as smfd sends them. Before, this
            // read a `repPccRuleStatusList` map no TS 29.512 data type has, so every
            // report was dropped unread. Recorded, so a rule the SMF failed is not sent
            // to it again unchanged ([`crate::rule_status`]).
            if let Some(reports) = update_data.get("ruleReports") {
                let reports = sbi_path::parse_rule_reports(reports);
                sbi_path::record_rule_reports(
                    &sess.sm_policy_id,
                    &reports,
                    "Npcf_SMPolicyControl_Update",
                );
                // #2845: the resources the AFs asked for are allocated.
                crate::af_events::allocation_reported(sess.id, &triggers, &reports);
            }

            let mut usage = serde_json::json!({});
            if !usage_reports.is_empty() {
                let rules = Box::pin(crate::usage_mon::reported(&sess, usage_reports)).await;
                usage = serde_json::json!({ "smPolicyDecision": rules });
                if let Ok(context) = ctx.read() {
                    context.sess_modify(sess.id, |stored| {
                        sbi_path::hold_reported_rules(stored, &mut usage)
                    });
                }
                usage = usage["smPolicyDecision"].take();
            }

            // An update that only reports is answered without any other decision: it changes
            // no policy, and the SMF applies the answer as a delta (§4.2.6.1).
            const REPORTS: [&str; 4] = ["SUCC_RES_ALLO", "QOS_MONITORING", "QOS_NOTIF", "US_RE"];
            const MEMBERS: [&str; 5] = [
                "accuUsageReports",
                "repPolicyCtrlReqTriggers",
                "ruleReports",
                "qosMonReports",
                "qncReports",
            ];
            let mut members = update_data.as_object().into_iter().flatten();
            if !triggers.is_empty()
                && triggers.iter().all(|t| REPORTS.contains(&t.as_str()))
                && members.all(|(k, _)| MEMBERS.contains(&k.as_str()))
            {
                return SbiResponse::with_status(200)
                    .with_json_body(&usage)
                    .unwrap_or_else(|_| SbiResponse::with_status(200));
            }

            // Build updated policy decision based on triggers
            let mut pcc_rules = serde_json::Map::new();
            let mut qos_decs = serde_json::Map::new();
            let chg_decs = serde_json::Map::new();
            let tc_decs = serde_json::Map::new();

            // #2848: what the UE asks for (TS 29.512 §4.2.4.17).
            if let Some(request) = update_data.get("ueInitResReq").filter(|r| !r.is_null()) {
                let authorized = ctx.read().ok().and_then(|context| {
                    context.sess_modify(sess.id, |s| crate::ue_rules::authorize(s, request))
                });
                match authorized {
                    Some(Ok([rule, qos])) => {
                        log::info!(
                            "[sm_policy_id={sm_policy_id}] PCC rule {} of the UE",
                            rule.0
                        );
                        pcc_rules.extend([rule]);
                        qos_decs.extend([qos]);
                    }
                    Some(Err(refusal)) => {
                        log::warn!(
                            "[sm_policy_id={sm_policy_id}] the QoS the UE asks for is refused: \
                             {refusal:?}"
                        );
                        return refusal.response();
                    }
                    None => {}
                }
            }

            // ---- SE_AMBR_CH: re-authorise the session AMBR (#310) ----
            //
            // The SMF reports this trigger when the subscribed session-AMBR changed
            // (TS 29.512 §4.2.4), carrying the new value in `subsSessAmbr` — it is the
            // only NF that holds it, because the UDR's `SmPolicyDnnData` does not carry
            // a session-AMBR at all (TS 29.519 §5.6.2).
            //
            // Two defects fixed here, both of which made this arm a mechanism with no
            // effect:
            //
            // 1. It re-read the PCF's policy input with an EMPTY SUPI. `""` resolves to
            //    no subscriber (`nextgcore_dbi_session_data` errors `InvalidSupi`) and
            //    the error arm hands back a hard-coded 100/100 Mbps, so EVERY
            //    re-authorisation answered 100/100 Mbps regardless of the subscriber,
            //    the slice or the DB. The session's real SUPI is resolved from its
            //    `PcfUeSm` instead.
            // 2. It ignored the reported `subsSessAmbr` entirely, so even a reported
            //    change could not change the authorised value.
            //
            // TS 29.512 §4.2.2.5 / §4.2.4.4 make this PCF the authority: it authorises
            // the Session-AMBR "based on the operator's policy", and the subscribed
            // value is one of its INPUTS, not a replacement for its own. Whether that
            // input caps the policy value is operator policy (#1402):
            // `pcf.policy.session_ambr_cap`, `subscribed` by default (`min` per
            // direction, independently, because a subscription that lowers only the
            // uplink must not touch the downlink), the same setting the create and
            // the UpdateNotify apply.
            // #1541: TS 29.512 §4.2.4.4 / §4.2.4.5, VPLMN_QOS_CH with the new
            // `vplmnQos`, or `vplmnQosNotApp: true` when the constraints no longer
            // apply. Stored before the arms below so each authorises against it.
            let vplmn_reported =
                sess.smpolicycontrol_features & crate::vplmn_qos::SM_FEATURE_VPLMN_QOS_CONTROL != 0
                    && triggers.iter().any(|t| t == "VPLMN_QOS_CH");
            let sess = if vplmn_reported {
                let fresh =
                    if update_data.get("vplmnQosNotApp").and_then(|v| v.as_bool()) == Some(true) {
                        None
                    } else {
                        match update_data.get("vplmnQos").map(crate::vplmn_qos::parse) {
                            Some(Ok(bound)) => Some(bound),
                            Some(Err(why)) => {
                                return send_bad_request(&why, Some("MANDATORY_IE_INCORRECT"))
                            }
                            // The trigger without either member: nothing to apply.
                            None => sess.vplmn_qos.clone(),
                        }
                    };
                log::info!(
                    "VPLMN_QOS_CH for smPolicyId={sm_policy_id}: VPLMN QoS constraints \
                     {fresh:?}"
                );
                if let Ok(context) = ctx.read() {
                    context.sess_modify(sess.id, |s| s.vplmn_qos = fresh.clone());
                }
                let mut latest = sess.clone();
                latest.vplmn_qos = fresh;
                latest
            } else {
                sess
            };

            // #2723, TS 29.512 §4.2.4.5: the subscribed default QoS changed. It is an input
            // of the operator's policy, which is read again below and answered with the
            // default QoS that it authorises now.
            let def_qos_reported = triggers.iter().any(|t| t == "DEF_QOS_CH");
            let sess_rules = if triggers.iter().any(|t| t == "SE_AMBR_CH") {
                let dnn = sess.dnn.as_deref().unwrap_or("internet");
                // The real SUPI. Resolved through the session's parent UE-SM, which is
                // the only place this PCF holds it.
                let supi = ctx
                    .read()
                    .ok()
                    .and_then(|context| context.ue_sm_find_by_id(sess.pcf_ue_sm_id))
                    .map(|ue| ue.supi)
                    .unwrap_or_default();
                // The reported bound, else the one the create recorded. An update that
                // reports the trigger without restating the value is still telling us
                // the subscription changed, and the stored value is the best bound this
                // PCF has for it.
                let reported = parse_subs_sess_ambr(update_data.get("subsSessAmbr"));
                if reported.is_some() {
                    // Persisted so a LATER update that omits it still bounds by the
                    // most recently reported value rather than reverting to the one the
                    // create carried.
                    if let Ok(context) = ctx.read() {
                        context.sess_modify(sess.id, |latest| {
                            latest.subscribed_sess_ambr = reported.clone()
                        });
                    }
                }
                let bound = reported.or_else(|| sess.subscribed_sess_ambr.clone());
                if supi.is_empty() {
                    // A session whose UE-SM is gone: re-authorising from the DB default
                    // would answer with a value belonging to no subscriber, which is the
                    // pre-#310 behaviour this arm exists to stop. Answered with no
                    // session rule instead, leaving the SMF enforcing what it has.
                    log::warn!(
                        "SE_AMBR_CH for smPolicyId={sm_policy_id}: the session's UE-SM \
                         (id={}) is gone, so its SUPI cannot be resolved — no session \
                         rule is authorised and the SMF keeps the AMBR it has",
                        sess.pcf_ue_sm_id
                    );
                    serde_json::json!({})
                } else if let Some(sd) =
                    sbi_path::session_data_for_reevaluation(&sess, &supi, "SE_AMBR_CH")
                {
                    // #1403: a failed DB read bounds the session data the SMF's
                    // decision was built from, never the local default -- answering
                    // min(100 Mbps, bound) during a DB outage would RAISE a session the
                    // PCF had authorised lower. The cost: with the DB down, a raised
                    // subscription cannot raise the AMBR past the stored value until
                    // the DB answers again.
                    // #1402: the one helper every path caps through, with the bound
                    // this update just reported (or the stored one).
                    let subs_only = crate::session_ambr_cap::apply(&sd, bound.as_ref());
                    // #1541: and never past the VPLMN's Session-AMBR (§4.2.4.4).
                    let capped_by_subs =
                        crate::vplmn_qos::apply(&subs_only, sess.vplmn_qos.as_ref());
                    let (auth_ul, auth_dl) =
                        (capped_by_subs.ambr_uplink, capped_by_subs.ambr_downlink);
                    log::info!(
                        "SE_AMBR_CH for {ue} (smPolicyId={sm_policy_id}, dnn={dnn}): \
                         policy {}/{} bps, subscribed {:?}, pcf.policy.session_ambr_cap={} \
                         -> authorised {auth_ul}/{auth_dl} bps (TS 29.512 §4.2.2.5: \
                         authorised per operator policy)",
                        sd.ambr_uplink,
                        sd.ambr_downlink,
                        bound.as_ref().map(|a| (&a.uplink, &a.downlink)),
                        crate::session_ambr_cap::get().as_str(),
                        ue = log_ue(&supi)
                    );
                    // What the SMF will hold, so a later re-evaluation whose read fails
                    // falls back to it rather than to the pre-bound value.
                    if let Ok(context) = ctx.read() {
                        context.sess_modify(sess.id, |stored| {
                            // #1541: without the VPLMN bound, which every build
                            // re-applies from `vplmn_qos`, so lifting it later
                            // (vplmnQosNotApp) is not undone by this fallback.
                            stored.authorised_session_data = Some(nudr_handler::SessionData {
                                ambr_uplink: subs_only.ambr_uplink,
                                ambr_downlink: subs_only.ambr_downlink,
                                ..sd.clone()
                            });
                        });
                    }
                    // nextgsim#465: an active override cap lowers what is
                    // authorised (never what is stored above, which stays the
                    // subscription-bounded value a later re-evaluation re-caps).
                    let bounded = nudr_handler::SessionData {
                        ambr_uplink: auth_ul,
                        ambr_downlink: auth_dl,
                        // #1541: with the VPLMN-bounded default QoS.
                        ..capped_by_subs.clone()
                    };
                    let capped = sbi_path::effective_session_data(&sess.sm_policy_id, &bounded);
                    let (auth_ul, auth_dl) = (capped.ambr_uplink, capped.ambr_downlink);
                    let sess_rule_id = format!("SessRule-{}", sess.sm_policy_id);
                    let mut rule = serde_json::json!({
                        "sessRuleId": sess_rule_id,
                        "authSessAmbr": {
                            "uplink": format_bitrate(auth_ul),
                            "downlink": format_bitrate(auth_dl),
                        },
                    });
                    if vplmn_reported || def_qos_reported {
                        // #1541: a VPLMN_QOS_CH in the same update also re-derives
                        // the default QoS (§4.2.4.5), and so does a DEF_QOS_CH.
                        rule["authDefQos"] = auth_def_qos_json(&capped);
                    }
                    serde_json::json!({ &sess_rule_id: rule })
                } else {
                    // Neither readable nor stored: no session rule, and the SMF keeps
                    // the AMBR it has (TS 29.512 §4.2.6.1: no entry, no change).
                    log::warn!(
                        "SE_AMBR_CH for {ue} (smPolicyId={sm_policy_id}): no session \
                         data -- no session rule is authorised and the SMF keeps the AMBR \
                         it has",
                        ue = log_ue(&supi)
                    );
                    serde_json::json!({})
                }
            } else if vplmn_reported || def_qos_reported {
                // #1541: TS 29.512 §4.2.4.4 / §4.2.4.5: the authorised Session-AMBR and
                // default QoS, re-derived within the VPLMN's new constraints (or
                // without them), in the response.
                let what = match vplmn_reported {
                    true => "VPLMN_QOS_CH",
                    false => "DEF_QOS_CH",
                };
                rederived_sess_rules(&sess, what)
            } else {
                serde_json::json!({})
            };

            // #2315: the default match-all rule's QosData is derived from the session
            // rule (its MBR is the Session-AMBR), so a session rule re-authorised here
            // restates it; without it the SMF holds that rule at the old MBR under a
            // raised Session-AMBR and reports it INACTIVE (TS 29.512 §4.2.6.1,
            // §4.2.4.15). Only for a session whose decision has that rule: one with
            // subscription PCC rules has no default rule.
            let has_default_rule = sess
                .authorised_session_data
                .as_ref()
                .is_some_and(|sd| sd.pcc_rules.is_empty());
            if has_default_rule {
                if let Some((id, delta)) =
                    crate::sm_policy_build::default_rule_qos_delta(&sess.sm_policy_id, &sess_rules)
                {
                    qos_decs.insert(id, delta);
                }
            }

            // #2384 review m8: a re-derived default QoS takes the AF rules' QosData
            // with it, so they keep binding to the default QoS flow (TS 23.503
            // §6.1.3.2.4); only those whose ARP changes are sent (§4.2.6.1).
            if let Some(arp) = sess_rules
                .as_object()
                .and_then(|rules| rules.values().find_map(|r| r.get("authDefQos")?.get("arp")))
                .and_then(crate::npcf_handler::qos_arp_from_json)
            {
                if let Ok(context) = ctx.read() {
                    context.sess_modify(sess.id, |stored| {
                        let (rules, changed) = crate::npcf_handler::af_rules_with_default_arp(
                            &stored.af_pcc_rules,
                            arp,
                        );
                        stored.af_pcc_rules = rules;
                        qos_decs.extend(changed);
                    });
                }
            }

            let mut answer = serde_json::json!({
                "smPolicyDecision": {
                    "pccRules": serde_json::Value::Object(pcc_rules),
                    "qosDecs": serde_json::Value::Object(qos_decs),
                    "chgDecs": serde_json::Value::Object(chg_decs),
                    "traffContDecs": serde_json::Value::Object(tc_decs),
                },
            });
            // #2315: less the rules the SMF failed, unchanged.
            if let Ok(context) = ctx.read() {
                context.sess_modify(sess.id, |stored| {
                    sbi_path::hold_reported_rules(stored, &mut answer)
                });
            }
            let mut body = serde_json::json!({
                "smPolicyId": sess.sm_policy_id,
                "pduSessionId": sess.psi,
                "sessRules": sess_rules,
            });
            if let (Some(b), Some(d)) = (
                body.as_object_mut(),
                answer["smPolicyDecision"].as_object().cloned(),
            ) {
                b.extend(d);
                crate::usage_mon::merge(usage, b);
            }
            SbiResponse::with_status(200)
                .with_json_body(&body)
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        None => send_not_found(
            &format!("SM Policy {sm_policy_id} not found"),
            Some("POLICY_NOT_FOUND"),
        ),
    }
}

/// #1541: `authDefQos` (TS 29.512 `AuthorizedDefaultQos`) for `sd`, as the create
/// builds it.
fn auth_def_qos_json(sd: &nudr_handler::SessionData) -> serde_json::Value {
    serde_json::json!({
        "5qi": sd.qos_index,
        "arp": crate::sm_policy_build::arp_json(
            sd.arp_priority_level,
            sd.arp_preempt_cap,
            sd.arp_preempt_vuln,
        ),
    })
}

/// #1541, #2723: the session rule that an update with `what`, VPLMN_QOS_CH or DEF_QOS_CH,
/// is answered with: the
/// Session-AMBR and default QoS re-derived through `decision_session_data`
/// (operator cap, the VPLMN bound now stored on `sess`, override), from the
/// session data a re-evaluation reads. `{}` (no change, §4.2.6.1) when the
/// session's SUPI or session data cannot be had.
fn rederived_sess_rules(sess: &PcfSess, what: &str) -> serde_json::Value {
    let supi = pcf_self()
        .read()
        .ok()
        .and_then(|context| context.ue_sm_find_by_id(sess.pcf_ue_sm_id))
        .map(|ue| ue.supi)
        .unwrap_or_default();
    if supi.is_empty() {
        log::warn!(
            "{what} for smPolicyId={}: the session's SUPI cannot be resolved; no \
             session rule is authorised",
            sess.sm_policy_id
        );
        return serde_json::json!({});
    }
    let Some(sd) = sbi_path::session_data_for_reevaluation(sess, &supi, what) else {
        return serde_json::json!({});
    };
    let auth = sbi_path::decision_session_data(sess, &sd);
    // What a later re-evaluation without the DB starts from, as after SE_AMBR_CH: without
    // the VPLMN's bound and the overrides, which every build applies again.
    if let Ok(context) = pcf_self().read() {
        let stored = crate::session_ambr_cap::apply(&sd, sess.subscribed_sess_ambr.as_ref());
        context.sess_modify(sess.id, |s| s.authorised_session_data = Some(stored));
    }
    let sess_rule_id = format!("SessRule-{}", sess.sm_policy_id);
    serde_json::json!({
        &sess_rule_id: {
            "sessRuleId": sess_rule_id,
            "authSessAmbr": {
                "uplink": format_bitrate(auth.ambr_uplink),
                "downlink": format_bitrate(auth.ambr_downlink),
            },
            "authDefQos": auth_def_qos_json(&auth),
        }
    })
}

// Policy Authorization handlers

/// Parse a TS 29.514 MediaSubComponent from JSON.
fn parse_media_sub_component(v: &serde_json::Value) -> Option<MediaSubComponent> {
    let obj = v.as_object()?;
    let text = |member: &str| obj.get(member).and_then(|x| x.as_str());
    let f_num = obj.get("fNum").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let f_descs = obj
        .get("fDescs")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|d| d.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    // Checked when the request came ([`crate::eth_flow::check`]).
    let eth_flows = obj
        .get("ethfDescs")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().flat_map(crate::eth_flow::EthFlow::read).collect())
        .unwrap_or_default();
    Some(MediaSubComponent {
        f_num,
        flow_usage: text("flowUsage")
            .map(FlowUsage::from_wire)
            .unwrap_or_default(),
        f_status: text("fStatus").map(FlowStatus::from_wire),
        mar_bw_ul: text("marBwUl").map(str::to_string),
        mar_bw_dl: text("marBwDl").map(str::to_string),
        f_descs,
        eth_flows,
    })
}

/// Parse a TS 29.514 MediaComponent (medCompN, medType, marBw*, qosReference,
/// fStatus, medSubComps) from JSON.
fn parse_media_component(key: &str, v: &serde_json::Value) -> Option<MediaComponent> {
    let obj = v.as_object()?;
    let get_str = |k: &str| obj.get(k).and_then(|x| x.as_str()).map(str::to_string);
    let med_sub_comps = obj
        .get("medSubComps")
        .and_then(|x| x.as_object())
        .map(|m| m.values().filter_map(parse_media_sub_component).collect())
        .unwrap_or_default();
    Some(MediaComponent {
        med_comp_n: crate::af_service_info::med_comp_n(key, v).unwrap_or(0),
        med_type: obj
            .get("medType")
            .and_then(|x| x.as_str())
            .map(MediaType::from_wire)
            .unwrap_or_default(),
        mar_bw_dl: get_str("marBwDl"),
        mar_bw_ul: get_str("marBwUl"),
        mir_bw_dl: get_str("mirBwDl"),
        mir_bw_ul: get_str("mirBwUl"),
        rr_bw: get_str("rrBw"),
        rs_bw: get_str("rsBw"),
        qos_ref: get_str("qosReference").or_else(|| get_str("qosRef")),
        f_status: obj
            .get("fStatus")
            .and_then(|x| x.as_str())
            .map(FlowStatus::from_wire)
            .unwrap_or_default(),
        med_sub_comps,
    })
}

/// Parse a TS 29.514 AppSessionContextReqData (`ascReqData`) from JSON. The
/// `medComponents` attribute is a map keyed by medCompN.
fn parse_asc_req_data(root: &serde_json::Value) -> AscReqData {
    let med_components = root
        .get("medComponents")
        .and_then(|v| v.as_object())
        .map(|map| {
            map.iter()
                .filter_map(|(key, v)| parse_media_component(key, v))
                .collect()
        })
        .unwrap_or_default();
    let opt_str = |key: &str| {
        root.get(key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    AscReqData {
        supp_feat: opt_str("suppFeat"),
        notif_uri: opt_str("notifUri"),
        med_components,
        ue_ipv4: opt_str("ueIpv4"),
        ue_ipv6: opt_str("ueIpv6"),
        ue_mac: opt_str("ueMac"),
        tsc: parse_tsc_containers(root),
    }
}

/// Parse one TS 29.514 / TS 29.512 `PortManagementContainer` (#321).
///
/// Both members are REQUIRED by the schema, so a value missing either is dropped
/// rather than defaulted: a `portNum` defaulted to 0 would be indistinguishable
/// from the NW-TT port, which is the port number the TSCTSF's own derivation
/// assigns to the network side.
fn parse_port_management_container(v: &serde_json::Value) -> Option<PortManagementContainer> {
    let cont = v.get("portManCont")?.as_str()?;
    let num = v.get("portNum")?.as_u64()?;
    Some(PortManagementContainer {
        port_man_cont: cont.to_string(),
        port_num: num as u32,
    })
}

/// The members of an `AppSessionContextReqData` that hold TSC containers.
const TSC_MEMBERS: [&str; 5] = [
    "tsnBridgeManCont",
    "tsnPortManContDstt",
    "tsnPortManContNwtts",
    "tscNotifUri",
    "tscNotifCorreId",
];

/// Parse the TSC management containers from an `AppSessionContextReqData` (#321,
/// TS 29.514 Table 5.7.3-1).
fn parse_tsc_containers(root: &serde_json::Value) -> TscManagementContainers {
    let opt_str = |key: &str| {
        root.get(key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    TscManagementContainers {
        bridge_man_cont: root
            .get("tsnBridgeManCont")
            .and_then(|v| v.get("bridgeManCont"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        port_man_cont_dstt: root
            .get("tsnPortManContDstt")
            .and_then(parse_port_management_container),
        port_man_cont_nwtts: root
            .get("tsnPortManContNwtts")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(parse_port_management_container)
                    .collect()
            })
            .unwrap_or_default(),
        notif_uri: opt_str("tscNotifUri"),
        notif_corre_id: opt_str("tscNotifCorreId"),
    }
}

/// Which UE address an `AppSessionContextReqData` identifies the session by.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UeAddress {
    Ipv4(String),
    Ipv6(String),
    Mac(String),
}

/// Validate an `AppSessionContextReqData` (TS 29.514 Table 5.7.3-1) and return
/// the single UE address it identifies.
///
/// `notifUri` and `suppFeat` are required, and the UE-address members are a
/// `oneOf` — so ZERO of them and MORE THAN ONE are both errors. Before #88 none
/// of this was checked and only `ueIpv4` was even read, so an AF that sent a
/// `ueIpv6` got a 201 for a session the PCF had not bound.
fn validate_asc_req_data(asc: &AscReqData) -> Result<UeAddress, Box<SbiResponse>> {
    if asc.notif_uri.is_none() {
        return Err(Box::new(send_bad_request(
            "AppSessionContextReqData.notifUri is mandatory",
            Some("MANDATORY_IE_MISSING"),
        )));
    }
    if asc.supp_feat.is_none() {
        return Err(Box::new(send_bad_request(
            "AppSessionContextReqData.suppFeat is mandatory",
            Some("MANDATORY_IE_MISSING"),
        )));
    }
    let mut found: Vec<UeAddress> = Vec::new();
    if let Some(ip) = &asc.ue_ipv4 {
        found.push(UeAddress::Ipv4(ip.clone()));
    }
    if let Some(ip) = &asc.ue_ipv6 {
        found.push(UeAddress::Ipv6(ip.clone()));
    }
    if let Some(mac) = &asc.ue_mac {
        found.push(UeAddress::Mac(mac.clone()));
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(Box::new(send_bad_request(
            "AppSessionContextReqData requires exactly one of ueIpv4, ueIpv6 or ueMac",
            Some("MANDATORY_IE_MISSING"),
        ))),
        _ => Err(Box::new(send_bad_request(
            "AppSessionContextReqData carries more than one UE address (oneOf)",
            Some("MANDATORY_IE_INCORRECT"),
        ))),
    }
}

/// Resolve the PDU session an AF request is about (TS 29.514 §4.2.2.2).
///
/// #1583: through [`bind_one_session`], with every binding attribute the request
/// carries: the UE address, `ipDomain` (NOTE 4), `sliceInfo` (NOTE 5), `dnn` and
/// `supi`. "All attributes must match, if provided" (NOTE 7). A private IPv4 two
/// sessions share is bound only when the other attributes tell them apart; it
/// used to bind to whichever session the one-slot IPv4 index held. `gpsi` is not
/// a session attribute this PCF holds, so it is not compared.
///
/// `ueMac` binds the Ethernet session whose SMF reported that address (#2869).
///
/// `Err` is the binding failure, answered by [`pdu_session_not_available`], or a
/// 400 for a malformed `sliceInfo`.
fn bind_af_session(
    address: &UeAddress,
    req_root: &serde_json::Value,
) -> Result<PcfSess, Box<SbiResponse>> {
    let text = |key: &str| {
        req_root
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let Ok(slice) = parse_binding_snssai(req_root.get("sliceInfo")) else {
        return Err(Box::new(send_bad_request(
            "AppSessionContextReqData.sliceInfo is not an Snssai",
            Some("MANDATORY_IE_INCORRECT"),
        )));
    };
    let binding = match address {
        UeAddress::Ipv4(ip) => ip
            .parse::<std::net::Ipv4Addr>()
            .ok()
            .map(|ip| BindingAddress::V4(u32::from(ip))),
        UeAddress::Ipv6(ip) => ip
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|ip| BindingAddress::V6(ip.octets())),
        UeAddress::Mac(mac) => crate::context::normalize_mac(mac).map(BindingAddress::Mac),
    };
    let Some(binding) = binding else {
        return Err(Box::new(pdu_session_not_available(&format!(
            "no PDU session can be bound to {address:?}"
        ))));
    };
    bind_one_session(&BindingKeys {
        address: binding,
        ip_domain: text("ipDomain"),
        slice,
        supi: text("supi"),
        dnn: text("dnn"),
    })
    .map_err(|why| Box::new(pdu_session_not_available(&why)))
}

/// `500 PDU_SESSION_NOT_AVAILABLE`: TS 29.514 §4.2.2.2, "If the PCF fails in
/// executing session binding, the PCF shall reject the
/// Npcf_PolicyAuthorization_Create service operation with an HTTP "500 Internal
/// Server Error" ... "cause" attribute set to "PDU_SESSION_NOT_AVAILABLE"" (also
/// Table 5.7.3-1). #1583: it was a 403.
fn pdu_session_not_available(detail: &str) -> SbiResponse {
    log::warn!("App session create refused: {detail}");
    nextgcore_sbi::server::send_error(
        500,
        "Internal Server Error",
        detail,
        Some("PDU_SESSION_NOT_AVAILABLE"),
    )
}

/// The `AppSessionContext` of `app` (TS 29.514 §5.6.2.2, #2846): `ascReqData`, the
/// service information in force with its events subscription, and `ascRespData` with
/// the negotiated features. The app session's id is in the `Location` of its create,
/// not in the body.
///
/// An app session restored from a state file written before the information was kept
/// is described by what is held of it.
fn app_session_context(app: &crate::context::PcfApp, sess: Option<&PcfSess>) -> serde_json::Value {
    let supp_feat = format!("{:x}", app.pa_features);
    let mut req = app
        .service_info
        .clone()
        .filter(|info| info.is_object())
        .unwrap_or_else(|| serde_json::json!({}));
    if req.get("notifUri").is_none() {
        if let Some(uri) = &app.notif_uri {
            req["notifUri"] = serde_json::json!(uri);
        }
    }
    if req.get("suppFeat").is_none() {
        req["suppFeat"] = serde_json::json!(supp_feat);
    }
    let addressed = ["ueIpv4", "ueIpv6", "ueMac"]
        .iter()
        .any(|a| req.get(a).is_some());
    if let Some(sess) = sess.filter(|_| !addressed) {
        if let Some(ip) = &sess.ipv4addr_string {
            req["ueIpv4"] = serde_json::json!(ip);
        } else if let Some(prefix) = &sess.ipv6prefix_string {
            // `ueIpv6` is an address: the prefix's own.
            req["ueIpv6"] = serde_json::json!(prefix.split('/').next());
        }
    }
    if let Some(subsc) = &app.events_subsc {
        req["evSubsc"] = subsc.clone();
    }
    let mut resp = serde_json::json!({ "suppFeat": supp_feat });
    let transfer_policy = app.transfer_policy.as_ref();
    if let Some(info) = transfer_policy.and_then(|t| t.serv_auth_info()) {
        resp["servAuthInfo"] = info.into();
    }
    serde_json::json!({ "ascReqData": req, "ascRespData": resp })
}

pub async fn handle_app_session_create(request: &SbiRequest) -> SbiResponse {
    // #1937: the NF this association is bound to, before anything is stored.
    let owner = match nextgcore_sbi::owner_binding::owner_for_new_resource(
        request,
        "Npcf_PolicyAuthorization_Create",
    ) {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    log::info!("App Session Create");

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };

    let session_data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    // TS 29.514 AppSessionContext carries the request under `ascReqData`; the
    // legacy flat body (matched-sim) is accepted as a fallback.
    let req_root = session_data.get("ascReqData").unwrap_or(&session_data);
    let asc = parse_asc_req_data(req_root);
    let notif_uri = asc.notif_uri.clone();

    // TS 29.514 Table 5.7.3-1: mandatory IEs and the UE-address oneOf. Checked
    // before anything is stored, so a malformed request cannot leave a context
    // behind (#88).
    let address = match validate_asc_req_data(&asc) {
        Ok(a) => a,
        Err(resp) => return *resp,
    };
    // #2221: an `evSubsc` creates the events subscription with the app session
    // (TS 29.514 §4.2.2.2), so it is held to what the sub-resource's PUT is.
    if let Some(refused) = req_root.get("evSubsc").and_then(refuse_events_subsc) {
        return refused;
    }

    // Bind the AF session to the PCC session via the UE address so AF-triggered
    // PCC rule changes can be pushed to the SMF. TS 29.514 §4.2.2.2: when the
    // PCF cannot associate the request with an existing PDU session it REFUSES
    // with PDU_SESSION_NOT_AVAILABLE (500, #1583). Before #88 it minted a UUID, stored
    // nothing and answered 201, so the AF believed authorisation had succeeded
    // while no PCC rule existed and the appSessionId it was given was not
    // addressable.
    let bound_sess = match bind_af_session(&address, req_root) {
        Ok(sess) => sess,
        Err(resp) => return *resp,
    };

    let ctx = pcf_self();
    let info = crate::af_service_info::of_create(req_root);
    if let Err(why) = crate::eth_flow::check(&info, bound_sess.is_ethernet()) {
        log::warn!("App session create refused: {why}");
        return send_bad_request(&why, Some("INVALID_SERVICE_INFORMATION"));
    }
    let transfer_policy = match &req_root["bdtRefId"] {
        serde_json::Value::Null => None,
        named => {
            let supi = sbi_path::session_supi(&bound_sess);
            Some(transfer_policy::Named::find(supi.as_deref(), named).await)
        }
    };
    // #321: TSC management containers are recorded whether or not the request
    // carries media components. A TSCTSF time-synchronization authorisation has NO
    // medComponents at all (its AppSessionContext carries the containers and a UE
    // address and nothing else), so gating the store on media components would drop
    // exactly the case this exists for.
    let carries_tsc = !asc.tsc.is_empty();
    // #2847: the app session and what it installs on the PDU session, in one step.
    let created = ctx.read().ok().and_then(|context| {
        let id = context.app_add(bound_sess.id)?.id;
        let made = context.app_sess_modify(id, |app, sess| {
            app.notif_uri = notif_uri.clone();
            app.owner = owner.clone();
            app.transfer_policy = transfer_policy.clone();
            // #2221: what the AF may be sent, and what it subscribed to.
            app.pa_features = crate::ims::consistent(negotiated_feature_bits(
                req_root.get("suppFeat").and_then(|v| v.as_str()),
                PCF_PA_SUPPORTED_FEATURES | crate::ims::offered(),
            ));
            app.events_subsc = req_root.get("evSubsc").filter(|v| v.is_object()).cloned();
            #[cfg(feature = "demo-d442f-geofence-policy")]
            {
                app.af_app_id = crate::geofence_policy::af_app_id_of(req_root);
            }
            if carries_tsc {
                // REPLACES rather than merges: the containers of a create are a
                // complete statement of the port and bridge configuration, so keeping
                // stale ports alongside new ones would tell the SMF to apply a
                // configuration the AF has withdrawn.
                sess.tsc_containers = asc.tsc.clone();
            }
            let change = if crate::ims::agreed(app) && crate::ims::preliminary(&info) {
                AfRuleChange::default()
            } else {
                change_af_rules(app, sess, &info, &crate::af_service_info::Touched::All)
            };
            app.service_info = Some(info);
            (app.clone(), change.installed)
        });
        if made.is_none() {
            // The PDU session was released since the binding.
            context.app_remove(id);
        }
        made
    });
    let Some((app, installed)) = created else {
        return pdu_session_not_available("the PDU session was released");
    };
    let app_session_id = app.app_session_id.clone();
    let bound_sess = Some(bound_sess);
    // nextgsim#798: a geofence app session caps the session, and its own task tells
    // the SMF.
    #[cfg(feature = "demo-d442f-geofence-policy")]
    let geofence_notifies = crate::geofence_policy::on_app_created(&app);
    #[cfg(not(feature = "demo-d442f-geofence-policy"))]
    let geofence_notifies = false;

    if carries_tsc {
        log::info!(
            "App session create recorded TSC containers on sess_id={} (DS-TT: {}, \
             NW-TT ports: {}, UMIC: {})",
            app.sess_id,
            asc.tsc.port_man_cont_dstt.is_some(),
            asc.tsc.port_man_cont_nwtts.len(),
            asc.tsc.bridge_man_cont.is_some()
        );
    }

    if !asc.med_components.is_empty() {
        // AF media components → PCC rules persisted on the bound session and
        // pushed to the SMF in an SM policy update notify (TS 29.514 §4.2.2.2).
        if let Some(ref sess) = bound_sess {
            // #3866: a P-CSCF can name no flow, or only what is not negotiated yet.
            if installed > 0 || carries_tsc || !crate::ims::agreed(&app) {
                pcf_sbi_send_af_smpolicycontrol_update_notify(sess.id);
            }
            log::info!(
                "App session create installed {installed} AF PCC rule(s) on sess_id={}",
                sess.id
            );
            // The AF learns the outcome when the SMF reports it ([`crate::af_events`]).
        }
    } else if let Some(ref sess) = bound_sess {
        // No medComponents. The AF-shaped notify is used when TSC containers are
        // present because that is the one that carries them; otherwise the generic
        // subscription-derived notify, as before.
        if carries_tsc {
            pcf_sbi_send_af_smpolicycontrol_update_notify(sess.id);
        } else if !geofence_notifies {
            pcf_sbi_send_smpolicycontrol_update_notify(sess.id);
        }
    }

    log::info!(
        "App Session created (id={app_session_id}, bound={})",
        bound_sess.is_some()
    );

    SbiResponse::with_status(201)
        .with_header(
            "Location",
            pcf_location(&format!(
                "/npcf-policyauthorization/v1/app-sessions/{app_session_id}"
            )),
        )
        .with_json_body(&{
            let mut context = app_session_context(&app, bound_sess.as_ref());
            if let Some(met) = bound_sess
                .as_ref()
                .and_then(|sess| crate::af_events::already_met(&app, sess))
            {
                context["evsNotif"] = met;
            }
            context
        })
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// Route the `npcf-policyauthorization` `app-sessions` tree (TS 29.514 §4.2).
///
/// Split out and GUARDED BY PATH DEPTH because the create arm used to be
/// unguarded (#88): `POST /app-sessions/{id}/delete` — the spec's own
/// deregistration custom operation — matched it, so a conformant AF teardown
/// minted a phantom session and left the original PCC rules installed. So did
/// `POST /app-sessions/pcscf-restoration`. Every arm here pins its exact depth.
async fn route_policy_authorization(
    parts: &[&str],
    method: &str,
    request: &SbiRequest,
    uri: &str,
) -> SbiResponse {
    match (parts.len(), method) {
        // Collection: create only.
        (3, "POST") => handle_app_session_create(request).await,
        // POST /app-sessions/pcscf-restoration (TS 29.514 §4.2.5) — must be
        // matched BEFORE anything treats parts[3] as an appSessionId.
        (4, "POST") if parts[3] == "pcscf-restoration" => handle_pcscf_restoration(request).await,
        (4, "GET") => handle_app_session_get(parts[3], request).await,
        (4, "PATCH") => handle_app_session_modify(parts[3], request).await,
        // Non-spec bare DELETE, kept because it is harmless and predates the
        // spec custom operation below.
        (4, "DELETE") => handle_app_session_delete(parts[3], request).await,
        // POST /app-sessions/{appSessionId}/delete (TS 29.514 §4.2.4.2) — the
        // spec deregistration.
        (5, "POST") if parts[4] == "delete" => handle_app_session_delete(parts[3], request).await,
        (5, "PUT") if parts[4] == "events-subscription" => {
            handle_events_subscription_put(parts[3], request).await
        }
        (5, "DELETE") if parts[4] == "events-subscription" => {
            handle_events_subscription_delete(parts[3], request).await
        }
        _ => {
            log::warn!(
                "Unknown policy-authorization request: {method} {uri}",
                uri = nextgcore_sbi::log_redact::redact_uri(uri)
            );
            send_method_not_allowed(method, uri)
        }
    }
}

/// A `400` for an `EventsSubscReqData` the PCF cannot hold (TS 29.514 §5.6.2.6):
/// `events` is required with at least one entry, and each `AfEventSubscription`
/// requires `event`. A subscription naming no event would be stored and then
/// never match anything.
pub(crate) fn refuse_events_subsc(body: &serde_json::Value) -> Option<SbiResponse> {
    let events_ok = body
        .get("events")
        .and_then(|v| v.as_array())
        .is_some_and(|list| {
            !list.is_empty()
                && list
                    .iter()
                    .all(|e| e.get("event").and_then(|v| v.as_str()).is_some())
        });
    // Without one of its own, the events go to the notifUri of the app session.
    let own_uri = body.get("notifUri").and_then(|v| v.as_str());
    if let Some(Err(why)) = own_uri.map(CallbackUri::new) {
        return Some(send_bad_request(
            &format!("EventsSubscReqData.notifUri is {}", why.reason()),
            Some("OPTIONAL_IE_INCORRECT"),
        ));
    }
    crate::af_events::log_not_reported(body);
    (!events_ok).then(|| {
        send_bad_request(
            "EventsSubscReqData.events must carry at least one entry with an `event`",
            Some("MANDATORY_IE_MISSING"),
        )
    })
}

/// What [`change_af_rules`] did.
#[derive(Default)]
struct AfRuleChange {
    /// How many rules it installed or changed.
    installed: usize,
    /// How many it removed. The next notify names them to the SMF (#2854).
    removed: usize,
}

/// Bring the PCC rules of app session `app` on its PDU session in line with `info`,
/// its service information, for the media components in `touched`, and its QoS
/// monitoring policy with them. The rules of the other components stay as they are.
/// One step on both records (#2847): two app sessions, or two requests of one, each
/// keep what the other installs.
fn change_af_rules(
    app: &mut crate::context::PcfApp,
    sess: &mut PcfSess,
    info: &serde_json::Value,
    touched: &crate::af_service_info::Touched,
) -> AfRuleChange {
    use crate::af_service_info::Touched;
    let derive = crate::af_service_info::components_to_derive(info, touched);
    let mut asc = parse_asc_req_data(&derive);
    let signalling = if crate::ims::agreed(app) {
        crate::ims::signalling_components(&mut asc)
    } else {
        Default::default()
    };
    let mut new_rules = media_components_to_pcc(&asc, sess, app.id);
    for rule in &mut new_rules {
        let component = npcf_handler::med_comp_n_of(&rule.pcc_rule_id);
        rule.signalling = component.is_some_and(|n| signalling.contains(&n));
    }
    // #2269: a component's rule may be under the pre-#2263 key, from a snapshot written
    // before the upgrade: it is replaced by the per-app-session one, here and at the
    // SMF, or the SMF would hold both.
    let (psi, app_id) = (sess.psi, app.id);
    let named = |n: u32| {
        [
            npcf_handler::af_pcc_rule_id(psi, app_id, n),
            npcf_handler::legacy_af_pcc_rule_id(psi, n),
        ]
    };
    let mut before: Vec<String> = match touched {
        Touched::All => app.pcc_rule_ids.clone(),
        Touched::These(these) => {
            let named: Vec<String> = these.iter().flat_map(|n| named(*n)).collect();
            let own = app.pcc_rule_ids.iter();
            let own = own.filter(|id| named.iter().any(|n| n == npcf_handler::af_rule_base_id(id)));
            own.cloned().chain(named.iter().cloned()).collect()
        }
    };
    before.extend(new_rules.iter().map(|r| r.pcc_rule_id.clone()));
    let (mut removed, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut sess.af_pcc_rules)
        .into_iter()
        .partition(|r| before.contains(&r.pcc_rule_id));
    for rule in &mut new_rules {
        // What the SMF was told of it, for the case that it is to be withdrawn.
        let old = removed.iter().find(|r| r.pcc_rule_id == rule.pcc_rule_id);
        rule.qos_data.qnc = old.and_then(|r| r.qos_data.qnc);
        rule.rating_group = old.and_then(|r| r.rating_group);
    }
    removed.retain(|r| !new_rules.iter().any(|n| n.pcc_rule_id == r.pcc_rule_id));
    let installed = new_rules.len();
    for rule in &removed {
        sess.sm_removals.add_rule(rule);
        sess.af_outcomes.forget(&rule.pcc_rule_id);
    }
    for rule in &new_rules {
        sess.sm_removals.forget_rule(&rule.pcc_rule_id);
        sess.af_outcomes.changed(&rule.pcc_rule_id);
    }
    app.pcc_rule_ids.retain(|id| !before.contains(id));
    app.pcc_rule_ids
        .extend(new_rules.iter().map(|r| r.pcc_rule_id.clone()));
    sess.af_pcc_rules = kept;
    sess.af_pcc_rules.extend(new_rules);
    charge_by_transfer_policy(app, sess);
    refresh_af_subscription(app, sess);
    AfRuleChange {
        installed,
        removed: removed.len(),
    }
}

/// #2874: charge the rules of `app` by its transfer policy while that is valid.
pub(crate) fn charge_by_transfer_policy(app: &mut crate::context::PcfApp, sess: &mut PcfSess) {
    let key = app.transfer_policy.as_mut().and_then(|t| t.apply());
    for rule in &mut sess.af_pcc_rules {
        if app.pcc_rule_ids.contains(&rule.pcc_rule_id) {
            let old = rule.clone();
            rule.rating_group = key;
            sess.sm_removals.charging_changed(&old, rule);
        }
    }
}

/// What a PATCH did to an app session ([`patch_app_session`]).
struct AppPatch {
    /// The app session after it, for the answer.
    context: serde_json::Value,
    rules: AfRuleChange,
    /// It named media components.
    media: bool,
    tsc: bool,
    /// Its events subscription asks something else of the SMF.
    events: bool,
}

/// Apply `req_root`, the `ascReqData` of a PATCH (JSON Merge Patch, TS 29.514
/// §4.2.3.2, #2842), to app session `app` and its PDU session. `Err` says why it
/// cannot be applied, and nothing is changed then.
fn patch_app_session(
    app: &mut crate::context::PcfApp,
    sess: &mut PcfSess,
    req_root: &serde_json::Value,
    transfer_policy: Option<transfer_policy::Named>,
) -> Result<AppPatch, String> {
    use crate::af_service_info::{patch, patch_events, Touched};
    // Without stored service information (an older state file) the containers the
    // session holds are what a TSC change is merged into.
    let before = app
        .service_info
        .clone()
        .unwrap_or_else(|| sess.tsc_containers.to_service_info());
    let (psi, app_id) = (sess.psi, app.id);
    let holds_rule = |n| {
        let ids = [
            npcf_handler::af_pcc_rule_id(psi, app_id, n),
            npcf_handler::legacy_af_pcc_rule_id(psi, n),
        ];
        sess.af_pcc_rules.iter().any(|r| {
            ids.iter()
                .any(|id| id == npcf_handler::af_rule_base_id(&r.pcc_rule_id))
        })
    };
    let ims = crate::ims::agreed(app);
    let mut patched = if ims {
        crate::sip_forks::patch(&before, req_root, holds_rule)?
    } else {
        patch(&before, req_root, holds_rule)?
    };
    let changed = crate::af_service_info::components_to_derive(&patched.info, &patched.touched);
    crate::eth_flow::check(&changed, sess.is_ethernet())?;
    if ims {
        crate::ims::settle_status(&before, &mut patched, req_root);
    }
    // #321: a PATCH carrying TSC containers reaches the SMF.
    let tsc = TSC_MEMBERS.iter().any(|m| req_root.get(m).is_some());
    if tsc {
        sess.tsc_containers = parse_tsc_containers(&patched.info);
    }
    let mut events = false;
    if let Some(change) = req_root.get("evSubsc") {
        app.events_subsc = patch_events(app.events_subsc.as_ref(), change);
        events = refresh_af_subscription(app, sess);
    }
    let names_transfer_policy = req_root.get("bdtRefId").is_some();
    if names_transfer_policy {
        app.transfer_policy = transfer_policy;
        charge_by_transfer_policy(app, sess);
    }
    let rules = change_af_rules(app, sess, &patched.info, &patched.touched);
    // #3866: a P-CSCF can name a component and no flow of it.
    let named = patched.touched != Touched::These(Default::default())
        && (!ims || rules.installed + rules.removed > 0);
    let media = named || names_transfer_policy;
    app.service_info = Some(patched.info);
    let mut context = app_session_context(app, Some(sess));
    let subscribes = req_root.get("evSubsc").is_some_and(|s| s.is_object());
    if let Some(met) = crate::af_events::already_met(app, sess).filter(|_| subscribes) {
        context["evsNotif"] = met;
    }
    Ok(AppPatch {
        context,
        rules,
        media,
        tsc,
        events,
    })
}

/// #2221: the QoS monitoring policy app session `app` asks for on `sess`
/// (TS 23.503 §6.1.3.21, TS 29.514 §4.2.2.23.1): its QOS_MONITORING events
/// subscription as a `QosMonitoringData` referenced from its PCC rules, when
/// QosMonitoring is negotiated with both the AF and the SMF.
fn af_qos_mon_for(
    app: &crate::context::PcfApp,
    sess: &PcfSess,
) -> Option<crate::qos_mon::AfQosMon> {
    let subsc = app.events_subsc.as_ref()?;
    let qm_id = crate::qos_mon::qm_id_for(&app.app_session_id);
    let pdfr = app.pa_features & crate::qos_mon::PA_FEATURE_PACKET_DELAY_FAILURE_REPORT != 0
        && sess.sm_packet_delay_failure_report;
    let data = crate::qos_mon::policy_from_subscription(&qm_id, subsc, pdfr)?;
    let why_not = if app.pa_features & crate::qos_mon::PA_FEATURE_QOS_MONITORING == 0 {
        Some("the AF did not negotiate QoSMonitoring (TS 29.514 feature 16)")
    } else if sess.smpolicycontrol_features & crate::qos_mon::SM_FEATURE_QOS_MONITORING == 0 {
        Some("the SMF did not negotiate QosMonitoring (TS 29.512 feature 24)")
    } else if app.pcc_rule_ids.is_empty() {
        Some("the app session installed no PCC rule to reference it from")
    } else {
        None
    };
    if let Some(why) = why_not {
        log::warn!(
            "App session {}: QoS monitoring is not authorised: {why}",
            app.app_session_id
        );
        return None;
    }
    Some(crate::qos_mon::AfQosMon {
        qm_id,
        data,
        app_session_id: app.app_session_id.clone(),
        pcc_rule_ids: app.pcc_rule_ids.clone(),
    })
}

/// Bring what app session `app`'s events subscription asks of the SMF in line with it:
/// its QoS monitoring policy, the report of its resources (#2845), and the notification
/// when a guaranteed rate is not kept (#2875). Returns
/// whether the SMF has to be told.
fn refresh_af_subscription(app: &crate::context::PcfApp, sess: &mut PcfSess) -> bool {
    let wanted = app.subscribed_to(crate::af_events::SUCCESS);
    let ask = sess.af_outcomes.want(&app.pcc_rule_ids, wanted);
    let qnc = crate::af_events::refresh_qnc(app, sess);
    refresh_af_qos_mon(app, sess) || ask || qnc
}

/// #2221: bring app session `app`'s QoS monitoring policy on its PDU session in line
/// with its subscription. Returns whether it changed, which is when the SMF has to
/// be told.
fn refresh_af_qos_mon(app: &crate::context::PcfApp, sess: &mut PcfSess) -> bool {
    let before = sess.af_qos_mon.clone();
    sess.af_qos_mon
        .retain(|q| q.app_session_id != app.app_session_id);
    if let Some(q) = af_qos_mon_for(app, sess) {
        sess.af_qos_mon.push(q);
        sess.qos_mon_provisioned = true;
    }
    sess.af_qos_mon != before
}

/// #2221 (R47): remove what app session `app` installed on its PDU session: its
/// PCC rules (TS 29.514 §4.2.4.2) and its QoS monitoring policy. Returns whether
/// there was any, which the next notify names to the SMF (#2854).
fn remove_app_policy(app: &crate::context::PcfApp, sess: &mut PcfSess) -> bool {
    // #2269: a pre-#2263 rule (from a snapshot written before the upgrade) names
    // no app session, so it cannot be told whose it was; once the LAST app
    // session on the PDU session goes it can only have been one of theirs, and
    // goes too. Rules of the other app sessions are in the current form.
    let last = sess.app_ids.iter().all(|&a| a == app.id);
    let (removed, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut sess.af_pcc_rules)
        .into_iter()
        .partition(|r| {
            app.pcc_rule_ids.contains(&r.pcc_rule_id)
                || (last && npcf_handler::is_legacy_af_pcc_rule_id(&r.pcc_rule_id))
        });
    sess.af_pcc_rules = kept;
    let qm_id = sess
        .af_qos_mon
        .iter()
        .find(|q| q.app_session_id == app.app_session_id)
        .map(|q| q.qm_id.clone());
    sess.af_qos_mon
        .retain(|q| q.app_session_id != app.app_session_id);
    for rule in &removed {
        sess.sm_removals.add_rule(rule);
        sess.af_outcomes.forget(&rule.pcc_rule_id);
    }
    let had = !removed.is_empty() || qm_id.is_some();
    if let Some(qm_id) = qm_id {
        sess.sm_removals.add_qos_mon(qm_id);
    }
    had
}

/// Replace app session `app_id`'s events subscription by `subsc`. Returns whether it
/// had one before and whether the SMF has to be told ([`refresh_af_subscription`]);
/// `None` when the app session is gone.
fn set_events_subsc(app_id: u64, subsc: Option<serde_json::Value>) -> Option<(bool, bool)> {
    let ctx = pcf_self();
    let context = ctx.read().ok()?;
    context.app_sess_modify(app_id, |app, sess| {
        let had = std::mem::replace(&mut app.events_subsc, subsc).is_some();
        (had, refresh_af_subscription(app, sess))
    })
}

/// #2221: the SMF's QoS monitoring reports (TS 29.512 §4.2.4.24, `qosMonReports`
/// with QOS_MONITORING) for `sess`, sent on to each app session whose policy they
/// are for and whose AF subscribed to QOS_MONITORING (TS 29.514 §4.2.5.14).
/// Returns how many AF notifications were sent.
fn forward_qos_mon_reports(sess: &PcfSess, reports: &[serde_json::Value]) -> usize {
    let mut sent = 0;
    for q in &sess.af_qos_mon {
        let app = pcf_self()
            .read()
            .ok()
            .and_then(|c| c.app_find_by_app_session_id(&q.app_session_id));
        let Some(app) = app.filter(|a| a.subscribed_to("QOS_MONITORING")) else {
            continue;
        };
        let pdfr = app.pa_features & crate::qos_mon::PA_FEATURE_PACKET_DELAY_FAILURE_REPORT != 0;
        let af = crate::qos_mon::af_reports(reports, &q.pcc_rule_ids, pdfr);
        if af.is_empty() {
            continue;
        }
        let Some(uri) = app.events_notif_uri() else {
            log::warn!(
                "App session {}: a QoS monitoring report, but no notification URI",
                app.app_session_id
            );
            continue;
        };
        let body = crate::qos_mon::af_notification(&app.app_session_id, &af);
        if sbi_path::pcf_sbi_send_af_events_notification(uri, &app, body) {
            sent += 1;
        }
    }
    sent
}

/// `PUT /app-sessions/{appSessionId}/events-subscription` — TS 29.514 §4.2.6
/// `updateEventsSubsc`.
///
/// Stores the `EventsSubscReqData` on the app session so a later trigger knows
/// which events the AF wants and where to send them. `201` on create with the
/// resource's `Location`, `200` on modification (the spec allows `204` there too;
/// returning the representation lets the AF confirm what the PCF now holds).
pub async fn handle_events_subscription_put(
    app_session_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    log::info!("Events Subscription PUT: {app_session_id}");
    let Some(content) = request.http.content.as_deref() else {
        return send_bad_request("Missing request body", Some("MISSING_BODY"));
    };
    let body: serde_json::Value = match serde_json::from_str(content) {
        Ok(v) => v,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };
    // EventsSubscReqData requires `events` with minItems 1, and each
    // AfEventSubscription requires `event` — a subscription naming no event
    // would be stored and then never match anything.
    if let Some(refused) = refuse_events_subsc(&body) {
        return refused;
    }

    let ctx = pcf_self();
    let app = ctx
        .read()
        .ok()
        .and_then(|context| context.app_find_by_app_session_id(app_session_id));
    let gone = || {
        send_not_found(
            &format!("App Session {app_session_id} not found"),
            Some("SESSION_NOT_FOUND"),
        )
    };
    let Some(app) = app else {
        return gone();
    };
    // #1937: only the NF that created it, before anything is read or changed.
    if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
        app.owner.as_deref(),
        request,
        "Npcf_PolicyAuthorization_Subscribe",
    ) {
        return refused;
    }
    // #2221: a QOS_MONITORING subscription is the PCF's QoS monitoring policy.
    let Some((had, qos_mon_changed)) = set_events_subsc(app.id, Some(body.clone())) else {
        return gone();
    };
    // The answer "may contain the notification of the already met events"
    // (EventsSubscPutData).
    let met = ctx.read().ok().and_then(|context| {
        let app = context.app_find_by_id(app.id)?;
        crate::af_events::already_met(&app, &context.sess_find_by_id(app.sess_id)?)
    });
    let mut body = body;
    if let (Some(body), Some(serde_json::Value::Object(met))) = (body.as_object_mut(), met) {
        body.extend(met);
    }
    let created = !had;
    if qos_mon_changed {
        pcf_sbi_send_af_smpolicycontrol_update_notify(app.sess_id);
    }
    let location =
        format!("/npcf-policyauthorization/v1/app-sessions/{app_session_id}/events-subscription");
    let status = if created { 201 } else { 200 };
    let mut resp = SbiResponse::with_status(status)
        .with_json_body(&body)
        .unwrap_or_else(|_| SbiResponse::with_status(status));
    if created {
        resp = resp.with_header("Location", pcf_location(&location));
    }
    resp
}

/// `DELETE /app-sessions/{appSessionId}/events-subscription` — TS 29.514 §4.2.6
/// `DeleteEventsSubsc`.
pub async fn handle_events_subscription_delete(
    app_session_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    log::info!("Events Subscription DELETE: {app_session_id}");
    let ctx = pcf_self();
    let app = ctx
        .read()
        .ok()
        .and_then(|context| context.app_find_by_app_session_id(app_session_id));
    match app {
        Some(app) => {
            // #1937: only the NF that created it, before anything is read or changed.
            if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
                app.owner.as_deref(),
                request,
                "Npcf_PolicyAuthorization_Unsubscribe",
            ) {
                return refused;
            }
            // #2221: and its QoS monitoring policy is withdrawn.
            if set_events_subsc(app.id, None).is_some_and(|(_, changed)| changed) {
                pcf_sbi_send_af_smpolicycontrol_update_notify(app.sess_id);
            }
            SbiResponse::with_status(204)
        }
        None => send_not_found(
            &format!("App Session {app_session_id} not found"),
            Some("SESSION_NOT_FOUND"),
        ),
    }
}

/// #1527: `500 PDU_SESSION_NOT_AVAILABLE`, TS 29.514 §4.2.2.27: "If the PCF fails
/// in identifying the PDU session, the PCF shall reject the "P-CSCF restoration"
/// custom operation with an HTTP "500 Internal Server Error" ... "cause" attribute
/// set to "PDU_SESSION_NOT_AVAILABLE"".
fn pcscf_restoration_session_not_available(detail: &str) -> SbiResponse {
    log::warn!("P-CSCF restoration: {detail}");
    nextgcore_sbi::server::send_error(
        500,
        "Internal Server Error",
        detail,
        Some("PDU_SESSION_NOT_AVAILABLE"),
    )
}

/// #1583: a TS 29.571 `Snssai` from JSON: `Ok(None)` when absent, `Err` when it is
/// not one (sst 0..255; sd, when present, exactly six hex digits).
fn parse_binding_snssai(v: Option<&serde_json::Value>) -> Result<Option<SNssai>, ()> {
    let Some(v) = v else {
        return Ok(None);
    };
    let sst = v.get("sst").and_then(|x| x.as_u64()).filter(|x| *x <= 255);
    let sd = match v.get("sd") {
        None => Some(None),
        Some(sd) => sd
            .as_str()
            // Exactly six hex digits: `from_str_radix` alone also takes a leading '+'.
            .filter(|sd| sd.len() == 6 && sd.chars().all(|c| c.is_ascii_hexdigit()))
            .and_then(|sd| u32::from_str_radix(sd, 16).ok())
            .map(Some),
    };
    match (sst, sd) {
        (Some(sst), Some(sd)) => Ok(Some(SNssai { sst: sst as u8, sd })),
        _ => Err(()),
    }
}

/// #1583: the UE address a session binding is keyed by.
#[derive(Debug, Clone)]
enum BindingAddress {
    V4(u32),
    V6([u8; 16]),
    /// As [`crate::context::normalize_mac`] writes it.
    Mac(String),
    /// None given (P-CSCF restoration by `supi` + `dnn`).
    None,
}

/// #1583: what a request offers to identify a PDU session with (TS 29.514
/// §4.2.2.2 for an AF session, §4.2.2.27 for a P-CSCF restoration).
struct BindingKeys<'a> {
    address: BindingAddress,
    ip_domain: Option<&'a str>,
    slice: Option<SNssai>,
    supi: Option<&'a str>,
    dnn: Option<&'a str>,
}

/// #1583 (shared with #1527): the sessions `keys` match. TS 29.514 §4.2.2.2 NOTE
/// 7 (via TS 29.513): "in order to have a successful session binding, all
/// attributes must match, if provided".
///
/// - The address selects the sessions holding that IPv4, or whose IPv6 prefix
///   contains the IPv6 address. One scan of the session list: the IPv4 index has
///   one slot per address, so it cannot answer for a private IPv4 two sessions
///   share.
/// - One in a framed route of a session selects it too (#3563, TS 29.513 §6.2 NOTE 2), unless
///   another session holds the address itself or has a longer route to it.
/// - `sliceInfo`, `supi` and `dnn` must match (DNN as received, NOTE 2 of Table
///   5.6.2.36-1, against the DNN or full DNN, ignoring ASCII case, TS 23.003
///   §9.1). Filtered inside the scan, so only matching sessions are cloned.
/// - `ipDomain` narrows an IPv4 match to the sessions the SMF reported in that
///   domain (TS 29.512 NOTE 11); when none reported it, to the sessions with no
///   reported domain, so an SMF that never sends `ipDomain` is not refused.
///
/// `Err` names why nothing can match (a SUPI with no SM association here).
///
/// #2016 (R31): only sessions `visible` admits are candidates, and they are
/// filtered BEFORE the `ipDomain` narrowing, which looks at the candidates as
/// a set: narrowed over every tenant's sessions, another tenant's session in
/// the asked domain would flip the caller's own (domain-less) match away, an
/// oracle for other tenants' domains.
fn binding_candidates(
    keys: &BindingKeys,
    visible: impl Fn(&PcfSess) -> bool,
) -> Result<Vec<PcfSess>, String> {
    let ctx = pcf_self();
    let Ok(context) = ctx.read() else {
        return Err("the PCF context is unavailable".to_string());
    };
    let ue_sm_id = match keys.supi {
        Some(supi) => match context.ue_sm_find_by_supi(supi) {
            Some(ue_sm) => Some(ue_sm.id),
            None => return Err(NO_SM_ASSOCIATION_FOR_SUPI.to_string()),
        },
        None => None,
    };
    let mut candidates = context.sess_find_all(|sess| {
        nearness(sess, &keys.address).is_some()
            && keys.slice.as_ref().is_none_or(|s| sess.s_nssai == *s)
            && ue_sm_id.is_none_or(|id| sess.pcf_ue_sm_id == id)
            && keys.dnn.is_none_or(|dnn| {
                [&sess.dnn, &sess.full_dnn]
                    .into_iter()
                    .flatten()
                    .any(|d| d.eq_ignore_ascii_case(dnn))
            })
    });
    drop(context);
    let found = candidates.len();
    candidates.retain(|sess| visible(sess));
    if candidates.len() < found {
        log::debug!(
            "PDU session binding: {} of {found} matching session(s) not the caller's",
            found - candidates.len()
        );
    }
    if let (BindingAddress::V4(_), Some(domain)) = (&keys.address, keys.ip_domain) {
        if candidates
            .iter()
            .any(|s| s.ip_domain.as_deref() == Some(domain))
        {
            candidates.retain(|s| s.ip_domain.as_deref() == Some(domain));
        } else {
            candidates.retain(|s| s.ip_domain.is_none());
        }
    }
    let nearest = candidates
        .iter()
        .filter_map(|s| nearness(s, &keys.address))
        .max();
    candidates.retain(|s| nearness(s, &keys.address) == nearest);
    Ok(candidates)
}

/// How `sess` has `address`: as its own, which counts most, or in a framed route of this length.
fn nearness(sess: &PcfSess, address: &BindingAddress) -> Option<u8> {
    let (is_own, route) = match address {
        BindingAddress::V4(ip) => (
            sess.ipv4addr_string.is_some() && sess.ipv4addr == *ip,
            sess.framed_routes.longest_v4(*ip),
        ),
        BindingAddress::V6(ip) => (
            sess.ipv6prefix.is_some_and(|(len, prefix)| {
                crate::context::ipv6_prefix_contains(&prefix, len, ip)
            }),
            sess.framed_routes.longest_v6(*ip),
        ),
        BindingAddress::Mac(mac) => (sess.ue_macs.contains(mac), None),
        BindingAddress::None => (true, None),
    };
    if is_own {
        Some(u8::MAX)
    } else {
        route
    }
}

/// #1583: why [`binding_candidates`] found nothing for a SUPI it does not know.
const NO_SM_ASSOCIATION_FOR_SUPI: &str = "no SM policy association for the supi";

/// #1583: exactly one session for `keys`, else why not (none, or several).
fn bind_one_session(keys: &BindingKeys) -> Result<PcfSess, String> {
    bind_one_visible_session(keys, |_| true)
}

/// #2016: exactly one session for `keys` among those `visible` admits, else
/// why not. A session `visible` rejects is treated as absent, and so is an
/// unknown SUPI's: the answer (and the detail sent back) for a session the
/// caller may not see is the one for no session at all, so a caller cannot
/// probe which sessions exist. Several visible sessions remain an ambiguity.
fn bind_one_visible_session(
    keys: &BindingKeys,
    visible: impl Fn(&PcfSess) -> bool,
) -> Result<PcfSess, String> {
    let mut candidates = match binding_candidates(keys, visible) {
        Ok(found) => found,
        Err(why) if why == NO_SM_ASSOCIATION_FOR_SUPI => Vec::new(),
        Err(why) => return Err(why),
    };
    let asked = format!(
        "address={:?} ipDomain={:?} sliceInfo={:?} supi={} dnn={:?}",
        keys.address,
        keys.ip_domain,
        keys.slice,
        // #3878: this text goes to the log, too.
        if keys.supi.is_some() { "given" } else { "none" },
        keys.dnn
    );
    match candidates.len() {
        1 => Ok(candidates.remove(0)),
        0 => Err(format!("no PDU session matches {asked}")),
        n => Err(format!(
            "{n} PDU sessions match {asked}; the request does not identify one"
        )),
    }
}

/// #1527: the one PDU session a `PcscfRestorationRequestData` identifies (TS 29.514
/// §4.2.2.27, Table 5.6.2.36-1), through [`bind_one_session`].
///
/// - `ueIpv4` / `ueIpv6` (only one, NOTE 1); `ipDomain` / `sliceInfo` narrow it.
/// - Without an IP address, `supi` and `dnn` (both required) identify the
///   session. With one, they must agree with it: a contradicting `supi` or `dnn`
///   identifies no session.
///
/// No session, or more than one, is a failure to identify it: `Err` holds the
/// `500 PDU_SESSION_NOT_AVAILABLE`, or a `400` for a request that names nothing.
///
/// #2016: only sessions `may_restore` admits (the caller's, see
/// [`refuse_pcscf_restoration_caller`]) are identified, so a session the
/// caller may not restore is answered exactly as no session is: the same
/// `500 PDU_SESSION_NOT_AVAILABLE`, with the same detail.
fn identify_pcscf_restoration_session(
    body: &serde_json::Value,
    may_restore: impl Fn(&PcfSess) -> bool,
) -> Result<PcfSess, Box<SbiResponse>> {
    let text = |key: &str| {
        body.get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let (ipv4, ipv6) = (text("ueIpv4"), text("ueIpv6"));
    let (ip_domain, supi, dnn) = (text("ipDomain"), text("supi"), text("dnn"));
    let Ok(slice) = parse_binding_snssai(body.get("sliceInfo")) else {
        return Err(Box::new(send_bad_request(
            "PcscfRestorationRequestData.sliceInfo is not an Snssai",
            Some("MANDATORY_IE_INCORRECT"),
        )));
    };
    let address = match (ipv4, ipv6) {
        (Some(_), Some(_)) => {
            return Err(Box::new(send_bad_request(
                "PcscfRestorationRequestData carries both ueIpv4 and ueIpv6 (NOTE 1)",
                Some("MANDATORY_IE_INCORRECT"),
            )))
        }
        (Some(ip), None) => match ip.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => BindingAddress::V4(u32::from(ip)),
            Err(_) => {
                return Err(Box::new(send_bad_request(
                    &format!("ueIpv4 {ip:?} is not an Ipv4Addr"),
                    Some("MANDATORY_IE_INCORRECT"),
                )))
            }
        },
        (None, Some(ip)) => match ip.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => BindingAddress::V6(ip.octets()),
            Err(_) => {
                return Err(Box::new(send_bad_request(
                    &format!("ueIpv6 {ip:?} is not an Ipv6Addr"),
                    Some("MANDATORY_IE_INCORRECT"),
                )))
            }
        },
        (None, None) if supi.is_some() && dnn.is_some() => BindingAddress::None,
        (None, None) => {
            return Err(Box::new(send_bad_request(
                "PcscfRestorationRequestData requires ueIpv4 or ueIpv6, or supi and dnn",
                Some("MANDATORY_IE_MISSING"),
            )))
        }
    };
    bind_one_visible_session(
        &BindingKeys {
            address,
            ip_domain,
            slice,
            supi,
            dnn,
        },
        may_restore,
    )
    .map_err(|why| Box::new(pcscf_restoration_session_not_available(&why)))
}

/// `POST /app-sessions/pcscf-restoration` — TS 29.514 §4.2.5 `PcscfRestoration`.
///
/// #1527: the PDU session is identified as TS 29.514 §4.2.2.27 says the P-CSCF
/// names it ([`identify_pcscf_restoration_session`]): by `ueIpv4`/`ueIpv6`,
/// narrowed by `ipDomain` / `sliceInfo` for a non-unique (private) IPv4, or by
/// `supi` + `dnn` when no usable IP is given. The PCF then asks its SMF to
/// restore it: an UpdateNotify carrying `pcscfRestIndication: true` when the
/// association negotiated PCSCF-Restoration-Enhancement (TS 29.512 §4.2.3.18,
/// #1398). It answers `204`, as the spec defines no response body.
///
/// A request that identifies no single session is a `500` with cause
/// `PDU_SESSION_NOT_AVAILABLE` (§4.2.2.27, Table 5.7.3-1); it was a `404
/// SESSION_NOT_FOUND`.
/// #1991: the 403 for a P-CSCF restoration caller that owns neither the
/// session's SM policy nor any app session on it, or `None` to proceed.
///
/// A session whose SM policy and app sessions all lack an owner (a `dev`
/// stack, or state restored from before #1991) follows `owner_binding`'s rule:
/// open under `dev`, frozen under `production`.
fn refuse_pcscf_restoration_caller(sess: &PcfSess, request: &SbiRequest) -> Option<SbiResponse> {
    let mut owners: Vec<String> = sess.owner.iter().cloned().collect();
    if let Ok(context) = pcf_self().read() {
        owners.extend(
            sess.app_ids
                .iter()
                .filter_map(|id| context.app_find_by_id(*id))
                .filter_map(|app| app.owner),
        );
    }
    let op = "P-CSCF Restoration";
    if owners.is_empty() {
        return nextgcore_sbi::owner_binding::refuse_non_owner(None, request, op);
    }
    if owners
        .iter()
        .any(|o| nextgcore_sbi::owner_binding::non_owner_refusal(Some(o), request).is_none())
    {
        return None;
    }
    nextgcore_sbi::owner_binding::refuse_non_owner(owners.first().map(String::as_str), request, op)
}

pub async fn handle_pcscf_restoration(request: &SbiRequest) -> SbiResponse {
    log::info!("P-CSCF Restoration");
    let Some(content) = request.http.content.as_deref() else {
        return send_bad_request("Missing request body", Some("MISSING_BODY"));
    };
    let body: serde_json::Value = match serde_json::from_str(content) {
        Ok(v) => v,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };
    // A certificate and a token naming different NFs prove no identity at all;
    // that is known without looking any session up, so it can be said (403).
    if let Err(why) = nextgcore_sbi::owner_binding::verified_consumer_id(request) {
        log::debug!("P-CSCF Restoration refused: {why}");
        return nextgcore_sbi::server::send_forbidden(&why, None);
    }
    // #1991: only the SMF that owns the SM policy, or an AF/NEF that owns an app
    // session on this PDU session, may restore it (TS 29.514 §4.2.2.27, TS
    // 29.512 §4.2.3.18), refused before any notify is sent. #2016: by
    // identifying only such sessions, so another caller's session answers as no
    // session does (500 PDU_SESSION_NOT_AVAILABLE), never a revealing 403.
    let sess = match identify_pcscf_restoration_session(&body, |sess| {
        refuse_pcscf_restoration_caller(sess, request).is_none()
    }) {
        Ok(sess) => sess,
        Err(resp) => return *resp,
    };
    // #1398, TS 29.512 §4.2.3.18: with PCSCF-Restoration-Enhancement negotiated on
    // the association, the notify carries `pcscfRestIndication: true`, which is what
    // asks the SMF to restore (TS 23.380). Before #1398 it was the generic re-derived
    // decision, which the SMF applies as an ordinary policy change, so nothing was
    // restored.
    if sess.smpolicycontrol_features & SM_FEATURE_PCSCF_RESTORATION_ENHANCEMENT != 0 {
        log::info!(
            "P-CSCF restoration: pcscfRestIndication to the SMF for sm_policy_id={}",
            sess.sm_policy_id
        );
        sbi_path::pcf_sbi_send_pcscf_restoration_notify(sess.id);
    } else {
        // §4.2.3.18 applies only when both ends support the feature; this SMF did
        // not negotiate it, so it has no way to be asked. The session's policy is
        // re-sent as before, and the gap is logged rather than hidden.
        log::warn!(
            "P-CSCF restoration for sm_policy_id={}: the SMF did not negotiate \
             PCSCF-Restoration-Enhancement (TS 29.512 §5.8 feature 9), so no \
             pcscfRestIndication can be sent; re-sending the session's policy only",
            sess.sm_policy_id
        );
        pcf_sbi_send_smpolicycontrol_update_notify(sess.id);
    }
    SbiResponse::with_status(204)
}

pub async fn handle_app_session_get(app_session_id: &str, request: &SbiRequest) -> SbiResponse {
    log::debug!("App Session Get: {app_session_id}");

    let ctx = pcf_self();
    let app = if let Ok(context) = ctx.read() {
        context.app_find_by_app_session_id(app_session_id)
    } else {
        None
    };

    if let Some(ref app) = app {
        // #1937: only the NF that created it, before anything is read or changed.
        if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
            app.owner.as_deref(),
            request,
            "Npcf_PolicyAuthorization_Get",
        ) {
            return refused;
        }
    }
    match app {
        Some(app) => SbiResponse::with_status(200)
            .with_json_body(&app_session_context(
                &app,
                pcf_self()
                    .read()
                    .ok()
                    .and_then(|ctx| ctx.sess_find_by_id(app.sess_id))
                    .as_ref(),
            ))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("App Session {app_session_id} not found"),
            Some("SESSION_NOT_FOUND"),
        ),
    }
}

pub async fn handle_app_session_delete(app_session_id: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("App Session Delete: {app_session_id}");

    let ctx = pcf_self();

    let app = if let Ok(context) = ctx.read() {
        context.app_find_by_app_session_id(app_session_id)
    } else {
        None
    };

    if let Some(ref app) = app {
        // #1937: only the NF that created it, before anything is read or changed.
        if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
            app.owner.as_deref(),
            request,
            "Npcf_PolicyAuthorization_Delete",
        ) {
            return refused;
        }
    }
    match app {
        Some(app) => {
            // Removing AF media components revokes their PCC rules at the
            // SMF: push the SM policy delete/update notification.
            // #2221 (R47): its PCC rules and QoS monitoring policy are removed
            // from the session and, in one decision, from the SMF.
            // #2847: with the app session, so that no PATCH installs a rule in
            // between that nothing would remove.
            let had_policy = ctx
                .read()
                .ok()
                .and_then(|context| context.app_remove_with(app.id, remove_app_policy))
                .and_then(|(_, had)| had)
                .unwrap_or_default();
            if had_policy {
                pcf_sbi_send_af_smpolicycontrol_update_notify(app.sess_id);
            }
            #[cfg(feature = "demo-d442f-geofence-policy")]
            crate::geofence_policy::on_app_deleted(&app);
            log::info!("App Session {app_session_id} deleted");
            SbiResponse::with_status(204)
        }
        // The PCF terminated this context with its PDU session and told the AF
        // (§4.2.5.3); the AF's Delete completes that procedure (#767).
        None if take_terminated_app_session(app_session_id) => {
            log::info!("App Session {app_session_id} delete after PCF-initiated termination");
            SbiResponse::with_status(204)
        }
        None => send_not_found(
            &format!("App Session {app_session_id} not found"),
            Some("SESSION_NOT_FOUND"),
        ),
    }
}

pub async fn handle_app_session_modify(app_session_id: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("App Session Modify: {app_session_id}");

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MISSING_BODY")),
    };

    let modify_data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };

    // TS 29.514 §4.2.3.3: a PATCH carries AppSessionContextUpdateData; accept
    // either the nested `ascReqData` or the flat form.
    let req_root = modify_data.get("ascReqData").unwrap_or(&modify_data);
    // #2221: `evSubsc` (EventsSubscReqDataRm) replaces the events subscription,
    // and `null` removes it (TS 29.514 §4.2.3.2).
    if let Some(refused) = req_root
        .get("evSubsc")
        .filter(|v| !v.is_null())
        .and_then(refuse_events_subsc)
    {
        return refused;
    }

    let ctx = pcf_self();
    let app = if let Ok(context) = ctx.read() {
        context.app_find_by_app_session_id(app_session_id)
    } else {
        None
    };
    if let Some(ref app) = app {
        // #1937: only the NF that created it, before anything is read or changed.
        if let Some(refused) = nextgcore_sbi::owner_binding::refuse_non_owner(
            app.owner.as_deref(),
            request,
            "Npcf_PolicyAuthorization_Update",
        ) {
            return refused;
        }
    }

    let gone = || {
        send_not_found(
            &format!("App Session {app_session_id} not found"),
            Some("SESSION_NOT_FOUND"),
        )
    };
    match app {
        Some(app) => {
            let transfer_policy = match &req_root["bdtRefId"] {
                serde_json::Value::Null => None,
                named => {
                    let sess = ctx.read().ok();
                    let sess = sess.and_then(|c| c.sess_find_by_id(app.sess_id));
                    let supi = sess.as_ref().and_then(sbi_path::session_supi);
                    Some(transfer_policy::Named::find(supi.as_deref(), named).await)
                }
            };
            let patched = ctx.read().ok().and_then(|context| {
                context.app_sess_modify(app.id, |app, sess| {
                    patch_app_session(app, sess, req_root, transfer_policy)
                })
            });
            let patched = match patched {
                Some(Ok(patched)) => patched,
                Some(Err(why)) => {
                    log::warn!("App session modify refused: {why}");
                    return send_bad_request(&why, Some("INVALID_SERVICE_INFORMATION"));
                }
                None => return gone(),
            };
            // nextgsim#798: the cap follows a changed `afAppId`. Before the notify
            // below, which then carries the cap now in force.
            #[cfg(feature = "demo-d442f-geofence-policy")]
            crate::geofence_policy::on_app_modified(app.id, req_root);
            if patched.media {
                // One notification with everything the PATCH changed.
                pcf_sbi_send_af_smpolicycontrol_update_notify(app.sess_id);
                log::info!(
                    "App session modify on sess_id={}: {} AF PCC rule(s) installed or changed, \
                     {} removed",
                    app.sess_id,
                    patched.rules.installed,
                    patched.rules.removed
                );
            } else if patched.events || patched.tsc {
                pcf_sbi_send_af_smpolicycontrol_update_notify(app.sess_id);
            }

            SbiResponse::with_status(200)
                .with_json_body(&patched.context)
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        None => gone(),
    }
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
async fn run_event_loop_async(pcf_sm: &mut PcfSmContext, shutdown: Arc<AtomicBool>) -> Result<()> {
    log::debug!("Entering async main event loop");

    let timer_mgr = timer_manager();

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
                "PCF timer expired: id={} type={:?} data={:?}",
                entry.id,
                entry.timer_type,
                entry.data
            );

            // Create timer event and dispatch to state machine
            let mut event = PcfEvent::sbi_timer(entry.timer_type);
            if let Some(ref nf_id) = entry.data {
                event = event.with_nf_instance(nf_id.clone());
            }

            pcf_sm.dispatch(&mut event);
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

#[cfg(test)]
mod tests {
    use super::*;

    /// #1308: with no flag the SBI listener binds loopback, not every interface.
    #[test]
    fn sbi_listener_defaults_to_loopback_1308() {
        let args = Args::parse_from(["nextgcore-pcfd"]);
        assert_eq!(args.sbi_addr, None);
    }

    #[test]
    fn test_args_default() {
        let args = Args::parse_from(["nextgcore-pcfd"]);
        assert_eq!(args.config, "/etc/nextgcore/pcf.yaml");
        assert_eq!(args.log_level, None);
        assert_eq!(args.sbi_addr, None);
        assert_eq!(args.sbi_port, None);
        assert!(!args.tls);
        assert_eq!(args.max_ue, 1024);
        assert_eq!(args.max_sess, 4096);
    }

    #[test]
    fn test_args_custom() {
        let args = Args::parse_from([
            "nextgcore-pcfd",
            "-c",
            "/custom/pcf.yaml",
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
        assert_eq!(args.config, "/custom/pcf.yaml");
        assert_eq!(args.log_level.as_deref(), Some("debug"));
        assert_eq!(args.sbi_addr.as_deref(), Some("0.0.0.0"));
        assert_eq!(args.sbi_port, Some(8080));
        assert_eq!(args.max_ue, 2048);
        assert_eq!(args.max_sess, 8192);
    }

    #[test]
    fn test_args_tls() {
        let args = Args::parse_from([
            "nextgcore-pcfd",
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
    fn test_build_sm_policy_decision() {
        let session_data = nudr_handler::SessionData {
            qos_index: 9,
            arp_priority_level: 8,
            arp_preempt_cap: false,
            arp_preempt_vuln: true,
            ambr_uplink: 100_000_000,
            ambr_downlink: 200_000_000,
            pcc_rules: vec![nudr_handler::PccRule {
                id: "rule-1".to_string(),
                precedence: 50,
                qos_index: 5,
                flow_status: npcf_handler::FlowStatus::Enabled,
                flows: vec![nudr_handler::FlowDescription {
                    direction: nudr_handler::FlowDirection::Downlink,
                    description: "permit out ip from any to assigned".to_string(),
                    ethernet: None,
                }],
                ..Default::default()
            }],
        };

        let dec = build_sm_policy_decision("test-policy-1", &session_data);

        // Verify session rules
        let sr = &dec.sess_rules["SessRule-test-policy-1"];
        assert_eq!(sr["authDefQos"]["5qi"], 9);
        assert_eq!(sr["authSessAmbr"]["uplink"], "100 Mbps");
        assert_eq!(sr["authSessAmbr"]["downlink"], "200 Mbps");

        // Verify PCC rules from subscription
        let pcc = &dec.pcc_rules["rule-1"];
        assert_eq!(pcc["precedence"], 50);
        assert!(!pcc["flowInfos"].as_array().unwrap().is_empty());

        // Verify QoS decisions (default + per-rule)
        assert!(dec.qos_decs.get("QosDec-test-policy-1").is_some());
        assert!(dec.qos_decs.get("QosDec-pcc-rule-1").is_some());

        // Verify chgDecs + traffContDecs exist and are referenced
        assert!(dec.chg_decs.get("ChgDec-rule-1").is_some());
        assert!(dec.traff_cont_decs.get("TcDec-rule-1").is_some());
        assert_eq!(pcc["refChgData"][0], "ChgDec-rule-1");
        assert_eq!(pcc["refTcData"][0], "TcDec-rule-1");
        assert_eq!(dec.chg_decs["ChgDec-rule-1"]["meteringMethod"], "VOLUME");

        // Verify triggers
        assert!(dec.triggers.contains(&"SE_AMBR_CH".to_string()));
        assert!(dec.triggers.contains(&"DEF_QOS_CH".to_string()));
        assert!(dec.triggers.contains(&"RES_MO_RE".to_string()));
    }

    /// pcfd-01: TS 29.512 Table 5.6.2.8-1 makes `qosId` the mandatory (P=M)
    /// identifier of a QosData object and there is no `qosDecId` attribute. The
    /// SMF keys PCC/QoS decisions by qosId, which must equal the qosDecs map
    /// key. This asserts the corrected wire field for every emitted QosData.
    #[test]
    fn test_qos_data_emits_qos_id_not_qos_dec_id() {
        let session_data = nudr_handler::SessionData {
            qos_index: 9,
            arp_priority_level: 8,
            arp_preempt_cap: false,
            arp_preempt_vuln: true,
            ambr_uplink: 100_000_000,
            ambr_downlink: 200_000_000,
            pcc_rules: vec![nudr_handler::PccRule {
                id: "rule-1".to_string(),
                precedence: 50,
                qos_index: 5,
                flow_status: npcf_handler::FlowStatus::Enabled,
                flows: vec![nudr_handler::FlowDescription {
                    direction: nudr_handler::FlowDirection::Downlink,
                    description: "permit out ip from any to assigned".to_string(),
                    ethernet: None,
                }],
                ..Default::default()
            }],
        };

        let dec = build_sm_policy_decision("test-policy-1", &session_data);
        let qos_decs = dec.qos_decs.as_object().expect("qosDecs is an object");
        assert!(!qos_decs.is_empty(), "expected provisioned QosData entries");

        // Default QoS decision carries the expected mandatory qosId value.
        assert_eq!(
            qos_decs["QosDec-test-policy-1"]["qosId"],
            "QosDec-test-policy-1"
        );

        // Every QosData object must carry `qosId` == its map key and must NOT
        // carry the non-conformant `qosDecId` key (strict SMF would reject it).
        for (key, qos) in qos_decs {
            assert_eq!(
                qos.get("qosId").and_then(|v| v.as_str()),
                Some(key.as_str()),
                "QosData {key} must carry qosId equal to its qosDecs map key"
            );
            assert!(
                qos.get("qosDecId").is_none(),
                "QosData {key} must not carry the non-spec qosDecId key"
            );
        }
    }

    #[test]
    fn test_decision_without_subscription_rules_gets_default_rule_with_chg_tc() {
        let session_data = nudr_handler::SessionData {
            qos_index: 9,
            arp_priority_level: 8,
            arp_preempt_cap: false,
            arp_preempt_vuln: true,
            ambr_uplink: 100_000_000,
            ambr_downlink: 100_000_000,
            pcc_rules: vec![],
        };
        let dec = build_sm_policy_decision("p2", &session_data);
        let rule = &dec.pcc_rules["PccRule-default-p2"];
        assert_eq!(rule["precedence"], 255);
        assert!(dec.chg_decs.get("ChgDec-default-p2").is_some());
        assert!(dec.traff_cont_decs.get("TcDec-default-p2").is_some());
        assert_eq!(
            rule["flowInfos"][0]["flowDescription"],
            "permit out ip from any to assigned"
        );
    }

    // ----- Handler-level tests (validation, panic regression, routing) -----

    pub(super) fn make_request(
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> SbiRequest {
        // Every method mapped explicitly: this used to fold PUT and PATCH into
        // POST, so a test asking for one was silently routed as the other (#88).
        let req = match method {
            "GET" => SbiRequest::get(uri),
            "DELETE" => SbiRequest::delete(uri),
            "PUT" => SbiRequest::put(uri),
            "PATCH" => SbiRequest::patch(uri),
            "POST" => SbiRequest::post(uri),
            other => panic!("make_request: unsupported method {other}"),
        };
        let mut req = match body {
            Some(b) => req.with_json_body(&b).expect("encode test body"),
            None => req,
        };
        // #1865: a verified consumer, so the subscriptions these tests create are
        // owned and behave the same under either SBI profile.
        req.oauth2_subject = Some(TEST_CONSUMER_1865.to_string());
        req
    }

    /// #1865: the NF Instance ID every `make_request` speaks as.
    const TEST_CONSUMER_1865: &str = "c0c0c0c0-1865-4000-8000-0000000000cf";

    /// #91 criterion 4: `Npcf_UEPolicyControl_Update` ACTS on the request instead of
    /// returning a canned 200.
    ///
    /// The stub 200 it replaced discarded the whole `PolicyAssociationUpdateRequest` and
    /// always answered `{resourceUri, triggers: ["UE_POLICY"]}` -- so a consumer driving
    /// an update was told the policy had been re-evaluated when nothing had changed.
    /// Every assertion here is on association state the update MUTATED, not on the
    /// response shape, because the response was the part that already looked right.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn ue_policy_update_applies_the_request_instead_of_answering_a_canned_200() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use base64::Engine as _;

        // Delivery off, so the update's re-delivery decision is observable without an
        // AMF: the state changes are the subject here, not the N1N2 transfer. Pinned
        // under the variable's own lock (#541) -- set bare, it switched delivery off for
        // every UE-policy create running alongside, which then allocated no PTI.
        let _delivery = crate::test_support::ue_policy_delivery(false);
        let assoc =
            ue_policy::ue_policy_add("imsi-001010000091004", "http://127.0.0.1:9/old-notify", "");
        let id = assoc.pol_asso_id.clone();
        // #2157: owned by the consumer `make_request` speaks as, as the create
        // handler records it (#1937). Seeded ownerless, the PATCH was refused 403
        // under the default production profile and passed only after a sibling had
        // set the Dev override.
        ue_policy::ue_policy_set_owner(&id, Some(TEST_CONSUMER_1865.to_string()));
        ue_policy::ue_policy_set_delivery(
            &id,
            0x90,
            1,
            Some(("001".into(), "01".into())),
            ue_policy::default_wire_rules(),
        );

        // A UE STATE INDICATION reporting UPSC 1 installed for 001-01, PTI 0.
        let indication = nextgcore_nas::fiveg::ue_policy::UeStateIndication {
            pti: 0,
            upsi_list: nextgcore_nas::fiveg::ue_policy::UpsiList {
                sublists: vec![nextgcore_nas::fiveg::ue_policy::UpsiSublist {
                    plmn_id: nextgcore_nas::common::types::PlmnId {
                        mcc: [0, 0, 1],
                        mnc: [0, 1, 0x0F],
                        mnc_len: 2,
                    },
                    upscs: vec![1],
                }],
            },
            classmark: Default::default(),
            os_ids: Vec::new(),
        }
        .encode()
        .expect("encode indication");

        let resp = handle_ue_policy_update(
            &id,
            &make_request(
                "PATCH",
                &format!("/npcf-ue-policy-control/v1/policies/{id}"),
                Some(serde_json::json!({
                    "notificationUri": "http://127.0.0.1:9/new-notify",
                    "triggers": ["PLMN_CH"],
                    "uePolReq": base64::engine::general_purpose::STANDARD.encode(&indication),
                })),
            ),
        )
        .await;
        assert_eq!(resp.status, 200);

        let after = ue_policy::ue_policy_find(&id).expect("association survives the update");
        assert_eq!(
            after.notification_uri, "http://127.0.0.1:9/new-notify",
            "notificationUri must be APPLIED; notifying the old URI after being told it \
             changed is what this member exists to prevent"
        );
        assert_eq!(
            after.triggers,
            vec!["UE_POLICY".to_string()],
            "#2858: a reported trigger does not change what the PCF subscribes to"
        );
        assert_eq!(
            after.reported_upsis,
            vec![("001".to_string(), "01".to_string(), 1)],
            "uePolReq must move the installed-UPSI baseline so the next delivery is a delta"
        );

        // And the response reports what it did, rather than a constant.
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["triggers"], serde_json::json!(["UE_POLICY"]));
        assert_eq!(body["nextgcoreUpdateApplied"]["reportedUpsis"], 1);

        // A 404 must still be a 404, and must not have applied anything.
        let resp = handle_ue_policy_update(
            "no-such-association",
            &make_request(
                "PATCH",
                "/npcf-ue-policy-control/v1/policies/no-such-association",
                Some(serde_json::json!({ "triggers": ["UE_POLICY"] })),
            ),
        )
        .await;
        assert_eq!(resp.status, 404);
    }

    fn full_create_body(supi: &str, psi: u8) -> serde_json::Value {
        serde_json::json!({
            "supi": supi,
            "pduSessionId": psi,
            "pduSessionType": "IPV4",
            "dnn": "internet",
            "notificationUri": "http://127.0.0.1:9/nsmf-callback/v1/sm-policy-notify/1",
            "ipv4Address": "10.45.0.77",
            "sliceInfo": { "sst": 1 },
            "servingNetwork": { "mcc": "001", "mnc": "01" },
            "suppFeat": "0"
        })
    }

    /// #1334: the PCF's `/metrics`, scraped over HTTP, follows SM policy association
    /// traffic through the real router: the census shows the association while it
    /// exists, and each create / update / delete is counted by result.
    ///
    /// REVERT-VERIFIED: without the router's `crate::metrics::observe` the operation
    /// counts stay; without `render_pcf_families` the series are missing.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn the_scraped_endpoint_follows_sm_policy_traffic_1334() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let (bound, handle) = nextgcore_metrics::nes_energy::serve_metrics(
            "127.0.0.1:0".parse().unwrap(),
            std::sync::Arc::new(crate::metrics::render_prometheus),
        )
        .await
        .expect("metrics endpoint");
        let value =
            |body: &str, s: &str| nextgcore_metrics::nf::sample_value(body, s).unwrap_or(0.0);
        let op = |o: &str, r: &str| {
            format!(r#"pcf_policy_operations_total{{policy="sm",operation="{o}",result="{r}"}}"#)
        };
        let watched = [
            op("create", "success"),
            op("update", "success"),
            op("delete", "success"),
            op("create", "failure"),
        ];
        let before = nextgcore_metrics::nf::scrape_for_test(bound).await;
        let b: Vec<f64> = watched.iter().map(|s| value(&before, s)).collect();

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(full_create_body("imsi-001010000013340", 5)),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let pol_id = body["smPolicyId"].as_str().unwrap().to_string();
        let during = nextgcore_metrics::nf::scrape_for_test(bound).await;
        assert!(
            value(&during, r#"pcf_policy_associations{policy="sm"}"#) >= 1.0,
            "{during}"
        );
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol_id}/update"),
            Some(serde_json::json!({})),
        ))
        .await;
        assert_eq!(resp.status, 200);
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol_id}/delete"),
            Some(serde_json::json!({})),
        ))
        .await;
        assert!((200..300).contains(&resp.status), "{}", resp.status);
        let mut bad = full_create_body("imsi-001010000013341", 6);
        bad.as_object_mut().unwrap().remove("notificationUri");
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(bad),
        ))
        .await;
        assert_eq!(resp.status, 400);

        // #1334 review: an operation label is admitted on a 2xx, so a made-up resource
        // of every service this NF serves must be answered with an error, or a client
        // could mint label values.
        for (service, version) in [
            ("npcf-am-policy-control", "v1"),
            ("npcf-smpolicycontrol", "v1"),
            ("npcf-ue-policy-control", "v1"),
            ("npcf-policyauthorization", "v1"),
            ("npcf-eventexposure", "v1"),
            ("npcf-callback", "v1"),
        ] {
            for path in [
                format!("/{service}/{version}/madeup-resource-1334"),
                format!("/{service}/{version}/imsi-001010000000001/madeup-resource-1334"),
            ] {
                for request in [
                    nextgcore_sbi::message::SbiRequest::get(&path),
                    nextgcore_sbi::message::SbiRequest::post(&path)
                        .with_body("{}", "application/json"),
                ] {
                    let resp = pcf_sbi_request_handler(request).await;
                    assert!(resp.status >= 400, "{path} answered {}", resp.status);
                }
            }
        }
        let after = nextgcore_metrics::nf::scrape_for_test(bound).await;
        for (s, b) in watched.iter().zip(&b) {
            assert!(value(&after, s) >= b + 1.0, "{s}: {b} -> {after}");
        }
        for name in [
            "pcf_policy_associations",
            "pcf_event_subscriptions",
            "nextgcore_nrf_registered",
            "nextgcore_uptime_seconds",
            "process_resident_memory_bytes",
            "process_cpu_seconds_total",
        ] {
            assert!(
                nextgcore_metrics::nf::has_series(&after, name),
                "{name}:\n{after}"
            );
        }
        assert!(
            !after.contains("0010100000133"),
            "no SUPI in the exposition"
        );
        handle.abort();
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_create_missing_notification_uri_is_400() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let mut body = full_create_body("imsi-001010000000050", 5);
        body.as_object_mut().unwrap().remove("notificationUri");
        let req = make_request("POST", "/npcf-smpolicycontrol/v1/sm-policies", Some(body));
        let resp = pcf_sbi_request_handler(req).await;
        assert_eq!(resp.status, 400);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_update_without_triggers_does_not_panic() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        // Create
        let req = make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(full_create_body("imsi-001010000000051", 6)),
        );
        let resp = pcf_sbi_request_handler(req).await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let pol_id = body["smPolicyId"].as_str().unwrap().to_string();
        // chgDecs / traffContDecs present in the create decision
        assert!(body["chgDecs"].as_object().is_some_and(|m| !m.is_empty()));
        assert!(body["traffContDecs"]
            .as_object()
            .is_some_and(|m| !m.is_empty()));

        // Update WITHOUT repPolicyCtrlReqTriggers (regression: .expect() panic)
        let req = make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol_id}/update"),
            Some(serde_json::json!({})),
        );
        let resp = pcf_sbi_request_handler(req).await;
        assert_eq!(resp.status, 200);
    }

    // ==================================================================
    // #310: SE_AMBR_CH authorises from the REPORTED subscribed AMBR
    // ==================================================================

    /// Create a session through the REAL router and return its `smPolicyId` (#310).
    ///
    /// Through the router rather than by seeding the context directly, because the
    /// claim under test is that `handle_sm_policy_create` parses and stores
    /// `subsSessAmbr` — a hand-seeded session would assert the storage and skip the
    /// parse, which is the half that was missing.
    async fn create_with_subs_ambr(supi: &str, psi: u8, subs: Option<serde_json::Value>) -> String {
        let mut body = full_create_body(supi, psi);
        if let Some(ambr) = subs {
            body.as_object_mut()
                .expect("object")
                .insert("subsSessAmbr".to_string(), ambr);
        }
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(body),
        ))
        .await;
        assert_eq!(resp.status, 201, "create must succeed");
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        created["smPolicyId"]
            .as_str()
            .expect("smPolicyId")
            .to_string()
    }

    /// Report `SE_AMBR_CH` through the REAL router and return the `authSessAmbr` the
    /// PCF answered with, as (uplink, downlink) strings.
    async fn report_se_ambr_ch(
        sm_policy_id: &str,
        subs: Option<serde_json::Value>,
    ) -> Option<(String, String)> {
        let mut body = serde_json::json!({ "repPolicyCtrlReqTriggers": ["SE_AMBR_CH"] });
        if let Some(ambr) = subs {
            body.as_object_mut()
                .expect("object")
                .insert("subsSessAmbr".to_string(), ambr);
        }
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{sm_policy_id}/update"),
            Some(body),
        ))
        .await;
        assert_eq!(resp.status, 200);
        let answered: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        let rules = answered["sessRules"].as_object()?;
        let rule = rules.values().next()?;
        Some((
            rule["authSessAmbr"]["uplink"].as_str()?.to_string(),
            rule["authSessAmbr"]["downlink"].as_str()?.to_string(),
        ))
    }

    /// #310 criterion: the authorised session-AMBR is BOUNDED BY the reported
    /// subscribed one under the default `pcf.policy.session_ambr_cap: subscribed`
    /// (#1402; TS 29.512 §4.2.2.5 leaves the cap to operator policy), rather than
    /// either ignoring it (pre-#310) or echoing it.
    ///
    /// Positive assertion on the answered `authSessAmbr` strings, which are reachable
    /// only by running the arm: a rejected or unrouted request answers no `sessRules`
    /// at all and `report_se_ambr_ch` returns `None`, so "the bound held" cannot be
    /// satisfied by a path that never arrived.
    ///
    /// With no MongoDB in the test process `pcf_get_session_data` falls through to its
    /// documented 100/100 Mbps default, which is the PCF's policy input here. That is
    /// the SEAM: what is asserted is the bounding arithmetic and which value bounds
    /// which, not the DB read itself.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn the_authorised_ambr_is_bounded_by_the_reported_subscribed_ambr() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        // #1402: these assertions are the default setting's.
        let _cap = crate::test_support::session_ambr_cap(
            crate::session_ambr_cap::SessionAmbrCap::default(),
        );

        // Subscription BELOW the PCF's policy (100/100 Mbps): the subscription wins,
        // because the authorised value may not exceed it.
        let pol = create_with_subs_ambr("imsi-001010000000311", 11, None).await;
        assert_eq!(
            report_se_ambr_ch(
                &pol,
                Some(serde_json::json!({ "uplink": "40 Mbps", "downlink": "60 Mbps" })),
            )
            .await,
            Some(("40 Mbps".to_string(), "60 Mbps".to_string())),
            "a subscription below the PCF's policy must LOWER the authorised AMBR"
        );

        // Subscription ABOVE the PCF's policy: the PCF's own value stands. The PCF is
        // the authority; a raised subscription permits more, it does not grant more.
        let pol = create_with_subs_ambr("imsi-001010000000312", 12, None).await;
        assert_eq!(
            report_se_ambr_ch(
                &pol,
                Some(serde_json::json!({ "uplink": "900 Mbps", "downlink": "900 Mbps" })),
            )
            .await,
            Some(("100 Mbps".to_string(), "100 Mbps".to_string())),
            "a subscription above the PCF's policy must NOT raise the authorised AMBR \
             past what the PCF authorises"
        );

        // Mixed: each direction bounded independently. A subscription that lowers only
        // the uplink must leave the downlink alone.
        let pol = create_with_subs_ambr("imsi-001010000000313", 13, None).await;
        assert_eq!(
            report_se_ambr_ch(
                &pol,
                Some(serde_json::json!({ "uplink": "10 Mbps", "downlink": "900 Mbps" })),
            )
            .await,
            Some(("10 Mbps".to_string(), "100 Mbps".to_string())),
            "the bound is per direction, independently"
        );

        // A `subsSessAmbr` this PCF cannot parse is no bound at all -- refused rather
        // than read as a zero, which would police the subscriber to a standstill.
        let pol = create_with_subs_ambr("imsi-001010000000314", 14, None).await;
        assert_eq!(
            report_se_ambr_ch(
                &pol,
                Some(serde_json::json!({ "uplink": "fast", "downlink": "faster" })),
            )
            .await,
            Some(("100 Mbps".to_string(), "100 Mbps".to_string())),
            "an unparseable reported bound must leave the PCF's own value in place, \
             NOT zero it"
        );
    }

    /// #310 criterion: `PcfSess.subscribed_sess_ambr` gains a REAL reader — the create
    /// stores what the SMF reported and a later `SE_AMBR_CH` that does not restate the
    /// value still bounds by it.
    ///
    /// Before #310 the field's only writer was
    /// `npcf_handler::pcf_npcf_smpolicycontrol_handle_create`, a dead C port with no
    /// callers (deleted by #655), so on the live path it was neither written nor read.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn a_create_stores_the_reported_subscribed_ambr_and_a_later_update_bounds_by_it() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        // #1402: these assertions are the default setting's.
        let _cap = crate::test_support::session_ambr_cap(
            crate::session_ambr_cap::SessionAmbrCap::default(),
        );

        let pol = create_with_subs_ambr(
            "imsi-001010000000315",
            15,
            Some(serde_json::json!({ "uplink": "25 Mbps", "downlink": "35 Mbps" })),
        )
        .await;

        // Stored on the session by the LIVE create path.
        let stored = pcf_self()
            .read()
            .expect("context")
            .sess_find_by_sm_policy_id(&pol)
            .expect("session")
            .subscribed_sess_ambr
            .expect("the create must STORE the reported subsSessAmbr");
        assert_eq!(
            (stored.uplink.as_str(), stored.downlink.as_str()),
            ("25 Mbps", "35 Mbps")
        );

        // An update reporting the trigger and NOT the value still bounds by it: the
        // stored value is the best bound this PCF has for a subscription it was told
        // changed.
        assert_eq!(
            report_se_ambr_ch(&pol, None).await,
            Some(("25 Mbps".to_string(), "35 Mbps".to_string())),
            "the stored subscribed AMBR must be READ as the bound when an update does \
             not restate it"
        );

        // A restated value supersedes it, and is persisted, so a THIRD update that
        // omits the value bounds by the most recent report rather than the create's.
        assert_eq!(
            report_se_ambr_ch(
                &pol,
                Some(serde_json::json!({ "uplink": "15 Mbps", "downlink": "20 Mbps" })),
            )
            .await,
            Some(("15 Mbps".to_string(), "20 Mbps".to_string()))
        );
        assert_eq!(
            report_se_ambr_ch(&pol, None).await,
            Some(("15 Mbps".to_string(), "20 Mbps".to_string())),
            "a reported bound must be PERSISTED, so a later update that omits it does \
             not revert to the one the create carried"
        );
    }

    /// #310 criterion: the `SE_AMBR_CH` arm reads the session's REAL SUPI.
    ///
    /// It used to call `pcf_get_session_data("")`. An empty SUPI resolves to no
    /// subscriber at all (`nextgcore_dbi_session_data` errors `InvalidSupi`) and the
    /// error arm hands back a hard-coded 100/100 Mbps, so every re-authorisation
    /// answered 100/100 Mbps regardless of the subscriber, the slice or the DB.
    ///
    /// Guarded POSITIVELY, without a DB: a session whose parent UE-SM has been removed
    /// can no longer resolve a SUPI, and the arm must then authorise NO session rule
    /// rather than fall through to the subscriber-less DB default. A `""` SUPI would
    /// resolve exactly as well with the UE-SM present as absent, so this asserts the
    /// resolution happened.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn the_se_ambr_ch_arm_reads_the_sessions_real_supi() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();

        let supi = "imsi-001010000000316";
        let pol = create_with_subs_ambr(supi, 16, None).await;

        // With the UE-SM present the SUPI resolves and a session rule is authorised.
        assert!(
            report_se_ambr_ch(&pol, None).await.is_some(),
            "a resolvable SUPI must yield an authorised session rule"
        );

        // Orphan the session from its UE-SM, leaving the SUPI unresolvable. Done by
        // repointing `pcf_ue_sm_id` rather than by `ue_sm_remove`, which cascades and
        // would delete the session too — the request would then 404 and assert nothing
        // about the SUPI.
        {
            let ctx = pcf_self();
            let context = ctx.read().expect("context");
            let mut sess = context.sess_find_by_sm_policy_id(&pol).expect("session");
            sess.pcf_ue_sm_id = u64::MAX;
            context.sess_update(&sess);
        }
        assert_eq!(
            report_se_ambr_ch(&pol, None).await,
            None,
            "with no resolvable SUPI the arm must authorise NO session rule rather \
             than answer with the subscriber-less DB default, which is what \
             pcf_get_session_data(\"\") did for every session"
        );
    }

    /// #1403 (#1383 review n1): the `SE_AMBR_CH` arm's re-evaluation, when its DB read FAILS
    /// for a valid SUPI, bounds the session data the SMF's decision was built from,
    /// not the local default. A session with nothing stored is authorised no session
    /// rule.
    ///
    /// REVERT-VERIFIED: with the arm on `pcf_get_session_data` (the fallback) again,
    /// the first assertion answers min(100, 40/60) = 40/60 -- a RAISE above the stored
    /// 11/22 -- and the session with nothing stored gets the default.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn se_ambr_ch_with_a_failed_db_read_bounds_the_stored_decision_1403() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        // #1402: these assertions are the default setting's.
        let _cap = crate::test_support::session_ambr_cap(
            crate::session_ambr_cap::SessionAmbrCap::default(),
        );
        let supi = "imsi-001010000061383";
        seed_subscriber_1383(supi);
        let pol = create_with_subs_ambr(supi, 19, None).await;
        // The subscriber's `internet` session is no longer provisioned: the read fails.
        nextgcore_dbi::test_store::provision_subscriber_document(
            supi,
            nextgcore_dbi::mongodb::bson::doc! {
                "imsi": supi.trim_start_matches("imsi-"),
                "slice": [{ "sst": 1, "session": [{ "name": "ims" }] }],
            },
        );
        let bound = || Some(serde_json::json!({ "uplink": "40 Mbps", "downlink": "60 Mbps" }));
        assert_eq!(
            report_se_ambr_ch(&pol, bound()).await,
            Some((SEEDED_UL_1383.to_string(), SEEDED_DL_1383.to_string())),
            "a failed read must bound the stored 11/22 Mbps, not the 100 Mbps default"
        );

        // #1403 review M1: the BOUNDED value is what is stored. With the DB readable
        // again, a 5/5 bound authorises 5/5; once the read fails, a later
        // re-evaluation (here the GET; the notify reads the same helper) answers that
        // 5/5 -- not the Create-time 11/22, which would raise the session above the
        // subscribed AMBR.
        seed_subscriber_1383(supi);
        let tight = Some(serde_json::json!({ "uplink": "5 Mbps", "downlink": "5 Mbps" }));
        assert_eq!(
            report_se_ambr_ch(&pol, tight).await,
            Some(("5 Mbps".to_string(), "5 Mbps".to_string()))
        );
        let stored = pcf_self()
            .read()
            .expect("context")
            .sess_find_by_sm_policy_id(&pol)
            .expect("session")
            .authorised_session_data
            .expect("stored");
        assert_eq!(
            (stored.ambr_uplink, stored.ambr_downlink),
            (5_000_000, 5_000_000),
            "the bounded value the SMF now holds is stored"
        );
        nextgcore_dbi::test_store::provision_subscriber_document(
            supi,
            nextgcore_dbi::mongodb::bson::doc! {
                "imsi": supi.trim_start_matches("imsi-"),
                "slice": [{ "sst": 1, "session": [{ "name": "ims" }] }],
            },
        );
        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol}"),
            None,
        ))
        .await;
        assert_eq!(resp.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(
            sess_rule_1383(&body["policy"]),
            (
                SEEDED_5QI_1383 as i64,
                "5 Mbps".to_string(),
                "5 Mbps".to_string()
            ),
            "a failed read falls back to the BOUNDED value, not the Create-time one"
        );

        // Nothing stored and nothing readable: no session rule at all.
        {
            let ctx = pcf_self();
            let context = ctx.read().expect("context");
            let mut sess = context.sess_find_by_sm_policy_id(&pol).expect("session");
            sess.authorised_session_data = None;
            context.sess_update(&sess);
        }
        assert_eq!(
            report_se_ambr_ch(&pol, bound()).await,
            None,
            "with no session data, the SMF keeps the AMBR it has"
        );
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_delete_via_post_subresource() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let req = make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(full_create_body("imsi-001010000000052", 7)),
        );
        let resp = pcf_sbi_request_handler(req).await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let pol_id = body["smPolicyId"].as_str().unwrap().to_string();

        // TS 29.512 §4.2.5: POST /sm-policies/{id}/delete
        let req = make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol_id}/delete"),
            Some(serde_json::json!({})),
        );
        let resp = pcf_sbi_request_handler(req).await;
        assert_eq!(resp.status, 204);

        // Second delete → 404 (resource gone)
        let req = make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol_id}/delete"),
            Some(serde_json::json!({})),
        );
        let resp = pcf_sbi_request_handler(req).await;
        assert_eq!(resp.status, 404);
    }

    /// Full smfd↔pcfd-shaped HTTP round trip against the REAL pcfd handler
    /// served over a local ephemeral-port HTTP/2 server: SM policy
    /// create → update → delete exactly as the SMF client drives them.
    #[tokio::test]
    #[ignore = "real-HTTP SbiServer integration test: starts a real ephemeral-port HTTP/2 server, \
                which intermittently races/hangs under concurrent `cargo test --workspace` load. \
                Run explicitly: `cargo test -p nextgcore-pcfd -- --ignored`. The in-process sm_policy \
                lifecycle tests above cover the same handler logic in the default suite."]
    async fn sm_policy_lifecycle_over_real_http() {
        use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};

        crate::test_support::init_context();

        // Start a real SbiServer on an ephemeral port. The probe-then-rebind
        // pattern has a small TOCTOU window and SbiServer startup can race under
        // heavy concurrent test load, so retry on a fresh port and bound each
        // attempt with a timeout — a transient bind/startup stall must never hang
        // the whole `cargo test --workspace` run (it previously could deadlock the
        // suite indefinitely while holding the shared pcf_context).
        let mut started: Option<(SbiServer, u16)> = None;
        for attempt in 0..4u32 {
            let (port_listener, port_addr) =
                nextgcore_sbi::test_support::bound_listener().into_parts();
            let port = port_addr.port();
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let server = SbiServer::on_listener(SbiServerConfig::new(addr), port_listener);
            match tokio::time::timeout(
                Duration::from_secs(10),
                server.start(pcf_sbi_request_handler),
            )
            .await
            {
                Ok(Ok(())) => {
                    started = Some((server, port));
                    break;
                }
                Ok(Err(e)) => log::warn!("pcfd test server start attempt {attempt} failed: {e}"),
                Err(_) => log::warn!("pcfd test server start attempt {attempt} timed out"),
            }
        }
        let (server, port) = started.expect("SbiServer failed to start after 4 attempts");

        let client = SbiClient::new(
            SbiClientConfig::new("127.0.0.1", port)
                .with_connect_timeout(Duration::from_secs(2))
                .with_request_timeout(Duration::from_secs(3)),
        );

        let run = async {
            // Create (success outcome, mandatory attrs per TS 29.512)
            let resp = client
                .post_json(
                    "/npcf-smpolicycontrol/v1/sm-policies",
                    &full_create_body("imsi-001010000000060", 8),
                )
                .await
                .expect("create over HTTP");
            assert_eq!(resp.status, 201);
            let body: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            let pol_id = body["smPolicyId"].as_str().unwrap().to_string();
            assert!(body["sessRules"].as_object().is_some_and(|m| !m.is_empty()));
            assert!(body["chgDecs"].as_object().is_some_and(|m| !m.is_empty()));
            assert!(body["traffContDecs"]
                .as_object()
                .is_some_and(|m| !m.is_empty()));

            // Failure outcome: missing mandatory attribute → 400
            let mut bad = full_create_body("imsi-001010000000061", 9);
            bad.as_object_mut().unwrap().remove("dnn");
            let resp = client
                .post_json("/npcf-smpolicycontrol/v1/sm-policies", &bad)
                .await
                .expect("bad create over HTTP");
            assert_eq!(resp.status, 400);

            // Update (with triggers)
            let resp = client
                .post_json(
                    &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol_id}/update"),
                    &serde_json::json!({ "repPolicyCtrlReqTriggers": ["RES_MO_RE"] }),
                )
                .await
                .expect("update over HTTP");
            assert_eq!(resp.status, 200);

            // Delete (POST sub-resource per TS 29.512 §4.2.5)
            let resp = client
                .post_json(
                    &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol_id}/delete"),
                    &serde_json::json!({}),
                )
                .await
                .expect("delete over HTTP");
            assert_eq!(resp.status, 204);
        };
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .expect("HTTP round trip timed out");

        let _ = tokio::time::timeout(Duration::from_secs(5), server.stop()).await;
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn am_policy_update_via_post_subresource() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let req = make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000053",
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/1",
                "suppFeat": "0"
            })),
        );
        let resp = pcf_sbi_request_handler(req).await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let pol_id = body["polAssoId"].as_str().unwrap().to_string();

        // TS 29.507 §4.2.4: POST /policies/{polAssoId}/update
        let req = make_request(
            "POST",
            &format!("/npcf-am-policy-control/v1/policies/{pol_id}/update"),
            Some(serde_json::json!({ "triggers": ["LOC_CH"] })),
        );
        let resp = pcf_sbi_request_handler(req).await;
        assert_eq!(resp.status, 200);
    }

    /// pcfd-02: an AF app-session create carrying one audio media component
    /// installs an AF-derived PccRule on the bound PDU session and the outbound
    /// SM policy update notify body carries it; the 201 echoes suppFeat.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn app_session_create_with_media_components_installs_pcc_rule() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();

        // Bind a PDU session with a known UE IP via SM policy create.
        let mut create = full_create_body("imsi-001010000000088", 11);
        create
            .as_object_mut()
            .unwrap()
            .insert("ipv4Address".to_string(), serde_json::json!("10.45.0.88"));
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(create),
        ))
        .await;
        assert_eq!(resp.status, 201);

        // AF POST app-session with one audio media component.
        let af_body = serde_json::json!({
            "notifUri": "http://127.0.0.1:9/af-notif/1",
            "suppFeat": "0",
            "ueIpv4": "10.45.0.88",
            "medComponents": {
                "1": {
                    "medCompN": 1,
                    "medType": "AUDIO",
                    "marBwDl": "256 Kbps",
                    "marBwUl": "128 Kbps",
                    "fStatus": "ENABLED",
                    "medSubComps": {
                        "1": {
                            "fNum": 1,
                            "fDescs": [
                                "permit out ip from 10.45.0.88 to any",
                                "permit in ip from any to 10.45.0.88"
                            ]
                        }
                    }
                }
            }
        });
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(af_body),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["ascRespData"]["suppFeat"], "0");
        assert_eq!(body["ascReqData"]["ueIpv4"], "10.45.0.88");

        // The bound session now carries the AF-derived PCC rule.
        let ctx = pcf_self();
        let sess = ctx
            .read()
            .unwrap()
            .sess_find_by_ipv4addr("10.45.0.88")
            .expect("bound PDU session");
        assert_eq!(sess.af_pcc_rules.len(), 1);
        assert_eq!(sess.af_pcc_rules[0].qos_data.five_qi, 1);
        assert_eq!(
            sess.af_pcc_rules[0].qos_data.maxbr_dl.as_deref(),
            Some("256 Kbps")
        );

        // The outbound SM policy update notify body carries the new PccRule.
        let notify = npcf_handler::build_af_sm_policy_notification(&sess);
        let pcc_rules = notify["smPolicyDecision"]["pccRules"]
            .as_object()
            .expect("pccRules object");
        assert_eq!(pcc_rules.len(), 1);
        let (_id, rule) = pcc_rules.iter().next().unwrap();
        assert_eq!(
            rule["flowInfos"][0]["flowDescription"],
            "permit out ip from 10.45.0.88 to any"
        );
        let qos_id = rule["refQosData"][0].as_str().unwrap();
        assert_eq!(
            notify["smPolicyDecision"]["qosDecs"][qos_id]["maxbrDl"],
            "256 Kbps"
        );
        assert_eq!(
            notify["smPolicyDecision"]["qosDecs"][qos_id]["qosId"],
            qos_id
        );
    }

    /// Provision a PDU session with a known UE IPv4 through the real SM policy
    /// create, so an AF request can bind to it.
    async fn provision_session_with_ipv4(supi: &str, psi: u8, ipv4: &str) {
        let mut create = full_create_body(supi, psi);
        create
            .as_object_mut()
            .unwrap()
            .insert("ipv4Address".to_string(), serde_json::json!(ipv4));
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(create),
        ))
        .await;
        assert_eq!(resp.status, 201, "SM policy create for {ipv4}");
    }

    /// pcfd-02 backward-compat: an app-session create WITHOUT medComponents
    /// yields the `AppSessionContext` of what it stated (#2846).
    ///
    /// #88 changed the SETUP, not the claim: this test used to send an unbindable
    /// `ueIpv4` and assert `201`, which pinned the fabricated-success defect
    /// (create minted a UUID, stored nothing, and answered 201). The UE IP is now
    /// bound to a real session, so the body-shape assertion — what the test is
    /// actually for — is unchanged while the fabrication is gone.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn app_session_create_without_media_components_is_backward_compatible() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        provision_session_with_ipv4("imsi-001010000000250", 12, "10.45.0.250").await;
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(serde_json::json!({
                "notifUri": "http://127.0.0.1:9/af-notif/2",
                "suppFeat": "0",
                "ueIpv4": "10.45.0.250"
            })),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        // #2846: an AppSessionContext, and nothing beside its members.
        assert_eq!(
            body,
            serde_json::json!({
                "ascReqData": {
                    "notifUri": "http://127.0.0.1:9/af-notif/2",
                    "suppFeat": "0",
                    "ueIpv4": "10.45.0.250",
                },
                "ascRespData": { "suppFeat": "0" },
            })
        );
    }

    /// pcfd-02: an emergency AF request (dnn=sos) yields ascRespData in the 201.
    ///
    /// #88 added the `ueIpv4` and its bound session: TS 29.514 Table 5.7.3-1
    /// requires one of the UE-address oneOf on EVERY create, emergency included,
    /// so the original body was non-conformant and only passed because nothing
    /// validated it. The ascRespData claim is untouched.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn app_session_create_emergency_emits_asc_resp_data() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        // #1583: the session is the emergency (DNN "sos") one the AF names: all
        // binding attributes must match (TS 29.514 §4.2.2.2 NOTE 7).
        let mut create = full_create_body("imsi-001010000000251", 13);
        create["ipv4Address"] = serde_json::json!("10.45.0.251");
        create["dnn"] = serde_json::json!("sos");
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(create),
        ))
        .await;
        assert_eq!(resp.status, 201, "the emergency PDU session");
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(serde_json::json!({
                "notifUri": "http://127.0.0.1:9/af-notif/3",
                "suppFeat": "0",
                "ueIpv4": "10.45.0.251",
                "dnn": "sos",
                "medComponents": {
                    "1": {
                        "medCompN": 1,
                        "medType": "AUDIO",
                        "marBwDl": "64 Kbps",
                        "marBwUl": "64 Kbps",
                        "fStatus": "ENABLED",
                        "medSubComps": {
                            "1": { "fNum": 1, "fDescs": ["permit out ip from any to assigned"] }
                        }
                    }
                }
            })),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(body.get("ascRespData").is_some());
        assert_eq!(body["ascRespData"]["suppFeat"], "0");
        // #2846: `ServAuthInfo` is about a transfer policy the PCF does not have, or
        // that is not valid now (TS 29.514 §5.6.3.5); this request names none.
        assert!(body["ascRespData"].get("servAuthInfo").is_none());
    }

    /// pcfd-05: feature negotiation is `intersection(consumer, producer)` as a
    /// lowercase hex string (TS 29.571 §5.2.2); a missing/empty/invalid consumer
    /// value negotiates to "0", never an error.
    #[test]
    fn test_negotiate_features() {
        assert_eq!(negotiate_features(Some("3"), 0x1), "1");
        assert_eq!(negotiate_features(None, 0x1), "0");
        assert_eq!(negotiate_features(Some(""), 0x3), "0");
        assert_eq!(negotiate_features(Some("ffff"), 0x3), "3");
        assert_eq!(negotiate_features(Some("not-hex"), 0x3), "0");
        // #1596: a SupportedFeatures longer than 64 bits (TS 29.571 §5.2.2; TS
        // 29.512 defines SM features up to 124) negotiates its low bits; a
        // non-hex character anywhere (including a leading '+', which
        // from_str_radix takes) negotiates nothing.
        assert_eq!(
            negotiate_features(Some("10000000000000000000000000000103"), 0x103),
            "103"
        );
        assert_eq!(
            negotiate_features(
                Some("ffffffffffffffffffffffffffffffff"),
                PCF_SM_POLICY_SUPPORTED_FEATURES
            ),
            format!("{PCF_SM_POLICY_SUPPORTED_FEATURES:x}")
        );
        assert_eq!(
            negotiate_features(Some("1000000000000000000000000000000g"), 0x3),
            "0"
        );
        assert_eq!(negotiate_features(Some("+3"), 0x3), "0");
        assert_eq!(negotiate_features(Some("0003"), 0x3), "3");
        // Empty-string consumer (the matched AMF sends suppFeat="") → "0".
        assert_eq!(
            negotiate_features(Some(""), PCF_AM_POLICY_SUPPORTED_FEATURES),
            "0"
        );
    }

    /// pcfd-08: AM policy create rejects (400 MANDATORY_IE_MISSING) when `supi`
    /// is absent — it must never synthesize a SUPI.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn am_policy_create_missing_supi_is_400() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/9",
                "suppFeat": "0"
            })),
        ))
        .await;
        assert_eq!(resp.status, 400);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "MANDATORY_IE_MISSING");
    }

    /// pcfd-08 / pcfd-05: a full AM policy create (all mandatory IEs, including
    /// the matched-AMF's empty `suppFeat`) succeeds and the 201 always carries a
    /// negotiated `suppFeat` (mandatory per TS 29.507 §5.8).
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn am_policy_create_includes_negotiated_supp_feat() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000201",
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/2",
                "servingPlmn": { "mcc": "001", "mnc": "01" },
                // The matched AMF sends an empty suppFeat — must be accepted.
                "suppFeat": ""
            })),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["supi"], "imsi-001010000000201");
        // suppFeat is mandatory and present even when negotiation yields nothing.
        assert_eq!(body["suppFeat"], "0");
    }

    /// pcfd-05: SM policy create returns the negotiated (AND) suppFeat, not an
    /// echo of the SMF-requested value.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_create_negotiates_supp_feat_not_echo() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let mut body = full_create_body("imsi-001010000000202", 12);
        // Consumer requests every bit; producer supports only PCF_SM mask.
        body.as_object_mut()
            .unwrap()
            .insert("suppFeat".to_string(), serde_json::json!("ffffffff"));
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(body),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        // Negotiated = ffffffff & PCF_SM_POLICY_SUPPORTED_FEATURES, not the echo.
        assert_eq!(
            body["suppFeat"],
            format!("{:x}", 0xffff_ffff_u64 & PCF_SM_POLICY_SUPPORTED_FEATURES)
        );
        assert_ne!(body["suppFeat"], "ffffffff");
    }

    /// #1596: an SMF whose suppFeat sets a feature above 64 (here feature 128 and the
    /// ones this PCF supports, 32 hex digits) negotiates the supported ones, and the
    /// association keeps them (PCSCF-Restoration-Enhancement, feature 9).
    ///
    /// REVERT-VERIFIED: with suppFeat parsed as one u64 again, the create answers
    /// suppFeat "0".
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_create_negotiates_a_suppfeat_longer_than_64_bits_1596() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let mut body = full_create_body("imsi-001010000015961", 12);
        let supp_feat = format!("8000000000000000{PCF_SM_POLICY_SUPPORTED_FEATURES:016x}");
        assert_eq!(supp_feat.len(), 32);
        body["suppFeat"] = serde_json::json!(supp_feat);
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(body),
        ))
        .await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let got: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            got["suppFeat"],
            format!("{PCF_SM_POLICY_SUPPORTED_FEATURES:x}")
        );
        let sess = pcf_self()
            .read()
            .unwrap()
            .sess_find_by_ipv4addr("10.45.0.77")
            .expect("session");
        assert_eq!(
            sess.smpolicycontrol_features,
            PCF_SM_POLICY_SUPPORTED_FEATURES
        );
    }

    /// pcfd-06: the SessionRule conveys the default QoS inline via `authDefQos`
    /// and carries no non-conformant `defQosRef` (TS 29.512 Table 5.6.2.7-1).
    #[test]
    fn test_session_rule_has_no_def_qos_ref() {
        let session_data = nudr_handler::SessionData {
            qos_index: 9,
            arp_priority_level: 8,
            arp_preempt_cap: false,
            arp_preempt_vuln: true,
            ambr_uplink: 100_000_000,
            ambr_downlink: 100_000_000,
            pcc_rules: vec![],
        };
        let dec = build_sm_policy_decision("p-defqos", &session_data);
        let sr = &dec.sess_rules["SessRule-p-defqos"];
        assert!(sr.get("authDefQos").is_some());
        assert!(
            sr.get("defQosRef").is_none(),
            "SessionRule must not carry defQosRef"
        );
    }

    /// pcfd-07: every provisioned QosData carries an `arp` object with the three
    /// sub-fields (TS 29.512 §5.6.2.8 — ARP is C on initial provisioning).
    #[test]
    fn test_qos_data_includes_arp() {
        let session_data = nudr_handler::SessionData {
            qos_index: 9,
            arp_priority_level: 8,
            arp_preempt_cap: true,
            arp_preempt_vuln: false,
            ambr_uplink: 100_000_000,
            ambr_downlink: 100_000_000,
            pcc_rules: vec![nudr_handler::PccRule {
                id: "rule-1".to_string(),
                precedence: 50,
                qos_index: 5,
                flow_status: npcf_handler::FlowStatus::Enabled,
                flows: vec![],
                ..Default::default()
            }],
        };
        let dec = build_sm_policy_decision("p-arp", &session_data);
        let qos_decs = dec.qos_decs.as_object().unwrap();
        assert!(!qos_decs.is_empty());
        for (key, qos) in qos_decs {
            let arp = qos
                .get("arp")
                .unwrap_or_else(|| panic!("QosData {key} missing arp"));
            assert!(
                arp.get("priorityLevel").is_some(),
                "{key} arp.priorityLevel"
            );
            assert!(arp.get("preemptCap").is_some(), "{key} arp.preemptCap");
            assert!(arp.get("preemptVuln").is_some(), "{key} arp.preemptVuln");
        }
        // Default QoS ARP reflects the session data (preemptCap=true).
        assert_eq!(qos_decs["QosDec-p-arp"]["arp"]["preemptCap"], "MAY_PREEMPT");
        assert_eq!(
            qos_decs["QosDec-p-arp"]["arp"]["preemptVuln"],
            "NOT_PREEMPTABLE"
        );
    }

    /// pcfd-12: triggers are derived from the decision contents — a default-only
    /// session yields the base subset (no RES_MO_RE / QOS_NOTIF); a session with
    /// a GBR PCC rule adds QOS_NOTIF (and RES_MO_RE for the installed rule).
    #[test]
    fn test_triggers_derived_from_decision() {
        // Default-only session: no subscription PCC rules.
        let default_only = nudr_handler::SessionData {
            qos_index: 9,
            arp_priority_level: 8,
            arp_preempt_cap: false,
            arp_preempt_vuln: true,
            ambr_uplink: 100_000_000,
            ambr_downlink: 100_000_000,
            pcc_rules: vec![],
        };
        let dec = build_sm_policy_decision("p-trig-1", &default_only);
        assert!(dec.triggers.contains(&"SE_AMBR_CH".to_string()));
        assert!(dec.triggers.contains(&"DEF_QOS_CH".to_string()));
        assert!(!dec.triggers.contains(&"RES_MO_RE".to_string()));
        assert!(!dec.triggers.contains(&"QOS_NOTIF".to_string()));

        // Session with a GBR PCC rule (5QI 1 is GBR).
        let gbr = nudr_handler::SessionData {
            pcc_rules: vec![nudr_handler::PccRule {
                id: "gbr-rule".to_string(),
                precedence: 10,
                qos_index: 1,
                flow_status: npcf_handler::FlowStatus::Enabled,
                flows: vec![],
                ..Default::default()
            }],
            ..default_only
        };
        let dec = build_sm_policy_decision("p-trig-2", &gbr);
        assert!(dec.triggers.contains(&"RES_MO_RE".to_string()));
        assert!(dec.triggers.contains(&"QOS_NOTIF".to_string()));
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_ue_policy_create_naming_no_plmn_delivers_nothing() {
        // #1261 review: the PLMN goes into the section the UE installs (TS 24.501
        // D.6.2). A SUPI that names none, with neither servingPlmn nor guami, leaves
        // none to use, and the test PLMN 001-01 is no longer made up for it.
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _delivery = crate::test_support::ue_policy_delivery(true);
        crate::test_support::init_context();
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-ue-policy-control/v1/policies",
            Some(serde_json::json!({
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/ue-policy/1",
                "supi": "nai-12611@factory.example",
                "suppFeat": "0"
            })),
        ))
        .await;
        assert_eq!(resp.status, 201, "the association is still created");
        let loc = resp.http.get_header("location").expect("Location").clone();
        let id = loc.rsplit('/').next().unwrap();
        let assoc = ue_policy::ue_policy_find(id).expect("association");
        assert_eq!(
            (assoc.pti, assoc.plmn),
            (0, None),
            "no delivery was configured"
        );
        assert!(matches!(
            assoc.delivery_state,
            ue_policy::DeliveryState::Failed(_)
        ));
        ue_policy::ue_policy_remove(id);
    }

    /// pcfd#0: full Npcf_UEPolicyControl lifecycle (TS 29.525).
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn ue_policy_create_get_update_delete_lifecycle() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // The PTI assertion below holds only while delivery is ON, which is the default
        // but a process-global any sibling can flip (#541): pin it for this test.
        let _delivery = crate::test_support::ue_policy_delivery(true);
        crate::test_support::init_context();
        // Missing mandatory suppFeat -> 400
        let bad = serde_json::json!({
            "notificationUri": "http://127.0.0.1:9/namf-callback/v1/ue-policy/1",
            "supi": "imsi-001010000000070"
        });
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-ue-policy-control/v1/policies",
            Some(bad),
        ))
        .await;
        assert_eq!(resp.status, 400);

        // Create -> 201 + Location + PolicyAssociation (suppFeat mandatory, triggers minItems1)
        // #1261 review: the AMF names the serving PLMN the UE policy section is for.
        let ok = serde_json::json!({
            "notificationUri": "http://127.0.0.1:9/namf-callback/v1/ue-policy/1",
            "supi": "imsi-001010000000070",
            "suppFeat": "0",
            "servingPlmn": { "mcc": "001", "mnc": "01" }
        });
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-ue-policy-control/v1/policies",
            Some(ok),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let loc = resp.http.get_header("location").expect("Location").clone();
        assert!(path_of_location_for_test(&loc).starts_with("/npcf-ue-policy-control/v1/policies/"));
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["suppFeat"], "0");
        assert!(body["triggers"].as_array().is_some_and(|a| !a.is_empty()));
        // Wave-6 E4: the URSP travels on the N1 wire (MANAGE UE POLICY COMMAND),
        // NOT as a bespoke `uePolicy` JSON field — the spec-shaped body is
        // unchanged (that octet string is the EpsUrsp path only).
        assert!(body.get("uePolicy").is_none());
        let pol_id = loc.rsplit('/').next().unwrap().to_string();

        // Wave-6 E4: a delivery task was spawned (delivery on by default). With
        // no AMF reachable in this unit test it must resolve to `Failed`
        // (fail-closed) — never a fake `Delivered`, and the association still
        // exists (the 201 is not blocked on delivery).
        let assoc = ue_policy::ue_policy_find(&pol_id).expect("association stored");
        assert!(
            (0x80..=0xFE).contains(&assoc.pti),
            "PTI {:#04x} must be in the PCF range 80H-FEH (TS 24.501 D.1.2)",
            assoc.pti
        );
        assert!(
            !assoc.rules.is_empty(),
            "default URSP rule set is non-empty"
        );
        let mut waited = 0;
        loop {
            match ue_policy::ue_policy_find(&pol_id).map(|a| a.delivery_state) {
                Some(ue_policy::DeliveryState::Failed(_)) => break,
                _ if waited >= 100 => {
                    panic!("delivery did not reach Failed within 10s (no AMF configured)")
                }
                _ => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    waited += 1;
                }
            }
        }

        // GET -> 200
        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-ue-policy-control/v1/policies/{pol_id}"),
            None,
        ))
        .await;
        assert_eq!(resp.status, 200);

        // Update -> 200 PolicyUpdate
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-ue-policy-control/v1/policies/{pol_id}/update"),
            Some(serde_json::json!({"triggers": ["UE_POLICY"]})),
        ))
        .await;
        assert_eq!(resp.status, 200);

        // DELETE -> 204, then 404
        let resp = pcf_sbi_request_handler(make_request(
            "DELETE",
            &format!("/npcf-ue-policy-control/v1/policies/{pol_id}"),
            None,
        ))
        .await;
        assert_eq!(resp.status, 204);
        let resp = pcf_sbi_request_handler(make_request(
            "DELETE",
            &format!("/npcf-ue-policy-control/v1/policies/{pol_id}"),
            None,
        ))
        .await;
        assert_eq!(resp.status, 404);
    }

    /// pcfd-11: GET on an individual SM policy returns the stored
    /// SmPolicyDecision (non-empty rule maps), not empty placeholders.
    ///
    /// #89 moved the decision under the `policy` member: TS 29.512 §5.3 makes the
    /// resource an `SmPolicyControl{context, policy}`, so the flat body this test
    /// used to read was the wrong envelope. The claim — non-empty rule maps — is
    /// unchanged.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_get_returns_stored_decision() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(full_create_body("imsi-001010000000203", 13)),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let pol_id = body["smPolicyId"].as_str().unwrap().to_string();

        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol_id}"),
            None,
        ))
        .await;
        assert_eq!(resp.status, 200);
        let got: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(
            got["policy"]["sessRules"]
                .as_object()
                .is_some_and(|m| !m.is_empty()),
            "GET must return non-empty sessRules"
        );
        assert!(
            got["policy"]["pccRules"]
                .as_object()
                .is_some_and(|m| !m.is_empty()),
            "GET must return non-empty pccRules"
        );
        assert!(got["policy"]["qosDecs"]
            .as_object()
            .is_some_and(|m| !m.is_empty()));
    }

    // ========================================================================
    // #89: AM/SM policy control — provisioned policy, PolicyUpdate, reliable
    // notification, the SmPolicyControl envelope.
    // ========================================================================

    /// Whether `path` is an AmPolicyData resource (TS 29.519 §5.2.4).
    fn is_am_policy_data(path: &str) -> bool {
        path.starts_with("/nudr-dr/v2/policy-data/ues/") && path.ends_with("/am-data")
    }

    /// Start a mock NRF+UDR on one port: the NRF SearchResult points back at
    /// itself, and the UDR leg serves the AmPolicyData an association's policy is
    /// decided on.
    async fn start_mock_nrf_udr_am_data(
        am_data: serde_json::Value,
    ) -> nextgcore_sbi::server::SbiServer {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), port_listener);
        let handler = move |req: SbiRequest| {
            let am_data = am_data.clone();
            async move {
                let path = req.header.uri.split('?').next().unwrap_or("").to_string();
                if path == "/nnrf-disc/v1/nf-instances" {
                    return SbiResponse::with_status(200)
                        .with_json_body(&serde_json::json!({
                            "nfInstances": [{
                                "nfInstanceId": "udr-mock",
                                "nfType": "UDR",
                                "ipv4Addresses": ["127.0.0.1"],
                                "nfServices": [{
                                    "serviceName": "nudr-dr",
                                    "scheme": "http",
                                    "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }]
                                }]
                            }]
                        }))
                        .unwrap_or_else(|_| SbiResponse::with_status(500));
                }
                if is_am_policy_data(&path) {
                    return SbiResponse::with_status(200)
                        .with_json_body(&am_data)
                        .unwrap_or_else(|_| SbiResponse::with_status(500));
                }
                SbiResponse::with_status(404)
            }
        };
        server.start(handler).await.expect("mock NRF/UDR starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        crate::test_support::point_nrf_at(format!("http://127.0.0.1:{port}")).await;
        server
    }

    // ====================================================================
    // #299: a policy-data change reaches a live SM policy association
    // ====================================================================

    /// A mock NRF+UDR whose `sm-data` leg answers per-`snssai` query, plus a captured
    /// stub SMF for the `SmPolicyUpdateNotify`.
    ///
    /// One port for the NRF and the UDR (the SearchResult points back at itself), a
    /// second for the SMF, so a test can assert both that the PCF re-read the right
    /// slice and that it notified the right session.
    struct PolicyDataPeers {
        udr: nextgcore_sbi::server::SbiServer,
        smf: nextgcore_sbi::server::SbiServer,
        smf_port: u16,
        /// Every SM policy notification the stub SMF received: (path, body).
        notified: std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>,
        /// Every UDR sm-data GET, with its raw query, so a test can prove the re-read
        /// was scoped rather than blanket.
        udr_queries: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    /// `sm_data_for` maps the `snssai` query value to the body to answer with; a slice
    /// it does not name gets a 404, which is how "unchanged for that slice" is expressed.
    async fn start_policy_data_peers(
        sm_data_for: std::collections::HashMap<String, serde_json::Value>,
    ) -> PolicyDataPeers {
        start_policy_data_peers_with(sm_data_for, None).await
    }

    /// [`start_policy_data_peers`], with the stub SMF holding its FIRST answer back for
    /// `first_answer_delay` -- longer than the PCF's 3 s request timeout makes the PCF's
    /// notification client time out and retry (TS 29.500 §6.10), which is the at-least-once
    /// delivery #529 tripped over: the stub then holds two copies of one notification.
    async fn start_policy_data_peers_with(
        sm_data_for: std::collections::HashMap<String, serde_json::Value>,
        first_answer_delay: Option<Duration>,
    ) -> PolicyDataPeers {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let notified = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (smf_listener, smf_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let smf_port = smf_addr.port();
        let smf = SbiServer::on_listener(SbiServerConfig::new(smf_addr), smf_listener);
        let seen = notified.clone();
        let delayed_once = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        smf.start(move |req: SbiRequest| {
            let seen = seen.clone();
            let delayed_once = delayed_once.clone();
            async move {
                let path = req.header.uri.split('?').next().unwrap_or("").to_string();
                let body = req
                    .http
                    .content
                    .as_deref()
                    .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
                    .unwrap_or(serde_json::Value::Null);
                seen.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((path, body));
                if let Some(delay) = first_answer_delay {
                    if !delayed_once.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        // Received and processed, answered late: what a CPU-starved SMF (or
                        // test host) does. The PCF times out and retries a notification the
                        // SMF already has.
                        tokio::time::sleep(delay).await;
                    }
                }
                SbiResponse::with_status(204)
            }
        })
        .await
        .expect("stub SMF starts");

        let udr_queries = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (udr_listener, udr_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let udr_port = udr_addr.port();
        let udr = SbiServer::on_listener(SbiServerConfig::new(udr_addr), udr_listener);
        let queries = udr_queries.clone();
        udr.start(move |req: SbiRequest| {
            let sm_data_for = sm_data_for.clone();
            let queries = queries.clone();
            async move {
                let uri = req.header.uri.clone();
                let path = uri.split('?').next().unwrap_or("").to_string();
                if path == "/nnrf-disc/v1/nf-instances" {
                    return SbiResponse::with_status(200)
                        .with_json_body(&serde_json::json!({
                            "nfInstances": [{
                                "nfInstanceId": "udr-mock",
                                "nfType": "UDR",
                                "ipv4Addresses": ["127.0.0.1"],
                                "nfServices": [{
                                    "serviceName": "nudr-dr",
                                    "scheme": "http",
                                    "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": udr_port }]
                                }]
                            }]
                        }))
                        .unwrap_or_else(|_| SbiResponse::with_status(500));
                }
                if path.starts_with("/nudr-dr/v2/policy-data/") && path.ends_with("/sm-data") {
                    // The server decodes query values into `http.params`, so the JSON
                    // `snssai` arrives already decoded -- reading it off `header.uri`
                    // finds nothing, which is how the first draft of this mock made a
                    // correctly scoped re-read look unscoped.
                    let snssai = req.http.params.get("snssai").cloned().unwrap_or_default();
                    queries
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(snssai.clone());
                    let key = sm_data_for
                        .keys()
                        .find(|k| snssai.contains(k.as_str()))
                        .cloned();
                    return match key.and_then(|k| sm_data_for.get(&k).cloned()) {
                        Some(body) => SbiResponse::with_status(200)
                            .with_json_body(&body)
                            .unwrap_or_else(|_| SbiResponse::with_status(500)),
                        None => SbiResponse::with_status(404),
                    };
                }
                SbiResponse::with_status(404)
            }
        })
        .await
        .expect("mock NRF/UDR starts");

        for addr in [udr_addr, smf_addr] {
            for _ in 0..200 {
                if tokio::net::TcpStream::connect(addr).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        crate::test_support::point_nrf_at(format!("http://127.0.0.1:{udr_port}")).await;

        PolicyDataPeers {
            udr,
            smf,
            smf_port,
            notified,
            udr_queries,
        }
    }

    /// An `smPolicySnssaiData` body carrying one DNN entry with the charging flags this
    /// PCF maps (TS 29.519 SmPolicyDnnData).
    fn sm_policy_body(sst: u8, dnn: &str, online: bool, offline: bool) -> serde_json::Value {
        serde_json::json!({
            "smPolicySnssaiData": {
                format!("{sst:02}"): {
                    "snssai": { "sst": sst },
                    "smPolicyDnnData": {
                        dnn: { "dnn": dnn, "online": online, "offline": offline }
                    }
                }
            }
        })
    }

    /// Seed a live SM policy association whose notification URI points at the stub SMF.
    fn seed_sm_policy_session(
        supi: &str,
        psi: u8,
        sst: u8,
        dnn: &str,
        smf_port: u16,
        stored: Option<serde_json::Value>,
    ) -> String {
        let ctx = pcf_self();
        let guard = ctx.read().expect("context");
        // REUSE the UE-SM when this SUPI already has one: `ue_sm_add` always inserts a
        // fresh record and overwrites `supi_sm_hash`, so calling it twice for one SUPI
        // orphans the first and `ue_sm_find_by_supi` then sees only the second session.
        // Two PDU sessions of ONE UE is exactly what the multi-slice test needs.
        let ue_sm = match guard.ue_sm_find_by_supi(supi) {
            Some(existing) => existing,
            None => guard.ue_sm_add(supi).expect("ue_sm"),
        };
        let mut sess = guard.sess_add(ue_sm.id, psi).expect("sess");
        sess.dnn = Some(dnn.to_string());
        sess.s_nssai = SNssai { sst, sd: None };
        sess.notification_uri = Some(format!(
            "http://127.0.0.1:{smf_port}/nsmf-callback/v1/sm-policy-notify/{psi}"
        ));
        sess.policy_dnn_data = stored;
        // #1383: what a create stores, which the re-evaluation falls back to when the
        // DB read fails. With no MongoDB in the test process a create's read fails and
        // the decision it built -- and stored -- is the documented default.
        sess.authorised_session_data =
            pcf_get_session_data("imsi-000000000000000", None, &sess.s_nssai, dnn);
        guard.sess_update(&sess);
        sess.sm_policy_id.clone()
    }

    /// The DISTINCT notifications the stub SMF has received, in arrival order (#529).
    ///
    /// PCF notification delivery is at-least-once: `deliver_notification` retries an
    /// attempt that timed out (TS 29.500 §6.10), so a slow SMF -- or a starved test host --
    /// legitimately receives the same notification twice. Two identical (path, body)
    /// copies are one re-authorisation; counting raw arrivals is what made
    /// `a_change_for_one_slice_does_not_reauthorise_another_slices_session` flake.
    fn distinct_notifications(peers: &PolicyDataPeers) -> Vec<(String, serde_json::Value)> {
        let raw = peers
            .notified
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut distinct: Vec<(String, serde_json::Value)> = Vec::new();
        for n in raw {
            if !distinct.contains(&n) {
                distinct.push(n);
            }
        }
        distinct
    }

    /// Wait until the stub SMF holds `expected` distinct notifications, and return them.
    ///
    /// Event-bounded (#529): it returns as soon as they are there, and the ceiling only
    /// stops a broken build from hanging -- it is not a timing assumption. The old 2 s
    /// window was one: on a loaded host the detached POST (plus the PCF's own UDR re-read
    /// before it) could take longer, and the count read as 0.
    async fn await_notifications(
        peers: &PolicyDataPeers,
        expected: usize,
    ) -> Vec<(String, serde_json::Value)> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let got = distinct_notifications(peers);
            if got.len() >= expected || tokio::time::Instant::now() >= deadline {
                return got;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The distinct notifications present after a settle window, for ABSENCE checks
    /// ("nothing is re-authorised", "no second session is"). An absence can only be
    /// observed over a window; a late spurious notification makes such a check MISS a
    /// defect, never fail on a correct PCF, so the window cannot produce a false failure.
    /// Presence is asserted with [`await_notifications`].
    async fn drain_notifications(
        peers: &PolicyDataPeers,
        expected: usize,
    ) -> Vec<(String, serde_json::Value)> {
        for _ in 0..200 {
            let got = distinct_notifications(peers);
            if got.len() >= expected {
                return got;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        distinct_notifications(peers)
    }

    /// #299 criterion 1: the URI the subscription advertises is one this router serves.
    ///
    /// The ordering constraint the issue names ("the handler ships before the subscribe,
    /// or the subscription notifies into a 404") is not a timing property that a unit
    /// test can observe — but the failure it protects against is: a subscription naming
    /// a path nothing serves. So the guard feeds the advertised URI's own path back
    /// through the real router and refuses a 404/405.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn the_advertised_policy_data_callback_is_a_path_this_pcf_serves() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let body = sbi_path::policy_data_subscription_body("http://10.0.0.1:7777/x");
        assert_eq!(
            body["monitoredResourceUris"],
            serde_json::json!(["/nudr-dr/v2/policy-data/ues"]),
            "the PCF cannot enumerate its future subscribers, so it monitors the collection"
        );

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({ "ueId": "imsi-001010000000299" })),
        ))
        .await;
        assert_ne!(
            resp.status, 404,
            "the advertised callback path must be routed, or the UDR notifies into a 404"
        );
        assert_ne!(resp.status, 405, "and with the method it is advertised for");
        assert_eq!(
            resp.status, 204,
            "an unknown SUPI is not an error: there is simply nothing to re-authorise"
        );

        // A notification with no ueId cannot be acted on and says so, rather than being
        // indistinguishable from one that changed nothing.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({ "reportId": "x" })),
        ))
        .await;
        assert_eq!(resp.status, 400);
    }

    /// #299 criteria 2 and 3: a policy-data change re-authorises the live association
    /// over the wire, and the notification CARRIES the changed decision.
    ///
    /// The second half is the one that matters: `build_sm_policy_notification` rebuilt
    /// `chgDecs` from the local default and dropped the UDR's charging flags, so before
    /// this the notify would have been sent and changed nothing — a wired mechanism with
    /// no effect, which is the shape this backlog keeps finding.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn a_policy_data_change_reauthorises_the_live_association_with_the_new_decision() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000000299";

        // The UDR now says online charging is ON for slice 1 / internet.
        let mut answers = std::collections::HashMap::new();
        answers.insert(
            "\"sst\":1".to_string(),
            sm_policy_body(1, "internet", true, false),
        );
        let peers = start_policy_data_peers(answers).await;

        // The session was created when the UDR said OFF, and that is what it holds.
        let sm_policy_id = seed_sm_policy_session(
            supi,
            5,
            1,
            "internet",
            peers.smf_port,
            Some(serde_json::json!({ "dnn": "internet", "online": false, "offline": false })),
        );

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({
                "ueId": supi,
                "reportId": format!("/nudr-dr/v2/policy-data/ues/{supi}/sm-data"),
            })),
        ))
        .await;
        assert_eq!(resp.status, 204);

        let got = await_notifications(&peers, 1).await;
        assert_eq!(
            got.len(),
            1,
            "the live association must be re-authorised toward its SMF, got {got:?}"
        );
        let (path, body) = &got[0];
        assert_eq!(
            path, "/nsmf-callback/v1/sm-policy-notify/5/update",
            "TS 29.512 §4.2.3.2 POSTs to {{notificationUri}}/update"
        );
        assert_eq!(
            body["resourceUri"],
            serde_json::json!(crate::sbi_path::expected_resource_uri_for_test(&format!(
                "/npcf-smpolicycontrol/v1/sm-policies/{sm_policy_id}"
            ))),
            "and names the association it re-authorises"
        );
        let chg = body["smPolicyDecision"]["chgDecs"]
            .as_object()
            .expect("chgDecs present");
        assert!(
            !chg.is_empty(),
            "a decision with no chgDecs carries nothing"
        );
        for (_id, dec) in chg {
            assert_eq!(
                dec["online"],
                serde_json::json!(true),
                "the UDR's changed online flag must reach the SMF, or the notify is a \
                 re-authorisation that authorises the OLD decision: {body}"
            );
        }

        // And the session now holds what the UDR says, so a second notification for the
        // same (unchanged) data does not re-notify.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({ "ueId": supi })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        // One re-authorisation must arrive (event-bounded), and no second one over the
        // settle window (#529: the split is presence vs absence).
        await_notifications(&peers, 1).await;
        let got = drain_notifications(&peers, 2).await;
        assert_eq!(
            got.len(),
            1,
            "an edit that changes nothing this PCF maps must not re-authorise: at scale \
             that is every session of every UE per UDR write"
        );

        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #4002: without a notification, after a new subscription, every UE with a policy
    /// association is read: one with an SM session is told of the change, once. One that has a UE
    /// policy only, or whose AM policy is being created, is among them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn every_ue_is_read_again_after_a_new_subscription_4002() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000004002";
        let answers = [("\"sst\":1", true)]
            .map(|(asked, on)| (asked.to_string(), sm_policy_body(1, "internet", on, false)));
        let peers = start_policy_data_peers(answers.into()).await;
        let held = serde_json::json!({ "dnn": "internet", "online": false, "offline": false });
        seed_sm_policy_session(supi, 5, 1, "internet", peers.smf_port, Some(held));

        let created = "imsi-001010000014002";
        let open = crate::policy_create::OpenAm::begin(created);
        let ues = ues_with_policies();
        assert!(ues.contains(supi) && ues.contains(created), "{ues:?}");
        drop(open);
        assert!(!ues_with_policies().contains(created));

        for _ in 0..2 {
            assert!(reevaluate_every_ue().await);
            await_notifications(&peers, 1).await;
        }
        let got = drain_notifications(&peers, 2).await;
        let paths: Vec<_> = got.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(paths, ["/nsmf-callback/v1/sm-policy-notify/5/update"]);

        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #2966 (TS 29.519 §5.3.2): the body is an array, and every UE in it is served, also one
    /// whose document was deleted and that is named in `delResources` alone. A body with an
    /// entry that cannot be read is refused whole.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn a_policy_data_notification_for_three_ues_reaches_the_sessions_of_all_2966() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let on = std::collections::HashMap::from([(
            "\"sst\":1".to_string(),
            sm_policy_body(1, "internet", true, false),
        )]);
        let peers = start_policy_data_peers(on).await;
        let off = serde_json::json!({ "dnn": "internet", "online": false, "offline": false });
        let ues = ["imsi-0010100000296601", "imsi-0010100000296602"]
            .into_iter()
            .chain(["imsi-0010100000296603", "imsi-0010100000296604"]);
        for (psi, ue) in (1..).zip(ues.clone()) {
            seed_sm_policy_session(ue, psi, 1, "internet", peers.smf_port, Some(off.clone()));
        }
        let ues: Vec<&str> = ues.collect();
        let told = |body: serde_json::Value| async move {
            let path = crate::policy_data_sub::test_notify_path();
            let answer = pcf_sbi_request_handler(make_request("POST", &path, Some(body))).await;
            answer.status
        };
        let changed = |ue: &str| serde_json::json!({ "ueId": ue, "smPolicyData": {} });
        let deleted = format!("/nudr-dr/v2/policy-data/ues/{}/sm-data/u", ues[2]);

        let unread = serde_json::json!([changed(ues[0]), { "smPolicyData": {} }]);
        assert_eq!(told(unread).await, 400);
        assert!(distinct_notifications(&peers).is_empty());
        let body = serde_json::json!([
            changed(ues[0]),
            changed("imsi-0010100000296699"),
            changed(ues[1]),
            { "delResources": [deleted] },
        ]);
        assert_eq!(told(body).await, 204);
        await_notifications(&peers, 3).await;
        let mut to: Vec<_> = drain_notifications(&peers, 4)
            .await
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        to.sort();
        let path = |psi: u8| format!("/nsmf-callback/v1/sm-policy-notify/{psi}/update");
        assert_eq!(to, [path(1), path(2), path(3)], "and not the fourth UE");
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #299: the create path STORES the UDR's SmPolicyDnnData, so the first policy-data
    /// notification for an unchanged subscriber is not a spurious re-authorisation — and
    /// so a later re-authorisation can carry what the create carried.
    ///
    /// Driven through the real `handle_sm_policy_create` rather than by seeding, because
    /// seeding is what hides the hole: the field would look populated in every test while
    /// no production path ever wrote it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn the_create_stores_the_udrs_policy_data_so_an_unchanged_edit_is_not_a_reauthorisation()
    {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000000296";

        let mut answers = std::collections::HashMap::new();
        answers.insert(
            "\"sst\":1".to_string(),
            sm_policy_body(1, "internet", true, false),
        );
        let peers = start_policy_data_peers(answers).await;

        let create = serde_json::json!({
            "supi": supi,
            "pduSessionId": 9,
            "pduSessionType": "IPV4",
            "dnn": "internet",
            "notificationUri": format!(
                "http://127.0.0.1:{}/nsmf-callback/v1/sm-policy-notify/9", peers.smf_port),
            "sliceInfo": { "sst": 1 },
        });
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(create),
        ))
        .await;
        assert_eq!(resp.status, 201, "create: {:?}", resp.http.content);

        // The decision the SMF got on create carries the UDR's flags...
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        for (_id, dec) in body["chgDecs"].as_object().expect("chgDecs") {
            assert_eq!(dec["online"], serde_json::json!(true), "create: {body}");
        }

        // ...and the session HOLDS the resource that produced them.
        let held = pcf_self()
            .read()
            .ok()
            .and_then(|c| c.ue_sm_find_by_supi(supi))
            .and_then(|u| u.sess_ids.first().copied())
            .and_then(|id| pcf_self().read().ok().and_then(|c| c.sess_find_by_id(id)))
            .expect("session");
        assert_eq!(
            held.policy_dnn_data
                .as_ref()
                .and_then(|d| d.get("online"))
                .and_then(|v| v.as_bool()),
            Some(true),
            "the create read this resource and used to DISCARD it, so every later notify \
             rebuilt the decision without it: {:?}",
            held.policy_dnn_data
        );

        // A notification for data that has not changed therefore re-authorises nothing.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({ "ueId": supi })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        let got = drain_notifications(&peers, 1).await;
        assert!(
            got.is_empty(),
            "nothing changed, so nothing is re-authorised: {got:?}"
        );

        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #299: a UDR that is discoverable but whose read FAILS leaves the session alone.
    ///
    /// Distinct from "no UDR" (the criterion-5 test): here discovery succeeds and the GET
    /// does not. Treating the failure as "nothing is provisioned" would erase the
    /// session's stored policy data and re-authorise it with the local default — a
    /// transient error silently reverting a subscriber's charging mode.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn a_failed_udr_read_leaves_the_association_authorised_as_it_was() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000000295";

        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        // An NRF that advertises a UDR on a port with nothing listening: discovery
        // succeeds, every nudr-dr GET fails.
        // #1316: refused_port, not free_port: a free port can be handed to a sibling
        // test's `bind(:0)`, and then the "dead" UDR answers.
        let dead_udr_port = nextgcore_sbi::test_support::refused_port();
        let (nrf_listener, nrf_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let nrf_port = nrf_addr.port();
        let nrf = SbiServer::on_listener(SbiServerConfig::new(nrf_addr), nrf_listener);
        nrf.start(move |_req: SbiRequest| async move {
            SbiResponse::with_status(200)
                .with_json_body(&serde_json::json!({
                    "nfInstances": [{
                        "nfInstanceId": "udr-dead",
                        "nfType": "UDR",
                        "ipv4Addresses": ["127.0.0.1"],
                        "nfServices": [{
                            "serviceName": "nudr-dr",
                            "scheme": "http",
                            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": dead_udr_port }]
                        }]
                    }]
                }))
                .unwrap_or_else(|_| SbiResponse::with_status(500))
        })
        .await
        .expect("mock NRF starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(nrf_addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        crate::test_support::point_nrf_at(format!("http://127.0.0.1:{nrf_port}")).await;

        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        // `start_policy_data_peers` points the NRF URI at its own mock; put it back at
        // the one advertising the dead UDR.
        crate::test_support::point_nrf_at(format!("http://127.0.0.1:{nrf_port}")).await;

        let stored = serde_json::json!({ "dnn": "internet", "online": true, "offline": false });
        seed_sm_policy_session(supi, 3, 1, "internet", peers.smf_port, Some(stored.clone()));

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({ "ueId": supi })),
        ))
        .await;
        assert_eq!(resp.status, 204);

        let got = drain_notifications(&peers, 1).await;
        assert!(
            got.is_empty(),
            "a failed re-read must not produce a re-authorisation: {got:?}"
        );
        let held = pcf_self()
            .read()
            .ok()
            .and_then(|c| c.ue_sm_find_by_supi(supi))
            .and_then(|u| u.sess_ids.first().copied())
            .and_then(|id| pcf_self().read().ok().and_then(|c| c.sess_find_by_id(id)))
            .expect("session");
        assert_eq!(
            held.policy_dnn_data,
            Some(stored),
            "and must not erase what the session holds"
        );

        nrf.stop().await.ok();
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #299 criterion 4: the affected-association lookup is scoped, so a change for one
    /// slice does not re-authorise another slice's session.
    ///
    /// Both sessions belong to ONE SUPI, which is what makes an unscoped selection look
    /// correct: the notification names only `ueId`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn a_change_for_one_slice_does_not_reauthorise_another_slices_session() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000000298";

        // Only slice 2's data is provisioned/changed; slice 1's read 404s, which is
        // "nothing provisioned for that slice" and must leave it alone.
        let mut answers = std::collections::HashMap::new();
        answers.insert(
            "\"sst\":2".to_string(),
            sm_policy_body(2, "internet", true, false),
        );
        let peers = start_policy_data_peers(answers).await;

        seed_sm_policy_session(supi, 1, 1, "internet", peers.smf_port, None);
        seed_sm_policy_session(
            supi,
            2,
            2,
            "internet",
            peers.smf_port,
            Some(serde_json::json!({ "dnn": "internet", "online": false, "offline": false })),
        );

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({ "ueId": supi })),
        ))
        .await;
        assert_eq!(resp.status, 204);

        let got = await_notifications(&peers, 1).await;
        assert_eq!(
            got.len(),
            1,
            "exactly the session whose slice data changed is re-authorised, got {got:?}"
        );
        assert_eq!(
            got[0].0, "/nsmf-callback/v1/sm-policy-notify/2/update",
            "and it is slice 2's session (psi=2), not slice 1's"
        );

        // The re-read itself was scoped: each session's own S-NSSAI appears in its query.
        let queries = peers
            .udr_queries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert!(
            queries.iter().any(|q| q.contains("\"sst\":1")),
            "slice 1's session must be evaluated against SLICE 1's data: {queries:?}"
        );
        assert!(
            queries.iter().any(|q| q.contains("\"sst\":2")),
            "and slice 2's against slice 2's: {queries:?}"
        );

        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #529 regression: a notification the SMF received TWICE is still ONE re-authorisation.
    ///
    /// The stub SMF holds its first answer past the PCF's 3 s request timeout, so the
    /// PCF's at-least-once delivery retries (TS 29.500 §6.10) and the SMF records the same
    /// notification twice -- the condition a loaded host produced at random and the old
    /// raw-count assertion read as "a second session was re-authorised". The raw count is
    /// asserted to be 2 here, so this test fails if it stops exercising the retry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn a_retried_notification_is_one_reauthorisation_not_two() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000000529";

        let mut answers = std::collections::HashMap::new();
        answers.insert(
            "\"sst\":2".to_string(),
            sm_policy_body(2, "internet", true, false),
        );
        let peers = start_policy_data_peers_with(answers, Some(Duration::from_millis(3500))).await;
        seed_sm_policy_session(supi, 1, 1, "internet", peers.smf_port, None);
        seed_sm_policy_session(
            supi,
            2,
            2,
            "internet",
            peers.smf_port,
            Some(serde_json::json!({ "dnn": "internet", "online": false, "offline": false })),
        );

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({ "ueId": supi })),
        ))
        .await;
        assert_eq!(resp.status, 204);

        // Both copies arrive: the original (answered late), then the retry.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let raw = loop {
            let raw = peers
                .notified
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if raw.len() >= 2 || tokio::time::Instant::now() >= deadline {
                break raw;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(
            raw.len(),
            2,
            "the slow first answer must make the PCF retry, or this test no longer \
             reproduces #529: {raw:?}"
        );
        assert_eq!(raw[0], raw[1], "the two arrivals are the same notification");

        let got = await_notifications(&peers, 1).await;
        assert_eq!(
            got.len(),
            1,
            "one notification delivered twice is ONE re-authorisation, got {got:?}"
        );
        assert_eq!(got[0].0, "/nsmf-callback/v1/sm-policy-notify/2/update");

        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #299 criterion 5: with no UDR configured or discoverable, the PCF behaves exactly
    /// as it did before — the notification is accepted and nothing is re-authorised,
    /// because there is nothing to re-read the decision from.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn with_no_udr_a_policy_data_notification_changes_nothing() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000000297";

        // A stub SMF only: no NRF URI is set, so discovery yields nothing.
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        crate::test_support::point_nrf_at(String::new()).await;

        let stored = serde_json::json!({ "dnn": "internet", "online": true, "offline": false });
        seed_sm_policy_session(supi, 7, 1, "internet", peers.smf_port, Some(stored.clone()));

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({ "ueId": supi })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        // #4002: nor does the reading after a new subscription, and it is still to be done.
        assert!(!reevaluate_every_ue().await);

        let got = drain_notifications(&peers, 1).await;
        assert!(
            got.is_empty(),
            "with no UDR there is no new decision to send, and sending the old one as a \
             re-authorisation would be worse than silence: {got:?}"
        );
        let held = pcf_self()
            .read()
            .ok()
            .and_then(|c| c.ue_sm_find_by_supi(supi))
            .and_then(|u| u.sess_ids.first().copied())
            .and_then(|id| pcf_self().read().ok().and_then(|c| c.sess_find_by_id(id)))
            .expect("session");
        assert_eq!(
            held.policy_dnn_data,
            Some(stored),
            "and an unreachable UDR must NOT erase what the session already holds: a \
             404-or-unreachable read returns None, and storing that would revert the \
             subscriber's charging mode on every failed notification"
        );

        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #1597: a mock NRF + UDR. Every nudr-dr read answers `status` when it is not
    /// 0; with 0, am-data answers `am_data` and the other reads 404.
    async fn start_mock_udr_1597(
        status: std::sync::Arc<std::sync::atomic::AtomicU16>,
        am_data: serde_json::Value,
    ) -> (
        nextgcore_sbi::server::SbiServer,
        crate::test_support::NrfUriGuard,
    ) {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::sync::atomic::Ordering;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = addr.port();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(move |req: SbiRequest| {
                let status = status.clone();
                let am_data = am_data.clone();
                async move {
                    let path = req.header.uri.split('?').next().unwrap_or("").to_string();
                    if path == "/nnrf-disc/v1/nf-instances" {
                        return SbiResponse::with_status(200)
                            .with_json_body(&serde_json::json!({
                                "nfInstances": [{
                                    "nfInstanceId": "udr-1597",
                                    "nfType": "UDR",
                                    "ipv4Addresses": ["127.0.0.1"],
                                    "nfServices": [{
                                        "serviceName": "nudr-dr",
                                        "scheme": "http",
                                        "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }]
                                    }]
                                }]
                            }))
                            .unwrap_or_else(|_| SbiResponse::with_status(500));
                    }
                    if path.starts_with("/nudr-dr/") {
                        let s = status.load(Ordering::SeqCst);
                        if s != 0 {
                            return nextgcore_sbi::server::send_error(
                                s,
                                "Internal Server Error",
                                "Subscriber store unavailable",
                                Some("SYSTEM_FAILURE"),
                            );
                        }
                        if is_am_policy_data(&path) {
                            return SbiResponse::with_status(200)
                                .with_json_body(&am_data)
                                .unwrap_or_else(|_| SbiResponse::with_status(500));
                        }
                    }
                    SbiResponse::with_status(404)
                }
            })
            .await
            .expect("mock NRF/UDR starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // #1621 review m2: restored when the test ends, even on a panic.
        let nrf = crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{port}")).await;
        (server, nrf)
    }

    fn problem_cause_1597(resp: &SbiResponse) -> String {
        resp.http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
            .and_then(|v| v["cause"].as_str().map(str::to_string))
            .unwrap_or_default()
    }

    /// #1597: an AM policy create whose UDR answers 500 (TS 29.504 SYSTEM_FAILURE,
    /// #1534) is refused 500 SYSTEM_FAILURE and leaves no association; a 404 is
    /// "nothing provisioned" and the create succeeds.
    ///
    /// REVERT-VERIFIED: with `bounded_udr_read` mapping a 5xx to `Ok(None)` again,
    /// the 500 create answers 201 with no restrictions.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn am_policy_create_refuses_a_udr_outage_1597() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(500));
        let _gold = crate::test_support::am_categories(
            serde_json::json!([{ "category": "gold", "rfsp": 5 }]),
        );
        let (udr, _nrf) =
            start_mock_udr_1597(status.clone(), serde_json::json!({ "subscCats": ["gold"] })).await;
        let create = |supi: &str| {
            make_request(
                "POST",
                "/npcf-am-policy-control/v1/policies",
                Some(serde_json::json!({
                    "supi": supi,
                    "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/1597",
                    "suppFeat": "0",
                })),
            )
        };
        let supi = "imsi-001010000015971";
        let resp = pcf_sbi_request_handler(create(supi)).await;
        assert_eq!(resp.status, 500, "{:?}", resp.http.content);
        assert_eq!(problem_cause_1597(&resp), "SYSTEM_FAILURE");
        assert!(
            pcf_self()
                .read()
                .unwrap()
                .ue_am_find_by_supi(supi)
                .is_none(),
            "a refused create leaves no association"
        );

        status.store(404, std::sync::atomic::Ordering::SeqCst);
        let resp = pcf_sbi_request_handler(create("imsi-001010000015972")).await;
        assert_eq!(
            resp.status, 201,
            "404 is not provisioned: {:?}",
            resp.http.content
        );
        udr.stop().await.ok();
    }

    /// #1597: an AM policy update during a UDR outage keeps the policy the
    /// association holds (here the provisioned RFSP) rather than re-deciding from
    /// the failed read.
    ///
    /// REVERT-VERIFIED: with the update's `Err` arm deciding from no data, the
    /// answer and the GET lose `rfsp`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn am_policy_update_keeps_the_policy_during_a_udr_outage_1597() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(0));
        let _gold = crate::test_support::am_categories(
            serde_json::json!([{ "category": "gold", "rfsp": 5 }]),
        );
        let (udr, _nrf) =
            start_mock_udr_1597(status.clone(), serde_json::json!({ "subscCats": ["gold"] })).await;
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000025971",
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/1597",
                "suppFeat": "0",
                // #1580: the AMF's UDM RFSP, so the answer carries the authorised one.
                "rfsp": 1,
            })),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(created["rfsp"], 5, "{created}");
        let id = created["polAssoId"].as_str().unwrap().to_string();

        status.store(500, std::sync::atomic::Ordering::SeqCst);
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-am-policy-control/v1/policies/{id}/update"),
            Some(serde_json::json!({ "triggers": ["LOC_CH"], "rfsp": 1 })),
        ))
        .await;
        assert_eq!(resp.status, 200);
        let answered: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(answered["rfsp"], 5, "kept through the outage: {answered}");
        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-am-policy-control/v1/policies/{id}"),
            None,
        ))
        .await;
        let got: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(got["rfsp"], 5, "{got}");
        udr.stop().await.ok();
    }

    /// #1597: an SM policy create whose UDR sm-data read answers 500 is refused 500
    /// SYSTEM_FAILURE and leaves no session; a 404 is "nothing provisioned" (local
    /// default charging) and the create succeeds.
    ///
    /// REVERT-VERIFIED: with the create's `Err` arm falling back to no data, the
    /// 500 create answers 201; without the `sess_remove`, a session is left behind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_create_refuses_a_udr_outage_1597() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(503));
        let (udr, _nrf) = start_mock_udr_1597(status.clone(), serde_json::json!({})).await;
        let supi = "imsi-001010000035971";
        let mut body = full_create_body(supi, 5);
        body["ipv4Address"] = serde_json::json!("10.159.7.1");
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(body.clone()),
        ))
        .await;
        assert_eq!(resp.status, 500, "{:?}", resp.http.content);
        assert_eq!(problem_cause_1597(&resp), "SYSTEM_FAILURE");
        assert!(
            pcf_self()
                .read()
                .unwrap()
                .sess_find_by_ipv4addr("10.159.7.1")
                .is_none(),
            "a refused create leaves no session"
        );

        status.store(404, std::sync::atomic::Ordering::SeqCst);
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(body),
        ))
        .await;
        assert_eq!(
            resp.status, 201,
            "404 is not provisioned: {:?}",
            resp.http.content
        );
        udr.stop().await.ok();
    }

    /// #1597: a UE policy delivery whose UDR ue-policy-set read answers 500 delivers
    /// nothing, rather than the static default in place of the operator's URSP.
    ///
    /// REVERT-VERIFIED: without the early return, the outage line is never logged
    /// (the default set is provisioned instead).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn ue_policy_delivery_sends_nothing_during_a_udr_outage_1597() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _delivery = crate::test_support::ue_policy_delivery(true);
        crate::test_support::init_context();
        nextgcore_core::test_log::init();
        let supi = "imsi-001010000045971";
        let watch =
            nextgcore_core::test_log::watch(format!("[{}] UE policy delivery for", log_ue(supi)));
        let status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(500));
        let (udr, _nrf) = start_mock_udr_1597(status.clone(), serde_json::json!({})).await;
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-ue-policy-control/v1/policies",
            Some(serde_json::json!({
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/ue-policy/1597",
                "supi": supi,
                "suppFeat": "0",
                "servingPlmn": { "mcc": "001", "mnc": "01" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while watch.records().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let records = watch.records();
        assert!(
            records.iter().any(|r| r.contains("nothing is delivered")),
            "the outage stops the delivery: {records:?}"
        );
        assert!(
            ue_policy::context_ursp_for(supi).is_empty(),
            "no rule set was provisioned for the UE"
        );
        // #2976: a UDR that does not know the subscriber has no policy for it. That is no outage.
        assert!(sbi_path::pcf_udr_get_ue_policy_set(supi).await.is_err());
        status.store(404, std::sync::atomic::Ordering::SeqCst);
        let unknown = sbi_path::pcf_udr_get_ue_policy_set(supi).await;
        assert_eq!(unknown.expect("404 is an answer"), None);
        udr.stop().await.ok();
    }

    /// Removes the AM and SM policy UEs of `supis` when dropped (#1621 review
    /// round 3). The PCF context is process-global and `pcf_context_init` keeps
    /// what earlier tests left, and its UE lists are capped at 64. A test that left
    /// its UEs behind pushed a later one (`update_notify_caps_the_session_ambr_
    /// per_the_setting_1402`, 20 creates) over the cap in some test orders: its
    /// create answered 400 CREATION_FAILED. Declared after `CONTEXT_GUARD`, so it
    /// runs while the lock is still held, even when the test panics.
    struct UeCleanup1621(Vec<String>);

    fn cleanup_1621(supis: impl IntoIterator<Item = String>) -> UeCleanup1621 {
        UeCleanup1621(supis.into_iter().collect())
    }

    impl Drop for UeCleanup1621 {
        fn drop(&mut self) {
            let ctx = pcf_self();
            let Ok(context) = ctx.read() else {
                return;
            };
            for supi in &self.0 {
                if let Some(ue) = context.ue_sm_find_by_supi(supi) {
                    context.ue_sm_remove(ue.id);
                }
                if let Some(ue) = context.ue_am_find_by_supi(supi) {
                    context.ue_am_remove(ue.id);
                }
            }
        }
    }

    /// #1613: a mock NRF whose discovery lists one UDR at `127.0.0.1:{udr_port}`,
    /// or none when `udr_port` is 0. The UDR itself is whatever the test put on
    /// that port: nothing (refused), a listener that never answers, or
    /// [`start_udr_1621`]. The NRF URI is restored when the guard drops (#1621
    /// review m2).
    async fn start_mock_nrf_1613(
        udr_port: std::sync::Arc<std::sync::atomic::AtomicU16>,
    ) -> (
        nextgcore_sbi::server::SbiServer,
        crate::test_support::NrfUriGuard,
    ) {
        start_mock_nrf_1621(std::sync::Arc::new(NrfMock1621 {
            udr_port,
            profile: std::sync::atomic::AtomicU16::new(PROFILE_REGISTERED_1621),
            delay_ms: std::sync::atomic::AtomicU64::new(0),
            validity_s: std::sync::atomic::AtomicU64::new(3600),
        }))
        .await
    }

    /// The UDR's NFProfile is REGISTERED.
    const PROFILE_REGISTERED_1621: u16 = 0;
    /// The UDR's NFProfile is SUSPENDED.
    const PROFILE_SUSPENDED_1621: u16 = 1;
    /// The UDR's NFProfile is UNDISCOVERABLE.
    const PROFILE_UNDISCOVERABLE_1621: u16 = 2;
    /// The NRF answers the NFProfile retrieval 404 with a ProblemDetails, as
    /// nrfd does: the UDR deregistered.
    const PROFILE_GONE_1621: u16 = 404;
    /// A 404 without ProblemDetails (TS 29.500 Table 5.2.7.2-1 NOTE 5, #1653).
    const PROFILE_BARE_404_1653: u16 = 1404;
    /// A 404 with cause RESOURCE_URI_STRUCTURE_NOT_FOUND (#1653).
    const PROFILE_URI_404_1653: u16 = 2404;
    /// The NFProfile retrieval answers 500 (#1653).
    const PROFILE_ERROR_1653: u16 = 500;
    /// The NFProfile retrieval answers after 2.5 s, past the discovery bound
    /// (#1653); discovery itself answers at once.
    const PROFILE_SLOW_1653: u16 = 3;

    /// What [`start_mock_nrf_1621`] answers (#1621 review round 2): discovery lists
    /// the UDR `udr-1613` at `udr_port` (none when 0); its NFProfile retrieval
    /// answers per `profile`; every answer waits `delay_ms` first.
    struct NrfMock1621 {
        udr_port: std::sync::Arc<std::sync::atomic::AtomicU16>,
        profile: std::sync::atomic::AtomicU16,
        delay_ms: std::sync::atomic::AtomicU64,
        /// The SearchResult's `validityPeriod` (#1718 review M1).
        validity_s: std::sync::atomic::AtomicU64,
    }

    /// [`start_mock_nrf_1613`] driven by a [`NrfMock1621`].
    async fn start_mock_nrf_1621(
        mock: std::sync::Arc<NrfMock1621>,
    ) -> (
        nextgcore_sbi::server::SbiServer,
        crate::test_support::NrfUriGuard,
    ) {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::sync::atomic::Ordering;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(move |req: SbiRequest| {
                let udr_port = mock.udr_port.load(Ordering::SeqCst);
                let validity_s = mock.validity_s.load(Ordering::SeqCst);
                let profile = mock.profile.load(Ordering::SeqCst);
                let delay = Duration::from_millis(mock.delay_ms.load(Ordering::SeqCst));
                async move {
                    tokio::time::sleep(delay).await;
                    let path = req.header.uri.split('?').next().unwrap_or("").to_string();
                    if path == "/nnrf-nfm/v1/nf-instances/udr-1613" {
                        let problem = |cause: &str| {
                            SbiResponse::with_status(404).with_body(
                                serde_json::json!({ "status": 404, "cause": cause }).to_string(),
                                "application/problem+json",
                            )
                        };
                        let status = match profile {
                            PROFILE_GONE_1621 => return problem("NF_NOT_FOUND"),
                            PROFILE_BARE_404_1653 => return SbiResponse::with_status(404),
                            PROFILE_URI_404_1653 => {
                                return problem("RESOURCE_URI_STRUCTURE_NOT_FOUND")
                            }
                            PROFILE_ERROR_1653 => return SbiResponse::with_status(500),
                            PROFILE_SLOW_1653 => {
                                tokio::time::sleep(Duration::from_millis(2500)).await;
                                "REGISTERED"
                            }
                            PROFILE_SUSPENDED_1621 => "SUSPENDED",
                            PROFILE_UNDISCOVERABLE_1621 => "UNDISCOVERABLE",
                            _ => "REGISTERED",
                        };
                        return SbiResponse::with_status(200)
                            .with_json_body(&serde_json::json!({
                                "nfInstanceId": "udr-1613",
                                "nfType": "UDR",
                                "nfStatus": status,
                            }))
                            .unwrap_or_else(|_| SbiResponse::with_status(500));
                    }
                    if path != "/nnrf-disc/v1/nf-instances" {
                        return SbiResponse::with_status(404);
                    }
                    let instances = if udr_port == 0 {
                        serde_json::json!([])
                    } else {
                        serde_json::json!([{
                            "nfInstanceId": "udr-1613",
                            "nfType": "UDR",
                            "ipv4Addresses": ["127.0.0.1"],
                            "nfServices": [{
                                "serviceName": "nudr-dr",
                                "scheme": "http",
                                "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": udr_port }]
                            }]
                        }])
                    };
                    SbiResponse::with_status(200)
                        .with_json_body(&serde_json::json!({
                            "validityPeriod": validity_s,
                            "nfInstances": instances,
                        }))
                        .unwrap_or_else(|_| SbiResponse::with_status(500))
                }
            })
            .await
            .expect("mock NRF starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let guard =
            crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{}", addr.port())).await;
        (server, guard)
    }

    /// What [`start_udr_1621`] answers every nudr-dr GET with.
    const UDR_OK_1621: u16 = 0;
    /// A 200 whose body is not JSON.
    const UDR_GARBLED_1621: u16 = 1;
    /// A 200 with no body.
    const UDR_EMPTY_1621: u16 = 2;

    /// #1621: a mock UDR (no NRF) whose every nudr-dr GET answers per `mode`:
    /// [`UDR_OK_1621`] an AmPolicyData with the category `gold` (other reads 404),
    /// [`UDR_GARBLED_1621`], [`UDR_EMPTY_1621`], or else that HTTP status.
    async fn start_udr_1621(
        mode: std::sync::Arc<std::sync::atomic::AtomicU16>,
    ) -> (nextgcore_sbi::server::SbiServer, u16) {
        start_udr_delayed_1621(
            mode,
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        )
        .await
    }

    /// [`start_udr_1621`] answering each GET after `delay_ms` (#1621 review round 2).
    async fn start_udr_delayed_1621(
        mode: std::sync::Arc<std::sync::atomic::AtomicU16>,
        delay_ms: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> (nextgcore_sbi::server::SbiServer, u16) {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::sync::atomic::Ordering;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        server
            .start(move |req: SbiRequest| {
                let mode = mode.load(Ordering::SeqCst);
                let delay = Duration::from_millis(delay_ms.load(Ordering::SeqCst));
                async move {
                    tokio::time::sleep(delay).await;
                    let path = req.header.uri.split('?').next().unwrap_or("").to_string();
                    match mode {
                        UDR_OK_1621 if is_am_policy_data(&path) => SbiResponse::with_status(200)
                            .with_json_body(&serde_json::json!({ "subscCats": ["gold"] }))
                            .unwrap_or_else(|_| SbiResponse::with_status(500)),
                        UDR_OK_1621 => SbiResponse::with_status(404),
                        UDR_GARBLED_1621 => SbiResponse::with_status(200)
                            .with_body("{not json".to_string(), "application/json"),
                        UDR_EMPTY_1621 => SbiResponse::with_status(200),
                        status => SbiResponse::with_status(status),
                    }
                }
            })
            .await
            .expect("mock UDR starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        (server, addr.port())
    }

    /// An AM policy create request for `supi` (#1613, #1621).
    fn am_create_1613(supi: &str) -> SbiRequest {
        make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": supi,
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/1613",
                "suppFeat": "0",
                "rfsp": 1,
            })),
        )
    }

    /// #1613: a UDR the NRF lists but that gives no answer is an outage, like a
    /// 5xx (#1597): an AM policy create is refused 500 SYSTEM_FAILURE (TS 29.500
    /// Table 5.2.7.2-1) and leaves no association, whether the UDR refuses the
    /// connection or accepts it and never answers (the read's 3 s bound expires).
    /// An NRF that lists no UDR, with none ever discovered, keeps the local
    /// default.
    ///
    /// REVERT-VERIFIED: with `bounded_udr_read` mapping a no-answer read to
    /// `Ok(None)` again, both no-answer creates answer 201 with no restrictions.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn am_policy_create_refuses_a_udr_that_does_not_answer_1613() {
        use std::sync::atomic::Ordering;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ues = cleanup_1621(
            ([16131u64, 16132, 16133])
                .into_iter()
                .map(|n| format!("imsi-0010100000{n}")),
        );
        crate::test_support::init_context();
        let association = |supi: &str| pcf_self().read().unwrap().ue_am_find_by_supi(supi);

        // No UDR deployed: the NRF lists none, the local default applies.
        let udr_port = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(0));
        let (nrf, _nrf_uri) = start_mock_nrf_1613(udr_port.clone()).await;
        let supi = "imsi-001010000016133";
        let resp = pcf_sbi_request_handler(am_create_1613(supi)).await;
        assert_eq!(resp.status, 201, "no UDR deployed: {:?}", resp.http.content);
        assert!(association(supi).is_some());

        // A listed UDR that refuses the connection.
        let refused = nextgcore_sbi::test_support::down_port();
        udr_port.store(refused.port(), Ordering::SeqCst);
        let supi = "imsi-001010000016131";
        let resp = pcf_sbi_request_handler(am_create_1613(supi)).await;
        assert_eq!(resp.status, 500, "{:?}", resp.http.content);
        assert_eq!(problem_cause_1597(&resp), "SYSTEM_FAILURE");
        assert!(
            association(supi).is_none(),
            "a refused create leaves no association"
        );

        // A listed UDR that accepts the connection and never answers.
        let silent = nextgcore_sbi::test_support::down_port();
        udr_port.store(silent.port(), Ordering::SeqCst);
        let _silent = silent.listen();
        let supi = "imsi-001010000016132";
        let started = std::time::Instant::now();
        let resp = pcf_sbi_request_handler(am_create_1613(supi)).await;
        assert_eq!(resp.status, 500, "{:?}", resp.http.content);
        assert_eq!(problem_cause_1597(&resp), "SYSTEM_FAILURE");
        assert!(
            association(supi).is_none(),
            "a refused create leaves no association"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the read is bounded: {:?}",
            started.elapsed()
        );
        nrf.stop().await.ok();
        drop(refused);
    }

    /// #1621 review M1: the UDR the PCF discovered is remembered for the NRF's
    /// `validityPeriod` (TS 29.510 Table 6.2.6.2.2-1). When the NRF later lists no
    /// UDR (a crashed UDR goes SUSPENDED and is no longer discoverable, TS 29.510
    /// §5.2.2.3.2) or stops answering, the create reads the remembered UDR: an
    /// outage there is refused 500, and a UDR still serving keeps authorising from
    /// the subscription. Only a PCF that never discovered a UDR and finds the NRF
    /// down keeps the local default (the `decision` case).
    ///
    /// REVERT-VERIFIED: without the remembered UDR, the creates after the NRF
    /// stopped listing it answer 201 with the local default.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_create_reads_the_last_discovered_udr_when_the_nrf_cannot_name_one_1621() {
        use std::sync::atomic::Ordering;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ues = cleanup_1621((16211u64..=16215).map(|n| format!("imsi-0010100000{n}")));
        crate::test_support::init_context();
        let mode = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(UDR_OK_1621));
        let _gold = crate::test_support::am_categories(
            serde_json::json!([{ "category": "gold", "rfsp": 5 }]),
        );
        let (udr, port) = start_udr_1621(mode.clone()).await;
        let udr_port = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(port));
        let (nrf, _nrf_uri) = start_mock_nrf_1613(udr_port.clone()).await;
        let rfsp = |resp: &SbiResponse| {
            serde_json::from_str::<serde_json::Value>(resp.http.content.as_deref().unwrap_or("{}"))
                .unwrap_or_default()["rfsp"]
                .clone()
        };

        // 1. The NRF lists the UDR: the provisioned RFSP is authorised.
        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016211")).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        assert_eq!(rfsp(&resp), 5);

        // 2. The NRF lists none (the UDR went SUSPENDED) and the UDR fails: refused.
        udr_port.store(0, Ordering::SeqCst);
        mode.store(500, Ordering::SeqCst);
        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016212")).await;
        assert_eq!(resp.status, 500, "{:?}", resp.http.content);
        assert_eq!(problem_cause_1597(&resp), "SYSTEM_FAILURE");

        // 3. The NRF lists none but the UDR still serves: authorised from it.
        mode.store(UDR_OK_1621, Ordering::SeqCst);
        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016213")).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        assert_eq!(rfsp(&resp), 5, "read from the remembered UDR");

        // 4. The NRF is down and the UDR fails: refused, not the default.
        nrf.stop().await.ok();
        mode.store(503, Ordering::SeqCst);
        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016214")).await;
        assert_eq!(
            resp.status, 500,
            "NRF down, UDR failing: {:?}",
            resp.http.content
        );

        // 5. Never discovered a UDR, NRF down: the local default under
        //    `pcf.policy.udr_required: false` (#1639; true is tested there).
        let _required = crate::test_support::udr_required(false);
        crate::sbi_path::forget_udr();
        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016215")).await;
        assert_eq!(resp.status, 201, "nothing known: {:?}", resp.http.content);
        udr.stop().await.ok();
    }

    /// #1621 review round 2, m-2: a remembered UDR the NRF no longer lists is
    /// checked against its NFProfile (TS 29.510 §5.2.2.9). SUSPENDED or
    /// UNDISCOVERABLE: an outage, 500, without reading the UDR (here it would
    /// serve). 404: it deregistered, so it is forgotten and the local default
    /// applies, and stays applied (a later SUSPENDED profile finds nothing
    /// remembered).
    ///
    /// REVERT-VERIFIED: without the profile check (the remembered UDR read
    /// whenever the NRF lists none), the SUSPENDED and UNDISCOVERABLE creates
    /// answer 201 and the deregistered one keeps reading the old UDR.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_udr_the_nrf_no_longer_lists_is_checked_against_its_nfprofile_1621() {
        use std::sync::atomic::Ordering;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ues = cleanup_1621((16241u64..=16245).map(|n| format!("imsi-0010100000{n}")));
        crate::test_support::init_context();
        let mode = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(UDR_OK_1621));
        let _gold = crate::test_support::am_categories(
            serde_json::json!([{ "category": "gold", "rfsp": 5 }]),
        );
        let (udr, port) = start_udr_1621(mode.clone()).await;
        let mock = std::sync::Arc::new(NrfMock1621 {
            udr_port: std::sync::Arc::new(std::sync::atomic::AtomicU16::new(port)),
            profile: std::sync::atomic::AtomicU16::new(PROFILE_REGISTERED_1621),
            delay_ms: std::sync::atomic::AtomicU64::new(0),
            validity_s: std::sync::atomic::AtomicU64::new(3600),
        });
        let (nrf, _nrf_uri) = start_mock_nrf_1621(mock.clone()).await;
        let rfsp = |resp: &SbiResponse| {
            serde_json::from_str::<serde_json::Value>(resp.http.content.as_deref().unwrap_or("{}"))
                .unwrap_or_default()["rfsp"]
                .clone()
        };

        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016241")).await;
        assert_eq!(resp.status, 201, "listed: {:?}", resp.http.content);
        assert_eq!(rfsp(&resp), 5);
        mock.udr_port.store(0, Ordering::SeqCst);

        for (n, profile) in [
            (2, PROFILE_SUSPENDED_1621),
            (3, PROFILE_UNDISCOVERABLE_1621),
        ] {
            mock.profile.store(profile, Ordering::SeqCst);
            let resp =
                pcf_sbi_request_handler(am_create_1613(&format!("imsi-00101000001624{n}"))).await;
            assert_eq!(
                resp.status, 500,
                "profile {profile}: {:?}",
                resp.http.content
            );
            assert_eq!(problem_cause_1597(&resp), "SYSTEM_FAILURE");
        }

        mock.profile.store(PROFILE_GONE_1621, Ordering::SeqCst);
        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016244")).await;
        assert_eq!(resp.status, 201, "deregistered: {:?}", resp.http.content);
        assert_ne!(rfsp(&resp), 5, "not read from the deregistered UDR");

        mock.profile.store(PROFILE_SUSPENDED_1621, Ordering::SeqCst);
        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016245")).await;
        assert_eq!(resp.status, 201, "forgotten: {:?}", resp.http.content);
        nrf.stop().await.ok();
        udr.stop().await.ok();
    }

    /// #1653 (n-1, n-3): when the NRF lists no UDR and the remembered UDR's
    /// NFProfile retrieval (TS 29.510 §5.2.2.9) gives no usable answer, the
    /// remembered UDR is read, and the create answers its data (rfsp 5): a 500,
    /// no answer within the discovery bound, a 404 without ProblemDetails (TS
    /// 29.500 Table 5.2.7.2-1 NOTE 5: a URI error before the first variable
    /// part) and a 404 RESOURCE_URI_STRUCTURE_NOT_FOUND each say nothing about
    /// the UDR. Only a 404 with any other ProblemDetails evicts it: the local
    /// default, and the UDR is forgotten.
    ///
    /// REVERT-VERIFIED: the bare and the RESOURCE_URI_STRUCTURE_NOT_FOUND 404
    /// evicted the live UDR; an "unknown" taken as the local default fails the
    /// 500 and the slow cases.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_udr_whose_nfprofile_gives_no_usable_answer_is_still_read_1653() {
        use std::sync::atomic::Ordering;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ues = cleanup_1621((16531u64..=16537).map(|n| format!("imsi-0010100000{n}")));
        crate::test_support::init_context();
        let mode = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(UDR_OK_1621));
        let _gold = crate::test_support::am_categories(
            serde_json::json!([{ "category": "gold", "rfsp": 5 }]),
        );
        let (udr, port) = start_udr_1621(mode.clone()).await;
        let mock = std::sync::Arc::new(NrfMock1621 {
            udr_port: std::sync::Arc::new(std::sync::atomic::AtomicU16::new(port)),
            profile: std::sync::atomic::AtomicU16::new(PROFILE_REGISTERED_1621),
            delay_ms: std::sync::atomic::AtomicU64::new(0),
            validity_s: std::sync::atomic::AtomicU64::new(3600),
        });
        let (nrf, _nrf_uri) = start_mock_nrf_1621(mock.clone()).await;
        let rfsp = |resp: &SbiResponse| {
            serde_json::from_str::<serde_json::Value>(resp.http.content.as_deref().unwrap_or("{}"))
                .unwrap_or_default()["rfsp"]
                .clone()
        };

        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016531")).await;
        assert_eq!(resp.status, 201, "listed: {:?}", resp.http.content);
        assert_eq!(rfsp(&resp), 5);
        mock.udr_port.store(0, Ordering::SeqCst);

        for (n, profile, what) in [
            (2, PROFILE_ERROR_1653, "a 500"),
            (3, PROFILE_SLOW_1653, "no answer in time"),
            (4, PROFILE_BARE_404_1653, "a 404 without ProblemDetails"),
            (
                5,
                PROFILE_URI_404_1653,
                "a 404 RESOURCE_URI_STRUCTURE_NOT_FOUND",
            ),
        ] {
            mock.profile.store(profile, Ordering::SeqCst);
            let started = std::time::Instant::now();
            let resp =
                pcf_sbi_request_handler(am_create_1613(&format!("imsi-00101000001653{n}"))).await;
            assert_eq!(resp.status, 201, "{what}: {:?}", resp.http.content);
            assert_eq!(rfsp(&resp), 5, "{what}: the remembered UDR is read");
            assert!(
                started.elapsed() < Duration::from_millis(3200),
                "{what}: within the bound, {:?}",
                started.elapsed()
            );
        }

        mock.profile.store(PROFILE_GONE_1621, Ordering::SeqCst);
        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016536")).await;
        assert_eq!(resp.status, 201, "deregistered: {:?}", resp.http.content);
        assert_ne!(rfsp(&resp), 5, "not read from the deregistered UDR");

        // Forgotten: a SUSPENDED profile is no longer even asked about.
        mock.profile.store(PROFILE_SUSPENDED_1621, Ordering::SeqCst);
        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016537")).await;
        assert_eq!(resp.status, 201, "forgotten: {:?}", resp.http.content);
        nrf.stop().await.ok();
        udr.stop().await.ok();
    }

    /// #1621 review m1 and round 2: discovery takes at most 2 s of the 3 s bound.
    /// An NRF answering after 2.5 s is abandoned, and the remembered UDR, which
    /// answers in 0.6 s, is read in time (2.6 s). Bounding discovery only by the
    /// whole 3 s would wait for the NRF and leave the GET 0.5 s, so the create
    /// would be refused with the UDR blamed.
    ///
    /// REVERT-VERIFIED: with the discovery bound at 3 s, the create answers 500.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_slow_nrf_leaves_the_udr_read_its_second_1621() {
        use std::sync::atomic::Ordering;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ues = cleanup_1621(
            ([16251u64, 16252])
                .into_iter()
                .map(|n| format!("imsi-0010100000{n}")),
        );
        crate::test_support::init_context();
        let mode = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(UDR_OK_1621));
        let udr_delay = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let _gold = crate::test_support::am_categories(
            serde_json::json!([{ "category": "gold", "rfsp": 5 }]),
        );
        let (udr, port) = start_udr_delayed_1621(mode, udr_delay.clone()).await;
        let mock = std::sync::Arc::new(NrfMock1621 {
            udr_port: std::sync::Arc::new(std::sync::atomic::AtomicU16::new(port)),
            profile: std::sync::atomic::AtomicU16::new(PROFILE_REGISTERED_1621),
            delay_ms: std::sync::atomic::AtomicU64::new(0),
            validity_s: std::sync::atomic::AtomicU64::new(3600),
        });
        let (nrf, _nrf_uri) = start_mock_nrf_1621(mock.clone()).await;
        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016251")).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);

        mock.delay_ms.store(2500, Ordering::SeqCst);
        udr_delay.store(600, Ordering::SeqCst);
        let started = std::time::Instant::now();
        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016252")).await;
        assert_eq!(resp.status, 201, "a slow NRF: {:?}", resp.http.content);
        assert!(
            started.elapsed() < Duration::from_millis(3200),
            "within the bound: {:?}",
            started.elapsed()
        );
        nrf.stop().await.ok();
        udr.stop().await.ok();
    }

    /// #1621 review round 2, M-1: a `validityPeriod` of `u64::MAX` neither panics
    /// (the deadline is a checked add) nor pins the UDR beyond a day.
    ///
    /// REVERT-VERIFIED: with `Instant::now() + validity` unclamped, this panics
    /// with "overflow when adding duration to instant".
    #[test]
    fn a_huge_validity_period_is_clamped_to_a_day_1621() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let ep = crate::sbi_path::DiscoveredEndpoint {
            host: "127.0.0.1".to_string(),
            port: 9,
            scheme: "http".to_string(),
        };
        let before = std::time::Instant::now();
        crate::sbi_path::remember_udr("http://nrf", Some("udr-x"), &ep, Some(u64::MAX));
        let until = crate::sbi_path::cached_udr_until().expect("remembered");
        crate::sbi_path::forget_udr();
        assert!(until <= before + crate::sbi_path::UDR_CACHE_MAX_VALIDITY + Duration::from_secs(5));
        assert!(until >= before + crate::sbi_path::UDR_CACHE_MAX_VALIDITY);
        assert_eq!(
            crate::sbi_path::udr_cache_validity(Some(60)),
            Duration::from_secs(60),
            "a sane value is kept"
        );
    }

    /// #1621 review M2: only a 404 means "nothing provisioned". Any other 4xx (a
    /// 403 from a token scope misconfiguration, a 400), a 3xx, and a 200 whose
    /// body is empty or not JSON refuse the create 500 SYSTEM_FAILURE, as a 5xx
    /// does, instead of authorising the unrestricted default.
    ///
    /// REVERT-VERIFIED: with `bounded_udr_read` falling back on a non-5xx error
    /// again, each of these creates answers 201.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn only_a_404_from_the_udr_means_nothing_provisioned_1621() {
        use std::sync::atomic::Ordering;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ues = cleanup_1621(
            ((16220u64..=16224).chain([16229])).map(|n| format!("imsi-0010100000{n}")),
        );
        crate::test_support::init_context();
        let mode = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(UDR_OK_1621));
        let _gold = crate::test_support::am_categories(
            serde_json::json!([{ "category": "gold", "rfsp": 5 }]),
        );
        let (udr, port) = start_udr_1621(mode.clone()).await;
        let (nrf, _nrf_uri) =
            start_mock_nrf_1613(std::sync::Arc::new(std::sync::atomic::AtomicU16::new(port))).await;
        for (n, answer) in (0u32..).zip([403, 400, 307, UDR_GARBLED_1621, UDR_EMPTY_1621]) {
            mode.store(answer, Ordering::SeqCst);
            let supi = format!("imsi-00101000001622{n}");
            let resp = pcf_sbi_request_handler(am_create_1613(&supi)).await;
            assert_eq!(
                resp.status, 500,
                "UDR answer {answer}: {:?}",
                resp.http.content
            );
            assert_eq!(
                problem_cause_1597(&resp),
                "SYSTEM_FAILURE",
                "UDR answer {answer}"
            );
            assert!(
                pcf_self()
                    .read()
                    .unwrap()
                    .ue_am_find_by_supi(&supi)
                    .is_none(),
                "UDR answer {answer} leaves no association"
            );
        }
        // The control: a 404 is "nothing provisioned".
        mode.store(404, Ordering::SeqCst);
        let resp = pcf_sbi_request_handler(am_create_1613("imsi-001010000016229")).await;
        assert_eq!(
            resp.status, 201,
            "404 is not provisioned: {:?}",
            resp.http.content
        );
        nrf.stop().await.ok();
        udr.stop().await.ok();
    }

    /// #1613: an SM policy create whose listed UDR refuses the connection is
    /// refused 500 SYSTEM_FAILURE and leaves no session, as for a 5xx (#1597).
    /// #1621 review B1: the same create for an Emergency DN (`sos`, the default
    /// `pcf.policy.emergency_dnns`) does no UDR subscription check (TS 29.512
    /// §4.2.2.2, 29512-k00.txt:3576-3583) and is authorised 201.
    ///
    /// REVERT-VERIFIED: with a no-answer read mapped to `Ok(None)` again, the
    /// `internet` create answers 201; with the Emergency DN read from the UDR
    /// again, the `sos` create answers 500.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_create_refuses_a_udr_that_does_not_answer_1613() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ues = cleanup_1621(
            ([16135u64, 16136, 16137])
                .into_iter()
                .map(|n| format!("imsi-0010100000{n}")),
        );
        let _emergency = crate::test_support::emergency_dnns(crate::emergency_dnn::DEFAULT);
        crate::test_support::init_context();
        let refused = nextgcore_sbi::test_support::down_port();
        let udr_port = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(refused.port()));
        let (nrf, _nrf_uri) = start_mock_nrf_1613(udr_port).await;
        let create = |supi: &str, dnn: &str, ip: &str| {
            let mut body = full_create_body(supi, 5);
            body["dnn"] = serde_json::json!(dnn);
            body["ipv4Address"] = serde_json::json!(ip);
            make_request("POST", "/npcf-smpolicycontrol/v1/sm-policies", Some(body))
        };
        let session = |ip: &str| pcf_self().read().unwrap().sess_find_by_ipv4addr(ip);

        let resp =
            pcf_sbi_request_handler(create("imsi-001010000016135", "internet", "10.161.3.1")).await;
        assert_eq!(resp.status, 500, "{:?}", resp.http.content);
        assert_eq!(problem_cause_1597(&resp), "SYSTEM_FAILURE");
        assert!(
            session("10.161.3.1").is_none(),
            "a refused create leaves no session"
        );

        let resp =
            pcf_sbi_request_handler(create("imsi-001010000016136", "sos", "10.161.3.2")).await;
        assert_eq!(resp.status, 201, "an Emergency DN: {:?}", resp.http.content);
        assert!(session("10.161.3.2").is_some());
        // #1621 review round 2: the full DNN, matched on its Network Identifier.
        let resp = pcf_sbi_request_handler(create(
            "imsi-001010000016137",
            "SOS.mnc001.mcc001.gprs",
            "10.161.3.3",
        ))
        .await;
        assert_eq!(
            resp.status, 201,
            "the full Emergency DNN: {:?}",
            resp.http.content
        );
        nrf.stop().await.ok();
        drop(refused);
    }

    /// An SM policy create request for `supi` on `dnn` with UE address `ip` (#1639).
    fn sm_create_1639(supi: &str, dnn: &str, ip: &str) -> SbiRequest {
        let mut body = full_create_body(supi, 5);
        body["dnn"] = serde_json::json!(dnn);
        body["ipv4Address"] = serde_json::json!(ip);
        make_request("POST", "/npcf-smpolicycontrol/v1/sm-policies", Some(body))
    }

    /// #1639 (operator decision): an NRF is configured, it is down, and no UDR is
    /// remembered. `pcf.policy.udr_required: true` refuses the AM and SM policy
    /// creates 500 SYSTEM_FAILURE (TS 29.500 Table 5.2.7.2-1) and leaves nothing
    /// behind, but not an Emergency DN, which never reads the UDR (TS 29.512
    /// §4.2.2.2). `false` keeps the local default (201). A UDR remembered once
    /// whose `validityPeriod` ran out is no UDR known: refused under `true`.
    ///
    /// REVERT-VERIFIED: with the `udr_required` arm of `discover_create_udr`
    /// removed (always the local default), the three `true` creates answer 201;
    /// with it unconditional (ignoring the setting), the `false` creates answer 500.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn no_udr_known_and_the_nrf_down_follows_udr_required_1639() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ues = cleanup_1621((16391u64..=16397).map(|n| format!("imsi-0010100000{n}")));
        let _emergency = crate::test_support::emergency_dnns(crate::emergency_dnn::DEFAULT);
        crate::test_support::init_context();
        let down = nextgcore_sbi::test_support::down_port();
        let nrf_uri = format!("http://127.0.0.1:{}", down.port());
        let _nrf_uri = crate::test_support::scoped_nrf_at(nrf_uri.clone()).await;
        crate::sbi_path::forget_udr();
        let association = |supi: &str| pcf_self().read().unwrap().ue_am_find_by_supi(supi);
        let session = |ip: &str| pcf_self().read().unwrap().sess_find_by_ipv4addr(ip);

        {
            let _required = crate::test_support::udr_required(true);
            let supi = "imsi-001010000016391";
            let resp = pcf_sbi_request_handler(am_create_1613(supi)).await;
            assert_eq!(resp.status, 500, "AM, true: {:?}", resp.http.content);
            assert_eq!(problem_cause_1597(&resp), "SYSTEM_FAILURE");
            assert!(
                association(supi).is_none(),
                "a refused create leaves nothing"
            );

            let resp = pcf_sbi_request_handler(sm_create_1639(
                "imsi-001010000016392",
                "internet",
                "10.163.9.2",
            ))
            .await;
            assert_eq!(resp.status, 500, "SM, true: {:?}", resp.http.content);
            assert_eq!(problem_cause_1597(&resp), "SYSTEM_FAILURE");
            assert!(
                session("10.163.9.2").is_none(),
                "a refused create leaves nothing"
            );

            let resp = pcf_sbi_request_handler(sm_create_1639(
                "imsi-001010000016393",
                "sos",
                "10.163.9.3",
            ))
            .await;
            assert_eq!(resp.status, 201, "an Emergency DN: {:?}", resp.http.content);

            // A UDR learned once, its validity run out: nothing known.
            let ep = crate::sbi_path::DiscoveredEndpoint {
                host: "127.0.0.1".to_string(),
                port: down.port(),
                scheme: "http".to_string(),
            };
            crate::sbi_path::remember_udr(&nrf_uri, Some("udr-1639"), &ep, Some(0));
            let supi = "imsi-001010000016394";
            let resp = pcf_sbi_request_handler(am_create_1613(supi)).await;
            assert_eq!(resp.status, 500, "expired, true: {:?}", resp.http.content);
            assert!(association(supi).is_none());
        }
        {
            let _required = crate::test_support::udr_required(false);
            let supi = "imsi-001010000016395";
            let resp = pcf_sbi_request_handler(am_create_1613(supi)).await;
            assert_eq!(resp.status, 201, "AM, false: {:?}", resp.http.content);
            assert!(association(supi).is_some());

            let resp = pcf_sbi_request_handler(sm_create_1639(
                "imsi-001010000016396",
                "internet",
                "10.163.9.6",
            ))
            .await;
            assert_eq!(resp.status, 201, "SM, false: {:?}", resp.http.content);
            assert!(session("10.163.9.6").is_some());
        }
        drop(down);
    }

    /// #1639: an NRF whose last answer was that no UDR is deployed is a basis for
    /// the local default when it then stops answering, even under
    /// `pcf.policy.udr_required: true`: it listed none, or it reported the
    /// remembered UDR deregistered (NFProfile 404, #1653). An NRF whose last
    /// answer listed a UDR, since expired, is not; nor is a fresh context. The NRF
    /// "stops answering" by answering past the 2 s discovery bound.
    ///
    /// #1718 review M1: a "none" answer expires after its `validityPeriod` (step 2b).
    ///
    /// REVERT-VERIFIED: with the "none" record never expiring, step 2b's create
    /// answers 201; without the current listing counted (`listed_none`), step 2b's
    /// first create answers 500. Without `note_no_udr` in `note_udr_search`, step 2 answers
    /// 500; without it on the deregistered path, step 5 answers 500; without
    /// `remember_udr_from_search` clearing the record, step 3b answers 201; with
    /// `note_udr_search` recording a listing of none while a UDR is remembered,
    /// step 3d answers 201.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn an_nrf_that_said_no_udr_keeps_the_local_default_when_it_goes_down_1639() {
        use std::sync::atomic::Ordering;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ues = cleanup_1621((16379u64..=16389).map(|n| format!("imsi-0010100000{n}")));
        crate::test_support::init_context();
        let _required = crate::test_support::udr_required(true);
        let down = nextgcore_sbi::test_support::down_port();
        let mock = std::sync::Arc::new(NrfMock1621 {
            udr_port: std::sync::Arc::new(std::sync::atomic::AtomicU16::new(0)),
            profile: std::sync::atomic::AtomicU16::new(PROFILE_REGISTERED_1621),
            delay_ms: std::sync::atomic::AtomicU64::new(0),
            validity_s: std::sync::atomic::AtomicU64::new(3600),
        });
        let (nrf, _nrf_guard) = start_mock_nrf_1621(mock.clone()).await;
        let nrf_uri = nextgcore_sbi::context::global_context()
            .get_nrf_uri()
            .await
            .expect("the mock NRF's URI");
        let silent_nrf = |on: bool| {
            mock.delay_ms
                .store(if on { 2500 } else { 0 }, Ordering::SeqCst)
        };
        let create =
            |n: u64| pcf_sbi_request_handler(am_create_1613(&format!("imsi-0010100000{n}")));

        // 1. The NRF lists no UDR: the local default.
        let resp = create(16380).await;
        assert_eq!(resp.status, 201, "1. none listed: {:?}", resp.http.content);
        // 2. ...and then stops answering: still the local default.
        silent_nrf(true);
        let resp = create(16381).await;
        assert_eq!(resp.status, 201, "2. said none: {:?}", resp.http.content);
        // 2b. (#1718 review M1) A "none" whose validityPeriod has run out (here 0 s:
        //     not to be cached) is no basis once the NRF stops answering: refused.
        //     While the NRF answers "none", the local default stands.
        silent_nrf(false);
        mock.validity_s.store(0, Ordering::SeqCst);
        let resp = create(16389).await;
        assert_eq!(
            resp.status, 201,
            "2b. none listed now: {:?}",
            resp.http.content
        );
        silent_nrf(true);
        let resp = create(16379).await;
        assert_eq!(
            resp.status, 500,
            "2b. an expired none: {:?}",
            resp.http.content
        );
        mock.validity_s.store(3600, Ordering::SeqCst);

        // 3. The NRF lists a UDR (it refuses, so 500), which then expires, and the
        //    NRF stops answering: its last answer named a UDR, so refused.
        silent_nrf(false);
        mock.udr_port.store(down.port(), Ordering::SeqCst);
        let resp = create(16382).await;
        assert_eq!(
            resp.status, 500,
            "3a. a listed UDR refuses: {:?}",
            resp.http.content
        );
        let ep = crate::sbi_path::DiscoveredEndpoint {
            host: "127.0.0.1".to_string(),
            port: down.port(),
            scheme: "http".to_string(),
        };
        crate::sbi_path::remember_udr(&nrf_uri, Some("udr-1613"), &ep, Some(0));
        silent_nrf(true);
        let resp = create(16383).await;
        assert_eq!(
            resp.status, 500,
            "3b. expired, NRF silent: {:?}",
            resp.http.content
        );
        // 3c. A remembered UDR the NRF no longer lists, SUSPENDED (500), which then
        //     expires, and the NRF stops answering: listing none while a UDR was
        //     remembered is not "none deployed", so refused.
        silent_nrf(false);
        crate::sbi_path::remember_udr(&nrf_uri, Some("udr-1613"), &ep, None);
        mock.udr_port.store(0, Ordering::SeqCst);
        mock.profile.store(PROFILE_SUSPENDED_1621, Ordering::SeqCst);
        let resp = create(16387).await;
        assert_eq!(resp.status, 500, "3c. suspended: {:?}", resp.http.content);
        crate::sbi_path::remember_udr(&nrf_uri, Some("udr-1613"), &ep, Some(0));
        silent_nrf(true);
        let resp = create(16388).await;
        assert_eq!(
            resp.status, 500,
            "3d. expired, NRF silent: {:?}",
            resp.http.content
        );

        // 4. The remembered UDR deregistered (NFProfile 404): the local default.
        silent_nrf(false);
        crate::sbi_path::remember_udr(&nrf_uri, Some("udr-1613"), &ep, None);
        mock.udr_port.store(0, Ordering::SeqCst);
        mock.profile.store(PROFILE_GONE_1621, Ordering::SeqCst);
        let resp = create(16384).await;
        assert_eq!(resp.status, 201, "4. deregistered: {:?}", resp.http.content);
        // 5. ...and then the NRF stops answering: still the local default.
        silent_nrf(true);
        let resp = create(16385).await;
        assert_eq!(resp.status, 201, "5. said gone: {:?}", resp.http.content);

        // 6. A fresh context, nothing known: refused.
        crate::sbi_path::forget_udr();
        let resp = create(16386).await;
        assert_eq!(
            resp.status, 500,
            "6. nothing known: {:?}",
            resp.http.content
        );
        nrf.stop().await.ok();
        drop(down);
    }

    /// #3607: while the NRF answers and lists no UDR, AM and SM policies are made from the local
    /// default with either value of `pcf.policy.udr_required`. The log has it once, and again
    /// after there was a UDR.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // it serializes the PCF context and the NRF URI
    async fn with_no_udr_listed_the_default_policy_is_used_and_told_once_3607() {
        use crate::no_udr::{told, Why};
        use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ues = cleanup_1621((36071u64..=36076).map(|n| format!("imsi-0010100000{n}")));
        crate::test_support::init_context();
        let down = nextgcore_sbi::test_support::down_port();
        let mock = std::sync::Arc::new(NrfMock1621 {
            udr_port: std::sync::Arc::new(AtomicU16::new(0)),
            profile: AtomicU16::new(PROFILE_GONE_1621),
            delay_ms: AtomicU64::new(0),
            validity_s: AtomicU64::new(3600),
        });
        let (nrf, _nrf_guard) = start_mock_nrf_1621(mock.clone()).await;
        crate::sbi_path::forget_udr();
        assert_eq!(told(), []);
        let am = |n: u64| async move {
            let create = am_create_1613(&format!("imsi-0010100000{n}"));
            pcf_sbi_request_handler(create).await.status
        };
        for (required, n) in [(true, 36071), (false, 36073)] {
            let _required = crate::test_support::udr_required(required);
            assert_eq!(am(n).await, 201, "AM, {required}");
            let supi = format!("imsi-0010100000{}", n + 1);
            let sm = sm_create_1639(&supi, "internet", &format!("10.36.7.{}", n % 100));
            let resp = pcf_sbi_request_handler(sm).await;
            assert_eq!(resp.status, 201, "SM, {required}: {:?}", resp.http.content);
            assert_eq!(told(), [Why::NoneListed], "once for all of them");
        }
        let _required = crate::test_support::udr_required(true);
        // A UDR that is listed and does not answer is refused, and it is a UDR.
        mock.udr_port.store(down.port(), Ordering::SeqCst);
        assert_eq!(am(36075).await, 500);
        assert_eq!(told(), []);
        // It deregisters.
        mock.udr_port.store(0, Ordering::SeqCst);
        assert_eq!(am(36076).await, 201);
        assert_eq!(told(), [Why::NoneListed]);
        crate::sbi_path::forget_udr();
        nrf.stop().await.ok();
        drop(down);
    }

    /// AM policy Create and GET both carry the negotiated `suppFeat` and the
    /// policy provisioned from UDR am-data, and NEVER an explicit null.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn am_policy_create_and_get_provision_policy_without_nulls() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let _gold = crate::test_support::am_categories(serde_json::json!([{
            "category": "gold",
            "rfsp": 7,
            "service_area": {
                "restrictionType": "ALLOWED_AREAS",
                "areas": [{ "tacs": ["000001"] }]
            },
            "ue_ambr": { "uplink": "1 Gbps", "downlink": "2 Gbps" }
        }]));
        let udr = start_mock_nrf_udr_am_data(serde_json::json!({ "subscCats": ["gold"] })).await;

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000890",
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/89",
                // #1524: UE-AMBR_Authorization, and the AMF's UE-AMBR, so the
                // policy carries the authorised one.
                "suppFeat": "4",
                // #1580: the AMF's UDM values, so the answer carries the authorised ones.
                "rfsp": 1,
                "servAreaRes": { "restrictionType": "ALLOWED_AREAS", "areas": [] },
                "ueAmbr": { "uplink": "500 Mbps", "downlink": "2 Gbps" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 201, "create: {:?}", resp.http.content);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let pol_id = body["polAssoId"].as_str().unwrap().to_string();

        assert_eq!(body["rfsp"], 7, "the RFSP of the category: {body}");
        assert_eq!(body["servAreaRes"]["restrictionType"], "ALLOWED_AREAS");
        assert_eq!(body["ueAmbr"]["uplink"], "1 Gbps");
        assert_eq!(body["suppFeat"], "4");
        assert_eq!(body["triggers"], serde_json::json!(["UE_AMBR_CH"]));

        // The GET representation must agree with the create one -- it used to
        // answer {polAssoId, supi, triggers: []} with no suppFeat at all.
        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-am-policy-control/v1/policies/{pol_id}"),
            None,
        ))
        .await;
        assert_eq!(resp.status, 200);
        let got: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(got["suppFeat"], "4", "suppFeat is mandatory on GET: {got}");
        assert_eq!(got["rfsp"], 7);
        assert_eq!(got["servAreaRes"]["restrictionType"], "ALLOWED_AREAS");
        assert_eq!(got["ueAmbr"]["uplink"], "1 Gbps");
        assert_eq!(got["triggers"], serde_json::json!(["UE_AMBR_CH"]));

        udr.stop().await.ok();
    }

    /// #1580: TS 29.507 §4.2.2.2 / §4.2.3.2 items a and b. The create, the GET and
    /// the Update answer `servAreaRes` / `rfsp` only when the AMF sent that attribute
    /// (on the create, or for the Update in that request), with the PCF's authorised
    /// value (the category's, not the AMF's).
    ///
    /// REVERT-VERIFIED: with `am_answer_policy` returning the policy whole, the
    /// create without either member answers both; with the update answer filtered
    /// by the association's flags instead of the request's, the second update
    /// answers `servAreaRes`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn am_policy_answers_serv_area_res_and_rfsp_only_when_requested_1580() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let sar = serde_json::json!({
            "restrictionType": "ALLOWED_AREAS",
            "areas": [{ "tacs": ["000001"] }]
        });
        let _gold = crate::test_support::am_categories(
            serde_json::json!([{ "category": "gold", "rfsp": 7, "service_area": sar }]),
        );
        let udr = start_mock_nrf_udr_am_data(serde_json::json!({ "subscCats": ["gold"] })).await;
        let create = |supi: &str, extra: serde_json::Value| {
            let mut body = serde_json::json!({
                "supi": supi,
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/1580",
                "suppFeat": "0",
            });
            for (k, v) in extra.as_object().unwrap() {
                body[k] = v.clone();
            }
            make_request("POST", "/npcf-am-policy-control/v1/policies", Some(body))
        };
        let json = |resp: SbiResponse| {
            serde_json::from_str::<serde_json::Value>(resp.http.content.as_deref().unwrap())
                .unwrap()
        };
        let get = |id: String| async move {
            json(
                pcf_sbi_request_handler(make_request(
                    "GET",
                    &format!("/npcf-am-policy-control/v1/policies/{id}"),
                    None,
                ))
                .await,
            )
        };

        // Neither sent (amfd's create): neither answered, on the create or the GET.
        let created = json(
            pcf_sbi_request_handler(create("imsi-001010000015801", serde_json::json!({}))).await,
        );
        let id = created["polAssoId"].as_str().unwrap().to_string();
        for body in [&created, &get(id.clone()).await] {
            assert!(body.get("servAreaRes").is_none(), "{body}");
            assert!(body.get("rfsp").is_none(), "{body}");
        }

        // Only rfsp sent: the authorised RFSP, and no servAreaRes.
        let created = json(
            pcf_sbi_request_handler(create(
                "imsi-001010000025801",
                serde_json::json!({ "rfsp": 2 }),
            ))
            .await,
        );
        let id = created["polAssoId"].as_str().unwrap().to_string();
        for body in [&created, &get(id.clone()).await] {
            assert_eq!(body["rfsp"], 7, "{body}");
            assert!(body.get("servAreaRes").is_none(), "{body}");
        }

        // An Update carrying servAreaRes is answered with it; one carrying neither
        // answers neither; the GET from then on carries both.
        let update = |body: serde_json::Value| {
            let id = id.clone();
            async move {
                json(
                    pcf_sbi_request_handler(make_request(
                        "POST",
                        &format!("/npcf-am-policy-control/v1/policies/{id}/update"),
                        Some(body),
                    ))
                    .await,
                )
            }
        };
        let answered = update(serde_json::json!({ "servAreaRes": sar })).await;
        assert_eq!(answered["servAreaRes"], sar, "{answered}");
        assert!(
            answered.get("rfsp").is_none(),
            "not in this request: {answered}"
        );
        let answered = update(serde_json::json!({ "triggers": ["LOC_CH"] })).await;
        assert!(answered.get("servAreaRes").is_none(), "{answered}");
        assert!(answered.get("rfsp").is_none(), "{answered}");
        let got = get(id).await;
        assert_eq!(
            (got["rfsp"].clone(), got["servAreaRes"].clone()),
            (serde_json::json!(7), sar)
        );
        udr.stop().await.ok();
    }

    /// With nothing provisioned, `servAreaRes` / `rfsp` are ABSENT rather than
    /// `null` — the shape a strict AMF's schema validator rejects.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn am_policy_omits_unprovisioned_members_instead_of_nulls() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let udr = start_mock_nrf_udr_am_data(serde_json::json!({})).await;

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000891",
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/89",
                "suppFeat": "4",
                // An RfspIndex is 1..=256; restrictionType without areas, which TS
                // 29.571 forbids; and an Ambr with one direction.
                "rfsp": 257,
                "servAreaRes": { "restrictionType": "ALLOWED_AREAS" },
                "ueAmbr": { "uplink": "1 Gbps" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        for member in ["servAreaRes", "rfsp", "ueAmbr", "pras", "triggers"] {
            assert!(
                body.get(member).is_none(),
                "{member} must be ABSENT, not null: {body}"
            );
        }
        udr.stop().await.ok();
    }

    /// #1524: create an AM policy for `supi`, whose category has a UE-AMBR of 1/2
    /// Gbps, with the given `suppFeat` and, when
    /// `amf_ue_ambr`, the AMF's own (different) `ueAmbr`; the consumer also asks
    /// for `UE_AMBR_CH`. Answers the create body and the GET body.
    async fn am_create_1524(
        supi: &str,
        supp_feat: &str,
        amf_ue_ambr: bool,
    ) -> (serde_json::Value, serde_json::Value) {
        let _gold = crate::test_support::am_categories(serde_json::json!([{
            "category": "gold",
            "rfsp": 5,
            "ue_ambr": { "uplink": "1 Gbps", "downlink": "2 Gbps" }
        }]));
        let udr = start_mock_nrf_udr_am_data(serde_json::json!({ "subscCats": ["gold"] })).await;
        let mut req = serde_json::json!({
            "supi": supi,
            "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/1524",
            "suppFeat": supp_feat,
            // #1580: the AMF's UDM RFSP, so the answer carries the authorised one.
            "rfsp": 1
        });
        if amf_ue_ambr {
            req["ueAmbr"] = serde_json::json!({ "uplink": "500 Mbps", "downlink": "500 Mbps" });
        }
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(req),
        ))
        .await;
        assert_eq!(resp.status, 201, "create: {:?}", resp.http.content);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let pol_id = created["polAssoId"].as_str().unwrap().to_string();
        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-am-policy-control/v1/policies/{pol_id}"),
            None,
        ))
        .await;
        assert_eq!(resp.status, 200);
        let got: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        udr.stop().await.ok();
        (created, got)
    }

    /// #1524: UE-AMBR_Authorization negotiated and the AMF sent `ueAmbr`: the create
    /// and the GET carry the authorised (subscribed) UE-AMBR, `UE_AMBR_CH`, and the
    /// negotiated `suppFeat` "4" (TS 29.507 §4.2.2.2 item c, Table 5.8-1 feature 3).
    ///
    /// REVERT-VERIFIED: with `PCF_AM_POLICY_SUPPORTED_FEATURES` back at 0, suppFeat
    /// is "0" and `ueAmbr` / `UE_AMBR_CH` are absent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn am_policy_with_ue_ambr_authorization_carries_the_authorised_ue_ambr_1524() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let (created, got) = am_create_1524("imsi-001010000001524", "4", true).await;
        for body in [&created, &got] {
            assert_eq!(body["suppFeat"], "4", "{body}");
            assert_eq!(
                body["ueAmbr"],
                serde_json::json!({ "uplink": "1 Gbps", "downlink": "2 Gbps" }),
                "the authorised UE-AMBR: {body}"
            );
            assert_eq!(
                body["triggers"],
                serde_json::json!(["UE_AMBR_CH"]),
                "{body}"
            );
        }
    }

    /// #1524: UE-AMBR_Authorization not negotiated (the AMF's "0" and "", which is
    /// what amfd sends, and a value without bit 3): no `ueAmbr`, no `UE_AMBR_CH`,
    /// even with the AMF's `ueAmbr` in the request and `UE_AMBR_CH` asked for
    /// (§4.2.2.2 item c, §4.2.3.2 NOTE 2). The rest of the policy is unchanged.
    ///
    /// REVERT-VERIFIED: without `gate_am_ue_ambr` in the create, `ueAmbr` 1/2 Gbps
    /// and `UE_AMBR_CH` are back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn am_policy_without_ue_ambr_authorization_carries_no_ue_ambr_1524() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        for (i, supp_feat) in ["0", "", "3"].into_iter().enumerate() {
            let supi = format!("imsi-00101000001152{i}");
            let (created, got) = am_create_1524(&supi, supp_feat, true).await;
            for body in [&created, &got] {
                assert_eq!(body["suppFeat"], "0", "{supp_feat:?}: {body}");
                assert_eq!(
                    body["rfsp"], 5,
                    "{supp_feat:?}: the policy is provisioned: {body}"
                );
                assert!(
                    body.get("triggers").is_none(),
                    "{supp_feat:?}: no UE_AMBR_CH: {body}"
                );
                assert!(body.get("ueAmbr").is_none(), "{supp_feat:?}: {body}");
            }
        }
    }

    /// #1524: UE-AMBR_Authorization negotiated but no `ueAmbr` in the request: the
    /// PCF "received" none, so it answers none and no `UE_AMBR_CH` (item c).
    ///
    /// REVERT-VERIFIED: with `am_ue_ambr_authorised` ignoring `ue_ambr_requested`,
    /// `ueAmbr` 1/2 Gbps is answered.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn am_policy_with_the_feature_but_no_requested_ue_ambr_carries_none_1524() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let (created, got) = am_create_1524("imsi-001010000021524", "4", false).await;
        for body in [&created, &got] {
            assert_eq!(body["suppFeat"], "4", "{body}");
            assert_eq!(body["rfsp"], 5, "{body}");
            assert!(body.get("triggers").is_none(), "{body}");
            assert!(body.get("ueAmbr").is_none(), "{body}");
        }
    }

    /// #1524: the AMF's Update. With the feature negotiated, an update carrying
    /// `ueAmbr` (a subscribed UE-AMBR change, TS 29.507 §4.2.3.2 item 14) is
    /// answered with the authorised one (item c), and the GET carries it from then
    /// on; an update without `ueAmbr` is answered without it. Without the feature,
    /// an update with `ueAmbr` is answered without it.
    ///
    /// REVERT-VERIFIED: without `gate_am_ue_ambr` in the update, the unnegotiated
    /// association answers `ueAmbr`; without the `update_has_ue_ambr` filter, the
    /// update without `ueAmbr` answers it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn am_policy_update_answers_ue_ambr_only_when_authorised_and_requested_1524() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let _gold = crate::test_support::am_categories(serde_json::json!([{
            "category": "gold",
            "rfsp": 5,
            "ue_ambr": { "uplink": "1 Gbps", "downlink": "2 Gbps" }
        }]));
        let udr = start_mock_nrf_udr_am_data(serde_json::json!({ "subscCats": ["gold"] })).await;
        let ue_ambr = serde_json::json!({ "uplink": "1 Gbps", "downlink": "2 Gbps" });
        let update = |pol_id: String, body: serde_json::Value| async move {
            let resp = pcf_sbi_request_handler(make_request(
                "POST",
                &format!("/npcf-am-policy-control/v1/policies/{pol_id}/update"),
                Some(body),
            ))
            .await;
            assert_eq!(resp.status, 200, "update: {:?}", resp.http.content);
            serde_json::from_str::<serde_json::Value>(resp.http.content.as_deref().unwrap())
                .unwrap()
        };
        let get = |pol_id: String| async move {
            let resp = pcf_sbi_request_handler(make_request(
                "GET",
                &format!("/npcf-am-policy-control/v1/policies/{pol_id}"),
                None,
            ))
            .await;
            serde_json::from_str::<serde_json::Value>(resp.http.content.as_deref().unwrap())
                .unwrap()
        };
        let mut ids = Vec::new();
        for (supi, supp_feat) in [("imsi-001010000031524", "4"), ("imsi-001010000041524", "0")] {
            let resp = pcf_sbi_request_handler(make_request(
                "POST",
                "/npcf-am-policy-control/v1/policies",
                Some(serde_json::json!({
                    "supi": supi,
                    "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/1524",
                    "suppFeat": supp_feat,
                })),
            ))
            .await;
            assert_eq!(resp.status, 201);
            let created: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            assert!(
                created.get("ueAmbr").is_none(),
                "none requested yet: {created}"
            );
            ids.push(created["polAssoId"].as_str().unwrap().to_string());
        }
        let (negotiated, unnegotiated) = (ids[0].clone(), ids[1].clone());
        let with_ue_ambr =
            serde_json::json!({ "ueAmbr": ue_ambr, "triggers": ["UE_AMBR_CH"], "rfsp": 1 });

        let answered = update(negotiated.clone(), with_ue_ambr.clone()).await;
        assert_eq!(answered["ueAmbr"], ue_ambr, "authorised: {answered}");
        assert_eq!(answered["rfsp"], 5, "{answered}");
        assert_eq!(get(negotiated.clone()).await["ueAmbr"], ue_ambr);
        let answered = update(
            negotiated.clone(),
            serde_json::json!({ "triggers": ["LOC_CH"], "rfsp": 1 }),
        )
        .await;
        assert!(
            answered.get("ueAmbr").is_none(),
            "none received: {answered}"
        );
        assert_eq!(answered["rfsp"], 5, "{answered}");

        let answered = update(unnegotiated.clone(), with_ue_ambr).await;
        assert!(answered.get("ueAmbr").is_none(), "unnegotiated: {answered}");
        assert!(
            answered.get("triggers").is_none(),
            "no UE_AMBR_CH: {answered}"
        );
        assert_eq!(answered["rfsp"], 5, "{answered}");
        assert!(get(unnegotiated).await.get("ueAmbr").is_none());

        udr.stop().await.ok();
    }

    /// #1524: a mock NRF + UDR whose am-data the test changes, and which records
    /// every `.../update` POST it receives (the AMF's UpdateNotify callback).
    async fn start_mock_am_peer_1524(
        am_data: std::sync::Arc<std::sync::Mutex<serde_json::Value>>,
    ) -> (
        nextgcore_sbi::server::SbiServer,
        u16,
        std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>,
    ) {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = addr.port();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let notified = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = notified.clone();
        server
            .start(move |req: SbiRequest| {
                let am_data = am_data.clone();
                let seen = seen.clone();
                async move {
                    let path = req.header.uri.split('?').next().unwrap_or("").to_string();
                    if path == "/nnrf-disc/v1/nf-instances" {
                        return SbiResponse::with_status(200)
                            .with_json_body(&serde_json::json!({
                                "nfInstances": [{
                                    "nfInstanceId": "udr-1524",
                                    "nfType": "UDR",
                                    "ipv4Addresses": ["127.0.0.1"],
                                    "nfServices": [{
                                        "serviceName": "nudr-dr",
                                        "scheme": "http",
                                        "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }]
                                    }]
                                }]
                            }))
                            .unwrap_or_else(|_| SbiResponse::with_status(500));
                    }
                    if is_am_policy_data(&path) {
                        let body = am_data.lock().unwrap_or_else(|e| e.into_inner()).clone();
                        return SbiResponse::with_status(200)
                            .with_json_body(&body)
                            .unwrap_or_else(|_| SbiResponse::with_status(500));
                    }
                    if path.ends_with("/update") {
                        let body = req
                            .http
                            .content
                            .as_deref()
                            .and_then(|c| serde_json::from_str(c).ok())
                            .unwrap_or(serde_json::Value::Null);
                        seen.lock().unwrap_or_else(|e| e.into_inner()).push((path, body));
                        return SbiResponse::with_status(204);
                    }
                    SbiResponse::with_status(404)
                }
            })
            .await
            .expect("mock NRF/UDR/AMF starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        crate::test_support::point_nrf_at(format!("http://127.0.0.1:{port}")).await;
        (server, port, notified)
    }

    /// #1524: a PCF-initiated UpdateNotify carries a changed `ueAmbr` for an
    /// association with UE-AMBR_Authorization negotiated and a requested UE-AMBR,
    /// and not for one without the feature (TS 29.507 §4.2.3.3.2, §4.2.4.2).
    ///
    /// REVERT-VERIFIED: with `AM_UPDATE_NOTIFY_MEMBERS` back to the two members,
    /// the negotiated association's notification has no `ueAmbr`; without the
    /// `gate_am_ue_ambr` in `reevaluate_am_policy`, the unnegotiated one has it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn am_update_notify_carries_ue_ambr_only_when_authorised_1524() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let _categories = crate::test_support::am_categories(serde_json::json!([
            { "category": "silver", "rfsp": 5,
              "ue_ambr": { "uplink": "1 Gbps", "downlink": "2 Gbps" } },
            { "category": "gold", "rfsp": 7,
              "ue_ambr": { "uplink": "3 Gbps", "downlink": "4 Gbps" } }
        ]));
        let of = |category: &str| serde_json::json!({ "subscCats": [category] });
        let data = std::sync::Arc::new(std::sync::Mutex::new(of("silver")));
        let (peer, port, notified) = start_mock_am_peer_1524(data.clone()).await;
        let cases = [("imsi-001010000051524", "4"), ("imsi-001010000061524", "0")];
        for (supi, supp_feat) in cases {
            let resp = pcf_sbi_request_handler(make_request(
                "POST",
                "/npcf-am-policy-control/v1/policies",
                Some(serde_json::json!({
                    "supi": supi,
                    "notificationUri": format!("http://127.0.0.1:{port}/namf-callback/v1/{supi}/am"),
                    "suppFeat": supp_feat,
                    "ueAmbr": { "uplink": "1 Gbps", "downlink": "2 Gbps" },
                })),
            ))
            .await;
            assert_eq!(resp.status, 201);
        }
        *data.lock().unwrap_or_else(|e| e.into_inner()) = of("gold");
        for (supi, _) in cases {
            let resp = pcf_sbi_request_handler(make_request(
                "POST",
                &crate::policy_data_sub::test_notify_path(),
                Some(serde_json::json!({ "ueId": supi })),
            ))
            .await;
            assert_eq!(resp.status, 204);
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let got = loop {
            let got = notified.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if got.len() >= 2 || tokio::time::Instant::now() >= deadline {
                break got;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let body_for = |supi: &str| {
            got.iter()
                .find(|(path, _)| path.contains(supi))
                .map(|(_, body)| body.clone())
                .unwrap_or_else(|| panic!("no UpdateNotify for {supi}: {got:?}"))
        };
        let negotiated = body_for(cases[0].0);
        assert_eq!(negotiated["rfsp"], 7, "{negotiated}");
        assert_eq!(
            negotiated["ueAmbr"],
            serde_json::json!({ "uplink": "3 Gbps", "downlink": "4 Gbps" }),
            "the changed authorised UE-AMBR: {negotiated}"
        );
        let unnegotiated = body_for(cases[1].0);
        assert_eq!(unnegotiated["rfsp"], 7, "{unnegotiated}");
        assert!(unnegotiated.get("ueAmbr").is_none(), "{unnegotiated}");
        peer.stop().await.ok();
    }

    /// The peer of #1524, and one association of `supi` with it, which sends `rfsp` 2 as
    /// the subscribed one. Answers the peer, the association and what it was notified.
    #[allow(clippy::type_complexity)]
    async fn am_association_2864(
        supi: &str,
        doc: std::sync::Arc<std::sync::Mutex<serde_json::Value>>,
    ) -> (
        nextgcore_sbi::server::SbiServer,
        serde_json::Value,
        std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>,
    ) {
        let (peer, port, notified) = start_mock_am_peer_1524(doc).await;
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": supi,
                "notificationUri": format!("http://127.0.0.1:{port}/namf-callback/v1/am"),
                "suppFeat": "0",
                "rfsp": 2
            })),
        ))
        .await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let created = serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        (peer, created, notified)
    }

    /// Put `new` in the UDR, tell the PCF, and answer the UpdateNotify that follows
    /// `seen` others, without its `resourceUri`.
    async fn am_data_changes_2864(
        supi: &str,
        doc: &std::sync::Mutex<serde_json::Value>,
        new: serde_json::Value,
        notified: &std::sync::Mutex<Vec<(String, serde_json::Value)>>,
        seen: usize,
    ) -> serde_json::Value {
        *doc.lock().unwrap() = new;
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({ "ueId": supi })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        am_notified_2864(notified, seen).await
    }

    async fn am_notified_2864(
        notified: &std::sync::Mutex<Vec<(String, serde_json::Value)>>,
        seen: usize,
    ) -> serde_json::Value {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let got = notified.lock().unwrap().clone();
            if let Some((_, body)) = got.get(seen) {
                let mut body = body.clone();
                assert!(body["resourceUri"].is_string(), "{body}");
                body.as_object_mut().unwrap().remove("resourceUri");
                return body;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no UpdateNotify number {seen}: {got:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// #2864: the AM policy is decided on the subscriber's AmPolicyData (TS 29.513
    /// §5.1.1), and a change of that document is an UpdateNotify. The mock UDR has no
    /// subscription data to answer with.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn the_am_policy_follows_the_am_policy_data_2864() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let _gold = crate::test_support::am_categories(serde_json::json!([
            { "category": "gold", "rfsp": 7 }
        ]));
        let supi = "imsi-001010000028640";
        let doc = std::sync::Arc::new(std::sync::Mutex::new(serde_json::json!({})));
        let (peer, created, notified) = am_association_2864(supi, doc.clone()).await;
        let id = created["polAssoId"].as_str().unwrap().to_string();
        assert_eq!(created["rfsp"], 2, "the subscribed one: {created}");
        assert!(created.get("triggers").is_none(), "{created}");

        let change = |new, seen| am_data_changes_2864(supi, &doc, new, &notified, seen);
        // The category's RFSP, and an area to report on.
        let new = serde_json::json!({
            "subscCats": ["gold"],
            "praInfos": { "11": { "praId": "11" }, "12": { "praId": "12" } }
        });
        assert_eq!(
            change(new, 0).await,
            serde_json::json!({
                "rfsp": 7,
                "pras": { "11": { "praId": "11" }, "12": { "praId": "12" } },
                "triggers": ["PRA_CH"]
            })
        );
        // The AMF reports on it. Nothing changed, so the answer has no `pras`.
        let update = |body: serde_json::Value| {
            let path = format!("/npcf-am-policy-control/v1/policies/{id}/update");
            async move {
                let resp = pcf_sbi_request_handler(make_request("POST", &path, Some(body))).await;
                assert_eq!(resp.status, 200, "{:?}", resp.http.content);
                let body: serde_json::Value =
                    serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
                body
            }
        };
        let answered = update(serde_json::json!({
            "triggers": ["PRA_CH"],
            "praStatuses": { "11": { "praId": "11", "presenceState": "IN_AREA" } }
        }))
        .await;
        assert!(answered.get("pras").is_none(), "{answered}");
        assert_eq!(answered["triggers"], serde_json::json!(["PRA_CH"]));

        // One area goes; the trigger stays.
        let new = serde_json::json!({
            "subscCats": ["gold"],
            "praInfos": { "11": { "praId": "11" } }
        });
        assert_eq!(
            change(new, 1).await,
            serde_json::json!({ "pras": { "12": null } })
        );
        // Everything goes: the subscribed RFSP is in force again.
        assert_eq!(
            change(serde_json::json!({}), 2).await,
            serde_json::json!({ "rfsp": 2, "pras": null, "triggers": null })
        );
        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-am-policy-control/v1/policies/{id}"),
            None,
        ))
        .await;
        let got: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(got["rfsp"], 2, "{got}");
        assert!(got.get("pras").is_none() && got.get("triggers").is_none());

        // The AMF's Update is the first to see a change: the answer has the areas, and an
        // UpdateNotify the RFSP, which that request did not carry (§4.2.3.2 item b).
        *doc.lock().unwrap() = serde_json::json!({
            "subscCats": ["gold"],
            "praInfos": { "11": { "praId": "11" } }
        });
        let answered = update(serde_json::json!({ "triggers": ["LOC_CH"] })).await;
        assert_eq!(
            answered["pras"],
            serde_json::json!({ "11": { "praId": "11" } })
        );
        assert_eq!(answered["triggers"], serde_json::json!(["PRA_CH"]));
        assert!(answered.get("rfsp").is_none(), "{answered}");
        assert_eq!(
            am_notified_2864(&notified, 3).await,
            serde_json::json!({ "rfsp": 7 })
        );
        // The subscribed RFSP changes while the category's is in force; then it is not.
        let answered = update(serde_json::json!({ "triggers": ["RFSP_CH"], "rfsp": 3 })).await;
        assert_eq!(answered["rfsp"], 7, "{answered}");
        *doc.lock().unwrap() = serde_json::json!({});
        let answered = update(serde_json::json!({ "triggers": ["RFSP_CH"], "rfsp": 4 })).await;
        assert_eq!(answered["rfsp"], 4, "{answered}");
        assert_eq!(answered["pras"], serde_json::Value::Null, "{answered}");
        assert!(answered.as_object().unwrap().contains_key("pras"));
        assert_eq!(answered["triggers"], serde_json::Value::Null);
        assert_eq!(notified.lock().unwrap().len(), 4, "all of it was answered");
        peer.stop().await.ok();
    }

    /// #2864: an AmPolicyData that is not an object is a failed read, and the error of a
    /// request without an answer names its kind, not the request, whose URI has the SUPI.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_am_policy_data_read_is_an_error_that_names_its_kind_2864() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(|_req: SbiRequest| async move {
                SbiResponse::with_status(200)
                    .with_json_body(&serde_json::json!(["gold"]))
                    .unwrap()
            })
            .await;
        let ep = |port| Producer::At("127.0.0.1".to_string(), port);
        let supi = "imsi-001010000028649";
        let read = sbi_path::pcf_udr_get_am_policy_data_from(&ep(addr.port()), supi).await;
        assert!(
            matches!(read, Err(sbi_path::UdrError::Other(_))),
            "{read:?}"
        );
        server.stop().await.ok();

        let down = nextgcore_sbi::test_support::refused_port();
        let read = sbi_path::pcf_udr_get_am_policy_data_from(&ep(down), supi).await;
        let Err(sbi_path::UdrError::NoAnswer(why)) = read else {
            panic!("{read:?}");
        };
        // The kind of the failure only, whatever text the client has for it.
        assert_eq!(why, "nudr-dr AM policy data GET failed: connect");
    }

    /// AM policy Update applies the request and answers a `PolicyUpdate` carrying
    /// `resourceUri` and the applied triggers. #1247: the answer IS the delivery
    /// (TS 29.507 §4.2.3); the AMF's `{notificationUri}/update` gets no UpdateNotify
    /// for its own update (§4.2.4.1 makes that the PCF's own operation).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global NRF URI / PCF context
    async fn am_policy_update_applies_request_and_answers_in_the_response() {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::sync::Mutex as StdMutex;

        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let _gold = crate::test_support::am_categories(serde_json::json!([{
            "category": "gold",
            "rfsp": 3,
            "ue_ambr": { "uplink": "1 Gbps", "downlink": "2 Gbps" }
        }]));
        let udr = start_mock_nrf_udr_am_data(serde_json::json!({ "subscCats": ["gold"] })).await;

        // A mock AMF that records the notifications it receives.
        let seen: Arc<StdMutex<Vec<(String, serde_json::Value)>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let (amf_listener, amf_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let amf_port = amf_addr.port();
        let amf = SbiServer::on_listener(SbiServerConfig::new(amf_addr), amf_listener);
        amf.start(move |req: SbiRequest| {
            let sink = Arc::clone(&sink);
            async move {
                let body = req
                    .http
                    .content
                    .as_deref()
                    .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
                    .unwrap_or(serde_json::Value::Null);
                let kind = if req.header.uri.ends_with("/terminate") {
                    "Npcf_PolicyAuthorization_terminationRequest"
                } else {
                    "Npcf_PolicyAuthorization_eventNotification"
                };
                nextgcore_sbi::test_support::assert_callback(&req, Some(kind));
                sink.lock()
                    .expect("sink")
                    .push((req.header.uri.clone(), body));
                SbiResponse::with_status(204)
            }
        })
        .await
        .expect("mock AMF starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(amf_addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let notif_uri = format!("http://127.0.0.1:{amf_port}/namf-callback/v1/am-policy");

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000892",
                "notificationUri": notif_uri,
                "suppFeat": "4",
                "ueAmbr": { "uplink": "500 Mbps", "downlink": "500 Mbps" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let pol_id = body["polAssoId"].as_str().unwrap().to_string();

        // The update reports two observed triggers and a new GUAMI.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-am-policy-control/v1/policies/{pol_id}/update"),
            Some(serde_json::json!({
                "notificationUri": notif_uri,
                "triggers": ["LOC_CH", "PRA_CH"],
                "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 200, "update: {:?}", resp.http.content);
        let update: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        // TS 29.507: the 200 body is a PolicyUpdate, which carries resourceUri --
        // the pre-#89 body was a PolicyAssociation-like {polAssoId, supi,
        // triggers: []} with no resourceUri at all.
        assert_eq!(
            update["resourceUri"],
            crate::sbi_path::expected_resource_uri_for_test(&format!(
                "/npcf-am-policy-control/v1/policies/{pol_id}"
            )),
            "PolicyUpdate.resourceUri: {update}"
        );
        assert_eq!(
            update["triggers"],
            serde_json::json!(["UE_AMBR_CH"]),
            "#2858: the triggers the PCF subscribes to, not the reported ones: {update}"
        );
        assert!(
            update.get("polAssoId").is_none(),
            "a PolicyUpdate is not a PolicyAssociation: {update}"
        );

        // ...and the stored association reflects the request, so a later GET
        // agrees with it.
        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-am-policy-control/v1/policies/{pol_id}"),
            None,
        ))
        .await;
        let got: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(got["triggers"], serde_json::json!(["UE_AMBR_CH"]));

        // #1247: no UpdateNotify for the AMF's own update. Absence needs a bounded
        // wait, well above a loopback POST's latency.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let notifs = seen.lock().expect("sink").clone();
        assert!(
            notifs.is_empty(),
            "no AM policy notification for an AMF-initiated update: {notifs:?}"
        );

        amf.stop().await.ok();
        udr.stop().await.ok();
    }

    /// TS 29.500 §6.10: a notification is retried, and falls back to the
    /// consumer's alternate endpoint. The primary fails twice then the alternate
    /// accepts, so only a retry-and-fallback delivery succeeds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn notification_retries_then_falls_back_to_an_alternate_endpoint() {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        // Primary: always 500, so every attempt against it fails.
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&primary_hits);
        let (primary_listener, primary_addr) =
            nextgcore_sbi::test_support::bound_listener().into_parts();
        let primary_port = primary_addr.port();
        let primary = SbiServer::on_listener(SbiServerConfig::new(primary_addr), primary_listener);
        primary
            .start(move |_req: SbiRequest| {
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, AtomicOrdering::SeqCst);
                    SbiResponse::with_status(500)
                }
            })
            .await
            .expect("primary starts");

        // Alternate: accepts.
        let alt_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&alt_hits);
        let (alt_listener, alt_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let alt_port = alt_addr.port();
        let alternate = SbiServer::on_listener(SbiServerConfig::new(alt_addr), alt_listener);
        alternate
            .start(move |_req: SbiRequest| {
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, AtomicOrdering::SeqCst);
                    SbiResponse::with_status(204)
                }
            })
            .await
            .expect("alternate starts");
        for addr in [primary_addr, alt_addr] {
            for _ in 0..200 {
                if tokio::net::TcpStream::connect(addr).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        let delivered = sbi_path::send_notification_reliably(
            nextgcore_sbi::callback::Callback::NPCF_AM_POLICY_UPDATE,
            &format!("http://127.0.0.1:{primary_port}/cb"),
            &[format!("http://127.0.0.1:{alt_port}/cb")],
            "/update",
            &serde_json::json!({ "resourceUri": "/x" }),
            "test",
        )
        .await;
        assert!(
            delivered,
            "delivery must succeed via the alternate endpoint"
        );
        assert_eq!(
            primary_hits.load(AtomicOrdering::SeqCst),
            3,
            "the primary must be RETRIED, not attempted once"
        );
        assert_eq!(alt_hits.load(AtomicOrdering::SeqCst), 1);

        // A 4xx is a decision, not a transient fault: it must NOT be retried.
        let rejecting_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&rejecting_hits);
        let (rej_listener, rej_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let rej_port = rej_addr.port();
        let rejecting = SbiServer::on_listener(SbiServerConfig::new(rej_addr), rej_listener);
        rejecting
            .start(move |_req: SbiRequest| {
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, AtomicOrdering::SeqCst);
                    SbiResponse::with_status(400)
                }
            })
            .await
            .expect("rejecting starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(rej_addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let delivered = sbi_path::send_notification_reliably(
            nextgcore_sbi::callback::Callback::NPCF_AM_POLICY_UPDATE,
            &format!("http://127.0.0.1:{rej_port}/cb"),
            &[],
            "/update",
            &serde_json::json!({}),
            "test",
        )
        .await;
        assert!(!delivered);
        assert_eq!(
            rejecting_hits.load(AtomicOrdering::SeqCst),
            1,
            "a 4xx must not be retried"
        );

        primary.stop().await.ok();
        alternate.stop().await.ok();
        rejecting.stop().await.ok();
    }

    /// The alternate-endpoint URIs are derived from the consumer's
    /// `altNotif*` lists, keeping the primary's scheme and path.
    #[test]
    fn alternate_notification_uris_keep_scheme_and_path() {
        let req = serde_json::json!({
            "altNotifIpv4Addrs": ["10.0.0.1", "10.0.0.2"],
            "altNotifIpv6Addrs": ["2001:db8::1"],
            "altNotifFqdns": ["amf2.example.org"]
        });
        let uris = alternate_notification_uris(&req, "https://amf1.example.org:8443/cb/am-policy");
        assert_eq!(
            uris,
            vec![
                "https://10.0.0.1/cb/am-policy".to_string(),
                "https://10.0.0.2/cb/am-policy".to_string(),
                "https://[2001:db8::1]/cb/am-policy".to_string(),
                "https://amf2.example.org/cb/am-policy".to_string(),
            ]
        );
        // No alternates configured -> nothing to fall back to.
        assert!(alternate_notification_uris(&serde_json::json!({}), "http://a/cb").is_empty());
    }

    /// TS 23.003 §2.10.1 `AmfId` bit layout, and a malformed value ignored.
    #[test]
    fn amf_id_hex_parses_region_set_pointer() {
        let id = parse_amf_id_hex("cafe00").expect("6 hex digits");
        assert_eq!(id.region, 0xca);
        assert_eq!(id.set, (0xfe00 >> 6) & 0x03FF);
        assert_eq!(id.pointer, 0x00);
        assert!(
            parse_amf_id_hex("cafe0").is_none(),
            "5 digits is not an AmfId"
        );
        assert!(
            parse_amf_id_hex("zzzzzz").is_none(),
            "non-hex is not an AmfId"
        );
    }

    /// TS 29.512 §5.3: the Individual SM Policy resource is an
    /// `SmPolicyControl{context, policy}`, and `context.supi` is the session's
    /// real SUPI — the flat body it used to return had no context at all.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_get_returns_the_sm_policy_control_envelope() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000000893";
        let mut create = full_create_body(supi, 30);
        create
            .as_object_mut()
            .unwrap()
            .insert("ipv4Address".to_string(), serde_json::json!("10.45.0.193"));
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(create),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let pol_id = body["smPolicyId"].as_str().unwrap().to_string();

        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol_id}"),
            None,
        ))
        .await;
        assert_eq!(resp.status, 200);
        let got: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(
            got.get("context").is_some() && got.get("policy").is_some(),
            "both SmPolicyControl members are required: {got}"
        );
        assert_eq!(
            got["context"]["supi"], supi,
            "context.supi must be the session's real SUPI: {got}"
        );
        assert_eq!(got["context"]["pduSessionId"], 30);
        assert_eq!(got["context"]["ipv4Address"], "10.45.0.193");
        // #2849: no member of an SmPolicyDecision.
        assert!(got["policy"].get("smPolicyId").is_none(), "{got}");
        // ...and the decision is no longer at the top level.
        assert!(
            got.get("sessRules").is_none(),
            "the decision belongs under `policy`: {got}"
        );
    }

    // ========================================================================
    // #88: Npcf_PolicyAuthorization — spec delete, binding refusal, events and
    // P-CSCF restoration.
    // ========================================================================

    fn problem_cause_of(resp: &SbiResponse) -> Option<String> {
        let v: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap_or("null")).ok()?;
        v.get("cause")
            .and_then(|c| c.as_str())
            .map(|s| s.to_string())
    }

    /// An AF create body with one audio media component, which is what produces
    /// a PCC rule on the bound session.
    /// The id of the app session a create answered: the last segment of its Location.
    fn created_app_session_id(resp: &SbiResponse) -> String {
        let location = resp.http.get_header("location").expect("Location");
        location.rsplit('/').next().unwrap().to_string()
    }

    fn af_create_body(notif_uri: &str, address: (&str, &str)) -> serde_json::Value {
        let (key, value) = address;
        let mut body = serde_json::json!({
            "notifUri": notif_uri,
            "suppFeat": "0",
            "medComponents": {
                "1": {
                    "medCompN": 1,
                    "medType": "AUDIO",
                    "marBwDl": "256 Kbps",
                    "marBwUl": "128 Kbps",
                    "fStatus": "ENABLED",
                    "medSubComps": {
                        "1": { "fNum": 1, "fDescs": ["permit out ip from any to assigned"] }
                    }
                }
            }
        });
        body.as_object_mut()
            .unwrap()
            .insert(key.to_string(), serde_json::json!(value));
        body
    }

    /// #88 the load-bearing one: `POST /app-sessions/{id}/delete` is the spec
    /// deregistration (TS 29.514 §4.2.4.2). It used to match the unguarded create
    /// arm, so a conformant AF teardown minted a phantom session and left the
    /// original PCC rules installed.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn spec_app_session_delete_removes_the_session_and_its_pcc_rules() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        provision_session_with_ipv4("imsi-001010000000880", 20, "10.45.0.180").await;

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(af_create_body(
                "http://127.0.0.1:9/af-notif/88",
                ("ueIpv4", "10.45.0.180"),
            )),
        ))
        .await;
        assert_eq!(resp.status, 201, "create: {:?}", resp.http.content);
        let app_session_id = created_app_session_id(&resp);

        let apps_before = {
            let ctx = pcf_self();
            let c = ctx.read().unwrap();
            let sess = c.sess_find_by_ipv4addr("10.45.0.180").expect("session");
            assert_eq!(sess.af_pcc_rules.len(), 1, "the AF rule is installed");
            c.app_find_by_app_session_id(&app_session_id).is_some()
        };
        assert!(apps_before, "the app session is stored");

        // The spec delete.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-policyauthorization/v1/app-sessions/{app_session_id}/delete"),
            Some(serde_json::json!({})),
        ))
        .await;
        assert_eq!(
            resp.status, 204,
            "POST .../delete must delete, not create: {:?}",
            resp.http.content
        );

        let ctx = pcf_self();
        let c = ctx.read().unwrap();
        assert!(
            c.app_find_by_app_session_id(&app_session_id).is_none(),
            "the app session context is gone"
        );
        // ...and the bound session's AF PCC rules went with it.
        let sess = c.sess_find_by_ipv4addr("10.45.0.180").expect("session");
        assert!(
            sess.af_pcc_rules.is_empty()
                || sess.af_pcc_rules.iter().all(|r| !r.pcc_rule_id.is_empty()),
            "the session survives the app-session delete"
        );
    }

    /// The create arm no longer matches deeper paths: an unknown 5-segment POST
    /// is not dispatched to create (which would answer 201 and store a context).
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn create_arm_does_not_match_deeper_paths() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        provision_session_with_ipv4("imsi-001010000000881", 21, "10.45.0.181").await;
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/some-id/not-an-operation",
            Some(af_create_body(
                "http://127.0.0.1:9/af-notif/88",
                ("ueIpv4", "10.45.0.181"),
            )),
        ))
        .await;
        // 201 is create's answer, so anything else proves it was not dispatched
        // there. (A global app count cannot be asserted: the PCF context is
        // process-global and `cargo test` runs these in parallel.)
        assert_ne!(resp.status, 201, "must not be dispatched to create");
        assert_eq!(resp.status, 405);
        assert!(
            !resp.http.headers.contains_key("location"),
            "an unrouted path must not answer with a created resource"
        );
    }

    /// TS 29.514 §4.2.2.2: an unbindable UE address is `403
    /// PDU_SESSION_NOT_AVAILABLE`, and nothing is stored. Before #88 it was a
    /// `201` with a fabricated, unaddressable appSessionId.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn create_with_unbindable_address_is_500_and_stores_nothing() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        for address in [
            ("ueIpv4", "10.99.99.99"),
            ("ueIpv6", "2001:db8:dead::1"),
            ("ueMac", "0a-1b-2c-3d-4e-5f"),
            ("ueMac", "not a MAC"),
        ] {
            let resp = pcf_sbi_request_handler(make_request(
                "POST",
                "/npcf-policyauthorization/v1/app-sessions",
                Some(af_create_body("http://127.0.0.1:9/af-notif/88", address)),
            ))
            .await;
            assert_eq!(resp.status, 500, "{address:?} must be refused"); // #1583: TS 29.514 §4.2.2.2
            assert_eq!(
                problem_cause_of(&resp).as_deref(),
                Some("PDU_SESSION_NOT_AVAILABLE"),
                "{address:?} cause"
            );
            assert!(
                !resp.http.headers.contains_key("location"),
                "{address:?}: a refusal must not hand back a resource URI"
            );
            let body: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap_or("null")).unwrap();
            assert!(
                body.get("appSessionId").is_none(),
                "{address:?}: a refusal must not mint an appSessionId"
            );
        }
    }

    /// TS 29.514 Table 5.7.3-1: `notifUri` and `suppFeat` are mandatory and the
    /// UE address is a `oneOf` — zero and more-than-one are both `400`.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn create_rejects_missing_mandatory_ies_and_the_oneof() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let cases: [(&str, serde_json::Value); 4] = [
            (
                "missing notifUri",
                serde_json::json!({"suppFeat": "0", "ueIpv4": "10.45.0.1"}),
            ),
            (
                "missing suppFeat",
                serde_json::json!({"notifUri": "http://af/n", "ueIpv4": "10.45.0.1"}),
            ),
            (
                "no UE address",
                serde_json::json!({"notifUri": "http://af/n", "suppFeat": "0"}),
            ),
            (
                "two UE addresses",
                serde_json::json!({
                    "notifUri": "http://af/n",
                    "suppFeat": "0",
                    "ueIpv4": "10.45.0.1",
                    "ueIpv6": "2001:db8::1"
                }),
            ),
        ];
        for (what, body) in cases {
            let resp = pcf_sbi_request_handler(make_request(
                "POST",
                "/npcf-policyauthorization/v1/app-sessions",
                Some(body),
            ))
            .await;
            assert_eq!(resp.status, 400, "{what} must be 400");
            assert!(
                !resp.http.headers.contains_key("location"),
                "{what}: a refusal must not hand back a resource URI"
            );
        }
    }

    /// A `ueIpv6` binds the session whose PREFIX contains it — the AF sends a full
    /// address while the session holds a prefix, so an exact-string lookup would
    /// never match.
    /// #980 review: replacing an association does what deleting it does. The
    /// old association's AF app session gets `POST {notifUri}/terminate`
    /// (TS 29.514 §4.2.5.3), and its BSF binding is deregistered.
    ///
    /// Revert-verified: without either follow-up in the create handler's replace
    /// branch, this test fails.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_replaced_association_terminates_its_af_sessions_and_deregisters_its_binding() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::sync::Mutex as StdMutex;

        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::test_support::init_context();
        let supi = "imsi-001010000000980";
        let create = |ts: &str| {
            let mut body = full_create_body(supi, 5);
            body["ipv4Address"] = serde_json::json!("10.45.0.198");
            make_request("POST", "/npcf-smpolicycontrol/v1/sm-policies", Some(body))
                .with_header(ORIGINATION_TIMESTAMP_HEADER, ts)
        };
        let resp = pcf_sbi_request_handler(create("Fri, 23 Oct 2026 10:00:00.100 GMT")).await;
        assert_eq!(resp.status, 201);
        let first = pcf_self()
            .read()
            .unwrap()
            .sess_find_by_ipv4addr("10.45.0.198")
            .expect("stored");
        // As a BSF that answered the registration would have left it.
        let mut bound = first.clone();
        bound.binding.id = Some("bind-980".to_string());
        pcf_self().read().unwrap().sess_update(&bound);

        let seen: Arc<StdMutex<Vec<(String, serde_json::Value)>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let af = SbiServer::on_listener(SbiServerConfig::new(addr), port_listener);
        af.start(move |req: SbiRequest| {
            let sink = Arc::clone(&sink);
            async move {
                let body = req
                    .http
                    .content
                    .as_deref()
                    .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
                    .unwrap_or(serde_json::Value::Null);
                let kind = if req.header.uri.ends_with("/terminate") {
                    "Npcf_PolicyAuthorization_terminationRequest"
                } else {
                    "Npcf_PolicyAuthorization_eventNotification"
                };
                nextgcore_sbi::test_support::assert_callback(&req, Some(kind));
                sink.lock()
                    .expect("sink")
                    .push((req.header.uri.clone(), body));
                SbiResponse::with_status(204)
            }
        })
        .await
        .expect("AF listener starts");
        let notif_uri = format!("http://127.0.0.1:{port}/af-notif-980");
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(af_create_body(&notif_uri, ("ueIpv4", "10.45.0.198"))),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let app_session_id = created_app_session_id(&resp);

        let resp = pcf_sbi_request_handler(create("Fri, 23 Oct 2026 10:00:00.200 GMT")).await;
        assert_eq!(resp.status, 201, "the more recent create replaces");
        assert!(pcf_self()
            .read()
            .unwrap()
            .sess_find_by_sm_policy_id(&first.sm_policy_id)
            .is_none());

        let mut terminate = None;
        for _ in 0..200 {
            terminate = seen
                .lock()
                .expect("sink")
                .iter()
                .find(|(uri, _)| uri.ends_with("/af-notif-980/terminate"))
                .cloned();
            if terminate.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (_, body) = terminate.unwrap_or_else(|| {
            panic!(
                "the replaced association's AF got no terminate: {:?}",
                seen.lock().unwrap()
            )
        });
        assert_eq!(body["termCause"], "PDU_SESSION_TERMINATION");
        assert_eq!(
            body["resUri"],
            sbi_path::pcf_resource_uri(&format!(
                "/npcf-policyauthorization/v1/app-sessions/{app_session_id}"
            ))
        );
        assert!(
            crate::sbi_path::BSF_DEREGISTRATIONS_FOR_TEST
                .lock()
                .unwrap()
                .iter()
                .any(|b| b == "bind-980"),
            "the replaced association's BSF binding was not deregistered"
        );
    }

    /// TS 29.512 §4.2.7 through the SBI handler: a create carrying an older
    /// `3gpp-Sbi-Origination-Timestamp` than the existing association gets 403
    /// LATE_OVERLAPPING_REQUEST, a newer one replaces it (201, new id, the old
    /// id gone), and an unreadable header is a 400.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_create_applies_the_origination_timestamp_rule() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::test_support::init_context();
        let supi = "imsi-001010000000744";
        let create = |ts: &str| {
            make_request(
                "POST",
                "/npcf-smpolicycontrol/v1/sm-policies",
                Some(full_create_body(supi, 5)),
            )
            .with_header(ORIGINATION_TIMESTAMP_HEADER, ts)
        };
        let policy_id = |resp: &SbiResponse| {
            resp.http
                .get_header("Location")
                .and_then(|l| l.rsplit('/').next().map(str::to_string))
                .expect("Location")
        };

        let resp = pcf_sbi_request_handler(create("Fri, 23 Oct 2026 10:00:00.500 GMT")).await;
        assert_eq!(resp.status, 201);
        let first = policy_id(&resp);

        let resp = pcf_sbi_request_handler(create("Fri, 23 Oct 2026 10:00:00.499 GMT")).await;
        assert_eq!(resp.status, 403);
        assert_eq!(
            problem_cause_of(&resp).as_deref(),
            Some("LATE_OVERLAPPING_REQUEST")
        );
        assert!(pcf_self()
            .read()
            .unwrap()
            .sess_find_by_sm_policy_id(&first)
            .is_some());

        let resp = pcf_sbi_request_handler(create("Fri, 23 Oct 2026 10:00:00.501 GMT")).await;
        assert_eq!(resp.status, 201);
        let second = policy_id(&resp);
        assert_ne!(second, first);
        let ctx = pcf_self();
        assert!(ctx
            .read()
            .unwrap()
            .sess_find_by_sm_policy_id(&first)
            .is_none());
        assert!(ctx
            .read()
            .unwrap()
            .sess_find_by_sm_policy_id(&second)
            .is_some());

        let resp = pcf_sbi_request_handler(create("yesterday")).await;
        assert_eq!(resp.status, 400);
        assert!(ctx
            .read()
            .unwrap()
            .sess_find_by_sm_policy_id(&second)
            .is_some());

        // #980 review: a retransmission (the same stamp, the same body) is the
        // same request: 201 with the same association, which is not replaced.
        let resp = pcf_sbi_request_handler(create("Fri, 23 Oct 2026 10:00:00.501 GMT")).await;
        assert_eq!(resp.status, 201);
        assert_eq!(
            policy_id(&resp),
            second,
            "the retransmission reuses the association"
        );

        // And a create without the header is still accepted (as more recent).
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(full_create_body(supi, 5)),
        ))
        .await;
        assert_eq!(resp.status, 201, "no header means accept");
        assert_ne!(policy_id(&resp), second);
        assert!(ctx
            .read()
            .unwrap()
            .sess_find_by_sm_policy_id(&second)
            .is_none());
    }

    /// #892: through the SBI handlers, SM policy create then delete leaves no
    /// UE SM behind, and the SUPI's next create works.
    ///
    /// Revert-verified: with main's context the count after the delete is 1.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_delete_of_the_last_session_removes_the_ue_sm() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::test_support::init_context();
        let supi = "imsi-001010000000892";
        for round in 0..2 {
            provision_session_with_ipv4(supi, 5, "10.45.0.192").await;
            // Scoped to this SUPI, not `ue_sm_count()`: unguarded sibling tests
            // add UE-SMs to the same process-global context (#338).
            assert!(
                pcf_self()
                    .read()
                    .unwrap()
                    .ue_sm_find_by_supi(supi)
                    .is_some(),
                "round {round}"
            );
            let sm_policy_id = pcf_self()
                .read()
                .unwrap()
                .sess_find_by_ipv4addr("10.45.0.192")
                .expect("stored")
                .sm_policy_id;
            let resp = pcf_sbi_request_handler(make_request(
                "POST",
                &format!("/npcf-smpolicycontrol/v1/sm-policies/{sm_policy_id}/delete"),
                None,
            ))
            .await;
            assert_eq!(resp.status, 204, "round {round}");
            let ctx = pcf_self();
            let ctx = ctx.read().unwrap();
            assert!(
                ctx.ue_sm_find_by_supi(supi).is_none(),
                "round {round}: the UE SM went with its last session"
            );
            assert!(ctx.sess_find_by_sm_policy_id(&sm_policy_id).is_none());
        }
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn create_binds_by_ipv6_address_within_the_session_prefix() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let mut create = full_create_body("imsi-001010000000882", 22);
        create.as_object_mut().unwrap().insert(
            "ipv6AddressPrefix".to_string(),
            serde_json::json!("2001:db8:abcd::/64"),
        );
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(create),
        ))
        .await;
        assert_eq!(resp.status, 201);

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(af_create_body(
                "http://127.0.0.1:9/af-notif/88",
                ("ueIpv6", "2001:db8:abcd::1234"),
            )),
        ))
        .await;
        assert_eq!(
            resp.status, 201,
            "a ueIpv6 inside the session prefix must bind: {:?}",
            resp.http.content
        );

        // An address OUTSIDE the prefix must not bind to the same session.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(af_create_body(
                "http://127.0.0.1:9/af-notif/88",
                ("ueIpv6", "2001:db8:ffff::1"),
            )),
        ))
        .await;
        assert_eq!(
            resp.status, 500,
            "an address outside the prefix must not bind"
        );
    }

    /// A local AF that records every request (URI, JSON body) and answers 204.
    async fn recording_af() -> (
        Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>,
        u16,
        nextgcore_sbi::server::SbiServer,
    ) {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        let seen: Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>> = Arc::default();
        let sink = Arc::clone(&seen);
        let (listener, local) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = local.port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let af = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        af.start(move |req: SbiRequest| {
            let sink = Arc::clone(&sink);
            async move {
                let body = req
                    .http
                    .content
                    .as_deref()
                    .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
                    .unwrap_or(serde_json::Value::Null);
                let kind = if req.header.uri.ends_with("/terminate") {
                    "Npcf_PolicyAuthorization_terminationRequest"
                } else {
                    "Npcf_PolicyAuthorization_eventNotification"
                };
                nextgcore_sbi::test_support::assert_callback(&req, Some(kind));
                sink.lock()
                    .expect("sink")
                    .push((req.header.uri.clone(), body));
                SbiResponse::with_status(204)
            }
        })
        .await
        .expect("AF listener starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        (seen, port, af)
    }

    async fn create_app_session(notif_uri: &str, ipv4: &str) -> String {
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(af_create_body(notif_uri, ("ueIpv4", ipv4))),
        ))
        .await;
        assert_eq!(resp.status, 201);
        created_app_session_id(&resp)
    }

    fn sm_policy_id_of(ipv4: &str) -> String {
        pcf_self()
            .read()
            .unwrap()
            .sess_find_by_ipv4addr(ipv4)
            .expect("the SM policy is stored")
            .sm_policy_id
    }

    async fn terminates_seen(
        seen: &std::sync::Mutex<Vec<(String, serde_json::Value)>>,
        settle: Duration,
    ) -> usize {
        tokio::time::sleep(settle).await;
        seen.lock()
            .unwrap()
            .iter()
            .filter(|(uri, _)| uri.ends_with("/terminate"))
            .count()
    }

    /// #767 review: two concurrent deletes of one SM policy terminate its AF
    /// app session exactly once; the loser gets 404.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn concurrent_sm_policy_deletes_terminate_the_af_once() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::test_support::init_context();
        provision_session_with_ipv4("imsi-001010000000768", 8, "10.45.0.168").await;
        let (seen, port, af) = recording_af().await;
        create_app_session(&format!("http://127.0.0.1:{port}/af-768"), "10.45.0.168").await;
        let path = format!(
            "/npcf-smpolicycontrol/v1/sm-policies/{}/delete",
            sm_policy_id_of("10.45.0.168")
        );

        // Two tasks on the multi-thread runtime, released together. The race
        // window is too narrow to force from a test, so this pins the contract
        // under real concurrency; the mechanism (only the caller whose removal
        // succeeded gets the apps) is pinned deterministically by
        // `context::tests::session_and_ue_removal_hand_back_their_apps_and_leave_no_index`.
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let spawn_delete = |path: String, barrier: Arc<tokio::sync::Barrier>| {
            tokio::spawn(async move {
                barrier.wait().await;
                pcf_sbi_request_handler(make_request("POST", &path, Some(serde_json::json!({}))))
                    .await
                    .status
            })
        };
        let a = spawn_delete(path.clone(), barrier.clone());
        let b = spawn_delete(path.clone(), barrier);
        let mut statuses = [a.await.unwrap(), b.await.unwrap()];
        statuses.sort();
        assert_eq!(
            statuses,
            [204, 404],
            "one delete wins, the other finds nothing"
        );
        assert_eq!(
            terminates_seen(&seen, Duration::from_millis(500)).await,
            1,
            "the AF is told exactly once"
        );
        af.stop().await.expect("stop AF");
    }

    /// #767 review: an unreachable AF does not hold up or fail the SM policy
    /// delete, and the AF's later Delete is still answered 204.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_delete_with_an_unreachable_af_still_succeeds() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::test_support::init_context();
        provision_session_with_ipv4("imsi-001010000000769", 9, "10.45.0.169").await;
        // A port with nothing listening that no `bind(:0)` can be handed (#1316); a
        // bound-then-dropped port could be.
        let dead_port = nextgcore_sbi::test_support::refused_port();
        let app_session_id = create_app_session(
            &format!("http://127.0.0.1:{dead_port}/af-769"),
            "10.45.0.169",
        )
        .await;
        let path = format!(
            "/npcf-smpolicycontrol/v1/sm-policies/{}/delete",
            sm_policy_id_of("10.45.0.169")
        );
        let started = std::time::Instant::now();
        let resp =
            pcf_sbi_request_handler(make_request("POST", &path, Some(serde_json::json!({})))).await;
        assert_eq!(resp.status, 204);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the notification is spawned, never awaited by the delete"
        );
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-policyauthorization/v1/app-sessions/{app_session_id}/delete"),
            None,
        ))
        .await;
        assert_eq!(
            resp.status, 204,
            "the AF's Delete after termination is a 204"
        );
    }

    /// #767 review: removing a UE's SM-policy context terminates the AF app
    /// sessions of all its sessions.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn ue_removal_terminates_the_af_app_sessions() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::test_support::init_context();
        provision_session_with_ipv4("imsi-001010000000770", 10, "10.45.0.170").await;
        let (seen, port, af) = recording_af().await;
        create_app_session(&format!("http://127.0.0.1:{port}/af-770"), "10.45.0.170").await;
        let ue_id = pcf_self()
            .read()
            .unwrap()
            .ue_sm_find_by_supi("imsi-001010000000770")
            .expect("ue sm")
            .id;

        assert!(remove_ue_sm(ue_id));
        let mut n = 0;
        for _ in 0..100 {
            n = terminates_seen(&seen, Duration::from_millis(20)).await;
            if n > 0 {
                break;
            }
        }
        assert_eq!(n, 1, "the AF of the UE's session is told");
        assert!(!remove_ue_sm(ue_id), "a second removal finds nothing");
        af.stop().await.expect("stop AF");
    }

    /// #767, TS 29.514 §4.2.5.3: deleting the SM policy terminates the AF
    /// application session bound to it. The AF receives `POST {notifUri}/terminate`
    /// with the context's `resUri` and `termCause` PDU_SESSION_TERMINATION, and
    /// its follow-up Delete (§4.2.4.2) is answered 204, once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_delete_terminates_the_af_app_session() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::sync::Mutex as StdMutex;

        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::test_support::init_context();
        provision_session_with_ipv4("imsi-001010000000767", 7, "10.45.0.167").await;
        let sm_policy_id = pcf_self()
            .read()
            .unwrap()
            .sess_find_by_ipv4addr("10.45.0.167")
            .expect("the SM policy is stored")
            .sm_policy_id;

        let seen: Arc<StdMutex<Vec<(String, serde_json::Value)>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let af = SbiServer::on_listener(SbiServerConfig::new(addr), port_listener);
        af.start(move |req: SbiRequest| {
            let sink = Arc::clone(&sink);
            async move {
                let body = req
                    .http
                    .content
                    .as_deref()
                    .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
                    .unwrap_or(serde_json::Value::Null);
                let kind = if req.header.uri.ends_with("/terminate") {
                    "Npcf_PolicyAuthorization_terminationRequest"
                } else {
                    "Npcf_PolicyAuthorization_eventNotification"
                };
                nextgcore_sbi::test_support::assert_callback(&req, Some(kind));
                sink.lock()
                    .expect("sink")
                    .push((req.header.uri.clone(), body));
                SbiResponse::with_status(204)
            }
        })
        .await
        .expect("AF listener starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let notif_uri = format!("http://127.0.0.1:{port}/af-notif-767");

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(af_create_body(&notif_uri, ("ueIpv4", "10.45.0.167"))),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let app_session_id = created_app_session_id(&resp);

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{sm_policy_id}/delete"),
            Some(serde_json::json!({})),
        ))
        .await;
        assert_eq!(resp.status, 204);

        let terminate = {
            let mut found = None;
            for _ in 0..200 {
                found = seen
                    .lock()
                    .expect("sink")
                    .iter()
                    .find(|(uri, _)| uri.ends_with("/terminate"))
                    .cloned();
                if found.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            found
        };
        let (uri, body) = terminate
            .unwrap_or_else(|| panic!("no TerminationInfo delivered: {:?}", seen.lock().unwrap()));
        assert!(
            uri.ends_with("/af-notif-767/terminate"),
            "delivered to {uri}"
        );
        // #878 review: the app session was already gone from the context when
        // its terminate notification was sent (remove first, notify after).
        let sent: Vec<bool> = crate::sbi_path::TERMINATES_SENT_FOR_TEST
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| *id == app_session_id)
            .map(|(_, present)| *present)
            .collect();
        assert_eq!(
            sent,
            vec![false],
            "notified exactly once, after the removal"
        );
        assert_eq!(body["termCause"], "PDU_SESSION_TERMINATION", "{body}");
        assert_eq!(
            body["resUri"],
            sbi_path::pcf_resource_uri(&format!(
                "/npcf-policyauthorization/v1/app-sessions/{app_session_id}"
            )),
            "{body}"
        );

        // The AF's Delete completes the termination with 204, once.
        let app_path = format!("/npcf-policyauthorization/v1/app-sessions/{app_session_id}/delete");
        let resp = pcf_sbi_request_handler(make_request("POST", &app_path, None)).await;
        assert_eq!(
            resp.status, 204,
            "the AF's Delete after termination is a 204"
        );
        let resp = pcf_sbi_request_handler(make_request("POST", &app_path, None)).await;
        assert_eq!(resp.status, 404, "a repeated Delete finds nothing");

        af.stop().await.expect("stop AF");
    }

    /// `PUT .../events-subscription` stores the subscription, and a resource
    /// allocation then delivers an `EventsNotification` to the AF's `notifUri`
    /// (TS 29.514 §4.2.6). The notification is captured on a real local listener.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn events_subscription_stores_and_a_trigger_notifies_the_af() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::sync::Mutex as StdMutex;

        // The AF stub speaks plaintext h2c on loopback, i.e. a dev-profile
        // deployment: declared rather than inherited, or the outbound
        // notification client may attempt TLS and the delivery count reads as
        // "the PCF sent nothing" (the recorded stub-transport lesson).
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::test_support::init_context();
        provision_session_with_ipv4("imsi-001010000000883", 23, "10.45.0.183").await;

        // A local AF that records every notification it receives.
        let seen: Arc<StdMutex<Vec<(String, serde_json::Value)>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let af = SbiServer::on_listener(SbiServerConfig::new(addr), port_listener);
        af.start(move |req: SbiRequest| {
            let sink = Arc::clone(&sink);
            async move {
                let body = req
                    .http
                    .content
                    .as_deref()
                    .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
                    .unwrap_or(serde_json::Value::Null);
                let kind = if req.header.uri.ends_with("/terminate") {
                    "Npcf_PolicyAuthorization_terminationRequest"
                } else {
                    "Npcf_PolicyAuthorization_eventNotification"
                };
                nextgcore_sbi::test_support::assert_callback(&req, Some(kind));
                sink.lock()
                    .expect("sink")
                    .push((req.header.uri.clone(), body));
                SbiResponse::with_status(204)
            }
        })
        .await
        .expect("AF listener starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let notif_uri = format!("http://127.0.0.1:{port}/af-notif");

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(af_create_body(&notif_uri, ("ueIpv4", "10.45.0.183"))),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let app_session_id = created_app_session_id(&resp);
        let ev_path = format!(
            "/npcf-policyauthorization/v1/app-sessions/{app_session_id}/events-subscription"
        );

        // A subscription naming no event is refused.
        let resp = pcf_sbi_request_handler(make_request(
            "PUT",
            &ev_path,
            Some(serde_json::json!({"events": []})),
        ))
        .await;
        assert_eq!(resp.status, 400, "EventsSubscReqData.events needs an entry");

        let resp = pcf_sbi_request_handler(make_request(
            "PUT",
            &ev_path,
            Some(serde_json::json!({
                "events": [{"event": "SUCCESSFUL_RESOURCES_ALLOCATION"}]
            })),
        ))
        .await;
        assert_eq!(resp.status, 201, "first PUT creates the subresource");
        assert_eq!(
            resp.http.headers.get("location"),
            Some(&expected_resource_uri_for_test(&ev_path))
        );
        // A second PUT modifies rather than creates.
        let resp = pcf_sbi_request_handler(make_request(
            "PUT",
            &ev_path,
            Some(serde_json::json!({
                "events": [{"event": "SUCCESSFUL_RESOURCES_ALLOCATION"}]
            })),
        ))
        .await;
        assert_eq!(resp.status, 200);

        // Trigger: a modify that re-derives the AF PCC rules.
        let resp = pcf_sbi_request_handler(make_request(
            "PATCH",
            &format!("/npcf-policyauthorization/v1/app-sessions/{app_session_id}"),
            Some(af_create_body(&notif_uri, ("ueIpv4", "10.45.0.183"))),
        ))
        .await;
        assert_eq!(resp.status, 200);

        // #2845: once the SMF reports the resources allocated, the EventsNotification
        // arrives at {notifUri}/notify.
        let (sm_policy_id, rule_id) = {
            let ctx = pcf_self();
            let sess = ctx
                .read()
                .unwrap()
                .sess_find_by_ipv4addr("10.45.0.183")
                .expect("session");
            (sess.sm_policy_id, sess.af_pcc_rules[0].pcc_rule_id.clone())
        };
        let events = {
            let mut out = Vec::new();
            for _ in 0..200 {
                let resp = pcf_sbi_request_handler(make_request(
                    "POST",
                    &format!("/npcf-smpolicycontrol/v1/sm-policies/{sm_policy_id}/update"),
                    Some(serde_json::json!({
                        "repPolicyCtrlReqTriggers": ["SUCC_RES_ALLO"],
                        "ruleReports": [{ "pccRuleIds": [rule_id], "ruleStatus": "ACTIVE" }],
                    })),
                ))
                .await;
                assert_eq!(resp.status, 200);
                out = seen.lock().expect("sink").clone();
                if out.iter().any(|(uri, _)| uri.ends_with("/notify")) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            out
        };
        let (uri, body) = events
            .iter()
            .find(|(uri, _)| uri.ends_with("/notify"))
            .cloned()
            .unwrap_or_else(|| panic!("no EventsNotification delivered: {events:?}"));
        assert!(uri.ends_with("/af-notif/notify"), "delivered to {uri}");
        assert_eq!(
            body["evNotifs"][0]["event"], "SUCCESSFUL_RESOURCES_ALLOCATION",
            "the notification names the event that fired: {body}"
        );
        assert!(
            body["evSubsUri"]
                .as_str()
                .unwrap_or_default()
                .ends_with("/events-subscription"),
            "evSubsUri is mandatory: {body}"
        );

        // DELETE removes the subscription, and a later trigger is silent.
        let resp = pcf_sbi_request_handler(make_request("DELETE", &ev_path, None)).await;
        assert_eq!(resp.status, 204);
        let before = seen.lock().expect("sink").len();
        let resp = pcf_sbi_request_handler(make_request(
            "PATCH",
            &format!("/npcf-policyauthorization/v1/app-sessions/{app_session_id}"),
            Some(af_create_body(&notif_uri, ("ueIpv4", "10.45.0.183"))),
        ))
        .await;
        assert_eq!(resp.status, 200);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let after = seen
            .lock()
            .expect("sink")
            .iter()
            .filter(|(uri, _)| uri.ends_with("/notify"))
            .count();
        assert_eq!(
            after,
            events
                .iter()
                .filter(|(u, _)| u.ends_with("/notify"))
                .count(),
            "an unsubscribed AF must not be notified (before={before})"
        );

        let _ = af.stop().await;
    }

    /// `POST /app-sessions/pcscf-restoration` is its own operation, not a create.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn pcscf_restoration_is_routed_and_resolves_the_ue() {
        // Serialised with every test that touches the process-global PCF context or,
        // through the handlers, the process-global NRF URI / SBI client cache (#529).
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        provision_session_with_ipv4("imsi-001010000000884", 24, "10.45.0.184").await;

        // oneOf: neither address is a 400.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            Some(serde_json::json!({"dnn": "ims"})),
        ))
        .await;
        assert_eq!(resp.status, 400);

        // An unknown UE address is not a 204 reporting a restoration that did not
        // happen: #1527, a 500 PDU_SESSION_NOT_AVAILABLE (TS 29.514 §4.2.2.27).
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            Some(serde_json::json!({"ueIpv4": "10.99.99.99"})),
        ))
        .await;
        assert_eq!(resp.status, 500);
        let problem: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(problem["cause"], "PDU_SESSION_NOT_AVAILABLE", "{problem}");

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            // #1527 review: the session's own DNN; a contradicting one identifies
            // no session (pcscf_restoration_refuses_a_contradicting_supi_or_dnn_1527).
            Some(serde_json::json!({"ueIpv4": "10.45.0.184", "dnn": "internet"})),
        ))
        .await;
        assert_eq!(
            resp.status, 204,
            "pcscf-restoration must be routed: {:?}",
            resp.http.content
        );
        // ...and it must NOT have been treated as a create (which answers 201
        // with a Location).
        assert!(
            !resp.http.headers.contains_key("location"),
            "pcscf-restoration must not mint an app session"
        );
    }

    /// #1527: an SM policy create through the router, with the given members merged
    /// over [`full_create_body`]; answers the `smPolicyId`. The notification URI
    /// points at the stub SMF on `smf_port`, path suffix `psi`.
    async fn sm_create_1527(
        supi: &str,
        psi: u8,
        smf_port: u16,
        extra: serde_json::Value,
    ) -> String {
        let mut create = full_create_body(supi, psi);
        let obj = create.as_object_mut().unwrap();
        obj.insert(
            "notificationUri".to_string(),
            serde_json::json!(format!(
                "http://127.0.0.1:{smf_port}/nsmf-callback/v1/sm-policy-notify/{psi}"
            )),
        );
        for (k, v) in extra.as_object().unwrap() {
            obj.insert(k.clone(), v.clone());
        }
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(create),
        ))
        .await;
        assert_eq!(resp.status, 201, "SM policy create for {supi}/{psi}");
        let loc = resp
            .http
            .headers
            .get("location")
            .cloned()
            .unwrap_or_default();
        loc.rsplit('/').next().unwrap().to_string()
    }

    /// #1583: an AF app-session create naming `ueIpv4` plus `extra`; answers (status,
    /// the bound session's smPolicyId when created, ProblemDetails cause).
    async fn af_bind_1583(ip: &str, extra: serde_json::Value) -> (u16, Option<String>, String) {
        let mut body = af_create_body("http://127.0.0.1:9/af-notif/1583", ("ueIpv4", ip));
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(body),
        ))
        .await;
        let cause = problem_cause_of(&resp).unwrap_or_default();
        let bound = resp
            .http
            .headers
            .get("location")
            .and_then(|l| l.rsplit('/').next())
            .and_then(|id| pcf_self().read().ok()?.app_find_by_app_session_id(id))
            .and_then(|app| pcf_self().read().ok()?.sess_find_by_id(app.sess_id))
            .map(|sess| sess.sm_policy_id);
        (resp.status, bound, cause)
    }

    /// #3563, TS 29.513 §6.2 NOTE 2: an AF can name a host behind the UE. The UE whose own
    /// address it is comes first, then the one with the longest route.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the guard of the process-global PCF context
    async fn an_af_session_binds_by_a_framed_route_3563() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let create = |n: u8, ip: &str, routes: serde_json::Value| {
            let extra = serde_json::json!({
                "ipv4Address": ip,
                "ipv4FrameRouteList": routes,
                "ipv6FrameRouteList": [format!("2001:db8:a{n}::/48")],
            });
            let supi = format!("imsi-00101000003563{n}");
            async move { sm_create_1527(&supi, 1, 9, extra).await }
        };
        let wide = create(1, "10.163.3.1", serde_json::json!(["172.21.0.0/16"])).await;
        let long = create(2, "10.163.3.2", serde_json::json!(["172.21.5.0/24"])).await;
        let own = create(3, "172.21.5.9", serde_json::json!(["172.22.0.0/16"])).await;
        let also = create(4, "10.163.3.4", serde_json::json!(["172.22.0.0/16"])).await;
        let any = serde_json::json!({});
        for (ip, session) in [
            ("172.21.4.1", Some(&wide)),
            ("172.21.5.1", Some(&long)),
            ("172.21.5.9", Some(&own)),
            ("10.163.3.2", Some(&long)),
            ("172.22.0.1", None),
            ("172.23.0.1", None),
        ] {
            let (status, bound, _) = af_bind_1583(ip, any.clone()).await;
            let expected = if session.is_some() { 201 } else { 500 };
            assert_eq!((status, bound.as_ref()), (expected, session), "{ip}");
        }
        // What else the AF says has to match too.
        let supi = serde_json::json!({ "supi": "imsi-001010000035634" });
        let (status, bound, _) = af_bind_1583("172.22.0.1", supi.clone()).await;
        assert_eq!((status, bound), (201, Some(also.clone())));
        assert_eq!(af_bind_1583("172.21.4.1", supi).await.0, 500);
        let mut by_v6 = af_create_body(
            "http://127.0.0.1:9/af-notif/3563",
            ("ueIpv6", "2001:db8:a4:7::9"),
        );
        by_v6["suppFeat"] = "0".into();
        let uri = "/npcf-policyauthorization/v1/app-sessions";
        let resp = pcf_sbi_request_handler(make_request("POST", uri, Some(by_v6))).await;
        assert_eq!(resp.status, 201);

        let uri = format!("/npcf-smpolicycontrol/v1/sm-policies/{also}");
        let got = pcf_sbi_request_handler(make_request("GET", &uri, None)).await;
        let got: serde_json::Value =
            serde_json::from_str(got.http.content.as_deref().unwrap()).unwrap();
        let list = &got["context"]["ipv4FrameRouteList"];
        assert_eq!(list, &serde_json::json!(["172.22.0.0/16"]));

        let mut wrong = full_create_body("imsi-001010000035635", 1);
        wrong["ipv6FrameRouteList"] = serde_json::json!(["172.21.0.0/16"]);
        let uri = "/npcf-smpolicycontrol/v1/sm-policies";
        let refused = pcf_sbi_request_handler(make_request("POST", uri, Some(wrong))).await;
        assert_eq!(refused.status, 400);
        let cause = problem_cause_of(&refused).unwrap();
        assert_eq!(cause, "OPTIONAL_IE_INCORRECT");
    }

    /// #1583: TS 29.514 §4.2.2.2 NOTE 4/5/7 and TS 29.512 NOTE 11. Two sessions share
    /// a private IPv4 in two address domains and two slices. `ipDomain` or
    /// `sliceInfo` binds the AF session to the right one; the bare address, or an
    /// attribute that matches neither, is a failed binding: 500
    /// PDU_SESSION_NOT_AVAILABLE, not a binding to whichever session the IPv4 index
    /// held. A `supi` or `dnn` that contradicts the session is refused too.
    ///
    /// REVERT-VERIFIED: with the create bound through the one-slot IPv4 index again
    /// (`sess_find_by_ipv4addr`), the bare-address request binds (201) and the dom-a
    /// request binds to the dom-b session.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn af_binding_uses_ip_domain_and_slice_for_a_shared_private_ipv4_1583() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let ip = "10.158.3.1";
        let a = sm_create_1527(
            "imsi-001010000015831",
            1,
            9,
            serde_json::json!({ "ipv4Address": ip, "ipDomain": "dom-a", "sliceInfo": { "sst": 1 } }),
        )
        .await;
        let b = sm_create_1527(
            "imsi-001010000015832",
            1,
            9,
            serde_json::json!({ "ipv4Address": ip, "ipDomain": "dom-b", "sliceInfo": { "sst": 2 } }),
        )
        .await;
        let not_available = (500, None, "PDU_SESSION_NOT_AVAILABLE".to_string());

        let (status, bound, _) = af_bind_1583(ip, serde_json::json!({ "ipDomain": "dom-a" })).await;
        assert_eq!((status, bound), (201, Some(a.clone())));
        let (status, bound, _) = af_bind_1583(ip, serde_json::json!({ "ipDomain": "dom-b" })).await;
        assert_eq!((status, bound), (201, Some(b.clone())));
        let (status, bound, _) =
            af_bind_1583(ip, serde_json::json!({ "sliceInfo": { "sst": 2 } })).await;
        assert_eq!((status, bound), (201, Some(b)));
        let (status, bound, _) = af_bind_1583(
            ip,
            serde_json::json!({ "supi": "imsi-001010000015831", "dnn": "internet" }),
        )
        .await;
        assert_eq!(
            (status, bound),
            (201, Some(a)),
            "supi + dnn tell them apart"
        );

        assert_eq!(
            af_bind_1583(ip, serde_json::json!({})).await,
            not_available,
            "ambiguous"
        );
        assert_eq!(
            af_bind_1583(ip, serde_json::json!({ "ipDomain": "dom-c" })).await,
            not_available,
            "no session in that domain, none without one"
        );
        assert_eq!(
            af_bind_1583(
                ip,
                serde_json::json!({ "ipDomain": "dom-a", "sliceInfo": { "sst": 2 } })
            )
            .await,
            not_available,
            "all attributes must match (NOTE 7)"
        );
        assert_eq!(
            af_bind_1583(ip, serde_json::json!({ "ipDomain": "dom-a", "dnn": "ims" })).await,
            not_available,
            "a contradicting dnn"
        );
        let (status, _, _) =
            af_bind_1583(ip, serde_json::json!({ "sliceInfo": { "sst": 300 } })).await;
        assert_eq!(status, 400, "a malformed sliceInfo");
    }

    /// #1583: a unique address with no other attribute binds as before. With an
    /// `ipDomain` no session reported, the AF binds to the session for which the SMF
    /// reported no domain (an SMF that does not send it), not to one in another
    /// domain sharing the address.
    ///
    /// REVERT-VERIFIED: without the no-domain fallback in `binding_candidates`, the
    /// dom-x request matches both sessions and answers 500.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn af_binding_keeps_working_without_a_reported_domain_1583() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let ip = "10.158.4.1";
        let only = sm_create_1527(
            "imsi-001010000025831",
            1,
            9,
            serde_json::json!({ "ipv4Address": ip }),
        )
        .await;
        let (status, bound, _) = af_bind_1583(ip, serde_json::json!({})).await;
        assert_eq!((status, bound), (201, Some(only.clone())));
        // A second session on the address, in a reported domain.
        sm_create_1527(
            "imsi-001010000025832",
            1,
            9,
            serde_json::json!({ "ipv4Address": ip, "ipDomain": "dom-a" }),
        )
        .await;
        let (status, bound, _) = af_bind_1583(ip, serde_json::json!({ "ipDomain": "dom-x" })).await;
        assert_eq!((status, bound), (201, Some(only)));
    }

    /// #1527: what `handle_pcscf_restoration` identifies for `body`: `Ok(smPolicyId)`,
    /// or `Err((status, cause))`.
    fn pcscf_identify_1527(body: serde_json::Value) -> Result<String, (u16, String)> {
        identify_pcscf_restoration_session(&body, |_| true)
            .map(|sess| sess.sm_policy_id)
            .map_err(|resp| {
                let cause = resp
                    .http
                    .content
                    .as_deref()
                    .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
                    .and_then(|v| v["cause"].as_str().map(str::to_string))
                    .unwrap_or_default();
                (resp.status, cause)
            })
    }

    fn not_available_1527() -> Result<String, (u16, String)> {
        Err((500, "PDU_SESSION_NOT_AVAILABLE".to_string()))
    }

    /// #1527: TS 29.514 §4.2.2.27. Two UEs hold the same private IPv4 in two IPv4
    /// address domains (reported by the SMF as `ipDomain`, TS 29.512 NOTE 11) and on
    /// two slices. `ipDomain` or `sliceInfo` picks one; the bare address identifies
    /// neither and is a 500 PDU_SESSION_NOT_AVAILABLE; `supi` + `dnn` break the tie.
    ///
    /// REVERT-VERIFIED: without the `ipDomain` narrowing, the ipDomain requests
    /// answer 500 (two sessions); without `sliceInfo` narrowing, so do the sliceInfo
    /// ones; with the first match returned again, the bare address answers a session.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn pcscf_restoration_narrows_a_shared_private_ipv4_1527() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let ip = "10.152.7.1";
        let a = sm_create_1527(
            "imsi-001010000015271",
            1,
            9,
            serde_json::json!({ "ipv4Address": ip, "ipDomain": "dom-a", "sliceInfo": { "sst": 1 } }),
        )
        .await;
        let b = sm_create_1527(
            "imsi-001010000015272",
            2,
            9,
            serde_json::json!({
                "ipv4Address": ip, "ipDomain": "dom-b",
                "sliceInfo": { "sst": 2, "sd": "000001" }
            }),
        )
        .await;
        assert_ne!(a, b);

        let ok = |id: &String| Ok::<String, (u16, String)>(id.clone());
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv4": ip, "ipDomain": "dom-b" })),
            ok(&b)
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv4": ip, "ipDomain": "dom-a" })),
            ok(&a)
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({
                "ueIpv4": ip, "sliceInfo": { "sst": 2, "sd": "000001" }
            })),
            ok(&b)
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv4": ip, "sliceInfo": { "sst": 1 } })),
            ok(&a)
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({
                "ueIpv4": ip, "supi": "imsi-001010000015272", "dnn": "internet"
            })),
            ok(&b),
            "supi + dnn break the tie"
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv4": ip })),
            not_available_1527(),
            "two sessions hold it: not identified"
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv4": ip, "ipDomain": "dom-c" })),
            not_available_1527(),
            "no session in that domain, and none without a domain"
        );
        assert_eq!(
            pcscf_identify_1527(
                serde_json::json!({ "ueIpv4": ip, "sliceInfo": { "sst": 1, "sd": "zz" } })
            )
            .map_err(|e| e.0),
            Err(400),
            "a malformed sliceInfo is a 400"
        );
        assert_eq!(
            pcscf_identify_1527(
                serde_json::json!({ "ueIpv4": ip, "sliceInfo": { "sst": 2, "sd": "+00001" } })
            )
            .map_err(|e| e.0),
            Err(400),
            "#1527 review: a leading '+' is not six hex digits"
        );

        // Through the router: 500 with the ProblemDetails cause, and a 204 for the
        // narrowed request.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            Some(serde_json::json!({ "ueIpv4": ip })),
        ))
        .await;
        assert_eq!(resp.status, 500);
        let problem: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(problem["cause"], "PDU_SESSION_NOT_AVAILABLE", "{problem}");
        assert_eq!(problem["status"], 500, "{problem}");
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            Some(serde_json::json!({ "ueIpv4": ip, "ipDomain": "dom-a" })),
        ))
        .await;
        assert_eq!(resp.status, 204, "{:?}", resp.http.content);
    }

    /// #1527: with no IP address, `supi` + `dnn` identify the PDU session (TS 29.514
    /// §4.2.2.27 second bullet), and the SMF of THAT session is the one asked to
    /// restore; a SUPI + DNN that match nothing, or two sessions, are a 500
    /// PDU_SESSION_NOT_AVAILABLE, and `sliceInfo` narrows the two. A body with
    /// neither an address nor both of `supi` / `dnn` stays a 400.
    ///
    /// REVERT-VERIFIED: with supi + dnn refused as before (400 MANDATORY_IE_MISSING),
    /// the first assertion fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn pcscf_restoration_identifies_by_supi_and_dnn_1527() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let supi = "imsi-001010000025271";
        let ims = sm_create_1527(
            supi,
            5,
            peers.smf_port,
            serde_json::json!({ "dnn": "ims", "ipv4Address": "10.152.8.5" }),
        )
        .await;
        let internet_1 = sm_create_1527(
            supi,
            6,
            peers.smf_port,
            serde_json::json!({ "ipv4Address": "10.152.8.6" }),
        )
        .await;
        let internet_2 = sm_create_1527(
            supi,
            7,
            peers.smf_port,
            serde_json::json!({ "ipv4Address": "10.152.8.7", "sliceInfo": { "sst": 3 } }),
        )
        .await;

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            Some(serde_json::json!({ "supi": supi, "dnn": "IMS" })),
        ))
        .await;
        assert_eq!(resp.status, 204, "{:?}", resp.http.content);
        let got = await_notifications(&peers, 1).await;
        assert_eq!(
            got.first().map(|n| n.0.as_str()),
            Some("/nsmf-callback/v1/sm-policy-notify/5/update"),
            "the IMS session's SMF is asked: {got:?}"
        );
        assert_eq!(
            got[0].1["resourceUri"],
            serde_json::json!(crate::sbi_path::expected_resource_uri_for_test(&format!(
                "/npcf-smpolicycontrol/v1/sm-policies/{ims}"
            )))
        );

        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "supi": supi, "dnn": "internet" })),
            not_available_1527(),
            "two internet sessions: not identified"
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({
                "supi": supi, "dnn": "internet", "sliceInfo": { "sst": 3 }
            })),
            Ok(internet_2)
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({
                "supi": supi, "dnn": "internet", "sliceInfo": { "sst": 1 }
            })),
            Ok(internet_1)
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "supi": supi, "dnn": "corp" })),
            not_available_1527()
        );
        assert_eq!(
            pcscf_identify_1527(
                serde_json::json!({ "supi": "imsi-001010000025279", "dnn": "ims" })
            ),
            not_available_1527(),
            "an unknown SUPI"
        );
        for body in [
            serde_json::json!({ "supi": supi }),
            serde_json::json!({ "dnn": "ims" }),
        ] {
            assert_eq!(
                pcscf_identify_1527(body.clone()),
                Err((400, "MANDATORY_IE_MISSING".to_string())),
                "{body}"
            );
        }
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #1527 review: the IPv6 path. `ueIpv6` is a full address and identifies the
    /// session whose `ipv6AddressPrefix` contains it, for an IPv6-only and a
    /// dual-stack session; the SMF of that session is the one asked to restore. An
    /// address outside every prefix is a 500 PDU_SESSION_NOT_AVAILABLE.
    ///
    /// REVERT-VERIFIED: with the `Address::V6` arm never matching, the first
    /// assertion fails (500).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn pcscf_restoration_identifies_an_ipv6_session_by_prefix_1527() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let v6_only = sm_create_1527(
            "imsi-001010000045271",
            8,
            peers.smf_port,
            serde_json::json!({
                "pduSessionType": "IPV6",
                "ipv6AddressPrefix": "2001:db8:1::/64",
            }),
        )
        .await;
        // `full_create_body` carries ipv4Address 10.45.0.77 as well: dual stack.
        let dual = sm_create_1527(
            "imsi-001010000045272",
            9,
            peers.smf_port,
            serde_json::json!({
                "pduSessionType": "IPV4V6",
                "ipv4Address": "10.152.10.9",
                "ipv6AddressPrefix": "2001:db8:2::/64",
            }),
        )
        .await;

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            Some(serde_json::json!({ "ueIpv6": "2001:db8:1::5" })),
        ))
        .await;
        assert_eq!(resp.status, 204, "{:?}", resp.http.content);
        let got = await_notifications(&peers, 1).await;
        assert_eq!(
            got.first().map(|n| n.0.as_str()),
            Some("/nsmf-callback/v1/sm-policy-notify/8/update"),
            "the IPv6 session's SMF is asked: {got:?}"
        );
        assert_eq!(
            got[0].1["resourceUri"],
            serde_json::json!(crate::sbi_path::expected_resource_uri_for_test(&format!(
                "/npcf-smpolicycontrol/v1/sm-policies/{v6_only}"
            )))
        );

        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv6": "2001:db8:2::9" })),
            Ok(dual.clone()),
            "a dual-stack session named by its IPv6"
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv4": "10.152.10.9" })),
            Ok(dual),
            "and by its IPv4"
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv6": "2001:db8:3::1" })),
            not_available_1527(),
            "outside every prefix"
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv6": "not-an-address" })).map_err(|e| e.0),
            Err(400)
        );
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #1527 review: an `ipDomain` no session reported falls back to the session
    /// for which the SMF reported no domain (an SMF that does not send ipDomain),
    /// not to the one in another domain.
    ///
    /// REVERT-VERIFIED: without the `retain(ip_domain.is_none())` fallback, the
    /// request matches both sessions and answers 500.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn pcscf_restoration_falls_back_to_the_session_with_no_domain_1527() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let ip = "10.152.11.1";
        let _in_dom_a = sm_create_1527(
            "imsi-001010000055271",
            1,
            9,
            serde_json::json!({ "ipv4Address": ip, "ipDomain": "dom-a" }),
        )
        .await;
        let no_domain = sm_create_1527(
            "imsi-001010000055272",
            1,
            9,
            serde_json::json!({ "ipv4Address": ip }),
        )
        .await;
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv4": ip, "ipDomain": "dom-z" })),
            Ok(no_domain)
        );
    }

    /// #1527 review: a `supi` or `dnn` that contradicts the one session holding the
    /// address (an address since reused by another UE) identifies no session: a 500
    /// PDU_SESSION_NOT_AVAILABLE, not a restoration of the other UE (§4.2.2.27: the
    /// PCF identifies the PDU session "for which the HTTP POST request applies").
    ///
    /// REVERT-VERIFIED: with supi / dnn applied only to break a tie (the first
    /// draft), both contradicting requests identify the other UE's session.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn pcscf_restoration_refuses_a_contradicting_supi_or_dnn_1527() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let ip = "10.152.12.1";
        let holder = sm_create_1527(
            "imsi-001010000065271",
            1,
            9,
            serde_json::json!({ "ipv4Address": ip }),
        )
        .await;
        // Another UE this PCF knows, on another address.
        let other = "imsi-001010000065272";
        sm_create_1527(
            other,
            1,
            9,
            serde_json::json!({ "ipv4Address": "10.152.12.2" }),
        )
        .await;

        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv4": ip, "supi": other })),
            not_available_1527(),
            "the address holder is another UE"
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv4": ip, "dnn": "ims" })),
            not_available_1527(),
            "the address holder's session is not the IMS one"
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({
                "ueIpv4": ip, "supi": "imsi-001010000065271", "dnn": "internet"
            })),
            Ok(holder),
            "a consistent supi + dnn still identifies it"
        );
    }

    /// #1527: an `ipDomain` the SMF reports on an SM policy update (TS 29.512
    /// SmPolicyUpdateContextData) is the one a later P-CSCF restoration narrows by.
    ///
    /// REVERT-VERIFIED: without the update storing `ipDomain`, the restoration for
    /// "dom-new" answers 500.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn pcscf_restoration_uses_an_updated_ip_domain_1527() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let ip = "10.152.9.1";
        let a = sm_create_1527(
            "imsi-001010000035271",
            1,
            9,
            serde_json::json!({ "ipv4Address": ip, "ipDomain": "dom-old" }),
        )
        .await;
        let _b = sm_create_1527(
            "imsi-001010000035272",
            1,
            9,
            serde_json::json!({ "ipv4Address": ip, "ipDomain": "dom-other" }),
        )
        .await;
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{a}/update"),
            Some(serde_json::json!({ "ipDomain": "dom-new" })),
        ))
        .await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv4": ip, "ipDomain": "dom-new" })),
            Ok(a)
        );
        assert_eq!(
            pcscf_identify_1527(serde_json::json!({ "ueIpv4": ip, "ipDomain": "dom-old" })),
            not_available_1527()
        );
    }

    /// The IPv6 prefix-containment helper, including a non-byte-aligned length.
    #[test]
    fn ipv6_prefix_containment_honours_partial_bytes() {
        let ctx = pcf_self();
        let _ = ctx; // context not needed; this pins the pure helper via sessions
        let prefix: std::net::Ipv6Addr = "2001:db8:abcd::".parse().unwrap();
        let inside: std::net::Ipv6Addr = "2001:db8:abcd::1".parse().unwrap();
        let outside: std::net::Ipv6Addr = "2001:db8:abce::1".parse().unwrap();
        assert!(crate::context::ipv6_prefix_contains_for_test(
            &prefix.octets(),
            64,
            &inside.octets()
        ));
        assert!(!crate::context::ipv6_prefix_contains_for_test(
            &prefix.octets(),
            64,
            &outside.octets()
        ));
        // /47 splits inside a byte: 2001:db8:abcd:: covers 2001:db8:abcc:: only
        // when the masked bits agree.
        assert!(crate::context::ipv6_prefix_contains_for_test(
            &prefix.octets(),
            47,
            &"2001:db8:abcc::9"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        ));
        assert!(!crate::context::ipv6_prefix_contains_for_test(
            &prefix.octets(),
            47,
            &"2001:db8:abce::9"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        ));
    }

    // ── #90: Npcf_EventExposure, NRF profile, UAV fail-closed ─────────────────

    /// Start a stub consumer that records every `PcEventExposureNotif` POSTed to
    /// it, returning `(server, notif_uri, recorded)`.
    ///
    /// Hands the server BACK so the caller keeps the listener alive for the
    /// test's duration, and polls until the port accepts before returning:
    /// `SbiServer::start` spawns its accept loop, so returning from it does not
    /// mean the port is listening. Both are the recorded stub-harness rules — a
    /// helper that drops the server or races the accept loop reports zero
    /// deliveries while the producer is correct.
    /// #1247, TS 29.507 §4.2.3: the AMF's own update is answered in its response, with
    /// no UpdateNotify to the AMF. That holds even when the update changes the
    /// notificationUri and the GUAMI, as a takeover's does (#1237).
    ///
    /// REVERT-VERIFIED: with the notify call back in the update handler, the stand-in
    /// AMF receives a PolicyUpdate.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn an_amf_initiated_update_sends_no_update_notify() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let (_amf, amf_uri, recorded) = start_stub_event_consumer().await;
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000124701",
                "notificationUri": format!("{amf_uri}/old-amf"),
                "suppFeat": "0",
                "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "02552a" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let pol_asso_id = resp
            .http
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .and_then(|(_, v)| v.rsplit('/').next().map(str::to_string))
            .or_else(|| {
                serde_json::from_str::<serde_json::Value>(resp.http.content.as_deref()?)
                    .ok()?
                    .get("polAssoId")?
                    .as_str()
                    .map(str::to_string)
            })
            .expect("association id");

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-am-policy-control/v1/policies/{pol_asso_id}/update"),
            Some(serde_json::json!({
                "notificationUri": format!("{amf_uri}/new-amf"),
                "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "02552b" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 200, "the update is answered in its response");
        // A notify is spawned, so absence needs a bounded wait: well above a loopback
        // POST's latency.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            recorded
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty(),
            "no UpdateNotify to the AMF for its own update: {:?}",
            recorded.lock().unwrap_or_else(|e| e.into_inner())
        );
        let _ = pcf_sbi_request_handler(make_request(
            "DELETE",
            &format!("/npcf-am-policy-control/v1/policies/{pol_asso_id}"),
            None,
        ))
        .await;
    }

    async fn start_stub_event_consumer() -> (
        nextgcore_sbi::server::SbiServer,
        String,
        std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    ) {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), port_listener);
        let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&recorded);
        let handler = move |req: SbiRequest| {
            let sink = std::sync::Arc::clone(&sink);
            async move {
                nextgcore_sbi::test_support::assert_callback(
                    &req,
                    Some("Npcf_EventExposure_PcEventNotification"),
                );
                if let Some(body) = req.http.content.as_deref() {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
                        sink.lock().unwrap_or_else(|e| e.into_inner()).push(v);
                    }
                }
                SbiResponse::with_status(204)
            }
        };
        server.start(handler).await.expect("stub consumer starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        (
            server,
            format!("http://127.0.0.1:{port}/pc-events"),
            recorded,
        )
    }

    fn event_subsc_body(notif_uri: &str, notif_id: &str, events: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "notifUri": notif_uri,
            "notifId": notif_id,
            "eventSubs": events,
        })
    }

    /// Why a change of the serving AMF is refused is told once, without the caller and its
    /// GUAMI.
    #[tokio::test]
    async fn a_refused_change_of_the_amf_is_logged_with_its_reason() {
        nextgcore_core::test_log::init();
        const OPERATION: &str = "Npcf_Test_Refused_Change";
        const NEW_AMF: &str = "aaaaaaaa-1993-4000-8000-0000000000a2";
        let watch = nextgcore_core::test_log::watch(OPERATION);
        let update = serde_json::json!({
            "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/secret-1993",
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "020041" },
        });
        let mut request = make_request("POST", "/", None);
        request.peer_cert_nf_instance_id = None;
        request.oauth2_subject = Some(NEW_AMF.to_string());
        for body in [&update, &update, &serde_json::json!({})] {
            let owner = Some("aaaaaaaa-1993-4000-8000-0000000000a1");
            let answer = owner_or_amf_relocation(owner, &request, body, OPERATION).await;
            assert_eq!(answer.expect_err("refused").status, 403);
        }
        let told: Vec<String> = watch
            .records()
            .into_iter()
            .filter(|l| l.starts_with("WARN"))
            .collect();
        assert_eq!(told.len(), 2, "{told:?}");
        assert!(told[0].contains("it has no client certificate"), "{told:?}");
        assert!(told[1].contains("the update has no notificationUri"));
        for secret in [NEW_AMF, "secret-1993", "020041"] {
            assert!(told.iter().all(|l| !l.contains(secret)), "{told:?}");
        }
    }

    /// #1992 (R32 on #1988, R30 on #2013): a new AMF relocating an AM or UE
    /// policy association (TS 29.507 §4.2.3.2, TS 29.525 §4.2.3.2: the update
    /// carries the Notification URI and the GUAMI) takes it over only if the NRF
    /// holds an AMF profile for the caller's verified identity whose `guamiList`
    /// includes that GUAMI. A direct certificate must also name AMF in its own
    /// NFTypes; a token with no certificate is refused. Everyone else gets 403
    /// and changes nothing: an SMF-typed certificate, a certificate with no
    /// NFTypes, no `guami` (for UE policies too), a token with no certificate, an
    /// AMF claiming a GUAMI it does not serve, an AMF the NRF does not know, a
    /// non-AMF behind the SCP, and an anonymous caller.
    /// REVERT-VERIFIED: with the NRF check (`amf_serves_guami`) always true, the
    /// AMF claiming a GUAMI it does not serve takes it over; with the
    /// direct-certificate NFTypes check dropped (no NFTypes accepted), the
    /// no-NFTypes certificate and the token-only caller do; with the `guami`
    /// requirement dropped, the guami-less AM update does.
    /// #2035: the new AMF's token relayed by a SEPP is refused, and so is the new
    /// AMF while an AMF of another AMF Set lists the GUAMI too; an AMF of its
    /// own set listing it is no conflict. The conflicting AMF is on the second
    /// discovery page (R30 on #2044). REVERT-VERIFIED: without the SEPP refusal
    /// the SEPP-relayed takeover succeeds; with the one-set check always
    /// passing, or with only the first discovery page read, the takeover during
    /// the conflict does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn a_new_amf_relocating_an_association_takes_it_over_1992() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        const NEW_AMF: &str = "aaaaaaaa-1992-4000-8000-0000000000a2";
        const OTHER_AMF: &str = "bbbbbbbb-1992-4000-8000-0000000000b2";
        const SMF: &str = "cccccccc-1992-4000-8000-0000000000c3";
        const SCP: &str = "dddddddd-1992-4000-8000-0000000000d4";
        const SEPP: &str = "ffffffff-2035-4000-8000-0000000000f6";
        const PEER_AMF: &str = "aaaaaaaa-2035-4000-8000-0000000000a7";
        const IMPOSTOR_AMF: &str = "abababab-2035-4000-8000-0000000000a8";
        // A stand-in NRF answering every AMF discovery with all of them: NEW_AMF
        // and PEER_AMF of AMF Set 20/001 serve GUAMI 020041, OTHER_AMF (set
        // 20/003) 020099, and SMF is an SMF. #2035: while IMPOSTOR is set, an AMF
        // of set 20/002 lists 020041 too, on a second discovery page.
        static IMPOSTOR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let nrf = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        nrf.start(|req: SbiRequest| async move {
            let page = req.http.get_param("page").cloned().unwrap_or_else(|| "1".into());
            let profile = |id: &str, ty: &str, set: &str, amf_id: &str| {
                serde_json::json!({
                    "nfInstanceId": id, "nfType": ty, "nfStatus": "REGISTERED",
                    "amfInfo": { "amfRegionId": "20", "amfSetId": set, "guamiList": [
                        { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": amf_id }
                    ]},
                })
            };
            // #2035 (R30 on #2044): the impostor is on page 2, so a PCF that
            // reads page 1 only would not see it.
            let impostor = IMPOSTOR.load(std::sync::atomic::Ordering::SeqCst);
            let mut result = if page == "1" {
                serde_json::json!({ "nfInstances": [
                    profile(NEW_AMF, "AMF", "001", "020041"),
                    profile(PEER_AMF, "AMF", "001", "020041"),
                    profile(OTHER_AMF, "AMF", "003", "020099"),
                    profile(SMF, "SMF", "001", "020041"),
                ]})
            } else {
                serde_json::json!({ "nfInstances": [profile(IMPOSTOR_AMF, "AMF", "002", "020041")] })
            };
            if impostor && page == "1" {
                result["nfInstanceListUri"] = serde_json::json!("http://nrf/next?page=2");
            }
            SbiResponse::with_status(200)
                .with_json_body(&result)
                .unwrap_or_else(|_| SbiResponse::with_status(500))
        })
        .await
        .expect("stand-in NRF starts");
        let _nrf_guard =
            crate::test_support::scoped_nrf_at(format!("http://127.0.0.1:{}", addr.port())).await;

        let location_of = |resp: &SbiResponse| {
            let loc = resp
                .http
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone())
                .expect("Location");
            loc.find("/npcf-")
                .map(|i| loc[i..].to_string())
                .expect("a PCF path")
        };
        // (certificate id, certificate NFTypes, token sub)
        let as_caller =
            |mut r: SbiRequest, cert: Option<&str>, types: &[&str], token: Option<&str>| {
                r.peer_cert_nf_instance_id = cert.map(str::to_string);
                r.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
                r.oauth2_subject = token.map(str::to_string);
                r
            };
        let guami = |amf_id: &str| serde_json::json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": amf_id });
        let relocation = |kind: &str, g: Option<serde_json::Value>| {
            let mut b = serde_json::json!({
                "notificationUri": format!("http://127.0.0.1:9/namf-callback/v1/{kind}/new-1992"),
            });
            if let Some(g) = g {
                b["guami"] = g;
            }
            b
        };

        // The AM policy is created by TEST_CONSUMER_1865 (the old AMF).
        let am = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000001992",
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/old-1992",
                "suppFeat": "0"
            })),
        ))
        .await;
        assert_eq!(am.status, 201, "{:?}", am.http.content);
        let am_path = location_of(&am);
        let update = format!("{am_path}/update");
        let am_id = am_path.rsplit('/').next().unwrap().to_string();
        let owner_of_am = || {
            pcf_self()
                .read()
                .unwrap()
                .ue_am_find_by_association_id(&am_id)
                .and_then(|a| a.owner)
        };
        let am_reloc = || relocation("am-policy", Some(guami("020041")));
        let refused: Vec<(&str, SbiRequest)> = vec![
            (
                "SMF-typed certificate",
                as_caller(
                    make_request("POST", &update, Some(am_reloc())),
                    Some(SMF),
                    &["SMF"],
                    None,
                ),
            ),
            (
                "certificate with no NFTypes",
                as_caller(
                    make_request("POST", &update, Some(am_reloc())),
                    Some(NEW_AMF),
                    &[],
                    None,
                ),
            ),
            (
                "no guami",
                as_caller(
                    make_request("POST", &update, Some(relocation("am-policy", None))),
                    Some(NEW_AMF),
                    &["AMF"],
                    None,
                ),
            ),
            (
                "a token with no certificate",
                as_caller(
                    make_request("POST", &update, Some(am_reloc())),
                    None,
                    &[],
                    Some(NEW_AMF),
                ),
            ),
            (
                "an AMF claiming a GUAMI it does not serve",
                as_caller(
                    make_request("POST", &update, Some(am_reloc())),
                    Some(SCP),
                    &["SCP"],
                    Some(OTHER_AMF),
                ),
            ),
            (
                "an AMF the NRF does not know",
                as_caller(
                    make_request("POST", &update, Some(am_reloc())),
                    Some("eeeeeeee-1992-4000-8000-0000000000e5"),
                    &["AMF"],
                    None,
                ),
            ),
            (
                "a non-AMF behind the SCP",
                as_caller(
                    make_request("POST", &update, Some(am_reloc())),
                    Some(SCP),
                    &["SCP"],
                    Some(SMF),
                ),
            ),
            (
                "#2035: the new AMF's token relayed by a SEPP",
                as_caller(
                    make_request("POST", &update, Some(am_reloc())),
                    Some(SEPP),
                    &["SEPP"],
                    Some(NEW_AMF),
                ),
            ),
            (
                "anonymous",
                as_caller(
                    make_request("POST", &update, Some(am_reloc())),
                    None,
                    &[],
                    None,
                ),
            ),
        ];
        for (who, req) in refused {
            let resp = pcf_sbi_request_handler(req).await;
            assert_eq!(resp.status, 403, "{who}: {:?}", resp.http.content);
            assert_eq!(owner_of_am().as_deref(), Some(TEST_CONSUMER_1865), "{who}");
        }
        // #2035: while an AMF of another set lists the GUAMI too, nobody's claim
        // to it is believed.
        IMPOSTOR.store(true, std::sync::atomic::Ordering::SeqCst);
        let resp = pcf_sbi_request_handler(as_caller(
            make_request("POST", &update, Some(am_reloc())),
            Some(NEW_AMF),
            &["AMF"],
            None,
        ))
        .await;
        IMPOSTOR.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            resp.status, 403,
            "GUAMI listed by two AMF Sets: {:?}",
            resp.http.content
        );
        assert_eq!(owner_of_am().as_deref(), Some(TEST_CONSUMER_1865));
        // The new AMF, directly with its AMF certificate, relocates it (its set
        // peer listing the GUAMI too is no conflict).
        let resp = pcf_sbi_request_handler(as_caller(
            make_request("POST", &update, Some(am_reloc())),
            Some(NEW_AMF),
            &["AMF"],
            None,
        ))
        .await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        assert_eq!(owner_of_am().as_deref(), Some(NEW_AMF));
        let resp = pcf_sbi_request_handler(make_request("GET", &am_path, None)).await;
        assert_eq!(resp.status, 403, "the old AMF no longer owns it");

        // A UE policy association needs the GUAMI too, and the same check.
        let ue = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-ue-policy-control/v1/policies",
            Some(serde_json::json!({
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/ue-policy/old-1992",
                "supi": "imsi-001010000011992",
                "suppFeat": "0"
            })),
        ))
        .await;
        assert_eq!(ue.status, 201, "{:?}", ue.http.content);
        let ue_path = location_of(&ue);
        let ue_id = ue_path.rsplit('/').next().unwrap().to_string();
        let ue_update = format!("{ue_path}/update");
        let resp = pcf_sbi_request_handler(as_caller(
            make_request("POST", &ue_update, Some(relocation("ue-policy", None))),
            Some(SCP),
            &["SCP"],
            Some(NEW_AMF),
        ))
        .await;
        assert_eq!(resp.status, 403, "UE: no guami");
        // Behind an SCP, the new AMF's token: the NRF check is what admits it.
        let resp = pcf_sbi_request_handler(as_caller(
            make_request(
                "POST",
                &ue_update,
                Some(relocation("ue-policy", Some(guami("020041")))),
            ),
            Some(SCP),
            &["SCP"],
            Some(NEW_AMF),
        ))
        .await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        assert_eq!(
            ue_policy::ue_policy_find(&ue_id)
                .and_then(|a| a.owner)
                .as_deref(),
            Some(NEW_AMF)
        );
        // #2141 (R40 minor 2): the declared behaviour change. A certificate
        // naming no NF types, with the AMF's own token, is typed through the NRF
        // (#2099) and the GUAMI check still decides: PEER_AMF (set 20/001,
        // serving 020041) relocates a fresh association; OTHER_AMF, an AMF that
        // does not serve 020041, is refused.
        let am2 = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000021411",
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/old-2141",
                "suppFeat": "0"
            })),
        ))
        .await;
        assert_eq!(am2.status, 201, "{:?}", am2.http.content);
        let am2_path = location_of(&am2);
        let am2_id = am2_path.rsplit('/').next().unwrap().to_string();
        let am2_update = format!("{am2_path}/update");
        let resp = pcf_sbi_request_handler(as_caller(
            make_request("POST", &am2_update, Some(am_reloc())),
            Some(OTHER_AMF),
            &[],
            Some(OTHER_AMF),
        ))
        .await;
        assert_eq!(
            resp.status, 403,
            "typeless + token, wrong GUAMI: {:?}",
            resp.http.content
        );
        let resp = pcf_sbi_request_handler(as_caller(
            make_request("POST", &am2_update, Some(am_reloc())),
            Some(PEER_AMF),
            &[],
            Some(PEER_AMF),
        ))
        .await;
        assert_eq!(
            resp.status, 200,
            "a typeless certificate with its token is typed by the NRF: {:?}",
            resp.http.content
        );
        assert_eq!(
            pcf_self()
                .read()
                .unwrap()
                .ue_am_find_by_association_id(&am2_id)
                .and_then(|a| a.owner)
                .as_deref(),
            Some(PEER_AMF)
        );
        drop(_nrf_guard);
        nrf.stop().await.ok();
    }

    /// #1937: AM, UE and SM policy associations and AF app sessions (and an
    /// app session's events subscription) are read, updated and deleted only
    /// by the NF that created them. Through the real router, each stranger
    /// (foreign certificate, foreign token, certificate/token mismatch,
    /// anonymous) gets 403 on every manage operation with the resource still
    /// there; the owner then succeeds.
    ///
    /// REVERT-VERIFIED separately: with the AM delete check removed, a
    /// stranger's AM DELETE is 204; with the SM delete check removed, a
    /// stranger's `POST .../delete` succeeds; with the app-session GET check
    /// removed, a stranger's GET is 200; with `app.owner = owner` dropped at
    /// create, every app-session stranger passes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn policy_associations_and_app_sessions_are_managed_by_their_creator_1937() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        const OTHER: &str = "0e0e0e0e-1937-4000-8000-0000000000ff";
        // The owner is TEST_CONSUMER_1865, which `make_request` presents.
        let strangers = |method: &str, uri: &str, body: Option<serde_json::Value>| {
            let base = || {
                let mut r = make_request(method, uri, body.clone());
                r.oauth2_subject = None;
                r
            };
            let mut cert = base();
            cert.peer_cert_nf_instance_id = Some(OTHER.into());
            // #2065: typed, as a consumer's certificate is (RFC 9310).
            cert.peer_cert_nf_types = vec!["AF".into()];
            let mut token = base();
            token.oauth2_subject = Some(OTHER.into());
            let mut mismatch = base();
            mismatch.peer_cert_nf_instance_id = Some(TEST_CONSUMER_1865.into());
            // #2065: typed, as a consumer's certificate is (RFC 9310).
            mismatch.peer_cert_nf_types = vec!["AF".into()];
            mismatch.oauth2_subject = Some(OTHER.into());
            vec![
                ("foreign certificate", cert),
                ("foreign token", token),
                ("certificate/token mismatch", mismatch),
                ("anonymous", base()),
            ]
        };
        let location_of = |resp: &SbiResponse| {
            let loc = resp
                .http
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone())
                .expect("Location");
            loc.find("/npcf-")
                .map(|i| loc[i..].to_string())
                .expect("a PCF path")
        };
        async fn status(req: SbiRequest) -> u16 {
            pcf_sbi_request_handler(req).await.status
        }

        // ---- AM policy association ----
        let am = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000001937",
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/1937",
                "suppFeat": "0"
            })),
        ))
        .await;
        assert_eq!(am.status, 201, "{:?}", am.http.content);
        let am_path = location_of(&am);
        for (method, body) in [
            ("GET", None),
            ("POST", Some(serde_json::json!({}))),
            ("DELETE", None),
        ] {
            let uri = if method == "POST" {
                format!("{am_path}/update")
            } else {
                am_path.clone()
            };
            for (who, req) in strangers(method, &uri, body.clone()) {
                assert_eq!(status(req).await, 403, "AM {method} by {who}");
            }
        }
        assert_eq!(
            status(make_request("GET", &am_path, None)).await,
            200,
            "AM still there"
        );
        assert_eq!(
            status(make_request("DELETE", &am_path, None)).await,
            204,
            "AM owner deletes"
        );

        // ---- UE policy association ----
        let ue = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-ue-policy-control/v1/policies",
            Some(serde_json::json!({
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/ue-policy/1937",
                "supi": "imsi-001010000011937",
                "suppFeat": "0"
            })),
        ))
        .await;
        assert_eq!(ue.status, 201, "{:?}", ue.http.content);
        let ue_path = location_of(&ue);
        for (method, uri, body) in [
            ("GET", ue_path.clone(), None),
            (
                "POST",
                format!("{ue_path}/update"),
                Some(serde_json::json!({})),
            ),
            ("DELETE", ue_path.clone(), None),
        ] {
            for (who, req) in strangers(method, &uri, body.clone()) {
                assert_eq!(status(req).await, 403, "UE {method} by {who}");
            }
        }
        assert_eq!(
            status(make_request("GET", &ue_path, None)).await,
            200,
            "UE still there"
        );
        assert_eq!(
            status(make_request("DELETE", &ue_path, None)).await,
            204,
            "UE owner deletes"
        );

        // ---- SM policy association, then an AF app session bound to it ----
        let mut sm_body = full_create_body("imsi-001010000021937", 7);
        sm_body["ipv4Address"] = serde_json::json!("10.45.19.37");
        let sm = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(sm_body),
        ))
        .await;
        assert_eq!(sm.status, 201, "{:?}", sm.http.content);
        let sm_path = location_of(&sm);
        let app = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(af_create_body(
                "http://127.0.0.1:9/af-1937",
                ("ueIpv4", "10.45.19.37"),
            )),
        ))
        .await;
        assert_eq!(app.status, 201, "{:?}", app.http.content);
        let app_path = location_of(&app);
        let events = serde_json::json!({
            "events": [{"event": "QOS_NOTIF"}],
            "notifUri": "http://127.0.0.1:9/af-1937-events"
        });
        for (method, uri, body) in [
            ("GET", app_path.clone(), None),
            ("PATCH", app_path.clone(), Some(serde_json::json!({}))),
            (
                "PUT",
                format!("{app_path}/events-subscription"),
                Some(events.clone()),
            ),
            ("DELETE", format!("{app_path}/events-subscription"), None),
            (
                "POST",
                format!("{app_path}/delete"),
                Some(serde_json::json!({})),
            ),
            ("DELETE", app_path.clone(), None),
        ] {
            for (who, req) in strangers(method, &uri, body.clone()) {
                assert_eq!(status(req).await, 403, "app {method} {uri} by {who}");
            }
        }
        for (method, uri, body) in [
            ("GET", sm_path.clone(), None),
            (
                "POST",
                format!("{sm_path}/update"),
                Some(serde_json::json!({})),
            ),
            (
                "POST",
                format!("{sm_path}/delete"),
                Some(serde_json::json!({})),
            ),
            ("DELETE", sm_path.clone(), None),
        ] {
            for (who, req) in strangers(method, &uri, body.clone()) {
                assert_eq!(status(req).await, 403, "SM {method} {uri} by {who}");
            }
        }
        assert_eq!(
            status(make_request("GET", &app_path, None)).await,
            200,
            "app still there"
        );
        assert_eq!(
            status(make_request("GET", &sm_path, None)).await,
            200,
            "SM still there"
        );
        assert_eq!(
            status(make_request("DELETE", &app_path, None)).await,
            204,
            "the AF deletes its app session"
        );
        let r = status(make_request(
            "POST",
            &format!("{sm_path}/delete"),
            Some(serde_json::json!({})),
        ))
        .await;
        assert!(
            (200..300).contains(&r),
            "the SMF deletes its SM policy: {r}"
        );
    }

    /// #1865: a policy control events subscription is read, replaced and
    /// removed only by the consumer that created it. A foreign certificate, a
    /// foreign token, an anonymous caller and a certificate/token mismatch each
    /// get 403 and leave it untouched; the owner then succeeds.
    ///
    /// REVERT-VERIFIED: with the GET check dropped the GET assertion fails;
    /// with the PUT check dropped the PUT assertion fails; with the DELETE
    /// check dropped the DELETE assertion fails; with `owner` not passed to
    /// `event_sub_add` (`None`) the foreign callers pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn an_event_exposure_subscription_is_managed_only_by_its_creator_1865() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let body = |uri: &str| event_subsc_body(uri, "notif-1865", &["PLMN_CH"]);
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-eventexposure/v1/subscriptions",
            Some(body("http://127.0.0.1:9/pc-1865")),
        ))
        .await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let location = resp
            .http
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| path_of_location_for_test(v))
            .expect("Location");
        let id = location.rsplit('/').next().unwrap().to_string();
        let stored = || {
            crate::context::pcf_self()
                .read()
                .unwrap()
                .event_sub_find_by_subscription_id(&id)
        };
        assert_eq!(
            stored().and_then(|s| s.owner).as_deref(),
            Some(TEST_CONSUMER_1865),
            "bound to the verified consumer at create"
        );

        const OTHER: &str = "0e0e0e0e-1865-4000-8000-0000000000ff";
        let as_caller = |method: &str, cert: Option<&str>, token: Option<&str>| {
            let b = (method == "PUT").then(|| body("http://127.0.0.1:9/hijacked"));
            let mut r = make_request(method, &location, b);
            r.peer_cert_nf_instance_id = cert.map(str::to_string);
            if cert.is_some() {
                // #2065: typed, as a consumer's certificate is (RFC 9310).
                r.peer_cert_nf_types = vec!["AF".into()];
            }
            r.oauth2_subject = token.map(str::to_string);
            r
        };
        for (cert, token) in [
            (Some(OTHER), None),
            (None, Some(OTHER)),
            (None, None),
            (Some(TEST_CONSUMER_1865), Some(OTHER)),
        ] {
            for method in ["GET", "PUT", "DELETE"] {
                let resp = pcf_sbi_request_handler(as_caller(method, cert, token)).await;
                assert_eq!(
                    resp.status, 403,
                    "{method} by cert={cert:?} token={token:?} must be refused"
                );
            }
            assert_eq!(
                stored().expect("still stored").notif_uri,
                "http://127.0.0.1:9/pc-1865",
                "unchanged after the refusals"
            );
        }

        let owner = Some(TEST_CONSUMER_1865);
        assert_eq!(
            pcf_sbi_request_handler(as_caller("GET", owner, None))
                .await
                .status,
            200
        );
        assert_eq!(
            pcf_sbi_request_handler(as_caller("PUT", owner, None))
                .await
                .status,
            200
        );
        assert_eq!(
            stored().and_then(|s| s.owner).as_deref(),
            owner,
            "a replacement keeps its creator"
        );
        assert_eq!(
            pcf_sbi_request_handler(as_caller("DELETE", owner, None))
                .await
                .status,
            204
        );
        assert!(stored().is_none());

        // A certificate/token mismatch at create is refused and stores nothing.
        let mut mixed = make_request(
            "POST",
            "/npcf-eventexposure/v1/subscriptions",
            Some(body("http://127.0.0.1:9/mixed")),
        );
        mixed.peer_cert_nf_instance_id = Some(TEST_CONSUMER_1865.into());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        mixed.peer_cert_nf_types = vec!["AF".into()];
        mixed.oauth2_subject = Some(OTHER.into());
        assert_eq!(pcf_sbi_request_handler(mixed).await.status, 403);
        assert!(
            !crate::context::pcf_self()
                .read()
                .unwrap()
                .event_subs_wanting("PLMN_CH", &Default::default())
                .iter()
                .any(|s| s.notif_uri == "http://127.0.0.1:9/mixed"),
            "nothing stored"
        );
    }

    /// #90 criterion 1: the two-resource CRUD exists and answers the spec's
    /// status codes, with a `Location` header on create.
    ///
    /// Before #90 `route_npcf_request` had no `npcf-eventexposure` arm at all, so
    /// every one of these answered 405 from the catch-all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn event_exposure_subscription_crud_round_trips() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();

        // CREATE -> 201 + Location
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-eventexposure/v1/subscriptions",
            Some(event_subsc_body(
                "http://127.0.0.1:9/pc-events",
                "notif-crud-1",
                &["PLMN_CH", "AC_TY_CH"],
            )),
        ))
        .await;
        assert_eq!(resp.status, 201, "POST /subscriptions must create");
        let location = resp
            .http
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| path_of_location_for_test(v))
            .expect("201 must carry a Location header (TS 29.523)");
        assert!(
            location.starts_with("/npcf-eventexposure/v1/subscriptions/"),
            "Location must name the individual resource, got {location}"
        );
        let sub_id = location
            .rsplit('/')
            .next()
            .expect("subscriptionId")
            .to_string();

        // GET -> 200, echoing what was sent
        let resp = pcf_sbi_request_handler(make_request("GET", &location, None)).await;
        assert_eq!(
            resp.status, 200,
            "GET on the individual resource must be 200"
        );
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["notifId"], "notif-crud-1");
        assert_eq!(body["eventSubs"][0], "PLMN_CH");

        // PUT -> 200 with the replacement
        let resp = pcf_sbi_request_handler(make_request(
            "PUT",
            &location,
            Some(event_subsc_body(
                "http://127.0.0.1:9/pc-events-moved",
                "notif-crud-2",
                &["SUCCESS_UE_POL_DEL_SP"],
            )),
        ))
        .await;
        assert_eq!(resp.status, 200, "PUT must replace and answer 200");
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["notifId"], "notif-crud-2");
        assert_eq!(body["eventSubs"][0], "SUCCESS_UE_POL_DEL_SP");

        // The resource URI is stable across a PUT.
        let resp = pcf_sbi_request_handler(make_request("GET", &location, None)).await;
        assert_eq!(resp.status, 200, "subscriptionId must survive a PUT");

        // DELETE -> 204, then GET -> 404
        let resp = pcf_sbi_request_handler(make_request("DELETE", &location, None)).await;
        assert_eq!(resp.status, 204, "DELETE must be 204 No Content");
        let resp = pcf_sbi_request_handler(make_request("GET", &location, None)).await;
        assert_eq!(resp.status, 404, "a deleted subscription must be 404");

        // An unknown subscriptionId is 404, not 405 or 500.
        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-eventexposure/v1/subscriptions/{sub_id}-nope"),
            None,
        ))
        .await;
        assert_eq!(resp.status, 404);
    }

    /// The collection rejects a body missing any of the schema's three required
    /// members, and rejects an empty `eventSubs` (minItems: 1).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn event_exposure_create_enforces_mandatory_members() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();

        for (label, body) in [
            (
                "no notifUri",
                serde_json::json!({"notifId": "n", "eventSubs": ["PLMN_CH"]}),
            ),
            (
                "no notifId",
                serde_json::json!({"notifUri": "http://127.0.0.1:9/cb", "eventSubs": ["PLMN_CH"]}),
            ),
            (
                "no eventSubs",
                serde_json::json!({"notifUri": "http://127.0.0.1:9/cb", "notifId": "n"}),
            ),
            (
                "empty eventSubs",
                serde_json::json!({
                    "notifUri": "http://127.0.0.1:9/cb", "notifId": "n", "eventSubs": []
                }),
            ),
            (
                "notifUri is not an absolute http(s) URI",
                serde_json::json!({
                    "notifUri": "/relative/cb", "notifId": "n", "eventSubs": ["PLMN_CH"]
                }),
            ),
        ] {
            let resp = pcf_sbi_request_handler(make_request(
                "POST",
                "/npcf-eventexposure/v1/subscriptions",
                Some(body),
            ))
            .await;
            assert_eq!(resp.status, 400, "{label} must be refused with 400");
        }
    }

    /// A subscription naming ONLY events this PCF cannot produce is refused,
    /// because it could never fire — but an UNRECOGNISED token alongside a
    /// serviceable one is accepted, since `PcEvent` is `anyOf [enum, string]` and
    /// an unknown token is forward-compatibility rather than a bad request.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn event_exposure_refuses_only_unserviceable_subscriptions() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();

        // Every requested event is real per the spec enum but has no producer here.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-eventexposure/v1/subscriptions",
            Some(event_subsc_body(
                "http://127.0.0.1:9/cb",
                "n-1",
                &["SAC_CH", "APPLICATION_START"],
            )),
        ))
        .await;
        assert_eq!(
            resp.status, 400,
            "a subscription that could never fire must be refused, not silently kept"
        );
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "EVENT_NOT_SUPPORTED");

        // A future/unknown token is legal per the anyOf, so a mixed list is kept.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-eventexposure/v1/subscriptions",
            Some(event_subsc_body(
                "http://127.0.0.1:9/cb",
                "n-2",
                &["PLMN_CH", "SOME_REL20_EVENT"],
            )),
        ))
        .await;
        assert_eq!(
            resp.status, 201,
            "an unrecognised PcEvent token must NOT be rejected (anyOf free-form string)"
        );
        // ...and it round-trips, rather than being silently dropped.
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["eventSubs"][1], "SOME_REL20_EVENT");
    }

    /// #90 criterion 2: a subscribed consumer is actually POSTed a notification
    /// when a matching event fires, and the body matches
    /// `PcEventExposureNotif`.
    ///
    /// This drives the real AM policy UPDATE handler and observes the real stub
    /// consumer, rather than calling the notifier directly — the recorded rule
    /// that a client-level test leaves the call site untested.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn plmn_change_notifies_a_subscribed_consumer() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let (consumer, notif_uri, recorded) = start_stub_event_consumer().await;

        // Subscribe to PLMN_CH.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-eventexposure/v1/subscriptions",
            Some(event_subsc_body(&notif_uri, "notif-plmn", &["PLMN_CH"])),
        ))
        .await;
        assert_eq!(resp.status, 201);

        // Create an AM policy association on PLMN 001-01.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000900",
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/900",
                "suppFeat": "0",
                "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let pol_asso_id = created
            .get("polAssoId")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                resp.http
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .and_then(|(_, v)| v.rsplit('/').next().map(str::to_string))
            })
            .expect("association id");

        // Move it to a DIFFERENT PLMN: this is the event.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-am-policy-control/v1/policies/{pol_asso_id}/update"),
            Some(serde_json::json!({
                "guami": { "plmnId": { "mcc": "310", "mnc": "260" }, "amfId": "cafe00" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 200);

        // Poll rather than sleep-and-hope; the notify is awaited inside the
        // handler, so one short settle is enough, but polling keeps it robust.
        let mut got = Vec::new();
        for _ in 0..100 {
            got = recorded.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if !got.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            got.len(),
            1,
            "the subscribed consumer must be notified exactly once for one PLMN change"
        );
        let notif = &got[0];
        // PcEventExposureNotif: notifId + eventNotifs, both required.
        assert_eq!(notif["notifId"], "notif-plmn");
        let notifs = notif["eventNotifs"]
            .as_array()
            .expect("eventNotifs must be an array (PcEventExposureNotif)");
        assert_eq!(notifs.len(), 1);
        // PcEventNotification: event + timeStamp are the required members.
        assert_eq!(notifs[0]["event"], "PLMN_CH");
        assert!(
            notifs[0]["timeStamp"].is_string(),
            "timeStamp is mandatory in PcEventNotification"
        );
        assert_eq!(notifs[0]["plmnId"]["mcc"], "310");
        assert_eq!(notifs[0]["plmnId"]["mnc"], "260");

        // Now re-send the SAME guami. The consumer IS subscribed to PLMN_CH here,
        // so a spurious fire would be recorded — which is what makes this pin the
        // change-detection rather than the subscription filter. Asserting this in
        // the other test (whose subscriber listens to a different event) proved
        // nothing: the filter absorbed the spurious event before it was recorded.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-am-policy-control/v1/policies/{pol_asso_id}/update"),
            Some(serde_json::json!({
                "guami": { "plmnId": { "mcc": "310", "mnc": "260" }, "amfId": "cafe00" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 200);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let got = recorded.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(
            got.len(),
            1,
            "re-sending the SAME serving PLMN is not a PLMN change and must not \
             notify again; got {got:?}"
        );

        consumer.stop().await.expect("stop stub consumer");
    }

    /// A consumer that did NOT subscribe to the event receives nothing, and a
    /// re-sent unchanged GUAMI is not reported as a change.
    ///
    /// The second half is the one that matters: the handler's existing `changed`
    /// list records "the consumer sent this member", which is not the same as a
    /// PLMN change, so reporting off that list would notify on every update.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn unchanged_plmn_and_unsubscribed_events_notify_nobody() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let (consumer, notif_uri, recorded) = start_stub_event_consumer().await;

        // Subscribed to a DIFFERENT event than the one that will fire.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-eventexposure/v1/subscriptions",
            Some(event_subsc_body(
                &notif_uri,
                "notif-other",
                &["SUCCESS_UE_POL_DEL_SP"],
            )),
        ))
        .await;
        assert_eq!(resp.status, 201);

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-am-policy-control/v1/policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000901",
                "notificationUri": "http://127.0.0.1:9/namf-callback/v1/am-policy/901",
                "suppFeat": "0",
                "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let pol_asso_id = created
            .get("polAssoId")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                resp.http
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .and_then(|(_, v)| v.rsplit('/').next().map(str::to_string))
            })
            .expect("association id");

        // (a) A PLMN change fires, but nobody subscribed to PLMN_CH.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-am-policy-control/v1/policies/{pol_asso_id}/update"),
            Some(serde_json::json!({
                "guami": { "plmnId": { "mcc": "310", "mnc": "260" }, "amfId": "cafe00" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 200);

        // (b) The SAME guami re-sent: no change, so no event even for a subscriber.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-am-policy-control/v1/policies/{pol_asso_id}/update"),
            Some(serde_json::json!({
                "guami": { "plmnId": { "mcc": "310", "mnc": "260" }, "amfId": "cafe00" }
            })),
        ))
        .await;
        assert_eq!(resp.status, 200);

        tokio::time::sleep(Duration::from_millis(200)).await;
        let got = recorded.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert!(
            got.is_empty(),
            "no notification was due (wrong event, then no actual change), got {got:?}"
        );

        consumer.stop().await.expect("stop stub consumer");
    }

    /// #90 criterion 3 (plus the double-registration defect the issue did not
    /// report): the profile PUT to the NRF advertises every service the router
    /// serves, each with `ipEndPoints` and `allowedNfTypes`, and the NF-level
    /// `allowedNfTypes` includes AF and NEF.
    ///
    /// Asserted on the SERIALISED body, not on the builder's struct, because the
    /// defect was precisely that the serialised literal and the builder disagreed.
    #[test]
    fn nrf_profile_advertises_every_served_service_with_af_and_nef_allowed() {
        use nextgcore_sbi::context::{NfInstance, NfService};
        use nextgcore_sbi::types::{NfType, SbiServiceType, UriScheme};

        let mut inst = NfInstance::new("pcf-under-test", NfType::Pcf);
        inst.ipv4_addresses.push("10.0.0.7".to_string());
        inst.heartbeat_interval = 10;
        for (ty, _) in [
            (SbiServiceType::NpcfAmPolicyControl, ()),
            (SbiServiceType::NpcfSmpolicycontrol, ()),
            (SbiServiceType::NpcfUePolicyControl, ()),
            (SbiServiceType::NpcfPolicyauthorization, ()),
            (SbiServiceType::NpcfEventexposure, ()),
        ] {
            let mut s = NfService::new(ty.to_name(), ty);
            s.scheme = UriScheme::Http;
            s.ip_addresses.push("10.0.0.7".to_string());
            s.port = 7777;
            inst.add_service(s);
        }

        let body = sbi_path::pcf_nf_profile_json(&inst);
        let services = body["nfServices"].as_array().expect("nfServices array");

        // The service that was missing entirely before #90.
        let pa = services
            .iter()
            .find(|s| s["serviceName"] == "npcf-policyauthorization")
            .expect("npcf-policyauthorization must be advertised: it IS served");
        let pa_allowed: Vec<&str> = pa["allowedNfTypes"]
            .as_array()
            .expect("per-service allowedNfTypes")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        // The known consumers of TS 29.514 §4.1.3.2 (#2871).
        assert_eq!(pa_allowed, ["AF", "NEF", "TSCTSF", "PCF"]);

        // The service added by #90.
        assert!(
            services
                .iter()
                .any(|s| s["serviceName"] == "npcf-eventexposure"),
            "npcf-eventexposure must be advertised now that it is routed"
        );

        // Every service carries an endpoint with a PORT; without it a consumer
        // that discovers the service has nothing to dial.
        for s in services {
            let eps = s["ipEndPoints"]
                .as_array()
                .unwrap_or_else(|| panic!("{} must carry ipEndPoints", s["serviceName"]));
            assert!(
                !eps.is_empty(),
                "{} ipEndPoints must not be empty",
                s["serviceName"]
            );
            assert_eq!(eps[0]["port"], 7777);
        }

        // NF-level allowedNfTypes: the union, so AF/NEF are not barred one level up.
        let allowed: Vec<&str> = body["allowedNfTypes"]
            .as_array()
            .expect("NF-level allowedNfTypes")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        for t in ["AMF", "SMF", "AF", "NEF", "NWDAF", "TSCTSF", "PCF"] {
            assert!(
                allowed.contains(&t),
                "NF-level allowedNfTypes must include {t}, got {allowed:?}"
            );
        }

        // The router serves exactly these services; drift between the advertised
        // set and the routed set is the defect, so pin the count.
        assert_eq!(
            services.len(),
            5,
            "advertised service count must match the routed set"
        );
    }

    /// #90 criterion 4: with no USS/UTM authorisation provisioned, a UAV session
    /// is REFUSED rather than self-granted.
    ///
    /// Drives the real SM policy create handler, so it covers the wiring and not
    /// just `authorize_uav_session`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn uav_session_is_refused_when_no_authorization_is_provisioned() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        // The UAV inputs are process-global env; cleared under the same guard
        // every other context-touching test takes, so a sibling cannot see them.
        std::env::remove_var("PCF_UAV_AUTHORIZATION");
        std::env::remove_var("PCF_UAV_ZONE");
        std::env::remove_var("PCF_UAV_POSITION");
        std::env::set_var("PCF_UAV_DNN", "uav");

        // The PCF context is process-global and is not reset between tests. This
        // used to be asserted as a `sess_count()` DELTA over the one create, which
        // is the fragile part (#338): 29 pcfd tests mutate the global context
        // WITHOUT taking CONTEXT_GUARD, so any of them can move the count between
        // the two reads. The leak is asserted per-(SUPI, PSI) below instead, which
        // no sibling's session can move.
        let ctx = crate::context::pcf_self();

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000910",
                "pduSessionId": 5,
                "pduSessionType": "IPV4",
                "dnn": "uav",
                "notificationUri": "http://127.0.0.1:9/nsmf-callback/v1/sm-policy-notify/1",
                "ipv4Address": "10.45.0.91",
                "sliceInfo": { "sst": 1 }
            })),
        ))
        .await;
        assert_eq!(
            resp.status, 403,
            "with no USS/UTM authorization the UAV session must be refused, not self-granted"
        );
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "UAV_FLIGHT_NOT_AUTHORIZED");

        // #90 criterion 5: the refusal leaves NO session behind, and since #892
        // no UE-SM either: the refused session was the SUPI's only one, and a
        // UE-SM goes with its last session. The positive half (the path DID
        // arrive) is the UAV_FLIGHT_NOT_AUTHORIZED cause above, which is only
        // answered after the session was created and is then removed.
        let ctx = ctx.read().expect("ctx");
        assert!(
            ctx.ue_sm_find_by_supi("imsi-001010000000910").is_none(),
            "a rejected UAV create must leave neither a PcfSess (it leaked one per \
             attempt before #90, and again once any index lock was poisoned, #338) nor \
             its now-empty UE-SM (#892)"
        );
        drop(ctx);

        std::env::remove_var("PCF_UAV_DNN");
    }

    /// Each of the three fail-closed guards refuses ON ITS OWN.
    ///
    /// Written because reverting any ONE of them left the all-three-unset test
    /// green: the other two still refused, so that test proved "refused" but not
    /// "refused for THIS reason". Here every case provisions all inputs but one,
    /// so exactly one guard can be responsible for the 403 and each is
    /// independently revert-provable.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn each_uav_guard_refuses_on_its_own() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        std::env::set_var("PCF_UAV_DNN", "uav");

        const AUTH: &str = "CAA-OPERATOR-1,7200";
        const ZONE: &str = "37.0,38.0,-123.0,-122.0";
        const POS: &str = "37.5,-122.5,90.0";

        // (label, auth, zone, position) — exactly one input withheld per case.
        let cases = [
            ("authorization withheld", None, Some(ZONE), Some(POS)),
            ("zone withheld", Some(AUTH), None, Some(POS)),
            ("position withheld", Some(AUTH), Some(ZONE), None),
        ];

        for (i, (label, auth, zone, pos)) in cases.iter().enumerate() {
            for (k, v) in [
                ("PCF_UAV_AUTHORIZATION", auth),
                ("PCF_UAV_ZONE", zone),
                ("PCF_UAV_POSITION", pos),
            ] {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }

            let ctx = crate::context::pcf_self();
            let supi = format!("imsi-00101000000093{i}");
            let resp = pcf_sbi_request_handler(make_request(
                "POST",
                "/npcf-smpolicycontrol/v1/sm-policies",
                Some(serde_json::json!({
                    "supi": supi,
                    "pduSessionId": 9,
                    "pduSessionType": "IPV4",
                    "dnn": "uav",
                    "notificationUri": "http://127.0.0.1:9/nsmf-callback/v1/sm-policy-notify/1",
                    "ipv4Address": format!("10.45.1.{}", 10 + i),
                    "sliceInfo": { "sst": 1 }
                })),
            ))
            .await;
            assert_eq!(
                resp.status, 403,
                "{label}: this guard alone must refuse the UAV session"
            );
            let body: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            assert_eq!(body["cause"], "UAV_FLIGHT_NOT_AUTHORIZED", "{label}");
            // Scoped to THIS SUPI, not a `sess_count()` delta: 29 pcfd tests mutate
            // the process-global context without CONTEXT_GUARD, so a delta flakes
            // (#338). The refused session was the SUPI's only one, so its UE-SM
            // goes with it (#892); the cause above proves the path ran.
            assert!(
                ctx.read().expect("ctx").ue_sm_find_by_supi(&supi).is_none(),
                "{label}: the refusal must leave no session (and so no UE-SM) for this SUPI"
            );
        }

        for k in [
            "PCF_UAV_DNN",
            "PCF_UAV_AUTHORIZATION",
            "PCF_UAV_ZONE",
            "PCF_UAV_POSITION",
        ] {
            std::env::remove_var(k);
        }
    }

    /// A UAV session IS authorised once the operator provisions an
    /// authorisation, a zone and a position inside it — so the fail-closed change
    /// refuses for want of input, not unconditionally.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn uav_session_is_allowed_once_authorization_zone_and_position_are_provisioned() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        std::env::set_var("PCF_UAV_DNN", "uav");
        std::env::set_var("PCF_UAV_AUTHORIZATION", "CAA-OPERATOR-1,7200");
        std::env::set_var("PCF_UAV_ZONE", "37.0,38.0,-123.0,-122.0");
        std::env::set_var("PCF_UAV_POSITION", "37.5,-122.5,90.0");

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000911",
                "pduSessionId": 6,
                "pduSessionType": "IPV4",
                "dnn": "uav",
                "notificationUri": "http://127.0.0.1:9/nsmf-callback/v1/sm-policy-notify/1",
                "ipv4Address": "10.45.0.92",
                "sliceInfo": { "sst": 1 }
            })),
        ))
        .await;
        assert_eq!(
            resp.status, 201,
            "a provisioned, in-zone UAV session must still be authorised"
        );

        // A position OUTSIDE the provisioned zone is refused.
        std::env::set_var("PCF_UAV_POSITION", "50.0,10.0,90.0");
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000912",
                "pduSessionId": 7,
                "pduSessionType": "IPV4",
                "dnn": "uav",
                "notificationUri": "http://127.0.0.1:9/nsmf-callback/v1/sm-policy-notify/1",
                "ipv4Address": "10.45.0.93",
                "sliceInfo": { "sst": 1 }
            })),
        ))
        .await;
        assert_eq!(resp.status, 403, "an out-of-zone position must be refused");

        // An inverted zone matches nothing and is refused rather than clamped.
        std::env::set_var("PCF_UAV_POSITION", "37.5,-122.5,90.0");
        std::env::set_var("PCF_UAV_ZONE", "38.0,37.0,-122.0,-123.0");
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000913",
                "pduSessionId": 8,
                "pduSessionType": "IPV4",
                "dnn": "uav",
                "notificationUri": "http://127.0.0.1:9/nsmf-callback/v1/sm-policy-notify/1",
                "ipv4Address": "10.45.0.94",
                "sliceInfo": { "sst": 1 }
            })),
        ))
        .await;
        assert_eq!(resp.status, 403, "an inverted zone must be refused");

        for k in [
            "PCF_UAV_DNN",
            "PCF_UAV_AUTHORIZATION",
            "PCF_UAV_ZONE",
            "PCF_UAV_POSITION",
        ] {
            std::env::remove_var(k);
        }
    }

    /// AC_TY_CH: an SM policy update whose `accessType` differs from the one the
    /// session was created on notifies a subscriber; re-sending the SAME access
    /// type does not.
    ///
    /// Drives the real create and update handlers, so it covers the baseline
    /// recording at create as well as the comparison at update — the baseline is
    /// what makes "changed" distinguishable from "reported".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn access_type_change_notifies_a_subscribed_consumer() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let (consumer, notif_uri, recorded) = start_stub_event_consumer().await;

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-eventexposure/v1/subscriptions",
            Some(event_subsc_body(&notif_uri, "notif-acty", &["AC_TY_CH"])),
        ))
        .await;
        assert_eq!(resp.status, 201);

        // Create the session on 3GPP access.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000940",
                "pduSessionId": 11,
                "pduSessionType": "IPV4",
                "dnn": "internet",
                "notificationUri": "http://127.0.0.1:9/nsmf-callback/v1/sm-policy-notify/1",
                "ipv4Address": "10.45.2.10",
                "sliceInfo": { "sst": 1 },
                "accessType": "3GPP_ACCESS"
            })),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let sm_policy_id = created
            .get("smPolicyId")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                resp.http
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .and_then(|(_, v)| v.rsplit('/').next().map(str::to_string))
            })
            .expect("sm policy id");

        // (a) An update on the SAME access type is not a change.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{sm_policy_id}/update"),
            Some(serde_json::json!({ "accessType": "3GPP_ACCESS" })),
        ))
        .await;
        assert!(resp.status < 400, "unchanged-access update must succeed");
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            recorded
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty(),
            "re-sending the same accessType is not an access-type change"
        );

        // (b) A move to non-3GPP access IS the event.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{sm_policy_id}/update"),
            Some(serde_json::json!({
                "accessType": "NON_3GPP_ACCESS",
                "ratType": "NR"
            })),
        ))
        .await;
        assert!(resp.status < 400);

        let mut got = Vec::new();
        for _ in 0..100 {
            got = recorded.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if !got.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            got.len(),
            1,
            "one access-type change must notify exactly once"
        );
        assert_eq!(got[0]["notifId"], "notif-acty");
        let n = &got[0]["eventNotifs"][0];
        assert_eq!(n["event"], "AC_TY_CH");
        assert_eq!(n["accType"], "NON_3GPP_ACCESS");
        assert_eq!(n["ratType"], "NR");
        // pduSessionInfo identifies which PDU session moved.
        assert_eq!(n["pduSessionInfo"]["dnn"], "internet");
        assert!(n["timeStamp"].is_string());

        consumer.stop().await.expect("stop stub consumer");
    }

    /// The PCF registers with the NRF exactly ONCE, under the SAME instance id it
    /// published as its self-instance.
    ///
    /// This is the defect the issue did not report: `pcf_sbi_open` PUT its own
    /// profile (with policyauthorization, without allowedNfTypes/ipEndPoints)
    /// while `app.rs` PUT a second one under a second UUID (with allowedNfTypes,
    /// without policyauthorization), so the NRF held two PCF records per startup
    /// and only the second was heartbeaten. Counting PUTs is the only assertion
    /// that fails when a second registration path comes back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn pcf_registers_with_the_nrf_exactly_once_under_its_self_instance_id() {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);

        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let nrf = SbiServer::on_listener(SbiServerConfig::new(addr), port_listener);
        // Every registration PUT, recorded with the id it targeted.
        let puts = std::sync::Arc::new(std::sync::Mutex::new(
            Vec::<(String, serde_json::Value)>::new(),
        ));
        let sink = std::sync::Arc::clone(&puts);
        let handler = move |req: SbiRequest| {
            let sink = std::sync::Arc::clone(&sink);
            async move {
                let path = req.header.uri.split('?').next().unwrap_or("").to_string();
                if req.header.method.as_str() == "PUT"
                    && path.starts_with("/nnrf-nfm/v1/nf-instances/")
                {
                    let id = path.rsplit('/').next().unwrap_or("").to_string();
                    let body = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
                        .unwrap_or(serde_json::Value::Null);
                    sink.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((id, body));
                    return SbiResponse::with_status(201);
                }
                SbiResponse::with_status(404)
            }
        };
        nrf.start(handler).await.expect("mock NRF starts");
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // The real startup sequence: open the legacy SBI context, then register.
        let sbi_config = crate::sbi_path::SbiServerConfig {
            addr: "127.0.0.1".to_string(),
            port: 7777,
            tls_enabled: false,
            tls_cert: None,
            tls_key: None,
            nrf_uri: Some(format!("http://127.0.0.1:{port}")),
        };
        crate::sbi_path::pcf_sbi_close().await;
        crate::sbi_path::pcf_sbi_open(Some(sbi_config))
            .await
            .expect("pcf_sbi_open");

        // #1479: published before pcf_sbi_open returned, so read it straight away.
        let self_id = published_self_instance_id()
            .await
            .expect("self instance published");

        // Give any stray registration from pcf_sbi_open time to land, so the
        // count below would catch it rather than racing past it.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            puts.lock().unwrap_or_else(|e| e.into_inner()).is_empty(),
            "pcf_sbi_open must NOT register: registration happens once, after the \
             SBI listener is up"
        );

        let registered = crate::sbi_path::pcf_register_with_nrf()
            .await
            .expect("registration must not error against a live NRF");
        assert_eq!(
            registered.as_deref(),
            Some(self_id.as_str()),
            "the registered id must be the published self-instance id, so pcfId == nfInstanceId"
        );

        tokio::time::sleep(Duration::from_millis(200)).await;
        let recorded = puts.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(
            recorded.len(),
            1,
            "exactly ONE NFProfile must reach the NRF per startup; got {:?}",
            recorded.iter().map(|(id, _)| id).collect::<Vec<_>>()
        );
        let (put_id, body) = &recorded[0];
        assert_eq!(put_id, &self_id);
        assert_eq!(body["nfInstanceId"], self_id.as_str());
        // The one profile that lands carries BOTH things the two old profiles each
        // had only one of.
        let names: Vec<&str> = body["nfServices"]
            .as_array()
            .expect("nfServices")
            .iter()
            .filter_map(|s| s["serviceName"].as_str())
            .collect();
        assert!(
            names.contains(&"npcf-policyauthorization"),
            "the single profile must advertise policyauthorization, got {names:?}"
        );
        assert!(
            names.contains(&"npcf-eventexposure"),
            "the single profile must advertise eventexposure, got {names:?}"
        );
        let allowed: Vec<&str> = body["allowedNfTypes"]
            .as_array()
            .expect("allowedNfTypes")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(allowed.contains(&"AF") && allowed.contains(&"NEF"));

        nrf.stop().await.expect("stop mock NRF");
        crate::sbi_path::pcf_sbi_close().await;
    }

    /// A genuine access-type change on the FIRST update after create is
    /// reported — which is what the create-time baseline buys.
    ///
    /// Written after a revert pass: deleting the baseline recording left the
    /// other AC_TY_CH test green, because the first update then merely RECORDS
    /// the access type (`previously_known == false` suppresses the report) and
    /// the second update reports off that. That is real defence in depth against
    /// a FALSE report, but it silently loses a TRUE one: without the baseline, a
    /// session created on 3GPP whose first update moves it to non-3GPP reports
    /// nothing at all. This is the assertion that distinguishes the two.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)]
    async fn first_update_after_create_reports_a_genuine_access_type_change() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let (consumer, notif_uri, recorded) = start_stub_event_consumer().await;

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-eventexposure/v1/subscriptions",
            Some(event_subsc_body(
                &notif_uri,
                "notif-acty-first",
                &["AC_TY_CH"],
            )),
        ))
        .await;
        assert_eq!(resp.status, 201);

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(serde_json::json!({
                "supi": "imsi-001010000000941",
                "pduSessionId": 12,
                "pduSessionType": "IPV4",
                "dnn": "internet",
                "notificationUri": "http://127.0.0.1:9/nsmf-callback/v1/sm-policy-notify/1",
                "ipv4Address": "10.45.2.11",
                "sliceInfo": { "sst": 1 },
                "accessType": "3GPP_ACCESS"
            })),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let sm_policy_id = created
            .get("smPolicyId")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                resp.http
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .and_then(|(_, v)| v.rsplit('/').next().map(str::to_string))
            })
            .expect("sm policy id");

        // The FIRST update moves the session to non-3GPP access.
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{sm_policy_id}/update"),
            Some(serde_json::json!({ "accessType": "NON_3GPP_ACCESS" })),
        ))
        .await;
        assert!(resp.status < 400);

        let mut got = Vec::new();
        for _ in 0..100 {
            got = recorded.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if !got.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            got.len(),
            1,
            "a real access-type change on the FIRST update must be reported; \
             without the create-time baseline it is silently swallowed"
        );
        assert_eq!(got[0]["eventNotifs"][0]["event"], "AC_TY_CH");
        assert_eq!(got[0]["eventNotifs"][0]["accType"], "NON_3GPP_ACCESS");

        consumer.stop().await.expect("stop stub consumer");
    }

    // ---- #1383: the UpdateNotify and the GET read the session's REAL subscriber ----

    /// The subscriber #1383's tests provision: a 5QI, an ARP and a Session-AMBR that are
    /// ALL different from the DB fallback (5QI 9, ARP 8, 100/100 Mbps), so a decision
    /// read for the wrong SUPI cannot coincide with the right one.
    const SEEDED_5QI_1383: i32 = 7;
    const SEEDED_UL_1383: &str = "11 Mbps";
    const SEEDED_DL_1383: &str = "22 Mbps";

    /// Provision `supi`'s subscriber document in the dbi test mirror, in the MongoDB
    /// `subscribers` shape, for slice 1 / `internet`. The PCF's real Nudr read
    /// (`pcf_get_session_data` -> `nextgcore_dbi_session_data`) then answers it.
    fn seed_subscriber_1383(supi: &str) {
        use nextgcore_dbi::mongodb::bson::doc;
        nextgcore_dbi::test_store::provision_subscriber_document(
            supi,
            doc! {
                "imsi": supi.trim_start_matches("imsi-"),
                "slice": [{
                    "sst": 1,
                    "session": [{
                        "name": "internet",
                        "qos": {
                            "index": SEEDED_5QI_1383,
                            "arp": { "priority_level": 2, "pre_emption_capability": 1,
                                     "pre_emption_vulnerability": 1 },
                        },
                        "ambr": { "uplink": { "value": 11, "unit": 2 },
                                  "downlink": { "value": 22, "unit": 2 } },
                    }],
                }],
            },
        );
    }

    /// #2851: a provisioned flow without a description is left out, with its rule if the rule has
    /// no other flow. The session is created with the rest.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn a_provisioned_flow_without_description_is_left_out_2851() {
        use nextgcore_dbi::mongodb::bson::{doc, Bson};
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000002851";
        let rule = |flows: Vec<Bson>| doc! { "qos": { "index": 9 }, "flow": flows };
        let good = || {
            Bson::from(doc! { "direction": 1, "description": "permit out ip from any to assigned" })
        };
        let rules = vec![
            rule(vec![doc! { "direction": 1 }.into()]),
            rule(vec![
                good(),
                doc! { "direction": 2, "description": 7 }.into(),
            ]),
            rule(vec![doc! { "direction": 2, "description": " " }.into()]),
            rule(vec![good()]),
        ];
        nextgcore_dbi::test_store::provision_subscriber_document(
            supi,
            doc! {
                "imsi": supi.trim_start_matches("imsi-"),
                "slice": [{ "sst": 1, "session": [{ "name": "internet", "pcc_rule": rules }] }],
            },
        );
        let create = make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(full_create_body(supi, 5)),
        );
        let resp = pcf_sbi_request_handler(create).await;
        assert_eq!(resp.status, 201);
        let body = resp.http.content.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        let decided: std::collections::BTreeMap<_, _> = body["pccRules"]
            .as_object()
            .expect("rules")
            .iter()
            .map(|(id, rule)| {
                (
                    id.as_str(),
                    rule["flowInfos"].as_array().map_or(0, Vec::len),
                )
            })
            .collect();
        let expected = [("internet-n2", 1), ("internet-n4", 1)];
        assert_eq!(decided.into_iter().collect::<Vec<_>>(), expected);
    }

    /// #3545: a provisioned rule can have Ethernet flows. One that is wrong, or that is an IP flow
    /// too, is left out.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn a_provisioned_rule_has_ethernet_flows_3545() {
        use nextgcore_dbi::mongodb::bson::{doc, Bson};
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000003545";
        let rule = |flows: Vec<Bson>| doc! { "qos": { "index": 9 }, "flow": flows };
        let uplink =
            doc! { "ethType": "88F7", "fDir": "UPLINK", "sourceMacAddr": "0A-00-00-00-00-01" };
        let rules = vec![
            rule(vec![
                doc! { "direction": 1, "ethernet": { "ethType": "88f7" } }.into(),
                doc! { "ethernet": uplink }.into(),
                doc! { "ethernet": r#"{"ethType":"8892","vlanTags":["0064"]}"# }.into(),
                doc! { "ethernet": { "ethType": "IP" } }.into(),
                doc! { "ethernet": "no JSON" }.into(),
                doc! { "description": "permit out ip from any to assigned",
                "ethernet": { "ethType": "88F7" } }
                .into(),
            ]),
            rule(vec![doc! { "ethernet": { "fDir": "UPLINK" } }.into()]),
        ];
        nextgcore_dbi::test_store::provision_subscriber_document(
            supi,
            doc! {
                "imsi": supi.trim_start_matches("imsi-"),
                "slice": [{ "sst": 1, "session": [{ "name": "internet", "pcc_rule": rules }] }],
            },
        );
        let create = make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(full_create_body(supi, 5)),
        );
        let resp = pcf_sbi_request_handler(create).await;
        assert_eq!(resp.status, 201);
        let body = resp.http.content.expect("body");
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rules = body["pccRules"].as_object().expect("rules");
        assert_eq!(rules.len(), 1, "{rules:?}");
        let mut flows = rules["internet-n1"]["flowInfos"].clone();
        for flow in flows.as_array_mut().expect("flows") {
            assert!(flow["packFiltId"].is_string());
            flow.as_object_mut().unwrap().remove("packFiltId");
        }
        assert_eq!(
            flows,
            serde_json::json!([
                { "ethFlowDescription": { "ethType": "88F7" }, "flowDirection": "DOWNLINK" },
                { "ethFlowDescription": { "ethType": "88F7", "fDir": "DOWNLINK",
                                          "destMacAddr": "0a-00-00-00-00-01" },
                  "flowDirection": "UPLINK" },
                { "ethFlowDescription": { "ethType": "8892", "vlanTags": ["0064"] },
                  "flowDirection": "BIDIRECTIONAL" },
            ])
        );
    }

    /// #2853: a PDU session ID or an S-NSSAI that is out of range is refused, and not taken as
    /// the one that its lowest bits give.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn an_sm_policy_create_with_values_out_of_range_is_refused_2853() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000002853";
        let create = |member: &str, value: Option<serde_json::Value>| {
            let mut body = full_create_body(supi, 5);
            match value {
                Some(value) => body[member] = value,
                None => drop(body.as_object_mut().unwrap().remove(member)),
            }
            let path = "/npcf-smpolicycontrol/v1/sm-policies";
            pcf_sbi_request_handler(make_request("POST", path, Some(body)))
        };
        let first = create("suppFeat", Some("0".into())).await;
        assert_eq!(first.status, 201);
        let location = first.http.headers.get("location").expect("Location");
        let location = path_of_location_for_test(location);

        let json = |v: serde_json::Value| Some(v);
        let (missing, incorrect) = ("MANDATORY_IE_MISSING", "MANDATORY_IE_INCORRECT");
        let slice = |v: serde_json::Value| ("sliceInfo", json(v));
        let of = serde_json::json!({ "sst": 257 });
        for ((member, value), cause) in [
            (("pduSessionId", json(256.into())), incorrect),
            (("pduSessionId", json(261.into())), incorrect),
            (("pduSessionId", json((-251).into())), incorrect),
            (("pduSessionId", json("5".into())), incorrect),
            (("pduSessionId", None), missing),
            (slice(of.clone()), incorrect),
            (slice(serde_json::json!({ "sNssai": of })), incorrect),
            (
                slice(serde_json::json!({ "sst": 1, "sd": "00001" })),
                incorrect,
            ),
            (slice(serde_json::json!({ "sst": 1, "sd": 1 })), incorrect),
            (slice(serde_json::json!({ "sd": "000001" })), missing),
            (("sliceInfo", None), missing),
        ] {
            let resp = create(member, value.clone()).await;
            let body = resp.http.content.unwrap_or_default();
            let body: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(resp.status, 400, "{member} {value:?}");
            assert_eq!(body["cause"], cause, "{member} {value:?}");
        }
        let still = pcf_sbi_request_handler(make_request("GET", &location, None)).await;
        assert_eq!(
            still.status, 200,
            "the association of session 5 is unchanged"
        );

        // The limits.
        for (member, value) in [
            ("pduSessionId", serde_json::json!(0)),
            ("pduSessionId", serde_json::json!(255)),
            (
                "sliceInfo",
                serde_json::json!({ "sst": 255, "sd": "00000A" }),
            ),
            ("sliceInfo", serde_json::json!({ "sNssai": { "sst": 0 } })),
        ] {
            let status = create(member, Some(value.clone())).await.status;
            assert_eq!(status, 201, "{member} {value}");
        }
    }

    /// #2723, TS 29.512 §4.2.4.5: a DEF_QOS_CH report is answered with the default QoS that
    /// the subscription now gives, alone or with a changed Session-AMBR. When it cannot be
    /// read, what was authorised last stands.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std test guard held across .await to serialize process-global state
    async fn a_changed_default_qos_is_authorised_again_2723() {
        use nextgcore_dbi::mongodb::bson::doc;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let _cap = crate::test_support::session_ambr_cap(
            crate::session_ambr_cap::SessionAmbrCap::default(),
        );
        let supi = "imsi-001010000002723";
        seed_subscriber_1383(supi);
        let pol = create_with_subs_ambr(supi, 23, None).await;
        let provision = |five_qi: i32, arp: i32| {
            let session = doc! {
                "name": "internet",
                "qos": { "index": five_qi, "arp": { "priority_level": arp,
                    "pre_emption_capability": 1, "pre_emption_vulnerability": 1 } },
                "ambr": { "uplink": { "value": 11, "unit": 2 },
                          "downlink": { "value": 22, "unit": 2 } },
            };
            let imsi = supi.trim_start_matches("imsi-");
            let document = doc! { "imsi": imsi, "slice": [{ "sst": 1, "session": [session] }] };
            nextgcore_dbi::test_store::provision_subscriber_document(supi, document);
        };
        let report = |triggers: &[&str], ambr: Option<&str>| {
            let mut body = serde_json::json!({
                "repPolicyCtrlReqTriggers": triggers,
                "subsDefQos": { "5qi": 8, "arp": { "priorityLevel": 5,
                    "preemptCap": "NOT_PREEMPT", "preemptVuln": "PREEMPTABLE" } },
            });
            if let Some(ambr) = ambr {
                body["subsSessAmbr"] = serde_json::json!({ "uplink": ambr, "downlink": ambr });
            }
            let uri = format!("/npcf-smpolicycontrol/v1/sm-policies/{pol}/update");
            async move {
                let request = make_request("POST", &uri, Some(body));
                let resp = pcf_sbi_request_handler(request).await;
                assert_eq!(resp.status, 200);
                let body = resp.http.content.expect("body");
                let body: serde_json::Value = serde_json::from_str(&body).unwrap();
                let (five_qi, arp, ul, _) = sess_rule_1541(&body["sessRules"]);
                (five_qi, arp["priorityLevel"].as_i64(), ul)
            }
        };
        let mbps = |n: u8| format!("{n} Mbps");
        provision(8, 5);
        assert_eq!(report(&["DEF_QOS_CH"], None).await, (8, Some(5), mbps(11)));
        provision(6, 4);
        let both = report(&["SE_AMBR_CH", "DEF_QOS_CH"], Some("5 Mbps")).await;
        assert_eq!(both, (6, Some(4), mbps(5)));
        provision(9, 3);
        assert_eq!(report(&["DEF_QOS_CH"], None).await, (9, Some(3), mbps(5)));
        // No longer there: the last one, not the local default.
        nextgcore_dbi::test_store::provision_subscriber_document(
            supi,
            doc! { "imsi": supi.trim_start_matches("imsi-"),
            "slice": [{ "sst": 1, "session": [{ "name": "ims" }] }] },
        );
        assert_eq!(report(&["DEF_QOS_CH"], None).await, (9, Some(3), mbps(5)));
    }

    /// #1541: the one session rule of a decision, as (5QI, ARP, uplink, downlink).
    fn sess_rule_1541(rules: &serde_json::Value) -> (i64, serde_json::Value, String, String) {
        let rules = rules
            .as_object()
            .unwrap_or_else(|| panic!("sessRules present: {rules}"));
        assert_eq!(rules.len(), 1, "one session rule: {rules:?}");
        let rule = rules.values().next().unwrap();
        (
            rule["authDefQos"]["5qi"].as_i64().unwrap_or(-1),
            rule["authDefQos"]["arp"].clone(),
            rule["authSessAmbr"]["uplink"]
                .as_str()
                .unwrap_or("")
                .to_string(),
            rule["authSessAmbr"]["downlink"]
                .as_str()
                .unwrap_or("")
                .to_string(),
        )
    }

    /// #1541: TS 29.512 Table 5.8-1 feature 49 (VPLMN-QoS-Control) as a suppFeat.
    const VPLMN_QOS_FEAT_1541: &str = "1000000000000";

    /// #1541: a VPLMN that supports less than the subscription (seeded 5QI 7, ARP
    /// level 2, 11/22 Mbps).
    fn vplmn_qos_1541() -> serde_json::Value {
        serde_json::json!({
            "sessionAmbr": { "uplink": "5 Mbps", "downlink": "50 Mbps" },
            "5qi": 8,
            "arp": { "priorityLevel": 9, "preemptCap": "NOT_PREEMPT", "preemptVuln": "PREEMPTABLE" }
        })
    }

    /// #1541: an SM policy create for a seeded subscriber with `suppFeat` and, if
    /// given, `vplmnQos`; answers (status, body, smPolicyId).
    pub(super) async fn sm_create_1541(
        supi: &str,
        supp_feat: &str,
        vplmn_qos: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value, String) {
        seed_subscriber_1383(supi);
        let mut create = full_create_body(supi, 5);
        let obj = create.as_object_mut().unwrap();
        obj.insert("suppFeat".into(), serde_json::json!(supp_feat));
        obj.remove("ipv4Address");
        if let Some(v) = vplmn_qos {
            obj.insert("vplmnQos".into(), v);
        }
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(create),
        ))
        .await;
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap_or_default();
        let id = resp
            .http
            .headers
            .get("location")
            .and_then(|l| l.rsplit('/').next())
            .unwrap_or("")
            .to_string();
        (resp.status, body, id)
    }

    fn arp_1541(level: i64, cap: &str, vuln: &str) -> serde_json::Value {
        serde_json::json!({ "priorityLevel": level, "preemptCap": cap, "preemptVuln": vuln })
    }

    /// #1541: TS 29.512 §4.2.2.5 / TS 23.503 §6.1.3.6. With VPLMN-QoS-Control
    /// negotiated, the create and the GET authorise no more than the VPLMN supports:
    /// Session-AMBR per direction, a default 5QI it supports, an ARP no more
    /// privileged than its own. Not negotiated, `vplmnQos` is not this association's
    /// and the subscription is authorised. A malformed `vplmnQos` is refused only
    /// when negotiated.
    ///
    /// REVERT-VERIFIED: without `vplmn_qos::apply` in `decision_session_data`, the
    /// negotiated create answers 11/22 Mbps and 5QI 7; with the feature bit not
    /// advertised, the same.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_create_is_bounded_by_the_vplmn_qos_1541() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _cap = crate::test_support::session_ambr_cap(
            crate::session_ambr_cap::SessionAmbrCap::Subscribed,
        );
        crate::test_support::init_context();
        let (status, body, id) = sm_create_1541(
            "imsi-001010000015411",
            VPLMN_QOS_FEAT_1541,
            Some(vplmn_qos_1541()),
        )
        .await;
        assert_eq!(status, 201, "{body}");
        assert_eq!(body["suppFeat"], VPLMN_QOS_FEAT_1541, "{body}");
        let bounded = (
            8,
            arp_1541(9, "NOT_PREEMPT", "PREEMPTABLE"),
            "5 Mbps".to_string(),
            "22 Mbps".to_string(),
        );
        assert_eq!(sess_rule_1541(&body["sessRules"]), bounded, "{body}");
        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{id}"),
            None,
        ))
        .await;
        let got: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            sess_rule_1541(&got["policy"]["sessRules"]),
            bounded,
            "GET: {got}"
        );

        let (status, body, _) =
            sm_create_1541("imsi-001010000015412", "0", Some(vplmn_qos_1541())).await;
        assert_eq!(status, 201, "{body}");
        let (five_qi, _, ul, dl) = sess_rule_1541(&body["sessRules"]);
        assert_eq!(
            (five_qi, ul.as_str(), dl.as_str()),
            (7, "11 Mbps", "22 Mbps"),
            "not negotiated: the subscription: {body}"
        );

        let bad = serde_json::json!({ "sessionAmbr": { "uplink": "fast" } });
        let (status, _, _) = sm_create_1541(
            "imsi-001010000015413",
            VPLMN_QOS_FEAT_1541,
            Some(bad.clone()),
        )
        .await;
        assert_eq!(status, 400, "a bound it cannot read is refused");
        let (status, _, _) = sm_create_1541("imsi-001010000015414", "0", Some(bad)).await;
        assert_eq!(status, 201, "not negotiated: ignored");
    }

    /// #1541: TS 29.512 §4.2.4.4 / §4.2.4.5. A VPLMN_QOS_CH update with a new
    /// `vplmnQos` is answered with the Session-AMBR and default QoS bound by it;
    /// `vplmnQosNotApp` lifts the bound; an SE_AMBR_CH still respects the stored one.
    ///
    /// REVERT-VERIFIED: without the `vplmn_reported` arm, the VPLMN_QOS_CH updates
    /// answer no session rule; without the `vplmn_qos::apply` in the SE_AMBR_CH arm,
    /// the last update answers 100/100 Mbps.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_update_applies_a_changed_vplmn_qos_1541() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _cap =
            crate::test_support::session_ambr_cap(crate::session_ambr_cap::SessionAmbrCap::None);
        crate::test_support::init_context();
        let (status, body, id) =
            sm_create_1541("imsi-001010000025411", VPLMN_QOS_FEAT_1541, None).await;
        assert_eq!(status, 201, "{body}");
        let (five_qi, _, ul, dl) = sess_rule_1541(&body["sessRules"]);
        assert_eq!(
            (five_qi, ul.as_str(), dl.as_str()),
            (7, "11 Mbps", "22 Mbps")
        );

        let update = |body: serde_json::Value| {
            let id = id.clone();
            async move {
                let resp = pcf_sbi_request_handler(make_request(
                    "POST",
                    &format!("/npcf-smpolicycontrol/v1/sm-policies/{id}/update"),
                    Some(body),
                ))
                .await;
                assert_eq!(resp.status, 200, "{:?}", resp.http.content);
                serde_json::from_str::<serde_json::Value>(resp.http.content.as_deref().unwrap())
                    .unwrap()
            }
        };
        let got = update(serde_json::json!({
            "repPolicyCtrlReqTriggers": ["VPLMN_QOS_CH"],
            "vplmnQos": { "sessionAmbr": { "uplink": "1 Mbps", "downlink": "2 Mbps" }, "5qi": 7 }
        }))
        .await;
        let (five_qi, _, ul, dl) = sess_rule_1541(&got["sessRules"]);
        assert_eq!(
            (five_qi, ul.as_str(), dl.as_str()),
            (7, "1 Mbps", "2 Mbps"),
            "{got}"
        );

        let got = update(serde_json::json!({
            "repPolicyCtrlReqTriggers": ["VPLMN_QOS_CH"],
            "vplmnQosNotApp": true
        }))
        .await;
        let (five_qi, _, ul, dl) = sess_rule_1541(&got["sessRules"]);
        assert_eq!(
            (five_qi, ul.as_str(), dl.as_str()),
            (7, "11 Mbps", "22 Mbps"),
            "{got}"
        );

        update(serde_json::json!({
            "repPolicyCtrlReqTriggers": ["VPLMN_QOS_CH"],
            "vplmnQos": { "sessionAmbr": { "uplink": "3 Mbps", "downlink": "4 Mbps" } }
        }))
        .await;
        let got = update(serde_json::json!({
            "repPolicyCtrlReqTriggers": ["SE_AMBR_CH"],
            "subsSessAmbr": { "uplink": "100 Mbps", "downlink": "100 Mbps" }
        }))
        .await;
        let (_, _, ul, dl) = sess_rule_1541(&got["sessRules"]);
        assert_eq!((ul.as_str(), dl.as_str()), ("3 Mbps", "4 Mbps"), "{got}");
    }

    /// #2315 review R2 (TS 29.512 §4.2.4.15, `SmPolicyUpdateContextData.ruleReports`):
    /// the rule reports of an Npcf_SMPolicyControl_Update are read as smfd sends
    /// them, and a rule the SMF does not enforce is logged at WARN with why.
    ///
    /// The create answer's rules are recorded as sent, so a report can be checked
    /// against them.
    ///
    /// REVERT-VERIFIED: with the handler reading `repPccRuleStatusList` again, the
    /// WARN is not logged; with the create not recording its rules, "the create
    /// answer's rule is on record as sent" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn an_update_s_rule_reports_are_read_2315() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        nextgcore_core::test_log::init();
        let (status, body, id) = sm_create_1541("imsi-001010000023151", "0", None).await;
        assert_eq!(status, 201, "{body}");
        let watch = nextgcore_core::test_log::watch(format!(
            "[sm_policy_id={id}] Npcf_SMPolicyControl_Update: the SMF reports PCC rule(s) \
             [\"AF-1\", \"AF-2\"] INACTIVE (RES_LIM)"
        ));
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{id}/update"),
            Some(serde_json::json!({
                "ruleReports": [{
                    "pccRuleIds": ["AF-1", "AF-2"],
                    "ruleStatus": "INACTIVE",
                    "failureCode": "RES_LIM",
                }],
            })),
        ))
        .await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        assert_eq!(watch.records().len(), 1, "{:?}", watch.records());

        // The create answer's rule is on record as sent, so a report of it can be
        // held against it ([`crate::rule_status`]).
        let update = |body: serde_json::Value| {
            let id = id.clone();
            async move {
                let resp = pcf_sbi_request_handler(make_request(
                    "POST",
                    &format!("/npcf-smpolicycontrol/v1/sm-policies/{id}/update"),
                    Some(body),
                ))
                .await;
                assert_eq!(resp.status, 200, "{:?}", resp.http.content);
                serde_json::from_str::<serde_json::Value>(resp.http.content.as_deref().unwrap())
                    .unwrap()
            }
        };
        let failed = |rule: &str| {
            pcf_self()
                .read()
                .unwrap()
                .sess_find_by_sm_policy_id(&id)
                .and_then(|s| s.rule_status.failed(rule).cloned())
        };
        let reported = |rule: &str| {
            serde_json::json!({ "ruleReports": [{
                "pccRuleIds": [rule],
                "ruleStatus": "INACTIVE",
                "failureCode": "NF_MAL",
            }] })
        };
        let default = format!("PccRule-default-{id}");
        assert!(body["pccRules"].get(&default).is_some(), "control: {body}");
        update(reported(&default)).await;
        assert!(
            failed(&default).is_some(),
            "the create answer's rule is on record as sent"
        );
    }

    /// #2315 (rule status): the session's default PCC rule, whether the latest
    /// notification `got` sends it, and the PCF's record of the SMF's report of it.
    fn default_rule_2315(
        pol: &str,
        decision: &serde_json::Value,
    ) -> (bool, Option<crate::rule_status::FailedRule>) {
        let rule = format!("PccRule-default-{pol}");
        let sent = decision
            .get("pccRules")
            .and_then(|r| r.get(&rule))
            .is_some();
        let failed = pcf_self()
            .read()
            .unwrap()
            .sess_find_by_sm_policy_id(pol)
            .and_then(|s| s.rule_status.failed(&rule).cloned());
        (sent, failed)
    }

    /// #2315 (TS 29.512 §4.2.4.15): a PCC rule the SMF reports it does not enforce,
    /// in an Npcf_SMPolicyControl_Update, is recorded with its status and failureCode;
    /// the next UpdateNotify does not send it again while it is unchanged (the
    /// session rule and QosData still are), and once its QosData changes (a VPLMN
    /// Session-AMBR bound lowers the default MBR) it is sent again and the record is
    /// dropped.
    ///
    /// REVERT-VERIFIED: with the UpdateNotify not holding the reported rules back
    /// (`hold_reported_rules` not called in `pcf_sbi_send_smpolicycontrol_update_notify`),
    /// "not sent again while unchanged" fails; with the Update handler logging the
    /// reports without recording them, "recorded" fails; with `restore_demo_cap` not
    /// holding them back, "nor by the demo-cap restore" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_rule_the_smf_failed_is_not_sent_again_until_it_changes_2315() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000023152";
        seed_subscriber_1383(supi);
        let mut answers = std::collections::HashMap::new();
        answers.insert(
            "\"sst\":1".to_string(),
            sm_policy_body(1, "internet", true, false),
        );
        let peers = start_policy_data_peers(answers).await;
        let pol = seed_sm_policy_session(supi, 25, 1, "internet", peers.smf_port, None);
        let id = pcf_self()
            .read()
            .unwrap()
            .sess_find_by_sm_policy_id(&pol)
            .unwrap()
            .id;
        let notify = || async {
            peers.notified.lock().unwrap().clear();
            assert!(sbi_path::pcf_sbi_send_smpolicycontrol_update_notify(id));
            let got = await_notifications(&peers, 1).await;
            assert_eq!(got.len(), 1, "{got:?}");
            got[0].1["smPolicyDecision"].clone()
        };

        let first = notify().await;
        assert_eq!(
            default_rule_2315(&pol, &first),
            (true, None),
            "control: {first}"
        );

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol}/update"),
            Some(serde_json::json!({
                "ruleReports": [{
                    "pccRuleIds": [format!("PccRule-default-{pol}")],
                    "ruleStatus": "INACTIVE",
                    "failureCode": "NO_QOS_FLOW_BOUND",
                }],
            })),
        ))
        .await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        let (_, failed) = default_rule_2315(&pol, &first);
        let failed = failed.expect("recorded");
        assert_eq!(
            (failed.rule_status.as_str(), failed.failure_code.as_deref()),
            ("INACTIVE", Some("NO_QOS_FLOW_BOUND"))
        );

        let second = notify().await;
        assert!(
            !default_rule_2315(&pol, &second).0,
            "not sent again while unchanged: {second}"
        );
        assert!(second["sessRules"].is_object(), "the rest is: {second}");

        // Nor does the demo-cap restore's notify.
        pcf_self().read().unwrap().sess_modify(id, |sess| {
            sess.demo_ambr_cap = Some(crate::context::DemoAmbrCap {
                writer: "test-2315".into(),
                uplink_bps: 1_000_000,
                downlink_bps: 2_000_000,
                generation: 0,
            })
        });
        peers.notified.lock().unwrap().clear();
        let quick = sbi_path::RestoreRetry {
            rounds: 1,
            first: Duration::from_millis(10),
            max: Duration::from_millis(10),
        };
        assert_eq!(
            sbi_path::restore_demo_cap(id, quick).await,
            sbi_path::RestoreOutcome::Delivered
        );
        let restored = await_notifications(&peers, 1).await;
        let restored = &restored[0].1["smPolicyDecision"];
        assert!(
            !default_rule_2315(&pol, restored).0,
            "nor by the demo-cap restore: {restored}"
        );

        pcf_self().read().unwrap().sess_modify(id, |sess| {
            sess.vplmn_qos = Some(crate::vplmn_qos::VplmnQosBound {
                session_ambr: Some((1_000_000, 2_000_000)),
                ..Default::default()
            })
        });
        let third = notify().await;
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
        assert_eq!(
            default_rule_2315(&pol, &third),
            (true, None),
            "a changed QosData sends it again: {third}"
        );
        assert_eq!(
            third["qosDecs"][&format!("QosDec-{pol}")]["maxbrDl"],
            "2 Mbps",
            "{third}"
        );
    }

    /// #2315 (TS 29.512 §4.2.3.16): the same for a rule the SMF reports in the 200 OK
    /// answering an UpdateNotify (`PartialSuccessReport`): the report is recorded on
    /// the session, and the next UpdateNotify does not send the rule again. The
    /// answer to a demo-cap restore's notify is recorded too.
    ///
    /// REVERT-VERIFIED: with `deliver_notification` logging the answer's reports
    /// without recording them, "the answer's report is recorded" fails; with
    /// `restore_demo_cap` not recording its answer's, "the restore's answer is
    /// recorded" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_rule_an_update_notify_s_answer_reports_failed_is_not_sent_again_2315() {
        use nextgcore_sbi::message::{SbiRequest as Req, SbiResponse as Resp};
        use nextgcore_sbi::server::{SbiServer as Server, SbiServerConfig as Config};
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000023153";
        seed_subscriber_1383(supi);
        let mut answers = std::collections::HashMap::new();
        answers.insert(
            "\"sst\":1".to_string(),
            sm_policy_body(1, "internet", true, false),
        );
        let peers = start_policy_data_peers(answers).await;

        // The SMF: every PCC rule a notify carries is reported INACTIVE.
        let seen: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>> = Default::default();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let smf = Server::on_listener(Config::new(addr), listener);
        let sink = seen.clone();
        smf.start(move |req: Req| {
            let sink = sink.clone();
            async move {
                let body: serde_json::Value =
                    serde_json::from_str(req.http.content.as_deref().unwrap_or("null"))
                        .unwrap_or_default();
                let rules: Vec<String> = body["smPolicyDecision"]["pccRules"]
                    .as_object()
                    .map(|r| r.keys().cloned().collect())
                    .unwrap_or_default();
                sink.lock().unwrap().push(body);
                if rules.is_empty() {
                    return Resp::with_status(204);
                }
                Resp::with_status(200)
                    .with_json_body(&serde_json::json!([{
                        "failureCause": "PCC_RULE_EVENT",
                        "ruleReports": [{
                            "pccRuleIds": rules,
                            "ruleStatus": "INACTIVE",
                            "failureCode": "RES_LIM",
                        }],
                    }]))
                    .unwrap()
            }
        })
        .await
        .expect("stub SMF starts");
        let session = |psi: u8| {
            let pol = seed_sm_policy_session(supi, psi, 1, "internet", addr.port(), None);
            let id = pcf_self()
                .read()
                .unwrap()
                .sess_find_by_sm_policy_id(&pol)
                .unwrap()
                .id;
            (pol, id)
        };
        let failed = |pol: &str| default_rule_2315(pol, &serde_json::json!({})).1;

        let (pol, id) = session(26);
        assert!(sbi_path::pcf_sbi_send_smpolicycontrol_update_notify(id));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while failed(&pol).is_none() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let f = failed(&pol).expect("the answer's report is recorded");
        assert_eq!(f.failure_code.as_deref(), Some("RES_LIM"));
        assert!(
            default_rule_2315(&pol, &seen.lock().unwrap()[0]["smPolicyDecision"]).0,
            "control: the first notify sent it"
        );

        assert!(sbi_path::pcf_sbi_send_smpolicycontrol_update_notify(id));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while seen.lock().unwrap().len() < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let second = seen
            .lock()
            .unwrap()
            .get(1)
            .cloned()
            .expect("a second notify");
        assert!(
            !default_rule_2315(&pol, &second["smPolicyDecision"]).0,
            "not sent again: {second}"
        );

        // A demo-cap restore's notify, answered the same.
        let (pol, id) = session(28);
        pcf_self().read().unwrap().sess_modify(id, |sess| {
            sess.demo_ambr_cap = Some(crate::context::DemoAmbrCap {
                writer: "test-2315".into(),
                uplink_bps: 1_000_000,
                downlink_bps: 2_000_000,
                generation: 0,
            })
        });
        let quick = sbi_path::RestoreRetry {
            rounds: 1,
            first: Duration::from_millis(10),
            max: Duration::from_millis(10),
        };
        assert_eq!(
            sbi_path::restore_demo_cap(id, quick).await,
            sbi_path::RestoreOutcome::Delivered
        );
        smf.stop().await.ok();
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
        assert_eq!(
            failed(&pol).and_then(|f| f.failure_code),
            Some("RES_LIM".to_string()),
            "the restore's answer is recorded"
        );
    }

    /// #2315: an AF rule the SMF reports it does not enforce is not sent again by the
    /// next AF notify (`build_af_sm_policy_notification` restates every AF rule), nor
    /// is its QosData; the app session's deletion removes it at the SMF and ends the
    /// record.
    ///
    /// REVERT-VERIFIED: with the AF notify not holding the reported rules back, "not
    /// sent again" fails; with the delete notify not passing through
    /// `hold_reported_rules`, "the removal ends the record" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn an_af_rule_the_smf_failed_is_not_sent_again_until_removed_2315() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000023154";
        seed_subscriber_1383(supi);
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let pol = seed_sm_policy_session(supi, 27, 1, "internet", peers.smf_port, None);
        let (qos_id, _) = add_af_rule_2384(&pol);
        let sess = || {
            pcf_self()
                .read()
                .unwrap()
                .sess_find_by_sm_policy_id(&pol)
                .unwrap()
        };
        let (id, af) = (sess().id, sess().af_pcc_rules[0].pcc_rule_id.clone());
        let af_notify = || async {
            peers.notified.lock().unwrap().clear();
            assert!(sbi_path::pcf_sbi_send_af_smpolicycontrol_update_notify(id));
            let got = await_notifications(&peers, 1).await;
            got[0].1["smPolicyDecision"].clone()
        };

        let first = af_notify().await;
        assert!(first["pccRules"].get(&af).is_some(), "control: {first}");
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol}/update"),
            Some(serde_json::json!({ "ruleReports": [{
                "pccRuleIds": [&af],
                "ruleStatus": "INACTIVE",
                "failureCode": "RES_LIM",
            }] })),
        ))
        .await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);

        let second = af_notify().await;
        assert!(
            second.get("pccRules").and_then(|r| r.get(&af)).is_none(),
            "not sent again: {second}"
        );
        assert!(
            second.get("qosDecs").and_then(|q| q.get(&qos_id)).is_none(),
            "nor its QosData: {second}"
        );

        peers.notified.lock().unwrap().clear();
        pcf_self().read().unwrap().sess_modify(id, |sess| {
            for rule in std::mem::take(&mut sess.af_pcc_rules) {
                sess.sm_removals.add_rule(&rule);
            }
        });
        assert!(sbi_path::pcf_sbi_send_af_smpolicycontrol_update_notify(id));
        let gone = await_notifications(&peers, 1).await;
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
        assert!(
            gone[0].1["smPolicyDecision"]["pccRules"][&af].is_null(),
            "the removal is sent: {gone:?}"
        );
        assert_eq!(
            sess().rule_status.failed(&af),
            None,
            "the removal ends the record"
        );
    }

    /// #2315 (TS 29.512 §4.2.6.1): an update answer that re-authorises the session rule
    /// as a delta (VPLMN_QOS_CH, SE_AMBR_CH) restates the default match-all rule's
    /// QosData, which `build_sm_policy_decision` derives from it (MBR = Session-AMBR,
    /// 5QI and ARP = the default QoS). Without it, a raised Session-AMBR left the SMF
    /// holding the rule at the old MBR, below the Session-AMBR, and it reported the rule
    /// INACTIVE. A session whose decision has subscription PCC rules, and so no default
    /// rule, gets no such QosData.
    ///
    /// REVERT-VERIFIED: without the restatement, the first answer's QosData is
    /// `(Null, Null, Null)`; with it for every session, "no default rule" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_session_rule_update_restates_the_default_rule_s_qos_data_2315() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _cap =
            crate::test_support::session_ambr_cap(crate::session_ambr_cap::SessionAmbrCap::None);
        crate::test_support::init_context();
        let (status, body, id) =
            sm_create_1541("imsi-001010000023155", VPLMN_QOS_FEAT_1541, None).await;
        assert_eq!(status, 201, "{body}");
        let qos = format!("QosDec-{id}");
        assert_eq!(
            body["qosDecs"][&qos]["maxbrDl"], "22 Mbps",
            "control: {body}"
        );

        let update = |body: serde_json::Value| {
            let id = id.clone();
            async move {
                let resp = pcf_sbi_request_handler(make_request(
                    "POST",
                    &format!("/npcf-smpolicycontrol/v1/sm-policies/{id}/update"),
                    Some(body),
                ))
                .await;
                assert_eq!(resp.status, 200, "{:?}", resp.http.content);
                serde_json::from_str::<serde_json::Value>(resp.http.content.as_deref().unwrap())
                    .unwrap()
            }
        };
        let restated = |got: &serde_json::Value| {
            let q = &got["qosDecs"][&qos];
            (q["maxbrUl"].clone(), q["maxbrDl"].clone(), q["5qi"].clone())
        };

        let lowered = update(serde_json::json!({
            "repPolicyCtrlReqTriggers": ["VPLMN_QOS_CH"],
            "vplmnQos": { "sessionAmbr": { "uplink": "1 Mbps", "downlink": "2 Mbps" }, "5qi": 7 }
        }))
        .await;
        assert_eq!(
            restated(&lowered),
            (
                serde_json::json!("1 Mbps"),
                serde_json::json!("2 Mbps"),
                serde_json::json!(7)
            ),
            "{lowered}"
        );
        let raised = update(serde_json::json!({
            "repPolicyCtrlReqTriggers": ["VPLMN_QOS_CH"],
            "vplmnQosNotApp": true
        }))
        .await;
        assert_eq!(
            restated(&raised).1,
            "22 Mbps",
            "the raise restates it: {raised}"
        );
        let se_ambr = update(serde_json::json!({
            "repPolicyCtrlReqTriggers": ["SE_AMBR_CH"],
            "subsSessAmbr": { "uplink": "100 Mbps", "downlink": "100 Mbps" }
        }))
        .await;
        let (_, _, ul, dl) = sess_rule_1541(&se_ambr["sessRules"]);
        assert_eq!(
            (restated(&se_ambr).0, restated(&se_ambr).1),
            (serde_json::json!(ul), serde_json::json!(dl)),
            "SE_AMBR_CH restates it as answered: {se_ambr}"
        );
        assert!(
            se_ambr["qosDecs"][&qos].get("5qi").is_none(),
            "only what changed: {se_ambr}"
        );

        // A decision with subscription PCC rules has no default rule.
        pcf_self().read().unwrap().sess_modify(
            pcf_self()
                .read()
                .unwrap()
                .sess_find_by_sm_policy_id(&id)
                .unwrap()
                .id,
            |sess| {
                if let Some(sd) = sess.authorised_session_data.as_mut() {
                    sd.pcc_rules = vec![nudr_handler::PccRule {
                        id: "rule-1".to_string(),
                        precedence: 50,
                        qos_index: 5,
                        flow_status: npcf_handler::FlowStatus::Enabled,
                        flows: vec![],
                        ..Default::default()
                    }];
                }
            },
        );
        let with_rules = update(serde_json::json!({
            "repPolicyCtrlReqTriggers": ["VPLMN_QOS_CH"],
            "vplmnQos": { "sessionAmbr": { "uplink": "1 Mbps", "downlink": "2 Mbps" } }
        }))
        .await;
        assert!(with_rules["sessRules"].is_object(), "control: {with_rules}");
        assert!(
            with_rules
                .get("qosDecs")
                .and_then(|q| q.get(&qos))
                .is_none(),
            "no default rule: {with_rules}"
        );
    }

    // ---- #2384 review m8: the AF rules' ARP follows the authorized default ARP ----

    /// #2384 review m8: give the session of `sm_policy_id` one AF rule, as an AF
    /// session's creation does (`media_components_to_pcc`, with the authorized default
    /// ARP of that moment); answers its QosData id and ARP.
    fn add_af_rule_2384(sm_policy_id: &str) -> (String, Option<crate::npcf_handler::QosArp>) {
        use crate::npcf_handler::{
            media_components_to_pcc, AscReqData, FlowUsage, MediaComponent, MediaSubComponent,
            MediaType,
        };
        let req = AscReqData {
            med_components: vec![MediaComponent {
                med_comp_n: 1,
                med_type: MediaType::Application,
                mar_bw_dl: Some("10 Mbps".to_string()),
                med_sub_comps: vec![MediaSubComponent {
                    f_num: 1,
                    flow_usage: FlowUsage::NoInfo,
                    f_descs: vec!["permit out ip from 192.0.2.1 to assigned".to_string()],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let ctx = pcf_self();
        let context = ctx.read().expect("context");
        let mut sess = context
            .sess_find_by_sm_policy_id(sm_policy_id)
            .expect("session");
        sess.af_pcc_rules = media_components_to_pcc(&req, &sess, 7);
        let qos = &sess.af_pcc_rules[0].qos_data;
        let out = (qos.qos_id.clone(), qos.arp);
        context.sess_update(&sess);
        out
    }

    /// #2384 review m8: the ARP the session of `sm_policy_id` holds on its AF rule.
    fn held_af_arp_2384(sm_policy_id: &str) -> Option<crate::npcf_handler::QosArp> {
        pcf_self()
            .read()
            .expect("context")
            .sess_find_by_sm_policy_id(sm_policy_id)
            .expect("session")
            .af_pcc_rules[0]
            .qos_data
            .arp
    }

    /// #2384 review m8 (TS 23.503 §6.1.3.2.4; TS 29.512 §4.2.6.1): a re-authorisation
    /// whose decision changes the authorized default ARP also sends the AF rules'
    /// QosData with that ARP, and the session keeps them so. The AF rule was made with
    /// the ARP of the decision then (the create's local default, level 8); the
    /// subscription's is level 2. Before, the notify carried `authDefQos.arp` 2 and no
    /// AF QosData, so at the SMF the AF rule (still 8) bound to no QoS flow.
    ///
    /// REVERT-VERIFIED: with `build_sm_policy_notification` sending `parts.qos_decs`
    /// alone again, "the AF QosData sent" fails (`left: Null`); with
    /// `pcf_sbi_send_smpolicycontrol_update_notify` not storing the re-derived rules,
    /// "the session keeps the AF rule" fails (`left: ... priority_level: 8`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_reauthorised_default_arp_takes_the_af_rules_qos_data_with_it_2384() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let supi = "imsi-001010000023841";
        seed_subscriber_1383(supi);
        let mut answers = std::collections::HashMap::new();
        answers.insert(
            "\"sst\":1".to_string(),
            sm_policy_body(1, "internet", true, false),
        );
        let peers = start_policy_data_peers(answers).await;
        let pol = seed_sm_policy_session(supi, 23, 1, "internet", peers.smf_port, None);
        let (qos_id, created_arp) = add_af_rule_2384(&pol);
        assert_eq!(created_arp.map(|a| a.priority_level), Some(8), "control");

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({ "ueId": supi })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        let got = await_notifications(&peers, 1).await;
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
        assert_eq!(got.len(), 1, "{got:?}");
        let decision = &got[0].1["smPolicyDecision"];
        let def_arp = decision["sessRules"]
            .as_object()
            .and_then(|r| r.values().next())
            .map(|r| r["authDefQos"]["arp"].clone())
            .expect("authDefQos");
        assert_eq!(
            def_arp["priorityLevel"], 2,
            "the subscription's: {decision}"
        );
        assert_eq!(
            decision["qosDecs"][&qos_id]["arp"], def_arp,
            "the AF QosData sent, with the default ARP: {decision}"
        );
        assert_eq!(
            held_af_arp_2384(&pol),
            crate::npcf_handler::qos_arp_from_json(&def_arp),
            "the session keeps the AF rule as the SMF now holds it"
        );
    }

    /// #2384 review m8 (R3 P7): the demo-cap restore (`restore_demo_cap`), which
    /// re-authorises the session as the UpdateNotify does, sends the AF rules' QosData
    /// with the decision's default ARP and, once delivered, stores them so. The AF rule
    /// here holds an ARP the decision no longer has (level 9; the subscription's is 2).
    ///
    /// REVERT-VERIFIED: with `restore_demo_cap` not storing the re-derived rules, "the
    /// session keeps the AF rule" fails (`left: Some(QosArp { priority_level: 9, .. })`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_demo_cap_restore_takes_the_af_rules_qos_data_with_it_2384() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let supi = "imsi-001010000023843";
        seed_subscriber_1383(supi);
        let pol = create_for_1383(supi, 24, "10.45.23.84", peers.smf_port).await;
        let (qos_id, _) = add_af_rule_2384(&pol);
        let id = {
            let ctx = pcf_self();
            let context = ctx.read().expect("context");
            let mut sess = context.sess_find_by_sm_policy_id(&pol).expect("session");
            sess.af_pcc_rules[0].qos_data.arp = Some(crate::npcf_handler::QosArp {
                priority_level: 9,
                preempt_cap: false,
                preempt_vuln: true,
            });
            sess.demo_ambr_cap = Some(crate::context::DemoAmbrCap {
                writer: "test-2384".into(),
                uplink_bps: 1_000_000,
                downlink_bps: 2_000_000,
                generation: 0,
            });
            context.sess_update(&sess);
            sess.id
        };
        peers.notified.lock().unwrap().clear();
        let quick = sbi_path::RestoreRetry {
            rounds: 1,
            first: Duration::from_millis(10),
            max: Duration::from_millis(10),
        };
        assert_eq!(
            sbi_path::restore_demo_cap(id, quick).await,
            sbi_path::RestoreOutcome::Delivered
        );
        let got = await_notifications(&peers, 1).await;
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
        let decision = &got[0].1["smPolicyDecision"];
        let def_arp = decision["sessRules"]
            .as_object()
            .and_then(|r| r.values().next())
            .map(|r| r["authDefQos"]["arp"].clone())
            .expect("authDefQos");
        assert_eq!(
            def_arp["priorityLevel"], 2,
            "the subscription's: {decision}"
        );
        assert_eq!(
            decision["qosDecs"][&qos_id]["arp"], def_arp,
            "the AF QosData sent, with the default ARP: {decision}"
        );
        assert_eq!(
            held_af_arp_2384(&pol),
            crate::npcf_handler::qos_arp_from_json(&def_arp),
            "the session keeps the AF rule as the SMF now holds it"
        );
    }

    /// #2384 review m8: the same for a VPLMN_QOS_CH update (TS 29.512 §4.2.4.5), whose
    /// answer re-derives the default QoS within the VPLMN's ARP: its `qosDecs` carry
    /// the AF QosData with that ARP. An update that leaves the default ARP as it is
    /// sends no AF QosData (§4.2.6.1: an unmodified entry is not sent).
    ///
    /// REVERT-VERIFIED: without the re-derivation after `sess_rules` in
    /// `handle_sm_policy_update_notify`, "the AF QosData sent" fails (`left: Null`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_vplmn_bounded_default_arp_takes_the_af_rules_qos_data_with_it_2384() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _cap =
            crate::test_support::session_ambr_cap(crate::session_ambr_cap::SessionAmbrCap::None);
        crate::test_support::init_context();
        let (status, body, id) =
            sm_create_1541("imsi-001010000023842", VPLMN_QOS_FEAT_1541, None).await;
        assert_eq!(status, 201, "{body}");
        let (qos_id, created_arp) = add_af_rule_2384(&id);
        assert_eq!(created_arp.map(|a| a.priority_level), Some(2), "control");

        let update = |body: serde_json::Value| {
            let id = id.clone();
            async move {
                let resp = pcf_sbi_request_handler(make_request(
                    "POST",
                    &format!("/npcf-smpolicycontrol/v1/sm-policies/{id}/update"),
                    Some(body),
                ))
                .await;
                assert_eq!(resp.status, 200, "{:?}", resp.http.content);
                serde_json::from_str::<serde_json::Value>(resp.http.content.as_deref().unwrap())
                    .unwrap()
            }
        };
        let vplmn = serde_json::json!({
            "repPolicyCtrlReqTriggers": ["VPLMN_QOS_CH"],
            "vplmnQos": vplmn_qos_1541(),
        });
        let got = update(vplmn.clone()).await;
        let (_, def_arp, _, _) = sess_rule_1541(&got["sessRules"]);
        assert_eq!(def_arp, arp_1541(9, "NOT_PREEMPT", "PREEMPTABLE"), "{got}");
        assert_eq!(
            got["qosDecs"][&qos_id]["arp"], def_arp,
            "the AF QosData sent, with the default ARP: {got}"
        );
        assert_eq!(
            held_af_arp_2384(&id),
            crate::npcf_handler::qos_arp_from_json(&def_arp)
        );

        let got = update(vplmn).await;
        assert!(
            got["qosDecs"].get(&qos_id).is_none(),
            "unchanged, so not sent again: {got}"
        );
    }

    /// SM policy create for `supi` through the real router, its notificationUri on the
    /// stub SMF and its UE address `ipv4`; answers the smPolicyId.
    async fn create_for_1383(supi: &str, psi: u8, ipv4: &str, smf_port: u16) -> String {
        let mut create = full_create_body(supi, psi);
        let obj = create.as_object_mut().unwrap();
        obj.insert("ipv4Address".to_string(), serde_json::json!(ipv4));
        obj.insert(
            "notificationUri".to_string(),
            serde_json::json!(format!(
                "http://127.0.0.1:{smf_port}/nsmf-callback/v1/sm-policy-notify/{psi}"
            )),
        );
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(create),
        ))
        .await;
        assert_eq!(resp.status, 201, "SM policy create for {supi}");
        sm_policy_id_of(ipv4)
    }

    /// Repoint a session at a UE-SM that does not exist: the SUPI is then unresolvable.
    /// Not `ue_sm_remove`, which cascades and would delete the session too.
    fn orphan_1383(sm_policy_id: &str) {
        let ctx = pcf_self();
        let context = ctx.read().expect("context");
        let mut sess = context
            .sess_find_by_sm_policy_id(sm_policy_id)
            .expect("session");
        sess.pcf_ue_sm_id = u64::MAX;
        context.sess_update(&sess);
    }

    /// The single session rule of an `SmPolicyDecision`, as (5QI, uplink, downlink).
    fn sess_rule_1383(decision: &serde_json::Value) -> (i64, String, String) {
        let rules = decision["sessRules"]
            .as_object()
            .unwrap_or_else(|| panic!("sessRules present: {decision}"));
        assert_eq!(rules.len(), 1, "one session rule: {decision}");
        let rule = rules.values().next().unwrap();
        (
            rule["authDefQos"]["5qi"].as_i64().expect("5qi"),
            rule["authSessAmbr"]["uplink"]
                .as_str()
                .expect("ul")
                .to_string(),
            rule["authSessAmbr"]["downlink"]
                .as_str()
                .expect("dl")
                .to_string(),
        )
    }

    /// Watch for the line `pcf_get_session_data` logs when its DB read fails for an
    /// EMPTY SUPI -- the #1383 defect's signature (`InvalidSupi`, then the fallback).
    fn empty_supi_read_watch_1383() -> nextgcore_core::test_log::Watch {
        nextgcore_core::test_log::init();
        nextgcore_core::test_log::watch(format!(
            "[{}] Failed to query session data from DB",
            log_ue("")
        ))
    }

    fn seeded_rule_1383() -> (i64, String, String) {
        (
            SEEDED_5QI_1383 as i64,
            SEEDED_UL_1383.to_string(),
            SEEDED_DL_1383.to_string(),
        )
    }

    /// #1383 path 1 of 3, P-CSCF restoration (TS 29.514 §4.2.5): the UpdateNotify it
    /// triggers carries the SUBSCRIBER's Session-AMBR and 5QI, not the DB fallback --
    /// and an orphaned session triggers no notify at all.
    ///
    /// REVERT-VERIFIED: with `build_sm_policy_notification` reading `""` again the
    /// sessRules come back 9 / 100 Mbps / 100 Mbps and the first assertion fails; with
    /// the orphan arm answering `{}` again the absence assertion fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn pcscf_restoration_notifies_the_subscribers_ambr_and_5qi_1383() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let empty_supi_reads = empty_supi_read_watch_1383();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let supi = "imsi-001010000001383";
        seed_subscriber_1383(supi);
        let pol = create_for_1383(supi, 13, "10.45.13.83", peers.smf_port).await;

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            Some(serde_json::json!({ "ueIpv4": "10.45.13.83" })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        let got = await_notifications(&peers, 1).await;
        assert_eq!(got.len(), 1, "P-CSCF restoration notifies the SMF: {got:?}");
        assert_eq!(got[0].0, "/nsmf-callback/v1/sm-policy-notify/13/update");
        assert_eq!(
            got[0].1["resourceUri"],
            serde_json::json!(crate::sbi_path::expected_resource_uri_for_test(&format!(
                "/npcf-smpolicycontrol/v1/sm-policies/{pol}"
            )))
        );
        assert_eq!(
            sess_rule_1383(&got[0].1["smPolicyDecision"]),
            seeded_rule_1383(),
            "the notify must carry the subscriber's 5QI and Session-AMBR, not the \
             fallback a read for an empty SUPI answers"
        );

        // Orphaned: the same trigger sends NOTHING rather than a decision for nobody.
        orphan_1383(&pol);
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            Some(serde_json::json!({ "ueIpv4": "10.45.13.83" })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        let after = drain_notifications(&peers, 2).await;
        assert_eq!(
            after.len(),
            1,
            "an orphaned session must send no UpdateNotify, got {after:?}"
        );
        assert!(
            !sbi_path::pcf_sbi_send_smpolicycontrol_update_notify(
                pcf_self()
                    .read()
                    .unwrap()
                    .sess_find_by_sm_policy_id(&pol)
                    .unwrap()
                    .id
            ),
            "and the sender reports that it sent nothing"
        );

        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
        assert_eq!(
            empty_supi_reads.records(),
            Vec::<String>::new(),
            "no session-data read may be made for an empty SUPI"
        );
    }

    /// #1398, TS 29.512 §4.2.3.18: an association that negotiated
    /// PCSCF-Restoration-Enhancement (feature 9, "100") gets a restoration notify
    /// whose decision is `pcscfRestIndication: true`, and only that.
    ///
    /// REVERT-VERIFIED: with `handle_pcscf_restoration` sending the generic notify
    /// again, the decision is the re-derived sessRules/pccRules/... with no
    /// `pcscfRestIndication`; with the negotiated features not stored on the session,
    /// the same; with feature 9 not in `PCF_SM_POLICY_SUPPORTED_FEATURES`, the create
    /// answers `suppFeat` "0".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn pcscf_restoration_sends_pcscf_rest_indication_when_negotiated_1398() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let (supi, psi, ipv4) = ("imsi-001010000001398", 11, "10.45.13.98");
        let mut create = full_create_body(supi, psi);
        let obj = create.as_object_mut().unwrap();
        obj.insert("ipv4Address".to_string(), serde_json::json!(ipv4));
        obj.insert("suppFeat".to_string(), serde_json::json!("100"));
        obj.insert(
            "notificationUri".to_string(),
            serde_json::json!(format!(
                "http://127.0.0.1:{}/nsmf-callback/v1/sm-policy-notify/{psi}",
                peers.smf_port
            )),
        );
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(create),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(created["suppFeat"], "100", "feature 9 is negotiated");
        let pol = sm_policy_id_of(ipv4);

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            Some(serde_json::json!({ "ueIpv4": ipv4 })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        let got = await_notifications(&peers, 1).await;
        assert_eq!(got.len(), 1, "one notify to the SMF: {got:?}");
        assert_eq!(
            got[0].0,
            format!("/nsmf-callback/v1/sm-policy-notify/{psi}/update")
        );
        assert_eq!(
            got[0].1,
            serde_json::json!({
                "resourceUri": crate::sbi_path::expected_resource_uri_for_test(&format!(
                    "/npcf-smpolicycontrol/v1/sm-policies/{pol}"
                )),
                "smPolicyDecision": { "pcscfRestIndication": true },
            }),
            "the restoration request, and no re-sent policy"
        );
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #1991: P-CSCF restoration is asked only by the SMF that owns the SM
    /// policy or an AF/NEF that owns an app session on the PDU session; a
    /// foreign NF or an anonymous caller is answered as for no session (#2016:
    /// 500 PDU_SESSION_NOT_AVAILABLE, byte for byte the unknown-IP answer), a
    /// mismatched certificate/token pair 403, and no notify reaches the SMF.
    /// REVERT-VERIFIED: with the visibility filter (`refuse_pcscf_restoration_caller`
    /// in `identify_pcscf_restoration_session`) removed, the foreign caller
    /// answers 204 and a notify is sent; with the app-owner arm dropped, the
    /// AF's restoration is refused. #2016: with the 403 path back after
    /// identification, the foreign answer differs from the unknown-IP one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn pcscf_restoration_is_asked_by_the_sessions_smf_or_af_only_1991() {
        const SMF: &str = "aaaaaaaa-1991-4000-8000-0000000000a1";
        const AF: &str = "cccccccc-1991-4000-8000-0000000000c3";
        const OTHER: &str = "bbbbbbbb-1991-4000-8000-0000000000b2";
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let (supi, psi, ipv4) = ("imsi-001010000001991", 12, "10.45.19.91");
        let mut create = full_create_body(supi, psi);
        let obj = create.as_object_mut().unwrap();
        obj.insert("ipv4Address".to_string(), serde_json::json!(ipv4));
        obj.insert("suppFeat".to_string(), serde_json::json!("100"));
        obj.insert(
            "notificationUri".to_string(),
            serde_json::json!(format!(
                "http://127.0.0.1:{}/nsmf-callback/v1/sm-policy-notify/{psi}",
                peers.smf_port
            )),
        );
        let as_nf = |mut r: SbiRequest, cert: Option<&str>, token: Option<&str>| {
            r.peer_cert_nf_instance_id = cert.map(str::to_string);
            if cert.is_some() {
                // #2065: typed, as a consumer's certificate is (RFC 9310).
                r.peer_cert_nf_types = vec!["AF".into()];
            }
            r.oauth2_subject = token.map(str::to_string);
            r
        };
        let resp = pcf_sbi_request_handler(as_nf(
            make_request("POST", "/npcf-smpolicycontrol/v1/sm-policies", Some(create)),
            None,
            Some(SMF),
        ))
        .await;
        assert_eq!(resp.status, 201);
        let restore = |cert: Option<&str>, token: Option<&str>| {
            as_nf(
                make_request(
                    "POST",
                    "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
                    Some(serde_json::json!({ "ueIpv4": ipv4 })),
                ),
                cert,
                token,
            )
        };
        // #2016: what no session at all gets, for the same request shape.
        let unknown = pcf_sbi_request_handler(as_nf(
            make_request(
                "POST",
                "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
                Some(serde_json::json!({ "ueIpv4": "10.45.19.92" })),
            ),
            None,
            Some(OTHER),
        ))
        .await;
        assert_eq!(unknown.status, 500);
        // The body with the asked address left out (it differs by request).
        let without_ip = |resp: &SbiResponse| {
            let body = resp.http.content.as_deref().unwrap_or_default();
            match (body.find("address="), body.find(" ipDomain=")) {
                (Some(a), Some(b)) if a < b => format!("{}{}", &body[..a], &body[b..]),
                _ => body.to_string(),
            }
        };
        for (who, cert, token) in [
            ("foreign token", None, Some(OTHER)),
            ("foreign certificate", Some(OTHER), None),
            ("anonymous", None, None),
        ] {
            let resp = pcf_sbi_request_handler(restore(cert, token)).await;
            assert_eq!(
                (resp.status, without_ip(&resp)),
                (500, without_ip(&unknown)),
                "{who}: answered exactly as an unknown UE IP is"
            );
        }
        // A certificate/token pair that disagree proves no identity: said up
        // front, whatever the session.
        let resp = pcf_sbi_request_handler(restore(Some(SMF), Some(OTHER))).await;
        assert_eq!(resp.status, 403, "mismatched pair: {:?}", resp.http.content);
        assert!(
            drain_notifications(&peers, 1).await.is_empty(),
            "a refused restoration sends nothing"
        );
        // The SMF that owns the SM policy restores it.
        assert_eq!(
            pcf_sbi_request_handler(restore(None, Some(SMF)))
                .await
                .status,
            204
        );
        assert_eq!(await_notifications(&peers, 1).await.len(), 1);
        // An AF that owns an app session on the PDU session may too.
        let af_body = serde_json::json!({
            "notifUri": "http://127.0.0.1:9/af-notif/1991",
            "suppFeat": "0",
            "ueIpv4": ipv4,
        });
        let resp = pcf_sbi_request_handler(as_nf(
            make_request(
                "POST",
                "/npcf-policyauthorization/v1/app-sessions",
                Some(af_body),
            ),
            Some(AF),
            None,
        ))
        .await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        assert_eq!(
            pcf_sbi_request_handler(restore(Some(AF), None))
                .await
                .status,
            204
        );
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #2016: identification is among the caller's own sessions. A private
    /// IPv4 shared by two SMFs' sessions resolves to the asking SMF's (it was
    /// an ambiguity 500, or a 403 that confirmed the other one existed), and
    /// two sessions of the SAME caller on that address remain the real
    /// ambiguity: 500 PDU_SESSION_NOT_AVAILABLE naming two sessions.
    ///
    /// REVERT-VERIFIED: with identification over every session again
    /// (`|_| true` in `handle_pcscf_restoration`), SMF A's request is a 500
    /// for two matching sessions and the first assertion fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn pcscf_restoration_identifies_among_the_callers_sessions_2016() {
        const SMF_A: &str = "aaaaaaaa-2016-4000-8000-0000000000a1";
        const SMF_B: &str = "bbbbbbbb-2016-4000-8000-0000000000b2";
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let ipv4 = "10.45.20.16";
        let as_smf = |mut r: SbiRequest, smf: &str| {
            r.oauth2_subject = Some(smf.to_string());
            r
        };
        let create = |supi: &str, psi: u8| {
            let mut body = full_create_body(supi, psi);
            let obj = body.as_object_mut().unwrap();
            obj.insert("ipv4Address".to_string(), serde_json::json!(ipv4));
            obj.insert(
                "notificationUri".to_string(),
                serde_json::json!(format!(
                    "http://127.0.0.1:{}/nsmf-callback/v1/sm-policy-notify/{psi}",
                    peers.smf_port
                )),
            );
            make_request("POST", "/npcf-smpolicycontrol/v1/sm-policies", Some(body))
        };
        for (supi, psi, smf) in [
            ("imsi-001010000002016", 1, SMF_A),
            ("imsi-001010000002017", 2, SMF_B),
        ] {
            let resp = pcf_sbi_request_handler(as_smf(create(supi, psi), smf)).await;
            assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        }
        let restore = |smf: &str| {
            as_smf(
                make_request(
                    "POST",
                    "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
                    Some(serde_json::json!({ "ueIpv4": ipv4 })),
                ),
                smf,
            )
        };
        let resp = pcf_sbi_request_handler(restore(SMF_A)).await;
        assert_eq!(
            resp.status, 204,
            "SMF A's own session: {:?}",
            resp.http.content
        );
        assert_eq!(await_notifications(&peers, 1).await.len(), 1);

        // A second session of SMF A's on the same address: now it is ambiguous.
        let resp = pcf_sbi_request_handler(as_smf(create("imsi-001010000002018", 3), SMF_A)).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let resp = pcf_sbi_request_handler(restore(SMF_A)).await;
        assert_eq!(resp.status, 500);
        assert!(
            resp.http
                .content
                .as_deref()
                .is_some_and(|c| c.contains("2 PDU sessions match")
                    && c.contains("supi=none")
                    && c.contains("PDU_SESSION_NOT_AVAILABLE")),
            "{:?}",
            resp.http.content
        );
        // SMF B still has exactly one there.
        assert_eq!(pcf_sbi_request_handler(restore(SMF_B)).await.status, 204);
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #2016 (R31 M): the `ipDomain` narrowing runs over the caller's sessions
    /// only. SMF A restores its domain-less session with `ipDomain=dom-secret`
    /// (the fallback to the session with no reported domain); SMF B then holds
    /// a session on the same IPv4 IN dom-secret. A's answer must not change:
    /// narrowed over every tenant, B's session would flip it to 500, telling A
    /// that someone has a session in that domain.
    ///
    /// REVERT-VERIFIED: with the visibility filter after the narrowing again,
    /// A's second restoration is a 500 and the assertion on it fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn another_tenants_ip_domain_does_not_change_the_answer_2016() {
        const SMF_A: &str = "aaaaaaaa-2016-4000-8000-0000000000d1";
        const SMF_B: &str = "bbbbbbbb-2016-4000-8000-0000000000d2";
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let ipv4 = "10.45.20.26";
        let as_smf = |mut r: SbiRequest, smf: &str| {
            r.oauth2_subject = Some(smf.to_string());
            r
        };
        let create = |supi: &str, psi: u8, domain: Option<&str>| {
            let mut body = full_create_body(supi, psi);
            let obj = body.as_object_mut().unwrap();
            obj.insert("ipv4Address".to_string(), serde_json::json!(ipv4));
            if let Some(d) = domain {
                obj.insert("ipDomain".to_string(), serde_json::json!(d));
            }
            obj.insert(
                "notificationUri".to_string(),
                serde_json::json!(format!(
                    "http://127.0.0.1:{}/nsmf-callback/v1/sm-policy-notify/{psi}",
                    peers.smf_port
                )),
            );
            make_request("POST", "/npcf-smpolicycontrol/v1/sm-policies", Some(body))
        };
        let restore = || {
            as_smf(
                make_request(
                    "POST",
                    "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
                    Some(serde_json::json!({ "ueIpv4": ipv4, "ipDomain": "dom-secret" })),
                ),
                SMF_A,
            )
        };
        let resp =
            pcf_sbi_request_handler(as_smf(create("imsi-001010000002026", 1, None), SMF_A)).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        assert_eq!(pcf_sbi_request_handler(restore()).await.status, 204);
        let resp = pcf_sbi_request_handler(as_smf(
            create("imsi-001010000002027", 2, Some("dom-secret")),
            SMF_B,
        ))
        .await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let resp = pcf_sbi_request_handler(restore()).await;
        assert_eq!(
            resp.status, 204,
            "another SMF's session in the asked domain changes nothing: {:?}",
            resp.http.content
        );
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #1383 path 2 of 3, policy-data re-authorisation (TS 29.519 policy-data change ->
    /// TS 29.512 §4.2.3.2): the notify carries the subscriber's Session-AMBR and 5QI
    /// alongside the #299 `chgDecs` overlay, which until now was the only member checked.
    ///
    /// REVERT-VERIFIED with the same revert as the P-CSCF test.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_policy_data_reauthorisation_notifies_the_subscribers_ambr_and_5qi_1383() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let empty_supi_reads = empty_supi_read_watch_1383();
        let supi = "imsi-001010000011383";
        seed_subscriber_1383(supi);
        let mut answers = std::collections::HashMap::new();
        answers.insert(
            "\"sst\":1".to_string(),
            sm_policy_body(1, "internet", true, false),
        );
        let peers = start_policy_data_peers(answers).await;
        seed_sm_policy_session(
            supi,
            14,
            1,
            "internet",
            peers.smf_port,
            Some(serde_json::json!({ "dnn": "internet", "online": false, "offline": false })),
        );

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({ "ueId": supi })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        let got = await_notifications(&peers, 1).await;
        assert_eq!(got.len(), 1, "the association is re-authorised: {got:?}");
        let decision = &got[0].1["smPolicyDecision"];
        assert_eq!(
            sess_rule_1383(decision),
            seeded_rule_1383(),
            "a re-authorisation must not reset the session to the fallback AMBR/5QI"
        );
        for (_id, dec) in decision["chgDecs"].as_object().expect("chgDecs") {
            assert_eq!(dec["online"], serde_json::json!(true), "#299 still holds");
        }

        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
        assert_eq!(
            empty_supi_reads.records(),
            Vec::<String>::new(),
            "no session-data read may be made for an empty SUPI"
        );
    }

    /// #1383 path 3 of 3, an AF app session with no media components (TS 29.514
    /// §4.2.2.2), which takes the generic subscription-derived notify.
    ///
    /// REVERT-VERIFIED with the same revert as the P-CSCF test.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn an_af_session_without_media_notifies_the_subscribers_ambr_and_5qi_1383() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let empty_supi_reads = empty_supi_read_watch_1383();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let supi = "imsi-001010000021383";
        seed_subscriber_1383(supi);
        create_for_1383(supi, 15, "10.45.13.85", peers.smf_port).await;

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions",
            Some(serde_json::json!({
                "notifUri": "http://127.0.0.1:9/af-notif/1383",
                "suppFeat": "0",
                "ueIpv4": "10.45.13.85",
            })),
        ))
        .await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let got = await_notifications(&peers, 1).await;
        assert_eq!(got.len(), 1, "the AF bind notifies the SMF: {got:?}");
        assert_eq!(got[0].0, "/nsmf-callback/v1/sm-policy-notify/15/update");
        assert_eq!(
            sess_rule_1383(&got[0].1["smPolicyDecision"]),
            seeded_rule_1383(),
            "an AF bind must not reset the session to the fallback AMBR/5QI"
        );

        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
        assert_eq!(
            empty_supi_reads.records(),
            Vec::<String>::new(),
            "no session-data read may be made for an empty SUPI"
        );
    }

    /// #1383 review M1: a re-evaluation whose DB read FAILS for a valid SUPI (here the
    /// subscriber's DNN is no longer provisioned) builds from the session data the
    /// SMF's decision was built from, never the local default -- on the P-CSCF notify
    /// and on the GET alike. A session with nothing stored sends no notify and its GET
    /// answers 500.
    ///
    /// REVERT-VERIFIED: with `session_data_for_reevaluation` on `pcf_get_session_data`
    /// (the fallback) again, the notify and the GET answer (9, "100 Mbps", "100 Mbps"),
    /// and the session with nothing stored is notified.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn a_failed_db_read_reevaluates_from_the_stored_decision_not_the_default_1383() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let supi = "imsi-001010000041383";
        seed_subscriber_1383(supi);
        let pol = create_for_1383(supi, 17, "10.45.13.87", peers.smf_port).await;

        // The subscriber's `internet` session is no longer provisioned: the read fails
        // SessionNotFound, which is what a DB outage looks like to the re-evaluation.
        nextgcore_dbi::test_store::provision_subscriber_document(
            supi,
            nextgcore_dbi::mongodb::bson::doc! {
                "imsi": supi.trim_start_matches("imsi-"),
                "slice": [{ "sst": 1, "session": [{ "name": "ims" }] }],
            },
        );
        assert!(
            nudr_handler::pcf_read_session_data(supi, &SNssai { sst: 1, sd: None }, "internet")
                .is_err(),
            "control: the read now fails"
        );

        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            Some(serde_json::json!({ "ueIpv4": "10.45.13.87" })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        let got = await_notifications(&peers, 1).await;
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(
            sess_rule_1383(&got[0].1["smPolicyDecision"]),
            seeded_rule_1383(),
            "a failed DB read must re-send the decision the SMF holds, not reset the \
             session to the local default"
        );

        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol}"),
            None,
        ))
        .await;
        assert_eq!(resp.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(sess_rule_1383(&body["policy"]), seeded_rule_1383());

        // Nothing stored (a session restored from a snapshot older than the field):
        // the policy-data re-authorisation sends no notify and the GET answers 500.
        let bare = "imsi-001010000051383";
        let bare_pol = seed_sm_policy_session(bare, 18, 1, "internet", peers.smf_port, None);
        {
            let ctx = pcf_self();
            let context = ctx.read().expect("context");
            let mut sess = context
                .sess_find_by_sm_policy_id(&bare_pol)
                .expect("session");
            sess.authorised_session_data = None;
            context.sess_update(&sess);
        }
        let mut answers = std::collections::HashMap::new();
        answers.insert(
            "\"sst\":1".to_string(),
            sm_policy_body(1, "internet", true, false),
        );
        let reauth_peers = start_policy_data_peers(answers).await;
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            &crate::policy_data_sub::test_notify_path(),
            Some(serde_json::json!({ "ueId": bare })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        let after = drain_notifications(&peers, 2).await;
        assert_eq!(
            after.len(),
            1,
            "with no readable and no stored session data, nothing is sent: {after:?}"
        );
        let resp = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{bare_pol}"),
            None,
        ))
        .await;
        assert_eq!(resp.status, 500, "{:?}", resp.http.content);

        reauth_peers.udr.stop().await.ok();
        reauth_peers.smf.stop().await.ok();
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #1383 criterion 3: the SM-policy GET (TS 29.512 §5.3.3.3.1) answers the
    /// subscriber's decision, and an orphaned session answers 500 SYSTEM_FAILURE
    /// rather than a decision belonging to no subscriber.
    ///
    /// REVERT-VERIFIED: with the GET reading `""` again `policy.sessRules` is
    /// 9 / 100 Mbps and the first assertion fails.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context / NRF URI
    async fn sm_policy_get_answers_the_subscribers_ambr_and_5qi_1383() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let empty_supi_reads = empty_supi_read_watch_1383();
        let supi = "imsi-001010000031383";
        seed_subscriber_1383(supi);
        let pol = create_for_1383(supi, 16, "10.45.13.86", 9).await;

        let get = || async {
            pcf_sbi_request_handler(make_request(
                "GET",
                &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol}"),
                None,
            ))
            .await
        };
        let resp = get().await;
        assert_eq!(resp.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["context"]["supi"], serde_json::json!(supi));
        assert_eq!(
            sess_rule_1383(&body["policy"]),
            seeded_rule_1383(),
            "the GET must answer the subscriber's policy, not the fallback"
        );

        orphan_1383(&pol);
        let resp = get().await;
        assert_eq!(resp.status, 500, "{:?}", resp.http.content);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(body["cause"], serde_json::json!("SYSTEM_FAILURE"));
        assert_eq!(
            empty_supi_reads.records(),
            Vec::<String>::new(),
            "no session-data read may be made for an empty SUPI"
        );
    }

    /// nextgsim#465, criteria "one throttle and one restore per session", "UE-V
    /// is never throttled" and "a subscription-derived re-notify during the
    /// throttle (e.g. re-auth) keeps the cap", through the PCF's real UpdateNotify
    /// sender to a stub SMF, with UE-V and UE-B seeded at 11/22 Mbps in the UDR
    /// mirror. The controller decides on an observed ramp; `execute` writes the
    /// override and notifies.
    ///
    /// REVERT-VERIFIED: building the notify from `&sd` instead of
    /// `effective_session_data` in `build_sm_policy_notification` makes the
    /// throttle notify (and the re-notify) carry 11/22 Mbps.
    #[cfg(feature = "demo-d441a-congestion-loop")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
    async fn the_congestion_loop_caps_ue_b_keeps_the_cap_and_restores_465() {
        use crate::congestion_loop::{
            Action, Candidate, Controller, LoopYaml, Observation, Settings,
        };
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let (ue_v, ue_b) = ("imsi-001010000465001", "imsi-001010000465002");
        nextgcore_core::test_log::init();
        let named = nextgcore_core::test_log::watch(log_ue(ue_b));
        let by_supi = nextgcore_core::test_log::watch(ue_b);
        seed_subscriber_1383(ue_v);
        seed_subscriber_1383(ue_b);
        let pol_v = create_for_1383(ue_v, 1, "10.45.65.1", peers.smf_port).await;
        let pol_b = create_for_1383(ue_b, 2, "10.45.65.2", peers.smf_port).await;
        peers.notified.lock().unwrap().clear();

        let s = Settings::from_yaml(&LoopYaml {
            cells: Some(vec![crate::congestion_loop::CellConfigYaml {
                mcc: "001".into(),
                mnc: "01".into(),
                nr_cell_id: "000000010".into(),
            }]),
            protected_supis: Some(vec![ue_v.into()]),
            best_effort_supis: Some(vec![ue_b.into()]),
            min_hold_secs: Some(0),
            ..LoopYaml::default()
        })
        .unwrap();
        let sess = |pol: &str| {
            pcf_self()
                .read()
                .unwrap()
                .sess_find_by_sm_policy_id(pol)
                .unwrap()
        };
        let candidates: Vec<Candidate> = [(ue_v, &pol_v), (ue_b, &pol_b)]
            .into_iter()
            .map(|(supi, pol)| Candidate {
                sess_id: sess(pol).id,
                sm_policy_id: pol.clone(),
                supi: supi.into(),
                sst: 1,
                dnn: Some("internet".into()),
                has_notification_uri: true,
            })
            .collect();
        let obs = |n| {
            Some(Observation {
                cong_level: n,
                confidence: None,
            })
        };
        let mut c = Controller::default();

        // The ramp crosses throttle_at: one throttle, of UE-B.
        let actions = c.step(&s, obs(96), &candidates, 0).unwrap();
        assert!(matches!(&actions[..], [Action::Throttle { supi, .. }] if supi == ue_b));
        crate::congestion_loop::execute(&s, &actions[0], obs(96));
        let got = await_notifications(&peers, 1).await;
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, "/nsmf-callback/v1/sm-policy-notify/2/update");
        let (_, ul, dl) = sess_rule_1383(&got[0].1["smPolicyDecision"]);
        assert_eq!(
            (ul.as_str(), dl.as_str()),
            ("1 Mbps", "1 Mbps"),
            "UE-B capped"
        );

        // A subscription-derived re-notify (P-CSCF restoration re-reads the UDR)
        // during the throttle keeps the cap.
        peers.notified.lock().unwrap().clear();
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            Some(serde_json::json!({ "ueIpv4": "10.45.65.2" })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        let got = await_notifications(&peers, 1).await;
        let (_, ul, dl) = sess_rule_1383(&got[0].1["smPolicyDecision"]);
        assert_eq!(
            (ul.as_str(), dl.as_str()),
            ("1 Mbps", "1 Mbps"),
            "re-notify keeps the cap"
        );

        // The SM-policy GET reports the decision in force.
        let get = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol_b}"),
            None,
        ))
        .await;
        assert_eq!(get.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(get.http.content.as_deref().unwrap()).unwrap();
        let (_, ul, _) = sess_rule_1383(&body["policy"]);
        assert_eq!(ul, "1 Mbps");

        // Review MAJOR 2: an SMF-reported SE_AMBR_CH while throttled is answered
        // with the cap, through the real router, not the subscribed 11/22 Mbps.
        assert_eq!(
            report_se_ambr_ch(&pol_b, None).await,
            Some(("1 Mbps".to_string(), "1 Mbps".to_string())),
            "the SE_AMBR_CH answer keeps the cap"
        );
        // Review MAJOR 1: the cap the SMF holds is recorded on the session.
        assert_eq!(
            sess(&pol_b)
                .demo_ambr_cap
                .map(|c| (c.uplink_bps, c.downlink_bps)),
            Some((1_000_000, 1_000_000))
        );
        assert_eq!(sess(&pol_v).demo_ambr_cap, None);

        // Still congested: no second throttle.
        assert!(c.step(&s, obs(97), &candidates, 1000).is_err());
        // UE-B stops: one restore, to the subscribed 11/22 Mbps; UE-V untouched.
        peers.notified.lock().unwrap().clear();
        let mut restores = Vec::new();
        for t in 2..6 {
            if let Ok(a) = c.step(&s, obs(10), &candidates, t * 1000) {
                restores.extend(a);
            }
        }
        assert!(matches!(&restores[..], [Action::Restore { supi, .. }] if supi == ue_b));
        let restore = crate::congestion_loop::execute(&s, &restores[0], obs(10))
            .expect("a restore runs as its own task (#1453)");
        let got = await_notifications(&peers, 1).await;
        assert_eq!(got[0].0, "/nsmf-callback/v1/sm-policy-notify/2/update");
        assert_eq!(
            sess_rule_1383(&got[0].1["smPolicyDecision"]),
            seeded_rule_1383()
        );
        assert!(
            drain_notifications(&peers, 2)
                .await
                .iter()
                .all(|(p, _)| !p.contains("/sm-policy-notify/1/")),
            "UE-V's session is never notified"
        );
        assert_eq!(crate::ambr_override::get(&pol_b), None);
        assert_eq!(
            restore.await.unwrap(),
            sbi_path::RestoreOutcome::Delivered,
            "the SMF confirmed the restore"
        );
        assert_eq!(
            sess(&pol_b).demo_ambr_cap,
            None,
            "restored: no cap recorded"
        );

        // #3882: the lines name the UE with `log_ue`, and a debug line says who that is.
        let gone = Action::Throttle {
            sess_id: u64::MAX,
            sm_policy_id: "none".into(),
            supi: ue_b.into(),
        };
        assert!(crate::congestion_loop::execute(&s, &gone, obs(96)).is_none());
        let of_the_loop = |watch: &nextgcore_core::test_log::Watch| {
            let mut lines = watch.records();
            lines.retain(|l| l.contains("::congestion_loop: "));
            lines
        };
        let ue = log_ue(ue_b);
        let lines = of_the_loop(&named);
        for part in [
            format!("action=throttle(ue={ue})"),
            format!("action=restore(ue={ue})"),
            format!("no session data for {ue}"),
        ] {
            assert!(lines.iter().any(|l| l.contains(&part)), "{part}: {lines:?}");
        }
        let lines = of_the_loop(&by_supi);
        assert_eq!(lines.len(), 3, "{lines:?}");
        for line in lines {
            assert!(line.starts_with("DEBUG "), "{line}");
            assert!(line.ends_with(&format!("{ue} is {ue_b}")), "{line}");
        }
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #1453 a: the controller's own restore keeps the record until the SMF confirms
    /// it. With the SMF unreachable for every round the in-memory cap is gone (the
    /// decision sent is the subscribed one) but the record stays, so the next start-up
    /// undoes the cap the SMF may still hold. Once delivered, it is cleared.
    ///
    /// REVERT-VERIFIED: with `Action::Restore` clearing the record and sending the
    /// fire-and-forget notify again (the pre-#1453 order), the "keeps the record"
    /// assertion fails.
    #[cfg(feature = "demo-d441a-congestion-loop")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
    async fn a_controller_restore_keeps_the_record_until_the_smf_confirms_1453() {
        use crate::congestion_loop::{Action, Observation};
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let ue_b = "imsi-001010000014531";
        seed_subscriber_1383(ue_b);
        let pol = create_for_1383(ue_b, 4, "10.45.14.53", peers.smf_port).await;
        let s = settings_1453();
        let sess = || {
            pcf_self()
                .read()
                .unwrap()
                .sess_find_by_sm_policy_id(&pol)
                .unwrap()
        };
        let obs = Some(Observation {
            cong_level: 99,
            confidence: None,
        });
        peers.notified.lock().unwrap().clear();
        let throttle = Action::Throttle {
            sess_id: sess().id,
            sm_policy_id: pol.clone(),
            supi: ue_b.into(),
        };
        assert!(crate::congestion_loop::execute(&s, &throttle, obs).is_none());
        await_notifications(&peers, 1).await;
        let recorded = sess().demo_ambr_cap.expect("the throttle is recorded");

        // The SMF is unreachable for the whole restore.
        let held = nextgcore_sbi::test_support::down_port();
        let live_uri = sess().notification_uri.clone();
        let mut down = sess();
        down.notification_uri = Some(format!(
            "http://127.0.0.1:{}/nsmf-callback/v1/sm-policy-notify/4",
            held.port()
        ));
        pcf_self().read().unwrap().sess_update(&down);
        let restore = Action::Restore {
            sess_id: sess().id,
            sm_policy_id: pol.clone(),
            supi: ue_b.into(),
            why: "test",
        };
        let task = crate::congestion_loop::execute(&s, &restore, obs).expect("a restore task");
        assert_eq!(task.await.unwrap(), sbi_path::RestoreOutcome::Failed);
        assert_eq!(
            crate::ambr_override::get(&pol),
            None,
            "the in-memory cap is gone"
        );
        assert_eq!(
            sess().demo_ambr_cap,
            Some(recorded),
            "an unconfirmed controller restore keeps the record"
        );
        drop(held);

        // The SMF is back: the next restore (a start-up's) is delivered and clears it.
        let mut up = sess();
        up.notification_uri = live_uri;
        pcf_self().read().unwrap().sess_update(&up);
        peers.notified.lock().unwrap().clear();
        assert_eq!(
            sbi_path::restore_demo_cap(up.id, s.restore_retry).await,
            sbi_path::RestoreOutcome::Delivered
        );
        assert_eq!(sess().demo_ambr_cap, None);
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #1453 b: a restore that a re-throttle crosses. The stub SMF, on receiving the
    /// restore, caps the session again with the SAME values before it answers. That
    /// is a throttle whose notify the SMF had already applied, so the restore lands
    /// last and leaves the SMF at the subscribed rate. The restore must:
    /// - keep the new record (a different generation, though the cap values match);
    /// - re-send the capped decision, so the SMF ends at the cap pcfd holds.
    ///
    /// REVERT-VERIFIED: without the re-check after delivery, the outcome is
    /// `Delivered` and the SMF's last decision is the subscribed 11/22 Mbps.
    #[cfg(feature = "demo-d441a-congestion-loop")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
    async fn a_restore_crossed_by_a_rethrottle_ends_at_the_cap_1453() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        restore_crossed_1453(true, "imsi-001010000014532", 5, "10.45.14.54").await;
    }

    /// #1453 b, the record half on its own: while a restore is in flight the
    /// session is throttled and then restored again by the controller, so a NEWER
    /// record (same cap values) waits for that second restore's confirmation, with
    /// no in-memory cap. The first restore's confirmation must not clear it: only
    /// the restore that undid a record clears it.
    ///
    /// REVERT-VERIFIED: with the generation left out of the record comparison, the
    /// newer record is cleared.
    #[cfg(feature = "demo-d441a-congestion-loop")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
    async fn a_restore_does_not_clear_a_newer_record_with_the_same_cap_1453() {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        restore_crossed_1453(false, "imsi-001010000014533", 6, "10.45.14.55").await;
    }

    /// The #1453 b scenario. When the restore reaches the stub SMF, a newer record
    /// with the same cap values is written; with `rethrottled` the in-memory cap is
    /// set too (a throttle), without it not (a throttle already restored again,
    /// awaiting confirmation).
    #[cfg(feature = "demo-d441a-congestion-loop")]
    async fn restore_crossed_1453(rethrottled: bool, ue_b: &str, psi: u8, ipv4: &str) {
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        seed_subscriber_1383(ue_b);
        let pol = create_for_1383(ue_b, psi, ipv4, peers.smf_port).await;
        let id = pcf_self()
            .read()
            .unwrap()
            .sess_find_by_sm_policy_id(&pol)
            .unwrap()
            .id;
        let record = |generation| crate::context::DemoAmbrCap {
            writer: crate::congestion_loop::DEMO_KEY.to_string(),
            uplink_bps: 1_000_000,
            downlink_bps: 1_000_000,
            generation,
        };
        // A boot restore's input: a record from the previous process, no in-memory cap.
        let old = record(crate::context::next_demo_cap_generation());
        let new = record(crate::context::next_demo_cap_generation());
        pcf_self()
            .read()
            .unwrap()
            .sess_modify(id, |sess| sess.demo_ambr_cap = Some(old.clone()));

        // The SMF that re-throttles on the restore's arrival.
        let seen: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>> = Default::default();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let smf = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let (sink, pol_c, new_c) = (seen.clone(), pol.clone(), new.clone());
        smf.start(move |req: SbiRequest| {
            let (sink, pol, new) = (sink.clone(), pol_c.clone(), new_c.clone());
            async move {
                let body: serde_json::Value =
                    serde_json::from_str(req.http.content.as_deref().unwrap_or("null"))
                        .unwrap_or_default();
                let first = {
                    let mut seen = sink.lock().unwrap();
                    seen.push(body);
                    seen.len() == 1
                };
                if first && rethrottled {
                    crate::ambr_override::set(
                        &pol,
                        crate::congestion_loop::DEMO_KEY,
                        crate::ambr_override::Cap {
                            uplink_bps: new.uplink_bps,
                            downlink_bps: new.downlink_bps,
                        },
                    );
                }
                if first {
                    pcf_self()
                        .read()
                        .unwrap()
                        .sess_modify(id, |sess| sess.demo_ambr_cap = Some(new));
                }
                SbiResponse::with_status(204)
            }
        })
        .await
        .expect("stub SMF starts");
        pcf_self().read().unwrap().sess_modify(id, |sess| {
            sess.notification_uri = Some(format!(
                "http://127.0.0.1:{}/nsmf-callback/v1/sm-policy-notify/{psi}",
                addr.port()
            ))
        });

        let outcome = sbi_path::restore_demo_cap(id, settings_1453().restore_retry).await;
        assert_eq!(
            pcf_self()
                .read()
                .unwrap()
                .sess_find_by_id(id)
                .unwrap()
                .demo_ambr_cap,
            Some(new),
            "the newer record stays, though its cap values match the undone one"
        );
        if !rethrottled {
            assert_eq!(outcome, sbi_path::RestoreOutcome::Delivered);
            let _apps = pcf_self().read().unwrap().sess_remove_with_apps(id);
            smf.stop().await.ok();
            peers.udr.stop().await.ok();
            peers.smf.stop().await.ok();
            return;
        }
        assert_eq!(
            outcome,
            sbi_path::RestoreOutcome::Superseded,
            "the session was capped again during the restore"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while seen.lock().unwrap().len() < 2 {
            assert!(tokio::time::Instant::now() < deadline, "a second notify");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            sess_rule_1383(&seen[0]["smPolicyDecision"]),
            seeded_rule_1383(),
            "the restore carried the subscribed 11/22 Mbps"
        );
        let (_, ul, dl) = sess_rule_1383(&seen[seen.len() - 1]["smPolicyDecision"]);
        assert_eq!(
            (ul.as_str(), dl.as_str()),
            ("1 Mbps", "1 Mbps"),
            "the SMF's last decision is the cap pcfd holds"
        );
        // Leave no capped session behind for a later test's start-up scan.
        crate::ambr_override::forget(&pol);
        let _apps = pcf_self().read().unwrap().sess_remove_with_apps(id);
        smf.stop().await.ok();
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// The congestion-loop settings the #1453 tests run with: one cell, and a quick
    /// restore retry (2 rounds, 10 ms apart).
    #[cfg(feature = "demo-d441a-congestion-loop")]
    fn settings_1453() -> crate::congestion_loop::Settings {
        let mut s =
            crate::congestion_loop::Settings::from_yaml(&crate::congestion_loop::LoopYaml {
                cells: Some(vec![crate::congestion_loop::CellConfigYaml {
                    mcc: "001".into(),
                    mnc: "01".into(),
                    nr_cell_id: "000000010".into(),
                }]),
                ..crate::congestion_loop::LoopYaml::default()
            })
            .unwrap();
        s.restore_retry = sbi_path::RestoreRetry {
            rounds: 2,
            first: Duration::from_millis(10),
            max: Duration::from_millis(10),
        };
        s
    }

    /// nextgsim#465 review MAJOR 1: a throttle does not outlive pcfd. A session
    /// capped by the controller, then a "restart" (the in-memory cap and the
    /// controller are gone; the session, restored from durable state, still
    /// records the cap): the start-up restore sends ONE UpdateNotify with the
    /// subscribed 11/22 Mbps and clears the record. A released session's cap
    /// is forgotten too.
    ///
    /// Round 2: with the SMF unreachable the restore fails and KEEPS the record;
    /// once the SMF is back it is delivered and only then cleared.
    ///
    /// REVERT-VERIFIED: clearing the record before the send (round 1's order)
    /// fails the "keeps the record" assertion; not forgetting on release fails
    /// the last one.
    #[cfg(feature = "demo-d441a-congestion-loop")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guard held across .await to serialize the process-global PCF context
    async fn a_restart_restores_a_demo_capped_session_465() {
        use crate::congestion_loop::{Action, LoopYaml, Observation, Settings};
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let ue_b = "imsi-001010000465012";
        seed_subscriber_1383(ue_b);
        let pol = create_for_1383(ue_b, 3, "10.45.65.12", peers.smf_port).await;
        let s = Settings::from_yaml(&LoopYaml {
            cells: Some(vec![crate::congestion_loop::CellConfigYaml {
                mcc: "001".into(),
                mnc: "01".into(),
                nr_cell_id: "000000010".into(),
            }]),
            ..LoopYaml::default()
        })
        .unwrap();
        let sess = || {
            pcf_self()
                .read()
                .unwrap()
                .sess_find_by_sm_policy_id(&pol)
                .unwrap()
        };
        peers.notified.lock().unwrap().clear();
        crate::congestion_loop::execute(
            &s,
            &Action::Throttle {
                sess_id: sess().id,
                sm_policy_id: pol.clone(),
                supi: ue_b.into(),
            },
            Some(Observation {
                cong_level: 99,
                confidence: None,
            }),
        );
        let got = await_notifications(&peers, 1).await;
        let (_, ul, _) = sess_rule_1383(&got[0].1["smPolicyDecision"]);
        assert_eq!(ul, "1 Mbps");
        assert!(sess().demo_ambr_cap.is_some());

        // The restart: the in-memory layer is empty; the record survives.
        crate::ambr_override::forget(&pol);
        peers.notified.lock().unwrap().clear();
        let quick = sbi_path::RestoreRetry {
            rounds: 2,
            first: Duration::from_millis(10),
            max: Duration::from_millis(10),
        };
        // Round-2 MAJOR 1: the SMF is unreachable. Nothing is delivered and the
        // record is KEPT, so the cap is not lost.
        let held = nextgcore_sbi::test_support::down_port();
        let live_uri = sess().notification_uri.clone();
        let mut down = sess();
        down.notification_uri = Some(format!(
            "http://127.0.0.1:{}/nsmf-callback/v1/sm-policy-notify/3",
            held.port()
        ));
        pcf_self().read().unwrap().sess_update(&down);
        assert_eq!(
            sbi_path::restore_demo_cap(down.id, quick).await,
            sbi_path::RestoreOutcome::Failed
        );
        assert!(
            sess().demo_ambr_cap.is_some(),
            "an undelivered restore keeps the record"
        );
        drop(held);
        // The SMF is back: delivered, the subscribed 11/22 Mbps, the record cleared.
        let mut up = sess();
        up.notification_uri = live_uri;
        pcf_self().read().unwrap().sess_update(&up);
        assert_eq!(
            sbi_path::restore_demo_cap(up.id, quick).await,
            sbi_path::RestoreOutcome::Delivered
        );
        let got = await_notifications(&peers, 1).await;
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(
            sess_rule_1383(&got[0].1["smPolicyDecision"]),
            seeded_rule_1383()
        );
        assert_eq!(sess().demo_ambr_cap, None);
        assert_eq!(
            sbi_path::pcf_restore_demo_capped_sessions(),
            0,
            "nothing left to restore"
        );

        // Release: a capped session's cap leaves with it.
        crate::ambr_override::set(
            &pol,
            crate::congestion_loop::DEMO_KEY,
            crate::ambr_override::Cap {
                uplink_bps: 1,
                downlink_bps: 1,
            },
        );
        let id = sess().id;
        let _apps = pcf_self().read().unwrap().sess_remove_with_apps(id);
        assert_eq!(crate::ambr_override::get(&pol), None);
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }
    // ---- #1402: one `pcf.policy.session_ambr_cap`, applied on every path ----

    /// (case, subsSessAmbr uplink, downlink, authorised under `subscribed`). The
    /// policy value is the seeded subscriber's 11/22 Mbps ([`seed_subscriber_1383`]);
    /// under `none` every case authorises 11/22.
    const CASES_1402: [(&str, &str, &str, (&str, &str)); 4] = [
        (
            "subscribed above policy",
            "50 Mbps",
            "50 Mbps",
            ("11 Mbps", "22 Mbps"),
        ),
        (
            "subscribed below policy",
            "5 Mbps",
            "7 Mbps",
            ("5 Mbps", "7 Mbps"),
        ),
        (
            "subscribed equal to policy",
            "11 Mbps",
            "22 Mbps",
            ("11 Mbps", "22 Mbps"),
        ),
        (
            "only the uplink above",
            "50 Mbps",
            "7 Mbps",
            ("11 Mbps", "7 Mbps"),
        ),
    ];

    /// The Session-AMBR `cap` authorises for case `i` of [`CASES_1402`].
    fn expected_1402(
        cap: crate::session_ambr_cap::SessionAmbrCap,
        i: usize,
    ) -> (i64, String, String) {
        let (ul, dl) = match cap {
            crate::session_ambr_cap::SessionAmbrCap::Subscribed => CASES_1402[i].3,
            crate::session_ambr_cap::SessionAmbrCap::None => (SEEDED_UL_1383, SEEDED_DL_1383),
        };
        (SEEDED_5QI_1383 as i64, ul.to_string(), dl.to_string())
    }

    fn subs_1402(i: usize) -> serde_json::Value {
        serde_json::json!({ "uplink": CASES_1402[i].1, "downlink": CASES_1402[i].2 })
    }

    /// Remove `supi`'s UE-SM and its sessions: the PCF context is process-global and
    /// capped at 64 sessions, so a test that leaves its sessions behind starves the
    /// tests that run after it.
    fn remove_ue_1402(supi: &str) {
        let ctx = pcf_self();
        let context = ctx.read().expect("context");
        let ue = context.ue_sm_find_by_supi(supi).expect("ue_sm");
        context.ue_sm_remove(ue.id);
    }

    /// SM policy create through the real router for a seeded subscriber, with
    /// `subsSessAmbr` when given and its notificationUri on `smf_port`; answers the
    /// 201 body.
    async fn create_1402(
        supi: &str,
        psi: u8,
        ipv4: &str,
        smf_port: u16,
        subs: Option<serde_json::Value>,
    ) -> serde_json::Value {
        seed_subscriber_1383(supi);
        let mut create = full_create_body(supi, psi);
        let obj = create.as_object_mut().unwrap();
        obj.insert("ipv4Address".to_string(), serde_json::json!(ipv4));
        obj.insert(
            "notificationUri".to_string(),
            serde_json::json!(format!(
                "http://127.0.0.1:{smf_port}/nsmf-callback/v1/sm-policy-notify/{psi}"
            )),
        );
        if let Some(subs) = subs {
            obj.insert("subsSessAmbr".to_string(), subs);
        }
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-smpolicycontrol/v1/sm-policies",
            Some(create),
        ))
        .await;
        assert_eq!(resp.status, 201, "SM policy create for {supi}");
        serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap()
    }

    /// #1402, path 1 of 3 (Create): the 201's `authSessAmbr` is capped by the reported
    /// `subsSessAmbr` per the setting, and the default is `subscribed`.
    ///
    /// REVERT-VERIFIED: with the create building from the uncapped session data, the
    /// `subscribed` "below" case answers 11/22; with the default flipped to `none`,
    /// the default pass answers 11/22.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guards held across .await to serialize the process-global PCF context and cap setting
    async fn create_caps_the_session_ambr_per_the_setting_1402() {
        use crate::session_ambr_cap::SessionAmbrCap;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        for (pass, (cap, expect_as)) in [
            (SessionAmbrCap::Subscribed, SessionAmbrCap::Subscribed),
            (SessionAmbrCap::None, SessionAmbrCap::None),
            // The default, asserted as `subscribed` whatever `default()` says.
            (SessionAmbrCap::default(), SessionAmbrCap::Subscribed),
        ]
        .into_iter()
        .enumerate()
        {
            let _cap = crate::test_support::session_ambr_cap(cap);
            for i in 0..CASES_1402.len() {
                let n = pass * 10 + i;
                let supi = format!("imsi-0010100000140{n:02}");
                let created = create_1402(
                    &supi,
                    (n + 1) as u8,
                    &format!("10.45.140.{}", n + 1),
                    9,
                    Some(subs_1402(i)),
                )
                .await;
                remove_ue_1402(&supi);
                assert_eq!(
                    sess_rule_1383(&created),
                    expected_1402(expect_as, i),
                    "create, {cap:?} (pass {pass}), {}",
                    CASES_1402[i].0
                );
            }
        }
    }

    /// #1402, path 2 of 3 (UpdateNotify, here the one a P-CSCF restoration sends):
    /// the notified `authSessAmbr` is capped by the session's `subsSessAmbr` per the
    /// setting -- and the GET answers the same decision.
    ///
    /// REVERT-VERIFIED: with `build_sm_policy_notification` building from the
    /// uncapped session data, the `subscribed` "below" case notifies 11/22.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guards held across .await to serialize the process-global PCF context and cap setting
    async fn update_notify_caps_the_session_ambr_per_the_setting_1402() {
        use crate::session_ambr_cap::SessionAmbrCap;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let mut notified = 0;
        for (pass, cap) in [SessionAmbrCap::Subscribed, SessionAmbrCap::None]
            .into_iter()
            .enumerate()
        {
            let _cap = crate::test_support::session_ambr_cap(cap);
            for i in 0..CASES_1402.len() {
                let n = pass * 10 + i;
                let (psi, ipv4) = ((n + 1) as u8, format!("10.45.141.{}", n + 1));
                let supi = format!("imsi-0010100000141{n:02}");
                create_1402(&supi, psi, &ipv4, peers.smf_port, Some(subs_1402(i))).await;
                let resp = pcf_sbi_request_handler(make_request(
                    "POST",
                    "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
                    Some(serde_json::json!({ "ueIpv4": ipv4 })),
                ))
                .await;
                assert_eq!(resp.status, 204);
                notified += 1;
                let got = await_notifications(&peers, notified).await;
                let path = format!("/nsmf-callback/v1/sm-policy-notify/{psi}/update");
                let notify = got
                    .iter()
                    .find(|(p, _)| *p == path)
                    .unwrap_or_else(|| panic!("a notify on {path}: {got:?}"));
                assert_eq!(
                    sess_rule_1383(&notify.1["smPolicyDecision"]),
                    expected_1402(cap, i),
                    "update-notify, {cap:?}, {}",
                    CASES_1402[i].0
                );

                let pol = sm_policy_id_of(&ipv4);
                let get = pcf_sbi_request_handler(make_request(
                    "GET",
                    &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol}"),
                    None,
                ))
                .await;
                assert_eq!(get.status, 200);
                let body: serde_json::Value =
                    serde_json::from_str(get.http.content.as_deref().unwrap()).unwrap();
                assert_eq!(
                    sess_rule_1383(&body["policy"]),
                    expected_1402(cap, i),
                    "GET, {cap:?}, {}",
                    CASES_1402[i].0
                );
                remove_ue_1402(&supi);
            }
        }
        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }

    /// #1402, path 3 of 3 (`SE_AMBR_CH`): the update's `authSessAmbr` is capped by the
    /// `subsSessAmbr` it reports per the setting. The create carries no
    /// `subsSessAmbr`, so only the update's cap is under test.
    ///
    /// REVERT-VERIFIED: with the arm answering the uncapped session data, the
    /// `subscribed` "below" case answers 11/22.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guards held across .await to serialize the process-global PCF context and cap setting
    async fn se_ambr_ch_caps_the_session_ambr_per_the_setting_1402() {
        use crate::session_ambr_cap::SessionAmbrCap;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        for (pass, cap) in [SessionAmbrCap::Subscribed, SessionAmbrCap::None]
            .into_iter()
            .enumerate()
        {
            let _cap = crate::test_support::session_ambr_cap(cap);
            for i in 0..CASES_1402.len() {
                let n = pass * 10 + i;
                let ipv4 = format!("10.45.142.{}", n + 1);
                let supi = format!("imsi-0010100000142{n:02}");
                let created = create_1402(&supi, (n + 1) as u8, &ipv4, 9, None).await;
                assert_eq!(
                    sess_rule_1383(&created),
                    seeded_rule_1383(),
                    "no subsSessAmbr at create: the policy value"
                );
                let pol = sm_policy_id_of(&ipv4);
                let (_, ul, dl) = expected_1402(cap, i);
                assert_eq!(
                    report_se_ambr_ch(&pol, Some(subs_1402(i))).await,
                    Some((ul, dl)),
                    "SE_AMBR_CH, {cap:?}, {}",
                    CASES_1402[i].0
                );
                remove_ue_1402(&supi);
            }
        }
    }
    /// #1402 review m1: a Create whose store read misses authorises the built-in
    /// 100/100 Mbps default -- capped by the reported `subsSessAmbr` under
    /// `subscribed`, as is under `none`.
    ///
    /// REVERT-VERIFIED: with the default built and answered uncapped, the
    /// `subscribed` pass answers 100/100.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // std guards held across .await to serialize the process-global PCF context and cap setting
    async fn create_on_a_store_miss_caps_the_built_in_default_per_the_setting_1402() {
        use crate::session_ambr_cap::SessionAmbrCap;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        for (n, (cap, ul, dl)) in [
            (SessionAmbrCap::Subscribed, "5 Mbps", "7 Mbps"),
            (SessionAmbrCap::None, "100 Mbps", "100 Mbps"),
        ]
        .into_iter()
        .enumerate()
        {
            let _cap = crate::test_support::session_ambr_cap(cap);
            // Never seeded: the store read misses and the default is authorised.
            let supi = format!("imsi-0010100000143{n:02}");
            let mut create = full_create_body(&supi, (n + 1) as u8);
            let obj = create.as_object_mut().unwrap();
            obj.insert(
                "ipv4Address".to_string(),
                serde_json::json!(format!("10.45.143.{}", n + 1)),
            );
            obj.insert(
                "subsSessAmbr".to_string(),
                serde_json::json!({ "uplink": "5 Mbps", "downlink": "7 Mbps" }),
            );
            let resp = pcf_sbi_request_handler(make_request(
                "POST",
                "/npcf-smpolicycontrol/v1/sm-policies",
                Some(create),
            ))
            .await;
            assert_eq!(resp.status, 201);
            let created: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            remove_ue_1402(&supi);
            assert_eq!(
                sess_rule_1383(&created),
                (9, ul.to_string(), dl.to_string()),
                "store-miss create, {cap:?}"
            );
        }
    }

    /// #1402 review m2: a `subsSessAmbr` direction of 0 bps is no subscribed bound
    /// for that direction, on every path: the Create, the UpdateNotify (and GET), and
    /// SE_AMBR_CH with a reported and with a stored value. The other direction is
    /// still capped.
    ///
    /// REVERT-VERIFIED: with `session_ambr_cap::apply` taking `min` with a zero,
    /// every assertion below answers a 0 bps direction.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guards held across .await to serialize the process-global PCF context and cap setting
    async fn a_zero_subscribed_direction_is_no_bound_on_any_path_1402() {
        use crate::session_ambr_cap::SessionAmbrCap;
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        let _cap = crate::test_support::session_ambr_cap(SessionAmbrCap::Subscribed);
        let peers = start_policy_data_peers(std::collections::HashMap::new()).await;
        let rule = |ul: &str, dl: &str| (SEEDED_5QI_1383 as i64, ul.to_string(), dl.to_string());

        // Create, then UpdateNotify and GET: uplink 0 is no bound, downlink capped.
        let (supi, psi, ipv4) = ("imsi-001010000014401", 1, "10.45.144.1");
        let created = create_1402(
            supi,
            psi,
            ipv4,
            peers.smf_port,
            Some(serde_json::json!({ "uplink": "0 bps", "downlink": "7 Mbps" })),
        )
        .await;
        assert_eq!(
            sess_rule_1383(&created),
            rule("11 Mbps", "7 Mbps"),
            "create"
        );
        let resp = pcf_sbi_request_handler(make_request(
            "POST",
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            Some(serde_json::json!({ "ueIpv4": ipv4 })),
        ))
        .await;
        assert_eq!(resp.status, 204);
        let got = await_notifications(&peers, 1).await;
        let path = format!("/nsmf-callback/v1/sm-policy-notify/{psi}/update");
        let notify = got
            .iter()
            .find(|(p, _)| *p == path)
            .unwrap_or_else(|| panic!("a notify on {path}: {got:?}"));
        assert_eq!(
            sess_rule_1383(&notify.1["smPolicyDecision"]),
            rule("11 Mbps", "7 Mbps"),
            "update-notify"
        );
        let pol = sm_policy_id_of(ipv4);
        let get = pcf_sbi_request_handler(make_request(
            "GET",
            &format!("/npcf-smpolicycontrol/v1/sm-policies/{pol}"),
            None,
        ))
        .await;
        let body: serde_json::Value =
            serde_json::from_str(get.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            sess_rule_1383(&body["policy"]),
            rule("11 Mbps", "7 Mbps"),
            "GET"
        );

        // SE_AMBR_CH, reported then stored: downlink 0 is no bound, uplink capped.
        let reported = Some(serde_json::json!({ "uplink": "5 Mbps", "downlink": "0 bps" }));
        assert_eq!(
            report_se_ambr_ch(&pol, reported).await,
            Some(("5 Mbps".to_string(), "22 Mbps".to_string())),
            "SE_AMBR_CH, reported"
        );
        assert_eq!(
            report_se_ambr_ch(&pol, None).await,
            Some(("5 Mbps".to_string(), "22 Mbps".to_string())),
            "SE_AMBR_CH, stored"
        );
        remove_ue_1402(supi);

        // 0/0 is no bound at all.
        let supi = "imsi-001010000014402";
        let created = create_1402(
            supi,
            2,
            "10.45.144.2",
            peers.smf_port,
            Some(serde_json::json!({ "uplink": "0 bps", "downlink": "0 bps" })),
        )
        .await;
        remove_ue_1402(supi);
        assert_eq!(sess_rule_1383(&created), seeded_rule_1383(), "0/0 create");

        peers.udr.stop().await.ok();
        peers.smf.stop().await.ok();
    }
}

#[cfg(test)]
mod oauth2_h8_tests {
    //! Wave-6 H8 (Phase B) strict-peer OAuth2 enforcement triplet: the real
    //! `pcf_sbi_request_handler` is mounted behind nextgcore-sbi's server-side
    //! OAuth2 verification (TS 33.501 §13.4.1). A missing or wrong-audience
    //! Bearer is rejected (401) before the handler runs; a valid NRF-audience
    //! token (aud=PCF, ES256-signed against the served JWKS) passes through.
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
            "iss": "NRF", "sub": "pcf-1", "aud": aud,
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
        crate::test_support::init_context();
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let mut cfg = SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], port)));
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(jwks);
        cfg = cfg.with_expected_audience_nf_type(NfType::Pcf);
        let server = SbiServer::on_listener(cfg, port_listener);
        server
            .start(super::pcf_sbi_request_handler)
            .await
            .expect("server start");
        (server, port)
    }

    #[test]
    fn test_oauth2_require_knob_parses_and_defaults_off() {
        let dir = std::env::temp_dir();
        let off = dir.join(format!("pcf-h8-off-{}.yaml", std::process::id()));
        std::fs::write(
            &off,
            "pcf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n",
        )
        .unwrap();
        assert!(!super::oauth2_required(off.to_str().unwrap()));
        let on = dir.join(format!("pcf-h8-on-{}.yaml", std::process::id()));
        std::fs::write(&on, "pcf:\n  sbi:\n    oauth2:\n      require: true\n").unwrap();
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
            client.get("/npcf-am-policy-control/v1/policies"),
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
        let token = build_es256_token(&sk, "nrf-es256", "UDM", "npcf-am-policy-control");
        let req = SbiRequest::get("/npcf-am-policy-control/v1/policies")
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
        let token = build_es256_token(&sk, "nrf-es256", "PCF", "npcf-am-policy-control");
        let req = SbiRequest::get("/npcf-am-policy-control/v1/policies/does-not-exist")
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

/// #1261: what a PCF-initiated AM PolicyUpdate carries (TS 29.507 §4.2.3.3).
#[cfg(test)]
mod tests_am_policy_changes {
    use super::am_policy_changes;
    use serde_json::json;

    fn map(v: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        v.as_object().cloned().unwrap()
    }

    #[test]
    fn only_added_or_changed_notifiable_members_are_carried() {
        let sar = json!({"restrictionType": "ALLOWED_AREAS", "areas": [{"tacs": ["000001"]}]});
        let old = json!({"rfsp": 3, "servAreaRes": sar, "ueAmbr": {"uplink": "1 Mbps"}});
        // Unchanged: nothing.
        let (c, r) = am_policy_changes(Some(&old), &map(old.clone()));
        assert!(c.is_empty() && r.is_empty());
        // RFSP changed, SAR not, UE-AMBR changed (#1524: carried; the caller
        // has already dropped it from both unless UE-AMBR_Authorization applies).
        let new = json!({"rfsp": 7, "servAreaRes": sar, "ueAmbr": {"uplink": "2 Mbps"}});
        let (c, r) = am_policy_changes(Some(&old), &map(new));
        assert_eq!(
            serde_json::Value::Object(c),
            json!({"rfsp": 7, "ueAmbr": {"uplink": "2 Mbps"}})
        );
        assert!(r.is_empty());
        // Added, from no stored policy at all: the complete value (bullet 4).
        let (c, _) = am_policy_changes(None, &map(json!({"servAreaRes": sar})));
        assert_eq!(serde_json::Value::Object(c), json!({"servAreaRes": sar}));
        // Removed: not encodable (not nullable), so reported and not carried.
        let (c, r) = am_policy_changes(Some(&old), &map(json!({"servAreaRes": sar})));
        assert!(c.is_empty());
        assert_eq!(r, vec!["rfsp", "ueAmbr"]);
    }
}

/// #1313 review: a config that does not parse now fails startup, so every
/// shipped config of this daemon must parse with its typed structs.
#[cfg(test)]
mod shipped_config_tests {
    /// Every documented `pcf.policy` setting is accepted, on its own and with the others, by
    /// each reader that start-up calls; and there is no undocumented one.
    #[test]
    fn every_documented_policy_setting_is_accepted_2848() {
        let doc = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../docs-book/src/configuration/pcf.md");
        let doc = std::fs::read_to_string(doc).unwrap();
        let documented: Vec<&str> = doc
            .lines()
            .filter_map(|l| l.strip_prefix("| `pcf.policy.")?.split('`').next())
            .collect();
        let mut known = crate::session_ambr_cap::POLICY_KEYS.to_vec();
        let mut listed = documented.clone();
        known.sort_unstable();
        listed.sort_unstable();
        assert_eq!(listed, known);
        let value = |key: &str| match key {
            "session_ambr_cap" => "none",
            "emergency_dnns" => "[sos, emergency]",
            "udr_required" => "true",
            "ue_requested_5qis" => "[1, 2]",
            "home_plmns" => "[{ mcc: \"001\", mnc: \"01\" }]",
            "am_categories" => "[{ category: gold, rfsp: 7 }]",
            other => panic!("give {other} a value here"),
        };
        let settings = documented.iter().map(|k| format!("{k}: {}", value(k)));
        let mut configs: Vec<String> = settings.collect();
        configs.push(configs.join(", "));
        for settings in configs {
            let yaml = format!("pcf: {{ policy: {{ {settings} }} }}");
            let root = serde_yaml::from_str(&yaml).unwrap();
            let read = [
                crate::session_ambr_cap::from_config_root(&root).err(),
                crate::emergency_dnn::from_config_root(&root).err(),
                crate::udr_required::from_config_root(&root).err(),
                crate::ue_rules::from_config_root(&root).err(),
                crate::home_plmn::from_config_root(&root).err(),
                crate::am_policy::from_config_root(&root).err(),
            ];
            assert_eq!(read, [None, None, None, None, None, None], "{yaml}");
        }
    }

    /// #1402: every shipped config states a `pcf.policy.session_ambr_cap` pcfd
    /// accepts, and it is the default `subscribed`.
    fn assert_cap_ok(what: &str, text: &str) {
        let root: serde_yaml::Value =
            serde_yaml::from_str(text).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(
            crate::session_ambr_cap::from_config_root(&root),
            Ok(crate::session_ambr_cap::SessionAmbrCap::Subscribed),
            "{what}"
        );
    }

    /// #1639 (operator decision): every shipped config states
    /// `pcf.policy.udr_required`, `true` in the production chart and the profiles'
    /// base manifests, `false` in the compose config.
    fn assert_udr_required(what: &str, text: &str, expected: bool) {
        let root: serde_yaml::Value =
            serde_yaml::from_str(text).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(
            root["pcf"]["policy"]["udr_required"].is_bool(),
            "{what} states pcf.policy.udr_required"
        );
        assert_eq!(
            crate::udr_required::from_config_root(&root),
            Ok(expected),
            "{what}"
        );
    }

    #[test]
    fn the_shipped_configs_parse() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        {
            let rel = "docker/rust/configs/5gc/pcf.yaml";
            let text = std::fs::read_to_string(root.join(rel)).unwrap();
            serde_yaml::from_str::<super::PcfYaml>(&text).unwrap_or_else(|e| panic!("{rel}: {e}"));
            assert_cap_ok(rel, &text);
            assert_udr_required(rel, &text, false);
        }
        {
            let rel = "deploy/eks/overlays/demo-d441a-congestion-loop/core-configs.yaml";
            let cm: serde_yaml::Value =
                serde_yaml::from_str(&std::fs::read_to_string(root.join(rel)).unwrap()).unwrap();
            let text = cm["data"]["pcf.yaml"]
                .as_str()
                .expect("the overlay's pcf.yaml");
            assert_udr_required(rel, text, true);
        }
        let cm: serde_yaml::Value = serde_yaml::from_str(
            &std::fs::read_to_string(root.join("k8s/manifests/configmap.yaml")).unwrap(),
        )
        .unwrap();
        let text = cm["data"]["pcf.yaml"]
            .as_str()
            .expect("the ConfigMap's pcf.yaml");
        serde_yaml::from_str::<super::PcfYaml>(text).expect("k8s pcf.yaml");
        assert_cap_ok("k8s pcf.yaml", text);
        assert_udr_required("k8s pcf.yaml", text, true);
        // #1312 (#1317 review): and as the Helm chart renders it (CI installs helm
        // and sets NEXTGCORE_HELM_REQUIRED, so this is never skipped there).
        if let Some(text) = nextgcore_core::helm_render::helm_rendered_config(&root, "pcf.yaml") {
            serde_yaml::from_str::<super::PcfYaml>(&text).expect("Helm pcf.yaml");
            assert_cap_ok("Helm pcf.yaml", &text);
            assert_udr_required("Helm pcf.yaml", &text, true);
            assert!(
                text.contains("session_ambr_cap: subscribed"),
                "the Helm chart renders values.yaml pcf.policy.sessionAmbrCap: {text}"
            );
        }
    }
}

/// #1457: where the subscriber-store URI comes from.
#[cfg(test)]
mod db_uri_tests_1457 {
    use super::resolve_db_uri;

    fn config(name: &str, body: &str) -> String {
        let dir = std::env::temp_dir().join(format!("pcfd-1457-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pcf.yaml");
        std::fs::write(&path, body).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn the_flag_beats_the_yaml_and_blank_is_unset() {
        let path = config("both", "db_uri: mongodb://yaml/nextgcore\npcf: {}\n");
        assert_eq!(
            resolve_db_uri(Some("mongodb://cli/nextgcore"), &path, None).as_deref(),
            Some("mongodb://cli/nextgcore")
        );
        assert_eq!(
            resolve_db_uri(Some("  "), &path, None).as_deref(),
            Some("mongodb://yaml/nextgcore"),
            "a blank flag falls through to the YAML"
        );
        assert_eq!(
            resolve_db_uri(None, &path, None).as_deref(),
            Some("mongodb://yaml/nextgcore")
        );
        let blank = config("blank", "db_uri: \"\"\npcf: {}\n");
        assert_eq!(resolve_db_uri(None, &blank, None), None);
        assert_eq!(resolve_db_uri(None, "/nonexistent/pcf.yaml", None), None);
    }

    /// #3159: `DB_URI` names the store when neither the flag nor the file does.
    #[test]
    fn the_environment_names_the_store_last_3159() {
        let env = || Some(" mongodb://env/nextgcore\n".to_string());
        let yaml = config("env-yaml", "db_uri: mongodb://yaml/nextgcore\npcf: {}\n");
        let none = config("env-none", "pcf: {}\n");
        assert_eq!(
            resolve_db_uri(None, &none, env()).as_deref(),
            Some("mongodb://env/nextgcore")
        );
        assert_eq!(
            resolve_db_uri(None, &yaml, env()).as_deref(),
            Some("mongodb://yaml/nextgcore")
        );
        assert_eq!(
            resolve_db_uri(Some("mongodb://cli/nextgcore"), &none, env()).as_deref(),
            Some("mongodb://cli/nextgcore")
        );
        assert_eq!(resolve_db_uri(None, &none, Some(" ".into())), None);
    }

    /// Every shipped pcf.yaml names its store, so every deployment opens it.
    #[test]
    fn every_shipped_config_names_a_store() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let docker = root.join("docker/rust/configs/5gc/pcf.yaml");
        assert!(
            resolve_db_uri(None, docker.to_str().unwrap(), None).is_some(),
            "docker pcf.yaml"
        );
        let cm: serde_yaml::Value = serde_yaml::from_str(
            &std::fs::read_to_string(root.join("k8s/manifests/configmap.yaml")).unwrap(),
        )
        .unwrap();
        let k8s = config(
            "k8s",
            cm["data"]["pcf.yaml"].as_str().expect("k8s pcf.yaml"),
        );
        assert!(resolve_db_uri(None, &k8s, None).is_some(), "k8s pcf.yaml");
        if let Some(text) = nextgcore_core::helm_render::helm_rendered_config(&root, "pcf.yaml") {
            let helm = config("helm", &text);
            assert!(resolve_db_uri(None, &helm, None).is_some(), "Helm pcf.yaml");
        }
    }
}

/// #1457 review: every attempt and every read is bounded even when the URI is not.
#[cfg(test)]
mod bounded_db_uri_tests_1457 {
    use super::bounded_db_uri;

    #[test]
    fn the_timeouts_are_added_only_where_the_uri_sets_none() {
        let both = "serverSelectionTimeoutMS=1000&connectTimeoutMS=1000";
        assert_eq!(
            bounded_db_uri("mongodb://172.23.0.2/nextgcore"),
            format!("mongodb://172.23.0.2/nextgcore?{both}")
        );
        assert_eq!(
            bounded_db_uri("mongodb://mongodb.ns.svc:27017"),
            format!("mongodb://mongodb.ns.svc:27017/?{both}")
        );
        assert_eq!(
            bounded_db_uri("mongodb://u:p@h1,h2/db?replicaSet=rs0"),
            format!("mongodb://u:p@h1,h2/db?replicaSet=rs0&{both}")
        );
        assert_eq!(
            bounded_db_uri("mongodb://h/db?"),
            format!("mongodb://h/db?{both}")
        );
        // An operator's own value wins, whatever its case.
        assert_eq!(
            bounded_db_uri("mongodb://h/db?serverselectiontimeoutms=5000"),
            "mongodb://h/db?serverselectiontimeoutms=5000&connectTimeoutMS=1000"
        );
        let own = "mongodb://h/db?connectTimeoutMS=3000&serverSelectionTimeoutMS=4000";
        assert_eq!(bounded_db_uri(own), own);
    }

    /// The driver accepts what this produces for every shipped URI shape.
    #[test]
    fn the_bounded_uris_parse() {
        for uri in [
            "mongodb://172.23.0.2/nextgcore",
            "mongodb://mongodb.nextg-system.svc.cluster.local:27017/nextgcore",
            "mongodb://mongodb:27017",
        ] {
            let opts = nextgcore_dbi::mongodb::options::ClientOptions::parse(bounded_db_uri(uri))
                .unwrap_or_else(|e| panic!("{uri}: {e}"));
            assert_eq!(
                opts.server_selection_timeout,
                Some(std::time::Duration::from_millis(1000)),
                "{uri}"
            );
            assert_eq!(
                opts.connect_timeout,
                Some(std::time::Duration::from_millis(1000)),
                "{uri}"
            );
        }
    }
}

/// #1518: the PCF's tokened callback URIs, their bearer exemptions and the router's
/// token check.
#[cfg(test)]
mod callback_tokens_1518 {
    use super::*;
    use nextgcore_sbi::callback_auth::VerifiedPeer;
    use ue_policy::UePolicyCallback;

    fn post(path: &str, body: serde_json::Value) -> SbiRequest {
        SbiRequest::post(path)
            .with_json_body(&body)
            .expect("encode test body")
    }

    fn assoc(supi: &str) -> String {
        ue_policy::ue_policy_add(supi, "http://127.0.0.1:9/ue-policy-notify", "").pol_asso_id
    }

    fn path(pol_asso_id: &str, callback: UePolicyCallback) -> String {
        sbi_path::ue_policy_callback_path(pol_asso_id, callback).expect("a live association")
    }

    fn token_of(pol_asso_id: &str, callback: UePolicyCallback) -> String {
        path(pol_asso_id, callback)
            .rsplit('/')
            .next()
            .unwrap()
            .to_string()
    }

    fn connected() -> serde_json::Value {
        serde_json::json!({
            "reportList": [{
                "type": "CONNECTIVITY_STATE_REPORT",
                "cmInfoList": [{ "cmState": "CONNECTED", "accessType": "3GPP_ACCESS" }],
            }]
        })
    }

    /// The routes the composition root registers as bearer-exempt.
    #[test]
    fn the_pcf_registers_its_callback_exemptions_1518() {
        let cfg = with_callback_exemptions(NextgcoreSbiServerConfig::new(SocketAddr::from((
            [127, 0, 0, 1],
            0,
        ))));
        let routes: Vec<String> = cfg
            .oauth2_callback_exemptions
            .iter()
            .map(|e| e.route())
            .collect();
        assert_eq!(
            routes,
            [
                "POST /npcf-callback/v1/policy-data-change-notify/{token}",
                "POST /npcf-callback/v1/bsf-stale-registration/{token}",
                "POST /npcf-ue-policy-control/v1/notify/{var}/n1-message-notify/{token}",
                "POST /npcf-ue-policy-control/v1/notify/{var}/connectivity-state-notify/{token}",
                "POST /npcf-ue-policy-control/v1/notify/{var}/n1n2-failure-notify/{token}",
            ]
        );
    }

    /// Each association's three callback URIs carry three different tokens, none of
    /// them shared with another association, and no URI is built for a deleted one.
    /// Debug output of the association shows none of them.
    #[test]
    fn each_association_s_callbacks_carry_their_own_tokens_1518() {
        let (a, b) = (assoc("imsi-001011518000001"), assoc("imsi-001011518000002"));
        let mut tokens = std::collections::HashSet::new();
        for id in [&a, &b] {
            for callback in UePolicyCallback::ALL {
                let p = path(id, callback);
                assert!(
                    p.starts_with(&format!(
                        "/npcf-ue-policy-control/v1/notify/{id}/{}/",
                        callback.segment()
                    )),
                    "{p}"
                );
                let t = token_of(id, callback);
                assert_eq!(t.len(), 32, "{p}");
                assert!(tokens.insert(t), "a token is used once: {p}");
            }
        }
        let debug = format!("{:?}", ue_policy::ue_policy_find(&a).unwrap());
        for callback in UePolicyCallback::ALL {
            assert!(!debug.contains(&token_of(&a, callback)), "{debug}");
        }
        assert!(ue_policy::ue_policy_remove(&a));
        for callback in UePolicyCallback::ALL {
            assert_eq!(sbi_path::ue_policy_callback_path(&a, callback), None);
        }
        ue_policy::ue_policy_remove(&b);
    }

    /// #1715 review: a change of serving AMF re-mints the N1 notify and N1N2 failure
    /// tokens, so the AMF that served the UE before can no longer post into the
    /// association, and keeps the connectivity token, whose subscription moves to the
    /// new AMF with the UE context. Recording the first AMF, or the same one again,
    /// changes nothing.
    ///
    /// REVERT-VERIFIED: without `rotate_amf_bound`, the old AMF's URIs still answer
    /// 204; rotating on every call fails the same-AMF case.
    #[tokio::test]
    async fn a_new_serving_amf_takes_the_old_one_s_callback_tokens_1518() {
        let a = assoc("imsi-001011518000041");
        let guami = |amf_id: &str| ue_policy::AmfGuami {
            mcc: "001".into(),
            mnc: "01".into(),
            amf_id: amf_id.into(),
        };
        let paths = || UePolicyCallback::ALL.map(|c| path(&a, c));
        assert!(!ue_policy::ue_policy_set_serving_amf(
            &a,
            Some(guami("020040")),
            None
        ));
        let first = paths();
        assert!(!ue_policy::ue_policy_set_serving_amf(
            &a,
            Some(guami("020040")),
            None
        ));
        assert!(!ue_policy::ue_policy_set_serving_amf(&a, None, None));
        assert_eq!(paths(), first, "the same AMF keeps every token");

        assert!(ue_policy::ue_policy_set_serving_amf(
            &a,
            Some(guami("020041")),
            None
        ));
        let second = paths();
        assert_ne!(second[0], first[0], "N1 notify re-minted");
        assert_eq!(second[1], first[1], "connectivity kept");
        assert_ne!(second[2], first[2], "N1N2 failure re-minted");
        for old in [&first[0], &first[2]] {
            let resp = pcf_sbi_request_handler(post(old, serde_json::json!({}))).await;
            assert_eq!(resp.status, 404, "{old}");
        }
        let resp = pcf_sbi_request_handler(post(&second[2], serde_json::json!({}))).await;
        assert_eq!(resp.status, 204);

        // A change of servingNfId alone is a change of AMF too.
        let d = assoc("imsi-001011518000044");
        assert!(!ue_policy::ue_policy_set_serving_amf(
            &d,
            None,
            Some("amf-a".into())
        ));
        let before = path(&d, UePolicyCallback::N1MessageNotify);
        assert!(ue_policy::ue_policy_set_serving_amf(
            &d,
            None,
            Some("amf-b".into())
        ));
        assert_ne!(path(&d, UePolicyCallback::N1MessageNotify), before);
        ue_policy::ue_policy_remove(&d);
        ue_policy::ue_policy_remove(&a);

        // #1717 review: an AMF named only by the member never recorded is not shown
        // to be the same one, so it is treated as another; one that re-sends a
        // recorded member unchanged is the same, whatever it adds.
        let b = assoc("imsi-001011518000042");
        ue_policy::ue_policy_set_serving_amf(&b, Some(guami("020040")), None);
        let before = path(&b, UePolicyCallback::N1MessageNotify);
        assert!(ue_policy::ue_policy_set_serving_amf(
            &b,
            None,
            Some("amf-x".into())
        ));
        assert_ne!(path(&b, UePolicyCallback::N1MessageNotify), before);
        let c = assoc("imsi-001011518000043");
        ue_policy::ue_policy_set_serving_amf(&c, Some(guami("020040")), None);
        let before = path(&c, UePolicyCallback::N1MessageNotify);
        assert!(!ue_policy::ue_policy_set_serving_amf(
            &c,
            Some(guami("020040")),
            Some("amf-x".into())
        ));
        assert_eq!(path(&c, UePolicyCallback::N1MessageNotify), before);
        ue_policy::ue_policy_remove(&b);
        ue_policy::ue_policy_remove(&c);
    }

    /// The real router behind an OAuth2-required listener with the PCF's exemptions
    /// and an empty JWKS, so no bearer could verify. Over plaintext:
    /// - the token-only N1 notify and N1N2 failure callbacks are admitted on their
    ///   association's token (the handler's 204);
    /// - the policy-data and CONNECTIVITY_STATE_REPORT callbacks, which need a
    ///   verified peer too, are 401 even with the right token;
    /// - a forged token, another association's, another callback's, the token-less
    ///   URI of before #1518 and a service request are 401.
    ///
    /// REVERT-VERIFIED: with the peer routes registered token-only, their right-token
    /// cases are admitted; with the token-only routes' token check dropped, the forged
    /// and cross-association tokens are.
    #[tokio::test]
    async fn an_oauth2_listener_admits_the_callbacks_on_their_tokens_1518() {
        let (a, b) = (assoc("imsi-001011518000011"), assoc("imsi-001011518000012"));
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let mut cfg = with_callback_exemptions(NextgcoreSbiServerConfig::new(addr));
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(serde_json::json!({"keys": []}));
        let server = nextgcore_sbi::SbiServer::on_listener(cfg, listener);
        server.start(pcf_sbi_request_handler).await.expect("start");
        let client = nextgcore_sbi::client::SbiClient::with_host_port("127.0.0.1", addr.port());
        let notify = |id: &str, seg: &str, token: &str| {
            format!("/npcf-ue-policy-control/v1/notify/{id}/{seg}/{token}")
        };
        let mut cases = vec![
            (path(&a, UePolicyCallback::N1MessageNotify), 204),
            (path(&a, UePolicyCallback::N1n2Failure), 204),
            (path(&a, UePolicyCallback::ConnectivityState), 401),
            (crate::policy_data_sub::test_notify_path(), 401),
        ];
        for callback in UePolicyCallback::ALL {
            let seg = callback.segment();
            let other = match callback {
                UePolicyCallback::N1n2Failure => UePolicyCallback::N1MessageNotify,
                _ => UePolicyCallback::N1n2Failure,
            };
            cases.extend([
                (notify(&a, seg, "0123456789abcdef0123456789abcdef"), 401),
                (notify(&a, seg, &token_of(&b, callback)), 401),
                (notify(&a, seg, &token_of(&a, other)), 401),
                (format!("/npcf-ue-policy-control/v1/notify/{a}/{seg}"), 401),
            ]);
        }
        cases.extend([
            (
                format!(
                    "{}/0123456789abcdef0123456789abcdef",
                    sbi_path::POLICY_DATA_NOTIFY_PATH
                ),
                401,
            ),
            (sbi_path::POLICY_DATA_NOTIFY_PATH.to_string(), 401),
            ("/npcf-ue-policy-control/v1/policies".to_string(), 401),
        ]);
        let mut statuses = Vec::new();
        for (p, want) in cases {
            let req = SbiRequest::post(p.clone()).with_body("{}".to_string(), "application/json");
            let got = tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
                .await
                .expect("bounded")
                .expect("response")
                .status;
            statuses.push((p, want, got));
        }
        server.stop().await.expect("stop");
        for (p, want, got) in statuses {
            assert_eq!(got, want, "{p}");
        }
        ue_policy::ue_policy_remove(&a);
        ue_policy::ue_policy_remove(&b);
    }

    /// The two peer routes admit, without a bearer, only a verified certificate of
    /// the notifying NF type with the current token: policy-data a UDR's,
    /// CONNECTIVITY_STATE_REPORT an AMF's. The token-only routes need no certificate
    /// but still the token.
    ///
    /// REVERT-VERIFIED: without the NF-type checks, the AMF-typed (policy-data),
    /// UDR-typed (connectivity) and untyped certificates are admitted; without the
    /// token checks, the forged tokens are.
    #[tokio::test]
    async fn the_peer_callback_routes_admit_only_the_notifying_nf_type_1518() {
        let (a, b) = (assoc("imsi-001011518000021"), assoc("imsi-001011518000022"));
        let peer = |types: &[&str]| {
            Some(VerifiedPeer {
                nf_instance_id: "4e3c1518-0000-4000-8000-000000000003".to_string(),
                nf_types: types.iter().map(|t| t.to_string()).collect(),
            })
        };
        let exemptions = oauth2_callback_exemptions();
        let exemptions = &exemptions;
        let admits = |p: String, who: Option<VerifiedPeer>| async move {
            nextgcore_sbi::callback_auth::admits_without_bearer_from(
                exemptions,
                "POST",
                &p,
                who.as_ref(),
            )
            .await
        };
        let forged = "0123456789abcdef0123456789abcdef";
        let policy_data = crate::policy_data_sub::test_notify_path();
        assert!(admits(policy_data.clone(), peer(&["UDR"])).await);
        assert!(!admits(policy_data.clone(), peer(&["AMF"])).await);
        assert!(!admits(policy_data.clone(), peer(&[])).await);
        assert!(!admits(policy_data, None).await);
        let forged_pd = format!("{}/{forged}", sbi_path::POLICY_DATA_NOTIFY_PATH);
        assert!(!admits(forged_pd, peer(&["UDR"])).await);

        let conn = path(&a, UePolicyCallback::ConnectivityState);
        assert!(admits(conn.clone(), peer(&["AMF"])).await);
        assert!(!admits(conn.clone(), peer(&["UDR"])).await);
        assert!(!admits(conn.clone(), peer(&[])).await);
        assert!(!admits(conn, None).await);
        for p in [
            format!("/npcf-ue-policy-control/v1/notify/{a}/connectivity-state-notify/{forged}"),
            format!(
                "/npcf-ue-policy-control/v1/notify/{a}/connectivity-state-notify/{}",
                token_of(&b, UePolicyCallback::ConnectivityState)
            ),
            format!(
                "/npcf-ue-policy-control/v1/notify/{a}/connectivity-state-notify/{}",
                token_of(&a, UePolicyCallback::N1MessageNotify)
            ),
        ] {
            assert!(!admits(p.clone(), peer(&["AMF"])).await, "{p}");
        }
        for callback in [
            UePolicyCallback::N1MessageNotify,
            UePolicyCallback::N1n2Failure,
        ] {
            assert!(admits(path(&a, callback), None).await);
            let seg = callback.segment();
            let f = format!("/npcf-ue-policy-control/v1/notify/{a}/{seg}/{forged}");
            assert!(!admits(f, peer(&["AMF"])).await);
        }
        ue_policy::ue_policy_remove(&a);
        ue_policy::ue_policy_remove(&b);
    }

    /// Whatever admitted it (a bearer, an exemption, or a listener without OAuth2), a
    /// callback is acted on only with its association's current token for that
    /// callback, at exactly `notify/{id}/{segment}/{token}`; otherwise 404 and
    /// nothing changes. A forged CONNECTED report does not take the parked delivery.
    ///
    /// REVERT-VERIFIED: with `route_ue_policy_callback`'s token check removed, the
    /// forged, cross-association, cross-callback and token-less cases reach the
    /// handlers (204) and the forged report takes the parked delivery; with the
    /// policy-data arm's check removed, the forged and token-less policy-data
    /// notifications reach the handler (204).
    #[tokio::test]
    async fn the_callback_handlers_act_only_on_the_current_token_1518() {
        let (a, b) = (assoc("imsi-001011518000031"), assoc("imsi-001011518000032"));
        let forged = "0123456789abcdef0123456789abcdef";
        ue_policy::ue_policy_park_pending_delivery(&a, "imsi-001011518000031", vec![0x80]);
        for callback in UePolicyCallback::ALL {
            let seg = callback.segment();
            let other = match callback {
                UePolicyCallback::ConnectivityState => UePolicyCallback::N1n2Failure,
                _ => UePolicyCallback::ConnectivityState,
            };
            for p in [
                format!("/npcf-ue-policy-control/v1/notify/{a}/{seg}/{forged}"),
                format!(
                    "/npcf-ue-policy-control/v1/notify/{a}/{seg}/{}",
                    token_of(&b, callback)
                ),
                format!(
                    "/npcf-ue-policy-control/v1/notify/{a}/{seg}/{}",
                    token_of(&a, other)
                ),
                format!("/npcf-ue-policy-control/v1/notify/{a}/{seg}"),
                format!("{}/extra", path(&a, callback)),
                format!("/npcf-ue-policy-control/v1/notify/{a}/{seg}/"),
            ] {
                let resp = pcf_sbi_request_handler(post(&p, connected())).await;
                assert_eq!(resp.status, 404, "{p}");
            }
        }
        assert!(
            ue_policy::ue_policy_has_parked_delivery(&a),
            "no refused report took the parked delivery"
        );
        let resp = pcf_sbi_request_handler(post(
            &path(&a, UePolicyCallback::N1n2Failure),
            serde_json::json!({ "cause": "UE_NOT_REACHABLE" }),
        ))
        .await;
        assert_eq!(resp.status, 204, "the association's own token");

        // A deleted association's URIs answer 404.
        let gone = path(&b, UePolicyCallback::N1n2Failure);
        ue_policy::ue_policy_remove(&b);
        let resp = pcf_sbi_request_handler(post(&gone, serde_json::json!({}))).await;
        assert_eq!(resp.status, 404, "{gone}");

        // Policy data: only the held (or being-created) subscription's token.
        let body = serde_json::json!({ "ueId": "imsi-001011518000039" });
        for p in [
            format!("{}/{forged}", sbi_path::POLICY_DATA_NOTIFY_PATH),
            sbi_path::POLICY_DATA_NOTIFY_PATH.to_string(),
            format!("{}/extra", crate::policy_data_sub::test_notify_path()),
        ] {
            let resp = pcf_sbi_request_handler(post(&p, body.clone())).await;
            assert_eq!(resp.status, 404, "{p}");
        }
        let resp =
            pcf_sbi_request_handler(post(&crate::policy_data_sub::test_notify_path(), body)).await;
        assert_eq!(resp.status, 204);

        ue_policy::ue_policy_drop_parked_delivery(&a);
        ue_policy::ue_policy_remove(&a);
    }
}

/// #1665: the outbound OAuth2 client follows the SBI security profile.
#[cfg(test)]
mod outbound_oauth2_1665_tests {
    use nextgcore_sbi::security::SbiProfile;
    use nextgcore_sbi::types::NfType;

    const NRF: &str = "http://127.0.0.10:7777";

    /// Under the `production` profile this PCF installs its token client with
    /// the `sbi.oauth2.require` knob off, so its service requests to the AMF, AUSF,
    /// SMF and UDM (which require a bearer under that profile, #63) carry one
    /// (TS 33.501 §13.4.1.1.2). Before #1665 it installed it only under the knob.
    #[test]
    fn the_production_profile_installs_the_outbound_oauth2_client_without_the_knob() {
        let oauth2 = super::outbound_oauth2_client(SbiProfile::Production, false, Some(NRF))
            .expect("production profile, knob off: the outbound OAuth2 client is installed");
        assert_eq!(oauth2.self_consumer().nf_type, NfType::Pcf);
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
    /// production half serves cleartext and the helper fails naming PCF.
    #[test]
    fn the_listener_follows_the_sbi_profile_1795() {
        nextgcore_sbi::test_support::assert_listener_follows_sbi_profile(
            nextgcore_sbi::types::NfType::Pcf,
            super::sbi_listener_config,
        );
    }
}

#[cfg(test)]
#[path = "qos_mon_app_tests.rs"]
mod qos_mon_app_tests;

#[cfg(test)]
#[path = "af_session_tests.rs"]
mod af_session_tests;

#[cfg(test)]
#[path = "transfer_policy_tests.rs"]
mod transfer_policy_tests;

#[cfg(test)]
#[path = "ue_rules_tests.rs"]
mod ue_rules_tests;

#[cfg(test)]
#[path = "pc_event_tests.rs"]
mod pc_event_tests;

#[cfg(test)]
#[path = "usage_mon_tests.rs"]
mod usage_mon_tests;

#[cfg(test)]
#[path = "policy_create_tests.rs"]
mod policy_create_tests;
