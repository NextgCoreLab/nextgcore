//! NextGCore EES (Edge Enabler Server)
//!
//! The EES is an Edge Enabler Layer entity (TS 23.558 / TS 24.558 / TS 29.558),
//! NOT a 5GC NRF-discoverable NF (there is no `nfType "EES"` in TS 29.510). It
//! exposes the `eees-*` service APIs with the `{apiRoot}/<apiName>/<apiVersion>`
//! layout and self-registers toward the Edge Configuration Server (ECS) over
//! EDGE-6, not the NRF.
//!
//! Implemented (Batch 1):
//! - eesd-01: `eees-*` apiName routing + ECS-registration scaffold; the bespoke
//!   `nees-*`/NRF/`NfType::Ees` self-registration is removed.
//! - eesd-02: `EASRegistration`/`EASProfile`/`EndPoint` data model (`types.rs`)
//!   with mandatory-IE rejection (400 ProblemDetails).
//! - eesd-03: server-minted `registrationId` resource key; consumer `easId`
//!   preserved verbatim and indexed separately.
//! - eesd-08: per-operation OAuth2 authorization (`auth::require_oauth2`).
//!
//! Implemented (Batch 2):
//! - eesd-04: EAS Registration update — PUT full-replace (reject `easId` change)
//!   and PATCH RFC 7396 merge (200/204).
//! - eesd-05: full EAS Discovery (`EasDiscoveryReq`/`Resp`/filter on
//!   every `EasCharacteristics` member, `acChars`, `appGroupProfile`) +
//!   `/subscriptions` CRUD + notify.
//! - eesd-06: EEC Registration API (`eees-eecregistration`, `eec.rs`) with a
//!   server-minted `registrationId` + `expTime` lifecycle.
//! - eesd-11: `suppFeat` negotiation (echoed) + valid 3GPP ProblemDetails causes.
//! - eesd-12: EAS/EEC `expTime` + a periodic lifecycle sweep.
//!
//! Implemented (eesd-07):
//! - eesd-07: Application Context Relocation (ACR) suite (`acr.rs`) — three
//!   service APIs: `eees-appctxtreloc` (Determine/Initiate/Declare, TS 24.558
//!   §5.5), `eees-eel-acr` (EEL-managed ACR, TS 29.558 §5.11), and
//!   `eees-acrstatus-update` (ACR status update, TS 29.558 §5.12). ACR state
//!   machine keyed by (eecId, sEasId) in `EesContext`. Notification delivery
//!   is STUB (logged; no live EAS/EEC callback peer). The legacy bespoke
//!   `nees-uecontexttransfer` route is absent (removed in eesd-01).
//!
//!
//! Implemented (eesd-13):
//! - eesd-13: remaining EES service APIs (`services.rs`) — CEA
//!   (`eees-cea`, TS 29.558 §5.14), AppClientInformation
//!   (`eees-appclientinformation`, TS 29.558 §5.5), ACRManagementEvent
//!   (`eees-acrmgntevent`, TS 29.558 §5.8), EECContextRelocation
//!   (`eees-eeccontextreloc`, TS 29.558 §5.10), ACRParameterInformation
//!   (`eees-acr-param`, TS 29.558 §5.13).
//!
//! Implemented (#106) — the capability-exposure surface (`capabilities.rs`).
//! Five service APIs had NO dispatch arm at all and answered 404 for every
//! request; all five are now routed:
//! - `eees-easinfoprov` (TS 24.558 EAS Information Provisioning) — served
//!   locally from this EES's own state: ACR-scenario announcement (204),
//!   ACR-scenario selection (200, intersected with what this EES can actually
//!   execute), and EAS selection (200 from the registered EAS profiles).
//! - `eees-ueidentifier` (TS 29.558 §5.7) — `fetch`/`get` return an `edgeUeId`
//!   for a UE this EES serves; an IP-only request is `501` (needs the CN UE-ID
//!   leg) and an unknown GPSI is `404`.
//! - `eees-uelocation` over a NEF (`ees.ue_location`), else 501
//! - `eees-session-with-qos`, `eees-tie` — `501
//!   NOT_IMPLEMENTED` with a ProblemDetails naming the missing 5GC leg. 501 and
//!   not 503, because a retry can never succeed; and refused rather than
//!   accepted, because a stored session that actuates nothing, or a subscription
//!   that can never notify, fails silently.
//!
//! Also #106: the `eees-eel-acr` ACT status subscription resource
//! (`/subscriptions`, `/subscriptions/{subscriptionId}`) is served, and
//! `ACTStatusNotif` is emitted when an ACR reaches a terminal ACT outcome.
//!
//! Implemented (Wave 6, D1+D2):
//! - D1: `eees-appclientinformation` bodies are spec-exact
//!   `ACInfoSubscription` (TS29558_Eees_AppClientInformation.yaml; sole
//!   mandatory IE `easId`); PUT is a validated full replace while PATCH is an
//!   RFC 7396 merge restricted to the `ACInfoSubscriptionPatch` members; the
//!   non-spec collection GET now answers 405.
//! - D2: `eees-eeccontextreloc` push takes the spec `EECContextPush`
//!   envelope ({eesId, eecCntx{eecId, cntxId}}) answering 204 (or 200
//!   `EECContextPushRes` when `acrScenariosSelReq` selects scenarios), and
//!   pull is `GET /eec-contexts?ees-id=..&eec-cntx-id=..` (both REQUIRED);
//!   the bespoke path-param pull and list are gone (404/405).
//! - D3: `eees-cea` is the spec custom operation `POST /declare` taking
//!   `CommonEASInfo` (required requestorId/easId/easEndPt/appGrpId → 204;
//!   200 `CommonEASInfoDecResp` reserved for a real `grpConnInfo` list);
//!   the fabricated `/announcements` CRUD collection is gone (404).
//! - D4: `eees-acr-param` is the spec custom operation `POST /send-acrparamsinfo`
//!   taking `ACRParamsInfo` (the consumer PUSHES ACR parameters TO the EES →
//!   204, merged into the eecId-keyed ACR state); the reversed bespoke lookup
//!   query is gone (404).
//! - D5: `eees-acrevents` (TS 24.558 §6.4, `acrevents.rs`) — the ACR events
//!   subscribe/notify API and conformant T-EAS delivery path. POST
//!   /subscriptions (201 + Location, spec `ACREventsSubscription`), PUT/PATCH
//!   (merge-patch)/DELETE on the individual resource (no GET — the yaml defines
//!   none). Determine → `TARGET_INFORMATION` (trgtInfo.trgetEASInfo = selected
//!   T-EAS) and Declare/status-update → `ACR_COMPLETE` (acrStatus.tEasEndpoint)
//!   build spec `ACRInfoNotification`s and hand them to the [`notifier`] seam
//!   (D5 stub queues; D6 delivers the outbound POST).
//!
//! DEFERRED (flagged): eesd-09/10 (UE location/identifier exposure —
//! NEF-path-blocked), eesd-14 (standalone conformance suite; tests colocated).

use anyhow::{Context, Result};
use clap::Parser;
use nextgcore_sbi::callback_auth::OAuth2CallbackExemption;
use nextgcore_sbi::log_redact::log_ue;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{
    send_bad_request, send_error, send_method_not_allowed, send_not_found, SbiServer,
    SbiServerConfig as NextgcoreSbiServerConfig,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

mod acr;
mod acr_notify; // #3034, #3035: the ACR management events this EES observes
#[cfg(test)]
mod acr_notify_tests;
mod acr_relocation;
#[cfg(test)]
mod acr_relocation_tests;
mod acrevents;
mod auth;
mod capabilities;
#[cfg(feature = "demo-d443f-compute-upf")]
mod compute_upf; // nextgsim#476: demo d443f-compute-upf (EDN filter by request source)
mod context;
mod demos; // X3 (nextgsim#472, #476): the demos this build registers, and their /metrics
mod disc_notify; // #3709: the location of the UE in the discovery notifications
mod eas_policy; // ees.eas_policy: who may register which EAS, and where
mod ecs_registration;
mod ecs_role; // #107: the ECS role (EDGE-4 provisioning, EDGE-6 registration, discovery)
#[cfg(feature = "demo-d443a-edge-budget")]
mod edge_budget; // nextgsim#471: demo d443a-edge-budget (QOS_MON consumer, budget ranking)
mod edge_ue_id; // the edgeUeId of eees-ueidentifier and its key
mod eec;
mod eec_context; // #3042: the EEC context of a registration
#[cfg(test)]
mod eec_context_tests;
mod eec_policy; // ees.eec_policy: which consumer registers for which UE
mod eec_token; // the access tokens that an ECS gives to an EEC
#[cfg(feature = "demo-d443b-eas-lifecycle")]
mod instantiation; // nextgsim#472: demo d443b-eas-lifecycle (Act 1, instantiation on a discovery miss)
mod notifier;
mod nrf_af; // #1529: the EES as an AF at the NRF, for 5GC access tokens
mod relocation;
mod served; // who may act for a UE or an EAS
mod services;
mod types;
mod ue_location; // #3044: eees-uelocation over the monitoring events of the NEF
mod ue_position; // where a UE is, compared with the service area of an EES or EAS

use acr::{
    ACRUpdateData, AcrContextError, AcrDecReq, AcrDetermReq, AcrInitReq, AcrState, AcrStatus,
    EELACRReq,
};
use acrevents::{ACRCompleteEventInfo, ACREventsSubscription, ACRInfoNotification, TargetInfo};
use context::{
    ees_context_final, ees_context_init, ees_self, EecRegisterError, EesContext, Owned, UpdateError,
};
use eec::EecRegistration;
use nextgcore_sbi::owner_binding;
use served::Actor;
use services::{
    ACInfoSubscription, ACRParamsInfo, AcrMgntEventsSubscription, CommonEASInfo, EECContextPush,
    EECContextPushRes, SessionContexts,
};
use types::{cause, EasDiscoveryReq, EasDiscoveryResp, EasDiscoverySubscription, EasRegistration};
use ue_position::UePosition;

/// Interval (seconds) between lifecycle sweeps that drop expired registrations.
const LIFECYCLE_SWEEP_INTERVAL_SECS: u64 = 30;

/// Resource path prefix for EEC registration resources.
const EECREG_REGISTRATIONS_PATH: &str = "/eees-eecregistration/v1/registrations";

/// Resource path prefix for EAS discovery subscription resources.
const EASDISC_SUBSCRIPTIONS_PATH: &str = "/eees-easdiscovery/v1/subscriptions";

/// Resource path prefix (relative to the EES apiRoot) for the individual EAS
/// registration resources — `{apiRoot}/eees-easregistration/v1/registrations`.
const EASREG_REGISTRATIONS_PATH: &str = "/eees-easregistration/v1/registrations";

/// Resource path prefix for App Client Information subscriptions (eesd-13).
/// TS 29.558 §8.4.2: the Eees_AppClientInformation API is an AC-information
/// reporting subscription hosted at `/subscriptions` (not `/app-client-infos`).
const APPCLIENTINFO_RESOURCES_PATH: &str = "/eees-appclientinformation/v1/subscriptions";

/// Resource path prefix for ACR Management Event subscription resources (eesd-13).
const ACRMGNTEVENT_SUBSCRIPTIONS_PATH: &str = "/eees-acrmgntevent/v1/subscriptions";

/// Resource path prefix for ACR events subscription resources
/// (`eees-acrevents`, TS 24.558 §6.4, D5).
const ACREVENTS_SUBSCRIPTIONS_PATH: &str = "/eees-acrevents/v1/subscriptions";

/// Resource collection path for the `eees-eel-acr` ACT status subscriptions
/// (#106); used to build the `Location` header of a created subscription.
const EEL_ACR_SUBSCRIPTIONS_PATH: &str = "/eees-eel-acr/v1/subscriptions";

/// NextGCore EES - Edge Enabler Server
#[derive(Parser, Debug)]
#[command(name = "nextgcore-eesd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core Edge Enabler Server (TS 23.558)", long_about = None)]
struct Args {
    /// Configuration file path
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/ees.yaml")]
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

    /// SBI server address
    /// Without it, `ees.sbi.server[0].address` from the config file, else
    /// 127.0.0.1 (#1308, #1312). The port likewise defaults to the file, else 7814.
    #[arg(long)]
    sbi_addr: Option<String>,

    /// The SBI host advertised in the NRF NFProfile and callback URIs. Without it,
    /// `NEXTGCORE_SBI_ADVERTISE`, else `ees.sbi.server[0].advertise`, else the
    /// bind address; a wildcard is never advertised (#1312).
    #[arg(long)]
    sbi_advertise: Option<String>,

    /// SBI server port
    #[arg(long)]
    sbi_port: Option<u16>,

    /// Enable TLS
    #[arg(long)]
    tls: bool,

    /// TLS certificate file
    #[arg(long)]
    tls_cert: Option<String>,

    /// TLS key file
    #[arg(long)]
    tls_key: Option<String>,

    /// Maximum EAS registrations
    #[arg(long, default_value = "512")]
    max_eas: usize,

    /// Maximum ACR records; one consumer has at most half of them (#3038)
    #[arg(long, default_value = "4096")]
    max_acr_records: usize,

    /// Maximum EEC contexts; one source EES has at most half of them (#3038)
    #[arg(long, default_value = "1024")]
    max_eec_contexts: usize,

    /// Seconds an ACR without a result is kept, and an EEC context whose EEC is not
    /// registered here (#3038)
    #[arg(long, default_value = "3600", value_parser = clap::value_parser!(i64).range(1..))]
    relocation_lifetime_secs: i64,

    /// ECS apiRoot for EES self-registration over EDGE-6 (TS 29.558 §9.1).
    /// When unset, the registration request is built and logged but skipped
    /// (no live ECS peer in this stack).
    #[arg(long)]
    ecs_uri: Option<String>,

    /// NRF apiRoot (#1529). When set, the EES registers at the NRF as an AF
    /// (TS 23.558 §6.2: the EES acts as an AF toward the 5GC) and presents an
    /// NRF-issued OAuth2 access token (TS 33.501 §13.4.1) on its requests to 5GC
    /// NFs, today the demo's Nsmf_EventExposure Subscribe. Unset: no NRF, and
    /// those requests carry no token.
    #[arg(long)]
    nrf_uri: Option<String>,

    /// EES identifier advertised to the ECS (eesId). Defaults to a fresh UUID.
    #[arg(long)]
    ees_id: Option<String>,

    /// Path to a JSON JWKS used to verify OAuth2 access tokens (CAPIF/NRF
    /// issuer). When unset, every protected operation fails closed with 401
    /// (authorization is mandatory, TS 29.558 §6).
    #[arg(long)]
    oauth2_jwks_file: Option<String>,

    /// Notification callback delivery (D6): maximum attempts per notification
    /// before the delivery is dropped (bounded retry, TS 29.558 §6).
    #[arg(long, default_value = "3")]
    callback_max_attempts: u32,

    /// Notification callback delivery (D6): base backoff between retries, in
    /// milliseconds. A present `Retry-After` response header takes precedence.
    #[arg(long, default_value = "1000")]
    callback_backoff_ms: u64,

    /// Notification callback delivery (D6): per-attempt request timeout, in
    /// seconds.
    #[arg(long, default_value = "5")]
    callback_timeout_secs: u64,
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

/// The config file's root, for the `demo:` block. A missing file is no block.
fn config_root(config_path: &str) -> Result<serde_yaml::Value> {
    match std::fs::read_to_string(config_path) {
        Ok(content) => serde_yaml::from_str(&content)
            .map_err(|e| anyhow::anyhow!("config file '{config_path}' does not parse: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(serde_yaml::Value::Null),
        Err(e) => anyhow::bail!("cannot read the config file '{config_path}': {e}"),
    }
}

/// Load the OAuth2 verification JWKS from `path` into the process-global store.
fn load_oauth2_jwks(path: &str) {
    match std::fs::read_to_string(path) {
        Ok(content) => match serde_json::from_str::<serde_json::Value>(&content) {
            Ok(jwks) => {
                auth::set_auth_jwks(jwks);
                log::info!("Loaded OAuth2 verification JWKS from {path}");
            }
            Err(e) => log::error!("Failed to parse OAuth2 JWKS file {path}: {e}"),
        },
        Err(e) => log::error!("Failed to read OAuth2 JWKS file {path}: {e}"),
    }
}

/// #1795: the EES's listener under the SBI security profile. The EES is an
/// edge-enablement server (TS 23.558), not a 5GC SBI NF: its callers are EECs
/// on UEs and EASes, which hold no operator client certificate and no
/// NRF-issued token, and its own per-operation gate (`auth`) does the token
/// checks TS 33.558 asks for. So `production` here means TLS from `policy`'s
/// certificate paths, whatever `--tls` said, and a startup failure naming a
/// missing certificate rather than cleartext. Under `dev` the config is left
/// as `--tls` made it.
fn sbi_listener_config(
    config: NextgcoreSbiServerConfig,
    profile: nextgcore_sbi::security::SbiProfile,
    policy: &nextgcore_sbi::security::SbiSecurityPolicy,
    nrf_uri: &str,
) -> nextgcore_sbi::SbiResult<NextgcoreSbiServerConfig> {
    let mut config = nextgcore_sbi::security::apply_sbi_security_policy(
        config,
        profile,
        &policy.server_tls_only(),
        nextgcore_sbi::types::NfType::Ees,
        nrf_uri,
    )?;
    // #2050: under production a client certificate is verified when one is
    // presented, against the policy's CA, and none is demanded: EECs and EASes
    // hold none, while an EES calling the ECS role presents its own. The
    // verified identity is what the ECS routes accept as a caller.
    if profile.is_production() {
        let ca = policy.tls_paths.ca_cert.clone();
        if !std::path::Path::new(&ca).is_file() {
            return Err(nextgcore_sbi::SbiError::TlsError(format!(
                "the SBI profile is production, which needs the client CA certificate {ca} \
                 ({}), and it does not exist: the EES verifies the client certificate an EES \
                 presents to its ECS role (#2050). {}.",
                nextgcore_sbi::security::TlsPaths::CA_ENV,
                nextgcore_sbi::security::LAB_PROFILE_HINT
            )));
        }
        config.verify_client = true;
        config.verify_client_cacert = Some(ca);
        config.verify_client_optional = true;
    }
    Ok(config)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    // #1312: the command line, else `ees.sbi.server[0]` in the config file,
    // else loopback.
    let sbi = nextgcore_core::sockaddr::SbiEndpoint::resolve_from_file(
        args.sbi_addr.as_deref(),
        args.sbi_port,
        args.sbi_advertise.as_deref(),
        &args.config,
        "ees",
        7814,
    )
    .map_err(|e| anyhow::anyhow!("SBI listen address: {e}"))?;
    let (sbi_addr, sbi_port) = (sbi.host.clone(), sbi.port);

    init_logging(&args);
    nextgcore_metrics::otel::log_otel_state();

    log::info!("NextGCore EES v{}", env!("CARGO_PKG_VERSION"));
    log::info!("Edge Enabler Server (3GPP TS 23.558)");

    ees_context_init(args.max_eas);
    if let Ok(mut ees) = ees_self().write() {
        ees.set_relocation_limits(context::RelocationLimits {
            acr_records: args.max_acr_records,
            eec_contexts: args.max_eec_contexts,
            lifetime_secs: args.relocation_lifetime_secs,
        });
    }

    // D6: install the real notification callback sender (nextgcore-sbi
    // SbiClient + bounded retry/backoff honouring Retry-After). Replaces the
    // D5 queue stub; runs its delivery tasks on this tokio runtime. Every
    // EES callback (ACR events, AC information, EAS-discovery change, ACR
    // management events) is now POSTed to the subscriber's
    // notificationDestination instead of logged (TS 29.558 §6 / TS 29.122).
    notifier::install_sbi_notifier(notifier::SbiNotifierConfig {
        max_attempts: args.callback_max_attempts,
        base_backoff: Duration::from_millis(args.callback_backoff_ms),
        request_timeout: Duration::from_secs(args.callback_timeout_secs),
        ..Default::default()
    });

    // Issue #187: `--ees-id` seeds the shared resolver so it still wins, and the
    // fallback resolves there instead of minting a UUID no operator can pin.
    if let Some(id) = args.ees_id.as_deref() {
        nextgcore_sbi::nf_instance_id::seed(id);
    }
    let ees_id = nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Ees)
        .to_string();
    // #105: the same identity the ECS registration advertises is what an EEC-context
    // pull presents as `ees-id`. Publishing it here rather than reading a second
    // source of truth keeps the S-EES's view of who asked consistent with the ECS's.
    relocation::set_self_ees_id(ees_id.clone());

    // eesd-08: provision OAuth2 verification keys (fail-closed when absent).
    if let Some(path) = args.oauth2_jwks_file.as_deref() {
        load_oauth2_jwks(path);
    }
    if !auth::is_auth_configured() {
        log::warn!(
            "OAuth2 verification keys not configured: all EES operations will be rejected with \
             401 (per-operation OAuth2 is mandatory, TS 29.558 §6), but for an EEC with a token \
             of ees.{}",
            eec_token::KEY
        );
    }

    // nextgsim#458: the demo: block, checked against the demos this build was
    // compiled with, so an unknown key or mode, or a demo whose cargo feature is
    // not built, fails start-up. With no demo active nothing below changes.
    let config_root = config_root(&args.config)?;
    // The EESs contexts are relocated with (TS 29.558 §5.10); a bad entry fails
    // start-up rather than silently leaving a peer out.
    let peers = relocation::peers_from_root(&config_root).map_err(|e| anyhow::anyhow!("{e}"))?;
    log::info!(
        "EEC context relocation: {} peer EES(s) in ees.{}",
        peers.len(),
        relocation::PEER_EES_KEY
    );
    relocation::set_peers(peers);
    // Who may register which EAS (TS 29.558 §5.2.2.2.2); a bad entry fails start-up.
    let production = nextgcore_sbi::owner_binding::identity_required();
    let eas_policies = eas_policy::EasPolicies::from_root(&config_root, production)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    for warning in eas_policies.startup_warnings() {
        log::warn!("{warning}");
    }
    eas_policy::set_policies(eas_policies);
    // Who may register an EEC for which UE (TS 24.558 §5.2.2.2), likewise.
    let eec_policies = eec_policy::EecPolicies::from_root(&config_root, production)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    for warning in eec_policies.startup_warnings() {
        log::warn!("{warning}");
    }
    eec_policy::set_policies(eec_policies);
    // The ECSs whose tokens the EECs bring (TS 33.558 §6.2), likewise.
    let eec_tokens = eec_token::EecTokens::from_root(&config_root, auth::auth_keys().as_ref())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    log::info!("EEC access tokens: taken from {:?}", eec_tokens.issuers());
    eec_token::set_tokens(eec_tokens);
    // The secret of the edgeUeIds (#3041).
    let key = edge_ue_id::EdgeUeIdKey::from_root(&config_root, production);
    edge_ue_id::set_key(key.map_err(|e| anyhow::anyhow!("{e}"))?);
    // The NEF that gives UE locations (#3044).
    let ue_location = ue_location::Config::from_root(&config_root);
    ue_location::set_config(ue_location.map_err(|e| anyhow::anyhow!("{e}"))?);
    // What this EES tells its ECS about itself, and what the ECS role adds to the EESs.
    let profile = ecs_registration::ProfileConfig::from_root(&config_root);
    ecs_registration::set_profile(profile.map_err(|e| anyhow::anyhow!("{e}"))?);
    let ecs_config = ecs_role::EcsConfig::from_root(&config_root);
    ecs_role::set_config(ecs_config.map_err(|e| anyhow::anyhow!("{e}"))?);
    nextgcore_demo::init_from_root(&config_root, &demos::registry())
        .map_err(|e| anyhow::anyhow!("{e} ({e:?})"))?;
    // nextgsim#471: `ees.edge_budget` is validated whenever the feature is built,
    // so a typo fails start-up even with the demo off; it is used only with it on.
    #[cfg(feature = "demo-d443a-edge-budget")]
    {
        let budget_config =
            edge_budget::config_from_root(&config_root).map_err(|e| anyhow::anyhow!("{e}"))?;
        edge_budget::install(
            nextgcore_demo::active_mode(edge_budget::DEMO_KEY)
                .and_then(edge_budget::Mode::parse)
                .map(|mode| edge_budget::Plan {
                    mode,
                    config: budget_config,
                    token: String::new(),
                })
                .map(|mut plan| {
                    plan.token = edge_budget::mint_token()?;
                    Ok::<_, String>(plan)
                })
                .transpose()
                .map_err(|e| anyhow::anyhow!("{e}"))?,
        );
    }
    // nextgsim#476: `ees.edn_policy` likewise, validated whenever the feature is
    // built and used only with the demo on.
    #[cfg(feature = "demo-d443f-compute-upf")]
    {
        let policy =
            compute_upf::config_from_root(&config_root).map_err(|e| anyhow::anyhow!("{e}"))?;
        compute_upf::install(
            nextgcore_demo::active_mode(compute_upf::DEMO_KEY)
                .map(|_| compute_upf::Plan::new(policy)),
        );
    }

    // nextgsim#472: `ees.eas_instantiation` likewise, validated whenever the
    // feature is built and used only with the demo on; its spool is checked at
    // start, so a bad one fails here and not at the first trigger.
    #[cfg(feature = "demo-d443b-eas-lifecycle")]
    {
        let config =
            instantiation::config_from_root(&config_root).map_err(|e| anyhow::anyhow!("{e}"))?;
        let plan = match nextgcore_demo::active_mode(instantiation::DEMO_KEY) {
            None => None,
            Some(m) => {
                let mode = instantiation::Mode::parse(m).map_err(|e| anyhow::anyhow!("{e}"))?;
                let config = config.ok_or_else(|| {
                    anyhow::anyhow!(
                        "demo {}: active, but ees.eas_instantiation is missing",
                        instantiation::DEMO_KEY
                    )
                })?;
                if mode.triggers() {
                    instantiation::prepare_spool(&config.spool_dir)
                        .map_err(|e| anyhow::anyhow!("demo {}: {e}", instantiation::DEMO_KEY))?;
                }
                Some(instantiation::Plan::new(mode, config))
            }
        };
        instantiation::install(plan);
    }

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

    // #1525: the callback routes admitted without a bearer, registered with the
    // shared mechanism (#1519) on the server AND consulted by eesd's per-route
    // gate (`auth::require_oauth2`), which is the one eesd actually runs.
    let sbi_server_config = install_callback_exemptions(sbi_server_config);
    // #1795: the listener follows the SBI security profile, and everything
    // that advertises this listener's scheme reads it off the result.
    let sbi_profile = nextgcore_sbi::security::SbiProfile::resolve();
    let sbi_server_config = sbi_listener_config(
        sbi_server_config,
        sbi_profile,
        &nextgcore_sbi::security::SbiSecurityPolicy::for_profile(sbi_profile),
        args.nrf_uri.as_deref().unwrap_or_default(),
    )
    .map_err(|e| anyhow::anyhow!("SBI security profile: {e}"))?;
    let serves_tls = sbi_server_config.scheme == nextgcore_sbi::types::UriScheme::Https;
    let sbi_server = SbiServer::new(sbi_server_config);

    log::info!("Starting EES SBI server on {addr}");
    sbi_server
        .start(ees_sbi_request_handler)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI server: {e}"))?;

    // #1529: with an NRF, register as an AF and install the token client, before
    // the demo's subscriber below sends its first request to the SMF.
    if let Some(nrf_uri) = args.nrf_uri.as_deref() {
        match sbi.registration_host() {
            Ok(host) => {
                let scheme = if serves_tls { "https" } else { "http" };
                nrf_af::start(nrf_uri, host, scheme, sbi_port).await
            }
            Err(why) => log::error!("{why} (NRF registration skipped: no 5GC access tokens)"),
        }
    }

    if ue_location::is_configured() {
        match sbi.registration_host() {
            Ok(host) => ue_location::start(serves_tls, host, sbi_port),
            Err(why) => log::error!("{why} (eees-uelocation is refused: the NEF needs it)"),
        }
    }

    // nextgsim#471: the demo's QOS_MON subscription, only with the demo on. The
    // subscription's notifUri uses the advertised host.
    #[cfg(feature = "demo-d443a-edge-budget")]
    if edge_budget::serving() {
        match sbi.registration_host() {
            Ok(host) => edge_budget::spawn_subscriber(serves_tls, host, sbi_port),
            Err(why) => nextgcore_demo::demo_log!(
                error,
                edge_budget::DEMO_KEY,
                "{why} (no QOS_MON subscription: the SMF needs a notifUri it can reach)"
            ),
        }
    }
    // nextgsim#476: the edn_policy source names, re-resolved with the demo on.
    #[cfg(feature = "demo-d443f-compute-upf")]
    let _edn_resolver = compute_upf::spawn_resolver();
    // X3 (nextgsim#472, #476): /metrics while any demo is active, whichever it
    // is, and with an ECS (#3040); otherwise there is no listener.
    let ecs = args.ecs_uri.is_some();
    let _metrics = if ecs || demos::serves_metrics(nextgcore_demo::installed()) {
        nextgcore_metrics::nf::serve_nf_metrics(
            "EES",
            "EES_METRICS_PORT",
            Arc::new(move || match ecs {
                true => demos::render_metrics() + &ecs_registration::render_metrics(),
                false => demos::render_metrics(),
            }),
        )
        .await
    } else {
        None
    };

    // eesd-01: self-register toward the ECS (EDGE-6), not the NRF.
    // #107: resolve the ECS-role switch before anything can be served, so no
    // request is answered under a different setting from the next.
    ecs_role::init_from_env();

    // #1312: the ECS gets the advertised host, never a wildcard.
    let ecs_registration = match sbi.registration_host() {
        Ok(host) => ecs_registration::start_ecs_registration(
            args.ecs_uri.as_deref(),
            &ees_id,
            serves_tls,
            host,
            sbi_port,
        ),
        Err(why) => {
            if args.ecs_uri.is_some() {
                log::error!("{why} (ECS registration skipped)");
            }
            None
        }
    };

    // eesd-12: drop lapsed EAS/EEC registrations on a periodic schedule.
    spawn_lifecycle_sweep();

    log::info!("NextGCore EES ready (eesId: {ees_id})");

    while !shutdown.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    log::info!("Shutting down...");
    // nextgsim#471 (#1523 review M1): give the SMF its QOS_MON subscription back.
    #[cfg(feature = "demo-d443a-edge-budget")]
    if edge_budget::serving() {
        edge_budget::release_subscription(Duration::from_secs(2)).await;
    }
    // #3040: no client is directed to this EES any more.
    if let Some(registration) = ecs_registration {
        registration.deregister(Duration::from_secs(2)).await;
    }
    ue_location::release(Duration::from_secs(2)).await;
    // #1529: after the DELETEs above, which needed the token.
    nextgcore_sbi::heartbeat::deregister_self().await;
    sbi_server
        .stop()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to stop SBI server: {e}"))?;

    ees_context_final();
    log::info!("EES shutdown complete");

    Ok(())
}

/// The request URI as the debug log shows it: the demo's QOS_MON callback token
/// (nextgsim#471) redacted, every other URI as it was.
fn request_log_uri(uri: &str) -> std::borrow::Cow<'_, str> {
    if uri.starts_with("/d443a-edge-budget/") {
        std::borrow::Cow::Owned(nextgcore_sbi::log_redact::redact_last_segment(uri))
    } else {
        std::borrow::Cow::Borrowed(uri)
    }
}

/// The callback routes this EES serves that a notification reaches without a
/// bearer (TS 33.501 §13.4.1: OAuth 2.0 does not apply to the notification
/// operation; TS 29.500 §6.10.7 NOTE), each authenticated by its own callback
/// token instead (#1525, over #1519's shared `OAuth2CallbackExemption`).
///
/// The NEF's reports of UE locations, with `ees.ue_location`; and demo
/// d443a-edge-budget's QOS_MON notify route, only while the demo serves it (feature built AND demo on): with the demo off the route does
/// not exist and the list is empty, so every route needs a bearer. Its check is
/// `edge_budget::token_is_current`, so a wrong, stale or missing path token is
/// still held to the bearer.
fn oauth2_callback_exemptions() -> Vec<OAuth2CallbackExemption> {
    let mut exemptions = Vec::new();
    if ue_location::is_configured() {
        exemptions.push(ue_location::callback_exemption());
    }
    #[cfg(feature = "demo-d443a-edge-budget")]
    if edge_budget::serving() {
        exemptions.push(OAuth2CallbackExemption::new(
            "POST",
            format!(
                "/{}/{}/{{token}}",
                edge_budget::ROUTE_ROOT,
                edge_budget::ROUTE_QOS_MON
            ),
            |cb| edge_budget::token_is_current(cb.token),
        ));
    }
    exemptions
}

/// Register [`oauth2_callback_exemptions`] where they take effect: on the
/// server config (the shared gate, #1519) and in eesd's per-route gate (#1525).
/// After `edge_budget::install`, so the demo's route is listed only when served.
fn install_callback_exemptions(cfg: NextgcoreSbiServerConfig) -> NextgcoreSbiServerConfig {
    let exemptions = oauth2_callback_exemptions();
    for route in exemptions.iter().map(OAuth2CallbackExemption::route) {
        log::info!("OAuth2 callback exemption (TS 33.501 §13.4.1): {route}");
    }
    auth::set_callback_exemptions(exemptions.clone());
    cfg.with_oauth2_callback_exemptions(exemptions)
}

/// EES SBI request handler.
///
/// Routes on the `eees-*` apiNames with the `{apiRoot}/<apiName>/<apiVersion>`
/// layout (eesd-01). Every protected operation is gated by per-operation OAuth2
/// (eesd-08) *before* the method is dispatched. The legacy `nees-*` /
/// `uecontexttransfer` paths are gone and fall through to 404.
async fn ees_sbi_request_handler(mut request: SbiRequest) -> SbiResponse {
    // Owned copies: the per-route gate records the verified token `sub` on
    // `request` (#1865), so the route match cannot borrow from it.
    let method_owned = request.header.method.clone();
    let method = method_owned.as_str();
    let uri_owned = request.header.uri.clone();
    let uri = &uri_owned;

    log::debug!(
        "EES SBI: {method} {}",
        nextgcore_sbi::log_redact::redact_callback_tokens(&request_log_uri(uri))
    );

    let path = uri.split('?').next().unwrap_or(uri);
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    match parts.as_slice() {
        // eees-easregistration (TS 29.558 §5.2) — EAS registration (EDGE-3).
        ["eees-easregistration", "v1", "registrations"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_EASREGISTRATION) {
                return resp;
            }
            match method {
                "POST" => handle_eas_register(&request).await,
                "GET" => handle_eas_list(&request).await,
                _ => send_method_not_allowed(method, "registrations"),
            }
        }
        ["eees-easregistration", "v1", "registrations", registration_id] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_EASREGISTRATION) {
                return resp;
            }
            match method {
                "GET" => handle_eas_get(registration_id, &request).await,
                "DELETE" => handle_eas_deregister(registration_id, &request).await,
                // eesd-04: full-replace (PUT) and RFC 7396 merge (PATCH).
                "PUT" => handle_eas_update(registration_id, &request).await,
                "PATCH" => handle_eas_modify(registration_id, &request).await,
                _ => send_method_not_allowed(method, "registrations/{registrationId}"),
            }
        }
        // eees-easdiscovery (TS 24.558 §5.3) — EAS discovery (EDGE-1/EDGE-3).
        ["eees-easdiscovery", "v1", "eas-profiles", "request-discovery"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_EASDISCOVERY) {
                return resp;
            }
            match method {
                "POST" => handle_eas_discover(&request).await,
                _ => send_method_not_allowed(method, "eas-profiles/request-discovery"),
            }
        }
        // eesd-05: EAS discovery-change subscriptions.
        ["eees-easdiscovery", "v1", "subscriptions"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_EASDISCOVERY) {
                return resp;
            }
            match method {
                "POST" => handle_disc_sub_create(&request).await,
                "GET" => handle_disc_sub_list(&request).await,
                _ => send_method_not_allowed(method, "subscriptions"),
            }
        }
        ["eees-easdiscovery", "v1", "subscriptions", subscription_id] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_EASDISCOVERY) {
                return resp;
            }
            match method {
                "GET" => handle_disc_sub_get(subscription_id, &request).await,
                "PUT" => handle_disc_sub_update(subscription_id, &request).await,
                // #105: PATCH was unrouted, so a conformant partial update got 405.
                "PATCH" => handle_disc_sub_patch(subscription_id, &request).await,
                "DELETE" => handle_disc_sub_delete(subscription_id, &request).await,
                _ => send_method_not_allowed(method, "subscriptions/{subscriptionId}"),
            }
        }
        // eesd-06: eees-eecregistration (TS 24.558 §5.2) — EEC registration (EDGE-1).
        ["eees-eecregistration", "v1", "registrations"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_EECREGISTRATION) {
                return resp;
            }
            match method {
                "POST" => handle_eec_register(&request).await,
                "GET" => handle_eec_list(&request).await,
                _ => send_method_not_allowed(method, "registrations"),
            }
        }
        ["eees-eecregistration", "v1", "registrations", registration_id] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_EECREGISTRATION) {
                return resp;
            }
            match method {
                "GET" => handle_eec_get(registration_id, &request).await,
                "PUT" => handle_eec_update(registration_id, &request).await,
                "PATCH" => handle_eec_modify(registration_id, &request).await,
                "DELETE" => handle_eec_deregister(registration_id, &request).await,
                _ => send_method_not_allowed(method, "registrations/{registrationId}"),
            }
        }
        // eesd-07: eees-appctxtreloc (TS 24.558 §5.5) — EEC-triggered ACR flow.
        ["eees-appctxtreloc", "v1", "determine"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_APPCTXTRELOC) {
                return resp;
            }
            match method {
                "POST" => handle_acr_determine(&request).await,
                _ => send_method_not_allowed(method, "determine"),
            }
        }
        ["eees-appctxtreloc", "v1", "initiate"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_APPCTXTRELOC) {
                return resp;
            }
            match method {
                "POST" => handle_acr_initiate(&request).await,
                _ => send_method_not_allowed(method, "initiate"),
            }
        }
        ["eees-appctxtreloc", "v1", "declare"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_APPCTXTRELOC) {
                return resp;
            }
            match method {
                "POST" => handle_acr_declare(&request).await,
                _ => send_method_not_allowed(method, "declare"),
            }
        }
        // eesd-07: eees-eel-acr (TS 29.558 §5.11) — EEL-managed ACR.
        ["eees-eel-acr", "v1", "request-eelacr"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_EEL_ACR) {
                return resp;
            }
            match method {
                "POST" => handle_eel_acr_request(&request).await,
                _ => send_method_not_allowed(method, "request-eelacr"),
            }
        }
        // #106: the EEL-managed ACR API's ACT status subscription resource
        // (`TS29558_Eees_EELManagedACR.yaml` /subscriptions). Only
        // `request-eelacr` was served, so these two paths were 404.
        ["eees-eel-acr", "v1", "subscriptions"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_EEL_ACR) {
                return resp;
            }
            match method {
                "POST" => handle_act_status_sub_create(&request).await,
                "GET" => handle_act_status_sub_list(&request).await,
                _ => send_method_not_allowed(method, "subscriptions"),
            }
        }
        ["eees-eel-acr", "v1", "subscriptions", subscription_id] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_EEL_ACR) {
                return resp;
            }
            match method {
                "GET" => handle_act_status_sub_read(subscription_id, &request).await,
                // The yaml defines only GET on the individual resource: no PUT,
                // PATCH or DELETE. Answering 405 with an Allow header is the
                // spec-correct refusal (TS 29.500 §5.2.7.2).
                _ => send_method_not_allowed(method, "subscriptions/{subscriptionId}"),
            }
        }
        // eesd-07: eees-acrstatus-update (TS 29.558 §5.12) — ACR status notification.
        ["eees-acrstatus-update", "v1", "request-acrupdate"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_ACRSTATUS_UPDATE) {
                return resp;
            }
            match method {
                "POST" => handle_acr_status_update(&request).await,
                _ => send_method_not_allowed(method, "request-acrupdate"),
            }
        }
        // D3: eees-cea (TS 29.558 Eees_CommonEASAnnouncement) — Common EAS
        // Announcement. The yaml defines NO resources: exactly one custom
        // operation POST /declare (CommonEASInfo → 204 | 200
        // CommonEASInfoDecResp). This is a DIFFERENT API from the
        // eees-appctxtreloc /declare op above (distinct first path segment).
        ["eees-cea", "v1", "declare"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_CEA) {
                return resp;
            }
            match method {
                "POST" => handle_cea_declare(&request).await,
                _ => send_method_not_allowed(method, "declare"),
            }
        }
        // D1: eees-appclientinformation (TS 29.558 §8.4) — AC Information
        // subscriptions hosted at /subscriptions. The yaml defines POST on the
        // collection only (no collection GET → 405).
        ["eees-appclientinformation", "v1", "subscriptions"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_APPCLIENTINFORMATION) {
                return resp;
            }
            match method {
                "POST" => handle_acinfo_create(&request).await,
                _ => send_method_not_allowed(method, "subscriptions"),
            }
        }
        ["eees-appclientinformation", "v1", "subscriptions", subscription_id] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_APPCLIENTINFORMATION) {
                return resp;
            }
            match method {
                "GET" => handle_acinfo_get(subscription_id, &request).await,
                // Spec ops on the individual resource: PUT full replace
                // (ACInfoSubscription) vs PATCH application/merge-patch+json
                // (ACInfoSubscriptionPatch) — distinct semantics.
                "PUT" => handle_acinfo_update(subscription_id, &request).await,
                "PATCH" => handle_acinfo_modify(subscription_id, &request).await,
                "DELETE" => handle_acinfo_delete(subscription_id, &request).await,
                _ => send_method_not_allowed(method, "subscriptions/{subscriptionId}"),
            }
        }
        // eesd-13: eees-acrmgntevent (TS 29.558 §5.8) — ACR Management Event subscriptions.
        ["eees-acrmgntevent", "v1", "subscriptions"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_ACRMGNTEVENT) {
                return resp;
            }
            match method {
                "POST" => handle_acrmgnt_sub_create(&request).await,
                "GET" => handle_acrmgnt_sub_list(&request).await,
                _ => send_method_not_allowed(method, "subscriptions"),
            }
        }
        ["eees-acrmgntevent", "v1", "subscriptions", subscription_id] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_ACRMGNTEVENT) {
                return resp;
            }
            match method {
                "GET" => handle_acrmgnt_sub_get(subscription_id, &request).await,
                // Spec ops on the individual resource: PUT full replace
                // (AcrMgntEventsSubscription) vs PATCH application/merge-patch+json
                // (AcrMgntEventsSubscriptionPatch) — distinct semantics.
                "PUT" => handle_acrmgnt_sub_update(subscription_id, &request).await,
                "PATCH" => handle_acrmgnt_sub_modify(subscription_id, &request).await,
                "DELETE" => handle_acrmgnt_sub_delete(subscription_id, &request).await,
                _ => send_method_not_allowed(method, "subscriptions/{subscriptionId}"),
            }
        }
        // D2: eees-eeccontextreloc (TS 29.558 §8.7.2) — EEC Contexts. The yaml
        // defines exactly two ops on /eec-contexts: POST (PushEecContexts,
        // EECContextPush → 200 EECContextPushRes | 204) and GET
        // (PullEecContexts with REQUIRED `ees-id` + `eec-cntx-id` query
        // params). There is NO individual /eec-contexts/{id} resource — a
        // path-param GET falls through to 404 below.
        ["eees-eeccontextreloc", "v1", "eec-contexts"] => {
            // #1664 review M1: the token must be for this EES (AF or its own
            // nfInstanceId), not merely carry the scope.
            let audiences = auth::eec_context_reloc_audiences();
            let audiences: Vec<&str> = audiences.iter().map(String::as_str).collect();
            if let Some(resp) =
                auth::authorize_aud(&mut request, auth::SCOPE_EECCONTEXTRELOC, &audiences)
            {
                return resp;
            }
            // TS 29.558 §5.10.2.2.2/§5.10.2.3.2 step 1: only a peer EES.
            if let Some(refused) = relocation::refuse_non_peer(&request) {
                return refused;
            }
            match method {
                "POST" => handle_eec_context_push(&request).await,
                "GET" => handle_eec_context_pull(&request).await,
                _ => send_method_not_allowed(method, "eec-contexts"),
            }
        }
        // D4: eees-acr-param (TS 29.558 Eees_ACRParameterInformation) — ACR
        // Parameter Information. The yaml defines one custom operation
        // POST /send-acrparamsinfo (ACRParamsInfo → 204 only): the consumer
        // PUSHES ACR parameters TO the EES. The reversed bespoke lookup query
        // is gone (falls through to 404).
        ["eees-acr-param", "v1", "send-acrparamsinfo"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_ACR_PARAM) {
                return resp;
            }
            match method {
                "POST" => handle_acr_param_send(&request).await,
                _ => send_method_not_allowed(method, "send-acrparamsinfo"),
            }
        }
        // D5: eees-acrevents (TS 24.558 §6.4) — ACR events subscribe/notify.
        // The yaml defines POST on the collection (201 + Location + callback
        // ACRInfoNotification) and PUT/PATCH/DELETE on the individual
        // subscription. There is NO GET on either resource — do not invent one.
        ["eees-acrevents", "v1", "subscriptions"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_ACREVENTS) {
                return resp;
            }
            match method {
                "POST" => handle_acrevents_create(&request).await,
                _ => send_method_not_allowed(method, "subscriptions"),
            }
        }
        ["eees-acrevents", "v1", "subscriptions", subscription_id] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_ACREVENTS) {
                return resp;
            }
            match method {
                "PUT" => handle_acrevents_update(subscription_id, &request).await,
                "PATCH" => handle_acrevents_modify(subscription_id, &request).await,
                "DELETE" => handle_acrevents_delete(subscription_id, &request).await,
                _ => send_method_not_allowed(method, "subscriptions/{subscriptionId}"),
            }
        }
        // ---- #106: EES capability-exposure APIs ----------------------------
        //
        // Five service APIs had NO dispatch arm, so every request against their
        // spec paths fell through to the 404 below — indistinguishable, to a
        // conformant EAS/EEC, from a mistyped URI. See `capabilities.rs` for why
        // three of them answer 501 rather than a fabricated 2xx.

        // eees-easinfoprov (TS24558_Eees_EASInformationProvisioning.yaml) —
        // served locally: everything it needs is in this EES's own state.
        ["eees-easinfoprov", "v1", "declare"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_EASINFOPROV) {
                return resp;
            }
            match method {
                "POST" => handle_eas_info_prov(&request).await,
                _ => send_method_not_allowed(method, "declare"),
            }
        }
        // eees-ueidentifier (TS29558_Eees_UEIdentifier.yaml) — `fetch` and `get`
        // take the same body and differ only in the operation name, so both land
        // on one handler.
        ["eees-ueidentifier", "v1", op @ ("fetch" | "get")] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_UEIDENTIFIER) {
                return resp;
            }
            match method {
                "POST" => handle_ue_identifier(&request).await,
                _ => send_method_not_allowed(method, op),
            }
        }
        // eees-uelocation (TS29558_Eees_UELocation.yaml), over the NEF (#3044): 501
        // without one (`ees.ue_location`).
        ["eees-uelocation", "v1", rest @ ..] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_UELOCATION) {
                return resp;
            }
            match (rest, method) {
                (["fetch"], "POST") => ue_location::fetch(&request).await,
                (["subscriptions"], "POST") => ue_location::subscribe(&request).await,
                ([resource @ ("fetch" | "subscriptions")], _) => {
                    send_method_not_allowed(method, resource)
                }
                (["subscriptions", id], _) => ue_location::subscription(method, id, &request).await,
                _ => send_not_found(&format!("Resource not found: {path}"), None),
            }
        }
        // Where the NEF reports a location, admitted on the token in the path.
        [ue_location::ROUTE_ROOT, token] if ue_location::is_configured() => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_UELOCATION) {
                return resp;
            }
            ue_location::on_notify(token, &request)
        }
        // eees-session-with-qos (TS29558_Eees_SessionWithQoS.yaml) — 501: needs
        // the NEF AsSessionWithQoS leg. A 201 here would claim a QoS flow exists.
        ["eees-session-with-qos", "v1", "sessions"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_SESSION_WITH_QOS) {
                return resp;
            }
            match method {
                "POST" | "GET" => not_implemented(SESSION_WITH_QOS_UNAVAILABLE),
                _ => send_method_not_allowed(method, "sessions"),
            }
        }
        ["eees-session-with-qos", "v1", "sessions", _session_id] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_SESSION_WITH_QOS) {
                return resp;
            }
            match method {
                "GET" | "PUT" | "PATCH" | "DELETE" => not_implemented(SESSION_WITH_QOS_UNAVAILABLE),
                _ => send_method_not_allowed(method, "sessions/{sessionId}"),
            }
        }
        // eees-tie (TS29558_Eees_TrafficInfluenceEAS.yaml) — 501: needs the
        // NEF/PCF-AF traffic-influence leg.
        ["eees-tie", "v1", "instances"] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_TIE) {
                return resp;
            }
            match method {
                "POST" => not_implemented(TIE_UNAVAILABLE),
                _ => send_method_not_allowed(method, "instances"),
            }
        }
        ["eees-tie", "v1", "instances", _instance_id] => {
            if let Some(resp) = auth::authorize(&mut request, auth::SCOPE_TIE) {
                return resp;
            }
            match method {
                "GET" | "PUT" | "PATCH" | "DELETE" => not_implemented(TIE_UNAVAILABLE),
                _ => send_method_not_allowed(method, "instances/{instanceId}"),
            }
        }
        // #107: the ECS role's eecs-* APIs, when this process is running one.
        // Checked LAST and only after every eees-* arm, so an ECS route can never
        // shadow an EES one; `route` returns None with the role off, which leaves
        // the 404 below in charge exactly as before.
        // nextgsim#471: the demo's QOS_MON notification route, only with the demo
        // on. Through the per-operation OAuth2 gate like every route here, which
        // admits a token-less notify (TS 33.501 §13.4.1) only through the
        // route's registered callback exemption, i.e. on the current path token
        // (#1525); the path token is checked again below in any case.
        #[cfg(feature = "demo-d443a-edge-budget")]
        [edge_budget::ROUTE_ROOT, edge_budget::ROUTE_QOS_MON, token] if edge_budget::serving() => {
            if let Some(resp) = auth::authorize(&mut request, edge_budget::SCOPE) {
                return resp;
            }
            edge_budget::on_notify(token, &request)
                .unwrap_or_else(|| send_not_found(&format!("Resource not found: {path}"), None))
        }
        _ => match ecs_role::route(parts.as_slice(), &request) {
            Some(resp) => resp,
            None => send_not_found(&format!("Resource not found: {path}"), None),
        },
    }
}

/// Spawn the periodic expTime lifecycle sweep (eesd-12).
fn spawn_lifecycle_sweep() {
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_secs(LIFECYCLE_SWEEP_INTERVAL_SECS)).await;
            let now = types::now_epoch();
            if let Ok(ctx) = ees_self().read() {
                ctx.sweep_expired(now);
            }
            ecs_role::sweep();
            ue_location::sweep().await;
        }
    });
}

/// Map a context [`UpdateError`] to the appropriate RFC 7807 response.
fn update_error_response(err: UpdateError, resource: &str) -> SbiResponse {
    match err {
        UpdateError::NotFound => send_not_found(
            &format!("{resource} not found"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        ),
        UpdateError::IdImmutable => send_error(
            403,
            "Forbidden",
            "The immutable identifier (easId/eecId) shall not be modified",
            Some(cause::MODIFICATION_NOT_ALLOWED),
        ),
        UpdateError::Invalid => send_bad_request(
            "Update failed validation",
            Some(cause::MANDATORY_IE_MISSING),
        ),
        UpdateError::Incorrect(why) => send_bad_request(&why, Some(cause::MANDATORY_IE_INCORRECT)),
        UpdateError::NotAuthorized => eas_not_authorized(),
        UpdateError::EecNotAuthorized => eec_not_authorized(),
        UpdateError::NoMatchingEas(detail) => {
            send_not_found(&detail, Some(cause::RESOURCE_NOT_FOUND))
        }
        UpdateError::Internal => send_error(
            500,
            "Internal Server Error",
            "Update failed",
            Some("UNSPECIFIED_NF_FAILURE"),
        ),
    }
}

/// Parse the request body as JSON, distinguishing a missing body and malformed
/// JSON with the right 3GPP cause. The error response is boxed (it is large
/// relative to the success value; clippy `result_large_err`).
fn parse_json_body(request: &SbiRequest) -> Result<serde_json::Value, Box<SbiResponse>> {
    let body = request.http.content.as_ref().ok_or_else(|| {
        Box::new(send_bad_request(
            "Missing request body",
            Some(cause::MANDATORY_IE_MISSING),
        ))
    })?;
    serde_json::from_str(body).map_err(|e| {
        Box::new(send_bad_request(
            &format!("Invalid JSON: {e}"),
            Some(cause::INVALID_MSG_FORMAT),
        ))
    })
}

/// eesd-02/03: handle EAS Registration (`CreateEASRegistration`).
///
/// Parses the `easProf`-wrapped `EASRegistration` body, rejects a missing
/// mandatory `easProf.easId`/`easProf.endPt` with 400 ProblemDetails
/// (`MANDATORY_IE_MISSING`), mints a server `registrationId`, preserves the
/// consumer `easId`, and echoes the stored `EASRegistration` with a `Location`
/// header keyed on the `registrationId`.
async fn handle_eas_register(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer the gate verified, refused before anything
    // is read or stored.
    let owner = match owner_binding::owner_for_new_resource(request, "EAS Registration") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    log::info!("EAS Register");

    let body = match &request.http.content {
        Some(content) => content,
        None => return send_bad_request("Missing request body", Some("MANDATORY_IE_MISSING")),
    };

    // Distinguish malformed JSON from a structurally-missing mandatory IE.
    let value: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_MSG_FORMAT"))
        }
    };

    let mut reg: EasRegistration = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!("Missing or invalid mandatory IE: {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };

    // eesd-03: the consumer-provided easId is mandatory and must be non-empty.
    if reg.eas_prof.eas_id.trim().is_empty() {
        return send_bad_request(
            "Mandatory IE easProf.easId is empty",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    // eesd-02: endPt must carry at least one reachable address form.
    if reg.eas_prof.end_pt.is_empty() {
        return send_bad_request(
            "Mandatory IE easProf.endPt carries no address",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    // #2317: the schema's own constraints on the profile.
    if let Err(why) = reg.eas_prof.validate() {
        return send_bad_request(&why, Some(cause::MANDATORY_IE_INCORRECT));
    }

    if !may_register_eas(owner.as_deref(), &reg.eas_prof) {
        return eas_not_authorized();
    }

    // eesd-11: negotiate suppFeat (echoed in the 201 body).
    reg.supp_feat = types::negotiate_supp_feat(reg.supp_feat.as_deref());

    let ctx = ees_self();
    let stored = ctx.read().ok().and_then(|context| {
        let stored = context.eas_register(reg)?;
        context.set_owner(
            Owned::EasRegistration,
            stored.registration_id.as_deref().unwrap_or_default(),
            owner,
        );
        // eesd-05, #2317: notify the discovery subscriptions this registration
        // is an event of.
        context.notify_discovery_subscribers(&types::EasChange::Registered(&stored.eas_prof));
        Some(stored)
    });

    match stored {
        Some(stored) => {
            let registration_id = stored.registration_id.clone().unwrap_or_default();
            SbiResponse::with_status(201)
                .with_header(
                    "Location",
                    format!("{EASREG_REGISTRATIONS_PATH}/{registration_id}"),
                )
                .with_json_body(&stored)
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        None => send_error(
            507,
            "Insufficient Storage",
            "Failed to register EAS (capacity exhausted)",
            Some(cause::INSUFFICIENT_RESOURCES),
        ),
    }
}

/// The caller's verified identity, for a resource it was already found to own.
fn verified_consumer(request: &SbiRequest) -> Option<String> {
    owner_binding::verified_consumer_id(request).ok().flatten()
}

/// Whether `caller` may have `profile` registered (`ees.eas_policy`). The log says
/// what is not covered; the answer is the same for every reason.
fn may_register_eas(caller: Option<&str>, profile: &types::EasProfile) -> bool {
    let refused = eas_policy::policies().check(caller, profile).err();
    if let Some(what) = refused {
        log::info!(
            "EAS registration refused: {what} not covered by ees.{} for consumer {caller:?}",
            eas_policy::EAS_POLICY_KEY
        );
    }
    refused.is_none()
}

fn eas_not_authorized() -> SbiResponse {
    send_error(
        403,
        "Forbidden",
        "The consumer is not authorized to register this EAS",
        None,
    )
}

/// eesd-04: handle EAS Registration full-replace (`UpdateIndEASRegistration`,
/// PUT). Deserializes a full `EASRegistration`, rejects a changed `easId`
/// (immutable), preserves the `registrationId`, and returns the updated
/// representation (200).
async fn handle_eas_update(registration_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::EasRegistration,
        registration_id,
        request,
        "UpdateIndEASRegistration",
        |c| c.eas_find(registration_id).is_some(),
    ) {
        return refused;
    }
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let mut reg: EasRegistration = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!("Missing or invalid mandatory IE: {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    if reg.eas_prof.eas_id.trim().is_empty() || reg.eas_prof.end_pt.is_empty() {
        return send_bad_request(
            "Mandatory IE easProf.easId/endPt missing",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    if let Err(why) = reg.eas_prof.validate() {
        return send_bad_request(&why, Some(cause::MANDATORY_IE_INCORRECT));
    }
    if !may_register_eas(verified_consumer(request).as_deref(), &reg.eas_prof) {
        return eas_not_authorized();
    }
    reg.supp_feat = types::negotiate_supp_feat(reg.supp_feat.as_deref());

    let ctx = ees_self();
    let result = ctx.read().map_err(|_| UpdateError::Internal).and_then(|c| {
        let r = c.eas_update(registration_id, reg)?;
        notify_eas_replaced(&c, &r);
        Ok(r.current)
    });
    match result {
        Ok(updated) => SbiResponse::with_status(200)
            .with_json_body(&updated)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e) => update_error_response(e, &format!("EAS registration {registration_id}")),
    }
}

/// #2317: an EAS registration update (PUT or PATCH) is a trigger of TS 23.558
/// §8.5.2.3.3 step 1 like a new registration: an EAS may move into or out of a
/// subscription's filter, or change what an `EAS_DYNAMIC_INFO_CHANGE`
/// subscription watches. Only registration notified before.
fn notify_eas_replaced(c: &EesContext, r: &context::EasReplaced) {
    c.notify_discovery_subscribers(&types::EasChange::Updated {
        old: &r.previous.eas_prof,
        new: &r.current.eas_prof,
    });
}

/// eesd-04: handle EAS Registration merge (`ModifyIndEASRegistration`, PATCH,
/// `application/merge-patch+json`). Applies an RFC 7396 merge-patch, rejecting
/// an `easId` change, and returns the updated representation (200).
async fn handle_eas_modify(registration_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::EasRegistration,
        registration_id,
        request,
        "ModifyIndEASRegistration",
        |c| c.eas_find(registration_id).is_some(),
    ) {
        return refused;
    }
    let patch = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let ctx = ees_self();
    let result = ctx.read().map_err(|_| UpdateError::Internal).and_then(|c| {
        let caller = verified_consumer(request);
        let r = c.eas_modify(registration_id, &patch, |profile| {
            may_register_eas(caller.as_deref(), profile)
        })?;
        notify_eas_replaced(&c, &r);
        Ok(r.current)
    });
    match result {
        Ok(updated) => SbiResponse::with_status(200)
            .with_json_body(&updated)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e) => update_error_response(e, &format!("EAS registration {registration_id}")),
    }
}

/// List all stored EAS registrations.
/// #1937: only the records the caller created (see [`visible_to`]).
async fn handle_eas_list(request: &SbiRequest) -> SbiResponse {
    let ctx = ees_self();
    let registrations = ctx
        .read()
        .map(|c| c.eas_list_visible(&visible_to(request)))
        .unwrap_or_default();

    SbiResponse::with_status(200)
        .with_json_body(&registrations)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// Get an individual EAS registration by its server-minted `registrationId`.
async fn handle_eas_get(registration_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::EasRegistration,
        registration_id,
        request,
        "GetIndEASRegistration",
        |c| c.eas_find(registration_id).is_some(),
    ) {
        return refused;
    }
    let ctx = ees_self();
    let reg = ctx.read().ok().and_then(|c| c.eas_find(registration_id));

    match reg {
        Some(reg) => SbiResponse::with_status(200)
            .with_json_body(&reg)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("EAS registration {registration_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

/// Deregister an EAS by its `registrationId` (`DeleteIndEASRegistration`).
async fn handle_eas_deregister(registration_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::EasRegistration,
        registration_id,
        request,
        "DeleteIndEASRegistration",
        |c| c.eas_find(registration_id).is_some(),
    ) {
        return refused;
    }
    log::info!("EAS Deregister: {registration_id}");

    let ctx = ees_self();
    let removed = ctx.read().ok().and_then(|c| {
        let removed = c.eas_deregister(registration_id)?;
        // #2317: an EAS leaving is an availability change its subscribers
        // were never told of.
        c.notify_discovery_subscribers(&types::EasChange::Removed(&removed.eas_prof));
        Some(removed)
    });

    match removed {
        Some(_) => SbiResponse::with_status(204),
        None => send_not_found(
            &format!("EAS registration {registration_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        ),
    }
}

/// eesd-05: handle EAS Discovery (`GetEASDiscInfo`).
///
/// Deserializes the spec `EasDiscoveryReq` (mandatory `requestorId`), applies
/// the `easDiscoveryFilter` (`easChars`, `acChars`, `appGroupProfile`), and
/// returns an `EasDiscoveryResp` carrying full `EASProfile`s as `discoveredEas[].eas` with
/// the negotiated `suppFeat`. No invented `distanceScore`. An EAS that does not serve
/// where the UE is, by `locInf` or else by the NEF, is left out (#3044).
async fn handle_eas_discover(request: &SbiRequest) -> SbiResponse {
    log::info!("EAS Discovery");

    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let req: EasDiscoveryReq = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!("Missing or invalid mandatory IE (requestorId): {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };

    // #2318: an `acChars` entry must name its AC.
    if let Some(Err((c, detail))) = req.eas_discovery_filter.as_ref().map(|f| f.validate()) {
        return send_bad_request(&detail, Some(c));
    }

    // nextgsim#472: discovery offers EdgeApp_2 while the d443b demo is active
    // in mode lifecycle; every other API keeps EES_SUPPORTED_FEATURES.
    #[cfg(feature = "demo-d443b-eas-lifecycle")]
    let supp_feat = types::negotiate_supp_feat_with(
        req.supp_feat.as_deref(),
        instantiation::discovery_supported_features(),
    );
    #[cfg(not(feature = "demo-d443b-eas-lifecycle"))]
    let supp_feat = types::negotiate_supp_feat(req.supp_feat.as_deref());
    let ctx = ees_self();
    let filter = req.eas_discovery_filter.as_ref();
    let position = if filter.is_some_and(|f| f.names_an_area()) {
        UePosition::default()
    } else {
        let stated = req.loc_inf.as_ref().map(UePosition::of_location_info);
        let found = ctx.read().map(|c| c.eas_discover_filter(filter));
        let found = found.unwrap_or_default();
        position_for_choice(
            request,
            req.requestor_id.id(),
            req.ue_id.as_deref(),
            stated.filter(|p| !p.is_unknown()),
            &found,
        )
        .await
    };
    let lookup = || -> Vec<types::DiscoveredEas> {
        ctx.read()
            .map(|c| {
                c.eas_discover_at(filter, &position)
                    .into_iter()
                    .map(types::DiscoveredEas::of)
                    .collect()
            })
            .unwrap_or_default()
    };
    let discovered_eas = lookup();

    // #2324: a request processed without a client-side error that finds no
    // matching EAS is answered "204 No Content" (TS 24.558 §5.3.2.2.2 and
    // Table 6.3.2.4.4.2.2-2), not 200 with an empty `discoveredEas`, which the
    // type does not allow either (M, 1..N, Table 6.3.5.2.3-1). This EES returns
    // no `easInstInfos` (EdgeApp_2), so a miss is always a plain miss.
    if discovered_eas.is_empty() {
        // nextgsim#472: a miss the d443b demo acts on is answered by it.
        #[cfg(feature = "demo-d443b-eas-lifecycle")]
        if let Some(resp) = instantiation::on_discovery_miss(
            req.eas_discovery_filter.as_ref(),
            supp_feat.as_deref(),
            req.eas_int_trig_sup,
            &lookup,
        )
        .await
        {
            return SbiResponse::with_status(200)
                .with_json_body(&resp)
                .unwrap_or_else(|_| SbiResponse::with_status(200));
        }
        log::info!("EAS Discovery: no matching EAS (204)");
        return SbiResponse::with_status(204);
    }
    let resp = EasDiscoveryResp {
        discovered_eas,
        eas_inst_infos: None,
        supp_feat,
    };
    SbiResponse::with_status(200)
        .with_json_body(&resp)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// Where the UE `ue` is, for the choice among `candidates`: as the request `stated`, or else
/// as the NEF says, which is asked at most once, and only if a candidate has a service area
/// (#3044). A position that is not known excludes no EAS.
async fn position_for_choice(
    request: &SbiRequest,
    requester: &str,
    ue: Option<&str>,
    stated: Option<UePosition>,
    candidates: &[types::EasProfile],
) -> UePosition {
    if let Some(stated) = stated {
        return stated;
    }
    let areas = candidates.iter().filter_map(|p| p.svc_area.as_ref());
    let (Some(ue), Some(cell)) = (ue, types::ServiceArea::cell_needed(areas)) else {
        return UePosition::default();
    };
    let location = ue_location::for_choice(request, requester, ue, cell).await;
    let location = location.as_ref().map(UePosition::of_location_info);
    location.unwrap_or_default()
}

/// #1865: refuse `request` unless it comes from the consumer that created
/// `kind`/`id` (`nextgcore_sbi::owner_binding`), checked before anything is
/// read or changed. `None` lets the handler run, which includes an unknown id
/// (`exists` false): it answers its own 404 first, as before.
/// #1937: whether `request` may see a resource bound to `owner`: exactly the
/// callers its by-id GET admits (`owner_binding`), so a list never shows a
/// record its caller could not read on its own.
fn visible_to(request: &SbiRequest) -> impl Fn(Option<&str>) -> bool + '_ {
    move |owner| owner_binding::non_owner_refusal(owner, request).is_none()
}

/// TS 29.558 §5.5.2.2.2: the AC information of an EAS is for the consumer that
/// registered it here; for any other, `403 REGISTRATION_REQUIRED`.
fn refuse_unless_own_eas(request: &SbiRequest, eas_id: &str) -> Option<SbiResponse> {
    let ctx = ees_self();
    if ctx
        .read()
        .is_ok_and(|c| !c.own_eas(&Actor::of(request), Some(eas_id)).is_empty())
    {
        return None;
    }
    log::warn!("AC information refused: the requester has not registered the EAS");
    Some(nextgcore_sbi::server::send_forbidden(
        "The requester has not registered the EAS at this EES",
        Some(cause::REGISTRATION_REQUIRED),
    ))
}

/// Refuse `operation` unless `allowed` finds the caller's own registrations to
/// cover it ([`served`]). One answer for a client or server of somebody else and
/// for one that does not exist: which it is, is not the caller's to know.
fn refuse_unless_served(
    request: &SbiRequest,
    operation: &str,
    allowed: impl FnOnce(&EesContext, &Actor) -> bool,
) -> Option<SbiResponse> {
    let ctx = ees_self();
    if ctx.read().is_ok_and(|c| allowed(&c, &Actor::of(request))) {
        return None;
    }
    log::warn!("{operation} refused: no registration of the requester covers it");
    Some(nextgcore_sbi::server::send_forbidden(
        &format!("{operation}: the requester has no registration at this EES that covers it"),
        None,
    ))
}

fn refuse_unless_owner(
    kind: Owned,
    id: &str,
    request: &SbiRequest,
    operation: &str,
    exists: impl FnOnce(&EesContext) -> bool,
) -> Option<SbiResponse> {
    let owner = {
        let ctx = ees_self();
        let c = ctx.read().ok()?;
        if !exists(&c) {
            return None;
        }
        c.owner_of(kind, id)
    };
    owner_binding::refuse_non_owner(owner.as_deref(), request, operation)
}

// ---- eesd-05: EAS discovery subscription handlers --------------------------

/// `CreateEASDiscSub` (POST /subscriptions): create a discovery-change
/// subscription with a server-minted `subscriptionId` and a `Location` header.
/// The `suppFeat` a discovery subscription create or PUT answers with.
/// nextgsim#472 (P2b): EdgeApp_2 is offered while the d443b demo is active in
/// mode `lifecycle-sub`; otherwise [`types::negotiate_supp_feat`].
fn disc_sub_supp_feat(requested: Option<&str>) -> Option<String> {
    #[cfg(feature = "demo-d443b-eas-lifecycle")]
    let supported = instantiation::subscription_supported_features();
    #[cfg(not(feature = "demo-d443b-eas-lifecycle"))]
    let supported = types::EES_SUPPORTED_FEATURES;
    types::negotiate_supp_feat_with(requested, supported)
}

async fn handle_disc_sub_create(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer the gate verified, refused before anything
    // is read or stored.
    let owner = match owner_binding::owner_for_new_resource(request, "CreateEASDiscSub") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let mut sub: EasDiscoverySubscription = match serde_json::from_value(value) {
        Ok(s) => s,
        Err(e) => {
            return send_bad_request(
                &format!("Missing or invalid mandatory IE (notificationUri): {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    // #105: the mandatory set is `eecId` + `easEventType`
    // (`TS24558_Eees_EASDiscovery.yaml:471-473`), NOT `notificationUri` -- which is
    // optional and is spelled `notificationDestination`. Requiring the wrong member
    // rejected every conformant subscription body. #2317: and `easEventType` is
    // one this EES notifies.
    if let Err((c, detail)) = sub.validate() {
        return send_bad_request(&detail, Some(c));
    }
    sub.supp_feat = disc_sub_supp_feat(sub.supp_feat.as_deref());
    // nextgsim#472 (P2b): what the subscription trigger reads, before the
    // store takes the subscription.
    #[cfg(feature = "demo-d443b-eas-lifecycle")]
    let trigger_in = (
        sub.eas_discovery_filter.clone(),
        sub.supp_feat.clone(),
        sub.eas_int_trig_sup,
    );

    let ctx = ees_self();
    let created = ctx.read().ok().and_then(|c| {
        let created = c.disc_sub_create(sub)?;
        let id = created.subscription_id.as_deref().unwrap_or_default();
        c.set_owner(Owned::DiscoverySubscription, id, owner);
        Some(created)
    });
    match created {
        Some(created) => {
            let id = created.subscription_id.clone().unwrap_or_default();
            // nextgsim#472 (P2b): trigger the instantiation of the EAS the
            // filter names, with no EesContext lock held (the lookup takes
            // its own read).
            #[cfg(feature = "demo-d443b-eas-lifecycle")]
            {
                let (filter, negotiated, flag) = &trigger_in;
                let available = || {
                    ctx.read()
                        .map(|c| !c.eas_discover_filter(filter.as_ref()).is_empty())
                        .unwrap_or(false)
                };
                instantiation::on_subscription_created(
                    &id,
                    filter.as_ref(),
                    negotiated.as_deref(),
                    *flag,
                    available,
                );
            }
            SbiResponse::with_status(201)
                .with_header("Location", format!("{EASDISC_SUBSCRIPTIONS_PATH}/{id}"))
                .with_json_body(&created)
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        None => send_error(
            507,
            "Insufficient Storage",
            "Failed to create discovery subscription (capacity exhausted)",
            Some(cause::INSUFFICIENT_RESOURCES),
        ),
    }
}

/// #1937: only the records the caller created (see [`visible_to`]).
async fn handle_disc_sub_list(request: &SbiRequest) -> SbiResponse {
    let subs = ees_self()
        .read()
        .map(|c| c.disc_sub_list_visible(&visible_to(request)))
        .unwrap_or_default();
    SbiResponse::with_status(200)
        .with_json_body(&subs)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

async fn handle_disc_sub_get(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::DiscoverySubscription,
        subscription_id,
        request,
        "GetEASDiscSub",
        |c| c.disc_sub_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    let sub = ees_self()
        .read()
        .ok()
        .and_then(|c| c.disc_sub_find(subscription_id));
    match sub {
        Some(sub) => SbiResponse::with_status(200)
            .with_json_body(&sub)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("Discovery subscription {subscription_id} not found"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        ),
    }
}

async fn handle_disc_sub_update(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::DiscoverySubscription,
        subscription_id,
        request,
        "UpdateEASDiscSub",
        |c| c.disc_sub_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let mut sub: EasDiscoverySubscription = match serde_json::from_value(value) {
        Ok(s) => s,
        Err(e) => {
            return send_bad_request(
                &format!("Missing or invalid mandatory IE: {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    // #105: the mandatory set is `eecId` + `easEventType`
    // (`TS24558_Eees_EASDiscovery.yaml:471-473`), NOT `notificationUri` -- which is
    // optional and is spelled `notificationDestination`. Requiring the wrong member
    // rejected every conformant subscription body. #2317: and `easEventType` is
    // one this EES notifies.
    if let Err((c, detail)) = sub.validate() {
        return send_bad_request(&detail, Some(c));
    }
    // Negotiated as on create; a PUT never triggers (nextgsim#472 P2b).
    sub.supp_feat = disc_sub_supp_feat(sub.supp_feat.as_deref());

    let ctx = ees_self();
    let result = ctx
        .read()
        .map_err(|_| UpdateError::Internal)
        .and_then(|c| c.disc_sub_update(subscription_id, sub));
    match result {
        Ok(updated) => SbiResponse::with_status(200)
            .with_json_body(&updated)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e) => update_error_response(e, &format!("Discovery subscription {subscription_id}")),
    }
}

/// `PATCH /eees-easdiscovery/v1/subscriptions/{id}` — partial update via
/// `EasDiscoverySubscriptionPatch` (`TS24558_Eees_EASDiscovery.yaml:210-238`).
///
/// #105: the router handled only GET/PUT/DELETE, so a conformant partial update fell
/// through to `405`. A consumer wanting to change one member had to PUT a whole
/// subscription -- which requires re-sending the mandatory IEs it may not have kept.
async fn handle_disc_sub_patch(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::DiscoverySubscription,
        subscription_id,
        request,
        "ModifyEASDiscSub",
        |c| c.disc_sub_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let patch: types::EasDiscoverySubscriptionPatch = match serde_json::from_value(value) {
        Ok(p) => p,
        Err(e) => {
            return send_bad_request(
                &format!("Invalid EasDiscoverySubscriptionPatch: {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };

    let ctx = ees_self();
    // Read-modify-write through the existing update path, so the patch cannot skip
    // whatever `disc_sub_update` enforces.
    let existing = match ctx
        .read()
        .ok()
        .and_then(|c| c.disc_sub_find(subscription_id))
    {
        Some(sub) => sub,
        None => {
            return send_not_found(
                &format!("Discovery subscription {subscription_id} not found"),
                Some(cause::SUBSCRIPTION_NOT_FOUND),
            )
        }
    };
    let mut updated = existing;
    updated.apply_patch(&patch);
    // #2317: a patched `easEventType`/`easDynInfoFilter` meets the same rules as
    // a created one.
    if let Err((c, detail)) = updated.validate() {
        return send_bad_request(&detail, Some(c));
    }
    let result = ctx
        .read()
        .map_err(|_| UpdateError::Internal)
        .and_then(|c| c.disc_sub_update(subscription_id, updated));
    match result {
        Ok(updated) => SbiResponse::with_status(200)
            .with_json_body(&updated)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e) => update_error_response(e, &format!("Discovery subscription {subscription_id}")),
    }
}

async fn handle_disc_sub_delete(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::DiscoverySubscription,
        subscription_id,
        request,
        "DeleteEASDiscSub",
        |c| c.disc_sub_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    let removed = ees_self()
        .read()
        .ok()
        .and_then(|c| c.disc_sub_delete(subscription_id));
    // nextgsim#472 (P2b): a subscription waiting for its EAS ends `cancelled`.
    #[cfg(feature = "demo-d443b-eas-lifecycle")]
    if removed.is_some() {
        instantiation::forget_subscription(subscription_id);
    }
    match removed {
        Some(_) => SbiResponse::with_status(204),
        None => send_not_found(
            &format!("Discovery subscription {subscription_id} not found"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        ),
    }
}

// ---- eesd-06: EEC registration handlers ------------------------------------

/// Apply the TS 24.558 §5.2.2.2 step 1 AC-profile matching to `reg` in place.
///
/// Returns `Err(response)` when *no* AC profile could be matched — the clause's
/// *"when a matching EAS is not identified for even one AC profile, the EES shall
/// reject the request message ... with a status code set to 404 Not Found and
/// indicate the `RESOURCE_NOT_FOUND` error"*. Otherwise annotates `reg` with the
/// partial-fulfilment report and, when the EEC asked for EAS selection, with the
/// selected EASes in `discoveredEas` (step 1 iii B).
///
/// Note what this deliberately does **not** do: it never returns `422`. #105's
/// suggested approach asks for one, but `TS24558_Eees_EECRegistration.yaml`
/// declares no `422` for `CreateEECReg` at all, and `unfulfillAcProfs` /
/// `unfulfilledAcProfs` are members of `EECRegistration` — which is the **201**
/// response body. §5.2.2.2 is explicit: *"the EES shall return the EEC
/// registration information in the response message ... the EES shall include
/// `unfulfillAcProfs` or `unfulfilledAcProfs`"*. Partial fulfilment is reported
/// **in a successful registration**; a `422` would fail a registration the spec
/// says succeeds.
fn apply_ac_profile_matching(
    context: &context::EesContext,
    reg: &mut EecRegistration,
    peer: Option<SocketAddr>,
) -> Result<(), UpdateError> {
    // nextgsim#476: the request's source feeds demo d443f's EDN filter only.
    #[cfg(not(feature = "demo-d443f-compute-upf"))]
    let _ = peer;
    let profs = reg.ac_profs.clone().unwrap_or_default();
    let outcome = context.match_ac_profiles(&profs);
    if outcome.none_matched() {
        return Err(UpdateError::NoMatchingEas(format!(
            "No matching EAS identified for any of the {} AC profile(s)",
            outcome.unfulfilled.len()
        )));
    }
    if !outcome.unfulfilled.is_empty() {
        log::info!(
            "EEC registration partially fulfilled: {} of {} AC profile(s) matched",
            outcome.fulfilled,
            profs.len()
        );
    }
    reg.set_unfulfilled(outcome.unfulfilled);
    // Step 1 iii) B): the EES selects from the matching EASes and returns them in
    // `discoveredEas` — but ONLY when the EEC asked (`easSelReqInd`), because the
    // spec spells out that `false`/omitted means "the EES shall not select the
    // EAS", and answering with a selection anyway would override the EEC's choice
    // to do its own discovery.
    if reg.eas_sel_req_ind == Some(true) && !outcome.selected.is_empty() {
        // nextgsim#471: with the demo on, the selection is its local policy
        // (budget ranking and deadline); a 404 when no EAS is within it.
        #[cfg(feature = "demo-d443a-edge-budget")]
        let candidates = outcome.selected.clone();
        // nextgsim#476: with demo d443f on, only the EASes of the EDN the request
        // came from are ranked (EES local policy by source address).
        #[cfg(feature = "demo-d443f-compute-upf")]
        let candidates = compute_upf::filter(peer, candidates);
        #[cfg(feature = "demo-d443a-edge-budget")]
        if let Some(choice) = edge_budget::select(reg, candidates) {
            let sel = choice.map_err(UpdateError::NoMatchingEas)?;
            if !sel.unfulfilled.is_empty() {
                let mut list: Vec<eec::UnfulfilledAcProfile> =
                    reg.unfulfilled().into_iter().cloned().collect();
                list.extend(sel.unfulfilled.iter().map(|ac| {
                    eec::UnfulfilledAcProfile::new(ac, eec::unfulfill_reason::REQ_UNFULFILLED)
                }));
                reg.set_unfulfilled(list);
            }
            reg.discovered_eas = Some(sel.discovered);
            return Ok(());
        }
        reg.discovered_eas = Some(
            outcome
                .selected
                .into_iter()
                .map(types::DiscoveredEas::of)
                .collect(),
        );
    }
    Ok(())
}

/// Drive the TS 29.558 §5.10 EEC-context retrieval for a registration that
/// presents `(eecCntxId, srcEesId)` (§5.2.2.2 step 2), storing a retrieved
/// context under its own `cntxId` so a later pull from *this* EES finds it.
///
/// Never fails the registration. §5.2.2.2 orders the retrieval *before* resource
/// creation but does not make it a precondition: the EEC is registering here and
/// now, and refusing it because an unrelated S-EES is unreachable would deny
/// service on the strength of another node's availability. Every non-retrieval is
/// logged with the reason, which is the operator's signal that continuity data did
/// not come across.
async fn retrieve_relocated_eec_context(reg: &EecRegistration) {
    let Some((eec_cntx_id, src_ees_id)) = reg.relocation_source() else {
        return;
    };
    let outcome = relocation::pull_eec_context(relocation::PullRequest {
        src_ees_id: src_ees_id.to_string(),
        eec_cntx_id: eec_cntx_id.to_string(),
        eec_id: reg.eec_id.clone(),
        self_ees_id: relocation::self_ees_id(),
    })
    .await;
    match outcome {
        relocation::PullOutcome::Retrieved(ctx) => {
            let cntx_id = ctx.cntx_id.clone();
            // Stored under the id its owner gave it (`EECContext.cntxId` is
            // mandatory), NOT under a freshly minted one: the S-EES and the EEC
            // both know the context by that id, and re-keying it here would make
            // this EES's copy unreachable by the only id anyone can ask for.
            let stored = match ees_self().read() {
                Ok(c) => c.eec_contexts_push(vec![*ctx], Some(src_ees_id)),
                Err(_) => Err(context::ContextStoreError::Internal),
            };
            match stored {
                Ok(()) => log::info!(
                    "EEC context relocated from srcEesId={src_ees_id:?}: cntxId={cntx_id:?} \
                     eecId={:?}",
                    reg.eec_id
                ),
                Err(e) => log::warn!(
                    "EEC context {cntx_id:?} pulled from srcEesId={src_ees_id:?} is not stored \
                     ({e}); registering WITHOUT the relocated context"
                ),
            }
        }
        // Not an error of the EEC's, and nothing it could repair: `info`.
        relocation::PullOutcome::UnknownSource => log::info!(
            "EEC registration for {:?} names srcEesId={src_ees_id:?}, which is not one of \
             ees.{}; registering WITHOUT the relocated context",
            reg.eec_id,
            relocation::PEER_EES_KEY
        ),
        relocation::PullOutcome::Mismatch => log::warn!(
            "source EES {src_ees_id:?} answered with another context than {eec_cntx_id:?} of \
             {:?}; dropped, registering WITHOUT the relocated context",
            reg.eec_id
        ),
        relocation::PullOutcome::NotFound => log::warn!(
            "source EES {src_ees_id:?} holds no EEC context {eec_cntx_id:?}; registering WITHOUT \
             the relocated context"
        ),
        relocation::PullOutcome::Failed(detail) => log::warn!(
            "EEC context pull from {src_ees_id:?} for {eec_cntx_id:?} failed ({detail}); \
             registering WITHOUT the relocated context"
        ),
    }
}

/// Whether `caller` may hold the registration `reg` (`ees.eec_policy`). The log says
/// what is not covered, without the `ueId`; the answer is the same for every reason.
fn may_register_eec(caller: Option<&str>, reg: &EecRegistration) -> bool {
    let refused = eec_policy::policies()
        .check(caller, reg.ue_id.as_deref())
        .err();
    if let Some(what) = refused {
        log::info!(
            "EEC registration refused: {what} not covered by ees.{} for consumer {caller:?}",
            eec_policy::EEC_POLICY_KEY
        );
    }
    refused.is_none()
}

/// What the EES decides in a registration, however it was made: its end when none is given,
/// and the features that both sides support.
fn fill_eec_registration(reg: &mut EecRegistration) {
    if reg.exp_time.is_none() {
        reg.exp_time = Some(types::epoch_to_rfc3339(
            types::now_epoch() + eec::DEFAULT_EEC_REG_LIFETIME_SECS,
        ));
    }
    reg.supp_feat = types::negotiate_supp_feat(reg.supp_feat.as_deref());
}

fn eec_not_authorized() -> SbiResponse {
    send_error(
        403,
        "Forbidden",
        "The consumer is not authorized to register an EEC for this UE",
        None,
    )
}

/// `CreateEECReg` (POST /registrations): register an EEC with a server-minted
/// `registrationId` and an `expTime` lifecycle (minted when absent, eesd-12).
///
/// Follows the TS 24.558 §5.2.2.2 step order: AC-profile matching (which can
/// refuse with `404`), then the §5.10 EEC-context retrieval, then resource
/// creation. The order matters — a refused registration must not have pulled a
/// context or created a resource first.
async fn handle_eec_register(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer the gate verified, refused before anything
    // is read or stored.
    let owner = match owner_binding::owner_for_new_resource(request, "EEC Registration") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    log::info!("EEC Register");
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let mut reg: EecRegistration = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!("Missing or invalid mandatory IE (eecId): {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    if let Err(detail) = reg.validate() {
        return send_bad_request(&detail, Some(cause::MANDATORY_IE_MISSING));
    }
    if !may_register_eec(owner.as_deref(), &reg) {
        return eec_not_authorized();
    }
    // §5.2.2.2 step 1: match the AC profiles before anything is created.
    if let Ok(guard) = ees_self().read() {
        if let Err(e) = apply_ac_profile_matching(&guard, &mut reg, request.peer_addr) {
            return update_error_response(e, "EEC registration");
        }
    }
    // §5.2.2.2 step 2: retrieve the EEC context from the source EES. Awaited with
    // no context guard held — `retrieve_relocated_eec_context` takes its own.
    retrieve_relocated_eec_context(&reg).await;
    // eesd-12: mint an expTime when the consumer supplied none.
    // eesd-11: and negotiate suppFeat.
    fill_eec_registration(&mut reg);

    let ctx = ees_self();
    let stored = ctx
        .read()
        .map_err(|_| EecRegisterError::Capacity)
        .and_then(|c| c.eec_register(reg, owner));
    match stored {
        Err(EecRegisterError::HeldByAnother) => {
            log::warn!("EEC registration refused: the eecId is registered by another consumer");
            nextgcore_sbi::server::send_forbidden(
                "The eecId is registered by another consumer",
                None,
            )
        }
        Ok(stored) => {
            // #106: TS 29.558 §5.5.2.2 — tell every AppClientInformation
            // subscriber whose filters match this EEC's AC profiles. Before this,
            // `handle_acinfo_create` accepted a subscription, answered 201, and
            // nothing ever produced the callback, so the subscription was inert
            // with no error surface to show it.
            //
            // After the registration is stored, not before: a notification about
            // a registration that then failed on capacity would be a lie. The
            // read guard is taken and dropped inside `notify_acinfo_subscribers`,
            // which enqueues after releasing the subscription lock.
            if let Ok(guard) = ctx.read() {
                guard.notify_acinfo_subscribers(&stored);
            }
            let id = stored.registration_id.clone().unwrap_or_default();
            SbiResponse::with_status(201)
                .with_header("Location", format!("{EECREG_REGISTRATIONS_PATH}/{id}"))
                .with_json_body(&stored)
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        Err(EecRegisterError::Capacity) => send_error(
            507,
            "Insufficient Storage",
            "Failed to register EEC (capacity exhausted)",
            Some(cause::INSUFFICIENT_RESOURCES),
        ),
    }
}

/// #1937: only the records the caller created (see [`visible_to`]).
async fn handle_eec_list(request: &SbiRequest) -> SbiResponse {
    let regs = ees_self()
        .read()
        .map(|c| c.eec_list_visible(&visible_to(request)))
        .unwrap_or_default();
    SbiResponse::with_status(200)
        .with_json_body(&regs)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

async fn handle_eec_get(registration_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::EecRegistration,
        registration_id,
        request,
        "GetIndEECReg",
        |c| c.eec_find(registration_id).is_some(),
    ) {
        return refused;
    }
    let reg = ees_self()
        .read()
        .ok()
        .and_then(|c| c.eec_find(registration_id));
    match reg {
        Some(reg) => SbiResponse::with_status(200)
            .with_json_body(&reg)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("EEC registration {registration_id} not found"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        ),
    }
}

async fn handle_eec_update(registration_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::EecRegistration,
        registration_id,
        request,
        "UpdateIndEECReg",
        |c| c.eec_find(registration_id).is_some(),
    ) {
        return refused;
    }
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let mut reg: EecRegistration = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!("Missing or invalid mandatory IE (eecId): {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    if let Err(detail) = reg.validate() {
        return send_bad_request(&detail, Some(cause::MANDATORY_IE_MISSING));
    }
    if !may_register_eec(verified_consumer(request).as_deref(), &reg) {
        return eec_not_authorized();
    }
    // §5.2.2.3 applies the same matching to an update: *"when a matching EAS is
    // identified for atleast one AC profile ... shall update the resource"*, and
    // the same partial-fulfilment report goes in the response. Checked BEFORE the
    // store is touched, so a refused update leaves the existing resource intact.
    if let Ok(guard) = ees_self().read() {
        if let Err(e) = apply_ac_profile_matching(&guard, &mut reg, request.peer_addr) {
            return update_error_response(e, "EEC registration");
        }
    }
    fill_eec_registration(&mut reg);

    let ctx = ees_self();
    let result = ctx
        .read()
        .map_err(|_| UpdateError::Internal)
        .and_then(|c| c.eec_update(registration_id, reg));
    match result {
        Ok(updated) => SbiResponse::with_status(200)
            .with_json_body(&updated)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e) => update_error_response(e, &format!("EEC registration {registration_id}")),
    }
}

async fn handle_eec_modify(registration_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::EecRegistration,
        registration_id,
        request,
        "ModifyIndEECReg",
        |c| c.eec_find(registration_id).is_some(),
    ) {
        return refused;
    }
    let patch = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let ctx = ees_self();
    let result = ctx.read().map_err(|_| UpdateError::Internal).and_then(|c| {
        let caller = verified_consumer(request);
        // TS 24.558 §5.2.2.3.2: AC profiles in a PATCH are matched as those in a PUT.
        let selects = ["acProfs", "easSelReqInd"];
        let selects = selects.iter().any(|member| patch.get(member).is_some());
        c.eec_modify(registration_id, &patch, |reg| {
            if !may_register_eec(caller.as_deref(), reg) {
                return Err(UpdateError::EecNotAuthorized);
            }
            if selects {
                // The selection for the former profiles.
                reg.discovered_eas = None;
                apply_ac_profile_matching(&c, reg, request.peer_addr)?;
            }
            fill_eec_registration(reg);
            Ok(())
        })
    });
    match result {
        Ok(updated) => SbiResponse::with_status(200)
            .with_json_body(&updated)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e) => update_error_response(e, &format!("EEC registration {registration_id}")),
    }
}

async fn handle_eec_deregister(registration_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::EecRegistration,
        registration_id,
        request,
        "DeleteIndEECReg",
        |c| c.eec_find(registration_id).is_some(),
    ) {
        return refused;
    }
    log::info!("EEC Deregister: {registration_id}");
    let removed = ees_self()
        .read()
        .ok()
        .and_then(|c| c.eec_deregister(registration_id));
    match removed {
        Some(_) => SbiResponse::with_status(204),
        None => send_not_found(
            &format!("EEC registration {registration_id} not found"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        ),
    }
}

// ---- eesd-07: ACR handlers --------------------------------------------------

/// Map an [`AcrContextError`] to the appropriate HTTP response.
fn acr_context_error_response(err: AcrContextError, detail: &str) -> SbiResponse {
    match err {
        AcrContextError::SEasNotFound => {
            send_not_found(detail, Some(cause::SUBSCRIPTION_NOT_FOUND))
        }
        AcrContextError::NoTEasAvailable => send_error(
            503,
            "Service Unavailable",
            detail,
            Some(cause::INSUFFICIENT_RESOURCES),
        ),
        AcrContextError::Capacity => send_error(
            507,
            "Insufficient Storage",
            "No place for another ACR record",
            Some(cause::INSUFFICIENT_RESOURCES),
        ),
        AcrContextError::Internal => send_error(
            500,
            "Internal Server Error",
            detail,
            Some("UNSPECIFIED_NF_FAILURE"),
        ),
    }
}

/// eesd-07: `Determine` (`POST .../eees-appctxtreloc/v1/determine`).
///
/// Parses `AcrDetermReq` (TS 24.558 §6.5.5.2.2; mandatory: `requestorId`,
/// `sEasEndpoint`), selects a T-EAS from the registered pool, records
/// `DETERMINED` state, and returns **204 No Content** per the API table.
async fn handle_acr_determine(request: &SbiRequest) -> SbiResponse {
    log::info!("ACR Determine");
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let req: AcrDetermReq = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!("Missing or invalid mandatory IE (requestorId/sEasEndpoint): {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    if req.requestor_id.trim().is_empty() || req.s_eas_endpoint.is_empty() {
        return send_bad_request(
            "Mandatory IE requestorId/sEasEndpoint is empty",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    // The requester is the EEC of the UE, or the S-EAS (TS 24.558 §6.5.5.2.2).
    let ues: Vec<&str> = req.ue_id.as_deref().into_iter().collect();
    if let Some(refused) = refuse_unless_served(request, "ACR determination", |c, caller| {
        c.is_eec_of(caller, &req.requestor_id, &ues)
            || (req.eas_id.as_ref().is_none_or(|id| *id == req.requestor_id)
                && c.is_s_eas_of(caller, &req.requestor_id, Some(&req.s_eas_endpoint), &ues))
    }) {
        return refused;
    }
    let by = verified_consumer(request);
    let ctx = ees_self();
    let of_app = ctx.read().map(|c| match req.eas_id.as_deref() {
        Some(id) => c.eas_discover(Some(id), None),
        None => Vec::new(),
    });
    let of_app = of_app.unwrap_or_default();
    // The T-EAS has to serve where the UE will be, if the request says that.
    let position = position_for_choice(
        request,
        &req.requestor_id,
        req.ue_id.as_deref(),
        req.expected_loc_area.as_ref().map(UePosition::of_expected),
        &of_app,
    )
    .await;
    match ctx
        .read()
        .map_err(|_| AcrContextError::Internal)
        .and_then(|c| c.acr_determine(&req, &position, by.as_deref()))
    {
        Ok(state) => {
            // D5: fire TARGET_INFORMATION callbacks to matching acrevents
            // subscribers (build + enqueue; the 204 below is unchanged — the
            // T-EAS is delivered ONLY via the notification).
            emit_acrevents_target_info(&req, &state);
            SbiResponse::with_status(204)
        }
        Err(e) => acr_context_error_response(
            e,
            &format!(
                "ACR Determine failed: easId={:?} not registered or no T-EAS available",
                req.eas_id
            ),
        ),
    }
}

/// eesd-07: `Initiate` (`POST .../eees-appctxtreloc/v1/initiate`).
///
/// Parses `AcrInitReq` (TS 24.558 §6.5.5.2.3; mandatory: `requestorId`,
/// `tEasEndpoint`, `easNotifInd`), transitions the ACR state to `INITIATED`,
/// and returns **204 No Content**.
async fn handle_acr_initiate(request: &SbiRequest) -> SbiResponse {
    log::info!("ACR Initiate");
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let req: AcrInitReq = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!(
                    "Missing or invalid mandatory IE (requestorId/tEasEndpoint/easNotifInd): {e}"
                ),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    if req.requestor_id.trim().is_empty() || req.t_eas_endpoint.is_empty() {
        return send_bad_request(
            "Mandatory IE requestorId/tEasEndpoint is empty",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    let ues: Vec<&str> = (req.ue_id.iter())
        .chain(req.ue_ids.iter().flatten())
        .map(String::as_str)
        .collect();
    if let Some(refused) = refuse_unless_served(request, "ACR initiation", |c, caller| {
        c.is_eec_of(caller, &req.requestor_id, &ues)
            || (req.eas_id.as_ref().is_none_or(|id| *id == req.requestor_id)
                && c.is_s_eas_of(caller, &req.requestor_id, req.s_eas_endpoint.as_ref(), &ues))
    }) {
        return refused;
    }
    // #3036: before the ACR is recorded, so a refusal leaves nothing behind.
    if let Err(failed) = acr_relocation::relocate_context(&req, &ues).await {
        return failed.response();
    }
    let ctx = ees_self();
    let by = verified_consumer(request);
    let initiated = ctx
        .read()
        .map_err(|_| AcrContextError::Internal)
        .and_then(|c| c.acr_initiate(&req, by.as_deref()));
    match initiated {
        Ok(_) => {
            // #3035: `easNotifInd`, `prevEasNotifInd`.
            acr_notify::initiated(&req);
            SbiResponse::with_status(204)
        }
        Err(e) => acr_context_error_response(e, "The ACR cannot be recorded"),
    }
}

/// eesd-07: `Declare` (`POST .../eees-appctxtreloc/v1/declare`).
///
/// Parses `AcrDecReq` (TS 24.558 §6.5.5.2.4; mandatory: `ueId`, `tEasId`,
/// `tEasEndpoint`), marks the relocation `COMPLETED`, and returns **204 No
/// Content**. The EES (stub) logs the notification to the T-EAS and ACR-status
/// subscribers.
async fn handle_acr_declare(request: &SbiRequest) -> SbiResponse {
    log::info!("ACR Declare");
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let req: AcrDecReq = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!("Missing or invalid mandatory IE (ueId/tEasId/tEasEndpoint): {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    if req.ue_id.trim().is_empty()
        || req.t_eas_id.trim().is_empty()
        || req.t_eas_endpoint.is_empty()
    {
        return send_bad_request(
            "Mandatory IE ueId/tEasId/tEasEndpoint is empty",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    if let Some(refused) = refuse_unless_served(request, "T-EAS declaration", |c, caller| {
        c.may_declare(caller, &req)
    }) {
        return refused;
    }
    let ctx = ees_self();
    let by = verified_consumer(request);
    match ctx
        .read()
        .map_err(|_| AcrContextError::Internal)
        .and_then(|c| c.acr_declare(&req, by.as_deref()))
    {
        Ok(_) => {
            // D5: fire ACR_COMPLETE callbacks to matching acrevents subscribers.
            emit_acrevents_acr_complete(&req);
            SbiResponse::with_status(204)
        }
        Err(e) => acr_context_error_response(e, "The ACR cannot be recorded"),
    }
}

// ---- #106: EES capability-exposure handlers ---------------------------------

/// Detail for the `501` answered by `eees-session-with-qos`.
const SESSION_WITH_QOS_UNAVAILABLE: &str =
    "Session with QoS is not implemented: establishing one requires the NEF \
     AsSessionWithQoS leg (TS 23.558 §8.6.6), which does not exist in this build. \
     The resource is refused rather than created, because answering 201 would tell \
     the consumer a QoS flow exists when nothing was actuated anywhere.";

/// Detail for the `501` answered by `eees-tie`.
const TIE_UNAVAILABLE: &str = "Traffic influence toward the EAS is not implemented: it requires \
     the NEF/PCF-AF traffic-influence leg (TS 29.558 §5.15), which does not \
     exist in this build.";

/// A `501 Not Implemented` carrying the reason, per TS 29.500 §5.2.7.2.
///
/// Deliberately distinct from the router's 404: the resource IS part of the API
/// this EES serves, and a consumer must be able to tell "not built here" from
/// "no such path". `detail` names the missing dependency so an operator reading a
/// log does not have to guess.
fn not_implemented(detail: &str) -> SbiResponse {
    send_error(501, "Not Implemented", detail, Some(cause::NOT_IMPLEMENTED))
}

/// `declare` (`POST {apiRoot}/eees-easinfoprov/v1/declare`,
/// `TS24558_Eees_EASInformationProvisioning.yaml`) — #106.
///
/// Served entirely from this EES's own state; there is no 5GC dependency, which
/// is why this one returns real answers rather than a 501.
///
/// The `reqType` decides the answer:
///
/// * `ACR_SCENARIO_SELECTION_ANNOUNCEMENT` — the EEC states the scenarios it
///   selected. Nothing is returned: `204` (which the yaml lists alongside 200).
/// * `ACR_SCENARIO_SELECTION_REQUEST` — the EES selects, and answers `200` with
///   `selAcrScenarioList`. The selection is the intersection with what this EES
///   can actually execute; when the intersection is EMPTY the request is refused
///   `404`, because an empty list dressed as a selection would read as success.
/// * `EAS_SELECTION` — the EES answers `200` with `instEasInfo` for the first
///   `selEasIds` entry that is registered here. An unregistered EAS is `404`.
/// * absent / unknown `reqType` — `204`: the announcement is the schema's
///   no-op-shaped case, and refusing a forward-compatible value would break the
///   open enumeration.
async fn handle_eas_info_prov(request: &SbiRequest) -> SbiResponse {
    log::info!("EAS Information Provisioning");
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let req: capabilities::EasInfoProvReq = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!("Invalid EASInfoProvReq: {e}"),
                Some(cause::INVALID_MSG_FORMAT),
            );
        }
    };

    match req.req_type.as_deref() {
        Some(capabilities::REQ_TYPE_ACR_REQUEST) => {
            let selected = capabilities::select_acr_scenarios(req.sel_acr_scenarios.as_deref());
            if selected.is_empty() {
                return send_not_found(
                    "None of the requested ACR scenarios is supported by this EES",
                    Some(cause::RESOURCE_NOT_FOUND),
                );
            }
            acr_notify::scenarios_selected(&req, &selected, &Actor::of(request));
            let resp = capabilities::EasInfoProvResp {
                sel_acr_scenario_list: Some(selected),
                ..Default::default()
            };
            SbiResponse::with_status(200)
                .with_json_body(&resp)
                .unwrap_or_else(|_| SbiResponse::with_status(204))
        }
        Some(capabilities::REQ_TYPE_EAS_SELECTION) => {
            match capabilities::instantiated_eas(req.sel_eas_ids.as_deref()) {
                Some(inst) => {
                    let resp = capabilities::EasInfoProvResp {
                        inst_eas_info: Some(inst),
                        ..Default::default()
                    };
                    SbiResponse::with_status(200)
                        .with_json_body(&resp)
                        .unwrap_or_else(|_| SbiResponse::with_status(204))
                }
                None => send_not_found(
                    "None of the selected EAS identifiers is registered with this EES",
                    Some(cause::RESOURCE_NOT_FOUND),
                ),
            }
        }
        // The announcement, and any forward-compatible value: accepted, no body.
        _ => {
            log::info!(
                "EAS info provisioning announcement accepted: eecId={:?} selAcrScenarios={:?}",
                req.eec_id,
                req.sel_acr_scenarios
            );
            let selected = req.sel_acr_scenarios.as_deref().unwrap_or_default();
            acr_notify::scenarios_selected(&req, selected, &Actor::of(request));
            SbiResponse::with_status(204)
        }
    }
}

/// `FetchUEId` / `GetUEId` (`POST {apiRoot}/eees-ueidentifier/v1/{fetch,get}`,
/// `TS29558_Eees_UEIdentifier.yaml`) — #106.
///
/// Both operations take the same `UserInfo` body and return the same `UeIdInfo`,
/// so they share a handler.
///
/// Answers with an `edgeUeId` — an edge-enabler-layer identifier this EES is
/// entitled to assign — for a UE it serves. The refusals:
///
/// * a request identifying the UE only by `ipAddr` gets `501`: mapping an IP to a
///   subscriber needs the core network (Nnef_UEId / the T8 UE-ID API), and no
///   such leg exists here;
/// * without a secret for the identifiers (`ees.edge_ue_id_key_file`) every GPSI gets `501`;
/// * a GPSI with no client of the caller's EAS gets `404`, registered here or not.
///   The caller must have registered the EASes it asks for, else `403`.
async fn handle_ue_identifier(request: &SbiRequest) -> SbiResponse {
    log::info!("UE Identifier request");
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let req: capabilities::UserInfo = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!("Invalid UserInfo: {e}"),
                Some(cause::INVALID_MSG_FORMAT),
            );
        }
    };
    if let Err(detail) = req.validate() {
        return send_bad_request(&detail, Some(cause::MANDATORY_IE_MISSING));
    }
    // A UE named by its address alone is identified for nobody (501 below).
    let for_eas = req.for_eas();
    if let Some(refused) = refuse_unless_served(request, "UE identifier", |c, caller| {
        req.ue_id.is_none()
            || !for_eas.is_empty()
                && for_eas
                    .iter()
                    .all(|id| !c.own_eas(caller, Some(id)).is_empty())
    }) {
        return refused;
    }
    match capabilities::resolve_ue_ids(&req, &Actor::of(request)) {
        Ok(info) => SbiResponse::with_status(200)
            .with_json_body(&info)
            .unwrap_or_else(|_| SbiResponse::with_status(500)),
        Err(capabilities::UeIdError::CoreNetworkRequired) => not_implemented(
            "Resolving a UE identifier from an IP address is not implemented: it requires the \
             core-network UE-ID exposure leg (Nnef_UEId, TS 23.558 §8.6.2), which does not exist \
             in this build. Identify the UE by its GPSI (`ueId`) instead.",
        ),
        Err(capabilities::UeIdError::NoKey) => {
            not_implemented("This EES has no secret for UE identifiers (ees.edge_ue_id_key_file)")
        }
        Err(capabilities::UeIdError::UnknownUe) => send_not_found(
            "The UE has no client of the requested EAS at this EES",
            Some(cause::RESOURCE_NOT_FOUND),
        ),
    }
}

/// `CreateACTStatusSubsc`
/// (`POST {apiRoot}/eees-eel-acr/v1/subscriptions`,
/// `TS29558_Eees_EELManagedACR.yaml`) — #106.
///
/// Mandatory IEs: `easId`, `notificationUri`. Returns `201` with the created
/// representation and a `Location` header; the `subscriptionId` is server-minted
/// and is not a member of the schema.
async fn handle_act_status_sub_create(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer the gate verified, refused before anything
    // is read or stored.
    let owner = match owner_binding::owner_for_new_resource(request, "ACT status Subscribe") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    log::info!("ACT Status Subscription create");
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let sub: acr::ACTStatusSubsc = match serde_json::from_value(value) {
        Ok(s) => s,
        Err(e) => {
            return send_bad_request(
                &format!("Missing or invalid mandatory IE (easId/notificationUri): {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    // serde accepts an empty string for a required String, so the presence check
    // has to be explicit — a subscription with a blank notificationUri has
    // nowhere to deliver and would be an accepted-but-inert resource.
    if sub.eas_id.trim().is_empty() || sub.notification_uri.trim().is_empty() {
        return send_bad_request(
            "easId and notificationUri must both be non-empty",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    let created = ees_self().read().ok().and_then(|c| {
        let id = c.act_status_sub_create(sub.clone())?;
        c.set_owner(Owned::ActStatusSubscription, &id, owner);
        Some(id)
    });
    match created {
        Some(id) => SbiResponse::with_status(201)
            .with_header("Location", format!("{EEL_ACR_SUBSCRIPTIONS_PATH}/{id}"))
            .with_json_body(&sub)
            .unwrap_or_else(|_| SbiResponse::with_status(201)),
        None => send_error(
            507,
            "Insufficient Storage",
            "Failed to create ACT status subscription (capacity exhausted)",
            Some(cause::INSUFFICIENT_RESOURCES),
        ),
    }
}

/// `GetACTStatusSubscriptions` (`GET {apiRoot}/eees-eel-acr/v1/subscriptions`).
/// The yaml's 200 body is the array itself, not a wrapper object.
/// #1937: only the records the caller created (see [`visible_to`]).
async fn handle_act_status_sub_list(request: &SbiRequest) -> SbiResponse {
    let subs = ees_self()
        .read()
        .map(|c| c.act_status_sub_list_visible(&visible_to(request)))
        .unwrap_or_default();
    SbiResponse::with_status(200)
        .with_json_body(&subs)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// `GetACTStatusSubscription`
/// (`GET {apiRoot}/eees-eel-acr/v1/subscriptions/{subscriptionId}`).
async fn handle_act_status_sub_read(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::ActStatusSubscription,
        subscription_id,
        request,
        "GetACTStatusSubscription",
        |c| c.act_status_sub_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    match ees_self()
        .read()
        .ok()
        .and_then(|c| c.act_status_sub_find(subscription_id))
    {
        Some(sub) => SbiResponse::with_status(200)
            .with_json_body(&sub)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("ACT status subscription not found: {subscription_id}"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        ),
    }
}

/// eesd-07: `Eees_EELManagedACR_Request`
/// (`POST .../eees-eel-acr/v1/request-eelacr`).
///
/// #3037: checked, then refused with 501. In TS 23.558 §8.8.3.6 the EES stores the
/// application context of the S-EAS and transfers it to the T-EAS it discovers; this
/// EES has neither, and a 200 would leave the S-EAS waiting for it.
async fn handle_eel_acr_request(request: &SbiRequest) -> SbiResponse {
    log::info!("EEL ACR Request");
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let req: EELACRReq = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!("Missing or invalid mandatory IE (ueId/easCharacs): {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    if req.ue_id.trim().is_empty() || req.eas_characs.is_empty() {
        return send_bad_request(
            "Mandatory IE ueId/easCharacs is empty",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    if let Some(refused) = refuse_unless_served(request, "EEL-managed ACR", |c, caller| {
        c.may_request_eel_acr(caller, &req.ue_id)
    }) {
        return refused;
    }
    not_implemented(
        "EEL-managed ACR is not implemented: this EES has no store for the application context \
         and does not transfer it to a T-EAS (TS 23.558 §8.8.3.6)",
    )
}

/// eesd-07: `Eees_ACRStatusUpdate_Request`
/// (`POST .../eees-acrstatus-update/v1/request-acrupdate`).
///
/// Parses `ACRUpdateData` (TS 29.558 §8.9.6.2.2; mandatory: `easId`, plus at
/// least one of `actResultInfo`/`e3SubscIds`/`e3NotificationUri`). The answer
/// is **204 No Content**, or, when the request carries `e3SubscIds` or
/// `e3NotificationUri`, **200** with `ACRDataStatus` saying whether the EDGE-3
/// subscriptions were updated (`e3SubscsStatus`).
///
/// #2319: an `actResultInfo` carries the UE and the other EAS's endpoint, and
/// they identify the ACR it reports on (TS 23.558 §8.8.3.8 step 2): that ACR
/// is completed (`SUCCESSFUL`) or failed (`FAILED`), and its subscribers told.
/// `actResultInfo` without its mandatory `ueId`/`easEndPoint` is refused
/// (400); one naming no ACR this EES holds, and no EEC context transferred to
/// it for the UE (R1 M1: a T-EES), is answered 404 `RESOURCE_NOT_FOUND`, with
/// nothing recorded. A report for an ACR that already has its result is
/// answered 204 and notified to nobody (R1 m3). An update with no ACT result
/// (`e3SubscIds`/`e3NotificationUri` only) changes no ACR. The EDGE-3 members
/// redirect the T-EAS's EDGE-3 subscriptions (TS 23.558 §8.8.3.8 step 2; see
/// `EesContext::e3_subscriptions_update`); they were accepted and ignored.
async fn handle_acr_status_update(request: &SbiRequest) -> SbiResponse {
    log::info!("ACR Status Update");
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let req: ACRUpdateData = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            return send_bad_request(
                &format!("Missing or invalid mandatory IE: {e}"),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    if req.eas_id.trim().is_empty() {
        return send_bad_request(
            "Mandatory IE easId is empty",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    // Per the §8.9.6.2.2 NOTE, at least one of these must be present.
    if req.act_result_info.is_none()
        && req.e3_subsc_ids.is_none()
        && req.e3_notification_uri.is_none()
    {
        return send_bad_request(
            "At least one of actResultInfo/e3SubscIds/e3NotificationUri must be present",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    // The EDGE-3 members are conditional, but when present they must be usable
    // (`e3SubscIds` minItems 1, a `Uri`), checked before anything changes.
    if let Some(ids) = req.e3_subsc_ids.as_deref() {
        if ids.is_empty() || ids.iter().any(|id| id.trim().is_empty()) {
            return send_bad_request(
                "e3SubscIds must list at least one non-empty subscription identifier",
                Some(cause::OPTIONAL_IE_INCORRECT),
            );
        }
    }
    if req
        .e3_notification_uri
        .as_deref()
        .is_some_and(|u| u.trim().is_empty())
    {
        return send_bad_request(
            "e3NotificationUri is empty",
            Some(cause::OPTIONAL_IE_INCORRECT),
        );
    }
    if let Some(info) = req.act_result_info.as_ref() {
        if let Err(resp) = apply_act_result(&req.eas_id, info, request) {
            return *resp;
        }
    }
    if req.e3_subsc_ids.is_none() && req.e3_notification_uri.is_none() {
        return SbiResponse::with_status(204);
    }
    // TS 23.558 §8.8.3.8 step 2: the T-EES redirects the EDGE-3 subscriptions
    // the T-EAS names to its Notification Target Address, and reports whether
    // that worked in `ACRDataStatus.e3SubscsStatus` (TS 29.558 §5.12.2.2.2
    // step 2a: 200 with the EES's feedback).
    let ok = ees_self().read().is_ok_and(|c| {
        c.e3_subscriptions_update(
            &req.eas_id,
            req.e3_subsc_ids.as_deref(),
            req.e3_notification_uri.as_deref(),
            &visible_to(request),
        )
    });
    let status = acr::ACRDataStatus {
        e3_subscs_status: if ok {
            acr::E3_SUBSCS_STATUS_SUCCESSFUL
        } else {
            acr::E3_SUBSCS_STATUS_FAILED
        }
        .to_string(),
        e3_subsc_ids: None,
    };
    SbiResponse::with_status(200)
        .with_json_body(&status)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// #2319: apply an ACR status update's ACT result: find the ACR it reports on
/// (TS 23.558 §8.8.3.8 step 2), complete or fail it, and tell its ACT-status
/// and ACR-events subscribers. `Err` is the response to send instead: 400 for
/// an unusable `actResultInfo`, 404 `RESOURCE_NOT_FOUND` for no such ACR.
///
/// #2634: only for the EAS that reports it. `easId` is what the request says, and
/// the token's scope is any EAS's, so the reporter is the caller's own
/// registration of `easId`; with none, 403 and nothing changes. The rule is
/// `owner_binding`'s, as for the registration itself: every route of this EES
/// requires a token under either SBI profile, so a registration has an owner,
/// and it alone reports. A registration without one (made with a token that
/// names no subject, possible under `dev` only) is anyone's under `dev` and
/// nobody's under `production`.
fn apply_act_result(
    eas_id: &str,
    info: &acr::ACTResultInfo,
    request: &SbiRequest,
) -> Result<(), Box<SbiResponse>> {
    if info.ue_id.trim().is_empty() || info.eas_end_point.is_empty() {
        return Err(Box::new(send_bad_request(
            "Mandatory IE actResultInfo.ueId/easEndPoint is empty",
            Some(cause::MANDATORY_IE_MISSING),
        )));
    }
    // `ACTResult` is an open enumeration; a value this release does not define
    // says neither that the ACT succeeded nor that it failed.
    let (status, act_status) = match info.act_result.as_str() {
        acr::ACT_RESULT_SUCCESSFUL => (AcrStatus::Completed, acr::ACT_RESULT_SUCCESSFUL),
        acr::ACT_RESULT_FAILED => (AcrStatus::Failed, acr::ACT_RESULT_FAILED),
        other => {
            return Err(Box::new(send_bad_request(
                &format!("actResultInfo.actResult {other} is neither SUCCESSFUL nor FAILED"),
                Some(cause::MANDATORY_IE_INCORRECT),
            )));
        }
    };
    let ctx = ees_self();
    let reporter_at = ctx
        .read()
        .ok()
        .and_then(|c| c.reporting_eas(eas_id, &Actor::of(request)));
    let Some(reporter_at) = reporter_at else {
        log::warn!("ACR status update refused: easId={eas_id:?} is not registered by the caller");
        return Err(Box::new(nextgcore_sbi::server::send_forbidden(
            "ACR status update: the EAS is not registered by the requester",
            None,
        )));
    };
    let updated = ctx.read().ok().and_then(|c| {
        let updated = c.acr_status_update(eas_id, &reporter_at, info, status.clone())?;
        // #106: an ACR that reached a terminal ACT outcome is what an
        // `ACTStatusSubsc` subscribes to (TS 29.558 §5.11). R1 m3: once, when
        // it reaches it.
        if updated.first {
            c.notify_act_status_subscribers(eas_id, act_status);
        }
        Some(updated)
    });
    let Some(context::AcrStatusUpdated { state, first }) = updated else {
        return Err(Box::new(send_not_found(
            &format!(
                "No ACR for ueId={} involving the EAS at the given easEndPoint",
                info.ue_id
            ),
            Some(cause::RESOURCE_NOT_FOUND),
        )));
    };
    // D5: the ACR's outcome fires ACR_COMPLETE to matching acrevents
    // subscribers. #2319: the update now names the UE, so a subscriber for
    // another UE is no longer selected by `easId` alone, and the event carries
    // the result (`acrRes`) and the T-EAS endpoint, as `ACRCompleteEventInfo`
    // requires.
    if !first {
        // R1 m3: the ACR already has its result; nothing new to report.
        return Ok(());
    }
    // The T-EAS endpoint: the ACR's, or, when the S-EAS reports, the other
    // EAS it names. A T-EES that could not find the reporting T-EAS's own
    // registration has none to give, and `tEasEndpoint` is mandatory.
    let reporter_is_t_eas = state
        .s_eas_endpoint
        .as_ref()
        .is_some_and(|s| s.shares_address(&info.eas_end_point));
    let t_eas_endpoint = state
        .t_eas_endpoint
        .clone()
        .or_else(|| (!reporter_is_t_eas).then(|| info.eas_end_point.clone()));
    let Some(t_eas_endpoint) = t_eas_endpoint else {
        log::info!(
            "ACR_COMPLETE for ueId={} not emitted: the T-EAS endpoint is unknown here",
            log_ue(&info.ue_id)
        );
        return Ok(());
    };
    let acr_status = ACRCompleteEventInfo {
        acr_res: status == AcrStatus::Completed,
        t_eas_endpoint,
        fail_reason: info.act_failure_cause.clone(),
    };
    emit_acrevents(
        acrevents::EVENT_ACR_COMPLETE,
        // The EEC of the transferred context, at the T-EES.
        (state.transferred_cntx_ids.as_ref()).and(state.requestor_id.as_deref()),
        Some(info.ue_id.as_str()),
        Some(eas_id),
        None,
        Some(acr_status),
    );
    Ok(())
}

// ---- D3: eees-cea handler ----------------------------------------------------

/// `Declare` (`POST {apiRoot}/eees-cea/v1/declare`,
/// TS29558_Eees_CommonEASAnnouncement.yaml:29-79).
///
/// Parses the spec `CommonEASInfo` (required: `requestorId`, `easId`,
/// `easEndPt`, `appGrpId`), fail-closed 400 `MANDATORY_IE_MISSING` on any
/// missing/empty required IE, acknowledges the declared common EAS (accept-and-ack),
/// and returns 204. A 200 `CommonEASInfoDecResp` is emitted only when a real
/// `grpConnInfo` list exists (the `anyOf: [required grpConnInfo]` constraint) —
/// the EES generates none today, so it always answers 204 (never an empty 200).
async fn handle_cea_declare(request: &SbiRequest) -> SbiResponse {
    log::info!("Common EAS declare");
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let info: CommonEASInfo = match serde_json::from_value(value) {
        Ok(i) => i,
        Err(e) => {
            return send_bad_request(
                &format!(
                    "Missing or invalid mandatory IE (requestorId/easId/easEndPt/appGrpId): {e}"
                ),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    if info.requestor_id.trim().is_empty()
        || info.eas_id.trim().is_empty()
        || info.app_grp_id.trim().is_empty()
    {
        return send_bad_request(
            "Mandatory IE requestorId/easId/appGrpId is empty",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    if info.eas_end_pt.is_empty() {
        return send_bad_request(
            "Mandatory IE easEndPt carries no address",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    // #3038: not kept. Nothing in the EES asks for a declared common EAS: a discovery
    // request names no application group.
    log::info!(
        "Common EAS declared: appGrpId={} easId={} by {}",
        info.app_grp_id,
        info.eas_id,
        info.requestor_id
    );
    SbiResponse::with_status(204)
}

// ---- D1: eees-appclientinformation handlers ----------------------------------

/// Parse + mandatory-IE-validate an `ACInfoSubscription` body
/// (TS29558_Eees_AppClientInformation.yaml:317-353; sole REQUIRED field
/// `easId`). Fail-closed 400 `MANDATORY_IE_MISSING` on a missing/empty
/// `easId`. The error response is boxed (clippy `result_large_err`).
fn parse_acinfo_subscription(request: &SbiRequest) -> Result<ACInfoSubscription, Box<SbiResponse>> {
    let value = parse_json_body(request)?;
    let mut sub: ACInfoSubscription = serde_json::from_value(value).map_err(|e| {
        Box::new(send_bad_request(
            &format!("Missing or invalid mandatory IE (easId): {e}"),
            Some(cause::MANDATORY_IE_MISSING),
        ))
    })?;
    if sub.eas_id.trim().is_empty() {
        return Err(Box::new(send_bad_request(
            "Mandatory IE easId is empty",
            Some(cause::MANDATORY_IE_MISSING),
        )));
    }
    if !context::has_valid_exp_time(sub.exp_time.as_deref()) {
        return Err(Box::new(send_bad_request(
            "expTime is not a date-time",
            Some(cause::OPTIONAL_IE_INCORRECT),
        )));
    }
    // eesd-11: negotiate suppFeat (echoed in the response body).
    sub.supp_feat = types::negotiate_supp_feat(sub.supp_feat.as_deref());
    Ok(sub)
}

/// `CreateAppClientInfoSubscription`
/// (`POST .../eees-appclientinformation/v1/subscriptions`, yaml:26-73).
///
/// Parses the spec `ACInfoSubscription` (mandatory: `easId` ONLY) and returns
/// 201 + `Location` (keyed on the server-minted `subscriptionId`) + the echoed
/// `ACInfoSubscription` body. The wire body never carries the id.
async fn handle_acinfo_create(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer the gate verified, refused before anything
    // is read or stored.
    let owner = match owner_binding::owner_for_new_resource(request, "AC information Subscribe") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    log::info!("ACInfoSubscription create");
    let sub = match parse_acinfo_subscription(request) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(refused) = refuse_unless_own_eas(request, &sub.eas_id) {
        return refused;
    }
    let ctx = ees_self();
    match ctx.read().ok().and_then(|c| {
        let id = c.acinfo_create(sub.clone())?;
        c.set_owner(Owned::AcInfoSubscription, &id, owner);
        Some(id)
    }) {
        Some(id) => SbiResponse::with_status(201)
            .with_header("Location", format!("{APPCLIENTINFO_RESOURCES_PATH}/{id}"))
            .with_json_body(&sub)
            .unwrap_or_else(|_| SbiResponse::with_status(201)),
        None => send_error(
            507,
            "Insufficient Storage",
            "Failed to create AC information subscription (capacity exhausted)",
            Some(cause::INSUFFICIENT_RESOURCES),
        ),
    }
}

/// `ReadIndAppClientInfoSubscription` (GET, yaml:115-156).
async fn handle_acinfo_get(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::AcInfoSubscription,
        subscription_id,
        request,
        "GetAppClientInfoSubscription",
        |c| c.acinfo_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    let sub = ees_self()
        .read()
        .ok()
        .and_then(|c| c.acinfo_find(subscription_id));
    match sub {
        Some(sub) => SbiResponse::with_status(200)
            .with_json_body(&sub)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("AC information subscription {subscription_id} not found"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        ),
    }
}

/// `UpdateIndAppClientInfoSubscription` (PUT full replace, yaml:158-207).
/// Validates a complete `ACInfoSubscription` and returns the replaced
/// representation (200).
async fn handle_acinfo_update(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::AcInfoSubscription,
        subscription_id,
        request,
        "UpdateAppClientInfoSubscription",
        |c| c.acinfo_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    log::info!("ACInfoSubscription replace: {subscription_id}");
    let sub = match parse_acinfo_subscription(request) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(refused) = refuse_unless_own_eas(request, &sub.eas_id) {
        return refused;
    }
    let result = ees_self()
        .read()
        .map_err(|_| UpdateError::Internal)
        .and_then(|c| c.acinfo_update(subscription_id, sub));
    match result {
        Ok(updated) => SbiResponse::with_status(200)
            .with_json_body(&updated)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e) => {
            update_error_response(e, &format!("AC information subscription {subscription_id}"))
        }
    }
}

/// `ModifyIndAppClientInfoSubscription` (PATCH `application/merge-patch+json`,
/// yaml:209-266). Applies an RFC 7396 merge restricted to the
/// `ACInfoSubscriptionPatch` members (yaml:355-377) and returns the merged
/// representation (200); `easId` is not patchable and is preserved.
async fn handle_acinfo_modify(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::AcInfoSubscription,
        subscription_id,
        request,
        "ModifyAppClientInfoSubscription",
        |c| c.acinfo_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    log::info!("ACInfoSubscription merge-patch: {subscription_id}");
    let patch = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let stored = ees_self()
        .read()
        .ok()
        .and_then(|c| c.acinfo_find(subscription_id));
    if let Some(refused) = stored.and_then(|s| refuse_unless_own_eas(request, &s.eas_id)) {
        return refused;
    }
    let result = ees_self()
        .read()
        .map_err(|_| UpdateError::Internal)
        .and_then(|c| c.acinfo_modify(subscription_id, &patch));
    match result {
        Ok(updated) => SbiResponse::with_status(200)
            .with_json_body(&updated)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e) => {
            update_error_response(e, &format!("AC information subscription {subscription_id}"))
        }
    }
}

/// `DeleteIndAppClientInfoSubscription` (DELETE, yaml:268-303) → 204.
async fn handle_acinfo_delete(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::AcInfoSubscription,
        subscription_id,
        request,
        "DeleteAppClientInfoSubscription",
        |c| c.acinfo_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    log::info!("ACInfoSubscription delete: {subscription_id}");
    let removed = ees_self()
        .read()
        .ok()
        .and_then(|c| c.acinfo_delete(subscription_id));
    match removed {
        Some(_) => SbiResponse::with_status(204),
        None => send_not_found(
            &format!("AC information subscription {subscription_id} not found"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        ),
    }
}

// ---- D5: eees-acrevents handlers (TS 24.558 §6.4) ---------------------------

/// Parse + mandatory-IE-validate an `ACREventsSubscription` body
/// (TS24558_Eees_ACREvents.yaml:281-320; REQUIRED: `eecId`, `easIds` minItems 1,
/// `eventIds`, `notificationDestination`). Fail-closed 400
/// `MANDATORY_IE_MISSING` on any missing/empty required IE. The error response
/// is boxed (clippy `result_large_err`).
fn parse_acrevents_subscription(
    request: &SbiRequest,
) -> Result<ACREventsSubscription, Box<SbiResponse>> {
    let value = parse_json_body(request)?;
    let mut sub: ACREventsSubscription = serde_json::from_value(value).map_err(|e| {
        Box::new(send_bad_request(
            &format!(
                "Missing or invalid mandatory IE (eecId/easIds/eventIds/notificationDestination): {e}"
            ),
            Some(cause::MANDATORY_IE_MISSING),
        ))
    })?;
    if sub.eec_id.trim().is_empty()
        || sub.event_ids.trim().is_empty()
        || sub.notification_destination.trim().is_empty()
        || sub.eas_ids.is_empty()
        || sub.eas_ids.iter().any(|e| e.trim().is_empty())
    {
        return Err(Box::new(send_bad_request(
            "Mandatory IE eecId/easIds/eventIds/notificationDestination missing or empty",
            Some(cause::MANDATORY_IE_MISSING),
        )));
    }
    // eesd-11: negotiate suppFeat (echoed in the response body).
    sub.supp_feat = types::negotiate_supp_feat(sub.supp_feat.as_deref());
    Ok(sub)
}

/// `CreateACREventsSubscripton` (POST /subscriptions, yaml:29-114).
///
/// Returns 201 + `Location` (keyed on the server-minted `subscriptionId`) + the
/// echoed `ACREventsSubscription` body. When `requestTestNotification=true`, an
/// immediate test `ACRInfoNotification` is enqueued to the subscriber.
async fn handle_acrevents_create(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer the gate verified, refused before anything
    // is read or stored.
    let owner = match owner_binding::owner_for_new_resource(request, "ACR events Subscribe") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    log::info!("ACREventsSubscription create");
    let sub = match parse_acrevents_subscription(request) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(refused) = refuse_unless_served(request, "ACR events", |c, caller| {
        c.may_subscribe(caller, &sub)
    }) {
        return refused;
    }
    let ctx = ees_self();
    let created = ctx.read().ok().and_then(|c| {
        let id = c.acrevents_create(sub.clone())?;
        c.set_owner(Owned::AcrEventsSubscription, &id, owner);
        Some(id)
    });
    match created {
        Some(id) => {
            if sub.request_test_notification == Some(true) {
                let notif = ACRInfoNotification {
                    sub_id: id.clone(),
                    eas_id: sub.eas_ids.first().cloned().unwrap_or_default(),
                    event_id: sub.event_ids.clone(),
                    ac_id: None,
                    trgt_info: None,
                    acr_status: None,
                    eec_ctxt_reloc: None,
                    acr_scenario_list: None,
                    eas_bundle_info: None,
                    t_eas_end_point_bundle_list: None,
                };
                let value = serde_json::to_value(&notif).unwrap_or_default();
                notifier::enqueue(
                    sub.notification_destination.clone(),
                    value,
                    "ACRInfoNotification",
                );
            }
            SbiResponse::with_status(201)
                .with_header("Location", format!("{ACREVENTS_SUBSCRIPTIONS_PATH}/{id}"))
                .with_json_body(&sub)
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        None => send_error(
            507,
            "Insufficient Storage",
            "Failed to create ACR events subscription (capacity exhausted)",
            Some(cause::INSUFFICIENT_RESOURCES),
        ),
    }
}

/// `UpdateACREventsSubscription` (PUT full replace, yaml:117-172) → 200.
async fn handle_acrevents_update(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::AcrEventsSubscription,
        subscription_id,
        request,
        "UpdateACREventsSubscription",
        |c| c.acrevents_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    log::info!("ACREventsSubscription replace: {subscription_id}");
    let sub = match parse_acrevents_subscription(request) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Some(refused) = refuse_unless_served(request, "ACR events", |c, caller| {
        c.may_subscribe(caller, &sub)
    }) {
        return refused;
    }
    let result = ees_self()
        .read()
        .map_err(|_| UpdateError::Internal)
        .and_then(|c| c.acrevents_update(subscription_id, sub));
    match result {
        Ok(updated) => SbiResponse::with_status(200)
            .with_json_body(&updated)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e) => update_error_response(e, &format!("ACR events subscription {subscription_id}")),
    }
}

/// `ModifyACREventsSubscription` (PATCH `application/merge-patch+json`,
/// yaml:211-267) → 200. RFC 7396 merge restricted to the
/// `ACREventsSubscriptionPatch` members; `eecId` is preserved.
async fn handle_acrevents_modify(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::AcrEventsSubscription,
        subscription_id,
        request,
        "ModifyACREventsSubscription",
        |c| c.acrevents_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    log::info!("ACREventsSubscription merge-patch: {subscription_id}");
    let patch = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let stored = ees_self()
        .read()
        .ok()
        .and_then(|c| c.acrevents_find(subscription_id));
    if let Some(refused) = stored.and_then(|sub| {
        refuse_unless_served(request, "ACR events", |c, caller| {
            c.may_subscribe(caller, &sub)
        })
    }) {
        return refused;
    }
    let result = ees_self()
        .read()
        .map_err(|_| UpdateError::Internal)
        .and_then(|c| c.acrevents_modify(subscription_id, &patch));
    match result {
        Ok(updated) => SbiResponse::with_status(200)
            .with_json_body(&updated)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e) => update_error_response(e, &format!("ACR events subscription {subscription_id}")),
    }
}

/// `DeleteACREventsSubscription` (DELETE, yaml:174-209) → 204.
async fn handle_acrevents_delete(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::AcrEventsSubscription,
        subscription_id,
        request,
        "DeleteACREventsSubscription",
        |c| c.acrevents_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    log::info!("ACREventsSubscription delete: {subscription_id}");
    let removed = ees_self()
        .read()
        .ok()
        .and_then(|c| c.acrevents_delete(subscription_id));
    match removed {
        Some(_) => SbiResponse::with_status(204),
        None => send_not_found(
            &format!("ACR events subscription {subscription_id} not found"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        ),
    }
}

// ---- D5: eees-acrevents emission hooks --------------------------------------

/// Core emission: collect the `ACRInfoNotification` callbacks that fire for an
/// ACR transition, then enqueue each for delivery. The `EesContext` read guard
/// is released before enqueue (collect-then-enqueue; never hold a lock across
/// delivery — the NF-context AB-BA rule).
fn emit_acrevents(
    event_id: &'static str,
    eec_id: Option<&str>,
    ue_id: Option<&str>,
    eas_id: Option<&str>,
    trgt_info: Option<TargetInfo>,
    acr_status: Option<ACRCompleteEventInfo>,
) {
    let ctx = ees_self();
    let notifs = match ctx.read() {
        Ok(c) => c.acrevents_collect(event_id, eec_id, ue_id, eas_id, trgt_info, acr_status),
        Err(_) => return,
    };
    for (uri, body) in notifs {
        let value = serde_json::to_value(&body).unwrap_or_default();
        notifier::enqueue(uri, value, "ACRInfoNotification");
    }
}

/// After `Determine` selects a T-EAS: fire `TARGET_INFORMATION` to matching
/// subscribers, carrying the selected T-EAS as `trgtInfo.trgetEASInfo`.
fn emit_acrevents_target_info(req: &AcrDetermReq, state: &AcrState) {
    // Build the T-EAS DiscoveredEas from a short read of the registered pool.
    // #2635: by its endpoint, since the S-EAS has the same `easId`.
    let selected = state.t_eas_id.as_deref().zip(state.t_eas_endpoint.as_ref());
    let trgt_info = selected.and_then(|(tid, at)| {
        let ctx = ees_self();
        let profile = ctx.read().ok().and_then(|c| c.eas_at(tid, at));
        profile.map(|eas| TargetInfo {
            trget_eas_info: Some(types::DiscoveredEas::of(eas)),
            trget_ees_info: None,
        })
    });
    emit_acrevents(
        acrevents::EVENT_TARGET_INFORMATION,
        // A request without a UE is an EEC's; `requestorId` may name an EAS else.
        (req.ue_id.is_none()).then_some(req.requestor_id.as_str()),
        req.ue_id.as_deref(),
        req.eas_id.as_deref(),
        trgt_info,
        None,
    );
}

/// After `Declare` completes: fire `ACR_COMPLETE` to matching subscribers,
/// carrying `acrStatus{acrRes:true, tEasEndpoint}`.
fn emit_acrevents_acr_complete(req: &AcrDecReq) {
    let acr_status = ACRCompleteEventInfo {
        acr_res: true,
        t_eas_endpoint: req.t_eas_endpoint.clone(),
        fail_reason: None,
    };
    emit_acrevents(
        acrevents::EVENT_ACR_COMPLETE,
        None,
        Some(req.ue_id.as_str()),
        Some(req.t_eas_id.as_str()),
        None,
        Some(acr_status),
    );
}

// ---- D7: eees-acrmgntevent handlers (TS 29.558) -----------------------------

/// #3034: the refusal of a subscription to events this EES never observes.
fn acrmgnt_events_unavailable() -> SbiResponse {
    not_implemented(
        "This EES observes the ACR management events ACT_START_STOP and ACR_SELECTION only: it \
         does not monitor the user plane path or the location of a UE",
    )
}

/// Parse + mandatory-IE-validate an `AcrMgntEventsSubscription` body
/// (TS29558_Eees_ACRManagementEvent.yaml:424-469; REQUIRED: `easId`,
/// `eventSubscs` minItems 1 each carrying `event`, `notificationDestination`).
/// Fail-closed 400 `MANDATORY_IE_MISSING` on any missing/empty required IE. The
/// server-set `self` link is ignored on input. The error response is boxed
/// (clippy `result_large_err`).
fn parse_acrmgnt_subscription(
    request: &SbiRequest,
) -> Result<AcrMgntEventsSubscription, Box<SbiResponse>> {
    let value = parse_json_body(request)?;
    let mut sub: AcrMgntEventsSubscription = serde_json::from_value(value).map_err(|e| {
        Box::new(send_bad_request(
            &format!(
                "Missing or invalid mandatory IE (easId/eventSubscs/notificationDestination): {e}"
            ),
            Some(cause::MANDATORY_IE_MISSING),
        ))
    })?;
    if sub.eas_id.trim().is_empty()
        || sub.notification_destination.trim().is_empty()
        || sub.event_subscs.is_empty()
        || sub.event_subscs.iter().any(|e| e.event.trim().is_empty())
    {
        return Err(Box::new(send_bad_request(
            "Mandatory IE easId/eventSubscs(>=1, each with event)/notificationDestination missing or empty",
            Some(cause::MANDATORY_IE_MISSING),
        )));
    }
    // `self` is server-set; ignore any client-provided value.
    sub.self_ = None;
    // #3034: an event that is never observed is no subscription.
    if !acr_notify::keep_observed(&mut sub) {
        return Err(Box::new(acrmgnt_events_unavailable()));
    }
    // eesd-11: negotiate suppFeat (echoed in the response body).
    sub.supp_feat = types::negotiate_supp_feat(sub.supp_feat.as_deref());
    Ok(sub)
}

/// `CreateACRMngEventSubscr` (POST /subscriptions, yaml:29-163).
///
/// Parses + validates the spec `AcrMgntEventsSubscription` (REQUIRED: `easId`,
/// `eventSubscs`, `notificationDestination`), mints a `subscriptionId`, and
/// returns 201 + `Location` (the resource `self` link) + echoed body.
async fn handle_acrmgnt_sub_create(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer the gate verified, refused before anything
    // is read or stored.
    let owner =
        match owner_binding::owner_for_new_resource(request, "ACR management event Subscribe") {
            Ok(owner) => owner,
            Err(refused) => return *refused,
        };
    log::info!("ACR management event subscription create");
    let sub = match parse_acrmgnt_subscription(request) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let ctx = ees_self();
    match ctx.read().ok().and_then(|c| {
        let created = c.acrmgnt_sub_create(sub)?;
        let self_link = created.self_.as_deref().unwrap_or_default();
        let id = self_link.rsplit('/').next().unwrap_or_default();
        c.set_owner(Owned::AcrMgntSubscription, id, owner);
        Some(created)
    }) {
        Some(created) => {
            let location = created
                .self_
                .clone()
                .unwrap_or_else(|| ACRMGNTEVENT_SUBSCRIPTIONS_PATH.to_string());
            SbiResponse::with_status(201)
                .with_header("Location", location)
                .with_json_body(&created)
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        None => send_error(
            507,
            "Insufficient Storage",
            "Failed to create ACR management event subscription (capacity exhausted)",
            Some(cause::INSUFFICIENT_RESOURCES),
        ),
    }
}

/// #1937: only the records the caller created (see [`visible_to`]).
async fn handle_acrmgnt_sub_list(request: &SbiRequest) -> SbiResponse {
    let subs = ees_self()
        .read()
        .map(|c| c.acrmgnt_sub_list_visible(&visible_to(request)))
        .unwrap_or_default();
    SbiResponse::with_status(200)
        .with_json_body(&subs)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

async fn handle_acrmgnt_sub_get(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::AcrMgntSubscription,
        subscription_id,
        request,
        "GetAcrMgntEventsSubscription",
        |c| c.acrmgnt_sub_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    let sub = ees_self()
        .read()
        .ok()
        .and_then(|c| c.acrmgnt_sub_find(subscription_id));
    match sub {
        Some(sub) => SbiResponse::with_status(200)
            .with_json_body(&sub)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("ACR management event subscription {subscription_id} not found"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        ),
    }
}

/// `UpdateIndACRMngEventSubscr` (PUT full replace, yaml:262-315) → 200.
async fn handle_acrmgnt_sub_update(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::AcrMgntSubscription,
        subscription_id,
        request,
        "UpdateAcrMgntEventsSubscription",
        |c| c.acrmgnt_sub_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    let sub = match parse_acrmgnt_subscription(request) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let ctx = ees_self();
    let result = ctx
        .read()
        .map_err(|_| UpdateError::Internal)
        .and_then(|c| c.acrmgnt_sub_update(subscription_id, sub));
    match result {
        Ok(updated) => SbiResponse::with_status(200)
            .with_json_body(&updated)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e) => update_error_response(
            e,
            &format!("ACR management event subscription {subscription_id}"),
        ),
    }
}

/// `ModifyIndACRMngEventSubscr` (PATCH `application/merge-patch+json`,
/// yaml:317-372). Applies an RFC 7396 merge restricted to the
/// `AcrMgntEventsSubscriptionPatch` members (yaml:521-535) and returns the
/// merged representation (200); the immutable `easId`/`self` are preserved.
async fn handle_acrmgnt_sub_modify(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::AcrMgntSubscription,
        subscription_id,
        request,
        "ModifyAcrMgntEventsSubscription",
        |c| c.acrmgnt_sub_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    log::info!("ACR management event subscription merge-patch: {subscription_id}");
    let patch = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    // #3034: as at create.
    if let Some(events) = patch.get("eventSubscs").and_then(|v| v.as_array()) {
        let observed =
            |e: &serde_json::Value| e["event"].as_str().is_some_and(acr_notify::observed);
        if !events.is_empty() && !events.iter().any(observed) {
            return acrmgnt_events_unavailable();
        }
    }
    let result = ees_self()
        .read()
        .map_err(|_| UpdateError::Internal)
        .and_then(|c| c.acrmgnt_sub_modify(subscription_id, &patch));
    match result {
        Ok(updated) => SbiResponse::with_status(200)
            .with_json_body(&updated)
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        Err(e) => update_error_response(
            e,
            &format!("ACR management event subscription {subscription_id}"),
        ),
    }
}

async fn handle_acrmgnt_sub_delete(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before any side effect.
    if let Some(refused) = refuse_unless_owner(
        Owned::AcrMgntSubscription,
        subscription_id,
        request,
        "DeleteAcrMgntEventsSubscription",
        |c| c.acrmgnt_sub_find(subscription_id).is_some(),
    ) {
        return refused;
    }
    let removed = ees_self()
        .read()
        .ok()
        .and_then(|c| c.acrmgnt_sub_delete(subscription_id));
    match removed {
        Some(_) => SbiResponse::with_status(204),
        None => send_not_found(
            &format!("ACR management event subscription {subscription_id} not found"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        ),
    }
}

// ---- D2: eees-eeccontextreloc handlers ---------------------------------------

/// Percent-decode an RFC 3986 URI component (`%XX` triplets). A malformed
/// escape sequence is kept verbatim rather than dropped.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let (Some(h), Some(l)) = (
                bytes.get(i + 1).and_then(|b| (*b as char).to_digit(16)),
                bytes.get(i + 2).and_then(|b| (*b as char).to_digit(16)),
            ) {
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

/// Parse the raw query string of `uri` (the part after `?`) into
/// percent-decoded `(key, value)` pairs. Returns an empty list when the URI
/// carries no query.
fn parse_query_params(uri: &str) -> Vec<(String, String)> {
    let raw = match uri.split_once('?') {
        Some((_, q)) => q,
        None => return Vec::new(),
    };
    raw.split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        })
        .collect()
}

/// Find a query parameter value by (exact) key.
fn query_param<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// `PushEecContexts` (`POST .../eees-eeccontextreloc/v1/eec-contexts`,
/// TS29558_Eees_EECContextRelocation.yaml:30-73).
///
/// Parses the spec `EECContextPush` envelope (required: `eesId`, `eecCntx`
/// with `eecId` AND `cntxId`), stores every carried context keyed by its
/// `cntxId`, and answers **204 No Content** — or **200** with an
/// `EECContextPushRes` ONLY when `acrScenariosSelReq=true` yields a real
/// `selAcrScenariosList` (selected from the EEC-declared
/// `eecSrvContSupp.acrScenarios`). No `Location` header and no minted
/// sub-resource; an implicit registration is never fabricated.
async fn handle_eec_context_push(request: &SbiRequest) -> SbiResponse {
    log::info!("EEC context push");
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let push: EECContextPush = match serde_json::from_value(value) {
        Ok(p) => p,
        Err(e) => {
            return send_bad_request(
                &format!(
                    "Missing or invalid mandatory IE (eesId/eecCntx.eecId/eecCntx.cntxId): {e}"
                ),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    if push.ees_id.trim().is_empty() {
        return send_bad_request(
            "Mandatory IE eesId is empty",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    let extras = push.eec_cntxs.as_deref().unwrap_or(&[]);
    for cntx in std::iter::once(&push.eec_cntx).chain(extras.iter()) {
        if cntx.eec_id.trim().is_empty() || cntx.cntx_id.trim().is_empty() {
            return send_bad_request(
                "Mandatory IE eecId/cntxId is empty in an EECContext",
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    }

    // The 200-vs-204 rule: 200 only when scenario selection was requested AND
    // the primary context declares supported ACR scenarios to select from;
    // otherwise 204. An empty EECContextPushRes is never emitted.
    let sel_acr_scenarios = if push.acr_scenarios_sel_req == Some(true) {
        push.eec_cntx
            .eec_srv_cont_supp
            .as_ref()
            .and_then(|c| c.acr_scenarios.clone())
            .filter(|scenarios| !scenarios.is_empty())
    } else {
        None
    };

    let mut all = vec![push.eec_cntx.clone()];
    all.extend(extras.iter().cloned());
    for cntx in &mut all {
        cntx.pushed_tgt_eas = push.tgt_eas.clone();
    }
    let by = verified_consumer(request);
    let stored = match ees_self().read() {
        Ok(c) => c.eec_contexts_push(all, by.as_deref()),
        Err(_) => Err(context::ContextStoreError::Internal),
    };
    match stored {
        Ok(()) => {}
        Err(context::ContextStoreError::OtherEec) => {
            log::warn!(
                "EEC context push refused: a cntxId in it is held for another EEC (consumer {:?})",
                request.oauth2_subject
            );
            return nextgcore_sbi::server::send_forbidden(
                "An EEC context with this cntxId belongs to another EEC",
                Some(cause::MODIFICATION_NOT_ALLOWED),
            );
        }
        Err(context::ContextStoreError::Capacity) => {
            return send_error(
                507,
                "Insufficient Storage",
                "Failed to store EEC context (capacity exhausted)",
                Some(cause::INSUFFICIENT_RESOURCES),
            );
        }
        Err(context::ContextStoreError::Internal) => {
            return send_error(
                500,
                "Internal Server Error",
                "Context lock failure",
                Some("UNSPECIFIED_NF_FAILURE"),
            );
        }
    }

    match sel_acr_scenarios {
        Some(scenarios) => {
            let res = EECContextPushRes {
                impl_reg: None,
                sel_acr_scenarios_list: Some(scenarios),
            };
            SbiResponse::with_status(200)
                .with_json_body(&res)
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        None => SbiResponse::with_status(204),
    }
}

/// `PullEecContexts` (`GET .../eees-eeccontextreloc/v1/eec-contexts`,
/// TS29558_Eees_EECContextRelocation.yaml:75-127).
///
/// The pull is query-form: `ees-id` AND `eec-cntx-id` are REQUIRED
/// (yaml:81-92) → 400 `MANDATORY_IE_MISSING` when absent/empty. The optional
/// `sess-cntxs` parameter (a URL-encoded `SessionContexts` JSON document,
/// yaml:93-100) narrows the `sessCntxs` of the returned `EECContext` to the
/// requested `easId`s. Success is 200 with the `EECContext`, else 404.
async fn handle_eec_context_pull(request: &SbiRequest) -> SbiResponse {
    // #1664: over the wire the SBI server moves the query into `http.params`
    // (already decoded) and leaves `header.uri` as the bare path, so reading
    // only the URI answered every real pull 400. The URI form stays for
    // in-process callers that hand the router a URI with its query.
    let mut params = parse_query_params(&request.header.uri);
    params.extend(
        request
            .http
            .params
            .iter()
            .map(|(k, v)| (k.clone(), v.clone())),
    );
    let ees_id = query_param(&params, "ees-id").unwrap_or("");
    let cntx_id = query_param(&params, "eec-cntx-id").unwrap_or("");
    if ees_id.trim().is_empty() || cntx_id.trim().is_empty() {
        return send_bad_request(
            "Mandatory query parameters ees-id and eec-cntx-id are required",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    // Optional sess-cntxs filter: a SessionContexts JSON document.
    let requested_sess: Option<SessionContexts> = match query_param(&params, "sess-cntxs") {
        Some(raw) => match serde_json::from_str(raw) {
            Ok(s) => Some(s),
            Err(e) => {
                return send_bad_request(
                    &format!("Invalid sess-cntxs query parameter: {e}"),
                    Some(cause::INVALID_MSG_FORMAT),
                );
            }
        },
        None => None,
    };

    let found = ees_self()
        .read()
        .ok()
        .and_then(|c| c.eec_context_pull(cntx_id));
    match found {
        Some(mut ctx) => {
            if let Some(requested) = requested_sess {
                // Narrow the response sessCntxs to the requested easIds;
                // SessionContexts.sessCntxs has minItems 1, so an empty
                // narrowing omits the member entirely.
                ctx.sess_cntxs = ctx.sess_cntxs.take().and_then(|stored| {
                    let kept: Vec<_> = stored
                        .sess_cntxs
                        .into_iter()
                        .filter(|s| requested.sess_cntxs.iter().any(|r| r.eas_id == s.eas_id))
                        .collect();
                    if kept.is_empty() {
                        None
                    } else {
                        Some(SessionContexts { sess_cntxs: kept })
                    }
                });
            }
            log::debug!("EEC context pulled: cntxId={cntx_id} by eesId={ees_id}");
            SbiResponse::with_status(200)
                .with_json_body(&ctx)
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        None => send_not_found(
            &format!("EEC context {cntx_id} not found"),
            Some(cause::SUBSCRIPTION_NOT_FOUND),
        ),
    }
}

// ---- D4: eees-acr-param handler ---------------------------------------------

/// `Request` (`POST {apiRoot}/eees-acr-param/v1/send-acrparamsinfo`,
/// TS29558_Eees_ACRParameterInformation.yaml:29-70).
///
/// The spec direction is REVERSED vs the legacy bespoke query: the consumer
/// (S-EAS via EEL) PUSHES `ACRParamsInfo` TO the EES. Parses the spec body
/// (all six IEs REQUIRED), fail-closed 400 `MANDATORY_IE_MISSING`, merges the
/// received source/target AS endpoints + `acrParams` into the `eecId`-keyed ACR
/// state, and returns 204 with no response body (the yaml defines no 200/2xx
/// body).
async fn handle_acr_param_send(request: &SbiRequest) -> SbiResponse {
    log::info!("ACR parameter information send");
    let value = match parse_json_body(request) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let info: ACRParamsInfo = match serde_json::from_value(value) {
        Ok(i) => i,
        Err(e) => {
            return send_bad_request(
                &format!(
                    "Missing or invalid mandatory IE \
                     (requestorId/eecId/acId/sAsEndPoint/tAsEndPoint/acrParams): {e}"
                ),
                Some(cause::MANDATORY_IE_MISSING),
            );
        }
    };
    if info.requestor_id.trim().is_empty()
        || info.eec_id.trim().is_empty()
        || info.ac_id.trim().is_empty()
    {
        return send_bad_request(
            "Mandatory IE requestorId/eecId/acId is empty",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    if info.s_as_end_point.is_empty() || info.t_as_end_point.is_empty() {
        return send_bad_request(
            "Mandatory IE sAsEndPoint/tAsEndPoint carries no address",
            Some(cause::MANDATORY_IE_MISSING),
        );
    }
    // TS 29.558 §5.13.1: the consumer is an S-EES or a CES. An S-EAS of this EES may
    // also send them, for a client it serves.
    if !relocation::is_peer(request) {
        if let Some(refused) = refuse_unless_served(request, "ACR parameters", |c, caller| {
            c.may_send_acr_params(caller, &info)
        }) {
            return refused;
        }
    }
    let by = verified_consumer(request);
    let ctx = ees_self();
    match ctx
        .read()
        .map_err(|_| AcrContextError::Internal)
        .and_then(|c| c.acr_store_params(&info, by.as_deref()))
    {
        Ok(()) => SbiResponse::with_status(204),
        Err(e) => acr_context_error_response(e, "The ACR parameters cannot be recorded"),
    }
}

#[cfg(test)]
#[path = "edge_budget_router_tests.rs"]
mod edge_budget_router_tests;

#[cfg(test)]
mod served_tests;

#[cfg(test)]
mod ue_location_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    pub(super) fn signing_key() -> SigningKey {
        // Dev, whichever test runs first: the callback URIs in these tests are plain.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        SigningKey::from_slice(&[9u8; 32]).unwrap()
    }

    pub(super) fn jwks_for(sk: &SigningKey, kid: &str) -> serde_json::Value {
        let point = sk.verifying_key().to_encoded_point(false);
        serde_json::json!({"keys":[{
            "kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":kid,
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        }]})
    }

    fn bearer(sk: &SigningKey, kid: &str, scope: &str) -> String {
        bearer_aud(sk, kid, scope, "EES")
    }

    /// #1664 review M1: the `eees-eeccontextreloc` route checks the audience,
    /// which must name this EES as an AF.
    ///
    /// The route also admits only a configured peer EES, so this configures the
    /// test's peers and names the first as the subject. Its callers hold
    /// `auth::GLOBAL_STATE_TEST_LOCK`, under which the peer list is written.
    fn reloc_bearer(sk: &SigningKey, kid: &str) -> String {
        relocation::set_peers(relocation::test_peers());
        bearer_aud_sub(
            sk,
            kid,
            "eees-eeccontextreloc",
            "AF",
            relocation::TEST_PEER_NF_ID,
        )
    }

    fn bearer_aud(sk: &SigningKey, kid: &str, scope: &str, aud: &str) -> String {
        bearer_aud_sub(sk, kid, scope, aud, "eec-1")
    }

    fn bearer_aud_sub(sk: &SigningKey, kid: &str, scope: &str, aud: &str, sub: &str) -> String {
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{kid}"}}"#);
        let claims = serde_json::json!({
            "iss":"CAPIF","sub":sub,"aud":aud,"scope":scope,"exp":exp,"iat":0
        })
        .to_string();
        let h = URL_SAFE_NO_PAD.encode(header.as_bytes());
        let p = URL_SAFE_NO_PAD.encode(claims.as_bytes());
        let sig: Signature = sk.sign(format!("{h}.{p}").as_bytes());
        let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("Bearer {h}.{p}.{s}")
    }

    /// The registration of the EEC `eec_id` of `ue`, whose AC profile names
    /// `eas_id`. Without an owner, so any caller's here (`dev`).
    fn have_eec(eec_id: &str, ue: &str, eas_id: &str) {
        let reg = serde_json::from_value(serde_json::json!({"eecId": eec_id, "ueId": ue,
            "acProfs": [{"acId": "ac1", "eass": [{"easId": eas_id}]}]}))
        .unwrap();
        ees_self().read().unwrap().eec_register(reg, None).unwrap();
    }

    /// The token of a configured peer EES for `eees-acr-param`.
    fn params_bearer(sk: &SigningKey, kid: &str) -> String {
        relocation::set_peers(relocation::test_peers());
        bearer_sub(sk, kid, "eees-acr-param", relocation::TEST_PEER_NF_ID)
    }

    /// #1865: a bearer for `sub`, the identity eesd's gate records.
    pub(super) fn bearer_sub(sk: &SigningKey, kid: &str, scope: &str, sub: &str) -> String {
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{kid}"}}"#);
        let claims = serde_json::json!({
            "iss":"CAPIF","sub":sub,"aud":"EES","scope":scope,"exp":exp,"iat":0
        })
        .to_string();
        let h = URL_SAFE_NO_PAD.encode(header.as_bytes());
        let p = URL_SAFE_NO_PAD.encode(claims.as_bytes());
        let sig: Signature = sk.sign(format!("{h}.{p}").as_bytes());
        let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("Bearer {h}.{p}.{s}")
    }

    /// #1937: a collection GET lists only what its caller created, the same
    /// callers each item's GET admits. Two consumers each create one resource
    /// in every listable family; each consumer's list holds its own and never
    /// the other's.
    ///
    /// REVERT-VERIFIED: with `visible_to` admitting every owner, A's list
    /// includes B's resource and the first assertion fails.
    #[test]
    fn a_collection_lists_only_what_its_caller_created_1937() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_final();
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        const A: &str = "eec-a-1937";
        const B: &str = "eec-b-1937";
        let families = [
            (
                EASREG_REGISTRATIONS_PATH,
                auth::SCOPE_EASREGISTRATION,
                r#"{"easProf":{"easId":"eas-SUB.example.com","endPt":{"fqdn":"eas-SUB.example.com"}}}"#,
            ),
            (
                EASDISC_SUBSCRIPTIONS_PATH,
                auth::SCOPE_EASDISCOVERY,
                r#"{"eecId":"eec-SUB","easEventType":"EAS_AVAILABILITY_CHANGE","notificationDestination":"http://eec/SUB"}"#,
            ),
            (
                EECREG_REGISTRATIONS_PATH,
                auth::SCOPE_EECREGISTRATION,
                r#"{"eecId":"eec-SUB.example.com","ueId":"gpsi-SUB","acProfs":[{"acId":"ac1"}]}"#,
            ),
            (
                EEL_ACR_SUBSCRIPTIONS_PATH,
                auth::SCOPE_EEL_ACR,
                r#"{"easId":"eas1.example.com","notificationUri":"http://eas/SUB"}"#,
            ),
            (
                ACRMGNTEVENT_SUBSCRIPTIONS_PATH,
                auth::SCOPE_ACRMGNTEVENT,
                r#"{"easId":"eas1.example.com","eventSubscs":[{"event":"ACT_START_STOP"}],"notificationDestination":"http://eec/SUB"}"#,
            ),
        ];
        for (collection, scope, body) in families {
            for who in [A, B] {
                let create = SbiRequest::post(collection)
                    .with_body(body.replace("SUB", who), "application/json")
                    .with_header("Authorization", bearer_sub(&sk, "k1", scope, who));
                let resp = block_on(ees_sbi_request_handler(create));
                assert_eq!(
                    resp.status, 201,
                    "{collection} by {who}: {:?}",
                    resp.http.content
                );
            }
            for (me, other) in [(A, B), (B, A)] {
                let list = SbiRequest::get(collection)
                    .with_header("Authorization", bearer_sub(&sk, "k1", scope, me));
                let resp = block_on(ees_sbi_request_handler(list));
                assert_eq!(resp.status, 200, "{collection}: {:?}", resp.http.content);
                let text = resp.http.content.clone().unwrap_or_default();
                assert!(
                    !text.contains(other),
                    "{collection}: {me}'s list must not show {other}'s resource: {text}"
                );
                assert!(
                    text.contains(me),
                    "{collection}: {me}'s list shows its own: {text}"
                );
            }
        }
    }

    /// #1865: every EES resource a consumer creates (EAS and EEC
    /// registrations, and the discovery, AC-information, ACR-management,
    /// ACR-events and ACT-status subscriptions) is bound to the `sub` the gate
    /// verified, and only that consumer may read, replace, modify or delete it.
    /// All through the real router.
    ///
    /// For each family: a create whose client certificate and token disagree is
    /// 403 and stores nothing; the owner's create records the owner; a foreign
    /// token, a foreign certificate, a certificate/token mismatch (403) and an
    /// anonymous caller (401 at the gate) each leave the resource unchanged and
    /// stored on every routed method; then the owner's own requests succeed
    /// and its DELETE forgets the owner.
    ///
    /// REVERT-VERIFIED, each separately, each failing this test at the named
    /// assertion: `refuse_unless_owner` always `None` ("GET by foreign token":
    /// 200); `set_owner` a no-op ("bound to the verified sub": None); the gate
    /// not recording `sub` (`authorize_aud` drops it: "a mismatched create is
    /// refused" gets 201, the certificate being the only identity left); the
    /// create refusal ignored (`Err(_) => None`: "a mismatched create is
    /// refused" gets 201); `forget_owner` a no-op ("a deleted resource's owner
    /// is forgotten").
    #[test]
    fn every_ees_resource_is_managed_only_by_its_creator_1865() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_final();
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        const OWNER: &str = "eec-owner-1865";
        const OTHER: &str = "eec-other-1865";

        let eas = r#"{"easProf":{"easId":"eas-1865.example.com","endPt":{"fqdn":"eas-1865.example.com"}}}"#;
        let disc = r#"{"eecId":"eec-1865","easEventType":"EAS_AVAILABILITY_CHANGE","notificationDestination":"http://eec/cb"}"#;
        let eec =
            r#"{"eecId":"eec-1865.example.com","ueId":"gpsi-1865","acProfs":[{"acId":"ac1"}]}"#;
        let act = r#"{"easId":"eas1.example.com","notificationUri":"http://eas/cb"}"#;
        let acinfo = r#"{"easId":"eas1.example.com"}"#;
        let acrmgnt = r#"{"easId":"eas1.example.com","eventSubscs":[{"event":"ACT_START_STOP"}],"notificationDestination":"http://eec/acr-mgnt/cb"}"#;
        let acrevents = r#"{"eecId":"e","easIds":["a"],"eventIds":"ACR_COMPLETE","notificationDestination":"http://cb"}"#;
        // The EAS and the EEC the subscriptions are for.
        register_eas_as_2634(&sk, OWNER, "eas1.example.com", r#"{"fqdn":"eas1"}"#);
        let own_eec = serde_json::from_value(serde_json::json!({"eecId": "e"})).unwrap();
        let own_eec = ees_self()
            .read()
            .unwrap()
            .eec_register(own_eec, Some(OWNER.into()));
        own_eec.unwrap();
        // (family, collection, scope, create body, routed methods with bodies)
        let families: [(Owned, &str, &str, &str, Vec<(&str, &str)>); 7] = [
            (
                Owned::EasRegistration,
                EASREG_REGISTRATIONS_PATH,
                auth::SCOPE_EASREGISTRATION,
                eas,
                vec![("GET", ""), ("PUT", eas), ("PATCH", "{}"), ("DELETE", "")],
            ),
            (
                Owned::DiscoverySubscription,
                EASDISC_SUBSCRIPTIONS_PATH,
                auth::SCOPE_EASDISCOVERY,
                disc,
                vec![("GET", ""), ("PUT", disc), ("PATCH", "{}"), ("DELETE", "")],
            ),
            (
                Owned::EecRegistration,
                EECREG_REGISTRATIONS_PATH,
                auth::SCOPE_EECREGISTRATION,
                eec,
                vec![("GET", ""), ("PUT", eec), ("PATCH", "{}"), ("DELETE", "")],
            ),
            (
                Owned::ActStatusSubscription,
                EEL_ACR_SUBSCRIPTIONS_PATH,
                auth::SCOPE_EEL_ACR,
                act,
                vec![("GET", "")],
            ),
            (
                Owned::AcInfoSubscription,
                APPCLIENTINFO_RESOURCES_PATH,
                auth::SCOPE_APPCLIENTINFORMATION,
                acinfo,
                vec![
                    ("GET", ""),
                    ("PUT", acinfo),
                    ("PATCH", "{}"),
                    ("DELETE", ""),
                ],
            ),
            (
                Owned::AcrMgntSubscription,
                ACRMGNTEVENT_SUBSCRIPTIONS_PATH,
                auth::SCOPE_ACRMGNTEVENT,
                acrmgnt,
                vec![
                    ("GET", ""),
                    ("PUT", acrmgnt),
                    ("PATCH", "{}"),
                    ("DELETE", ""),
                ],
            ),
            (
                Owned::AcrEventsSubscription,
                ACREVENTS_SUBSCRIPTIONS_PATH,
                auth::SCOPE_ACREVENTS,
                acrevents,
                vec![("PUT", acrevents), ("PATCH", "{}"), ("DELETE", "")],
            ),
        ];
        let request = |method: &str, uri: &str, body: &str| {
            let mut r = match method {
                "GET" => SbiRequest::get(uri),
                "PUT" => SbiRequest::put(uri),
                "PATCH" => SbiRequest::patch(uri),
                "DELETE" => SbiRequest::delete(uri),
                _ => SbiRequest::post(uri),
            };
            if !body.is_empty() {
                let ct = if method == "PATCH" {
                    "application/merge-patch+json"
                } else {
                    "application/json"
                };
                r = r.with_body(body, ct);
            }
            r
        };
        let ctx = ees_self();
        for (kind, collection, scope, body, methods) in families {
            // A create whose certificate and token disagree stores nothing.
            let before = ctx.read().unwrap().resource_count(kind);
            let mut mixed = request("POST", collection, body)
                .with_header("Authorization", bearer_sub(&sk, "k1", scope, OWNER));
            mixed.peer_cert_nf_instance_id = Some(OTHER.into());
            // #2065: typed, as a consumer's certificate is (RFC 9310).
            mixed.peer_cert_nf_types = vec!["AF".into()];
            let resp = block_on(ees_sbi_request_handler(mixed));
            assert_eq!(resp.status, 401, "{kind:?}: a mismatched create is refused");
            assert_eq!(
                ctx.read().unwrap().resource_count(kind),
                before,
                "{kind:?}: a refused create stores nothing"
            );

            // The owner's create records it.
            let create = request("POST", collection, body)
                .with_header("Authorization", bearer_sub(&sk, "k1", scope, OWNER));
            let resp = block_on(ees_sbi_request_handler(create));
            assert_eq!(resp.status, 201, "{kind:?}: {:?}", resp.http.content);
            let location = resp.http.get_header("location").cloned().unwrap();
            let id = location.rsplit('/').next().unwrap().to_string();
            let item = format!("{collection}/{id}");
            assert_eq!(
                ctx.read().unwrap().owner_of(kind, &id).as_deref(),
                Some(OWNER),
                "{kind:?}: bound to the verified sub"
            );
            let snapshot = ctx.read().unwrap().resource_snapshot(kind, &id);
            assert!(snapshot.is_some());

            for (method, body) in &methods {
                let foreign_token = request(method, &item, body)
                    .with_header("Authorization", bearer_sub(&sk, "k1", scope, OTHER));
                let mut foreign_cert = request(method, &item, body)
                    .with_header("Authorization", bearer_sub(&sk, "k1", scope, OTHER));
                foreign_cert.peer_cert_nf_instance_id = Some(OTHER.into());
                // #2065: typed, as a consumer's certificate is (RFC 9310).
                foreign_cert.peer_cert_nf_types = vec!["AF".into()];
                let mut mismatch = request(method, &item, body)
                    .with_header("Authorization", bearer_sub(&sk, "k1", scope, OWNER));
                mismatch.peer_cert_nf_instance_id = Some(OTHER.into());
                // #2065: typed, as a consumer's certificate is (RFC 9310).
                mismatch.peer_cert_nf_types = vec!["AF".into()];
                for (who, req, want) in [
                    ("foreign token", foreign_token, 403),
                    ("foreign certificate", foreign_cert, 403),
                    ("certificate/token mismatch", mismatch, 401),
                    ("anonymous", request(method, &item, body), 401),
                ] {
                    let resp = block_on(ees_sbi_request_handler(req));
                    assert_eq!(resp.status, want, "{kind:?} {method} by {who}");
                    assert_eq!(
                        ctx.read().unwrap().resource_snapshot(kind, &id),
                        snapshot,
                        "{kind:?} {method} by {who} changed the resource"
                    );
                }
            }
            for (method, body) in &methods {
                let own = request(method, &item, body)
                    .with_header("Authorization", bearer_sub(&sk, "k1", scope, OWNER));
                let resp = block_on(ees_sbi_request_handler(own));
                assert!(
                    (200..300).contains(&resp.status),
                    "{kind:?} {method} by the owner: {} {:?}",
                    resp.status,
                    resp.http.content
                );
            }
            if methods.iter().any(|(m, _)| *m == "DELETE") {
                assert!(ctx.read().unwrap().resource_snapshot(kind, &id).is_none());
                assert_eq!(
                    ctx.read().unwrap().owner_of(kind, &id),
                    None,
                    "{kind:?}: a deleted resource's owner is forgotten"
                );
            }
        }
        auth::clear_auth_jwks();
    }

    /// Drive the async router from a synchronous test on a current-thread
    /// runtime. Used by the global-state tests so the serializing `Mutex` guard
    /// is held only across a *synchronous* `block_on`, never across an async
    /// await point (clippy `await_holding_lock`).
    pub(super) fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut)
    }

    /// #1308: with no flag the SBI listener binds loopback, not every interface.
    #[test]
    fn sbi_listener_defaults_to_loopback_1308() {
        let args = Args::parse_from(["nextgcore-eesd"]);
        assert_eq!(args.sbi_addr, None);
    }

    #[test]
    fn test_args_default() {
        let args = Args::parse_from(["nextgcore-eesd"]);
        assert_eq!(args.config, "/etc/nextgcore/ees.yaml");
        assert_eq!(args.sbi_port, None);
        assert_eq!(args.max_eas, 512);
        assert_eq!((args.max_acr_records, args.max_eec_contexts), (4096, 1024));
        assert_eq!(args.relocation_lifetime_secs, 3600);
        // eesd-01: NRF removed in favour of an optional ECS apiRoot.
        assert!(args.ecs_uri.is_none());
    }

    // ── #107: the ECS role through the real router ──

    /// #107 criteria 1 and 2 through `ees_sbi_request_handler` itself, not through
    /// `ecs_role`'s functions: the route has to be reachable, and the arm is added at
    /// the END of a 30-arm match where a typo would leave it shadowed or unreached.
    ///
    /// Also the interlock: with the role OFF the same path is a 404, so a deployment
    /// that does not want an ECS is unchanged.
    #[test]
    fn the_ecs_role_is_reachable_through_the_router_only_when_enabled() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ecs_role::clear_registry_for_test();

        let body = serde_json::json!({
            "eesProf": {
                "eesId": "ees-router.example.com",
                "endPt": { "uri": "http://10.0.0.9:7814" },
                "eecRegConf": true,
                "easIds": ["eas-router"],
            },
        });
        // #2050: an EES with a verified client certificate.
        let as_ees = |mut r: SbiRequest| {
            r.peer_cert_nf_instance_id = Some("20500000-0000-4000-8000-0000000000e5".into());
            r.peer_cert_nf_types = vec!["EES".into()];
            r
        };
        let request = || {
            as_ees(
                SbiRequest::post("/eecs-eesregistration/v1/registrations")
                    .with_json_body(&body)
                    .expect("serialize"),
            )
        };

        // OFF: the path is a 404, exactly as before #107.
        ecs_role::set_for_test(false);
        let off = block_on(ees_sbi_request_handler(request()));
        assert_eq!(
            off.status, 404,
            "with the role off an eecs-* path must be indistinguishable from a mistyped URI"
        );

        // ON: created, with a Location.
        ecs_role::set_for_test(true);
        let on = block_on(ees_sbi_request_handler(request()));
        assert_eq!(
            on.status, 201,
            "the route must be reachable through the router"
        );
        let location = on
            .http
            .get_header("location")
            .expect("201 must carry a Location")
            .clone();
        assert!(location.starts_with("/eecs-eesregistration/v1/registrations/"));

        // And the refresh, also through the router.
        let refresh = block_on(ees_sbi_request_handler(as_ees(
            SbiRequest::put(&location)
                .with_json_body(&body)
                .expect("serialize"),
        )));
        assert!(
            (200..300).contains(&refresh.status),
            "the PUT refresh must be 2xx through the router, got {}",
            refresh.status
        );

        // Discovery finds it, which is the point of registering at all.
        let discovered = block_on(ees_sbi_request_handler(as_ees(
            SbiRequest::get("/eecs-targeteesdiscovery/v1/ees-profiles")
                .with_param("ees-id", "ees-source")
                .with_param("eas-id", "eas-router"),
        )));
        assert_eq!(discovered.status, 200);
        let found: serde_json::Value =
            serde_json::from_str(discovered.http.content.as_deref().expect("body")).expect("json");
        assert_eq!(
            found["ednCnfgInfo"][0]["eess"][0]["eesId"],
            "ees-router.example.com"
        );

        ecs_role::set_for_test(false);
        ecs_role::clear_registry_for_test();
    }

    /// #2050: every ECS route needs a verified caller. Under the production
    /// profile: a direct EES with a verified client certificate is served; a
    /// caller with an access token for the ECS API's scope is served and its
    /// `sub` recorded; a token for another API is refused 403; an anonymous
    /// caller is refused 401 and nothing is stored.
    ///
    /// REVERT-VERIFIED: with `require_verified_caller` admitting every
    /// request, the anonymous registration is 201 and the first anonymous
    /// assertion fails.
    #[test]
    fn the_ecs_routes_need_a_verified_caller_2050() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ecs_role::clear_registry_for_test();
        ecs_role::set_for_test(true);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let body = serde_json::json!({
            "eesProf": {
                "eesId": "ees-2050.example.com",
                "endPt": {"uri": "http://10.0.0.9:7814"},
                "eecRegConf": true,
                "easIds": ["eas-2050"],
            },
        });
        let register = || {
            SbiRequest::post("/eecs-eesregistration/v1/registrations")
                .with_json_body(&body)
                .expect("serialize")
        };
        let count = || ecs_role::registered_eess().len();

        // Anonymous: refused, nothing stored, on every ECS API.
        let before = count();
        let r = block_on(ees_sbi_request_handler(register()));
        assert_eq!(
            r.status, 401,
            "anonymous registration: {:?}",
            r.http.content
        );
        assert_eq!(count(), before, "nothing stored");
        for r in [
            SbiRequest::post("/eecs-serviceprovisioning/v1/request")
                .with_json_body(&serde_json::json!({"eecId": "e"}))
                .unwrap(),
            SbiRequest::get("/eecs-targeteesdiscovery/v1/ees-profiles")
                .with_param("ees-id", "s")
                .with_param("eas-id", "x"),
        ] {
            let path = r.header.uri.clone();
            let r = block_on(ees_sbi_request_handler(r));
            assert_eq!(r.status, 401, "anonymous {path}");
        }

        // Direct (mTLS): a verified client certificate.
        let mut direct = register();
        direct.peer_cert_nf_instance_id = Some("20500000-0000-4000-8000-0000000000e5".into());
        direct.peer_cert_nf_types = vec!["EES".into()];
        assert_eq!(
            block_on(ees_sbi_request_handler(direct)).status,
            201,
            "direct EES"
        );

        // Token: valid for the ECS API's scope.
        let token = register().with_header(
            "Authorization",
            bearer_sub(
                &sk,
                "k1",
                ecs_role::SCOPE_EES_REGISTRATION,
                "ees-token-2050",
            ),
        );
        assert_eq!(
            block_on(ees_sbi_request_handler(token)).status,
            201,
            "token EES"
        );

        // A token for another API is not a credential for this one.
        let wrong = register().with_header(
            "Authorization",
            bearer_sub(
                &sk,
                "k1",
                ecs_role::SCOPE_SERVICE_PROVISIONING,
                "ees-token-2050",
            ),
        );
        assert_eq!(
            block_on(ees_sbi_request_handler(wrong)).status,
            403,
            "wrong scope"
        );

        ecs_role::set_for_test(false);
        ecs_role::clear_registry_for_test();
    }

    /// R30 on #2053: a relay's certificate is not its caller's identity. An
    /// SCP (or SEPP) certificate with no token is refused 401 on every ECS API,
    /// a typeless certificate alone is refused too, and an AMF's certificate
    /// cannot register as an EES (403). With a token, the relay's request is
    /// identified by the token `sub` and served.
    ///
    /// REVERT-VERIFIED: with `require_verified_caller` accepting any verified
    /// certificate (the pre-R30 rule), the SCP's discovery is 200 and the
    /// first assertion fails; with `require_ees_type` admitting every
    /// caller, the AMF registration is 201.
    #[test]
    fn a_relay_or_typeless_certificate_alone_is_not_an_ecs_caller_2050() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ecs_role::clear_registry_for_test();
        ecs_role::set_for_test(true);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let with_cert = |mut r: SbiRequest, types: &[&str]| {
            r.peer_cert_nf_instance_id = Some("20500000-0000-4000-8000-0000000000c9".into());
            r.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
            r
        };
        let calls = [
            (
                SbiRequest::get("/eecs-targeteesdiscovery/v1/ees-profiles")
                    .with_param("ees-id", "s")
                    .with_param("eas-id", "x"),
                ecs_role::SCOPE_TARGET_EES_DISCOVERY,
                404,
            ),
            (
                SbiRequest::post("/eecs-serviceprovisioning/v1/request")
                    .with_json_body(&serde_json::json!({"eecId": "e"}))
                    .unwrap(),
                ecs_role::SCOPE_SERVICE_PROVISIONING,
                204,
            ),
        ];
        for (call, scope, served) in &calls {
            let path = &call.header.uri;
            for types in [&["SCP"][..], &["SEPP"][..], &[][..]] {
                // #2089: a typeless certificate alone is refused under both
                // profiles: under production by #2065's shared rule (no
                // identity, 403), under dev by the ECS's own typeless check
                // (401). A relay's alone is 401 under both. #2162: the profile
                // is read once, before the handler runs, so the expectation is
                // the one for the profile the handler sees.
                let production = nextgcore_sbi::owner_binding::identity_required();
                let r = block_on(ees_sbi_request_handler(with_cert(call.clone(), types)));
                let want = if types.is_empty() && production {
                    403
                } else {
                    401
                };
                assert_eq!(r.status, want, "{path} with only a {types:?} certificate");
            }
            // Through the relay with the consumer's token: served (no EES is registered).
            let relayed = with_cert(call.clone(), &["SCP"])
                .with_header("Authorization", bearer_sub(&sk, "k1", scope, "eec-2050"));
            assert_eq!(
                block_on(ees_sbi_request_handler(relayed)).status,
                *served,
                "{path} relayed with a token"
            );
        }
        let registration = serde_json::json!({
            "eesProf": {"eesId": "ees-amf-2050", "endPt": {"uri": "http://10.0.0.9:7814"}, "eecRegConf": true},
        });
        let amf = with_cert(
            SbiRequest::post("/eecs-eesregistration/v1/registrations")
                .with_json_body(&registration)
                .unwrap(),
            &["AMF"],
        );
        let r = block_on(ees_sbi_request_handler(amf));
        assert_eq!(
            r.status, 403,
            "an AMF certificate is not an EES: {:?}",
            r.http.content
        );
        ecs_role::set_for_test(false);
        ecs_role::clear_registry_for_test();
    }

    /// **#2210**: EES registration goes through the shared certificate rule. A
    /// mixed `[EES, AMF]` certificate is refused 403 and stores nothing, alone and
    /// with a registration-scope token (the typed certificate decides). So is an
    /// AMF's with that token. A relay's certificate alone is 401. A relay's
    /// carrying an EES's token is served, and so is `[EES, SCP]` (#2113: the
    /// EES's own). Control: `[EES]` alone registers.
    ///
    /// REVERT-VERIFIED: with `require_ees_type` back to "any token, or any
    /// certificate containing EES", the `[EES, AMF]` registration is 201 and
    /// "mixed certificate alone" fails.
    #[test]
    fn a_mixed_or_relay_certificate_is_not_an_ees_2210() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ecs_role::clear_registry_for_test();
        ecs_role::set_for_test(true);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        const HOLDER: &str = "22100000-0000-4000-8000-0000000000e1";
        let register = |ees: &str, types: &[&str], token: bool| {
            let body = serde_json::json!({
                "eesProf": {"eesId": ees, "endPt": {"uri": "http://10.0.0.9:7814"}, "eecRegConf": true},
            });
            let mut r = SbiRequest::post("/eecs-eesregistration/v1/registrations")
                .with_json_body(&body)
                .expect("serialize");
            if !types.is_empty() {
                r.peer_cert_nf_instance_id = Some(HOLDER.into());
                r.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
            }
            if token {
                // A relay brings the token of another NF.
                let sub = if types == ["SCP"] { "ees-2210" } else { HOLDER };
                r = r.with_header(
                    "Authorization",
                    bearer_sub(&sk, "k1", ecs_role::SCOPE_EES_REGISTRATION, sub),
                );
            }
            block_on(ees_sbi_request_handler(r))
        };
        let stored = |ees: &str| {
            ecs_role::registered_eess()
                .iter()
                .any(|s| s.registration.ees_prof.ees_id == ees)
        };
        for (what, types, token, want) in [
            ("mixed certificate alone", &["EES", "AMF"][..], false, 403),
            ("mixed certificate + token", &["AMF", "EES"][..], true, 403),
            ("AMF certificate + token", &["AMF"][..], true, 403),
            ("relay certificate alone", &["SCP"][..], false, 401),
        ] {
            let ees = format!("ees-2210-{}", what.replace(' ', "-"));
            let r = register(&ees, types, token);
            assert_eq!(r.status, want, "{what}: {:?}", r.http.content);
            assert!(!stored(&ees), "{what}: nothing stored");
        }
        let r = register("ees-2210-mixed", &["EES", "AMF"], false);
        assert!(
            r.http
                .content
                .as_deref()
                .unwrap_or("")
                .contains("several NF types"),
            "the refusal says why: {:?}",
            r.http.content
        );
        for (what, types, token) in [
            ("relay certificate + EES token", &["SCP"][..], true),
            ("[EES, SCP] certificate", &["EES", "SCP"][..], false),
            ("[EES] certificate", &["EES"][..], false),
        ] {
            let ees = format!("ees-2210-ok-{}", what.len());
            let r = register(&ees, types, token);
            assert_eq!(r.status, 201, "{what}: {:?}", r.http.content);
            assert!(stored(&ees), "{what}: registered");
        }
        ecs_role::set_for_test(false);
        ecs_role::clear_registry_for_test();
    }

    /// **#2226** (R42 on #2218): the caller's own typed certificate decides even
    /// when a token is present. The token here names the certificate's own
    /// instance, so the token/certificate agreement check passes and only the
    /// certificate rule is left to refuse. An `[AMF]` or `[EES, AMF]`
    /// certificate with such a token is 403 and stores nothing. Control: `[EES]`
    /// with the same agreeing token registers, so the token is not refused for
    /// some other reason.
    ///
    /// REVERT-VERIFIED: with `require_ees_type` admitting a token before it looks
    /// at the certificate, "an AMF certificate with an agreeing token" is 201.
    #[test]
    fn the_certificate_decides_when_the_token_agrees_with_it_2226() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ecs_role::clear_registry_for_test();
        ecs_role::set_for_test(true);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        const INSTANCE: &str = "22260000-0000-4000-8000-0000000000e1";
        let register = |ees: &str, types: &[&str]| {
            let body = serde_json::json!({
                "eesProf": {"eesId": ees, "endPt": {"uri": "http://10.0.0.9:7814"}, "eecRegConf": true},
            });
            let mut r = SbiRequest::post("/eecs-eesregistration/v1/registrations")
                .with_json_body(&body)
                .expect("serialize")
                .with_header(
                    "Authorization",
                    bearer_sub(&sk, "k1", ecs_role::SCOPE_EES_REGISTRATION, INSTANCE),
                );
            r.peer_cert_nf_instance_id = Some(INSTANCE.into());
            r.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
            block_on(ees_sbi_request_handler(r))
        };
        let stored = |ees: &str| {
            ecs_role::registered_eess()
                .iter()
                .any(|s| s.registration.ees_prof.ees_id == ees)
        };
        let control = register("ees-2226-ees", &["EES"]);
        let amf = register("ees-2226-amf", &["AMF"]);
        let mixed = register("ees-2226-mixed", &["EES", "AMF"]);
        let (amf_stored, mixed_stored) = (stored("ees-2226-amf"), stored("ees-2226-mixed"));
        ecs_role::set_for_test(false);
        ecs_role::clear_registry_for_test();

        assert_eq!(
            control.status, 201,
            "control: an [EES] certificate with an agreeing token registers: {:?}",
            control.http.content
        );
        assert_eq!(
            amf.status, 403,
            "an AMF certificate with an agreeing token: {:?}",
            amf.http.content
        );
        assert!(
            !amf_stored,
            "an AMF certificate with an agreeing token: nothing stored"
        );
        assert_eq!(
            mixed.status, 403,
            "an [EES, AMF] certificate with an agreeing token: {:?}",
            mixed.http.content
        );
        assert!(!mixed_stored, "an [EES, AMF] certificate: nothing stored");
    }

    /// An `eecs-*` route must not require an EES OAuth2 scope. The ECS APIs are a
    /// different reference point (EDGE-4/EDGE-6) with different consumers, and gating
    /// them on an `eees-*` scope would make an EEC's bootstrap need an EAS's token.
    #[test]
    fn the_ecs_routes_do_not_demand_an_ees_scope() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ecs_role::clear_registry_for_test();
        ecs_role::set_for_test(true);
        // No JWKS configured at all: an `eees-*` route fails closed with 401 here.
        auth::clear_auth_jwks();

        // #2050: a verified client certificate is the caller's identity, so
        // no token (and no JWKS) is needed.
        let mut with_cert = SbiRequest::post("/eecs-serviceprovisioning/v1/request")
            .with_json_body(&serde_json::json!({ "eecId": "eec-1" }))
            .expect("serialize");
        with_cert.peer_cert_nf_instance_id = Some("20500000-0000-4000-8000-0000000000e1".into());
        with_cert.peer_cert_nf_types = vec!["EES".into()];
        let resp = block_on(ees_sbi_request_handler(with_cert));
        assert_eq!(
            resp.status, 204,
            "EDGE-4 provisioning must not be gated on an EES service scope"
        );

        // Contrast: an eees-* route with no JWKS is 401, so the difference is real
        // rather than an artefact of this test's setup.
        let ees_route = block_on(ees_sbi_request_handler(SbiRequest::post(
            "/eees-easregistration/v1/registrations",
        )));
        assert_eq!(
            ees_route.status, 401,
            "the EES routes still fail closed, which is what makes the contrast meaningful"
        );

        ecs_role::set_for_test(false);
        ecs_role::clear_registry_for_test();
    }

    /// eesd-01: a legacy `nees-*` path is no longer routed → 404.
    #[tokio::test]
    async fn test_router_rejects_legacy_nees_path() {
        let req = SbiRequest::post("/nees-easregistration/v1/registrations");
        let resp = ees_sbi_request_handler(req).await;
        assert_eq!(resp.status, 404);
    }

    /// eesd-08: a protected `eees-*` route with no token → 401 (the route
    /// matched and the OAuth2 gate fired before any handler ran).
    #[test]
    fn test_router_eees_route_requires_auth() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        auth::clear_auth_jwks();
        let req = SbiRequest::post("/eees-easregistration/v1/registrations");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 401);
    }

    /// eesd-08: a valid token carrying the wrong scope → 403.
    #[test]
    fn test_router_wrong_scope_403() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let req = SbiRequest::post("/eees-easregistration/v1/registrations")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"));
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 403);
        auth::clear_auth_jwks();
    }

    /// eesd-01/02/03: a valid token + spec example body → 201 with a `Location`
    /// keyed on a server-minted `registrationId` (≠ easId) and an echoed body
    /// whose `easProf.easId` round-trips.
    #[test]
    fn test_eas_register_mints_registration_id_and_location() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        let body =
            r#"{"easProf":{"easId":"eas1.example.com","endPt":{"fqdn":"eas1.example.com"}}}"#;
        let req = SbiRequest::post("/eees-easregistration/v1/registrations")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easregistration"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));

        assert_eq!(resp.status, 201);
        let location = resp.http.get_header("location").cloned().unwrap();
        assert!(location.starts_with(EASREG_REGISTRATIONS_PATH));
        let registration_id = location.rsplit('/').next().unwrap();
        assert_ne!(registration_id, "eas1.example.com");
        assert!(!registration_id.is_empty());

        let stored: EasRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(stored.eas_prof.eas_id, "eas1.example.com");
        assert_eq!(stored.registration_id.as_deref(), Some(registration_id));

        auth::clear_auth_jwks();
    }

    /// eesd-02: a body missing the mandatory `endPt` → 400 ProblemDetails.
    #[test]
    fn test_eas_register_missing_endpt_400() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        let body = r#"{"easProf":{"easId":"eas1.example.com"}}"#;
        let req = SbiRequest::post("/eees-easregistration/v1/registrations")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easregistration"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 400);

        auth::clear_auth_jwks();
    }

    /// eesd-03: an empty `easId` is rejected as a missing mandatory IE → 400.
    #[test]
    fn test_eas_register_empty_eas_id_400() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        let body = r#"{"easProf":{"easId":"","endPt":{"fqdn":"eas1.example.com"}}}"#;
        let req = SbiRequest::post("/eees-easregistration/v1/registrations")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easregistration"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 400);

        auth::clear_auth_jwks();
    }

    /// eesd-01/05: the `eees-easdiscovery` spec path is routed and, with a valid
    /// discovery-scope token, returns a `discoveredEas` envelope (200).
    #[test]
    fn test_eas_discovery_route_dispatches() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // #2324: a V2X EAS to discover, so the answer is the 200 envelope and
        // not this test's order-dependent 204.
        register_eas(&sk, "eas-route-dispatch.example.com", "V2X");
        let body =
            r#"{"requestorId":"eec-1","easDiscoveryFilter":{"easChars":{"stdEasType":"V2X"}}}"#;
        let req = SbiRequest::post("/eees-easdiscovery/v1/eas-profiles/request-discovery")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        assert!(resp
            .http
            .content
            .as_deref()
            .unwrap()
            .contains("discoveredEas"));

        auth::clear_auth_jwks();
    }

    /// nextgsim#472 P2a: with the d443b demo off, a discovery
    /// hit's body is byte-for-byte what main sent, the serialisation of main's
    /// `EasDiscoveryResp` (`discoveredEas`, then `suppFeat` when asked, nothing
    /// else), `suppFeat` stays at 0x1 and `easIntTrigSup` changes nothing; a
    /// miss is still a bodiless 204. Runs in every build: in the featured one
    /// the demo is simply off.
    #[test]
    fn test_discovery_bodies_with_the_demo_off_are_unchanged() {
        #[cfg(feature = "demo-d443b-eas-lifecycle")]
        let _demo = instantiation::lock_for_test();
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        register_eas(&sk, "eas-golden-2554.example.com", "V2X");

        /// Main's `EasDiscoveryResp` before nextgsim#472, verbatim.
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct MainResp {
            discovered_eas: Vec<types::DiscoveredEas>,
            #[serde(skip_serializing_if = "Option::is_none")]
            supp_feat: Option<String>,
        }
        let filter: types::EasDiscoveryFilter =
            serde_json::from_str(r#"{"easChars":[{"easId":"eas-golden-2554.example.com"}]}"#)
                .unwrap();
        for (supp, trig, echo) in [
            ("", "", None),
            (r#","suppFeat":"9""#, "", Some("1")),
            (r#","suppFeat":"8""#, r#","easIntTrigSup":true"#, Some("0")),
        ] {
            let body = format!(
                r#"{{"requestorId":"eec-1","easDiscoveryFilter":{{"easChars":[{{"easId":"eas-golden-2554.example.com"}}]}}{supp}{trig}}}"#
            );
            let req = SbiRequest::post("/eees-easdiscovery/v1/eas-profiles/request-discovery")
                .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
                .with_body(&body, "application/json");
            let resp = block_on(ees_sbi_request_handler(req));
            assert_eq!(resp.status, 200, "{body}");
            let found: Vec<types::DiscoveredEas> = ees_self()
                .read()
                .unwrap()
                .eas_discover_filter(Some(&filter))
                .into_iter()
                .map(types::DiscoveredEas::of)
                .collect();
            assert_eq!(found.len(), 1);
            let want = serde_json::to_string(&MainResp {
                discovered_eas: found,
                supp_feat: echo.map(str::to_string),
            })
            .unwrap();
            assert_eq!(resp.http.content.as_deref(), Some(want.as_str()), "{body}");
        }

        let body = r#"{"requestorId":"eec-1","easDiscoveryFilter":{"acChars":[{"acProf":{"acId":"ac-ar","eass":[{"easId":"eas-nowhere-2554"}]}}]},"suppFeat":"8","easIntTrigSup":true}"#;
        let req = SbiRequest::post("/eees-easdiscovery/v1/eas-profiles/request-discovery")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 204);
        assert!(resp.http.content.as_deref().unwrap_or("").is_empty());

        auth::clear_auth_jwks();
    }

    /// nextgsim#472 P2a, through the router: with the demo in mode lifecycle,
    /// a miss for eas-ar triggers, waits, and is woken by eas-ar's
    /// registration (not by its timeout), answering INSTANTIATED.
    #[cfg(feature = "demo-d443b-eas-lifecycle")]
    #[test]
    fn test_d443b_miss_is_woken_by_the_registration() {
        let _demo = instantiation::lock_for_test();
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let spool = std::env::temp_dir().join(format!("eesd-d443b-router-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&spool);
        instantiation::prepare_spool(&spool).unwrap();
        instantiation::install(Some(instantiation::Plan::new(
            instantiation::Mode::Lifecycle,
            instantiation::Config {
                instantiable: vec![instantiation::Instantiable {
                    eas_id: "eas-ar-2554".into(),
                    ac_ids: vec!["ac-ar".into()],
                }],
                wait: Duration::from_secs(5),
                spool_dir: spool.clone(),
            },
        )));

        let disc = SbiRequest::post("/eees-easdiscovery/v1/eas-profiles/request-discovery")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
            .with_body(
                r#"{"requestorId":"eec-1","easDiscoveryFilter":{"acChars":[{"acProf":{"acId":"ac-ar","eass":[{"easId":"eas-ar-2554","minimumReqSvcKPIs":{"reqComp":"100"}}]}}]},"suppFeat":"8","easIntTrigSup":true}"#,
                "application/json",
            );
        let reg = SbiRequest::post("/eees-easregistration/v1/registrations")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easregistration"))
            .with_body(
                r#"{"easProf":{"easId":"eas-ar-2554","endPt":{"fqdn":"eas-ar.example.com"},"type":"AR"}}"#,
                "application/json",
            );
        let started = std::time::Instant::now();
        let resp = block_on(async {
            let waiting = tokio::spawn(ees_sbi_request_handler(disc));
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(ees_sbi_request_handler(reg).await.status, 201);
            waiting.await.unwrap()
        });
        instantiation::install(None);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "woken by the registration, not the 5 s timeout"
        );
        assert_eq!(resp.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["discoveredEas"][0]["eas"]["easId"], "eas-ar-2554");
        assert_eq!(
            body["easInstInfos"]["eas-ar-2554"],
            serde_json::json!({"easId": "eas-ar-2554", "status": "INSTANTIATED"})
        );
        assert_eq!(body["suppFeat"], "8");
        assert_eq!(std::fs::read_dir(&spool).unwrap().count(), 1);

        auth::clear_auth_jwks();
    }

    /// nextgsim#472 P2b: with the d443b demo off, `easIntTrigSup`
    /// on a discovery subscription is read and never written. The 201 and GET
    /// bodies of a subscription carrying it equal those of the same
    /// subscription without it (but for the minted `subscriptionId` and
    /// `expTime`), and the registration's notification is main's three
    /// members, no `easInstInfos`. Runs in every build.
    #[test]
    fn test_disc_sub_bodies_with_the_demo_off_are_unchanged() {
        #[cfg(feature = "demo-d443b-eas-lifecycle")]
        let _demo = instantiation::lock_for_test();
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rig = DiscRig::new();
        const CB: &str = "http://eec-2557-golden/";
        let body = |trig: &str| {
            format!(
                r#"{{"eecId":"eec-2557","easEventType":"EAS_AVAILABILITY_CHANGE","notificationDestination":"{CB}cb","easDiscoveryFilter":{{"acChars":[{{"acProf":{{"acId":"ac-ar","eass":[{{"easId":"eas-golden-2557"}}]}}}}]}},"suppFeat":"8"{trig}}}"#
            )
        };
        let strip = |content: &str| -> serde_json::Value {
            let mut v: serde_json::Value = serde_json::from_str(content).unwrap();
            let o = v.as_object_mut().unwrap();
            assert!(o.remove("subscriptionId").is_some());
            assert!(o.remove("expTime").is_some());
            v
        };
        let plain = rig.subscribe(&body(""));
        let flagged = rig.subscribe(&body(r#","easIntTrigSup":true"#));
        assert_eq!((plain.status, flagged.status), (201, 201));
        let (plain, flagged) = (
            plain.http.content.unwrap_or_default(),
            flagged.http.content.unwrap_or_default(),
        );
        assert!(!flagged.contains("easIntTrigSup"), "{flagged}");
        assert_eq!(strip(&plain), strip(&flagged));
        assert_eq!(strip(&flagged)["suppFeat"], "0");
        let id = serde_json::from_str::<serde_json::Value>(&flagged).unwrap()["subscriptionId"]
            .as_str()
            .unwrap()
            .to_string();
        let got = rig.send(
            SbiRequest::get(format!("/eees-easdiscovery/v1/subscriptions/{id}")),
            auth::SCOPE_EASDISCOVERY,
        );
        assert_eq!(got.status, 200);
        assert_eq!(got.http.content.as_deref(), Some(flagged.as_str()));

        /// Main's `EasDiscoveryNotification` before nextgsim#472, verbatim.
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct MainNotif {
            sub_id: String,
            event_type: String,
            discovered_eas: Vec<types::DiscoveredEas>,
        }
        rig.register(
            r#"{"easProf":{"easId":"eas-golden-2557","endPt":{"fqdn":"g.example.com"},"acIds":["ac-ar"]}}"#,
        );
        let queued: Vec<_> = notifier::Notifier::drain(&*rig.n)
            .into_iter()
            .filter(|q| q.kind == "EasDiscoveryNotification" && q.callback_uri.starts_with(CB))
            .collect();
        assert_eq!(queued.len(), 2, "{queued:?}");
        for q in queued {
            let n: types::EasDiscoveryNotification =
                serde_json::from_value(q.body.clone()).unwrap();
            let want = serde_json::to_value(MainNotif {
                sub_id: n.sub_id,
                event_type: n.event_type,
                discovered_eas: n.discovered_eas,
            })
            .unwrap();
            assert_eq!(q.body, want);
        }
    }

    /// nextgsim#472 P2b, through the router, mode lifecycle-sub: a
    /// subscription with `easIntTrigSup` triggers eas-ar (201 with suppFeat
    /// 8, one spool file); a second, joining with a KPI eas-ar falls short of,
    /// stays pending; eas-ar's registration tells the first, and only the
    /// first, that it is INSTANTIATED. A PUT with the flag never triggers, and
    /// keeps suppFeat 8. Deleting the one still pending ends it `cancelled`.
    #[cfg(feature = "demo-d443b-eas-lifecycle")]
    #[test]
    fn test_d443b_subscription_triggers_and_hears_instantiated() {
        /// Uninstalls the plan however the test ends, so a failure here does
        /// not leave the demo on for the next test.
        struct Uninstall;
        impl Drop for Uninstall {
            fn drop(&mut self) {
                instantiation::install(None);
            }
        }
        let _demo = instantiation::lock_for_test();
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rig = DiscRig::new();
        let spool =
            std::env::temp_dir().join(format!("eesd-d443b-sub-router-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&spool);
        instantiation::prepare_spool(&spool).unwrap();
        let entry = |id: &str| instantiation::Instantiable {
            eas_id: id.into(),
            ac_ids: vec!["ac-ar".into()],
        };
        instantiation::install(Some(instantiation::Plan::new(
            instantiation::Mode::LifecycleSub,
            instantiation::Config {
                instantiable: vec![entry("eas-ar-2557"), entry("eas-put-2557")],
                wait: Duration::from_secs(30),
                spool_dir: spool.clone(),
            },
        )));
        let _uninstall = Uninstall;
        const CB: &str = "http://eec-2557/";
        let body = |eas: &str, kpis: &str, cb: &str, trig: &str| {
            format!(
                r#"{{"eecId":"eec-2557","easEventType":"EAS_AVAILABILITY_CHANGE","notificationDestination":"{CB}{cb}","easDiscoveryFilter":{{"acChars":[{{"acProf":{{"acId":"ac-ar","eass":[{{"easId":"{eas}"{kpis}}}]}}}}]}},"suppFeat":"8"{trig}}}"#
            )
        };
        let files = || std::fs::read_dir(&spool).unwrap().count();
        const TRIG: &str = r#","easIntTrigSup":true"#;

        let first = rig.subscribe(&body("eas-ar-2557", "", "first", TRIG));
        assert_eq!(first.status, 201);
        let first: serde_json::Value =
            serde_json::from_str(first.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(first["suppFeat"], "8");
        assert!(first.get("easIntTrigSup").is_none());
        assert_eq!(files(), 1);
        let slow = rig.subscribe(&body(
            "eas-ar-2557",
            r#","minimumReqSvcKPIs":{"respTime":1}"#,
            "slow",
            TRIG,
        ));
        assert_eq!(slow.status, 201);
        let slow_id =
            serde_json::from_str::<serde_json::Value>(slow.http.content.as_deref().unwrap())
                .unwrap()["subscriptionId"]
                .as_str()
                .unwrap()
                .to_string();
        assert_eq!(files(), 1, "the second joins");

        // A PUT naming an instantiable EAS, with the flag: no trigger.
        let put_sub = rig.subscribe(&body("eas-put-2557", "", "put", ""));
        let put_id =
            serde_json::from_str::<serde_json::Value>(put_sub.http.content.as_deref().unwrap())
                .unwrap()["subscriptionId"]
                .as_str()
                .unwrap()
                .to_string();
        let put = rig.send(
            SbiRequest::put(format!("/eees-easdiscovery/v1/subscriptions/{put_id}"))
                .with_body(body("eas-put-2557", "", "put", TRIG), "application/json"),
            auth::SCOPE_EASDISCOVERY,
        );
        assert_eq!(put.status, 200);
        let put: serde_json::Value =
            serde_json::from_str(put.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(put["suppFeat"], "8");
        assert_eq!(files(), 1, "a PUT never triggers");

        rig.register(
            r#"{"easProf":{"easId":"eas-ar-2557","endPt":{"fqdn":"ar.example.com"},"acIds":["ac-ar"],"svcKpi":{"maxRespTime":9000}}}"#,
        );
        let got = rig.notifs(CB);
        let pending = instantiation::render_metrics();
        let cancelled = instantiation::SUBSCRIPTION.get(&["cancelled"]);
        let deleted = rig.send(
            SbiRequest::delete(format!("/eees-easdiscovery/v1/subscriptions/{slow_id}")),
            auth::SCOPE_EASDISCOVERY,
        );
        assert_eq!(deleted.status, 204);
        assert_eq!(
            instantiation::SUBSCRIPTION.get(&["cancelled"]),
            cancelled + 1
        );
        assert!(instantiation::render_metrics().contains("eees_d443b_pending_subscriptions 0\n"));
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, format!("{CB}first"));
        assert_eq!(got[0].1.discovered_eas[0].eas.eas_id, "eas-ar-2557");
        let infos = got[0].1.eas_inst_infos.as_ref().expect("easInstInfos");
        assert_eq!(
            serde_json::to_value(infos).unwrap(),
            serde_json::json!({"eas-ar-2557": {"easId": "eas-ar-2557", "status": "INSTANTIATED"}})
        );
        assert!(
            pending.contains("eees_d443b_pending_subscriptions 1\n"),
            "the slow one waits on: {pending}"
        );
    }

    /// Register an EAS through the router and return its server-minted
    /// `registrationId` (from the `Location` header).
    fn register_eas(sk: &SigningKey, eas_id: &str, eas_type: &str) -> String {
        register_eas_at(sk, eas_id, eas_id, eas_type)
    }

    /// Register an EAS with its `easId` and its endpoint FQDN given SEPARATELY.
    ///
    /// #105: `register_eas` derives the endpoint from the `easId`, so it cannot
    /// express the shape ACR actually needs -- the SAME application (same `easId`) at
    /// a DIFFERENT location (TS 23.558 §8.8.3.2). That is why the ACR tests were
    /// written with two different `easId`s and pinned the inverted predicate.
    fn register_eas_at(sk: &SigningKey, eas_id: &str, fqdn: &str, eas_type: &str) -> String {
        let body = format!(
            r#"{{"easProf":{{"easId":"{eas_id}","endPt":{{"fqdn":"{fqdn}"}},"type":"{eas_type}"}}}}"#
        );
        let req = SbiRequest::post("/eees-easregistration/v1/registrations")
            .with_header("Authorization", bearer(sk, "k1", "eees-easregistration"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 201);
        resp.http
            .get_header("location")
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string()
    }

    /// eesd-04: PUT full-replace updates `expTime`/`type` (200) keeping `easId`;
    /// PUT that changes `easId` is rejected (403).
    #[test]
    fn test_eas_put_replace_and_reject_eas_id_change() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        let id = register_eas(&sk, "eas-put.example.com", "VIDEO");

        // PUT replace: new type + expTime, same easId → 200.
        let body = r#"{"easProf":{"easId":"eas-put.example.com","endPt":{"fqdn":"x"},"type":"AR"},"expTime":"2030-01-01T00:00:00Z"}"#;
        let req = SbiRequest::put(format!("/eees-easregistration/v1/registrations/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-easregistration"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let updated: EasRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(updated.eas_prof.eas_type.as_deref(), Some("AR"));
        assert_eq!(updated.exp_time.as_deref(), Some("2030-01-01T00:00:00Z"));
        assert_eq!(updated.registration_id.as_deref(), Some(id.as_str()));

        // PUT that changes easId → 403.
        let bad = r#"{"easProf":{"easId":"other.example.com","endPt":{"fqdn":"x"}}}"#;
        let req = SbiRequest::put(format!("/eees-easregistration/v1/registrations/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-easregistration"))
            .with_body(bad, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 403);

        // PUT on an unknown id → 404.
        let req = SbiRequest::put("/eees-easregistration/v1/registrations/does-not-exist")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easregistration"))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        auth::clear_auth_jwks();
    }

    /// eesd-04: PATCH RFC 7396 merge updates a mutable field (200).
    #[test]
    fn test_eas_patch_merge() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        let id = register_eas(&sk, "eas-patch.example.com", "VIDEO");
        let patch = r#"{"easProf":{"type":"AR"}}"#;
        let req = SbiRequest::patch(format!("/eees-easregistration/v1/registrations/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-easregistration"))
            .with_body(patch, "application/merge-patch+json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let updated: EasRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(updated.eas_prof.eas_type.as_deref(), Some("AR"));
        assert_eq!(updated.eas_prof.eas_id, "eas-patch.example.com");

        // PATCH changing the immutable easId → 403.
        let bad = r#"{"easProf":{"easId":"changed.example.com"}}"#;
        let req = SbiRequest::patch(format!("/eees-easregistration/v1/registrations/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-easregistration"))
            .with_body(bad, "application/merge-patch+json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 403);

        auth::clear_auth_jwks();
    }

    /// eesd-05: discovery filter returns only the matching `EASProfile`; a
    /// non-matching filter is answered 204 with no body (#2324).
    #[test]
    fn test_eas_discovery_filter_returns_matching_profile() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        register_eas(&sk, "eas-disc-uniq.example.com", "V2X");

        // Filter by the exact easId → exactly one match.
        let body = r#"{"requestorId":"eec-1","easDiscoveryFilter":{"easChars":{"easId":"eas-disc-uniq.example.com"}}}"#;
        let req = SbiRequest::post("/eees-easdiscovery/v1/eas-profiles/request-discovery")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let dr: EasDiscoveryResp =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(dr.discovered_eas.len(), 1);
        assert_eq!(dr.discovered_eas[0].eas.eas_id, "eas-disc-uniq.example.com");

        // Non-matching filter → empty.
        let body = r#"{"requestorId":"eec-1","easDiscoveryFilter":{"easChars":{"easId":"nope.example.com"}}}"#;
        let req = SbiRequest::post("/eees-easdiscovery/v1/eas-profiles/request-discovery")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 204);
        assert!(resp.http.content.as_deref().unwrap_or("").is_empty());

        auth::clear_auth_jwks();
    }

    /// #105 criterion 1: a fully spec-shaped discovery filter — `easChars` as an
    /// **array** with more than one entry, plus `acChars` and `appGroupProfile` —
    /// is accepted (`200`, not `400`) and every member narrows the result.
    ///
    /// Each member is exercised as the *sole* reason a candidate is excluded, so a
    /// member that is parsed and then ignored fails this test rather than passing
    /// on another member's work.
    #[test]
    fn a_spec_shaped_discovery_filter_is_accepted_and_every_member_narrows() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        let discover = |filter: &str| -> SbiResponse {
            let body = format!(r#"{{"requestorId":"eec-1","easDiscoveryFilter":{filter}}}"#);
            let req = SbiRequest::post("/eees-easdiscovery/v1/eas-profiles/request-discovery")
                .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
                .with_body(body, "application/json");
            block_on(ees_sbi_request_handler(req))
        };
        // #2324: a miss is 204 with no body, i.e. nothing found.
        let found = |resp: &SbiResponse| -> Vec<String> {
            if resp.status == 204 {
                return Vec::new();
            }
            let dr: EasDiscoveryResp =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            let mut ids: Vec<String> = dr
                .discovered_eas
                .iter()
                .map(|d| d.eas.eas_id.clone())
                .collect();
            ids.sort();
            ids
        };

        // Two EASes with DIFFERENT types, and one with an AC allow-list.
        register_eas(&sk, "eas-c1-v2x.example.com", "V2X");
        register_eas(&sk, "eas-c1-ar.example.com", "AR");
        let body = r#"{"easProf":{"easId":"eas-c1-acl.example.com",
            "endPt":{"fqdn":"eas-c1-acl.example.com"},"type":"V2X",
            "acIds":["ac-allowed"],"svcKpi":{"maxRespTime":40}}}"#;
        let req = SbiRequest::post("/eees-easregistration/v1/registrations")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easregistration"))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 201);

        // The array shape, two entries, OR-combined: both types come back. This is
        // the body that returned 400 before #105.
        let resp = discover(
            r#"{"easChars":[{"easId":"eas-c1-v2x.example.com"},
                            {"easId":"eas-c1-ar.example.com"}]}"#,
        );
        assert_eq!(
            resp.status, 200,
            "a conformant array-shaped filter must not 400"
        );
        assert_eq!(
            found(&resp),
            vec!["eas-c1-ar.example.com", "eas-c1-v2x.example.com"],
            "several easChars entries are alternatives, not a conjunction"
        );

        // `acChars` alone as the discriminator: the AC-restricted EAS admits
        // `ac-allowed` and refuses `ac-other`, while the unrestricted ones always
        // match — so the difference between the two results is acChars' doing.
        let allowed = discover(r#"{"acChars":[{"acProf":{"acId":"ac-allowed"}}]}"#);
        assert_eq!(allowed.status, 200);
        assert!(found(&allowed).contains(&"eas-c1-acl.example.com".to_string()));
        let other = discover(r#"{"acChars":[{"acProf":{"acId":"ac-other"}}]}"#);
        assert!(
            !found(&other).contains(&"eas-c1-acl.example.com".to_string()),
            "an EAS whose acIds exclude the requested AC must not be discovered"
        );

        // `appGroupProfile` alone: narrows to its mandatory `easId` ...
        let resp = discover(
            r#"{"appGroupProfile":{"appGrpId":"grp-1","easId":"eas-c1-acl.example.com"}}"#,
        );
        assert_eq!(resp.status, 200);
        assert_eq!(found(&resp), vec!["eas-c1-acl.example.com"]);
        // ... and its e2eRespTime is honoured against the EAS's advertised
        // maxRespTime (40): 100 is satisfiable, 10 is not.
        let ok = discover(
            r#"{"appGroupProfile":{"appGrpId":"grp-1","easId":"eas-c1-acl.example.com",
                "e2eRespTime":100}}"#,
        );
        assert_eq!(found(&ok), vec!["eas-c1-acl.example.com"]);
        let too_slow = discover(
            r#"{"appGroupProfile":{"appGrpId":"grp-1","easId":"eas-c1-acl.example.com",
                "e2eRespTime":10}}"#,
        );
        assert!(
            found(&too_slow).is_empty(),
            "an EAS slower than the group's e2eRespTime must not be discovered"
        );

        // All three together, and the filter's own round trip emits the array form.
        let resp = discover(
            r#"{"easChars":[{"stdEasType":"V2X"}],"acChars":[{"acProf":{"acId":"ac-allowed"}}],
                "appGroupProfile":{"appGrpId":"grp-1","easId":"eas-c1-acl.example.com"}}"#,
        );
        assert_eq!(resp.status, 200);
        assert_eq!(found(&resp), vec!["eas-c1-acl.example.com"]);

        auth::clear_auth_jwks();
    }

    /// eesd-05: a discovery subscription create returns 201 + a `Location`.
    #[test]
    fn test_disc_subscription_create() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // #105 FLIP: this body carried only `notificationDestination`, matching the
        // old (wrong) mandatory set. The required members are `eecId` +
        // `easEventType` (`TS24558_Eees_EASDiscovery.yaml:471-473`);
        // `notificationDestination` is OPTIONAL. `easChars` is sent as the conformant
        // ARRAY here too.
        let body = r#"{
            "eecId":"eec-sub-1",
            "easEventType":"EAS_AVAILABILITY_CHANGE",
            "notificationDestination":"http://eec/cb",
            "easDiscoveryFilter":{"easChars":[{"stdEasType":"V2X"}]}
        }"#;
        let req = SbiRequest::post("/eees-easdiscovery/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 201);
        let loc = resp.http.get_header("location").cloned().unwrap();
        assert!(loc.starts_with(EASDISC_SUBSCRIPTIONS_PATH));

        // The minted subscriptionId is fetchable.
        let sub_id = loc.rsplit('/').next().unwrap();
        let req = SbiRequest::get(format!("/eees-easdiscovery/v1/subscriptions/{sub_id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 200);

        auth::clear_auth_jwks();
    }

    /// #105 criterion 3: `PATCH /eees-easdiscovery/v1/subscriptions/{id}` is routed
    /// and applies an `EasDiscoverySubscriptionPatch` — it used to fall through to
    /// `405`.
    ///
    /// Asserts the PATCH semantics, not just the status: the patched member changes
    /// and an **unmentioned** member is left alone. A handler that replaced the whole
    /// subscription would also return `200`, and would silently drop the mandatory
    /// IEs a consumer did not re-send.
    #[test]
    fn a_discovery_subscription_patch_is_routed_and_leaves_unmentioned_members_alone() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        let body = r#"{
            "eecId":"eec-patch-1",
            "easEventType":"EAS_AVAILABILITY_CHANGE",
            "notificationDestination":"http://eec/cb-old",
            "easDiscoveryFilter":{"easChars":[{"stdEasType":"V2X"}]}
        }"#;
        let req = SbiRequest::post("/eees-easdiscovery/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 201);
        let id = resp
            .http
            .get_header("location")
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();

        // Patch ONLY notificationDestination.
        let req = SbiRequest::patch(format!("/eees-easdiscovery/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
            .with_body(
                r#"{"notificationDestination":"http://eec/cb-new"}"#,
                "application/merge-patch+json",
            );
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(
            resp.status,
            200,
            "PATCH must be routed, not answered 405; got {}",
            resp.http.content.as_deref().unwrap_or("")
        );
        let patched: EasDiscoverySubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            patched.notification_destination.as_deref(),
            Some("http://eec/cb-new")
        );
        assert_eq!(
            patched.eec_id, "eec-patch-1",
            "a PATCH must not drop the mandatory IEs it did not mention"
        );
        assert_eq!(patched.eas_event_type, "EAS_AVAILABILITY_CHANGE");
        assert_eq!(
            patched
                .eas_discovery_filter
                .as_ref()
                .map(|f| f.eas_chars.len()),
            Some(1),
            "an unmentioned filter must survive the patch"
        );

        // A PATCH against an unknown id is 404, not a silent create.
        let req = SbiRequest::patch("/eees-easdiscovery/v1/subscriptions/no-such-sub")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
            .with_body(
                r#"{"notificationDestination":"http://eec/cb"}"#,
                "application/merge-patch+json",
            );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        auth::clear_auth_jwks();
    }

    /// #105 criterion 2, refusal half: a subscription body missing `eecId` **or**
    /// `easEventType` is rejected with `MANDATORY_IE_MISSING`, and one carrying both
    /// but no `notificationDestination` at all is accepted.
    ///
    /// Added because reverting the `eecId` check broke no test: the accept-side
    /// guard in `test_disc_subscription_create` sends a body with every member set,
    /// so it passes whether or not the requirement is enforced. Both directions have
    /// to be asserted for the mandatory set to be pinned.
    #[test]
    fn a_discovery_subscription_missing_a_mandatory_ie_is_rejected() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        let post = |body: &str| -> SbiResponse {
            let req = SbiRequest::post("/eees-easdiscovery/v1/subscriptions")
                .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
                .with_body(body.to_string(), "application/json");
            block_on(ees_sbi_request_handler(req))
        };

        for (label, body) in [
            (
                "eecId absent",
                r#"{"easEventType":"EAS_AVAILABILITY_CHANGE","notificationDestination":"http://eec/cb"}"#,
            ),
            (
                "eecId empty",
                r#"{"eecId":"","easEventType":"EAS_AVAILABILITY_CHANGE"}"#,
            ),
            ("easEventType absent", r#"{"eecId":"eec-mand-1"}"#),
            (
                "easEventType empty",
                r#"{"eecId":"eec-mand-1","easEventType":""}"#,
            ),
        ] {
            let resp = post(body);
            assert_eq!(resp.status, 400, "{label} must be refused");
            let detail = resp.http.content.as_deref().unwrap_or("");
            assert!(
                detail.contains("MANDATORY_IE_MISSING"),
                "{label}: expected MANDATORY_IE_MISSING, got {detail}"
            );
        }

        // Both mandatory members present, `notificationDestination` ABSENT -> 201.
        // This is the body the pre-#105 handler rejected, because it required
        // `notificationUri`.
        let resp = post(r#"{"eecId":"eec-mand-ok","easEventType":"EAS_AVAILABILITY_CHANGE"}"#);
        assert_eq!(
            resp.status,
            201,
            "notificationDestination is OPTIONAL (yaml:445); got {}",
            resp.http.content.as_deref().unwrap_or("")
        );

        auth::clear_auth_jwks();
    }

    /// eesd-06: full EEC registration lifecycle through the router
    /// (POST→201/GET→200/PUT→200/PATCH→200/DELETE→204/GET→404) with a
    /// server-minted `expTime`.
    #[test]
    fn test_eec_register_lifecycle_router() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // POST → 201 + Location + minted expTime.
        let body = r#"{"eecId":"eec1.example.com","ueId":"gpsi-1","acProfs":[{"acId":"ac1"}]}"#;
        let req = SbiRequest::post("/eees-eecregistration/v1/registrations")
            .with_header("Authorization", bearer(&sk, "k1", "eees-eecregistration"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 201);
        let stored: EecRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(stored.eec_id, "eec1.example.com");
        assert!(
            stored.exp_time.is_some(),
            "EES mints an expTime when absent"
        );
        let id = stored.registration_id.clone().unwrap();

        // GET → 200.
        let req = SbiRequest::get(format!("/eees-eecregistration/v1/registrations/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-eecregistration"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 200);

        // PUT replace → 200; eecId change → 403.
        let put = r#"{"eecId":"eec1.example.com","ueId":"gpsi-2"}"#;
        let req = SbiRequest::put(format!("/eees-eecregistration/v1/registrations/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-eecregistration"))
            .with_body(put, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 200);
        let bad = r#"{"eecId":"eec2.example.com"}"#;
        let req = SbiRequest::put(format!("/eees-eecregistration/v1/registrations/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-eecregistration"))
            .with_body(bad, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 403);

        // PATCH merge → 200.
        let patch = r#"{"ueId":"gpsi-3"}"#;
        let req = SbiRequest::patch(format!("/eees-eecregistration/v1/registrations/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-eecregistration"))
            .with_body(patch, "application/merge-patch+json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let patched: EecRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(patched.ue_id.as_deref(), Some("gpsi-3"));

        // DELETE → 204; subsequent GET → 404.
        let req = SbiRequest::delete(format!("/eees-eecregistration/v1/registrations/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-eecregistration"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
        let req = SbiRequest::get(format!("/eees-eecregistration/v1/registrations/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-eecregistration"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        auth::clear_auth_jwks();
    }

    /// Register an EAS advertising service KPIs, so an AC profile's
    /// `minimumReqSvcKPIs` has something to be checked against.
    fn register_eas_with_kpis(sk: &SigningKey, eas_id: &str, max_resp_time: u32) -> String {
        let body = format!(
            r#"{{"easProf":{{"easId":"{eas_id}","endPt":{{"fqdn":"{eas_id}"}},
                "svcKpi":{{"maxRespTime":{max_resp_time},"avail":90}}}}}}"#
        );
        let req = SbiRequest::post("/eees-easregistration/v1/registrations")
            .with_header("Authorization", bearer(sk, "k1", "eees-easregistration"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 201);
        resp.http
            .get_header("location")
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string()
    }

    fn post_eec_registration(sk: &SigningKey, body: &str) -> SbiResponse {
        let req = SbiRequest::post("/eees-eecregistration/v1/registrations")
            .with_header("Authorization", bearer(sk, "k1", "eees-eecregistration"))
            .with_body(body.to_string(), "application/json");
        block_on(ees_sbi_request_handler(req))
    }

    /// #105 criterion 5: a registration presenting `(eecCntxId, srcEesId)` drives
    /// the TS 29.558 §5.10 pull, and the retrieved context is stored where a later
    /// pull from *this* EES finds it.
    ///
    /// The discriminating half is in the same test: a second registration with no
    /// relocation pair must record NO pull. Without it the guard passes for an
    /// implementation that pulls on every registration, which would ask the source
    /// EES about contexts that do not exist.
    #[test]
    fn eec_registration_with_a_relocation_pair_pulls_the_source_context() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _hook_guard = relocation::lock_pull_hook();
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        relocation::set_peers(relocation::test_peers());

        let seen = Arc::new(std::sync::RwLock::new(Vec::<relocation::PullRequest>::new()));
        let recorder = seen.clone();
        relocation::set_pull_hook(Arc::new(move |req: &relocation::PullRequest| {
            if let Ok(mut g) = recorder.write() {
                g.push(req.clone());
            }
            relocation::PullOutcome::Retrieved(Box::new(services::EECContext {
                eec_id: "eec-reloc.example.com".into(),
                cntx_id: "cntx-105".into(),
                ..Default::default()
            }))
        }));

        let resp = post_eec_registration(
            &sk,
            r#"{"eecId":"eec-reloc.example.com","eecCntxId":"cntx-105",
                "srcEesId":"http://s-ees.example.com:8080"}"#,
        );
        assert_eq!(resp.status, 201);

        {
            let calls = seen.read().unwrap();
            assert_eq!(
                calls.len(),
                1,
                "the relocation pair must drive exactly one pull"
            );
            assert_eq!(calls[0].eec_cntx_id, "cntx-105");
            assert_eq!(calls[0].src_ees_id, "http://s-ees.example.com:8080");
            assert_eq!(calls[0].self_ees_id, relocation::DEFAULT_EES_ID);
        }

        // The pulled context is now servable from this EES under its own cntxId.
        let req = SbiRequest::get(
            "/eees-eeccontextreloc/v1/eec-contexts?ees-id=peer&eec-cntx-id=cntx-105",
        )
        .with_header("Authorization", reloc_bearer(&sk, "k1"));
        let pull = block_on(ees_sbi_request_handler(req));
        assert_eq!(
            pull.status, 200,
            "a relocated context that is not stored is a pull nobody can use"
        );
        let pulled: services::EECContext =
            serde_json::from_str(pull.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(pulled.eec_id, "eec-reloc.example.com");

        // Discriminating half: no relocation pair -> no pull.
        let resp = post_eec_registration(&sk, r#"{"eecId":"eec-plain.example.com"}"#);
        assert_eq!(resp.status, 201);
        assert_eq!(
            seen.read().unwrap().len(),
            1,
            "a registration with no (eecCntxId, srcEesId) must NOT pull"
        );

        relocation::clear_pull_hook();
        auth::clear_auth_jwks();
    }

    /// Take the two locks and set up a pull that answers `ctx`, counting pulls.
    fn pulls_answering(ctx: services::EECContext) -> Arc<std::sync::atomic::AtomicUsize> {
        let pulls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = pulls.clone();
        relocation::set_pull_hook(Arc::new(move |_req: &relocation::PullRequest| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            relocation::PullOutcome::Retrieved(Box::new(ctx.clone()))
        }));
        pulls
    }

    fn eec_context(eec_id: &str, cntx_id: &str, ue_id: &str) -> services::EECContext {
        services::EECContext {
            eec_id: eec_id.into(),
            cntx_id: cntx_id.into(),
            ue_id: Some(ue_id.into()),
            ..Default::default()
        }
    }

    fn held_context(cntx_id: &str) -> Option<services::EECContext> {
        ees_self().read().unwrap().eec_context_pull(cntx_id)
    }

    /// A registration naming a source EES that is not configured asks nobody,
    /// stores nothing and succeeds; one naming a peer by `ees_id` is served.
    #[test]
    fn a_registration_pulls_only_from_a_configured_source_ees() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _hook_guard = relocation::lock_pull_hook();
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let pulls = pulls_answering(eec_context("eec-src", "cntx-src", "msisdn-1"));
        let count = || pulls.load(std::sync::atomic::Ordering::SeqCst);
        let register = |src: &str| {
            post_eec_registration(
                &sk,
                &serde_json::json!({
                    "eecId": "eec-src", "eecCntxId": "cntx-src", "srcEesId": src
                })
                .to_string(),
            )
            .status
        };

        // No peer configured, the default.
        relocation::set_peers(Vec::new());
        assert_eq!(register("http://s-ees.example.com:8080"), 201);
        assert_eq!(count(), 0, "no peer is configured");

        relocation::set_peers(relocation::test_peers());
        for unknown in [
            "http://elsewhere.example.com:8080",
            "http://s-ees.example.com:8081",
            "http://s-ees.example.com:8080@elsewhere.example.com",
            "https://s-ees.example.com:8080",
            "ees-unknown",
        ] {
            assert_eq!(register(unknown), 201, "{unknown}");
            assert_eq!(count(), 0, "{unknown} is no peer and must not be asked");
        }
        assert!(held_context("cntx-src").is_none());

        assert_eq!(register("s-ees.example.com"), 201);
        assert_eq!(count(), 1, "a peer named by its ees_id is asked");
        assert!(held_context("cntx-src").is_some());

        relocation::clear_pull_hook();
        relocation::set_peers(Vec::new());
        auth::clear_auth_jwks();
    }

    /// The source's answer is stored only when it is the context asked for, of the
    /// registering EEC, and it never replaces another EEC's.
    #[test]
    fn a_pulled_context_of_another_id_or_eec_is_dropped() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _hook_guard = relocation::lock_pull_hook();
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        relocation::set_peers(relocation::test_peers());
        let register = |eec: &str, cntx: &str| {
            post_eec_registration(
                &sk,
                &serde_json::json!({
                    "eecId": eec, "eecCntxId": cntx, "srcEesId": "s-ees.example.com"
                })
                .to_string(),
            )
            .status
        };

        // Another cntxId, then another eecId, than asked for.
        let pulls = pulls_answering(eec_context("eec-a", "cntx-other", "msisdn-1"));
        assert_eq!(register("eec-a", "cntx-a"), 201);
        assert_eq!(pulls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(held_context("cntx-a").is_none() && held_context("cntx-other").is_none());
        pulls_answering(eec_context("eec-b", "cntx-a", "msisdn-1"));
        assert_eq!(register("eec-a", "cntx-a"), 201);
        assert!(held_context("cntx-a").is_none());

        // The id is held for eec-b here: eec-a's context does not replace it.
        ees_self()
            .read()
            .unwrap()
            .eec_contexts_push(vec![eec_context("eec-b", "cntx-a", "msisdn-b")], None)
            .unwrap();
        pulls_answering(eec_context("eec-a", "cntx-a", "msisdn-a"));
        assert_eq!(register("eec-a", "cntx-a"), 201);
        let held = held_context("cntx-a").unwrap();
        assert_eq!(
            (held.eec_id.as_str(), held.ue_id.as_deref()),
            ("eec-b", Some("msisdn-b"))
        );

        relocation::clear_pull_hook();
        relocation::set_peers(Vec::new());
        auth::clear_auth_jwks();
    }

    /// A push replaces the same EEC's context, not another's, and stores nothing of
    /// a request it refuses.
    #[test]
    fn a_push_never_replaces_another_eecs_context() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let push = |contexts: &[(&str, &str)]| {
            let of = |(eec, cntx): &(&str, &str)| serde_json::json!({"eecId": eec, "cntxId": cntx});
            let mut body =
                serde_json::json!({"eesId": "s-ees.example.com", "eecCntx": of(&contexts[0])});
            if contexts.len() > 1 {
                body["eecCntxs"] = contexts[1..].iter().map(of).collect();
            }
            block_on(ees_sbi_request_handler(
                SbiRequest::post("/eees-eeccontextreloc/v1/eec-contexts")
                    .with_header("Authorization", reloc_bearer(&sk, "k1"))
                    .with_body(body.to_string(), "application/json"),
            ))
            .status
        };
        ees_self()
            .read()
            .unwrap()
            .eec_contexts_push(vec![eec_context("eec-p", "cntx-p", "msisdn-p")], None)
            .unwrap();

        assert_eq!(push(&[("eec-p", "cntx-p")]), 204);
        assert!(held_context("cntx-p").unwrap().ue_id.is_none(), "replaced");
        assert_eq!(push(&[("eec-n", "cntx-n"), ("eec-q", "cntx-p")]), 403);
        assert_eq!(held_context("cntx-p").unwrap().eec_id, "eec-p");
        assert!(held_context("cntx-n").is_none(), "all or nothing");
        assert_eq!(
            push(&[("eec-n", "cntx-n"), ("eec-q", "cntx-n")]),
            403,
            "one id for two EECs in one push"
        );
        assert!(held_context("cntx-n").is_none());

        auth::clear_auth_jwks();
    }

    /// The capacity counts the contexts a push adds, and replacing needs none.
    #[test]
    fn a_push_beyond_the_capacity_stores_nothing() {
        let mut ees = context::EesContext::new();
        ees.init(2);
        ees.set_relocation_limits(context::RelocationLimits {
            eec_contexts: 2,
            ..Default::default()
        });
        let of = |cntx: &str| eec_context("eec", cntx, "msisdn-1");
        assert_eq!(ees.eec_contexts_push(vec![of("c1")], None), Ok(()));
        assert_eq!(
            ees.eec_contexts_push(vec![of("c2"), of("c3")], None),
            Err(context::ContextStoreError::Capacity)
        );
        assert!(ees.eec_context_pull("c2").is_none());
        assert_eq!(
            ees.eec_contexts_push(vec![of("c1"), of("c2")], None),
            Ok(())
        );
        assert_eq!(ees.eec_contexts_push(vec![of("c2")], None), Ok(()));
    }

    /// #3038: a store of two contexts whose clients have left takes a third one, and the
    /// context of a client that is registered here stays. One source EES has half the places.
    #[test]
    fn a_context_whose_client_left_makes_room_3038() {
        let limits = context::RelocationLimits {
            eec_contexts: 2,
            lifetime_secs: 100,
            ..Default::default()
        };
        let mut ees = context::EesContext::new();
        ees.init(8);
        ees.set_relocation_limits(limits);
        let of = |n: u32| {
            eec_context(
                &format!("eec-{n}"),
                &format!("c{n}"),
                &format!("msisdn-{n}"),
            )
        };
        let reg = serde_json::from_value(serde_json::json!({"eecId": "eec-1"})).unwrap();
        let reg_id = ees
            .eec_register(reg, None)
            .unwrap()
            .registration_id
            .unwrap();
        ees.eec_contexts_push(vec![of(1), of(2)], None).unwrap();
        let full = Err(context::ContextStoreError::Capacity);
        assert_eq!(ees.eec_contexts_push(vec![of(3)], None), full);

        let now = types::now_epoch();
        ees.sweep_expired(now + 99);
        assert!(ees.eec_context_pull("c2").is_some(), "its time is not over");
        ees.sweep_expired(now + 101);
        assert!(
            ees.eec_context_pull("c2").is_none(),
            "its client never came"
        );
        assert!(ees.eec_context_pull("c1").is_some(), "its client is here");
        assert_eq!(ees.eec_contexts_push(vec![of(3)], None), Ok(()));

        // Its client leaves: the context stays for the lifetime, then goes.
        ees.eec_deregister(&reg_id).unwrap();
        ees.sweep_expired(now + 150);
        assert!(ees.eec_context_pull("c1").is_some());
        ees.sweep_expired(now + 202);
        assert!(ees.eec_context_pull("c1").is_none());

        let mut fresh = context::EesContext::new();
        fresh.init(8);
        fresh.set_relocation_limits(context::RelocationLimits {
            eec_contexts: 4,
            ..limits
        });
        let peer = Some("s-ees");
        assert_eq!(fresh.eec_contexts_push(vec![of(1), of(2)], peer), Ok(()));
        assert_eq!(
            fresh.eec_contexts_push(vec![of(3)], peer),
            full,
            "half are its"
        );
        assert_eq!(
            fresh.eec_contexts_push(vec![of(2)], peer),
            Ok(()),
            "a repeat"
        );
        assert_eq!(fresh.eec_contexts_push(vec![of(3)], Some("other")), Ok(()));
    }

    /// #3038: a consumer that names always another client in its ACR parameters is refused
    /// at its share, and a repeat for a known client is taken.
    ///
    /// REVERT-VERIFIED: without the limit every request is taken.
    #[test]
    fn acr_parameters_beyond_the_share_get_507_3038() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        ees_self().read().unwrap().acr_states_clear();
        ees_self()
            .write()
            .unwrap()
            .set_relocation_limits(context::RelocationLimits {
                acr_records: 6,
                ..Default::default()
            });
        let send = |bearer: String, n: usize| {
            let body = serde_json::json!({"requestorId": "s-ees", "eecId": format!("eec-3038-{n}"),
                "acId": "ac1", "sAsEndPoint": {"fqdn": "s.example.com"},
                "tAsEndPoint": {"fqdn": "t.example.com"}, "acrParams": {}});
            block_on(ees_sbi_request_handler(
                SbiRequest::post("/eees-acr-param/v1/send-acrparamsinfo")
                    .with_header("Authorization", bearer)
                    .with_body(body.to_string(), "application/json"),
            ))
        };
        for n in 0..3 {
            assert_eq!(send(params_bearer(&sk, "k1"), n).status, 204);
        }
        let refused = send(params_bearer(&sk, "k1"), 3);
        assert_eq!(refused.status, 507);
        let problem = refused.http.content.unwrap();
        assert!(problem.contains("INSUFFICIENT_RESOURCES"), "{problem}");
        assert_eq!(send(params_bearer(&sk, "k1"), 0).status, 204, "a repeat");

        ees_self().read().unwrap().acr_states_clear();
        ees_self()
            .write()
            .unwrap()
            .set_relocation_limits(Default::default());
        relocation::set_peers(Vec::new());
        auth::clear_auth_jwks();
    }

    /// #3039: an AC information subscription with an `expTime` that is no date-time is
    /// refused, on create, replace and patch.
    #[test]
    fn a_bad_exp_time_of_an_acinfo_subscription_gets_400_3039() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        register_eas(&sk, "eas-3039.example.com", "V2X");
        let ask = |req: SbiRequest, exp: &str, kind: &str| {
            let body = serde_json::json!({"easId": "eas-3039.example.com", "expTime": exp});
            block_on(ees_sbi_request_handler(
                req.with_header(
                    "Authorization",
                    bearer(&sk, "k1", "eees-appclientinformation"),
                )
                .with_body(body.to_string(), kind),
            ))
        };
        const ROOT: &str = "/eees-appclientinformation/v1/subscriptions";
        let (json, patch) = ("application/json", "application/merge-patch+json");
        let bad = ask(SbiRequest::post(ROOT), "next week", json);
        assert_eq!(bad.status, 400);
        assert!(bad.http.content.unwrap().contains("OPTIONAL_IE_INCORRECT"));
        let good = ask(SbiRequest::post(ROOT), "2090-01-01T00:00:00Z", json);
        assert_eq!(good.status, 201);
        let uri = good.http.get_header("location").unwrap().to_string();
        assert_eq!(ask(SbiRequest::put(&uri), "next week", json).status, 400);
        assert_eq!(ask(SbiRequest::patch(&uri), "next week", patch).status, 400);
        assert_eq!(
            ask(SbiRequest::patch(&uri), "2091-01-01T00:00:00Z", patch).status,
            200
        );
        auth::clear_auth_jwks();
    }

    /// TS 29.558 §5.10.2.2.2 and §5.10.2.3.2 step 1: the pull and the push are for
    /// a configured peer EES, known by its token's subject. A valid token with the
    /// scope, another subject, is 403, and what the request says of itself does
    /// not help.
    #[test]
    fn the_context_routes_admit_only_a_configured_peer_ees() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        ees_self()
            .read()
            .unwrap()
            .eec_contexts_push(vec![eec_context("eec-p", "cntx-p", "msisdn-p")], None)
            .unwrap();
        let token = |sub: &str| bearer_aud_sub(&sk, "k1", "eees-eeccontextreloc", "AF", sub);
        let pull = |bearer: String, cntx: &str| {
            block_on(ees_sbi_request_handler(
                SbiRequest::get(format!(
                    "/eees-eeccontextreloc/v1/eec-contexts?ees-id=s-ees.example.com&eec-cntx-id={cntx}"
                ))
                .with_header("Authorization", bearer),
            ))
        };
        let push = |bearer: String| {
            block_on(ees_sbi_request_handler(
                SbiRequest::post("/eees-eeccontextreloc/v1/eec-contexts")
                    .with_header("Authorization", bearer)
                    .with_body(
                        r#"{"eesId":"s-ees.example.com","eecCntx":{"eecId":"eec-n","cntxId":"cntx-n"}}"#,
                        "application/json",
                    ),
            ))
            .status
        };
        let peer = relocation::TEST_PEER_NF_ID;
        let stranger = "6b1d7e3c-0000-4000-8000-00000000dead";

        // No peer configured: nobody, the default.
        relocation::set_peers(Vec::new());
        assert_eq!(pull(token(peer), "cntx-p").status, 403);
        assert_eq!(push(token(peer)), 403);

        relocation::set_peers(relocation::test_peers());
        let refused = pull(token(stranger), "cntx-p");
        assert_eq!(refused.status, 403);
        let body = refused.http.content.unwrap_or_default();
        assert!(
            !body.contains("msisdn-p") && !body.contains("eec-p"),
            "{body}"
        );
        assert_eq!(
            pull(token(stranger), "cntx-none").status,
            403,
            "the refusal does not show which contexts exist"
        );
        assert_eq!(push(token(stranger)), 403);
        assert!(held_context("cntx-n").is_none());
        assert_eq!(pull(token(peer), "cntx-p").status, 200);
        assert_eq!(pull(token(&peer.to_uppercase()), "cntx-p").status, 200);
        assert_eq!(push(token(peer)), 204);
        assert!(held_context("cntx-n").is_some());

        relocation::set_peers(Vec::new());
        auth::clear_auth_jwks();
    }

    /// #105 criterion 6: AC profiles the EES cannot match are reported in the
    /// created registration, per TS 24.558 §5.2.2.2 — **not** as a `422`, which
    /// `TS24558_Eees_EECRegistration.yaml` does not declare for `CreateEECReg`.
    ///
    /// Also pins the two reasons apart: a named `easId` that is not registered is
    /// `EAS_NOT_AVAILABLE`, while one that IS registered but misses the profile's
    /// `minimumReqSvcKPIs` is `REQ_UNFULFILLED`. Collapsing them would tell the EEC
    /// to go find another EES when the EAS it wants is right here.
    #[test]
    fn unmatched_ac_profiles_are_reported_in_the_created_registration() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        // maxRespTime is in ms (TS 29.558); respTime below is in s (TS 24.558).
        register_eas_with_kpis(&sk, "eas-105-fast.example.com", 10);
        register_eas_with_kpis(&sk, "eas-105-slow.example.com", 1500);

        // One profile matched, one naming an unregistered EAS -> 201 with the
        // SINGULAR member (NOTE 2: exactly one unfulfilled profile).
        let resp = post_eec_registration(
            &sk,
            r#"{"eecId":"eec-105-a.example.com","acProfs":[
                {"acId":"ac-ok","eass":[{"easId":"eas-105-fast.example.com"}]},
                {"acId":"ac-ghost","eass":[{"easId":"eas-105-ghost.example.com"}]}
            ]}"#,
        );
        assert_eq!(
            resp.status, 201,
            "partial fulfilment is reported in a SUCCESSFUL registration"
        );
        let stored: EecRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let reported = stored.unfulfilled();
        assert_eq!(
            reported.len(),
            1,
            "one unfulfilled profile; got {reported:?}"
        );
        assert_eq!(reported[0].ac_id.as_deref(), Some("ac-ghost"));
        assert_eq!(
            reported[0].reason.as_deref(),
            Some(eec::unfulfill_reason::EAS_NOT_AVAILABLE)
        );
        assert!(
            stored.unfulfill_ac_profs.is_none(),
            "a single entry must use the singular member (NOTE 2)"
        );

        // The KPI half: the easId IS registered but too slow for the profile
        // (1500 ms against a required 1 s).
        let resp = post_eec_registration(
            &sk,
            r#"{"eecId":"eec-105-b.example.com","acProfs":[
                {"acId":"ac-ok","eass":[{"easId":"eas-105-fast.example.com"}]},
                {"acId":"ac-slow","eass":[{"easId":"eas-105-slow.example.com",
                    "minimumReqSvcKPIs":{"respTime":1}}]}
            ]}"#,
        );
        assert_eq!(resp.status, 201);
        let stored: EecRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let reported = stored.unfulfilled();
        assert_eq!(reported.len(), 1);
        assert_eq!(reported[0].ac_id.as_deref(), Some("ac-slow"));
        assert_eq!(
            reported[0].reason.as_deref(),
            Some(eec::unfulfill_reason::REQ_UNFULFILLED),
            "a registered EAS that misses the KPIs is NOT 'EAS not available'"
        );

        // Same EAS, a requirement it DOES meet (1500 ms within 2 s) -> nothing
        // reported at all. Without this half the guard also passes for an
        // implementation that reports every profile carrying `minimumReqSvcKPIs`.
        let resp = post_eec_registration(
            &sk,
            r#"{"eecId":"eec-105-c.example.com","acProfs":[
                {"acId":"ac-slow","eass":[{"easId":"eas-105-slow.example.com",
                    "minimumReqSvcKPIs":{"respTime":2}}]}
            ]}"#,
        );
        assert_eq!(resp.status, 201);
        let body = resp.http.content.as_deref().unwrap();
        assert!(
            !body.contains("unfulfil"),
            "a fulfilled profile must report nothing; got {body}"
        );

        auth::clear_auth_jwks();
    }

    /// #1384: the AC's `respTime` is a DurationSec (TS 24.558, `24558-k00.txt`
    /// l.3476) and the EAS's `maxRespTime` is in milliseconds (TS 29.558,
    /// `29558-j70.txt` l.7695-7698), so `respTime: 1` admits EASes at 500 and
    /// 1000 ms (the boundary is inclusive) and refuses one at 1500 ms. Each EAS is
    /// named by its own AC profile, so the unfulfilled report says exactly which
    /// candidates the filter rejected. Before the fix the raw `1500 > 1` compare
    /// rejected all three.
    ///
    /// Also: a `respTime` of `u32::MAX` seconds is ~4.3e12 ms, which overflows a
    /// u32 multiply (a debug-build panic, a wrapped compare in release); it must
    /// simply admit the EAS.
    #[test]
    fn ac_resp_time_in_seconds_is_compared_with_eas_max_resp_time_in_ms() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        register_eas_with_kpis(&sk, "eas-1384-500.example.com", 500);
        register_eas_with_kpis(&sk, "eas-1384-1000.example.com", 1000);
        register_eas_with_kpis(&sk, "eas-1384-1500.example.com", 1500);

        let resp = post_eec_registration(
            &sk,
            r#"{"eecId":"eec-1384-a.example.com","acProfs":[
                {"acId":"ac-500","eass":[{"easId":"eas-1384-500.example.com",
                    "minimumReqSvcKPIs":{"respTime":1}}]},
                {"acId":"ac-1000","eass":[{"easId":"eas-1384-1000.example.com",
                    "minimumReqSvcKPIs":{"respTime":1}}]},
                {"acId":"ac-1500","eass":[{"easId":"eas-1384-1500.example.com",
                    "minimumReqSvcKPIs":{"respTime":1}}]}
            ]}"#,
        );
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let stored: EecRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let rejected: Vec<_> = stored
            .unfulfilled()
            .iter()
            .map(|u| u.ac_id.clone().unwrap_or_default())
            .collect();
        assert_eq!(
            rejected,
            vec!["ac-1500".to_string()],
            "respTime 1 s keeps the 500 and 1000 ms EASes and rejects only 1500 ms"
        );
        assert_eq!(
            stored.unfulfilled()[0].reason.as_deref(),
            Some(eec::unfulfill_reason::REQ_UNFULFILLED)
        );

        // No overflow: u32::MAX seconds admits even the slowest EAS.
        let resp = post_eec_registration(
            &sk,
            r#"{"eecId":"eec-1384-b.example.com","acProfs":[
                {"acId":"ac-huge","eass":[{"easId":"eas-1384-1500.example.com",
                    "minimumReqSvcKPIs":{"respTime":4294967295}}]}
            ]}"#,
        );
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let body = resp.http.content.as_deref().unwrap();
        assert!(
            !body.contains("unfulfil"),
            "u32::MAX seconds must admit a 1500 ms EAS; got {body}"
        );

        auth::clear_auth_jwks();
    }

    /// #1388: the availability filter reads the EAS's spec-keyed `avail`
    /// (TS 29.558 EASServiceKPI). `register_eas_with_kpis` advertises
    /// `"avail":90`; an AC asking `avail: 95` is unfulfilled and one asking 90
    /// (inclusive) is not. Before the fix the EAS's `avail` was dropped on
    /// deserialisation, so the filter never fired and both were fulfilled.
    #[test]
    fn the_availability_filter_keeps_or_rejects_by_the_spec_avail_key() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        register_eas_with_kpis(&sk, "eas-1388.example.com", 10);

        let resp = post_eec_registration(
            &sk,
            r#"{"eecId":"eec-1388-a.example.com","acProfs":[
                {"acId":"ac-90","eass":[{"easId":"eas-1388.example.com",
                    "minimumReqSvcKPIs":{"avail":90}}]},
                {"acId":"ac-95","eass":[{"easId":"eas-1388.example.com",
                    "minimumReqSvcKPIs":{"avail":95}}]}
            ]}"#,
        );
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let stored: EecRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let rejected: Vec<_> = stored
            .unfulfilled()
            .iter()
            .map(|u| u.ac_id.clone().unwrap_or_default())
            .collect();
        assert_eq!(
            rejected,
            vec!["ac-95".to_string()],
            "an EAS at avail 90 serves 90 and refuses 95"
        );
        assert_eq!(
            stored.unfulfilled()[0].reason.as_deref(),
            Some(eec::unfulfill_reason::REQ_UNFULFILLED)
        );

        auth::clear_auth_jwks();
    }

    /// #3043: AC profiles in a PATCH are matched as in a PUT: without an EAS for any of them
    /// it is refused and nothing changes, else the profile that is not served is reported. A
    /// removed `expTime` gets the default.
    #[test]
    fn a_patch_with_ac_profiles_is_matched_as_a_put_3043() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let eas: types::EasRegistration = serde_json::from_value(serde_json::json!({
            "easProf": { "easId": "eas-3043.example.com", "endPt": { "fqdn": "eas-3043.example.com" } }
        }))
        .unwrap();
        let eas = ees_self().read().unwrap().eas_register(eas).unwrap();

        let created = post_eec_registration(&sk, r#"{"eecId":"eec-3043.example.com"}"#);
        assert_eq!(created.status, 201);
        let uri = created.http.get_header("location").unwrap().clone();
        let id = uri.rsplit('/').next().unwrap().to_string();
        let send = |request: SbiRequest, body: &serde_json::Value| {
            let request = request
                .with_header("Authorization", bearer(&sk, "k1", "eees-eecregistration"))
                .with_body(body.to_string(), "application/json");
            block_on(ees_sbi_request_handler(request))
        };
        let stored = || {
            let reg = ees_self().read().unwrap().eec_find(&id).unwrap();
            serde_json::to_value(reg).unwrap()
        };
        let profile =
            |ac: &str, eas: &str| serde_json::json!({ "acId": ac, "eass": [{ "easId": eas }] });
        let ghost = profile("ac-ghost", "nowhere.example.com");
        let served = profile("ac-3043", "eas-3043.example.com");

        let before = stored();
        let refused = send(
            SbiRequest::patch(uri.clone()),
            &serde_json::json!({ "acProfs": [ghost] }),
        );
        assert_eq!(refused.status, 404);
        assert_eq!(stored(), before);

        let change = serde_json::json!({
            "acProfs": [served, ghost], "easSelReqInd": true, "expTime": null,
        });
        assert_eq!(send(SbiRequest::patch(uri.clone()), &change).status, 200);
        let mut patched = stored();
        assert!(patched["expTime"].is_string());
        assert_eq!(
            patched["discoveredEas"][0]["eas"]["easId"],
            "eas-3043.example.com"
        );
        let mut whole = change.clone();
        whole["eecId"] = serde_json::json!("eec-3043.example.com");
        assert_eq!(send(SbiRequest::put(uri.clone()), &whole).status, 200);
        let mut put = stored();
        for registration in [&mut patched, &mut put] {
            registration["expTime"].take();
        }
        assert_eq!(patched, put);

        // Another member leaves the result of the matching as it is.
        let other = serde_json::json!({ "ueType": "x" });
        assert_eq!(send(SbiRequest::patch(uri), &other).status, 200);
        assert_eq!(stored()["discoveredEas"], put["discoveredEas"]);
        let id = eas.registration_id.unwrap();
        ees_self().read().unwrap().eas_deregister(&id);
    }

    /// #105 criterion 6, refusal half: TS 24.558 §5.2.2.2 — *"when a matching EAS
    /// is not identified for even one AC profile, the EES shall reject the request
    /// message ... 404 Not Found ... `RESOURCE_NOT_FOUND`"*. And the refusal must
    /// happen **before** the resource exists, or the EEC is told "not found" about
    /// a registration this EES is now serving.
    #[test]
    fn a_registration_with_no_matchable_ac_profile_is_refused_before_anything_is_created() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _hook_guard = relocation::lock_pull_hook();
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        relocation::set_peers(relocation::test_peers());

        // A pull hook that must never fire: step 1 refuses before step 2 runs.
        let pulls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = pulls.clone();
        relocation::set_pull_hook(Arc::new(move |_req: &relocation::PullRequest| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            relocation::PullOutcome::NotFound
        }));

        let before = ees_self().read().unwrap().eec_list().len();
        let resp = post_eec_registration(
            &sk,
            r#"{"eecId":"eec-105-none.example.com","eecCntxId":"cntx-x",
                "srcEesId":"http://s-ees.example.com:8080",
                "acProfs":[{"acId":"ac-ghost","eass":[{"easId":"nowhere.example.com"}]}]}"#,
        );
        assert_eq!(resp.status, 404);
        let body = resp.http.content.as_deref().unwrap_or("");
        assert!(
            body.contains("RESOURCE_NOT_FOUND"),
            "expected cause RESOURCE_NOT_FOUND; got {body}"
        );
        assert_eq!(
            ees_self().read().unwrap().eec_list().len(),
            before,
            "a refused registration must not have created a resource"
        );
        assert_eq!(
            pulls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "step 1's refusal must precede step 2's context pull"
        );

        // A registration carrying NO acProfs is not this case — `acProfs` is
        // optional and states no requirement to fail.
        let resp = post_eec_registration(&sk, r#"{"eecId":"eec-105-bare.example.com"}"#);
        assert_eq!(resp.status, 201);

        // Nor is a profile that names no `eass`: §5.2.2.2's matching rule is
        // conditioned on `eass` being included, so such a profile states no
        // requirement either. Treating it as unfulfilled instead would refuse
        // every `acProfs` body this EES accepted before #105.
        let resp = post_eec_registration(
            &sk,
            r#"{"eecId":"eec-105-noeass.example.com","acProfs":[{"acId":"ac-no-eass"}]}"#,
        );
        assert_eq!(
            resp.status, 201,
            "an AC profile with no eass names no EAS to be missing"
        );
        let stored: EecRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(stored.unfulfilled().is_empty());

        relocation::clear_pull_hook();
        auth::clear_auth_jwks();
    }

    /// §5.2.2.2 step 1 iii) B): the EES returns its selection in `discoveredEas`
    /// **only** when the EEC set `easSelReqInd` — the spec's own wording is that
    /// `false`/omitted means "the EES shall not select the EAS".
    #[test]
    fn eas_selection_is_returned_only_when_the_eec_requested_it() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        register_eas_with_kpis(&sk, "eas-105-sel.example.com", 10);

        let profs = r#""acProfs":[{"acId":"ac1","eass":[{"easId":"eas-105-sel.example.com"}]}]"#;

        let resp = post_eec_registration(
            &sk,
            &format!(r#"{{"eecId":"eec-105-sel.example.com","easSelReqInd":true,{profs}}}"#),
        );
        assert_eq!(resp.status, 201);
        let stored: EecRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let selected = stored
            .discovered_eas
            .as_ref()
            .expect("easSelReqInd -> selection");
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].eas.eas_id, "eas-105-sel.example.com");

        let resp = post_eec_registration(
            &sk,
            &format!(r#"{{"eecId":"eec-105-nosel.example.com",{profs}}}"#),
        );
        assert_eq!(resp.status, 201);
        let stored: EecRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(
            stored.discovered_eas.is_none(),
            "omitted easSelReqInd means the EES shall NOT select"
        );

        auth::clear_auth_jwks();
    }

    /// eesd-08: the EEC registration route is OAuth2-gated (no token → 401).
    #[test]
    fn test_eec_route_requires_auth() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        auth::clear_auth_jwks();
        let req = SbiRequest::post("/eees-eecregistration/v1/registrations");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 401);
    }

    /// eesd-11: a registration carrying `suppFeat="1"` echoes the negotiated
    /// `suppFeat` in the 201 body.
    #[test]
    fn test_supp_feat_echoed_on_register() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        let body =
            r#"{"easProf":{"easId":"eas-feat.example.com","endPt":{"fqdn":"x"}},"suppFeat":"1"}"#;
        let req = SbiRequest::post("/eees-easregistration/v1/registrations")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easregistration"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 201);
        let stored: EasRegistration =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(stored.supp_feat.as_deref(), Some("1"));

        auth::clear_auth_jwks();
    }

    // ---- eesd-07: ACR suite tests -------------------------------------------

    /// ACR Determine (TS 24.558 §6.5.5.2.2): register S-EAS + T-EAS, POST a
    /// spec-shaped body → 204 No Content and a DETERMINED state whose T-EAS is
    /// not the S-EAS.
    /// **Issue #105, criterion 7.** `acr_determine` returns a target with the SAME
    /// `easId` at a different location, and `NoTEasAvailable` when only a DIFFERENT
    /// application is registered.
    ///
    /// The predicate was `p.eas_id != req.eas_id`, which inverted the intent twice:
    /// same-application failover between two same-`easId` registrations returned
    /// `NoTEasAvailable`, and relocation to an UNRELATED application became possible.
    /// TS 23.558 §8.8.3.2 has the S-EES derive the T-EAS filter from the S-EAS's own
    /// profile, so the target serves the same application elsewhere.
    #[test]
    fn test_acr_determine_selects_the_same_application_elsewhere() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // Only a DIFFERENT application is registered -> no target. This is the case
        // the old predicate would have "succeeded" on, relocating across applications.
        register_eas_at(&sk, "other-app", "s-only.example.com", "V2X");
        let ctx = ees_self();
        // Built by deserialising the wire shape, so the test does not have to track
        // every optional member of AcrDetermReq.
        let req: acr::AcrDetermReq = serde_json::from_str(
            r#"{
                "requestorId":"eec-x",
                "sEasEndpoint":{"fqdn":"s-only.example.com"},
                "ueId":"imsi-x",
                "easId":"other-app"
            }"#,
        )
        .expect("AcrDetermReq");
        assert!(
            matches!(
                ctx.read()
                    .unwrap()
                    .acr_determine(&req, &UePosition::default(), None),
                Err(acr::AcrContextError::NoTEasAvailable)
            ),
            "one registration of the application is not a relocation target"
        );

        // Same application at a second location -> that is the target.
        register_eas_at(&sk, "other-app", "t-only.example.com", "V2X");
        let state = ctx
            .read()
            .unwrap()
            .acr_determine(&req, &UePosition::default(), None)
            .expect("a same-application alternative exists");
        assert_eq!(
            state.t_eas_id.as_deref(),
            Some("other-app"),
            "the target serves the SAME application"
        );
        let t = state.t_eas_endpoint.expect("target endpoint");
        assert_eq!(
            t.fqdn.as_deref(),
            Some("t-only.example.com"),
            "at the OTHER location, not the source's"
        );

        auth::clear_auth_jwks();
    }

    #[test]
    fn test_acr_determine_returns_t_eas() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // #105: the S-EAS and T-EAS serve the SAME application (`easId`) at DIFFERENT
        // endpoints, which is what TS 23.558 §8.8.3.2 means by a target EAS. This
        // used to register two DIFFERENT easIds, pinning the inverted predicate.
        register_eas_at(&sk, "v2x-app", "s-eas.example.com", "V2X");
        register_eas_at(&sk, "v2x-app", "t-eas.example.com", "V2X");

        have_eec("eec-acr-1", "imsi-999700000000001", "v2x-app");
        let body = r#"{
            "requestorId":"eec-acr-1",
            "sEasEndpoint":{"fqdn":"s-eas.example.com"},
            "ueId":"imsi-999700000000001",
            "easId":"v2x-app"
        }"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/determine")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 204, "Determine success is 204 No Content");
        assert!(resp.http.content.as_deref().unwrap_or("").is_empty());

        // DETERMINED state recorded (keyed by UE); T-EAS ≠ S-EAS.
        let state = ees_self()
            .read()
            .unwrap()
            .acr_find(Some("imsi-999700000000001"), Some("eec-acr-1"))
            .unwrap();
        assert_eq!(state.status, Some(acr::AcrStatus::Determined));
        let t_eas_id = state.t_eas_id.expect("T-EAS must be determined");
        // #105 FLIP: this asserted the target's easId DIFFERED from the S-EAS, which
        // pinned cross-application relocation. The target serves the SAME
        // application; it is the ENDPOINT that differs.
        assert_eq!(
            t_eas_id, "v2x-app",
            "the target serves the same application"
        );
        assert!(state.s_eas_endpoint.is_some());
        let t_endpoint = state.t_eas_endpoint.expect("T-EAS endpoint");
        assert_ne!(
            format!("{t_endpoint:?}"),
            format!("{:?}", state.s_eas_endpoint.as_ref().unwrap()),
            "and it is at a different location"
        );

        auth::clear_auth_jwks();
    }

    /// ACR Determine with an `easId` that is not registered → 404.
    #[test]
    fn test_acr_determine_unknown_s_eas_404() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        have_eec("eec-acr-2", "imsi-acr-2", "ghost.example.com");
        let body = r#"{
            "requestorId":"eec-acr-2",
            "sEasEndpoint":{"fqdn":"ghost.example.com"},
            "easId":"ghost.example.com"
        }"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/determine")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        auth::clear_auth_jwks();
    }

    /// ACR Determine with a missing mandatory IE (`sEasEndpoint`) → 400.
    #[test]
    fn test_acr_determine_missing_ie_400() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // Missing sEasEndpoint.
        let body = r#"{"requestorId":"eec-1"}"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/determine")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);

        auth::clear_auth_jwks();
    }

    /// ACR Initiate (§6.5.5.2.3): POST with the required IEs → 204 + INITIATED;
    /// a missing `tEasEndpoint` → 400.
    #[test]
    fn test_acr_initiate_transitions_state() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // Valid Initiate → 204.
        have_eec("eec-init-1", "imsi-init-1", "eas-t.example.com");
        let body = r#"{
            "requestorId":"eec-init-1",
            "tEasEndpoint":{"fqdn":"eas-t.example.com"},
            "easNotifInd":true,
            "ueId":"imsi-init-1"
        }"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/initiate")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);

        // Verify state is INITIATED in the context.
        let state = ees_self()
            .read()
            .unwrap()
            .acr_find(Some("imsi-init-1"), Some("eec-init-1"))
            .unwrap();
        assert_eq!(state.status, Some(acr::AcrStatus::Initiated));
        assert!(state.t_eas_endpoint.is_some());

        // Initiate without tEasEndpoint → 400.
        let bad = r#"{"requestorId":"eec-init-1","easNotifInd":false}"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/initiate")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(bad, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);

        auth::clear_auth_jwks();
    }

    /// ACR Declare (§6.5.5.2.4): POST with the three mandatory IEs → 204 +
    /// COMPLETED state; missing `tEasId` → 400.
    #[test]
    fn test_acr_declare_completes_relocation() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        register_eas(&sk, "eas-s.example.com", "V2X");
        have_eec("eec-decl-1", "imsi-decl-1", "eas-s.example.com");
        let body = r#"{
            "ueId":"imsi-decl-1",
            "tEasId":"eas-t.example.com",
            "tEasEndpoint":{"fqdn":"eas-t.example.com"},
            "requestorId":"eas-s.example.com"
        }"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/declare")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);

        // Verify COMPLETED state (keyed by UE).
        let state = ees_self()
            .read()
            .unwrap()
            .acr_find(Some("imsi-decl-1"), Some("eas-s.example.com"))
            .unwrap();
        assert_eq!(state.status, Some(acr::AcrStatus::Completed));
        assert_eq!(state.t_eas_id.as_deref(), Some("eas-t.example.com"));

        // Missing tEasId → 400.
        let bad = r#"{"ueId":"imsi-decl-1","tEasEndpoint":{"fqdn":"eas-t"},"tEasId":""}"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/declare")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(bad, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);

        auth::clear_auth_jwks();
    }

    /// ACR status update (TS 29.558 §8.9): POST `ACRUpdateData` with `easId` +
    /// `actResultInfo` → 204; missing `easId` → 400; no status attribute → 400.
    #[test]
    fn test_acr_status_update_200_and_missing_status_400() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // #2319: an ACT result reports on an ACR the EES holds, so make one;
        // its reporter is an EAS registered here (R5-M3).
        register_eas_at(&sk, "upd-s.example.com", "upd-s.example.com", "V2X");
        have_eec("eec-upd", "msisdn-upd", "upd-s.example.com");
        let init = r#"{"requestorId":"eec-upd","tEasEndpoint":{"fqdn":"upd-t.example.com"},
            "easNotifInd":true,"ueId":"msisdn-upd"}"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/initiate")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(init, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);

        // Valid ACR status update → 204.
        let body = r#"{
            "easId":"upd-s.example.com",
            "actResultInfo":{"actResult":"SUCCESSFUL","ueId":"msisdn-upd",
                "easEndPoint":{"fqdn":"upd-t.example.com"}}
        }"#;
        let req = SbiRequest::post("/eees-acrstatus-update/v1/request-acrupdate")
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrstatus-update"))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);

        // Missing easId → 400.
        let bad = r#"{"actResultInfo":{"actResult":"SUCCESSFUL","ueId":"msisdn-upd",
            "easEndPoint":{"fqdn":"upd-t.example.com"}}}"#;
        let req = SbiRequest::post("/eees-acrstatus-update/v1/request-acrupdate")
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrstatus-update"))
            .with_body(bad, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);

        // No status attribute at all (§8.9.6.2.2 NOTE) → 400.
        let bad = r#"{"easId":"upd-t.example.com"}"#;
        let req = SbiRequest::post("/eees-acrstatus-update/v1/request-acrupdate")
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrstatus-update"))
            .with_body(bad, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);

        auth::clear_auth_jwks();
    }

    /// eesd-07: ACR routes are OAuth2-gated (no token → 401).
    #[test]
    fn test_acr_routes_require_auth() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        auth::clear_auth_jwks();

        for path in [
            "/eees-appctxtreloc/v1/determine",
            "/eees-appctxtreloc/v1/initiate",
            "/eees-appctxtreloc/v1/declare",
            "/eees-eel-acr/v1/request-eelacr",
            "/eees-acrstatus-update/v1/request-acrupdate",
        ] {
            let req = SbiRequest::post(path);
            assert_eq!(
                block_on(ees_sbi_request_handler(req)).status,
                401,
                "expected 401 for {path}"
            );
        }
    }

    /// eesd-07: the legacy `nees-uecontexttransfer` path is absent → 404.
    #[test]
    fn test_uecontexttransfer_path_is_gone() {
        for path in [
            "/nees-uecontexttransfer/v1/contexts/gpsi-12345",
            "/nees-uecontexttransfer/v1/contexts",
        ] {
            let req = SbiRequest::get(path);
            assert_eq!(
                block_on(ees_sbi_request_handler(req)).status,
                404,
                "expected 404 for {path} (uecontexttransfer removed in eesd-01/07)"
            );
        }
    }

    // ---- eesd-13 tests -------------------------------------------------------

    /// D3 eees-cea: the spec custom op `POST /declare` (CommonEASInfo) → 204
    /// with NO body and NO Location. The fabricated `/announcements` collection is gone
    /// (404), `GET /declare` → 405, and the DIFFERENT eees-appctxtreloc
    /// `/declare` op still routes to its own handler (no arm-ordering mistake).
    #[test]
    fn test_cea_declare_custom_op() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // POST /declare with all 4 required IEs → 204 (empty body, no Location).
        let body = r#"{
            "requestorId":"ees-src.example.com",
            "easId":"common-eas.example.com",
            "easEndPt":{"fqdn":"common-eas.edge.example.com"},
            "appGrpId":"grp-1"
        }"#;
        let req = SbiRequest::post("/eees-cea/v1/declare")
            .with_header("Authorization", bearer(&sk, "k1", "eees-cea"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 204);
        assert!(resp.http.content.as_deref().unwrap_or("").is_empty());
        assert!(resp.http.get_header("location").is_none());

        // The fabricated /announcements collection is gone → 404.
        let req = SbiRequest::post("/eees-cea/v1/announcements")
            .with_header("Authorization", bearer(&sk, "k1", "eees-cea"))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        // GET /declare → 405 (POST-only custom op).
        let req = SbiRequest::get("/eees-cea/v1/declare")
            .with_header("Authorization", bearer(&sk, "k1", "eees-cea"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 405);

        // Regression: the DIFFERENT eees-appctxtreloc /declare op still routes
        // to handle_acr_declare (a valid AcrDecReq → 204, NOT 404/CEA).
        register_eas(&sk, "eas-cea.example.com", "V2X");
        have_eec("eec-cea", "imsi-cea-decl-1", "eas-cea.example.com");
        let decl_body = r#"{
            "ueId":"imsi-cea-decl-1",
            "requestorId":"eas-cea.example.com",
            "tEasId":"eas-t.example.com",
            "tEasEndpoint":{"fqdn":"eas-t.edge.example.com"}
        }"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/declare")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(decl_body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);

        auth::clear_auth_jwks();
    }

    /// D3 eees-cea: each of the 4 required IEs missing → 400
    /// MANDATORY_IE_MISSING (and an easEndPt with no address form → 400).
    #[test]
    fn test_cea_declare_missing_required_400() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        for bad in [
            // Missing requestorId.
            r#"{"easId":"e","easEndPt":{"fqdn":"e"},"appGrpId":"g"}"#,
            // Missing easId.
            r#"{"requestorId":"r","easEndPt":{"fqdn":"e"},"appGrpId":"g"}"#,
            // Missing easEndPt.
            r#"{"requestorId":"r","easId":"e","appGrpId":"g"}"#,
            // Missing appGrpId.
            r#"{"requestorId":"r","easId":"e","easEndPt":{"fqdn":"e"}}"#,
            // easEndPt present but carries no address form.
            r#"{"requestorId":"r","easId":"e","easEndPt":{},"appGrpId":"g"}"#,
            // Empty required string.
            r#"{"requestorId":"","easId":"e","easEndPt":{"fqdn":"e"},"appGrpId":"g"}"#,
        ] {
            let req = SbiRequest::post("/eees-cea/v1/declare")
                .with_header("Authorization", bearer(&sk, "k1", "eees-cea"))
                .with_body(bad, "application/json");
            assert_eq!(
                block_on(ees_sbi_request_handler(req)).status,
                400,
                "expected 400 for body {bad}"
            );
        }

        auth::clear_auth_jwks();
    }

    /// D1 eees-appclientinformation: spec `ACInfoSubscription` lifecycle —
    /// POST {"easId":..} → 201 + Location; GET → 200 same body; PUT full
    /// replace → 200; PATCH merge-patch changing only `expTime` → 200 with
    /// `easId` preserved; DELETE → 204; GET → 404.
    #[test]
    fn test_acinfo_lifecycle() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        register_eas(&sk, "eas1.example.com", "V2X");

        // POST the minimal spec body (sole mandatory IE easId) → 201.
        let body = r#"{"easId":"eas1.example.com"}"#;
        let req = SbiRequest::post("/eees-appclientinformation/v1/subscriptions")
            .with_header(
                "Authorization",
                bearer(&sk, "k1", "eees-appclientinformation"),
            )
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 201);
        let loc = resp.http.get_header("location").cloned().unwrap();
        assert!(loc.starts_with(APPCLIENTINFO_RESOURCES_PATH));
        let id = loc.rsplit('/').next().unwrap().to_string();
        assert!(!id.is_empty());
        let created: ACInfoSubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(created.eas_id, "eas1.example.com");

        // GET → 200 with the same body.
        let req = SbiRequest::get(format!("/eees-appclientinformation/v1/subscriptions/{id}"))
            .with_header(
                "Authorization",
                bearer(&sk, "k1", "eees-appclientinformation"),
            );
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let fetched: ACInfoSubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(fetched, created);

        // PUT full replace → 200 (new acFltrs; easId unchanged).
        let put_body =
            r#"{"easId":"eas1.example.com","acFltrs":[{"acTypesList":["V2X"]}],"suppFeat":"1"}"#;
        let req = SbiRequest::put(format!("/eees-appclientinformation/v1/subscriptions/{id}"))
            .with_header(
                "Authorization",
                bearer(&sk, "k1", "eees-appclientinformation"),
            )
            .with_body(put_body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let replaced: ACInfoSubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(replaced.ac_fltrs.is_some());

        // PATCH merge-patch changing ONLY expTime → 200; easId + acFltrs
        // preserved (ACInfoSubscriptionPatch semantics).
        let patch = r#"{"expTime":"2030-01-01T00:00:00Z"}"#;
        let req = SbiRequest::patch(format!("/eees-appclientinformation/v1/subscriptions/{id}"))
            .with_header(
                "Authorization",
                bearer(&sk, "k1", "eees-appclientinformation"),
            )
            .with_body(patch, "application/merge-patch+json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let patched: ACInfoSubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(patched.eas_id, "eas1.example.com");
        assert_eq!(patched.exp_time.as_deref(), Some("2030-01-01T00:00:00Z"));
        assert!(patched.ac_fltrs.is_some(), "merge keeps unpatched members");

        // A patch attempting to change the immutable easId is ignored (only
        // ACInfoSubscriptionPatch members are merged).
        let bad_patch = r#"{"easId":"evil.example.com"}"#;
        let req = SbiRequest::patch(format!("/eees-appclientinformation/v1/subscriptions/{id}"))
            .with_header(
                "Authorization",
                bearer(&sk, "k1", "eees-appclientinformation"),
            )
            .with_body(bad_patch, "application/merge-patch+json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let unchanged: ACInfoSubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(unchanged.eas_id, "eas1.example.com");

        // DELETE → 204; GET → 404.
        let req = SbiRequest::delete(format!("/eees-appclientinformation/v1/subscriptions/{id}"))
            .with_header(
                "Authorization",
                bearer(&sk, "k1", "eees-appclientinformation"),
            );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
        let req = SbiRequest::get(format!("/eees-appclientinformation/v1/subscriptions/{id}"))
            .with_header(
                "Authorization",
                bearer(&sk, "k1", "eees-appclientinformation"),
            );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        auth::clear_auth_jwks();
    }

    /// D1 fail-closed: the OLD bespoke shape {"acId":"ac1"} (no easId) → 400
    /// with cause MANDATORY_IE_MISSING; a body with acFltrs but no easId →
    /// 400; the non-spec collection GET → 405.
    #[test]
    fn test_acinfo_fail_closed_and_no_collection_get() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        for bad in [
            r#"{"acId":"ac1"}"#,
            r#"{"acFltrs":[{"acIdsList":["ac1"]}]}"#,
            r#"{"easId":""}"#,
        ] {
            let req = SbiRequest::post("/eees-appclientinformation/v1/subscriptions")
                .with_header(
                    "Authorization",
                    bearer(&sk, "k1", "eees-appclientinformation"),
                )
                .with_body(bad, "application/json");
            let resp = block_on(ees_sbi_request_handler(req));
            assert_eq!(resp.status, 400, "expected 400 for body {bad}");
            assert!(
                resp.http
                    .content
                    .as_deref()
                    .unwrap()
                    .contains("MANDATORY_IE_MISSING"),
                "400 ProblemDetails must carry cause MANDATORY_IE_MISSING"
            );
        }

        // The spec defines no collection GET → 405.
        let req = SbiRequest::get("/eees-appclientinformation/v1/subscriptions").with_header(
            "Authorization",
            bearer(&sk, "k1", "eees-appclientinformation"),
        );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 405);

        auth::clear_auth_jwks();
    }

    /// D1 strict-peer: a raw spec JSON document (hand-derived from
    /// TS29558_Eees_AppClientInformation.yaml, NOT via our structs) is
    /// accepted, and the echoed 201 wire body contains ONLY spec schema keys
    /// (no `subscriptionId`/`acId` leakage).
    #[test]
    fn test_acinfo_strict_peer_body_whitelist() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        register_eas(&sk, "eas-strict.example.com", "V2X");

        // Raw strict-peer body: every ACInfoSubscription member (yaml:317-353).
        let body = r#"{
            "easId":"eas-strict.example.com",
            "acFltrs":[{"acTypesList":["V2X"],"ueIds":["msisdn-14155550001"]}],
            "expTime":"2030-01-01T00:00:00Z",
            "eventReq":{"notifMethod":"ON_EVENT_DETECTION"},
            "notificationDestination":"http://eas-strict.example.com/cb",
            "requestTestNotification":false,
            "websockNotifConfig":{"requestWebsocketUri":true},
            "suppFeat":"1",
            "trigCondParams":["EAS_DISCOVERY"]
        }"#;
        let req = SbiRequest::post("/eees-appclientinformation/v1/subscriptions")
            .with_header(
                "Authorization",
                bearer(&sk, "k1", "eees-appclientinformation"),
            )
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 201);

        // Field-whitelist assert on the raw wire body.
        let wire: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let allowed = [
            "easId",
            "acFltrs",
            "expTime",
            "eventReq",
            "notificationDestination",
            "requestTestNotification",
            "websockNotifConfig",
            "suppFeat",
            "trigCondParams",
        ];
        for key in wire.as_object().unwrap().keys() {
            assert!(
                allowed.contains(&key.as_str()),
                "non-spec field {key} leaked into the wire body"
            );
        }
        assert!(wire.get("subscriptionId").is_none());
        assert!(wire.get("acId").is_none());
        assert_eq!(wire["easId"], "eas-strict.example.com");

        auth::clear_auth_jwks();
    }

    /// D7 eees-acrmgntevent (TS 29.558): spec `AcrMgntEventsSubscription`
    /// POST → 201 + Location; GET collection → 200 array; GET individual → 200;
    /// PATCH merge-patch swapping `notificationDestination` → 200 (easId
    /// preserved); PUT full-replace → 200; DELETE → 204/404. The OLD bespoke
    /// body (`notificationUri` + `acrEvents`) → 400 MANDATORY_IE_MISSING.
    #[test]
    fn test_acrmgnt_subscription_lifecycle() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // Old bespoke body (notificationUri + acrEvents) is rejected fail-closed.
        let old = r#"{"notificationDestination":"http://eec/cb","acrEvents":["ACR_COMPLETED"]}"#;
        let req = SbiRequest::post("/eees-acrmgntevent/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrmgntevent"))
            .with_body(old, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);

        // Spec body → 201 + Location (the resource self link).
        let body = concat!(
            r#"{"easId":"eas1.example.com","#,
            r#""eventSubscs":[{"event":"ACT_START_STOP"}],"#,
            r#""notificationDestination":"http://eec/acr-mgnt/cb"}"#
        );
        let req = SbiRequest::post("/eees-acrmgntevent/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrmgntevent"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 201);
        let loc = resp.http.get_header("location").cloned().unwrap();
        assert!(loc.starts_with(ACRMGNTEVENT_SUBSCRIPTIONS_PATH));
        let id = loc.rsplit('/').next().unwrap().to_string();
        let created: AcrMgntEventsSubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(created.eas_id, "eas1.example.com");
        assert_eq!(created.event_subscs[0].event, "ACT_START_STOP");
        assert_eq!(created.self_.as_deref(), Some(loc.as_str()));

        // GET collection → 200 array (spec HAS GetACRMngEventSubscrs).
        let req = SbiRequest::get("/eees-acrmgntevent/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrmgntevent"));
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let list: Vec<AcrMgntEventsSubscription> =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(list.len(), 1);

        // GET individual → 200.
        let req = SbiRequest::get(format!("/eees-acrmgntevent/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrmgntevent"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 200);

        // PATCH merge-patch swapping only notificationDestination → 200; easId
        // preserved, eventSubscs preserved.
        let patch = r#"{"notificationDestination":"http://eec/acr-mgnt/cb-patched"}"#;
        let req = SbiRequest::patch(format!("/eees-acrmgntevent/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrmgntevent"))
            .with_body(patch, "application/merge-patch+json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let patched: AcrMgntEventsSubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            patched.notification_destination,
            "http://eec/acr-mgnt/cb-patched"
        );
        assert_eq!(patched.eas_id, "eas1.example.com");
        assert_eq!(patched.event_subscs[0].event, "ACT_START_STOP");

        // PUT full-replace → 200 with new eventSubscs.
        let update = concat!(
            r#"{"easId":"eas1.example.com","#,
            r#""eventSubscs":[{"event":"ACR_SELECTION"}],"#,
            r#""notificationDestination":"http://eec/acr-mgnt/cb2"}"#
        );
        let req = SbiRequest::put(format!("/eees-acrmgntevent/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrmgntevent"))
            .with_body(update, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let updated: AcrMgntEventsSubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(updated.notification_destination, "http://eec/acr-mgnt/cb2");
        assert_eq!(updated.event_subscs[0].event, "ACR_SELECTION");
        assert_eq!(updated.self_.as_deref(), Some(loc.as_str()));

        // DELETE → 204; second DELETE → 404.
        let req = SbiRequest::delete(format!("/eees-acrmgntevent/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrmgntevent"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
        let req = SbiRequest::delete(format!("/eees-acrmgntevent/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrmgntevent"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        auth::clear_auth_jwks();
    }

    /// D2 eees-eeccontextreloc (TS 29.558 §8.7.2): spec push
    /// (EECContextPush{eesId,eecCntx{eecId,cntxId}}) → 204 with NO Location;
    /// old flat push → 400; query-form pull → 200; pull without the required
    /// params → 400; the old path-param pull form → 404; no token → 401.
    #[test]
    fn test_eec_context_push_pull() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // Spec push (S-EES side of the strict-peer round trip) → 204.
        let body = r#"{
            "eesId":"ees-src",
            "eecCntx":{
                "eecId":"eec1","cntxId":"c-1","ueId":"msisdn-14155550001",
                "sessCntxs":{"sessCntxs":[
                    {"easId":"eas1.example.com","endPt":{"fqdn":"eas1.example.com"}},
                    {"easId":"eas2.example.com","endPt":{"fqdn":"eas2.example.com"}}
                ]}
            }
        }"#;
        let req = SbiRequest::post("/eees-eeccontextreloc/v1/eec-contexts")
            .with_header("Authorization", reloc_bearer(&sk, "k1"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 204, "spec push success is 204 No Content");
        assert!(
            resp.http.get_header("location").is_none(),
            "push mints no sub-resource: Location header must be absent"
        );
        assert!(resp.http.content.as_deref().unwrap_or("").is_empty());

        // OLD flat bespoke push shape → 400 MANDATORY_IE_MISSING.
        let bad = r#"{"eecId":"eec1","ueId":"ue-1"}"#;
        let req = SbiRequest::post("/eees-eeccontextreloc/v1/eec-contexts")
            .with_header("Authorization", reloc_bearer(&sk, "k1"))
            .with_body(bad, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 400);
        assert!(resp
            .http
            .content
            .as_deref()
            .unwrap()
            .contains("MANDATORY_IE_MISSING"));

        // Query-form pull (T-EES side of the round trip) → 200 EECContext.
        let req =
            SbiRequest::get("/eees-eeccontextreloc/v1/eec-contexts?ees-id=ees-t&eec-cntx-id=c-1")
                .with_header("Authorization", reloc_bearer(&sk, "k1"));
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let pulled: services::EECContext =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(pulled.eec_id, "eec1");
        assert_eq!(pulled.cntx_id, "c-1");
        assert_eq!(pulled.ue_id.as_deref(), Some("msisdn-14155550001"));

        // Optional sess-cntxs filter narrows the returned sessCntxs.
        let filter = "%7B%22sessCntxs%22%3A%5B%7B%22easId%22%3A%22eas1.example.com%22%2C%22endPt%22%3A%7B%22fqdn%22%3A%22eas1.example.com%22%7D%7D%5D%7D";
        let req = SbiRequest::get(format!(
            "/eees-eeccontextreloc/v1/eec-contexts?ees-id=ees-t&eec-cntx-id=c-1&sess-cntxs={filter}"
        ))
        .with_header("Authorization", reloc_bearer(&sk, "k1"));
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let narrowed: services::EECContext =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let sess = narrowed.sess_cntxs.unwrap();
        assert_eq!(sess.sess_cntxs.len(), 1);
        assert_eq!(sess.sess_cntxs[0].eas_id, "eas1.example.com");

        // Pull without the REQUIRED query params → 400.
        let req = SbiRequest::get("/eees-eeccontextreloc/v1/eec-contexts")
            .with_header("Authorization", reloc_bearer(&sk, "k1"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);
        let req = SbiRequest::get("/eees-eeccontextreloc/v1/eec-contexts?ees-id=ees-t")
            .with_header("Authorization", reloc_bearer(&sk, "k1"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);

        // Unknown eec-cntx-id → 404.
        let req =
            SbiRequest::get("/eees-eeccontextreloc/v1/eec-contexts?ees-id=ees-t&eec-cntx-id=nope")
                .with_header("Authorization", reloc_bearer(&sk, "k1"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        // The OLD path-param pull form → 404 (no individual resource in the yaml).
        let req = SbiRequest::get("/eees-eeccontextreloc/v1/eec-contexts/c-1")
            .with_header("Authorization", reloc_bearer(&sk, "k1"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        // No token → 401.
        auth::clear_auth_jwks();
        let req = SbiRequest::post("/eees-eeccontextreloc/v1/eec-contexts")
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 401);

        auth::clear_auth_jwks();
    }

    /// D2: acrScenariosSelReq=true with EEC-declared acrScenarios → 200 with
    /// a non-empty EECContextPushRes.selAcrScenariosList and NO fabricated
    /// implReg; without scenarios → 204.
    #[test]
    fn test_eec_context_push_acr_scenario_selection() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // Selection requested + scenarios declared → 200.
        let body = r#"{
            "eesId":"ees-src",
            "eecCntx":{
                "eecId":"eec-sel","cntxId":"c-sel",
                "eecSrvContSupp":{"srvContSupp":true,"acrScenarios":["EEC_INITIATED","EEC_EXECUTED_VIA_SOURCE_EES"]}
            },
            "acrScenariosSelReq":true
        }"#;
        let req = SbiRequest::post("/eees-eeccontextreloc/v1/eec-contexts")
            .with_header("Authorization", reloc_bearer(&sk, "k1"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let res: EECContextPushRes =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let sel = res.sel_acr_scenarios_list.expect("selection returned");
        assert!(!sel.is_empty());
        assert!(sel.contains(&"EEC_INITIATED".to_string()));
        assert!(res.impl_reg.is_none(), "implReg is never fabricated");

        // Selection requested but the EEC declared no scenarios → 204.
        let body = r#"{
            "eesId":"ees-src",
            "eecCntx":{"eecId":"eec-nosel","cntxId":"c-nosel"},
            "acrScenariosSelReq":true
        }"#;
        let req = SbiRequest::post("/eees-eeccontextreloc/v1/eec-contexts")
            .with_header("Authorization", reloc_bearer(&sk, "k1"))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);

        auth::clear_auth_jwks();
    }

    /// D2: the percent-decoding query helper handles plain, encoded, empty and
    /// valueless parameters.
    #[test]
    fn test_parse_query_params_percent_decoding() {
        assert!(parse_query_params("/eec-contexts").is_empty());
        let p = parse_query_params("/eec-contexts?ees-id=ees-t&eec-cntx-id=c-1");
        assert_eq!(query_param(&p, "ees-id"), Some("ees-t"));
        assert_eq!(query_param(&p, "eec-cntx-id"), Some("c-1"));
        assert_eq!(query_param(&p, "missing"), None);

        // Percent-encoded value round-trips ({"a":"b c"}).
        let p = parse_query_params("/x?doc=%7B%22a%22%3A%22b%20c%22%7D");
        assert_eq!(query_param(&p, "doc"), Some(r#"{"a":"b c"}"#));

        // Valueless + empty pairs are tolerated; malformed escapes are kept
        // verbatim rather than dropped.
        let p = parse_query_params("/x?flag&&k=v%2");
        assert_eq!(query_param(&p, "flag"), Some(""));
        assert_eq!(query_param(&p, "k"), Some("v%2"));
    }

    /// D4 eees-acr-param: the spec custom op `POST /send-acrparamsinfo`
    /// (ACRParamsInfo) → 204 and merges the received tAsEndPoint/acrParams into
    /// the eecId-keyed ACR state. The reversed bespoke `/request-acr-params`
    /// query is gone (404) and the wrong-casing body 400s.
    #[test]
    fn test_acr_param_send_stores_state() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // Spec body: the consumer PUSHES ACR parameters TO the EES → 204.
        let body = r#"{
            "requestorId":"eas-s.example.com",
            "eecId":"eec-param-1",
            "acId":"ac1",
            "sAsEndPoint":{"fqdn":"s-as.edge.example.com"},
            "tAsEndPoint":{"fqdn":"t-as.edge.example.com"},
            "acrParams":{"predictExpTime":"2030-01-01T00:00:00Z"}
        }"#;
        let req = SbiRequest::post("/eees-acr-param/v1/send-acrparamsinfo")
            .with_header("Authorization", params_bearer(&sk, "k1"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 204);
        assert!(resp.http.content.as_deref().unwrap_or("").is_empty());

        // State assertion: acr_find(eecId) carries the received tAsEndPoint +
        // acrParams (keyed by eecId as the requestor identity).
        {
            let state = ees_self()
                .read()
                .unwrap()
                .acr_params_find("eec-param-1", "ac1")
                .expect("ACR state populated by send-acrparamsinfo");
            assert_eq!(
                state.t_eas_endpoint.and_then(|e| e.fqdn).as_deref(),
                Some("t-as.edge.example.com")
            );
            assert_eq!(
                state.s_eas_endpoint.and_then(|e| e.fqdn).as_deref(),
                Some("s-as.edge.example.com")
            );
            assert_eq!(
                state.acr_params.and_then(|p| p.predict_exp_time).as_deref(),
                Some("2030-01-01T00:00:00Z")
            );
        }

        // The reversed bespoke /request-acr-params query is gone → 404.
        let req = SbiRequest::post("/eees-acr-param/v1/request-acr-params")
            .with_header("Authorization", params_bearer(&sk, "k1"))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        // Wrong casing sEasEndpoint/tEasEndpoint (not sAsEndPoint) → 400.
        let bad = r#"{
            "requestorId":"eas-s.example.com",
            "eecId":"eec-param-1",
            "acId":"ac1",
            "sEasEndpoint":{"fqdn":"s-as.edge.example.com"},
            "tEasEndpoint":{"fqdn":"t-as.edge.example.com"},
            "acrParams":{}
        }"#;
        let req = SbiRequest::post("/eees-acr-param/v1/send-acrparamsinfo")
            .with_header("Authorization", params_bearer(&sk, "k1"))
            .with_body(bad, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);

        // No token → 401.
        auth::clear_auth_jwks();
        let req = SbiRequest::post("/eees-acr-param/v1/send-acrparamsinfo")
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 401);

        auth::clear_auth_jwks();
    }

    /// eesd-13: all new routes require OAuth2 (no token → 401).
    #[test]
    fn test_eesd13_routes_require_auth() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        auth::clear_auth_jwks();

        for path in [
            "/eees-cea/v1/declare",
            "/eees-appclientinformation/v1/subscriptions",
            "/eees-acrmgntevent/v1/subscriptions",
            "/eees-eeccontextreloc/v1/eec-contexts",
            "/eees-acr-param/v1/send-acrparamsinfo",
        ] {
            let req = SbiRequest::post(path);
            assert_eq!(
                block_on(ees_sbi_request_handler(req)).status,
                401,
                "expected 401 for {path}"
            );
        }
    }

    /// eesd-07: full EEC-triggered ACR flow through the router
    /// (Determine → Initiate → Declare) transitions state correctly.
    #[test]
    fn test_acr_full_eec_triggered_flow() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // #105: same application (flow-app) at two locations -- what a T-EAS is.
        register_eas_at(&sk, "flow-app", "flow-s.example.com", "VIDEO");
        register_eas_at(&sk, "flow-app", "flow-t.example.com", "VIDEO");

        // A single UE undergoes the relocation; all three ops key on its GPSI.
        let ue = "imsi-flow-1";

        have_eec("eec-flow", ue, "flow-app");

        // Step 1: Determine → 204 + DETERMINED.
        let det_body = r#"{
            "requestorId":"eec-flow",
            "sEasEndpoint":{"fqdn":"flow-s.example.com"},
            "ueId":"imsi-flow-1",
            "easId":"flow-app"
        }"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/determine")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(det_body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
        {
            let state = ees_self()
                .read()
                .unwrap()
                .acr_find(Some(ue), Some("eec-flow"));
            assert_eq!(state.unwrap().status, Some(acr::AcrStatus::Determined));
        }

        // Step 2: Initiate → 204 + INITIATED.
        let init_body = r#"{
            "requestorId":"eec-flow",
            "tEasEndpoint":{"fqdn":"flow-t.example.com"},
            "easNotifInd":true,
            "ueId":"imsi-flow-1"
        }"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/initiate")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(init_body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
        {
            let state = ees_self()
                .read()
                .unwrap()
                .acr_find(Some(ue), Some("eec-flow"));
            assert_eq!(state.unwrap().status, Some(acr::AcrStatus::Initiated));
        }

        // Step 3: Declare → 204 + COMPLETED.
        let decl_body = r#"{
            "ueId":"imsi-flow-1",
            "tEasId":"flow-t.example.com",
            "tEasEndpoint":{"fqdn":"flow-t.example.com"},
            "requestorId":"flow-app"
        }"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/declare")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(decl_body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
        {
            let state = ees_self()
                .read()
                .unwrap()
                .acr_find(Some(ue), Some("eec-flow"));
            assert_eq!(state.unwrap().status, Some(acr::AcrStatus::Completed));
        }

        auth::clear_auth_jwks();
    }

    // ---- D5: eees-acrevents (TS 24.558 §6.4) --------------------------------

    /// POST an acrevents subscription; assert 201 + `Location` and return the
    /// server-minted subscriptionId.
    /// Subscribes as the EEC of `body`, which is registered first if it is not.
    fn create_acrevents_ok(sk: &SigningKey, body: &str) -> String {
        let sub: serde_json::Value = serde_json::from_str(body).unwrap();
        let (eec, ue) = (sub["eecId"].as_str().unwrap(), sub["ueId"].as_str());
        let known = ees_self().read().unwrap().eec_list();
        if !known
            .iter()
            .any(|r| r.eec_id == eec && (ue.is_none() || r.ue_id.as_deref() == ue))
        {
            let reg = serde_json::json!({"eecId": eec, "ueId": ue});
            let reg = serde_json::from_value(reg).unwrap();
            ees_self().read().unwrap().eec_register(reg, None).unwrap();
        }
        let req = SbiRequest::post("/eees-acrevents/v1/subscriptions")
            .with_header("Authorization", bearer(sk, "k1", "eees-acrevents"))
            .with_body(body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 201, "acrevents create should be 201");
        let loc = resp.http.get_header("location").cloned().unwrap();
        assert!(loc.starts_with(ACREVENTS_SUBSCRIPTIONS_PATH));
        loc.rsplit('/').next().unwrap().to_string()
    }

    fn delete_acrevents(sk: &SigningKey, id: &str) {
        let req = SbiRequest::delete(format!("/eees-acrevents/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(sk, "k1", "eees-acrevents"));
        let _ = block_on(ees_sbi_request_handler(req));
    }

    /// D5: POST → 201 + Location; GET (undefined) → 405; PUT full-replace →
    /// 200; PATCH merge (notificationDestination) → 200 with eecId preserved;
    /// DELETE → 204; second DELETE → 404.
    #[test]
    fn test_acrevents_subscription_crud() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        let body = r#"{
            "eecId":"eec-crud",
            "easIds":["eas-a.example.com"],
            "eventIds":"TARGET_INFORMATION",
            "notificationDestination":"http://eec/acr-cb"
        }"#;
        let id = create_acrevents_ok(&sk, body);

        // GET is not defined on the individual resource → 405.
        let req = SbiRequest::get(format!("/eees-acrevents/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrevents"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 405);
        // GET is not defined on the collection either → 405.
        let req = SbiRequest::get("/eees-acrevents/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrevents"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 405);

        // PUT full-replace → 200 (new eventIds + notificationDestination).
        let replace = r#"{
            "eecId":"eec-crud",
            "easIds":["eas-a.example.com","eas-b.example.com"],
            "eventIds":"ACR_COMPLETE",
            "notificationDestination":"http://eec/acr-cb2"
        }"#;
        let req = SbiRequest::put(format!("/eees-acrevents/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrevents"))
            .with_body(replace, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let updated: ACREventsSubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(updated.event_ids, "ACR_COMPLETE");
        assert_eq!(updated.notification_destination, "http://eec/acr-cb2");
        // The wire body never carries a server id.
        let wire: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(wire.get("subscriptionId").is_none());

        // PATCH merge changing only notificationDestination → 200; eecId preserved.
        let patch = r#"{"notificationDestination":"http://eec/acr-cb3"}"#;
        let req = SbiRequest::patch(format!("/eees-acrevents/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrevents"))
            .with_body(patch, "application/merge-patch+json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let merged: ACREventsSubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(merged.notification_destination, "http://eec/acr-cb3");
        assert_eq!(merged.eec_id, "eec-crud");
        assert_eq!(merged.event_ids, "ACR_COMPLETE");

        // An immutable eecId in a PATCH document is ignored (not patchable).
        let patch = r#"{"eecId":"attacker","notificationDestination":"http://eec/acr-cb4"}"#;
        let req = SbiRequest::patch(format!("/eees-acrevents/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrevents"))
            .with_body(patch, "application/merge-patch+json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let merged: ACREventsSubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(merged.eec_id, "eec-crud", "eecId change ignored by merge");

        // DELETE → 204; second DELETE → 404.
        let req = SbiRequest::delete(format!("/eees-acrevents/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrevents"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
        let req = SbiRequest::delete(format!("/eees-acrevents/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", "eees-acrevents"));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        auth::clear_auth_jwks();
    }

    /// D5 fail-closed: each of the 4 required IEs missing → 400
    /// MANDATORY_IE_MISSING; empty easIds → 400.
    #[test]
    fn test_acrevents_create_missing_ie_400() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        let bad_bodies = [
            // missing eecId
            r#"{"easIds":["e"],"eventIds":"ACR_COMPLETE","notificationDestination":"http://cb"}"#,
            // missing easIds
            r#"{"eecId":"eec","eventIds":"ACR_COMPLETE","notificationDestination":"http://cb"}"#,
            // missing eventIds
            r#"{"eecId":"eec","easIds":["e"],"notificationDestination":"http://cb"}"#,
            // missing notificationDestination
            r#"{"eecId":"eec","easIds":["e"],"eventIds":"ACR_COMPLETE"}"#,
            // empty easIds array (minItems 1)
            r#"{"eecId":"eec","easIds":[],"eventIds":"ACR_COMPLETE","notificationDestination":"http://cb"}"#,
        ];
        for body in bad_bodies {
            let req = SbiRequest::post("/eees-acrevents/v1/subscriptions")
                .with_header("Authorization", bearer(&sk, "k1", "eees-acrevents"))
                .with_body(body, "application/json");
            let resp = block_on(ees_sbi_request_handler(req));
            assert_eq!(resp.status, 400, "must reject: {body}");
            let pd: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            assert_eq!(pd["cause"], "MANDATORY_IE_MISSING");
        }

        auth::clear_auth_jwks();
    }

    /// D5: a valid token whose scope is not `eees-acrevents` → 403.
    #[test]
    fn test_acrevents_wrong_scope_403() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let body = r#"{"eecId":"e","easIds":["a"],"eventIds":"ACR_COMPLETE","notificationDestination":"http://cb"}"#;
        let req = SbiRequest::post("/eees-acrevents/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 403);
        auth::clear_auth_jwks();
    }

    /// D5 strict-peer (in-process, notifier stubbed to the queue per D6-defer):
    /// after `Determine` selects a T-EAS, EXACTLY ONE `ACRInfoNotification` is
    /// delivered — eventId TARGET_INFORMATION with a populated
    /// trgtInfo.trgetEASInfo — while the Determine handler itself still returns
    /// a bodyless 204 (the T-EAS is delivered ONLY via the notification).
    #[test]
    fn test_acrevents_target_information_emission() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        // Isolate the queue from any prior test.
        let _ = notifier::notifier().drain();

        // #105: same application (d5-app) at two locations -- what a T-EAS is.
        register_eas_at(&sk, "d5-app", "d5-s.example.com", "VIDEO");
        register_eas_at(&sk, "d5-app", "d5-t.example.com", "VIDEO");

        have_eec("eec-d5", "imsi-d5-1", "d5-app");
        let sub_body = r#"{
            "eecId":"eec-d5",
            "easIds":["d5-app"],
            "eventIds":"TARGET_INFORMATION",
            "notificationDestination":"http://eec-d5/acr-cb",
            "ueId":"imsi-d5-1"
        }"#;
        let id = create_acrevents_ok(&sk, sub_body);

        let det_body = r#"{
            "requestorId":"eec-d5",
            "sEasEndpoint":{"fqdn":"d5-s.example.com"},
            "ueId":"imsi-d5-1",
            "easId":"d5-app"
        }"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/determine")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(det_body, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        // Determine still returns a bodyless 204.
        assert_eq!(resp.status, 204);
        assert!(resp.http.content.is_none());

        // Exactly one notification for THIS subscription was delivered.
        let mine: Vec<notifier::QueuedNotification> = notifier::notifier()
            .drain()
            .into_iter()
            .filter(|q| q.body["subId"] == id)
            .collect();
        assert_eq!(mine.len(), 1, "exactly one TARGET_INFORMATION notification");
        let q = &mine[0];
        assert_eq!(q.callback_uri, "http://eec-d5/acr-cb");
        assert_eq!(q.kind, "ACRInfoNotification");
        // The body deserializes as a spec ACRInfoNotification.
        let notif: ACRInfoNotification = serde_json::from_value(q.body.clone()).unwrap();
        assert_eq!(notif.sub_id, id);
        assert_eq!(notif.eas_id, "d5-app");
        assert_eq!(notif.event_id, "TARGET_INFORMATION");
        // The T-EAS is delivered in trgtInfo.trgetEASInfo (populated, not S-EAS).
        let t_eas = notif
            .trgt_info
            .as_ref()
            .and_then(|t| t.trget_eas_info.as_ref())
            .expect("trgtInfo.trgetEASInfo populated");
        assert!(!t_eas.eas.eas_id.is_empty());
        // #105 FLIP: asserted the target's easId DIFFERED. A T-EAS serves the SAME
        // application at a different location, so the endpoint is what differs.
        assert_eq!(t_eas.eas.eas_id, "d5-app");

        delete_acrevents(&sk, &id);
        auth::clear_auth_jwks();
    }

    /// D5: after `Declare` completes, an `ACR_COMPLETE` notification with
    /// acrStatus.tEasEndpoint is delivered to a matching subscriber.
    #[test]
    fn test_acrevents_acr_complete_emission() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let _ = notifier::notifier().drain();

        register_eas(&sk, "d5c-t.example.com", "VIDEO");
        have_eec("eec-d5c", "imsi-d5c-1", "d5c-t.example.com");
        let sub_body = r#"{
            "eecId":"eec-d5c",
            "easIds":["d5c-t.example.com"],
            "eventIds":"ACR_COMPLETE",
            "notificationDestination":"http://eec-d5c/acr-cb",
            "ueId":"imsi-d5c-1"
        }"#;
        let id = create_acrevents_ok(&sk, sub_body);

        // The S-EAS declares; the subscription matches by the UE.
        let decl_body = r#"{
            "ueId":"imsi-d5c-1",
            "tEasId":"d5c-t.example.com",
            "tEasEndpoint":{"fqdn":"d5c-t.edge.example.com"},
            "requestorId":"d5c-t.example.com"
        }"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/declare")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(decl_body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);

        let mine: Vec<notifier::QueuedNotification> = notifier::notifier()
            .drain()
            .into_iter()
            .filter(|q| q.body["subId"] == id)
            .collect();
        assert_eq!(mine.len(), 1, "exactly one ACR_COMPLETE notification");
        let notif: ACRInfoNotification = serde_json::from_value(mine[0].body.clone()).unwrap();
        assert_eq!(notif.event_id, "ACR_COMPLETE");
        assert_eq!(notif.eas_id, "d5c-t.example.com");
        let status = notif.acr_status.expect("acrStatus present");
        assert!(status.acr_res);
        assert_eq!(
            status.t_eas_endpoint.fqdn.as_deref(),
            Some("d5c-t.edge.example.com")
        );

        delete_acrevents(&sk, &id);
        auth::clear_auth_jwks();
    }

    /// D5 falsifiable negative: with NO matching subscription, Determine still
    /// returns 204 and ZERO notifications are delivered.
    #[test]
    fn test_acrevents_no_subscription_no_notification() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let _ = notifier::notifier().drain();

        // Unique easIds not referenced by any subscription.
        // #105: same application (d5neg-app) at two locations -- what a T-EAS is.
        register_eas_at(&sk, "d5neg-app", "d5neg-s.example.com", "VIDEO");
        register_eas_at(&sk, "d5neg-app", "d5neg-t.example.com", "VIDEO");

        have_eec("eec-d5neg", "imsi-d5neg-1", "d5neg-app");
        let det_body = r#"{
            "requestorId":"eec-d5neg",
            "sEasEndpoint":{"fqdn":"d5neg-s.example.com"},
            "ueId":"imsi-d5neg-1",
            "easId":"d5neg-app"
        }"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/determine")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(det_body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);

        let fired: Vec<notifier::QueuedNotification> = notifier::notifier()
            .drain()
            .into_iter()
            .filter(|q| {
                q.callback_uri == "http://eec-d5neg/acr-cb"
                    || q.body["easId"] == "d5neg-s.example.com"
            })
            .collect();
        assert!(fired.is_empty(), "no subscription ⇒ no notification");

        auth::clear_auth_jwks();
    }

    /// D5: `requestTestNotification=true` at create → an immediate test
    /// `ACRInfoNotification` is enqueued to the subscriber.
    #[test]
    fn test_acrevents_request_test_notification() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let _ = notifier::notifier().drain();

        let sub_body = r#"{
            "eecId":"eec-d5t",
            "easIds":["d5t.example.com"],
            "eventIds":"TARGET_INFORMATION",
            "notificationDestination":"http://eec-d5t/acr-cb",
            "requestTestNotification":true
        }"#;
        let id = create_acrevents_ok(&sk, sub_body);

        let mine: Vec<notifier::QueuedNotification> = notifier::notifier()
            .drain()
            .into_iter()
            .filter(|q| q.body["subId"] == id)
            .collect();
        assert_eq!(
            mine.len(),
            1,
            "requestTestNotification ⇒ one test notification"
        );
        assert_eq!(mine[0].callback_uri, "http://eec-d5t/acr-cb");
        let notif: ACRInfoNotification = serde_json::from_value(mine[0].body.clone()).unwrap();
        assert_eq!(notif.sub_id, id);
        assert_eq!(notif.event_id, "TARGET_INFORMATION");

        delete_acrevents(&sk, &id);
        auth::clear_auth_jwks();
    }

    // ─── #106: the five previously-unrouted capability APIs ─────────────────

    /// #106 acceptance: **no** capability API answers 404 any more.
    ///
    /// One test over all five roots, because the defect was uniform — no dispatch
    /// arm at all — and the property to pin is uniform too: a request against a
    /// path the spec defines must get a spec answer. `assert_ne!(404)` is the
    /// weakest form of that, so each row also names the status it must actually
    /// return.
    #[test]
    fn test_capability_apis_are_routed_and_never_404() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // (path, scope, body, expected status)
        let cases: &[(&str, &str, &str, u16)] = &[
            // Served locally: an announcement is accepted with no body.
            (
                "/eees-easinfoprov/v1/declare",
                auth::SCOPE_EASINFOPROV,
                r#"{"eecId":"eec-1","reqType":"ACR_SCENARIO_SELECTION_ANNOUNCEMENT"}"#,
                204,
            ),
            // 501: needs the CN UE-ID leg (identified by IP only).
            (
                "/eees-ueidentifier/v1/get",
                auth::SCOPE_UEIDENTIFIER,
                r#"{"ipAddr":{"ipv4Addr":"10.0.0.1"}}"#,
                501,
            ),
            (
                "/eees-ueidentifier/v1/fetch",
                auth::SCOPE_UEIDENTIFIER,
                r#"{"ipAddr":{"ipv4Addr":"10.0.0.1"}}"#,
                501,
            ),
            // 501: no UE location source.
            (
                "/eees-uelocation/v1/fetch",
                auth::SCOPE_UELOCATION,
                r#"{"easId":"eas1"}"#,
                501,
            ),
            (
                "/eees-uelocation/v1/subscriptions",
                auth::SCOPE_UELOCATION,
                r#"{"easId":"eas1","notificationDestination":"http://eas/cb"}"#,
                501,
            ),
            // 501: no NEF AsSessionWithQoS leg.
            (
                "/eees-session-with-qos/v1/sessions",
                auth::SCOPE_SESSION_WITH_QOS,
                r#"{"easId":"eas1"}"#,
                501,
            ),
            // 501: no NEF/PCF-AF traffic-influence leg.
            (
                "/eees-tie/v1/instances",
                auth::SCOPE_TIE,
                r#"{"easId":"eas1"}"#,
                501,
            ),
        ];

        for (path, scope, body, expected) in cases {
            let req = SbiRequest::post(*path)
                .with_header("Authorization", bearer(&sk, "k1", scope))
                .with_body(*body, "application/json");
            let resp = block_on(ees_sbi_request_handler(req));
            assert_ne!(
                resp.status, 404,
                "{path} must be routed; 404 is the #106 defect"
            );
            assert_eq!(
                resp.status, *expected,
                "{path} must answer {expected}, got {}",
                resp.status
            );
            // Every 501 must say WHY, so an operator is not left guessing.
            if *expected == 501 {
                let problem: nextgcore_sbi::message::ProblemDetails =
                    serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}"))
                        .expect("a 501 must carry ProblemDetails");
                assert_eq!(problem.cause.as_deref(), Some("NOT_IMPLEMENTED"));
                assert!(
                    problem
                        .detail
                        .as_deref()
                        .is_some_and(|d| d.contains("not implemented")),
                    "the 501 detail must name the missing capability: {problem:?}"
                );
            }
        }
        auth::clear_auth_jwks();
    }

    /// #106: `eees-easinfoprov` answers the ACR-scenario-selection request from
    /// this EES's real capability set, and refuses a request naming only
    /// scenarios it cannot execute rather than returning an empty selection.
    #[test]
    fn test_eas_info_prov_selects_acr_scenarios() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        let post = |body: &str| {
            let req = SbiRequest::post("/eees-easinfoprov/v1/declare")
                .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EASINFOPROV))
                .with_body(body.to_string(), "application/json");
            block_on(ees_sbi_request_handler(req))
        };

        // A supported scenario is selected and echoed back.
        let resp = post(
            r#"{"reqType":"ACR_SCENARIO_SELECTION_REQUEST",
                "selAcrScenarios":["SOURCE_EAS_DECIDED","SOURCE_EES_EXECUTED"]}"#,
        );
        assert_eq!(resp.status, 200);
        let body: capabilities::EasInfoProvResp =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            body.sel_acr_scenario_list.as_deref(),
            Some(&["SOURCE_EAS_DECIDED".to_string()][..]),
            "the unsupported SOURCE_EES_EXECUTED must be dropped, not echoed"
        );

        // Only-unsupported: 404, not a 200 with an empty list.
        let resp = post(
            r#"{"reqType":"ACR_SCENARIO_SELECTION_REQUEST","selAcrScenarios":["SOURCE_EES_EXECUTED"]}"#,
        );
        assert_eq!(
            resp.status, 404,
            "an empty selection must not be dressed up as success"
        );
        auth::clear_auth_jwks();
    }

    /// #106: `EAS_SELECTION` returns the profile of a registered EAS, and 404 for
    /// one that never registered here.
    #[test]
    fn test_eas_info_prov_eas_selection() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // Register an EAS so there is something to select.
        let reg = SbiRequest::post("/eees-easregistration/v1/registrations")
            .with_header(
                "Authorization",
                bearer(&sk, "k1", auth::SCOPE_EASREGISTRATION),
            )
            .with_body(
                r#"{"easProf":{"easId":"eas1.example.com","endPt":{"fqdn":"eas1.example.com"}}}"#,
                "application/json",
            );
        assert_eq!(block_on(ees_sbi_request_handler(reg)).status, 201);

        let post = |body: &str| {
            let req = SbiRequest::post("/eees-easinfoprov/v1/declare")
                .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EASINFOPROV))
                .with_body(body.to_string(), "application/json");
            block_on(ees_sbi_request_handler(req))
        };

        let resp = post(r#"{"reqType":"EAS_SELECTION","selEasIds":["eas1.example.com"]}"#);
        assert_eq!(resp.status, 200);
        let body: capabilities::EasInfoProvResp =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let eas = body
            .inst_eas_info
            .and_then(|i| i.eas)
            .expect("the registered EAS profile is returned");
        assert_eq!(eas.eas_id, "eas1.example.com");

        // An EAS that never registered here.
        let resp = post(r#"{"reqType":"EAS_SELECTION","selEasIds":["ghost.example.com"]}"#);
        assert_eq!(resp.status, 404);
        auth::clear_auth_jwks();
    }

    /// #106: `eees-ueidentifier` returns an `edgeUeId` for a UE this EES serves,
    /// stable across calls, and 404 for a GPSI no EEC registered.
    #[test]
    fn test_ue_identifier_resolves_a_known_ue() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        register_eas(&sk, "eas1.example.com", "V2X");

        // An EEC registers, carrying the UE's GPSI and the EAS it uses.
        have_eec("eec-ueid-106", "msisdn-491701234567", "eas1.example.com");
        let dev = |set: bool| {
            let key = edge_ue_id::EdgeUeIdKey::from_root(&serde_yaml::Value::Null, !set);
            edge_ue_id::set_key(key.unwrap());
        };

        let fetch = || {
            let req = SbiRequest::post("/eees-ueidentifier/v1/fetch")
                .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_UEIDENTIFIER))
                .with_body(
                    r#"{"ueId":"msisdn-491701234567","easIds":["eas1.example.com"]}"#,
                    "application/json",
                );
            block_on(ees_sbi_request_handler(req))
        };

        // #3041: no secret, no identifier.
        dev(false);
        assert_eq!(fetch().status, 501);
        dev(true);

        let resp = fetch();
        assert_eq!(resp.status, 200);
        let info: capabilities::UeIdInfo =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(info.ue_ids.len(), 1);
        let first = info.ue_ids[0].edge_ue_id.clone().expect("an edgeUeId");
        assert!(
            !first.contains("491701234567"),
            "the GPSI must not leak into the identifier: {first}"
        );
        assert_eq!(info.ue_ids[0].eas_id.as_deref(), Some("eas1.example.com"));

        // Stable across calls, so an EAS can use it as a key.
        let again: capabilities::UeIdInfo =
            serde_json::from_str(fetch().http.content.as_deref().unwrap()).unwrap();
        assert_eq!(again.ue_ids[0].edge_ue_id.as_deref(), Some(first.as_str()));

        // A GPSI no EEC registered: 404, not an invented identifier.
        let req = SbiRequest::post("/eees-ueidentifier/v1/get")
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_UEIDENTIFIER))
            .with_body(
                r#"{"ueId":"msisdn-000000000000","requestorId":"eas1.example.com"}"#,
                "application/json",
            );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        // Neither ueId nor ipAddr: 400 (the schema's anyOf).
        let req = SbiRequest::post("/eees-ueidentifier/v1/get")
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_UEIDENTIFIER))
            .with_body(r#"{"requestorId":"eas1.example.com"}"#, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);
        auth::clear_auth_jwks();
    }

    /// #106 acceptance: the EEL-managed ACR ACT status subscription resource —
    /// create, list and read, per `TS29558_Eees_EELManagedACR.yaml`.
    #[test]
    fn test_act_status_subscription_lifecycle() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        // Create: 201 + Location.
        let req = SbiRequest::post("/eees-eel-acr/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EEL_ACR))
            .with_body(
                r#"{"easId":"eas1.example.com","notificationUri":"http://eas/cb"}"#,
                "application/json",
            );
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 201);
        let loc = resp.http.get_header("location").cloned().unwrap();
        assert!(loc.starts_with(EEL_ACR_SUBSCRIPTIONS_PATH), "got {loc}");
        let id = loc.rsplit('/').next().unwrap().to_string();
        let created: acr::ACTStatusSubsc =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(created.eas_id, "eas1.example.com");

        // Read the individual resource.
        let req = SbiRequest::get(format!("/eees-eel-acr/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EEL_ACR));
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let read: acr::ACTStatusSubsc =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(read, created);

        // List the collection: a bare array, per the yaml.
        let req = SbiRequest::get("/eees-eel-acr/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EEL_ACR));
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let list: Vec<acr::ACTStatusSubsc> =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        // Presence, not an exact count: the EES context is process-global and
        // shared with sibling tests (which the GLOBAL_STATE_TEST_LOCK serialises
        // but does not isolate), so a count assertion here fails whenever another
        // test creates a subscription -- a property of the harness, not of this
        // API. Asserting the created resource is in the list is what this test is
        // actually about.
        assert!(
            list.contains(&created),
            "the created subscription must appear in the collection, got {list:?}"
        );

        // Unknown id: 404.
        let req = SbiRequest::get("/eees-eel-acr/v1/subscriptions/no-such-id")
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EEL_ACR));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 404);

        // A missing mandatory IE is refused.
        let req = SbiRequest::post("/eees-eel-acr/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EEL_ACR))
            .with_body(r#"{"easId":"eas1.example.com"}"#, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);
        // ...including a present-but-empty one, which serde accepts.
        let req = SbiRequest::post("/eees-eel-acr/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EEL_ACR))
            .with_body(
                r#"{"easId":"eas1.example.com","notificationUri":""}"#,
                "application/json",
            );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);

        // The yaml defines only GET on the individual resource.
        let req = SbiRequest::delete(format!("/eees-eel-acr/v1/subscriptions/{id}"))
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EEL_ACR));
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 405);
        auth::clear_auth_jwks();
    }

    /// #106: an ACR status update reaching a terminal ACT outcome produces an
    /// `ACTStatusNotif` **through the router**, and an in-progress one produces
    /// nothing.
    ///
    /// Added after a revert exposed the hole: with the terminal-state gate in
    /// `handle_acr_status_update` replaced by `None`, the whole suite still
    /// passed. The context-level test covers `notify_act_status_subscribers` and
    /// says nothing about whether any handler calls it — "the helper is tested and
    /// the wiring is not".
    ///
    /// Uses an `easId` and callback URI unique to this test. The EES context is
    /// process-global, so a sibling test's subscription for a shared `easId` would
    /// be notified too and the count would depend on test order — which is how
    /// this test failed on its first run.
    #[test]
    fn test_act_status_notification_fires_from_a_status_update() {
        use notifier::Notifier;

        const EAS: &str = "eas-act-notify-test.example.com";
        const CB: &str = "http://eas-act-notify-test/cb";

        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let n = std::sync::Arc::new(notifier::QueueNotifier::default());
        notifier::set_notifier(n.clone());
        let _ = n.drain();

        // #2319: the ACR the ACT results report on (UE + T-EAS endpoint).
        register_eas_at(&sk, EAS, "s.act-notify", "V2X"); // the reporter (R5-M3)
        have_eec("eec-act-notify", "msisdn-act-notify", EAS);
        let init = r#"{"requestorId":"eec-act-notify","tEasEndpoint":{"fqdn":"t.act-notify"},
            "easNotifInd":true,"ueId":"msisdn-act-notify"}"#;
        let req = SbiRequest::post("/eees-appctxtreloc/v1/initiate")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(init, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
        const RESULT: &str = r#""ueId":"msisdn-act-notify","easEndPoint":{"fqdn":"t.act-notify"}"#;

        // Subscribe for ACT status on this EAS.
        let req = SbiRequest::post("/eees-eel-acr/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EEL_ACR))
            .with_body(
                format!(r#"{{"easId":"{EAS}","notificationUri":"{CB}"}}"#),
                "application/json",
            );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 201);
        let _ = n.drain();

        let status_update = |body: String| {
            let req = SbiRequest::post("/eees-acrstatus-update/v1/request-acrupdate")
                .with_header(
                    "Authorization",
                    bearer(&sk, "k1", auth::SCOPE_ACRSTATUS_UPDATE),
                )
                .with_body(body, "application/json");
            block_on(ees_sbi_request_handler(req))
        };
        // Only this test's own callback, so a sibling subscription cannot
        // contribute to the count.
        let mine = |n: &notifier::QueueNotifier| -> Vec<notifier::QueuedNotification> {
            n.drain()
                .into_iter()
                .filter(|q| q.kind == "ACTStatusNotif" && q.callback_uri.starts_with(CB))
                .collect()
        };

        // An update carrying no ACT result is in-progress: nothing to report.
        // (Its EDGE-3 part names no subscription this EES holds: 200, FAILED.)
        assert_eq!(
            status_update(format!(r#"{{"easId":"{EAS}","e3SubscIds":["sub-1"]}}"#)).status,
            200
        );
        assert!(
            mine(&n).is_empty(),
            "an in-progress ACR has no ACTResult to report"
        );

        // A successful ACT fires exactly one notification.
        assert_eq!(
            status_update(format!(
                r#"{{"easId":"{EAS}","actResultInfo":{{"actResult":"SUCCESSFUL",{RESULT}}}}}"#
            ))
            .status,
            204
        );
        let acts = mine(&n);
        assert_eq!(acts.len(), 1, "exactly one ACTStatusNotif, got {acts:?}");
        assert_eq!(acts[0].callback_uri, format!("{CB}/act-status"));
        let notif: acr::ACTStatusNotif = serde_json::from_value(acts[0].body.clone()).unwrap();
        assert_eq!(notif.act_status, "SUCCESSFUL");

        // R1 m3: the ACR has its result; a repeat (or a conflicting later
        // result) is answered 204 and notified to nobody.
        assert_eq!(
            status_update(format!(
                r#"{{"easId":"{EAS}","actResultInfo":{{"actResult":"FAILED",{RESULT}}}}}"#
            ))
            .status,
            204
        );
        assert!(mine(&n).is_empty(), "the first terminal result stands");

        // A failed ACT of a new ACR reports FAILED, not SUCCESSFUL.
        let req = SbiRequest::post("/eees-appctxtreloc/v1/initiate")
            .with_header("Authorization", bearer(&sk, "k1", "eees-appctxtreloc"))
            .with_body(init, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
        assert_eq!(
            status_update(format!(
                r#"{{"easId":"{EAS}","actResultInfo":{{"actResult":"FAILED",{RESULT}}}}}"#
            ))
            .status,
            204
        );
        let acts = mine(&n);
        assert_eq!(acts.len(), 1);
        let notif: acr::ACTStatusNotif = serde_json::from_value(acts[0].body.clone()).unwrap();
        assert_eq!(
            notif.act_status, "FAILED",
            "a failed ACT must not be reported as successful"
        );

        notifier::set_notifier(std::sync::Arc::new(notifier::QueueNotifier::default()));
        auth::clear_auth_jwks();
    }

    /// #106 acceptance, end to end through the router: an AppClientInformation
    /// subscription created over SBI, then an EEC registration over SBI, produces
    /// exactly one `ACInfoNotification` from the PRODUCTION path.
    ///
    /// Distinct from the context-level test: this one proves the wiring in
    /// `handle_eec_register` calls the notifier at all. A context test passes
    /// whether or not the handler is wired — the mistake this repo has recorded
    /// twice as "the helper is tested and the wiring is not".
    #[test]
    fn test_acinfo_notification_fires_through_the_router() {
        use notifier::Notifier;

        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        register_eas(&sk, "eas1.example.com", "V2X");
        let n = std::sync::Arc::new(notifier::QueueNotifier::default());
        notifier::set_notifier(n.clone());
        let _ = n.drain();

        // Subscribe for AC information about "ac-1".
        let req = SbiRequest::post("/eees-appclientinformation/v1/subscriptions")
            .with_header(
                "Authorization",
                bearer(&sk, "k1", auth::SCOPE_APPCLIENTINFORMATION),
            )
            .with_body(
                r#"{"easId":"eas1.example.com","notificationDestination":"http://eas/ac-info",
                    "acFltrs":[{"acIdsList":["ac-1"]}]}"#,
                "application/json",
            );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 201);
        let _ = n.drain();

        // Register an EEC serving that AC.
        let req = SbiRequest::post("/eees-eecregistration/v1/registrations")
            .with_header(
                "Authorization",
                bearer(&sk, "k1", auth::SCOPE_EECREGISTRATION),
            )
            .with_body(
                r#"{"eecId":"eec-1","ueId":"msisdn-1",
                    "acProfs":[{"acId":"ac-1","eass":[{"easId":"eas1.example.com"}]}]}"#,
                "application/json",
            );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 201);

        let queued = n.drain();
        let ac_infos: Vec<_> = queued
            .iter()
            .filter(|q| q.kind == "ACInfoNotification")
            .collect();
        assert_eq!(
            ac_infos.len(),
            1,
            "the registration must produce exactly one ACInfoNotification, got {queued:?}"
        );
        assert_eq!(ac_infos[0].callback_uri, "http://eas/ac-info");

        notifier::set_notifier(std::sync::Arc::new(notifier::QueueNotifier::default()));
        auth::clear_auth_jwks();
    }

    // ---- #2317: EAS discovery notifications honour easEventType and every
    // registration trigger (TS 23.558 §8.5.2.3.3, TS 24.558 §5.3.2.3) ---------

    /// One #2317 test's view of the EES: the router, a queue notifier, and
    /// helpers that drive the EAS registration and discovery subscription APIs
    /// with real JSON bodies.
    struct DiscRig {
        sk: SigningKey,
        n: std::sync::Arc<notifier::QueueNotifier>,
    }

    impl DiscRig {
        fn new() -> Self {
            ees_context_init(512);
            let sk = signing_key();
            auth::set_auth_jwks(jwks_for(&sk, "k1"));
            let n = std::sync::Arc::new(notifier::QueueNotifier::default());
            notifier::set_notifier(n.clone());
            let _ = notifier::Notifier::drain(&*n);
            DiscRig { sk, n }
        }

        fn send(&self, req: SbiRequest, scope: &str) -> SbiResponse {
            let req = req.with_header("Authorization", bearer(&self.sk, "k1", scope));
            block_on(ees_sbi_request_handler(req))
        }

        /// POST a discovery subscription; returns the response.
        fn subscribe(&self, body: &str) -> SbiResponse {
            self.send(
                SbiRequest::post("/eees-easdiscovery/v1/subscriptions")
                    .with_body(body, "application/json"),
                auth::SCOPE_EASDISCOVERY,
            )
        }

        /// POST an `EASRegistration`; returns its `registrationId`.
        fn register(&self, body: &str) -> String {
            let resp = self.send(
                SbiRequest::post("/eees-easregistration/v1/registrations")
                    .with_body(body, "application/json"),
                auth::SCOPE_EASREGISTRATION,
            );
            assert_eq!(resp.status, 201, "{:?}", resp.http.content);
            let loc = resp.http.get_header("location").cloned().unwrap();
            loc.rsplit('/').next().unwrap().to_string()
        }

        fn put(&self, id: &str, body: &str) {
            let resp = self.send(
                SbiRequest::put(format!("/eees-easregistration/v1/registrations/{id}"))
                    .with_body(body, "application/json"),
                auth::SCOPE_EASREGISTRATION,
            );
            assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        }

        fn patch(&self, id: &str, body: &str) {
            let resp = self.send(
                SbiRequest::patch(format!("/eees-easregistration/v1/registrations/{id}"))
                    .with_body(body, "application/merge-patch+json"),
                auth::SCOPE_EASREGISTRATION,
            );
            assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        }

        fn delete(&self, id: &str) {
            let resp = self.send(
                SbiRequest::delete(format!("/eees-easregistration/v1/registrations/{id}")),
                auth::SCOPE_EASREGISTRATION,
            );
            assert_eq!(resp.status, 204);
        }

        /// The discovery notifications queued for callbacks under `cb`, drained.
        fn notifs(&self, cb: &str) -> Vec<(String, types::EasDiscoveryNotification)> {
            notifier::Notifier::drain(&*self.n)
                .into_iter()
                .filter(|q| q.kind == "EasDiscoveryNotification" && q.callback_uri.starts_with(cb))
                .map(|q| (q.callback_uri, serde_json::from_value(q.body).unwrap()))
                .collect()
        }
    }

    impl Drop for DiscRig {
        fn drop(&mut self) {
            notifier::set_notifier(std::sync::Arc::new(notifier::QueueNotifier::default()));
            auth::clear_auth_jwks();
        }
    }

    /// #2317: each subscription is notified of the event type it subscribed to,
    /// and the notification reports that type. An `EAS_DYNAMIC_INFO_CHANGE`
    /// subscriber watching the endpoint hears of the endpoint move and nothing
    /// else; the `EAS_AVAILABILITY_CHANGE` subscriber hears of the registration
    /// and the deregistration, the latter as `statusVal` `DISABLED`.
    ///
    /// REVERT-VERIFIED: with `notify_discovery_subscribers` reporting
    /// `EAS_AVAILABILITY_CHANGE` to every subscriber whose filter matches (the
    /// old body), the registration also reaches the dynamic-info subscriber and
    /// the first assertion fails.
    #[test]
    fn a_discovery_notification_honours_the_subscribed_event_type_2317() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rig = DiscRig::new();
        const EAS: &str = "eas-2317-evt.example.com";
        const CB: &str = "http://eec-2317-evt/";

        let avail = rig.subscribe(&format!(
            r#"{{"eecId":"eec-2317-evt","easEventType":"EAS_AVAILABILITY_CHANGE",
                "notificationDestination":"{CB}avail",
                "easDiscoveryFilter":{{"easChars":[{{"easId":"{EAS}"}}]}}}}"#
        ));
        assert_eq!(avail.status, 201);
        let dynamic = rig.subscribe(&format!(
            r#"{{"eecId":"eec-2317-evt","easEventType":"EAS_DYNAMIC_INFO_CHANGE",
                "notificationDestination":"{CB}dyn",
                "easDynInfoFilter":{{"dynInfoFilter":[{{"eecId":"{EAS}","easPt":true}}]}}}}"#
        ));
        assert_eq!(dynamic.status, 201);

        // Registration: an availability event, not a dynamic-info one.
        let id = rig.register(&format!(
            r#"{{"easProf":{{"easId":"{EAS}","endPt":{{"fqdn":"a.{EAS}"}}}}}}"#
        ));
        let got = rig.notifs(CB);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, format!("{CB}avail"));
        assert_eq!(got[0].1.event_type, "EAS_AVAILABILITY_CHANGE");
        assert_eq!(got[0].1.discovered_eas[0].eas.eas_id, EAS);

        // The endpoint moves: a dynamic-info event (easPt), not an availability one.
        rig.put(
            &id,
            &format!(r#"{{"easProf":{{"easId":"{EAS}","endPt":{{"fqdn":"b.{EAS}"}}}}}}"#),
        );
        let got = rig.notifs(CB);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, format!("{CB}dyn"));
        assert_eq!(got[0].1.event_type, "EAS_DYNAMIC_INFO_CHANGE");
        let eas = &got[0].1.discovered_eas[0].eas;
        assert_eq!(
            eas.end_pt.fqdn.as_deref(),
            Some(format!("b.{EAS}").as_str())
        );

        // Deregistration: the EAS leaves; only the availability subscriber hears it.
        rig.delete(&id);
        let got = rig.notifs(CB);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, format!("{CB}avail"));
        assert_eq!(got[0].1.event_type, "EAS_AVAILABILITY_CHANGE");
        let eas = &got[0].1.discovered_eas[0].eas;
        assert_eq!(eas.status_val.as_deref(), Some("DISABLED"));
    }

    /// #2317: an availability subscription hears of every trigger that moves an
    /// EAS into or out of its filter — PATCH, PUT, DELETE and the `expTime`
    /// sweep — not only of a new registration.
    ///
    /// REVERT-VERIFIED: with the `notify_eas_replaced` call removed from
    /// `handle_eas_modify`, the PATCH that moves the EAS into the filter
    /// notifies nobody and the first post-PATCH assertion fails.
    #[test]
    fn an_availability_subscription_hears_update_modify_deregister_and_expiry_2317() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rig = DiscRig::new();
        const EAS: &str = "eas-2317-trig.example.com";
        const CB: &str = "http://eec-2317-trig/cb";
        assert_eq!(
            rig.subscribe(&format!(
                r#"{{"eecId":"eec-2317-trig","easEventType":"EAS_AVAILABILITY_CHANGE",
                    "notificationDestination":"{CB}",
                    "easDiscoveryFilter":{{"easChars":[{{"easId":"{EAS}","stdEasType":"V2X"}}]}}}}"#
            ))
            .status,
            201
        );
        let prof = |t: &str| {
            format!(r#"{{"easProf":{{"easId":"{EAS}","endPt":{{"fqdn":"{EAS}"}},"type":"{t}"}}}}"#)
        };

        // Outside the filter: nothing.
        let id = rig.register(&prof("AR"));
        assert!(rig.notifs(CB).is_empty());

        // PATCH moves it in.
        rig.patch(&id, r#"{"easProf":{"type":"V2X"}}"#);
        let got = rig.notifs(CB);
        assert_eq!(got.len(), 1, "PATCH into the filter: {got:?}");
        assert_eq!(
            got[0].1.discovered_eas[0].eas.eas_type.as_deref(),
            Some("V2X")
        );

        // A change that keeps it in the filter and its status alone: nothing.
        rig.patch(&id, r#"{"easProf":{"provId":"prov-2317"}}"#);
        assert!(rig.notifs(CB).is_empty());

        // PUT moves it out: reported with the profile it now has, marked
        // DISABLED as a removal is (unavailable to this subscriber).
        rig.put(&id, &prof("AR"));
        let got = rig.notifs(CB);
        assert_eq!(got.len(), 1, "PUT out of the filter: {got:?}");
        let gone = &got[0].1.discovered_eas[0].eas;
        assert_eq!(gone.eas_type.as_deref(), Some("AR"));
        assert_eq!(gone.status_val.as_deref(), Some("DISABLED"));

        // Back in, then the EAS reports itself disabled: a status change.
        rig.put(&id, &prof("V2X"));
        assert_eq!(rig.notifs(CB).len(), 1);
        rig.patch(&id, r#"{"easProf":{"statusVal":"DISABLED"}}"#);
        let got = rig.notifs(CB);
        assert_eq!(got.len(), 1, "a status change: {got:?}");
        assert_eq!(
            got[0].1.discovered_eas[0].eas.status_val.as_deref(),
            Some("DISABLED")
        );

        // DELETE.
        rig.delete(&id);
        assert_eq!(rig.notifs(CB).len(), 1, "deregistration");

        // Expiry: a registration whose expTime has passed is swept and reported.
        let expiring = format!(
            r#"{{"easProf":{{"easId":"{EAS}","endPt":{{"fqdn":"{EAS}"}},"type":"V2X"}},
                "expTime":"2000-01-01T00:00:00Z"}}"#
        );
        let _ = rig.register(&expiring);
        assert_eq!(rig.notifs(CB).len(), 1, "the registration itself");
        let swept = ees_self().read().unwrap().sweep_expired(types::now_epoch());
        assert!(swept >= 1);
        let got = rig.notifs(CB);
        assert_eq!(got.len(), 1, "expiry: {got:?}");
        assert_eq!(
            got[0].1.discovered_eas[0].eas.status_val.as_deref(),
            Some("DISABLED")
        );
    }

    /// #2317: a dynamic-info subscription is notified only of a change to a
    /// member one of its `dynInfoFilter` entries flags, and only for the EAS
    /// (and endpoint) the entry names. With `easStatus` set, the EAS's
    /// registration and removal reach it too.
    ///
    /// REVERT-VERIFIED: with `flagged_change` returning `true` for any entry
    /// (the filter unread, as before), the `provId` change notifies the
    /// `svcKpi`-only subscriber and the first `is_empty` assertion fails.
    #[test]
    fn a_dynamic_info_subscription_hears_only_flagged_changes_2317() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rig = DiscRig::new();
        const EAS: &str = "eas-2317-dyn.example.com";
        const CB: &str = "http://eec-2317-dyn/";
        let sub = |name: &str, entry: &str| {
            let resp = rig.subscribe(&format!(
                r#"{{"eecId":"eec-2317-dyn","easEventType":"EAS_DYNAMIC_INFO_CHANGE",
                    "notificationDestination":"{CB}{name}",
                    "easDynInfoFilter":{{"dynInfoFilter":[{entry}]}}}}"#
            ));
            assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        };
        sub("kpi", &format!(r#"{{"eecId":"{EAS}","svcKpi":true}}"#));
        sub(
            "status",
            &format!(r#"{{"eecId":"{EAS}","easStatus":true}}"#),
        );
        // Watches KPIs too, but only of the instance at another endpoint.
        sub(
            "elsewhere",
            &format!(r#"{{"eecId":"{EAS}","svcKpi":true,"easEndPoint":{{"fqdn":"x.{EAS}"}}}}"#),
        );
        let only = |got: Vec<(String, types::EasDiscoveryNotification)>, name: &str| {
            assert_eq!(got.len(), 1, "{got:?}");
            assert_eq!(got[0].0, format!("{CB}{name}"));
            assert_eq!(got[0].1.event_type, "EAS_DYNAMIC_INFO_CHANGE");
        };

        let id = rig.register(&format!(
            r#"{{"easProf":{{"easId":"{EAS}","endPt":{{"fqdn":"a.{EAS}"}},"svcKpi":{{"avail":90}}}}}}"#
        ));
        only(rig.notifs(CB), "status");

        // An unflagged member changes: nobody.
        rig.patch(&id, r#"{"easProf":{"provId":"prov-2317"}}"#);
        assert!(rig.notifs(CB).is_empty());

        // The KPIs change: the KPI watcher of THIS endpoint only.
        rig.patch(&id, r#"{"easProf":{"svcKpi":{"avail":99}}}"#);
        only(rig.notifs(CB), "kpi");

        // The status changes: the status watcher only.
        rig.patch(&id, r#"{"easProf":{"statusVal":"OVERLOAD_WARNING"}}"#);
        only(rig.notifs(CB), "status");

        // Another EAS changes its KPIs: none of these watch it.
        let other = rig
            .register(r#"{"easProf":{"easId":"eas-2317-other.example.com","endPt":{"fqdn":"o"}}}"#);
        rig.patch(&other, r#"{"easProf":{"svcKpi":{"avail":1}}}"#);
        assert!(rig.notifs(CB).is_empty());

        rig.delete(&id);
        let got = rig.notifs(CB);
        only(got.clone(), "status");
        assert_eq!(
            got[0].1.discovered_eas[0].eas.status_val.as_deref(),
            Some("DISABLED")
        );
    }

    /// #2317: a subscription this EES could never notify is refused, not
    /// stored: an `easEventType` outside `EASDiscEventIDs`, or an
    /// `easDynInfoFilter` with no entry. A conformant `easSvcContinuity` (an
    /// array of `ACRScenario`) is accepted — it was a `bool` and refused.
    ///
    /// REVERT-VERIFIED: with the `is_known_disc_event` check removed from
    /// `validate`, the `EAS_AVAILABLE` subscription is created (201) and the
    /// first assertion fails.
    #[test]
    fn a_discovery_subscription_that_could_never_fire_is_refused_2317() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rig = DiscRig::new();
        let cause_of = |resp: &SbiResponse| -> String {
            let v: serde_json::Value =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            v["cause"].as_str().unwrap_or_default().to_string()
        };

        let resp = rig.subscribe(r#"{"eecId":"eec-2317-bad","easEventType":"EAS_AVAILABLE"}"#);
        assert_eq!(resp.status, 400);
        assert_eq!(cause_of(&resp), "MANDATORY_IE_INCORRECT");

        let resp = rig.subscribe(
            r#"{"eecId":"eec-2317-bad","easEventType":"EAS_DYNAMIC_INFO_CHANGE",
                "easDynInfoFilter":{"dynInfoFilter":[]}}"#,
        );
        assert_eq!(resp.status, 400);
        assert_eq!(cause_of(&resp), "MANDATORY_IE_MISSING");

        let resp = rig.subscribe(
            r#"{"eecId":"eec-2317-ok","easEventType":"EAS_AVAILABILITY_CHANGE",
                "ueId":"msisdn-2317","easSvcContinuity":["EEC_INITIATED"]}"#,
        );
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let created: EasDiscoverySubscription =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            created.eas_svc_continuity,
            Some(vec!["EEC_INITIATED".to_string()])
        );
        assert_eq!(created.ue_id.as_deref(), Some("msisdn-2317"));

        // A PATCH to an unknown event type is refused the same way.
        let id = resp
            .http
            .get_header("location")
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        let resp = rig.send(
            SbiRequest::patch(format!("/eees-easdiscovery/v1/subscriptions/{id}")).with_body(
                r#"{"easEventType":"EAS_GONE"}"#,
                "application/merge-patch+json",
            ),
            auth::SCOPE_EASDISCOVERY,
        );
        assert_eq!(resp.status, 400);
        assert_eq!(cause_of(&resp), "MANDATORY_IE_INCORRECT");
    }

    /// #2317: a subscription past its `expTime` is not notified (TS 24.558
    /// §5.3.2.3: it "will automatically expire").
    ///
    /// REVERT-VERIFIED: with the `is_expired` skip removed from
    /// `notify_discovery_subscribers`, the registration notifies the expired
    /// subscription and the assertion fails.
    #[test]
    fn an_expired_discovery_subscription_is_not_notified_2317() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rig = DiscRig::new();
        const CB: &str = "http://eec-2317-exp/cb";
        assert_eq!(
            rig.subscribe(&format!(
                r#"{{"eecId":"eec-2317-exp","easEventType":"EAS_AVAILABILITY_CHANGE",
                    "notificationDestination":"{CB}","expTime":"2000-01-01T00:00:00Z"}}"#
            ))
            .status,
            201
        );
        let _ = rig
            .register(r#"{"easProf":{"easId":"eas-2317-exp.example.com","endPt":{"fqdn":"e"}}}"#);
        assert!(rig.notifs(CB).is_empty());
    }

    // ---- #2318: ACCharacteristics is {acProf: ACProfile} (TS 24.558
    // Table 6.3.5.2.11-1) -------------------------------------------------------

    /// #2318: a conformant `acChars` entry, `{acProf:{acId}}`, narrows discovery
    /// by the AC; `acProf.eass` narrows it to the EASes the AC names; the flat
    /// `{acId}` shape and an empty `acId` are refused; an empty filter still
    /// matches everything.
    ///
    /// REVERT-VERIFIED: with `AcCharacteristics::matches` returning `true` (the
    /// old behaviour for a filter whose `acId` did not parse), `ac-other` finds
    /// the AC-restricted EAS and the first exclusion assertion fails.
    #[test]
    fn a_conformant_ac_filter_narrows_discovery_2318() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        const EAS: &str = "eas-2318-acl.example.com";

        let discover = |filter: &str| -> SbiResponse {
            let body = format!(r#"{{"requestorId":"eec-2318","easDiscoveryFilter":{filter}}}"#);
            let req = SbiRequest::post("/eees-easdiscovery/v1/eas-profiles/request-discovery")
                .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
                .with_body(body, "application/json");
            block_on(ees_sbi_request_handler(req))
        };
        // A 204 (no match) is an empty result.
        let found = |resp: &SbiResponse| -> Vec<String> {
            assert!(resp.status == 200 || resp.status == 204, "{}", resp.status);
            match resp.http.content.as_deref() {
                Some(body) if resp.status == 200 => {
                    let dr: EasDiscoveryResp = serde_json::from_str(body).unwrap();
                    dr.discovered_eas
                        .into_iter()
                        .map(|d| d.eas.eas_id)
                        .collect()
                }
                _ => Vec::new(),
            }
        };
        let has = |resp: &SbiResponse| found(resp).iter().any(|id| id == EAS);

        let body = format!(
            r#"{{"easProf":{{"easId":"{EAS}","endPt":{{"fqdn":"{EAS}"}},"acIds":["ac-2318"],
                "svcKpi":{{"maxRespTime":40}}}}}}"#
        );
        let req = SbiRequest::post("/eees-easregistration/v1/registrations")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easregistration"))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 201);

        // acProf.acId selects.
        assert!(has(&discover(
            r#"{"acChars":[{"acProf":{"acId":"ac-2318"}}]}"#
        )));
        assert!(
            !has(&discover(r#"{"acChars":[{"acProf":{"acId":"ac-other"}}]}"#)),
            "an EAS whose acIds exclude the AC must not be discovered"
        );
        // Entries are alternatives.
        assert!(has(&discover(
            r#"{"acChars":[{"acProf":{"acId":"ac-other"}},{"acProf":{"acId":"ac-2318"}}]}"#
        )));

        // acProf.eass: the AC names this EAS (or not), with a KPI it suffices (or not).
        assert!(has(&discover(&format!(
            r#"{{"acChars":[{{"acProf":{{"acId":"ac-2318","eass":[{{"easId":"{EAS}"}}]}}}}]}}"#
        ))));
        assert!(!has(&discover(
            r#"{"acChars":[{"acProf":{"acId":"ac-2318","eass":[{"easId":"eas-elsewhere"}]}}]}"#
        )));
        assert!(!has(&discover(&format!(
            r#"{{"acChars":[{{"acProf":{{"acId":"ac-2318","eass":[{{"easId":"{EAS}",
                "minimumReqSvcKPIs":{{"respTime":0}}}}]}}}}]}}"#
        ))));

        // The flat shape, and an empty acId, are refused.
        for bad in [
            r#"{"acChars":[{"acId":"ac-2318"}]}"#,
            r#"{"acChars":[{"acProf":{"acId":" "}}]}"#,
        ] {
            let resp = discover(bad);
            assert_eq!(resp.status, 400, "{bad}");
        }

        // No filter member at all still matches everything.
        assert!(has(&discover("{}")));

        // The shared type: a discovery subscription with the flat shape is refused too.
        let req = SbiRequest::post("/eees-easdiscovery/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", "eees-easdiscovery"))
            .with_body(
                r#"{"eecId":"eec-2318","easEventType":"EAS_AVAILABILITY_CHANGE",
                    "easDiscoveryFilter":{"acChars":[{"acId":"ac-2318"}]}}"#,
                "application/json",
            );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 400);

        auth::clear_auth_jwks();
    }

    // ---- #2319: an ACR status update completes or fails the UE's ACR
    // (TS 23.558 §8.8.3.8, TS29558_Eees_ACRStatusUpdate.yaml) ------------------

    /// POST an `ACRUpdateData` body to the status-update route.
    fn acr_status_update(sk: &SigningKey, body: &str) -> SbiResponse {
        let req = SbiRequest::post("/eees-acrstatus-update/v1/request-acrupdate")
            .with_header(
                "Authorization",
                bearer(sk, "k1", auth::SCOPE_ACRSTATUS_UPDATE),
            )
            .with_body(body, "application/json");
        block_on(ees_sbi_request_handler(req))
    }

    /// Initiate an ACR for `ue` from S-EAS `s` to T-EAS `t` (FQDN endpoints).
    fn initiate_acr(sk: &SigningKey, ue: &str, s: &str, t: &str) {
        have_eec(&format!("eec-{ue}"), ue, &format!("eas.{ue}"));
        let body = format!(
            r#"{{"requestorId":"eec-{ue}","ueId":"{ue}","easId":"eas.{ue}",
                "sEasEndpoint":{{"fqdn":"{s}"}},"tEasEndpoint":{{"fqdn":"{t}"}},
                "easNotifInd":true}}"#
        );
        let req = SbiRequest::post("/eees-appctxtreloc/v1/initiate")
            .with_header("Authorization", bearer(sk, "k1", auth::SCOPE_APPCTXTRELOC))
            .with_body(body, "application/json");
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
    }

    fn acr_status_of(ue: &str) -> Option<acr::AcrStatus> {
        ees_self()
            .read()
            .unwrap()
            .acr_find(Some(ue), None)
            .and_then(|s| s.status)
    }

    /// #2319: the S-EAS reports a successful ACT naming the UE and the T-EAS
    /// endpoint; the UE's INITIATED ACR becomes COMPLETED, no `eas:` record is
    /// written, and ACR_COMPLETE reaches the UE's ACR-events subscriber (with
    /// `acrRes` and the T-EAS endpoint) but not another UE's subscriber of the
    /// same EAS.
    ///
    /// REVERT-VERIFIED: with `acr_status_update` reverted to writing an
    /// `eas:<easId>` record and returning it, the UE's ACR stays INITIATED and
    /// the COMPLETED assertion fails.
    #[test]
    fn an_act_result_completes_the_ues_initiated_acr_2319() {
        use notifier::Notifier;
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let n = std::sync::Arc::new(notifier::QueueNotifier::default());
        notifier::set_notifier(n.clone());
        const UE: &str = "msisdn-2319-ok";
        const EAS: &str = "eas.msisdn-2319-ok";
        const CB: &str = "http://eec-2319-ok/";

        register_eas_at(&sk, EAS, "s.2319-ok", "V2X"); // the S-EAS, the reporter
        initiate_acr(&sk, UE, "s.2319-ok", "t.2319-ok");
        assert_eq!(acr_status_of(UE), Some(acr::AcrStatus::Initiated));
        for (who, ue) in [("mine", UE), ("other", "msisdn-2319-someone-else")] {
            create_acrevents_ok(
                &sk,
                &format!(
                    r#"{{"eecId":"eec-2319-{who}","ueId":"{ue}","easIds":["{EAS}"],
                        "eventIds":"ACR_COMPLETE","notificationDestination":"{CB}{who}"}}"#
                ),
            );
        }
        let _ = n.drain();

        let resp = acr_status_update(
            &sk,
            &format!(
                r#"{{"easId":"{EAS}","actResultInfo":{{"actResult":"SUCCESSFUL","ueId":"{UE}",
                    "easEndPoint":{{"fqdn":"t.2319-ok"}}}}}}"#
            ),
        );
        assert_eq!(resp.status, 204, "{:?}", resp.http.content);
        assert_eq!(acr_status_of(UE), Some(acr::AcrStatus::Completed));
        let keys = ees_self().read().unwrap().acr_state_keys();
        assert!(
            !keys.iter().any(|k| k.starts_with("eas:")),
            "a status update writes no record of its own: {keys:?}"
        );

        let got: Vec<_> = n
            .drain()
            .into_iter()
            .filter(|q| q.kind == "ACRInfoNotification" && q.callback_uri.starts_with(CB))
            .collect();
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].callback_uri, format!("{CB}mine"));
        let notif: ACRInfoNotification = serde_json::from_value(got[0].body.clone()).unwrap();
        let st = notif.acr_status.expect("ACR_COMPLETE carries acrStatus");
        assert!(st.acr_res);
        assert_eq!(st.t_eas_endpoint.fqdn.as_deref(), Some("t.2319-ok"));

        notifier::set_notifier(std::sync::Arc::new(notifier::QueueNotifier::default()));
        auth::clear_auth_jwks();
    }

    /// #2634: register `eas_id` at `end_pt` (JSON) with a token for `sub`.
    fn register_eas_as_2634(sk: &SigningKey, sub: &str, eas_id: &str, end_pt: &str) {
        let req = SbiRequest::post("/eees-easregistration/v1/registrations")
            .with_header(
                "Authorization",
                bearer_sub(sk, "k1", "eees-easregistration", sub),
            )
            .with_body(
                format!(r#"{{"easProf":{{"easId":"{eas_id}","endPt":{end_pt},"type":"V2X"}}}}"#),
                "application/json",
            );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 201);
    }

    /// #2634: `sub` reports a successful ACT for `ue`, naming the EAS at `other`.
    fn report_as_2634(sk: &SigningKey, sub: &str, ue: &str, other: &str) -> SbiResponse {
        let req = SbiRequest::post("/eees-acrstatus-update/v1/request-acrupdate")
            .with_header(
                "Authorization",
                bearer_sub(sk, "k1", auth::SCOPE_ACRSTATUS_UPDATE, sub),
            )
            .with_body(
                format!(
                    r#"{{"easId":"eas.{ue}","actResultInfo":{{"actResult":"SUCCESSFUL",
                        "ueId":"{ue}","easEndPoint":{{"fqdn":"{other}"}}}}}}"#
                ),
                "application/json",
            );
        block_on(ees_sbi_request_handler(req))
    }

    /// #2634: only the EAS that takes part in the relocation reports its result.
    /// Its `easId` is every instance's, and the token's scope is any EAS's, so a
    /// caller without a registration of that `easId` is refused, and one that has
    /// another instance's cannot report as that one. Nothing changes and nobody
    /// is told.
    ///
    /// REVERT-VERIFIED: with the owner not looked at, the stranger completes the
    /// ACR; with any registration of the `easId` taken as the reporter's, the
    /// S-EAS naming itself does.
    #[test]
    fn only_a_party_to_the_acr_reports_its_result_2634() {
        use notifier::Notifier;
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let n = std::sync::Arc::new(notifier::QueueNotifier::default());
        notifier::set_notifier(n.clone());
        for (ue, reporter, other) in [
            ("msisdn-2634-s", "eas-s", "t.2634"),
            ("msisdn-2634-t", "eas-t", "s.2634"),
        ] {
            let eas = format!("eas.{ue}");
            register_eas_as_2634(&sk, "eas-s", &eas, r#"{"fqdn":"s.2634"}"#);
            register_eas_as_2634(&sk, "eas-t", &eas, r#"{"fqdn":"t.2634"}"#);
            // An EAS of another application, with the same scope.
            register_eas_as_2634(&sk, "eas-x", "eas.x", r#"{"fqdn":"x.2634"}"#);
            initiate_acr(&sk, ue, "s.2634", "t.2634");
            create_acrevents_ok(
                &sk,
                &format!(
                    r#"{{"eecId":"eec-2634","ueId":"{ue}","easIds":["{eas}"],
                        "eventIds":"ACR_COMPLETE","notificationDestination":"http://eec-2634/"}}"#
                ),
            );
            let _ = n.drain();

            for named in ["s.2634", "t.2634"] {
                let refused = report_as_2634(&sk, "eas-x", ue, named);
                assert_eq!(refused.status, 403, "{ue}: {named}");
                let said = refused.http.content.unwrap_or_default();
                assert!(!said.contains("eas-s") && !said.contains("eas-t"), "{said}");
            }
            // The reporter names its own endpoint: that is the other's report.
            let own = if reporter == "eas-s" {
                "s.2634"
            } else {
                "t.2634"
            };
            assert_eq!(report_as_2634(&sk, reporter, ue, own).status, 404);
            assert_eq!(acr_status_of(ue), Some(acr::AcrStatus::Initiated));
            assert!(n.drain().is_empty());

            assert_eq!(report_as_2634(&sk, reporter, ue, other).status, 204);
            assert_eq!(acr_status_of(ue), Some(acr::AcrStatus::Completed));
            assert_eq!(n.drain().len(), 1);
        }
        notifier::set_notifier(std::sync::Arc::new(notifier::QueueNotifier::default()));
        auth::clear_auth_jwks();
    }

    /// #2634: the owner check under each SBI profile. This EES requires a token
    /// under both, so a registration has an owner, and the check is the same. One
    /// without (its token named no subject, admitted under `dev` only) is open
    /// under `dev`, so nobody is locked out there, and frozen under `production`.
    /// An `easId` registered nowhere here is not refused by this check: it is the
    /// 404 of an unknown ACR.
    #[test]
    fn the_reporter_is_the_registrations_owner_under_either_profile_2634() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        register_eas_as_2634(&sk, "eas-s", "owned", r#"{"fqdn":"s.2634p"}"#);
        register_eas_as_2634(&sk, " ", "ownerless", r#"{"fqdn":"o.2634p"}"#);
        let reporter = |eas_id: &str, sub: &str, production: bool| {
            let mut request = SbiRequest::post("/");
            request.oauth2_subject = Some(sub.to_string());
            let found = ees_self()
                .read()
                .unwrap()
                .reporting_eas(eas_id, &Actor::of_with(&request, production));
            found.map(|at| at.len())
        };
        for production in [false, true] {
            assert_eq!(reporter("owned", "eas-s", production), Some(1));
            assert_eq!(reporter("owned", "eas-x", production), None);
            assert_eq!(reporter("owned", "", production), None);
            assert_eq!(reporter("unknown", "eas-x", production), Some(0));
        }
        assert_eq!(reporter("ownerless", "eas-x", false), Some(1));
        assert_eq!(reporter("ownerless", "eas-x", true), None);

        // And with no key to verify a token by, no caller gets as far as this.
        auth::clear_auth_jwks();
        assert_eq!(report_as_2634(&sk, "eas-s", "owned", "s.2634p").status, 401);
    }

    /// #2635: TARGET_INFORMATION names the T-EAS that was selected, by its
    /// endpoint, never the S-EAS, whose `easId` is the same. The S-EAS is not
    /// selected either when the request writes its endpoint another way than its
    /// registration does. Repeated, because the registrations are in a hash map,
    /// whose order changes from one map to the next.
    ///
    /// REVERT-VERIFIED: with the profile looked up by `easId`, or the S-EAS
    /// compared field for field, a round names s.2635.
    #[test]
    fn target_information_names_the_selected_t_eas_2635() {
        use notifier::Notifier;
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let n = std::sync::Arc::new(notifier::QueueNotifier::default());
        notifier::set_notifier(n.clone());
        let determine = |eas_id: &str| {
            let req = SbiRequest::post("/eees-appctxtreloc/v1/determine")
                .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_APPCTXTRELOC))
                .with_body(
                    format!(
                        r#"{{"requestorId":"eec-2635","ueId":"msisdn-2635","easId":"{eas_id}",
                            "sEasEndpoint":{{"fqdn":"s.2635"}}}}"#
                    ),
                    "application/json",
                );
            block_on(ees_sbi_request_handler(req)).status
        };
        let s_eas = r#"{"fqdn":"s.2635","ipv4Addrs":["192.0.2.35"]}"#;
        for round in 0..24 {
            ees_context_init(512);
            let eas = format!("eas.2635-{round}");
            have_eec("eec-2635", "msisdn-2635", &eas);
            register_eas_as_2634(&sk, "eas-s", &eas, s_eas);
            assert_eq!(determine(&eas), 503, "the S-EAS is no target of its own");
            register_eas_as_2634(&sk, "eas-t", &eas, r#"{"fqdn":"t.2635"}"#);
            let id = create_acrevents_ok(
                &sk,
                &format!(
                    r#"{{"eecId":"eec-2635","ueId":"msisdn-2635","easIds":["{eas}"],
                        "eventIds":"TARGET_INFORMATION",
                        "notificationDestination":"http://eec-2635/"}}"#
                ),
            );
            let _ = n.drain();
            assert_eq!(determine(&eas), 204);
            let got = n.drain();
            assert_eq!(got.len(), 1);
            assert_eq!(
                got[0].body["trgtInfo"]["trgetEASInfo"]["eas"]["endPt"]["fqdn"], "t.2635",
                "round {round}: {}",
                got[0].body
            );
            delete_acrevents(&sk, &id);
        }
        notifier::set_notifier(std::sync::Arc::new(notifier::QueueNotifier::default()));
        auth::clear_auth_jwks();
    }

    /// Push an EEC context for `ue` to this EES (it becomes the T-EES of the
    /// UE's ACR), its session at the S-EAS `s_fqdn`.
    fn push_context(sk: &SigningKey, ue: &str, s_fqdn: &str) {
        push_context_json(
            sk,
            ue,
            &format!(
                r#","sessCntxs":{{"sessCntxs":[{{"easId":"eas.{ue}",
                    "endPt":{{"fqdn":"{s_fqdn}"}}}}]}}"#
            ),
        );
    }

    /// Push an EEC context `cntx-<ue>` for `ue`, with `extra` members.
    fn push_context_json(sk: &SigningKey, ue: &str, extra: &str) {
        push_context_as(sk, ue, &format!("cntx-{ue}"), extra);
    }

    /// Push an EEC context `cntx` for `ue` (EEC `eec-<ue>`), with `extra`
    /// members.
    fn push_context_as(sk: &SigningKey, ue: &str, cntx: &str, extra: &str) {
        push_context_full(sk, ue, cntx, None, extra);
    }

    /// Push an EEC context `cntx` for `ue` (EEC `eec-<ue>`), naming the T-EAS
    /// `tgt` (`tgtEas`) if given, with `extra` members.
    fn push_context_full(sk: &SigningKey, ue: &str, cntx: &str, tgt: Option<&str>, extra: &str) {
        let tgt = tgt
            .map(|t| format!(r#""tgtEas":{{"fqdn":"{t}"}},"#))
            .unwrap_or_default();
        let push = format!(
            r#"{{"eesId":"ees-src",{tgt}
                "eecCntx":{{"eecId":"eec-{ue}","cntxId":"{cntx}","ueId":"{ue}"{extra}}}}}"#
        );
        let req = SbiRequest::post("/eees-eeccontextreloc/v1/eec-contexts")
            .with_header("Authorization", reloc_bearer(sk, "k1"))
            .with_body(push, "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 204, "{:?}", resp.http.content);
    }

    fn context_held(ue: &str) -> bool {
        ees_self()
            .read()
            .unwrap()
            .eec_context_pull(&format!("cntx-{ue}"))
            .is_some()
    }

    /// #2319, R1 M1: a T-EES that is not the S-EES holds no ACR for the UE,
    /// only the EEC context transferred to it. The T-EAS (registered here)
    /// reports the ACT result naming the S-EAS endpoint: the ACR is found by
    /// that context and answered 204. FAILED with `ACR_CANCELLATION` removes
    /// the transferred context ("the T-EES ... removes the transferred EEC
    /// context", TS 23.558 §8.8.3.8 step 2); with `OTHER` it stays. A
    /// retransmission finds the ACR this EES recorded and changes nothing.
    ///
    /// REVERT-VERIFIED: with the transferred-context lookup (`acr_as_target`)
    /// disabled, the cancellation is answered 404 and the context stays, and
    /// the 204 assertion fails.
    #[test]
    fn a_t_ees_finds_the_acr_by_its_transferred_context_and_drops_it_on_cancellation_2319() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));

        for (ue, cause, kept) in [
            ("msisdn-2319-tees-cancel", "ACR_CANCELLATION", false),
            ("msisdn-2319-tees-other", "OTHER", true),
        ] {
            register_eas_at(&sk, &format!("eas.{ue}"), &format!("t.{ue}"), "V2X");
            push_context(&sk, ue, &format!("s.{ue}"));
            assert_eq!(acr_status_of(ue), None, "no ACR here before the report");
            let report = format!(
                r#"{{"easId":"eas.{ue}","actResultInfo":{{"actResult":"FAILED",
                    "actFailureCause":"{cause}","ueId":"{ue}",
                    "easEndPoint":{{"fqdn":"s.{ue}"}}}}}}"#
            );
            let resp = acr_status_update(&sk, &report);
            assert_eq!(resp.status, 204, "{cause}: {:?}", resp.http.content);
            assert_eq!(context_held(ue), kept, "{cause}");
            let st = ees_self().read().unwrap().acr_find(Some(ue), None).unwrap();
            assert_eq!(st.status, Some(acr::AcrStatus::Failed));
            assert_eq!(
                st.t_eas_endpoint.and_then(|e| e.fqdn),
                Some(format!("t.{ue}"))
            );
            // Retransmitted: the recorded ACR, already FAILED: 204, no change.
            assert_eq!(acr_status_update(&sk, &report).status, 204);
        }
        // A context whose session names another S-EAS is not this ACR's.
        const UE: &str = "msisdn-2319-tees-elsewhere";
        push_context(&sk, UE, "s.elsewhere");
        let resp = acr_status_update(
            &sk,
            &format!(
                r#"{{"easId":"eas.x","actResultInfo":{{"actResult":"FAILED",
                    "actFailureCause":"ACR_CANCELLATION","ueId":"{UE}",
                    "easEndPoint":{{"fqdn":"s.not-it"}}}}}}"#
            ),
        );
        assert_eq!(resp.status, 404);
        assert!(context_held(UE));
        auth::clear_auth_jwks();
    }

    /// #2319, R2-M1: a context is taken as transferred for the reported ACR
    /// only on positive evidence, a session with the reported other EAS.
    /// - The reviewer's case: S-EES B holds the UE's context from an earlier
    ///   A->B relocation, with no session listed.
    ///   B runs ACR #1 B->C, replaced by ACR #2 B->D. The S-EAS reports #1
    ///   cancelled, naming C: 404, the context stays, no ACR is recorded.
    /// - A context listing sessions at X and Y, taken by the ACR reported
    ///   naming X, is not taken again by a repeat naming X; a report naming Y
    ///   is another ACR (another S-EAS, R5-M2: claims are per ACR identity)
    ///   and takes it too.
    ///
    /// REVERT-VERIFIED: with a context listing no session accepted again
    /// (`is_none_or`), the replaced-ACR report is answered 204 and the 404
    /// assertion fails; with the already-claimed filter removed, the repeat
    /// naming X mints a second ACR and the key-count assertion fails.
    #[test]
    fn only_a_session_with_the_reported_eas_ties_a_context_to_the_acr_2319() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let keys = || ees_self().read().unwrap().acr_state_keys();

        const UE: &str = "msisdn-2319-replaced";
        register_eas_at(&sk, &format!("eas.{UE}"), &format!("t.{UE}"), "V2X");
        push_context_json(&sk, UE, "");
        initiate_acr(&sk, UE, &format!("t.{UE}"), "c.2319-replaced");
        initiate_acr(&sk, UE, &format!("t.{UE}"), "d.2319-replaced");
        let before = keys();
        let resp = acr_status_update(
            &sk,
            &format!(
                r#"{{"easId":"eas.{UE}","actResultInfo":{{"actResult":"FAILED",
                    "actFailureCause":"ACR_CANCELLATION","ueId":"{UE}",
                    "easEndPoint":{{"fqdn":"c.2319-replaced"}}}}}}"#
            ),
        );
        assert_eq!(resp.status, 404, "{:?}", resp.http.content);
        assert!(context_held(UE), "B's live context stays");
        assert_eq!(keys(), before, "no ACR recorded");
        assert_eq!(acr_status_of(UE), Some(acr::AcrStatus::Initiated));

        const UE2: &str = "msisdn-2319-two-sessions";
        register_eas_at(&sk, &format!("eas.{UE2}"), &format!("t.{UE2}"), "V2X");
        push_context_json(
            &sk,
            UE2,
            &format!(
                r#","sessCntxs":{{"sessCntxs":[
                    {{"easId":"eas.{UE2}","endPt":{{"fqdn":"x.2319-two"}}}},
                    {{"easId":"eas.{UE2}","endPt":{{"fqdn":"y.2319-two"}}}}]}}"#
            ),
        );
        let report = |other: &str| {
            acr_status_update(
                &sk,
                &format!(
                    r#"{{"easId":"eas.{UE2}","actResultInfo":{{"actResult":"SUCCESSFUL",
                        "ueId":"{UE2}","easEndPoint":{{"fqdn":"{other}.2319-two"}}}}}}"#
                ),
            )
            .status
        };
        assert_eq!(report("x"), 204);
        let before = keys();
        assert_eq!(report("x"), 204, "a repeat");
        assert_eq!(keys(), before, "the context is the ACR-x's already");
        assert_eq!(report("y"), 204, "another ACR (S-EAS y) of the context");
        assert_eq!(keys().len(), before.len() + 1);
        auth::clear_auth_jwks();
    }

    /// #2319, R3-M1: the S-EES sent this EES the ACR parameters for the EEC
    /// (TS 23.558 §8.8.3.9: eecId, sAsEndPoint, tAsEndPoint, the ACR's
    /// identity). They tie the report to the EEC's transferred context even
    /// when the context lists no session. The report names the S-EAS
    /// (`sAsEndPoint`) and comes from the EAS registered at `tAsEndPoint`:
    /// 204, the context is removed on cancellation, and the parameters'
    /// `req:<eecId>` record is completed, not a second one minted. A mismatched
    /// sAs or tAs ties nothing: 404, the context stays.
    ///
    /// REVERT-VERIFIED: with rule a (ACR parameters) skipped, the positive case
    /// is answered 404 and its 204 assertion fails; with the tAsEndPoint check
    /// dropped, the mismatched-tAs case is answered 204 and its 404 assertion
    /// fails.
    #[test]
    fn acr_parameters_tie_the_transferred_context_to_the_act_result_2319() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let keys = || ees_self().read().unwrap().acr_state_keys();

        for (ue, s_as, t_as, tied) in [
            ("msisdn-2319-params", "s", "t", true),
            ("msisdn-2319-params-sas", "other-s", "t", false),
            ("msisdn-2319-params-tas", "s", "other-t", false),
        ] {
            register_eas_at(&sk, &format!("eas.{ue}"), &format!("t.{ue}"), "V2X");
            push_context_json(&sk, ue, "");
            let params = format!(
                r#"{{"requestorId":"eas.{ue}","eecId":"eec-{ue}","acId":"ac1",
                    "sAsEndPoint":{{"fqdn":"{s_as}.{ue}"}},
                    "tAsEndPoint":{{"fqdn":"{t_as}.{ue}"}},
                    "acrParams":{{"predictExpTime":"2030-01-01T00:00:00Z"}}}}"#
            );
            let req = SbiRequest::post("/eees-acr-param/v1/send-acrparamsinfo")
                .with_header("Authorization", params_bearer(&sk, "k1"))
                .with_body(params, "application/json");
            assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
            let before = keys();
            let resp = acr_status_update(
                &sk,
                &format!(
                    r#"{{"easId":"eas.{ue}","actResultInfo":{{"actResult":"FAILED",
                        "actFailureCause":"ACR_CANCELLATION","ueId":"{ue}",
                        "easEndPoint":{{"fqdn":"s.{ue}"}}}}}}"#
                ),
            );
            assert_eq!(keys(), before, "{ue}: no second ACR record");
            let st = ees_self()
                .read()
                .unwrap()
                .acr_params_find(&format!("eec-{ue}"), "ac1")
                .unwrap();
            if tied {
                assert_eq!(resp.status, 204, "{ue}: {:?}", resp.http.content);
                assert!(
                    !context_held(ue),
                    "{ue}: the transferred context is removed"
                );
                assert_eq!(st.ue_id.as_deref(), Some(ue));
                assert_eq!(st.status, Some(acr::AcrStatus::Failed));
                assert_eq!(st.transferred_cntx_ids, Some(vec![format!("cntx-{ue}")]));
            } else {
                assert_eq!(resp.status, 404, "{ue}");
                assert!(context_held(ue), "{ue}: the context stays");
                assert_eq!(st.ue_id, None, "{ue}: the parameters' record untouched");
            }
        }
        auth::clear_auth_jwks();
    }

    /// #2319, R4-M1: a second ACR with the same identity (UE, S-EAS, T-EAS)
    /// at the same T-EES is a new ACR, not a repeat of the first. ACR 1
    /// transfers c1 and succeeds; ACR 2 transfers c2 and is cancelled. ACR 2
    /// is applied and notified, c2 is removed and c1 kept; a retransmission of
    /// ACR 2's report stays a silent 204. Both ways of tying the report: a
    /// session with the S-EAS, and the ACR parameters (sent again for ACR 2).
    ///
    /// REVERT-VERIFIED: with rule 2 not tried when only a finished ACR
    /// matches, ACR 2 is a silent repeat and the notification assertion fails;
    /// with the parameters for a finished ACR merged into it (no fresh
    /// record), the params case fails the same way; with a new ACR replacing
    /// the old record (losing its claim on c1), ACR 2's retransmission ties c1
    /// and the silent-204 assertion fails.
    #[test]
    fn a_second_acr_of_the_same_identity_is_a_new_acr_2319() {
        use notifier::Notifier;
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let n = std::sync::Arc::new(notifier::QueueNotifier::default());
        notifier::set_notifier(n.clone());
        let held = |cntx: &str| ees_self().read().unwrap().eec_context_pull(cntx).is_some();

        for (ue, by_params) in [
            ("msisdn-2319-again-sess", false),
            ("msisdn-2319-again-params", true),
        ] {
            let cb = format!("http://act-{ue}/");
            register_eas_at(&sk, &format!("eas.{ue}"), &format!("t.{ue}"), "V2X");
            let req = SbiRequest::post("/eees-eel-acr/v1/subscriptions")
                .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EEL_ACR))
                .with_body(
                    format!(r#"{{"easId":"eas.{ue}","notificationUri":"{cb}"}}"#),
                    "application/json",
                );
            assert_eq!(block_on(ees_sbi_request_handler(req)).status, 201);
            let _ = n.drain();
            let acts = |n: &notifier::QueueNotifier| -> Vec<String> {
                n.drain()
                    .into_iter()
                    .filter(|q| q.callback_uri.starts_with(&cb))
                    .map(|q| {
                        serde_json::from_value::<acr::ACTStatusNotif>(q.body)
                            .unwrap()
                            .act_status
                    })
                    .collect()
            };
            let sessions = if by_params {
                String::new()
            } else {
                format!(
                    r#","sessCntxs":{{"sessCntxs":[{{"easId":"eas.{ue}",
                        "endPt":{{"fqdn":"s.{ue}"}}}}]}}"#
                )
            };
            let relocate = |cntx: &str| {
                push_context_as(&sk, ue, cntx, &sessions);
                if by_params {
                    let params = format!(
                        r#"{{"requestorId":"eas.{ue}","eecId":"eec-{ue}","acId":"ac1",
                            "sAsEndPoint":{{"fqdn":"s.{ue}"}},
                            "tAsEndPoint":{{"fqdn":"t.{ue}"}},
                            "acrParams":{{"predictExpTime":"2030-01-01T00:00:00Z"}}}}"#
                    );
                    let req = SbiRequest::post("/eees-acr-param/v1/send-acrparamsinfo")
                        .with_header("Authorization", params_bearer(&sk, "k1"))
                        .with_body(params, "application/json");
                    assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
                }
            };
            let report = |result: &str| {
                let cause = if result == "FAILED" {
                    r#""actFailureCause":"ACR_CANCELLATION","#
                } else {
                    ""
                };
                acr_status_update(
                    &sk,
                    &format!(
                        r#"{{"easId":"eas.{ue}","actResultInfo":{{"actResult":"{result}",
                            {cause}"ueId":"{ue}","easEndPoint":{{"fqdn":"s.{ue}"}}}}}}"#
                    ),
                )
                .status
            };
            let (c1, c2) = (format!("c1-{ue}"), format!("c2-{ue}"));

            relocate(&c1);
            assert_eq!(report("SUCCESSFUL"), 204, "{ue}: ACR 1");
            assert_eq!(acts(&n), vec!["SUCCESSFUL".to_string()], "{ue}: ACR 1");

            relocate(&c2);
            assert_eq!(report("FAILED"), 204, "{ue}: ACR 2");
            assert_eq!(acts(&n), vec!["FAILED".to_string()], "{ue}: ACR 2 notified");
            assert!(!held(&c2), "{ue}: ACR 2's context removed");
            assert!(held(&c1), "{ue}: ACR 1's context kept");

            assert_eq!(report("FAILED"), 204, "{ue}: retransmitted");
            assert!(acts(&n).is_empty(), "{ue}: a retransmission is silent");
            assert!(held(&c1), "{ue}: ACR 1's context still kept");
        }
        notifier::set_notifier(std::sync::Arc::new(notifier::QueueNotifier::default()));
        auth::clear_auth_jwks();
    }

    /// #2319, the ACR case sweep after R4: ping-pong A->B->A->B, seen at B.
    /// - A->B: c1 arrives at B (its session at A's EAS); its ACT result was
    ///   reported at A, so no ACR at B claims c1.
    /// - B->A: B initiates it (S-EES). The S-EAS at B reports it cancelled,
    ///   naming A's EAS: applied once, c1 kept (it is the UE's live context).
    ///   Its retransmission must stay a silent 204 with c1 kept. c1 has a
    ///   session with the reported EAS and no ACR had claimed it, so without
    ///   the S-EES's record of the contexts it held, the retransmission was
    ///   taken for a new ACR, notified and c1 deleted.
    /// - A->B again: c3 arrives, the T-EAS at B reports it cancelled, naming
    ///   A's EAS: a new ACR, notified, c3 removed, c1 still kept.
    ///
    /// REVERT-VERIFIED: with `held_cntx_ids` left out of the claimed set, the
    /// T-EES rule (tried first) takes even the first B->A report for a new
    /// ACR on c1, deletes it, and the "B->A: the live context stays"
    /// assertion fails.
    #[test]
    fn a_ping_pong_retransmission_keeps_the_s_ees_live_context_2319() {
        use notifier::Notifier;
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let n = std::sync::Arc::new(notifier::QueueNotifier::default());
        notifier::set_notifier(n.clone());
        const UE: &str = "msisdn-2319-pingpong";
        const CB: &str = "http://act-2319-pingpong/";
        let held = |cntx: &str| ees_self().read().unwrap().eec_context_pull(cntx).is_some();
        // B's EAS, which is the S-EAS of B->A and the T-EAS of A->B.
        register_eas_at(&sk, &format!("eas.{UE}"), "b.2319-pingpong", "V2X");
        let req = SbiRequest::post("/eees-eel-acr/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EEL_ACR))
            .with_body(
                format!(r#"{{"easId":"eas.{UE}","notificationUri":"{CB}"}}"#),
                "application/json",
            );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 201);
        let acts = || -> Vec<String> {
            n.drain()
                .into_iter()
                .filter(|q| q.callback_uri.starts_with(CB))
                .map(|q| {
                    serde_json::from_value::<acr::ACTStatusNotif>(q.body)
                        .unwrap()
                        .act_status
                })
                .collect()
        };
        let at_a = &format!(
            r#","sessCntxs":{{"sessCntxs":[{{"easId":"eas.{UE}",
                "endPt":{{"fqdn":"a.2319-pingpong"}}}}]}}"#
        );
        let cancel = || {
            acr_status_update(
                &sk,
                &format!(
                    r#"{{"easId":"eas.{UE}","actResultInfo":{{"actResult":"FAILED",
                        "actFailureCause":"ACR_CANCELLATION","ueId":"{UE}",
                        "easEndPoint":{{"fqdn":"a.2319-pingpong"}}}}}}"#
                ),
            )
            .status
        };

        push_context_as(&sk, UE, "c1-pingpong", at_a); // A->B
        initiate_acr(&sk, UE, "b.2319-pingpong", "a.2319-pingpong"); // B->A
        let _ = acts();
        assert_eq!(cancel(), 204, "B->A");
        assert_eq!(acts(), vec!["FAILED".to_string()], "B->A notified once");
        assert!(held("c1-pingpong"), "B->A: the live context stays");
        assert_eq!(cancel(), 204, "B->A retransmitted");
        assert!(acts().is_empty(), "the retransmission is silent");
        assert!(held("c1-pingpong"), "and keeps the live context");

        push_context_as(&sk, UE, "c3-pingpong", at_a); // A->B again
        assert_eq!(cancel(), 204, "A->B again");
        assert_eq!(acts(), vec!["FAILED".to_string()], "a new ACR, notified");
        assert!(!held("c3-pingpong"), "its transferred context removed");
        assert!(held("c1-pingpong"), "c1 still kept");

        notifier::set_notifier(std::sync::Arc::new(notifier::QueueNotifier::default()));
        auth::clear_auth_jwks();
    }

    /// #2319, the ACR case sweep after R4: ping-pong with a stale ACR, at B.
    /// B initiated B->A (S-EES), whose result was reported only at A, so B's
    /// record stays INITIATED. The UE comes back A->B: c3 arrives (session at
    /// A's EAS), and the T-EAS at B reports it cancelled, naming A's EAS. That
    /// is the new ACR: 204, c3 removed, the live context c1 kept, and the
    /// stale B->A record left as it was.
    ///
    /// REVERT-VERIFIED: with the held rule tried first (in-progress record
    /// preferred, as before the sweep), the result lands on the stale B->A
    /// record, c3 is kept and the `held("c3...")` assertion fails.
    #[test]
    fn a_stale_acr_of_the_same_identity_does_not_take_a_new_acrs_report_2319() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        const UE: &str = "msisdn-2319-stale";
        let held = |cntx: &str| ees_self().read().unwrap().eec_context_pull(cntx).is_some();
        register_eas_at(&sk, &format!("eas.{UE}"), "b.2319-stale", "V2X");
        let at_a = &format!(
            r#","sessCntxs":{{"sessCntxs":[{{"easId":"eas.{UE}",
                "endPt":{{"fqdn":"a.2319-stale"}}}}]}}"#
        );
        push_context_as(&sk, UE, "c1-stale", at_a); // A->B
        initiate_acr(&sk, UE, "b.2319-stale", "a.2319-stale"); // B->A, never reported here
        push_context_as(&sk, UE, "c3-stale", at_a); // A->B again
        let resp = acr_status_update(
            &sk,
            &format!(
                r#"{{"easId":"eas.{UE}","actResultInfo":{{"actResult":"FAILED",
                    "actFailureCause":"ACR_CANCELLATION","ueId":"{UE}",
                    "easEndPoint":{{"fqdn":"a.2319-stale"}}}}}}"#
            ),
        );
        assert_eq!(resp.status, 204, "{:?}", resp.http.content);
        assert!(
            !held("c3-stale"),
            "the new ACR's transferred context removed"
        );
        assert!(held("c1-stale"), "the live context kept");
        assert_eq!(
            acr_status_of(UE),
            Some(acr::AcrStatus::Initiated),
            "the stale B->A record untouched"
        );
        auth::clear_auth_jwks();
    }

    /// #2319, R5-M1: the chain A->B->C seen at B. The record B keeps as
    /// T-EES of A->B (its claim on ctx-ab) survives B's own S-EES record of
    /// B->C at the same UE key. Claims are per ACR identity (R5-M2), so the
    /// context B held when it initiated B->C does not hide a late A->B report.
    /// - C1: A->B OK; B->C initiated and cancelled (ctx-ab kept); the A->B
    ///   OK retransmitted is a silent 204, and a conflicting A->B CANCEL too.
    /// - C2: B->C initiated first; then the late A->B OK: applied (204),
    ///   recorded apart; B->C's own OK still applies to B->C.
    ///
    /// REVERT-VERIFIED: with S-EES writes overwriting the UE key again, the
    /// A->B record and its claim are lost, the C1 retransmission is taken for
    /// a new ACR and notified, and the "C1.3/C1.4 silent" assertion fails;
    /// with claims not scoped to the identity, the late C2 report is answered
    /// 404 and its 204 assertion fails.
    #[test]
    fn a_chain_keeps_the_t_ees_record_and_its_claims_per_acr_2319() {
        use notifier::Notifier;
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let n = std::sync::Arc::new(notifier::QueueNotifier::default());
        notifier::set_notifier(n.clone());
        let held = |cntx: &str| ees_self().read().unwrap().eec_context_pull(cntx).is_some();
        for ue in ["msisdn-2319-chain1", "msisdn-2319-chain2"] {
            let cb = format!("http://act-{ue}/");
            register_eas_at(&sk, &format!("eas.{ue}"), &format!("b.{ue}"), "V2X");
            let req = SbiRequest::post("/eees-eel-acr/v1/subscriptions")
                .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EEL_ACR))
                .with_body(
                    format!(r#"{{"easId":"eas.{ue}","notificationUri":"{cb}"}}"#),
                    "application/json",
                );
            assert_eq!(block_on(ees_sbi_request_handler(req)).status, 201);
            let acts = || -> Vec<String> {
                n.drain()
                    .into_iter()
                    .filter(|q| q.callback_uri.starts_with(&cb))
                    .map(|q| {
                        serde_json::from_value::<acr::ACTStatusNotif>(q.body)
                            .unwrap()
                            .act_status
                    })
                    .collect()
            };
            let report = |result: &str, other: &str| {
                let r = if result == "CANCEL" {
                    r#""actResult":"FAILED","actFailureCause":"ACR_CANCELLATION""#
                } else {
                    r#""actResult":"SUCCESSFUL""#
                };
                acr_status_update(
                    &sk,
                    &format!(
                        r#"{{"easId":"eas.{ue}","actResultInfo":{{{r},"ueId":"{ue}",
                            "easEndPoint":{{"fqdn":"{other}.{ue}"}}}}}}"#
                    ),
                )
                .status
            };
            let ab = format!("ab-{ue}");
            push_context_as(
                &sk,
                ue,
                &ab,
                &format!(
                    r#","sessCntxs":{{"sessCntxs":[{{"easId":"eas.{ue}",
                        "endPt":{{"fqdn":"a.{ue}"}}}}]}}"#
                ),
            );
            let _ = acts();
            if ue.ends_with("chain1") {
                assert_eq!(report("OK", "a"), 204, "C1.1 A->B");
                assert_eq!(acts(), vec!["SUCCESSFUL".to_string()]);
                initiate_acr(&sk, ue, &format!("b.{ue}"), &format!("c.{ue}"));
                assert_eq!(report("CANCEL", "c"), 204, "C1.2 B->C");
                assert_eq!(acts(), vec!["FAILED".to_string()]);
                assert!(held(&ab), "C1.2: the live ctx-ab kept");
                assert_eq!(report("OK", "a"), 204, "C1.3 A->B retransmitted");
                assert_eq!(report("CANCEL", "a"), 204, "C1.4 conflicting");
                assert!(acts().is_empty(), "C1.3/C1.4 silent");
                assert!(held(&ab), "C1.4: ctx-ab kept");
            } else {
                initiate_acr(&sk, ue, &format!("b.{ue}"), &format!("c.{ue}"));
                assert_eq!(report("OK", "a"), 204, "C2.1 late A->B");
                assert_eq!(acts(), vec!["SUCCESSFUL".to_string()]);
                assert_eq!(report("OK", "c"), 204, "C2.2 B->C");
                assert_eq!(acts(), vec!["SUCCESSFUL".to_string()]);
                assert_eq!(acr_status_of(ue), Some(acr::AcrStatus::Completed));
                assert!(held(&ab));
            }
        }
        notifier::set_notifier(std::sync::Arc::new(notifier::QueueNotifier::default()));
        auth::clear_auth_jwks();
    }

    /// #2319, R5-M2: two ACs of one EEC relocate at once, two ACRs (the ACID
    /// is part of the ACR identity, TS 23.558 §8.8.2.4 step 2), at a T-EES
    /// that holds the one EEC context.
    /// - Sessions: the context lists the AC sessions at a1 (app1) and a2
    ///   (app2). app1's OK and app2's report are both applied. app2's
    ///   cancellation leaves the context, which app1's completed ACR relies
    ///   on.
    /// - Parameters: ac1 (a1->b1) and ac2 (a2->b2) for the same eecId keep two
    ///   records; both ACs' OKs are applied to their own.
    ///
    /// REVERT-VERIFIED: with the parameters keyed by eecId alone, ac2's
    /// overwrite ac1's and app1's OK is answered 404 (its 204 assertion
    /// fails); with the cancellation ignoring other ACRs' reliance, app2's
    /// cancellation removes the context and the "kept" assertion fails.
    #[test]
    fn two_acs_of_one_eec_relocate_as_two_acrs_2319() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let report = |app: &str, ue: &str, other: &str, result: &str| {
            let r = if result == "CANCEL" {
                r#""actResult":"FAILED","actFailureCause":"ACR_CANCELLATION""#
            } else {
                r#""actResult":"SUCCESSFUL""#
            };
            acr_status_update(
                &sk,
                &format!(
                    r#"{{"easId":"{app}.{ue}","actResultInfo":{{{r},"ueId":"{ue}",
                        "easEndPoint":{{"fqdn":"{other}.{ue}"}}}}}}"#
                ),
            )
            .status
        };
        let held = |c: &str| ees_self().read().unwrap().eec_context_pull(c).is_some();

        const U6: &str = "msisdn-2319-two-acs";
        register_eas_at(&sk, &format!("app1.{U6}"), &format!("b1.{U6}"), "V2X");
        register_eas_at(&sk, &format!("app2.{U6}"), &format!("b2.{U6}"), "V2X");
        push_context_json(
            &sk,
            U6,
            &format!(
                r#","sessCntxs":{{"sessCntxs":[
                    {{"easId":"app1.{U6}","endPt":{{"fqdn":"a1.{U6}"}}}},
                    {{"easId":"app2.{U6}","endPt":{{"fqdn":"a2.{U6}"}}}}]}}"#
            ),
        );
        assert_eq!(report("app1", U6, "a1", "OK"), 204, "app1");
        assert_eq!(report("app2", U6, "a2", "CANCEL"), 204, "app2, another ACR");
        assert!(held(&format!("cntx-{U6}")), "kept: app1's ACR relies on it");

        const U7: &str = "msisdn-2319-two-acs-params";
        register_eas_at(&sk, &format!("app1.{U7}"), &format!("b1.{U7}"), "V2X");
        register_eas_at(&sk, &format!("app2.{U7}"), &format!("b2.{U7}"), "V2X");
        for (ac, a, b) in [("ac1", "a1", "b1"), ("ac2", "a2", "b2")] {
            let params = format!(
                r#"{{"requestorId":"ees-src","eecId":"eec-{U7}","acId":"{ac}",
                    "sAsEndPoint":{{"fqdn":"{a}.{U7}"}},"tAsEndPoint":{{"fqdn":"{b}.{U7}"}},
                    "acrParams":{{"predictExpTime":"2030-01-01T00:00:00Z"}}}}"#
            );
            let req = SbiRequest::post("/eees-acr-param/v1/send-acrparamsinfo")
                .with_header("Authorization", params_bearer(&sk, "k1"))
                .with_body(params, "application/json");
            assert_eq!(block_on(ees_sbi_request_handler(req)).status, 204);
        }
        push_context_json(&sk, U7, "");
        assert_eq!(report("app1", U7, "a1", "OK"), 204, "ac1");
        assert_eq!(report("app2", U7, "a2", "OK"), 204, "ac2");
        for ac in ["ac1", "ac2"] {
            let st = ees_self()
                .read()
                .unwrap()
                .acr_params_find(&format!("eec-{U7}"), ac)
                .unwrap();
            assert_eq!(st.status, Some(acr::AcrStatus::Completed), "{ac}");
        }
        auth::clear_auth_jwks();
    }

    /// #2319, R5-M3: only an EAS of the ACR may report its ACT result. It is
    /// "the EAS involved" other than the one it names (TS 23.558 §8.8.3.8 step
    /// 2), registered here. Anything else is answered 404 and changes nothing.
    /// - X1, S-EES: an EAS of another application, registered here, reports
    ///   the ACR cancelled. 404, the ACR still in progress; its S-EAS's report
    ///   still applies.
    /// - X2, T-EES: an EAS of another application reports the transferred
    ///   context's ACR cancelled. 404, the context kept. (A session is with
    ///   the reporter's application: same EAS ID, TS 23.558 §7.2.4.)
    /// - X3, T-EES: the push named the T-EAS (`tgtEas`); an EAS of the same
    ///   application elsewhere reports. 404, the context kept; a context
    ///   pushed for that EAS is its to report.
    ///
    /// REVERT-VERIFIED: with the rule-1 reporter check dropped, X1's report
    /// fails the ACR and its 404 assertion fails; with the session's EAS ID
    /// not compared, X2's report removes the context and its 404 assertion
    /// fails; with `tgtEas` ignored, X3's report is applied and its 404
    /// assertion fails.
    #[test]
    fn an_eas_outside_the_acr_cannot_report_on_it_2319() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let report = |eas: &str, ue: &str, other: &str, result: &str| {
            let r = if result == "CANCEL" {
                r#""actResult":"FAILED","actFailureCause":"ACR_CANCELLATION""#
            } else {
                r#""actResult":"SUCCESSFUL""#
            };
            acr_status_update(
                &sk,
                &format!(
                    r#"{{"easId":"{eas}","actResultInfo":{{{r},"ueId":"{ue}",
                        "easEndPoint":{{"fqdn":"{other}"}}}}}}"#
                ),
            )
            .status
        };
        let held = |c: &str| ees_self().read().unwrap().eec_context_pull(c).is_some();
        let session_at = |eas: &str, at: &str| {
            format!(
                r#","sessCntxs":{{"sessCntxs":[{{"easId":"{eas}","endPt":{{"fqdn":"{at}"}}}}]}}"#
            )
        };

        const X1: &str = "msisdn-2319-x1";
        register_eas_at(&sk, "app.x1", "a.x1", "V2X");
        register_eas_at(&sk, "other.x1", "z.x1", "V2X");
        initiate_acr(&sk, X1, "a.x1", "b.x1");
        assert_eq!(report("other.x1", X1, "b.x1", "CANCEL"), 404, "X1");
        assert_eq!(acr_status_of(X1), Some(acr::AcrStatus::Initiated));
        assert_eq!(report("app.x1", X1, "b.x1", "OK"), 204, "X1, its S-EAS");
        assert_eq!(acr_status_of(X1), Some(acr::AcrStatus::Completed));

        const X2: &str = "msisdn-2319-x2";
        register_eas_at(&sk, "app.x2", "b.x2", "V2X");
        register_eas_at(&sk, "other.x2", "z.x2", "V2X");
        push_context_as(&sk, X2, "c-x2", &session_at("app.x2", "a.x2"));
        let keys = ees_self().read().unwrap().acr_state_keys();
        assert_eq!(report("other.x2", X2, "a.x2", "CANCEL"), 404, "X2");
        assert!(held("c-x2"), "X2: the context kept");
        assert_eq!(ees_self().read().unwrap().acr_state_keys(), keys);

        const X3: &str = "msisdn-2319-x3";
        register_eas_at(&sk, "app.x3", "b2.x3", "V2X");
        push_context_full(
            &sk,
            X3,
            "c1-x3",
            Some("b.x3"),
            &session_at("app.x3", "a.x3"),
        );
        assert_eq!(report("app.x3", X3, "a.x3", "CANCEL"), 404, "X3");
        assert!(held("c1-x3"), "X3: the context kept");
        push_context_full(
            &sk,
            X3,
            "c2-x3",
            Some("b2.x3"),
            &session_at("app.x3", "a.x3"),
        );
        assert_eq!(report("app.x3", X3, "a.x3", "CANCEL"), 204, "X3, its T-EAS");
        assert!(
            !held("c2-x3") && held("c1-x3"),
            "X3: only its context removed"
        );
        auth::clear_auth_jwks();
    }

    /// #2319, self-review: the finished ACRs of one UE moved off its key are
    /// bounded. A UE relocating here over and over (each time with a context
    /// cancelled away) keeps at most `ACR_ARCHIVE_KEEP` of them, the newest.
    /// A finished ACR whose context is still held here is never dropped: its
    /// claim keeps a report on another ACR from tying (and, on cancellation,
    /// deleting) that context, and its retransmission stays silent.
    ///
    /// REVERT-VERIFIED: with no pruning the UE's records grow to 12 and the
    /// bound assertion fails; with pruning blind to live claims the c-live
    /// record goes and its "kept" assertion fails.
    #[test]
    fn a_ues_finished_acrs_are_bounded_but_live_claims_kept_2319() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        const U: &str = "msisdn-2319-bound";
        let report = |result: &str| {
            let r = if result == "CANCEL" {
                r#""actResult":"FAILED","actFailureCause":"ACR_CANCELLATION""#
            } else {
                r#""actResult":"SUCCESSFUL""#
            };
            acr_status_update(
                &sk,
                &format!(
                    r#"{{"easId":"app.{U}","actResultInfo":{{{r},"ueId":"{U}",
                        "easEndPoint":{{"fqdn":"a.{U}"}}}}}}"#
                ),
            )
            .status
        };
        let session = format!(
            r#","sessCntxs":{{"sessCntxs":[{{"easId":"app.{U}","endPt":{{"fqdn":"a.{U}"}}}}]}}"#
        );
        let keys = || {
            ees_self()
                .read()
                .unwrap()
                .acr_state_keys()
                .into_iter()
                .filter(|k| k == &format!("ue:{U}") || k.starts_with(&format!("ue:{U}@")))
                .collect::<Vec<_>>()
        };
        register_eas_at(&sk, &format!("app.{U}"), &format!("b.{U}"), "V2X");

        push_context_as(&sk, U, "c0", &session);
        assert_eq!(report("CANCEL"), 204);
        push_context_as(&sk, U, "c-live", &session);
        assert_eq!(report("OK"), 204);
        for i in 1..=10 {
            push_context_as(&sk, U, &format!("c{i}"), &session);
            assert_eq!(report("CANCEL"), 204, "ACR {i}");
        }
        let k = keys();
        assert!(
            k.len() <= context::ACR_ARCHIVE_KEEP + 2,
            "bounded: the UE key, c-live's and the newest dead ones: {k:?}"
        );
        assert!(k.contains(&format!("ue:{U}@c-live")), "kept: {k:?}");
        assert!(k.contains(&format!("ue:{U}@c10")), "the newest kept: {k:?}");
        assert!(ees_self()
            .read()
            .unwrap()
            .eec_context_pull("c-live")
            .is_some());
        assert_eq!(report("OK"), 204, "c-live's retransmission");
        assert_eq!(keys(), k, "silent: nothing new");
        auth::clear_auth_jwks();
    }

    /// #2319, R1 M2: the EES that holds the ACR (its S-EES, or both ends) has
    /// no context transferred for it. A context it holds for the UE (from an
    /// earlier relocation to it) is the UE's live one, and a cancellation
    /// reported by either EAS keeps it.
    ///
    /// REVERT-VERIFIED: with the clean-up removing every context of the UE
    /// (the first version), the S-EAS-reported cancellation drops the live
    /// context and the `context_held` assertion fails.
    #[test]
    fn a_cancellation_at_the_ees_holding_the_acr_keeps_the_ues_live_context_2319() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        for (ue, other) in [
            // The S-EAS reports, naming the T-EAS.
            ("msisdn-2319-sees-s", "t"),
            // The T-EAS reports to the same EES (the EES does not change).
            ("msisdn-2319-sees-t", "s"),
        ] {
            push_context(&sk, ue, &format!("a.{ue}")); // the UE moved here before
                                                       // Both EASes registered here (R5-M3: the reporter is one of them).
            register_eas_at(&sk, &format!("eas.{ue}"), &format!("s.{ue}"), "V2X");
            register_eas_at(&sk, &format!("eas.{ue}"), &format!("t.{ue}"), "V2X");
            initiate_acr(&sk, ue, &format!("s.{ue}"), &format!("t.{ue}"));
            let resp = acr_status_update(
                &sk,
                &format!(
                    r#"{{"easId":"eas.{ue}","actResultInfo":{{"actResult":"FAILED",
                        "actFailureCause":"ACR_CANCELLATION","ueId":"{ue}",
                        "easEndPoint":{{"fqdn":"{other}.{ue}"}}}}}}"#
                ),
            );
            assert_eq!(resp.status, 204);
            assert_eq!(acr_status_of(ue), Some(acr::AcrStatus::Failed));
            assert!(context_held(ue), "{ue}: the live context stays");
        }
        auth::clear_auth_jwks();
    }

    /// #2319, R1 m3: both EASes of one ACR report its result to the same EES
    /// (TS 23.558 §8.8.3.8 step 1 allows either): ACR_COMPLETE and the ACT
    /// status notification go out once. A later conflicting result leaves the
    /// first standing.
    ///
    /// REVERT-VERIFIED: with the `first` guard removed (every report applied
    /// and notified), the T-EAS's report emits a second ACR_COMPLETE and the
    /// count assertion fails.
    #[test]
    fn an_acr_result_is_notified_once_however_often_it_is_reported_2319() {
        use notifier::Notifier;
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let n = std::sync::Arc::new(notifier::QueueNotifier::default());
        notifier::set_notifier(n.clone());
        const UE: &str = "msisdn-2319-once";
        const EAS: &str = "eas.msisdn-2319-once";
        const CB: &str = "http://eec-2319-once/";
        // Both EASes registered here, both report (R5-M3).
        register_eas_at(&sk, EAS, "s.2319-once", "V2X");
        register_eas_at(&sk, EAS, "t.2319-once", "V2X");
        initiate_acr(&sk, UE, "s.2319-once", "t.2319-once");
        create_acrevents_ok(
            &sk,
            &format!(
                r#"{{"eecId":"eec-2319-once","ueId":"{UE}","easIds":["{EAS}"],
                    "eventIds":"ACR_COMPLETE","notificationDestination":"{CB}"}}"#
            ),
        );
        let req = SbiRequest::post("/eees-eel-acr/v1/subscriptions")
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EEL_ACR))
            .with_body(
                format!(r#"{{"easId":"{EAS}","notificationUri":"{CB}act"}}"#),
                "application/json",
            );
        assert_eq!(block_on(ees_sbi_request_handler(req)).status, 201);
        let _ = n.drain();
        let report = |result: &str, other: &str| {
            acr_status_update(
                &sk,
                &format!(
                    r#"{{"easId":"{EAS}","actResultInfo":{{"actResult":"{result}","ueId":"{UE}",
                        "easEndPoint":{{"fqdn":"{other}.2319-once"}}}}}}"#
                ),
            )
            .status
        };
        assert_eq!(report("SUCCESSFUL", "t"), 204); // the S-EAS
        assert_eq!(report("SUCCESSFUL", "s"), 204); // the T-EAS
        assert_eq!(report("SUCCESSFUL", "t"), 204); // a retransmission
        assert_eq!(report("FAILED", "s"), 204); // a conflicting later result
        let sent: Vec<_> = n
            .drain()
            .into_iter()
            .filter(|q| q.callback_uri.starts_with(CB))
            .map(|q| q.kind)
            .collect();
        assert_eq!(
            sent.iter().filter(|&&k| k == "ACRInfoNotification").count(),
            1,
            "{sent:?}"
        );
        assert_eq!(
            sent.iter().filter(|&&k| k == "ACTStatusNotif").count(),
            1,
            "{sent:?}"
        );
        assert_eq!(acr_status_of(UE), Some(acr::AcrStatus::Completed));

        notifier::set_notifier(std::sync::Arc::new(notifier::QueueNotifier::default()));
        auth::clear_auth_jwks();
    }

    /// #2319: `actResultInfo` without its mandatory `ueId` or `easEndPoint`, or
    /// with an `actResult` that is neither SUCCESSFUL nor FAILED, is refused
    /// with 400 and leaves the ACR as it was.
    ///
    /// REVERT-VERIFIED: with `act_result_info` back to untyped JSON (the
    /// `ueId`/`easEndPoint` requirement gone and only `actResult` read), the
    /// body without `ueId` is accepted and the first 400 assertion fails.
    #[test]
    fn an_act_result_without_ue_or_endpoint_is_refused_2319() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        const UE: &str = "msisdn-2319-bad";
        initiate_acr(&sk, UE, "s.2319-bad", "t.2319-bad");

        for (info, cause) in [
            (
                r#"{"actResult":"SUCCESSFUL","easEndPoint":{"fqdn":"t.2319-bad"}}"#,
                "MANDATORY_IE_MISSING",
            ),
            (
                r#"{"actResult":"SUCCESSFUL","ueId":"msisdn-2319-bad"}"#,
                "MANDATORY_IE_MISSING",
            ),
            (
                r#"{"actResult":"SUCCESSFUL","ueId":"msisdn-2319-bad","easEndPoint":{}}"#,
                "MANDATORY_IE_MISSING",
            ),
            (
                r#"{"actResult":"MAYBE","ueId":"msisdn-2319-bad","easEndPoint":{"fqdn":"t.2319-bad"}}"#,
                "MANDATORY_IE_INCORRECT",
            ),
        ] {
            let resp = acr_status_update(
                &sk,
                &format!(r#"{{"easId":"eas.2319-bad","actResultInfo":{info}}}"#),
            );
            assert_eq!(resp.status, 400, "{info}");
            assert!(
                resp.http.content.as_deref().unwrap().contains(cause),
                "{info}: {:?}",
                resp.http.content
            );
        }
        assert_eq!(acr_status_of(UE), Some(acr::AcrStatus::Initiated));
        auth::clear_auth_jwks();
    }

    /// #2319: an ACT result naming no ACR this EES holds — an unknown UE, or the
    /// UE's ACR but an endpoint that is neither its S-EAS nor its T-EAS — is
    /// answered 404 `RESOURCE_NOT_FOUND` and writes nothing.
    ///
    /// REVERT-VERIFIED: with the endpoint check dropped from the ACR lookup
    /// (any ACR of the UE matches), the wrong-endpoint update completes the ACR
    /// and its 404 assertion fails.
    #[test]
    fn an_act_result_for_no_acr_is_404_and_writes_nothing_2319() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        const UE: &str = "msisdn-2319-none";
        initiate_acr(&sk, UE, "s.2319-none", "t.2319-none");
        let keys_before = {
            let mut k = ees_self().read().unwrap().acr_state_keys();
            k.sort();
            k
        };

        for (ue, fqdn) in [
            ("msisdn-2319-nobody", "t.2319-none"),
            (UE, "elsewhere.2319-none"),
        ] {
            let resp = acr_status_update(
                &sk,
                &format!(
                    r#"{{"easId":"eas.2319-none","actResultInfo":{{"actResult":"SUCCESSFUL",
                        "ueId":"{ue}","easEndPoint":{{"fqdn":"{fqdn}"}}}}}}"#
                ),
            );
            assert_eq!(resp.status, 404, "{ue} @ {fqdn}");
            assert!(resp
                .http
                .content
                .as_deref()
                .unwrap()
                .contains("RESOURCE_NOT_FOUND"));
        }
        assert_eq!(acr_status_of(UE), Some(acr::AcrStatus::Initiated));
        let mut keys_after = ees_self().read().unwrap().acr_state_keys();
        keys_after.sort();
        assert_eq!(keys_before, keys_after, "a 404 writes no record");

        // An update with no ACT result touches no ACR either (its EDGE-3 part
        // names no subscription this EES holds: 200, FAILED).
        let resp = acr_status_update(&sk, r#"{"easId":"eas.2319-none","e3SubscIds":["s-1"]}"#);
        assert_eq!(resp.status, 200);
        assert_eq!(acr_status_of(UE), Some(acr::AcrStatus::Initiated));
        auth::clear_auth_jwks();
    }

    // ---- #2324: a discovery miss is 204 No Content (TS 24.558 §5.3.2.2.2) ----

    /// #2324: a valid discovery request that matches no EAS is answered 204
    /// with no body; one that matches still gets the 200 `EasDiscoveryResp`
    /// with a non-empty `discoveredEas`; an invalid one is still 400.
    ///
    /// REVERT-VERIFIED: with the `is_empty` 204 branch removed from
    /// `handle_eas_discover`, the miss is answered 200 with
    /// `{"discoveredEas":[]}` and the 204 assertion fails.
    #[test]
    fn a_discovery_miss_is_204_with_no_body_2324() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let discover = |body: &str| -> SbiResponse {
            let req = SbiRequest::post("/eees-easdiscovery/v1/eas-profiles/request-discovery")
                .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EASDISCOVERY))
                .with_body(body, "application/json");
            block_on(ees_sbi_request_handler(req))
        };
        register_eas(&sk, "eas-2324.example.com", "V2X");

        let miss = discover(
            r#"{"requestorId":"eec-2324","easDiscoveryFilter":{"easChars":[{"easId":"eas-2324-none.example.com"}]}}"#,
        );
        assert_eq!(miss.status, 204);
        assert!(
            miss.http.content.as_deref().unwrap_or("").is_empty(),
            "204 carries no body: {:?}",
            miss.http.content
        );

        let hit = discover(
            r#"{"requestorId":"eec-2324","suppFeat":"1","easDiscoveryFilter":{"easChars":[{"easId":"eas-2324.example.com"}]}}"#,
        );
        assert_eq!(hit.status, 200);
        let dr: EasDiscoveryResp =
            serde_json::from_str(hit.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(dr.discovered_eas.len(), 1);
        assert_eq!(dr.discovered_eas[0].eas.eas_id, "eas-2324.example.com");
        assert_eq!(dr.supp_feat.as_deref(), Some("1"));

        // #3727: the object of TS 24.558, and one that names nobody or two.
        for (requestor, status) in [
            (r#"{"eecId":"eec-2324"}"#, 200),
            (r#"{"easId":"s-eas"}"#, 200),
            (r#"{"eesId":"s-ees"}"#, 200),
            ("{}", 400),
            (r#"{"eecId":"eec-2324","easId":"s-eas"}"#, 400),
        ] {
            let answer = discover(&format!(
                r#"{{"requestorId":{requestor},"easDiscoveryFilter":{{"easChars":[{{"easId":"eas-2324.example.com"}}]}}}}"#
            ));
            assert_eq!(answer.status, status, "{requestor}");
        }

        // No requestorId: a client-side error, still 400.
        let bad =
            discover(r#"{"easDiscoveryFilter":{"easChars":[{"easId":"eas-2324.example.com"}]}}"#);
        assert_eq!(bad.status, 400);

        auth::clear_auth_jwks();
    }

    // ---- #2319: the T-EAS's EDGE-3 subscriptions follow it (TS 23.558
    // §8.8.3.8 step 2, TS 29.558 Table 8.9.6.2.2-1) -----------------------------

    /// Create one EDGE-3 subscription of each family for `eas` as consumer
    /// `who`, notifying `cb`; returns (AC info id, ACR mgnt id, ACT status id).
    fn e3_subscriptions(sk: &SigningKey, who: &str, eas: &str, cb: &str) -> [String; 3] {
        let create = |path: &str, scope: &str, body: String| -> String {
            let req = SbiRequest::post(path)
                .with_header("Authorization", bearer_sub(sk, "k1", scope, who))
                .with_body(body, "application/json");
            let resp = block_on(ees_sbi_request_handler(req));
            assert_eq!(resp.status, 201, "{path}: {:?}", resp.http.content);
            let loc = resp.http.get_header("location").cloned().unwrap();
            loc.rsplit('/').next().unwrap().to_string()
        };
        register_eas_as_2634(sk, who, eas, &format!(r#"{{"fqdn":"{eas}"}}"#));
        [
            create(
                APPCLIENTINFO_RESOURCES_PATH,
                auth::SCOPE_APPCLIENTINFORMATION,
                format!(r#"{{"easId":"{eas}","notificationDestination":"{cb}/acinfo"}}"#),
            ),
            create(
                ACRMGNTEVENT_SUBSCRIPTIONS_PATH,
                auth::SCOPE_ACRMGNTEVENT,
                format!(
                    r#"{{"easId":"{eas}","eventSubscs":[{{"event":"ACT_START_STOP"}}],
                        "notificationDestination":"{cb}/acrmgnt"}}"#
                ),
            ),
            create(
                "/eees-eel-acr/v1/subscriptions",
                auth::SCOPE_EEL_ACR,
                format!(r#"{{"easId":"{eas}","notificationUri":"{cb}/act"}}"#),
            ),
        ]
    }

    /// The notification targets of the three EDGE-3 subscriptions, read from
    /// the store.
    fn e3_targets(ids: &[String; 3]) -> [Option<String>; 3] {
        let ctx = ees_self();
        let c = ctx.read().unwrap();
        [
            c.acinfo_find(&ids[0])
                .and_then(|s| s.notification_destination),
            c.acrmgnt_sub_find(&ids[1])
                .map(|s| s.notification_destination),
            c.act_status_sub_find(&ids[2]).map(|s| s.notification_uri),
        ]
    }

    fn e3_status(resp: &SbiResponse) -> String {
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        let st: acr::ACRDataStatus =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(st.e3_subsc_ids.is_none(), "subscription ids are kept");
        st.e3_subscs_status
    }

    /// #2319 (EDGE-3 part): the T-EAS names its EDGE-3 subscriptions and its
    /// new Notification Target Address; the EES redirects all of them and
    /// answers 200 `e3SubscsStatus: SUCCESSFUL`, and the next notification
    /// goes to the new address. Without `e3SubscIds` the update covers every
    /// EDGE-3 subscription of the EAS. Both members used to be accepted and
    /// ignored (204).
    ///
    /// REVERT-VERIFIED: with the `if let Some(uri) = uri` block removed from
    /// `e3_subscriptions_update` (status still reported, nothing redirected),
    /// the targets keep the old address and the first `e3_targets` assertion
    /// fails.
    #[test]
    fn an_acr_status_update_redirects_the_eas_edge3_subscriptions_2319() {
        use notifier::Notifier;
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let n = std::sync::Arc::new(notifier::QueueNotifier::default());
        notifier::set_notifier(n.clone());
        const EAS: &str = "eas-e3-2319.example.com";
        const WHO: &str = "eas-consumer-e3-2319";
        let ids = e3_subscriptions(&sk, WHO, EAS, "http://s-eas.e3-2319/cb");
        let update = |body: String| {
            let req = SbiRequest::post("/eees-acrstatus-update/v1/request-acrupdate")
                .with_header(
                    "Authorization",
                    bearer_sub(&sk, "k1", auth::SCOPE_ACRSTATUS_UPDATE, WHO),
                )
                .with_body(body, "application/json");
            block_on(ees_sbi_request_handler(req))
        };

        let resp = update(format!(
            r#"{{"easId":"{EAS}","e3SubscIds":["{}","{}","{}"],
                "e3NotificationUri":"http://t-eas.e3-2319/cb"}}"#,
            ids[0], ids[1], ids[2]
        ));
        assert_eq!(e3_status(&resp), "SUCCESSFUL");
        assert_eq!(
            e3_targets(&ids),
            [(); 3].map(|_| Some("http://t-eas.e3-2319/cb".to_string()))
        );

        // The ACT status notification now reaches the T-EAS.
        let _ = n.drain();
        assert_eq!(
            ees_self()
                .read()
                .unwrap()
                .notify_act_status_subscribers(EAS, acr::ACT_RESULT_SUCCESSFUL),
            1
        );
        let sent: Vec<_> = n
            .drain()
            .into_iter()
            .filter(|q| q.kind == "ACTStatusNotif")
            .map(|q| q.callback_uri)
            .collect();
        assert_eq!(sent, vec!["http://t-eas.e3-2319/cb/act-status".to_string()]);

        // No e3SubscIds: every EDGE-3 subscription of the EAS is redirected.
        let resp = update(format!(
            r#"{{"easId":"{EAS}","e3NotificationUri":"http://t-eas2.e3-2319/cb"}}"#
        ));
        assert_eq!(e3_status(&resp), "SUCCESSFUL");
        assert_eq!(
            e3_targets(&ids),
            [(); 3].map(|_| Some("http://t-eas2.e3-2319/cb".to_string()))
        );

        // e3SubscIds alone: the EES confirms they are available, changes none.
        let resp = update(format!(
            r#"{{"easId":"{EAS}","e3SubscIds":["{}"]}}"#,
            ids[1]
        ));
        assert_eq!(e3_status(&resp), "SUCCESSFUL");
        assert_eq!(
            e3_targets(&ids),
            [(); 3].map(|_| Some("http://t-eas2.e3-2319/cb".to_string()))
        );

        notifier::set_notifier(std::sync::Arc::new(notifier::QueueNotifier::default()));
        auth::clear_auth_jwks();
    }

    /// #2319 (EDGE-3 part): the update is all or nothing, and only for the
    /// request's own subscriptions. A list naming an unknown subscription,
    /// another EAS's, or one another consumer created answers 200
    /// `e3SubscsStatus: FAILED` and redirects none; an EAS with no EDGE-3
    /// subscription at all fails the same way. An empty `e3SubscIds` or
    /// `e3NotificationUri` is 400 `OPTIONAL_IE_INCORRECT`.
    ///
    /// REVERT-VERIFIED: with the `may_touch` owner check dropped from
    /// `e3_subscriptions_update` (easId alone admits), the other consumer's
    /// update succeeds and its FAILED assertion fails.
    #[test]
    fn an_edge3_update_for_subscriptions_not_the_callers_fails_and_changes_nothing_2319() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        const EAS: &str = "eas-e3f-2319.example.com";
        const OTHER_EAS: &str = "eas-e3f-other-2319.example.com";
        const WHO: &str = "eas-consumer-e3f-2319";
        const OLD: &str = "http://s-eas.e3f-2319/cb";
        let ids = e3_subscriptions(&sk, WHO, EAS, OLD);
        let theirs = e3_subscriptions(&sk, WHO, OTHER_EAS, OLD);
        let unchanged = [
            Some(format!("{OLD}/acinfo")),
            Some(format!("{OLD}/acrmgnt")),
            Some(format!("{OLD}/act")),
        ];
        let update = |who: &str, body: String| {
            let req = SbiRequest::post("/eees-acrstatus-update/v1/request-acrupdate")
                .with_header(
                    "Authorization",
                    bearer_sub(&sk, "k1", auth::SCOPE_ACRSTATUS_UPDATE, who),
                )
                .with_body(body, "application/json");
            block_on(ees_sbi_request_handler(req))
        };
        let redirect = |list: &str| {
            format!(
                r#"{{"easId":"{EAS}","e3SubscIds":[{list}],"e3NotificationUri":"http://t.e3f-2319/cb"}}"#
            )
        };

        for list in [
            format!(r#""{}","no-such-subscription""#, ids[0]),
            format!(r#""{}","{}""#, ids[1], theirs[1]),
        ] {
            assert_eq!(e3_status(&update(WHO, redirect(&list))), "FAILED", "{list}");
            assert_eq!(e3_targets(&ids), unchanged, "{list}");
            assert_eq!(e3_targets(&theirs), unchanged, "{list}");
        }
        // Another consumer, the same easId: not its subscriptions.
        let all = format!(r#""{}","{}","{}""#, ids[0], ids[1], ids[2]);
        assert_eq!(
            e3_status(&update("eas-consumer-intruder-2319", redirect(&all))),
            "FAILED"
        );
        assert_eq!(e3_targets(&ids), unchanged);
        // An EAS with no EDGE-3 subscription here.
        let resp = update(
            WHO,
            r#"{"easId":"eas-e3f-none-2319","e3NotificationUri":"http://t.e3f-2319/cb"}"#.into(),
        );
        assert_eq!(e3_status(&resp), "FAILED");

        for body in [
            format!(r#"{{"easId":"{EAS}","e3SubscIds":[]}}"#),
            format!(r#"{{"easId":"{EAS}","e3SubscIds":[""]}}"#),
            format!(r#"{{"easId":"{EAS}","e3NotificationUri":" "}}"#),
        ] {
            let resp = update(WHO, body.clone());
            assert_eq!(resp.status, 400, "{body}");
            assert!(resp
                .http
                .content
                .as_deref()
                .unwrap()
                .contains("OPTIONAL_IE_INCORRECT"));
        }
        assert_eq!(e3_targets(&ids), unchanged);
        auth::clear_auth_jwks();
    }

    // ---- #2317: EASProfile carries every member of its schema ----------------

    /// Every `EASProfile` member of `TS29558_Eees_EASRegistration.yaml`, in
    /// the spec's shapes (a hand-written body, not one built from our types).
    const FULL_EAS_PROFILE_2317: &str = r#"{
        "easId":"eas-full-2317.example.com",
        "endPt":{"fqdn":"eas-full-2317.example.com","ipv4Addrs":["198.51.100.17"]},
        "allowedPlmnId":{"mcc":"001","mnc":"01"},
        "allowedPlmnIds":[{"mcc":"001","mnc":"01"},{"mcc":"001","mnc":"02","nid":"000007ed9d5"}],
        "easBdlInfos":[{"bdlType":"DIRECT","bdlId":"bdl-1","easIdsList":["eas-a","eas-b"],
                        "easBdlReqs":{"coordinatedEasDisc":true},"mainEasId":"eas-a"}],
        "acIds":["ac-full-2317"],
        "provId":"asp-2317",
        "type":"V2X",
        "scheds":[{"daysOfWeek":[1,2,3,4,5],"timeOfDayStart":"08:00:00","timeOfDayEnd":"18:00:00+01:00"}],
        "svcArea":{"topServAr":{"tais":[{"plmnId":{"mcc":"001","mnc":"01"},"tac":"000001"}],
                                "ncgis":[{"plmnId":{"mcc":"001","mnc":"01"},"nrCellId":"000000001"}],
                                "plmnIds":[{"mcc":"001","mnc":"01"}]},
                   "geoServAr":{"geoArs":[{"shape":"POINT","point":{"lon":13.4,"lat":52.5}}],
                                "civicAddrs":[{"country":"DE","A1":"Berlin"}]}},
        "svcKpi":{"maxReqRate":100,"maxRespTime":10,"avail":99,"avlComp":50,"avlGraComp":5,
                  "avlMem":1024,"avlStrg":2048,"connBand":"100 Mbps"},
        "permLvl":["GOLD","SILVER"],
        "easFeats":["feat-a"],
        "appLocs":[{"dnai":"dnai-2317","routeProfId":"rp-1"}],
        "svcContSupp":["EEC_INITIATED","EAS_DECIDED"],
        "svcContSuppExt1":[{"bdlType":"PROXY","bdlId":"bdl-2"}],
        "transContSupp":{"transProtocs":["QUIC","TCP_TLS"]},
        "avlRep":3600,
        "statusVal":"ENABLED",
        "genCtxDur":5,
        "easSyncSupp":true,
        "assoDevList":[{"devInfo":"joystick-7","devType":"JOY_STICK"}]
    }"#;

    /// #2317: a registration carrying every `EASProfile` member is stored and
    /// read back member for member (GET), and discovery returns it whole.
    /// Before, `allowedPlmnId(s)`, `easBdlInfos`, `permLvl`, `appLocs`,
    /// `transContSupp`, `avlRep`, `genCtxDur`, `easSyncSupp` and `assoDevList`
    /// were dropped, and the spec-shaped `svcArea` (`topServAr`/`geoServAr`)
    /// came back empty.
    ///
    /// REVERT-VERIFIED: with `perm_lvl` given `#[serde(skip)]` (dropped as
    /// before), the GET body lacks `permLvl` and the round-trip assertion
    /// fails.
    #[test]
    fn every_eas_profile_member_round_trips_2317() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let prof: serde_json::Value = serde_json::from_str(FULL_EAS_PROFILE_2317).unwrap();
        let req = SbiRequest::post(EASREG_REGISTRATIONS_PATH)
            .with_header(
                "Authorization",
                bearer(&sk, "k1", auth::SCOPE_EASREGISTRATION),
            )
            .with_body(format!(r#"{{"easProf":{prof}}}"#), "application/json");
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        let loc = resp.http.get_header("location").cloned().unwrap();

        let req = SbiRequest::get(loc).with_header(
            "Authorization",
            bearer(&sk, "k1", auth::SCOPE_EASREGISTRATION),
        );
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let got: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            got["easProf"], prof,
            "every member is stored and returned as sent"
        );

        let req = SbiRequest::post("/eees-easdiscovery/v1/eas-profiles/request-discovery")
            .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EASDISCOVERY))
            .with_body(
                r#"{"requestorId":"eec-2317","easDiscoveryFilter":{"easChars":[{"easId":"eas-full-2317.example.com"}]}}"#,
                "application/json",
            );
        let resp = block_on(ees_sbi_request_handler(req));
        assert_eq!(resp.status, 200);
        let found: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(found["discoveredEas"][0]["eas"], prof);
        auth::clear_auth_jwks();
    }

    /// #2317: the schema's constraints on an `EASProfile` are enforced on
    /// create, replace and merge-patch: `type`/`flexEasType` and
    /// `status`/`statusVal` are mutually exclusive, `svcContSuppExt1` needs
    /// `svcContSupp`, an `EASBundleInfo` needs `bdlId` or `easIdsList`, and a
    /// schedule's day and times must be valid.
    ///
    /// The ProblemDetails `cause` of an error response.
    fn problem_cause(resp: &SbiResponse) -> String {
        let v: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap();
        v["cause"].as_str().unwrap_or_default().to_string()
    }

    /// REVERT-VERIFIED: with the `status`/`statusVal` check removed from
    /// `EasProfile::validate`, the registration carrying both is accepted and
    /// its 400 assertion fails. With a PATCH's broken profile mapped back to
    /// `UpdateError::Invalid` (R2-m2), the PATCH cause assertion fails
    /// (MANDATORY_IE_MISSING).
    #[test]
    fn an_eas_profile_breaking_its_schema_is_refused_2317() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        let send = |method: &str, path: &str, body: String| -> SbiResponse {
            let req = match method {
                "POST" => SbiRequest::post(path),
                "PUT" => SbiRequest::put(path),
                _ => SbiRequest::patch(path),
            };
            let ct = if method == "PATCH" {
                "application/merge-patch+json"
            } else {
                "application/json"
            };
            let req = req
                .with_header(
                    "Authorization",
                    bearer(&sk, "k1", auth::SCOPE_EASREGISTRATION),
                )
                .with_body(body, ct);
            block_on(ees_sbi_request_handler(req))
        };
        const BASE: &str = r#""easId":"eas-bad-2317","endPt":{"fqdn":"eas-bad-2317"}"#;
        for extra in [
            r#""status":"up","statusVal":"ENABLED""#,
            r#""type":"V2X","flexEasType":"robots""#,
            r#""svcContSuppExt1":[{"bdlType":"PROXY","bdlId":"b"}]"#,
            r#""easBdlInfos":[{"bdlType":"DIRECT"}]"#,
            r#""scheds":[{"daysOfWeek":[8]}]"#,
            r#""scheds":[{"timeOfDayStart":"25:00:00"}]"#,
        ] {
            let resp = send(
                "POST",
                EASREG_REGISTRATIONS_PATH,
                format!(r#"{{"easProf":{{{BASE},{extra}}}}}"#),
            );
            assert_eq!(resp.status, 400, "{extra}");
            assert!(
                resp.http
                    .content
                    .as_deref()
                    .unwrap()
                    .contains("MANDATORY_IE_INCORRECT"),
                "{extra}: {:?}",
                resp.http.content
            );
        }

        let resp = send(
            "POST",
            EASREG_REGISTRATIONS_PATH,
            format!(r#"{{"easProf":{{{BASE},"status":"up"}}}}"#),
        );
        assert_eq!(resp.status, 201);
        let loc = resp.http.get_header("location").cloned().unwrap();
        // Replace with both: refused.
        let put = send(
            "PUT",
            &loc,
            format!(r#"{{"easProf":{{{BASE},"status":"up","statusVal":"ENABLED"}}}}"#),
        );
        assert_eq!(put.status, 400);
        assert_eq!(problem_cause(&put), "MANDATORY_IE_INCORRECT");
        // Adding statusVal by merge-patch while status stays: refused, with
        // the same cause as a PUT (R2-m2); with status removed (null) in the
        // same patch: accepted.
        let patch = send(
            "PATCH",
            &loc,
            r#"{"easProf":{"statusVal":"ENABLED"}}"#.into(),
        );
        assert_eq!(patch.status, 400);
        assert_eq!(problem_cause(&patch), "MANDATORY_IE_INCORRECT");
        assert_eq!(
            send(
                "PATCH",
                &loc,
                r#"{"easProf":{"status":null,"statusVal":"ENABLED"}}"#.into()
            )
            .status,
            200
        );
        auth::clear_auth_jwks();
    }

    /// #2318: every `EasCharacteristics` member an `EASProfile` member answers
    /// narrows discovery: `easProvId` (provId), `stdEasType` (type), `easType`
    /// (flexEasType), `easSyncInd` (easSyncSupp), `easSched` (scheds, the
    /// whole window), `svcArea` (`LocationArea5G` within the svcArea),
    /// `easSvcContinuity` (svcContSupp), `svcPermLevel` (permLvl), `svcFeats`
    /// (easFeats) and `easBundleInfo` (easBdlInfos). Before, only `easId`,
    /// `easType` (wrongly against the category) and a non-spec `svcArea`
    /// shape were read; the rest were dropped and matched everything. An
    /// entry carrying no member, both type members, or a broken window is 400.
    ///
    /// REVERT-VERIFIED: with the `svcPermLevel` check removed from
    /// `EasCharacteristics::matches`, the `TRIAL` filter still finds the full
    /// profile and its assertion fails.
    #[test]
    fn every_eas_characteristic_narrows_discovery_2318() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_init(512);
        let sk = signing_key();
        auth::set_auth_jwks(jwks_for(&sk, "k1"));
        const FULL: &str = "eas-chars-full-2318.example.com";
        const FLEX: &str = "eas-chars-flex-2318.example.com";
        let full = FULL_EAS_PROFILE_2317.replace("eas-full-2317.example.com", FULL);
        let flex = format!(
            r#"{{"easId":"{FLEX}","endPt":{{"fqdn":"{FLEX}"}},"flexEasType":"robots-2318"}}"#
        );
        for prof in [&full, &flex] {
            let req = SbiRequest::post(EASREG_REGISTRATIONS_PATH)
                .with_header(
                    "Authorization",
                    bearer(&sk, "k1", auth::SCOPE_EASREGISTRATION),
                )
                .with_body(format!(r#"{{"easProf":{prof}}}"#), "application/json");
            assert_eq!(block_on(ees_sbi_request_handler(req)).status, 201);
        }
        let discover = |chars: &str| -> SbiResponse {
            let req = SbiRequest::post("/eees-easdiscovery/v1/eas-profiles/request-discovery")
                .with_header("Authorization", bearer(&sk, "k1", auth::SCOPE_EASDISCOVERY))
                .with_body(
                    format!(
                        r#"{{"requestorId":"eec-2318","easDiscoveryFilter":{{"easChars":[{chars}]}}}}"#
                    ),
                    "application/json",
                );
            block_on(ees_sbi_request_handler(req))
        };
        // Which of this test's two EASes a filter entry finds.
        let found = |chars: &str| -> Vec<&'static str> {
            let resp = discover(chars);
            if resp.status == 204 {
                return Vec::new();
            }
            assert_eq!(resp.status, 200, "{chars}: {:?}", resp.http.content);
            let dr: EasDiscoveryResp =
                serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
            [FULL, FLEX]
                .into_iter()
                .filter(|id| dr.discovered_eas.iter().any(|d| d.eas.eas_id == *id))
                .collect()
        };
        const TAI: &str = r#"{"plmnId":{"mcc":"001","mnc":"01"},"tac":"000001"}"#;
        let window = |from: &str, to: &str| {
            format!(r#"{{"easSched":{{"startTime":"{from}","stopTime":"{to}"}}}}"#)
        };
        let cases: Vec<(String, Vec<&str>)> = vec![
            (r#"{"easProvId":"asp-2317"}"#.into(), vec![FULL]),
            (r#"{"easProvId":"asp-other"}"#.into(), vec![]),
            (r#"{"stdEasType":"V2X"}"#.into(), vec![FULL]),
            (r#"{"stdEasType":"UAS"}"#.into(), vec![]),
            (r#"{"easType":"robots-2318"}"#.into(), vec![FLEX]),
            (r#"{"easType":"V2X"}"#.into(), vec![]),
            (r#"{"easSyncInd":true}"#.into(), vec![FULL]),
            (r#"{"easSyncInd":false,"easId":"eas-chars-flex-2318.example.com"}"#.into(), vec![FLEX]),
            // Monday 09:00-16:00Z is inside Mon-Fri 08:00Z-18:00+01:00; an EAS
            // with no schedule is always available.
            (window("2026-12-14T09:00:00Z", "2026-12-14T16:00:00Z"), vec![FULL, FLEX]),
            // Starts before 08:00Z, ends after 17:00Z, or falls on a Saturday.
            (window("2026-12-14T07:00:00Z", "2026-12-14T10:00:00Z"), vec![FLEX]),
            (window("2026-12-14T16:00:00Z", "2026-12-14T17:30:00Z"), vec![FLEX]),
            (window("2026-12-19T09:00:00Z", "2026-12-19T10:00:00Z"), vec![FLEX]),
            (format!(r#"{{"svcArea":{{"nwAreaInfo":{{"tais":[{TAI}]}}}}}}"#), vec![FULL]),
            (
                r#"{"svcArea":{"geographicAreas":[{"shape":"POINT","point":{"lon":13.4,"lat":52.5}}]}}"#.into(),
                vec![FULL],
            ),
            (
                r#"{"svcArea":{"nwAreaInfo":{"tais":[{"plmnId":{"mcc":"001","mnc":"01"},"tac":"000009"}]}}}"#.into(),
                vec![],
            ),
            (r#"{"easSvcContinuity":["EEC_INITIATED","EAS_DECIDED"]}"#.into(), vec![FULL]),
            (r#"{"easSvcContinuity":["EEC_INITIATED","S_EAS_DECIDED"]}"#.into(), vec![]),
            (r#"{"svcPermLevel":"GOLD"}"#.into(), vec![FULL]),
            (r#"{"svcPermLevel":"TRIAL"}"#.into(), vec![]),
            (r#"{"svcFeats":["feat-a"]}"#.into(), vec![FULL]),
            (r#"{"svcFeats":["feat-a","feat-b"]}"#.into(), vec![]),
            (r#"{"easBundleInfo":{"bdlType":"DIRECT","bdlId":"bdl-1"}}"#.into(), vec![FULL]),
            (
                r#"{"easBundleInfo":{"bdlType":"DIRECT","easIdsList":["eas-b","eas-a"]}}"#.into(),
                vec![FULL],
            ),
            (r#"{"easBundleInfo":{"bdlType":"PROXY","bdlId":"bdl-1"}}"#.into(), vec![]),
        ];
        for (chars, want) in &cases {
            assert_eq!(found(chars), *want, "{chars}");
        }

        for bad in [
            "{}",
            r#"{"stdEasType":"V2X","easType":"robots-2318"}"#,
            r#"{"easSched":{"startTime":"2026-12-14T10:00:00Z","stopTime":"2026-12-14T09:00:00Z"}}"#,
            r#"{"svcFeats":[]}"#,
            r#"{"easBundleInfo":{"bdlType":"DIRECT"}}"#,
        ] {
            let resp = discover(bad);
            assert_eq!(resp.status, 400, "{bad}");
            assert!(resp
                .http
                .content
                .as_deref()
                .unwrap()
                .contains("OPTIONAL_IE_INCORRECT"));
        }
        auth::clear_auth_jwks();
    }

    /// #2317 (R1 m6): a DYNAMIC_INFO subscription with no `easDynInfoFilter`
    /// monitors every EAS for every flag (the labelled interpretation): a
    /// registration and a removal reach it as status changes (the removal
    /// `DISABLED`), a change of a flagged member reaches it, and a change of a
    /// member no flag covers does not.
    ///
    /// REVERT-VERIFIED: with the no-filter default reduced to `easStatus`
    /// only, the KPI change notifies nobody and its assertion fails.
    #[test]
    fn a_dynamic_info_subscription_without_a_filter_monitors_every_eas_2317() {
        let _g = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rig = DiscRig::new();
        const CB: &str = "http://eec-2317-dyn-all/cb";
        assert_eq!(
            rig.subscribe(&format!(
                r#"{{"eecId":"eec-2317-dyn-all","easEventType":"EAS_DYNAMIC_INFO_CHANGE",
                    "notificationDestination":"{CB}"}}"#
            ))
            .status,
            201
        );
        let one = |what: &str| -> types::EasProfile {
            let got = rig.notifs(CB);
            assert_eq!(got.len(), 1, "{what}: {got:?}");
            assert_eq!(got[0].1.event_type, "EAS_DYNAMIC_INFO_CHANGE");
            got[0].1.discovered_eas[0].eas.clone()
        };
        let a = rig
            .register(r#"{"easProf":{"easId":"eas-2317-dyn-all-a","endPt":{"fqdn":"a.dyn-all"}}}"#);
        assert_eq!(one("register a").eas_id, "eas-2317-dyn-all-a");
        let b = rig
            .register(r#"{"easProf":{"easId":"eas-2317-dyn-all-b","endPt":{"fqdn":"b.dyn-all"}}}"#);
        assert_eq!(one("register b").eas_id, "eas-2317-dyn-all-b");

        rig.patch(&a, r#"{"easProf":{"svcKpi":{"avail":80}}}"#);
        assert_eq!(one("svcKpi").svc_kpi.and_then(|k| k.avail), Some(80));
        rig.patch(&b, r#"{"easProf":{"easFeats":["f"]}}"#);
        assert_eq!(one("easFeats").eas_feats, Some(vec!["f".to_string()]));
        // provId is no dynamic-information member.
        rig.patch(&a, r#"{"easProf":{"provId":"p"}}"#);
        assert!(rig.notifs(CB).is_empty());

        rig.delete(&b);
        assert_eq!(one("deregister b").status_val.as_deref(), Some("DISABLED"));
    }
}

/// #1664 (operator decision, option 1): the T-EES's EEC context pull presents an
/// NRF-issued bearer of scope `eees-eeccontextreloc`, so it passes the S-EES's
/// own gate (`auth::require_oauth2` on `/eees-eeccontextreloc/v1/eec-contexts`).
#[cfg(test)]
mod relocation_pull_token_1664_tests {
    use super::*;
    use nextgcore_sbi::test_support::oauth2 as stand_in;

    /// The S-EES here is eesd's real router on loopback, trusting the stand-in
    /// NRF's JWKS, with the T-EES as its peer. An unknown context answers 404 only
    /// past the gate, so `NotFound` is a pull that passed it.
    ///
    /// The same pull over cleartext carries no token and is refused 401.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // std guards held across .await to serialize process-global state
    async fn the_relocation_pull_passes_the_s_ees_gate_with_an_nrf_token() {
        let _auth = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _hook = relocation::lock_pull_hook();
        relocation::clear_pull_hook();
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        ees_context_init(512);

        let sk = nextgcore_sbi::oauth::generate_es256_key();
        let (_nrf, nrf_port) = stand_in::token_nrf(sk.clone()).await;
        auth::set_auth_jwks(stand_in::jwks_for(&sk, stand_in::TEST_NRF_KID));
        let client = stand_in::oauth2_client_for(nrf_port, nextgcore_sbi::types::NfType::Af);

        let dir = std::env::temp_dir().join(format!("eesd-reloc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let file = |name: &str, pem: String| {
            let path = dir.join(name);
            std::fs::write(&path, pem).unwrap();
            path.display().to_string()
        };
        let crt = file("ees.crt", cert.cert.pem());
        let key = file("ees.key", cert.key_pair.serialize_pem());

        let (listener, tls_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let tls_ees = SbiServer::on_listener(
            NextgcoreSbiServerConfig::new(tls_addr).with_tls(&key, &crt),
            listener,
        );
        tls_ees
            .start(ees_sbi_request_handler)
            .await
            .expect("S-EES starts");
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let clear_ees = SbiServer::on_listener(NextgcoreSbiServerConfig::new(addr), listener);
        clear_ees
            .start(ees_sbi_request_handler)
            .await
            .expect("S-EES starts");

        // Each EES is the other's peer: the caller, and the EES asked, which is
        // this process and so has its own AF instance id.
        let own = auth::eec_context_reloc_audiences()[1].clone();
        let peer = |ees_id: &str, api_root: String, nf_instance_id: &str| relocation::PeerEes {
            ees_id: ees_id.into(),
            api_root,
            nf_instance_id: nf_instance_id.into(),
        };
        let s_ees = peer(
            "s-ees",
            format!("https://127.0.0.1:{}", tls_addr.port()),
            &own,
        );
        let clear = peer("s-ees", format!("http://127.0.0.1:{}", addr.port()), &own);
        let t_ees = peer(
            "t-ees",
            "https://t-ees.example.com".into(),
            client.nf_instance_id(),
        );
        relocation::set_peers(vec![t_ees]);
        *nrf_af::OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(client);

        let over_tls = relocation::fetch_for_test(&s_ees, Some(crt)).await;
        let over_cleartext = relocation::fetch_for_test(&clear, None).await;
        // The token names the EES asked and no other.
        let bearer = relocation::bearer_for_test(&s_ees).await;
        *nrf_af::OAUTH2_CLIENT_TEST_OVERRIDE
            .write()
            .unwrap_or_else(|e| e.into_inner()) = None;
        // #1664 review M1: an NRF-signed token with the scope but another NF's
        // audience is refused by the real router.
        let smf_token = stand_in::es256_access_token(
            &sk,
            stand_in::TEST_NRF_KID,
            "SMF",
            auth::SCOPE_EECCONTEXTRELOC,
        );
        let wrong_aud = ees_sbi_request_handler(
            SbiRequest::get(
                "/eees-eeccontextreloc/v1/eec-contexts?ees-id=t-ees-1664&eec-cntx-id=cntx-unknown-1664",
            )
            .with_header("Authorization", format!("Bearer {smf_token}")),
        )
        .await
        .status;
        let jwks = stand_in::jwks_for(&sk, stand_in::TEST_NRF_KID);
        let claims = nextgcore_sbi::oauth::authorize_bearer(bearer.as_deref(), &jwks);
        relocation::set_peers(Vec::new());
        auth::clear_auth_jwks();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(over_tls, relocation::PullOutcome::NotFound, "past the gate");
        assert_eq!(wrong_aud, 403, "a token for another NF's audience");
        assert_eq!(
            over_cleartext,
            relocation::PullOutcome::Failed("S-EES answered 401".to_string()),
            "no token over cleartext"
        );
        let claims = claims.expect("the stand-in NRF's token verifies");
        assert!(nextgcore_sbi::oauth::check_audience(&claims.aud, &own).is_ok());
        assert!(nextgcore_sbi::oauth::check_audience(&claims.aud, "AF").is_err());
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
            "eesd-1795-{}-{}",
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
                cert: file("ees.crt"),
                key: file("ees.key"),
                // #2050: the CA an EES's client certificate is verified against.
                ca_cert: file("ca.crt"),
                client_cert: None,
                client_key: None,
            },
            ..SbiSecurityPolicy::production()
        };
        let addr: SocketAddr = "127.0.0.1:7777".parse().unwrap();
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
        // #2050: a presented client certificate is verified (an EES calling
        // the ECS role), but none is demanded (an EEC holds none).
        assert!(
            prod.verify_client,
            "a presented client certificate is verified"
        );
        assert!(
            prod.verify_client_optional,
            "an EEC presents no operator certificate"
        );
        assert_eq!(
            prod.verify_client_cacert.as_deref(),
            Some(policy.tls_paths.ca_cert.as_str())
        );
        let no_ca = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                ca_cert: dir.join("absent-ca.crt").display().to_string(),
                ..policy.tls_paths.clone()
            },
            ..SbiSecurityPolicy::production()
        };
        let err = sbi_listener_config(
            NextgcoreSbiServerConfig::new(addr),
            SbiProfile::Production,
            &no_ca,
            nrf,
        )
        .expect_err("a missing CA is named, not ignored");
        assert!(err.to_string().contains("absent-ca.crt"), "{err}");
        assert!(
            !prod.require_oauth2,
            "the per-operation gate, not the server, checks EEC/EAS tokens"
        );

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
