//! NextGCore NSACF (Network Slice Admission Control Function)
//!
//! The NSACF is a 5G core network function responsible for (TS 23.502 4.2.9,
//! TS 29.536):
//! - Slice-level admission control for UE registrations
//!   (Nnsacf_NSAC NumOfUEsUpdate: `/nnsacf-nsac/v1/slices/ues`)
//! - Slice-level admission control for PDU session establishment
//!   (Nnsacf_NSAC NumOfPDUsUpdate: `/nnsacf-nsac/v1/slices/pdus`)
//! - Slice event exposure subscriptions + notifications
//!   (Nnsacf_SliceEventExposure: `/nnsacf-slice-ee/v1/subscriptions`)
//! - Early Admission Control (EAC) mode notifications (TS 23.502 §4.2.9.5)
//!
//! Per TS 29.536 §6.1.3.2.3.1 the admission RESULT is carried by the HTTP
//! status: **204** = all requested S-NSSAIs admitted, **200** +
//! `UeACResponseData.acuFailureList` (a map keyed by SUPI) = partial failure,
//! **403** ProblemDetails = total failure. There is no `admittedFlag` in the
//! spec.
//!
//! NOTE: the vendored OpenAPI sets (r16/r17) do not include
//! TS29536_Nnsacf_*.yaml; field names mirror TS 29.536 terminology.

use anyhow::{Context, Result};
use clap::Parser;
use nextgcore_sbi::callback::CallbackUri;
use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::oauth::{JwksCache, OAuth2Client};
use nextgcore_sbi::owner_binding;
use nextgcore_sbi::server::{
    send_method_not_allowed, SbiServer, SbiServerConfig as NextgcoreSbiServerConfig,
};
use nextgcore_sbi::types::NfType;
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

#[cfg(test)]
mod callback_uri_tests;
mod context;
mod moved;
mod primary;
mod reclaim;
mod registrations;
mod shares;
#[cfg(feature = "sla-observe")]
mod sla_observe; // issue #27: observe-only slice-SLA loop (off by default)

pub use context::*;
use shares::{Counted, Role};

// ---------------------------------------------------------------------------
// Typed YAML configuration structs (nsacf.nrf.uri + nsacf.sbi.oauth2.require)
// ---------------------------------------------------------------------------

/// SBI OAuth2 enforcement knob (`nsacf.sbi.oauth2.require`).
///
/// Defaults to disabled so the existing dev/E2E path keeps working without
/// tokens; the production/docker `nsacf-oauth2.yaml` variant sets it true.
#[derive(Debug, Default, Deserialize)]
struct SbiOauth2Yaml {
    require: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct SbiYaml {
    oauth2: Option<SbiOauth2Yaml>,
}

#[derive(Debug, Default, Deserialize)]
struct NrfYaml {
    uri: Option<String>,
}

/// One provisioned slice quota (`nsacf.slice_quotas[]`). Local NSAC
/// provisioning per TS 29.536 §6.1.3.4 (SliceACConfigData): only the
/// attributes present are subject to admission control — an absent
/// `max_ues`/`max_pdu_sessions` means that count is NOT capped for the slice
/// (u64::MAX), it does NOT mean a zero quota.
#[derive(Debug, Deserialize)]
struct SliceQuotaYaml {
    sst: u8,
    /// SD as the 6-hex-digit string form of TS 23.003 §28.4.2 (e.g. "000000").
    sd: Option<String>,
    /// The S-NSSAI is of this PLMN, and the limits are for its roamers here (#4020).
    plmn: Option<PlmnYaml>,
    max_ues: Option<u64>,
    max_pdu_sessions: Option<u64>,
    /// The limits of one access type, below the total (#3004).
    max_ues_3gpp: Option<u64>,
    max_ues_n3gpp: Option<u64>,
    max_pdu_3gpp: Option<u64>,
    max_pdu_n3gpp: Option<u64>,
    /// The access types that admission control applies to (#3004, TS 23.501
    /// §5.15.11.0), as TS 29.571 names them. Absent: both. Strings and not an enum,
    /// so that a wrong one is an error of its own: see [`Self::access_limits`].
    access_types: Option<Vec<String>>,
    /// The quotas of the visited PLMNs (#3002).
    #[serde(default)]
    roaming_quotas: Vec<RoamingQuotaYaml>,
    /// What this NSACF is for the slice (#3008): `independent`, `distributed` or `primary`.
    /// Absent: independent. A string for the reason of [`Self::access_types`].
    role: Option<String>,
    /// How many UEs, and how many sessions, a primary NSACF gives a distributed one at once.
    grant_step: Option<u64>,
    /// With `role: primary`: how many UEs it does not give to others.
    reserved_ues: Option<u64>,
    /// The primary NSACF of a distributed one. Absent: the NRF names it.
    primary_uri: Option<String>,
}

/// A PLMN in a setting of `nsacf.slice_quotas[]`.
#[derive(Debug, Deserialize)]
struct PlmnYaml {
    /// Text or a number: YAML reads `01` as text, and 70 as a number.
    mcc: serde_yaml::Value,
    mnc: serde_yaml::Value,
}

impl PlmnYaml {
    fn read(&self) -> Result<PlmnId> {
        let digits = |name: &str, value: &serde_yaml::Value, lengths: &[usize]| {
            let text = match value {
                serde_yaml::Value::String(text) => text.clone(),
                serde_yaml::Value::Number(number) => number.to_string(),
                _ => String::new(),
            };
            if !lengths.contains(&text.len()) || !text.chars().all(|c| c.is_ascii_digit()) {
                anyhow::bail!(
                    "nsacf.slice_quotas: the {name} {text:?} of a PLMN does not have \
                     {lengths:?} digits"
                );
            }
            Ok(text)
        };
        Ok(PlmnId {
            mcc: digits("mcc", &self.mcc, &[3])?,
            mnc: digits("mnc", &self.mnc, &[2, 3])?,
        })
    }
}

/// One of `nsacf.slice_quotas[].roaming_quotas[]`: what `roaming-quotas/query` answers for a
/// visited PLMN (TS 29.536 §5.2.2.6.2).
#[derive(Debug, Deserialize)]
struct RoamingQuotaYaml {
    #[serde(flatten)]
    plmn: PlmnYaml,
    max_ues: Option<u64>,
    max_pdu_sessions: Option<u64>,
}

impl SliceQuotaYaml {
    fn s_nssai(&self) -> SNssai {
        let sd = self.sd.as_deref();
        SNssai::new(self.sst, sd.and_then(|s| u32::from_str_radix(s, 16).ok()))
    }

    /// What the limits are for, or why the setting is wrong (#4020).
    fn counted(&self) -> Result<SNssai> {
        let Some(plmn) = &self.plmn else {
            return Ok(self.s_nssai());
        };
        let s_nssai = self.s_nssai().of_plmn(Some(plmn.read()?));
        let slice = s_nssai.to_key();
        if self.role()? != Role::Independent {
            anyhow::bail!("nsacf.slice_quotas: S-NSSAI {slice}: plmn needs role independent");
        }
        if !self.roaming_quotas.is_empty() {
            anyhow::bail!(
                "nsacf.slice_quotas: S-NSSAI {slice}: roaming_quotas are for an S-NSSAI of this \
                 PLMN, without plmn"
            );
        }
        Ok(s_nssai)
    }

    /// The role, or why it does not fit the other settings of the slice (#3008).
    fn role(&self) -> Result<Role> {
        let slice = self.s_nssai().to_key();
        let name = self.role.as_deref().unwrap_or("independent");
        let role = Role::parse(name).with_context(|| {
            format!(
                "nsacf.slice_quotas: the role {name:?} of S-NSSAI {slice} is not independent, \
                 distributed or primary"
            )
        })?;
        let limit = self.max_ues.is_some() || self.max_pdu_sessions.is_some();
        let limit_per_access = self.max_ues_3gpp.is_some()
            || self.max_ues_n3gpp.is_some()
            || self.max_pdu_3gpp.is_some()
            || self.max_pdu_n3gpp.is_some();
        let wrong = if role == Role::Distributed && limit {
            "max_ues and max_pdu_sessions are set at the primary NSACF, not at a distributed one"
        } else if role == Role::Primary && limit_per_access {
            "a limit per access type is of one NSACF, so role primary has none"
        } else if role != Role::Primary && self.grant_step.is_some() {
            "grant_step needs role primary"
        } else if role != Role::Primary && self.reserved_ues.is_some() {
            "reserved_ues needs role primary"
        } else if self.reserved_ues > Some(self.max_ues.unwrap_or(u64::MAX)) {
            "reserved_ues is more than max_ues"
        } else if self.grant_step == Some(0) {
            "grant_step is 0"
        } else if role != Role::Distributed && self.primary_uri.is_some() {
            "primary_uri needs role distributed"
        } else {
            return Ok(role);
        };
        anyhow::bail!("nsacf.slice_quotas: S-NSSAI {slice}: {wrong}")
    }

    /// The quotas of the visited PLMNs, or why the setting is wrong.
    fn roaming(&self) -> Result<Vec<RoamingQuota>> {
        let mut all: Vec<RoamingQuota> = Vec::new();
        for quota in &self.roaming_quotas {
            let plmn = quota.plmn.read()?;
            let PlmnId { mcc, mnc } = &plmn;
            if quota.max_ues.is_none() && quota.max_pdu_sessions.is_none() {
                anyhow::bail!("nsacf.slice_quotas: the roaming quota of {mcc}-{mnc} has no limit");
            }
            if all.iter().any(|other| other.plmn == plmn) {
                anyhow::bail!("nsacf.slice_quotas: two roaming quotas of {mcc}-{mnc}");
            }
            all.push(RoamingQuota {
                plmn,
                max_ues: quota.max_ues,
                max_pdu_sessions: quota.max_pdu_sessions,
            });
        }
        Ok(all)
    }

    /// The limits per access type, or why the setting is wrong.
    fn access_limits(&self) -> Result<AccessLimits> {
        let access_types = match self.access_types.as_deref() {
            None => AccessSet::all(),
            Some([]) => anyhow::bail!("nsacf.slice_quotas: access_types is empty"),
            Some(names) => {
                let mut set = AccessSet::empty();
                for name in names {
                    set.insert(AccessType::parse(name).with_context(|| {
                        format!(
                            "nsacf.slice_quotas: access type {name:?} is not 3GPP_ACCESS or \
                             NON_3GPP_ACCESS"
                        )
                    })?);
                }
                set
            }
        };
        Ok(AccessLimits {
            max_ues_3gpp: self.max_ues_3gpp,
            max_ues_n3gpp: self.max_ues_n3gpp,
            max_pdu_3gpp: self.max_pdu_3gpp,
            max_pdu_n3gpp: self.max_pdu_n3gpp,
            access_types: Some(access_types),
        })
    }
}

#[derive(Debug, Default, Deserialize)]
struct NsacfSection {
    sbi: Option<SbiYaml>,
    nrf: Option<NrfYaml>,
    slice_quotas: Option<Vec<SliceQuotaYaml>>,
    /// The NSAC service areas of this NSACF, for the NRF (#3008, TS 23.501 §5.15.11.0).
    #[serde(default)]
    nsac_service_areas: Vec<String>,
    /// Raw YAML value, NOT typed (issue #27): a malformed sla block must
    /// never fail the whole `NsacfYaml` parse — that would silently drop
    /// `slice_quotas` provisioning and reject every admission
    /// SLICE_NOT_AVAILABLE. Lenient typed conversion happens under the
    /// `sla-observe` feature.
    sla: Option<serde_yaml::Value>,
}

impl NsacfSection {
    /// The settings of the hierarchical architecture (#3008), or what is wrong with them.
    /// `state_file` says whether there is one, and `env` reads a variable.
    fn hierarchy(
        &self,
        state_file: bool,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<primary::Settings> {
        let slices = self.slice_quotas.as_deref().unwrap_or(&[]);
        let mut settings = primary::Settings {
            areas: self.nsac_service_areas.clone(),
            ..Default::default()
        };
        let not_an_area = |a: &String| a.trim().is_empty() || a == primary::ENTIRE_PLMN;
        if let Some(area) = settings.areas.iter().find(|a| not_an_area(a)) {
            anyhow::bail!("nsacf.nsac_service_areas: {area:?} is not the name of an area");
        }
        let mut roles = Vec::new();
        for slice in slices {
            let role = slice.role()?;
            roles.push(role);
            let Some(uri) = &slice.primary_uri else {
                continue;
            };
            let parsed = nextgcore_sbi::nrf_tls::parse_nrf_uri(uri);
            let (_, host, port) = parsed.with_context(|| {
                format!("nsacf.slice_quotas: the primary_uri {uri:?} is not a URI")
            })?;
            settings.primaries.insert(slice.s_nssai(), (host, port));
        }
        // TS 29.510 Table 6.1.6.2.81-1 NOTE 6.
        if roles.contains(&Role::Independent) && roles.iter().any(|r| *r != Role::Independent) {
            anyhow::bail!(
                "nsacf.slice_quotas: an NSACF with the role primary or distributed for one \
                 slice needs one of the two for every slice"
            );
        }
        if roles.contains(&Role::Primary) && !state_file {
            anyhow::bail!(
                "nsacf.slice_quotas: role primary needs --state-file <path>. Without it a \
                 restart forgets what the distributed NSACFs have, and it is given again"
            );
        }
        let own = nextgcore_sbi::nf_instance_id::type_env_var(NfType::Nsacf);
        let any = nextgcore_sbi::nf_instance_id::ANY_NF_INSTANCE_ID_ENV;
        let fixed = [own.as_str(), any]
            .iter()
            .any(|name| env(name).is_some_and(|id| !id.trim().is_empty()));
        if roles.contains(&Role::Distributed) && !fixed {
            anyhow::bail!(
                "nsacf.slice_quotas: role distributed needs a fixed NF instance ID: set the \
                 environment variable {own} (or {any}) to a UUID. The primary NSACF keeps the \
                 shares by this ID, and a generated one is another one after each restart"
            );
        }
        Ok(settings)
    }
}

#[derive(Debug, Default, Deserialize)]
struct NsacfYaml {
    nsacf: Option<NsacfSection>,
}

/// Process-wide OAuth2 client for automatic Bearer-token acquisition on
/// outbound SBI calls (set only when `nsacf.sbi.oauth2.require` is true).
static OAUTH2_CLIENT: OnceLock<Option<Arc<OAuth2Client>>> = OnceLock::new();

/// The shared OAuth2 client, if SBI OAuth2 enforcement is enabled. Outbound
/// SBI clients attach tokens via [`attach_oauth2`].
fn oauth2_client() -> Option<Arc<OAuth2Client>> {
    OAUTH2_CLIENT.get().and_then(|opt| opt.clone())
}

/// #1665: the outbound OAuth2 client this NSACF installs at startup: under the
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
        nextgcore_sbi::types::NfType::Nsacf,
    )
}

/// Attach the process-wide OAuth2 client (when enforcement is on) so the
/// outbound request carries an NRF-issued Bearer token scoped to `target`.
/// A no-op when enforcement is off.
fn attach_oauth2(client: SbiClient, target: NfType) -> SbiClient {
    match oauth2_client() {
        Some(oauth2) => client.with_oauth2(oauth2, target),
        None => client,
    }
}

/// Notification client timeouts (bounded; callbacks must not hang the NSACF)
const NOTIFY_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const NOTIFY_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);

/// TS 29.536 §6.1.8 SupportedFeatures advertised by this NSACF, in the
/// 3GPP hex-string form (TS 29.571 §5.2.2), when no slice has a role in a
/// hierarchy: every optional bit is clear, and consumers know never to expect
/// `ueAdmissionList` (nsacf-11). With one it is [`primary::HNSAC`] (#3008).
/// VHNSAC, the delegation to a home network, is not supported.
const SUPPORTED_FEATURES: &str = "0";

/// TS 29.536 §6.1.8 feature bit 1 = HNSAC (Home Network Slice Admission Control).
#[cfg(test)]
const FEAT_HNSAC_BIT: u32 = 0x01;
/// TS 29.536 §6.1.8 feature bit 2 = VHNSAC (Visited HNSAC delegation).
#[cfg(test)]
const FEAT_VHNSAC_BIT: u32 = 0x02;

/// NextGCore NSACF - Network Slice Admission Control Function
#[derive(Parser, Debug)]
#[command(name = "nextgcore-nsacfd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core Network Slice Admission Control Function (TS 23.502 4.2.9 / TS 29.536)", long_about = None)]
struct Args {
    /// Configuration file path
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/nsacf.yaml")]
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
    /// Without it, `nsacf.sbi.server[0].address` from the config file, else
    /// 127.0.0.1 (#1308, #1312). The port likewise defaults to the file, else 7813.
    #[arg(long)]
    sbi_addr: Option<String>,

    /// The SBI host advertised in the NRF NFProfile and callback URIs. Without it,
    /// `NEXTGCORE_SBI_ADVERTISE`, else `nsacf.sbi.server[0].advertise`, else the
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

    /// Maximum slice quotas
    #[arg(long, default_value = "64")]
    max_quotas: usize,

    /// #1864: address of the admin listener (slice-quota provisioning and
    /// utilization). Loopback only; anything else refuses to start.
    #[arg(long, default_value = "127.0.0.1")]
    admin_addr: String,

    /// #1864: port of the admin listener. Unset (the default) serves no admin
    /// listener: quotas then come from `nsacf.slice_quotas` and the spec's
    /// `slices/local-configs/update`.
    #[arg(long)]
    admin_port: Option<u16>,

    /// NRF URI for registration
    #[arg(long, default_value = "http://127.0.0.1:7777")]
    nrf_uri: String,

    /// State file for counter persistence across restarts
    #[arg(long)]
    state_file: Option<String>,

    /// EAC activation threshold in percent of max UEs (TS 23.502 §4.2.9.5)
    #[arg(long, default_value = "80")]
    eac_threshold: u8,

    /// Force SBI OAuth2 bearer-token enforcement on/off, overriding the
    /// config file's `nsacf.sbi.oauth2.require`. Dev override; leave unset to
    /// follow config (default off).
    #[arg(long)]
    oauth2_require: Option<bool>,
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

/// Run a closure against the global NSACF context read guard.
fn with_nsacf_context<T>(f: impl FnOnce(&NsacfContext) -> T) -> Option<T> {
    let ctx = nsacf_self();
    let result = ctx.read().ok().map(|guard| f(&guard));
    result
}

/// #1795: the NSACF's SBI listener under the SBI security profile. Under
/// `production`: TLS from `policy`'s certificate paths (whatever `--tls` or the
/// config file said), the client certificate verified against its CA, and an
/// access token required, with NSACF as the audience and the NRF's JWKS unless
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
        nextgcore_sbi::types::NfType::Nsacf,
        nrf_uri,
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    // #1312: the command line, else `nsacf.sbi.server[0]` in the config file,
    // else loopback.
    let sbi = nextgcore_core::sockaddr::SbiEndpoint::resolve_from_file(
        args.sbi_addr.as_deref(),
        args.sbi_port,
        args.sbi_advertise.as_deref(),
        &args.config,
        "nsacf",
        7813,
    )
    .map_err(|e| anyhow::anyhow!("SBI listen address: {e}"))?;
    let (sbi_addr, sbi_port) = (sbi.host.clone(), sbi.port);

    init_logging(&args);
    nextgcore_metrics::otel::log_otel_state();

    log::info!("NextGCore NSACF v{}", env!("CARGO_PKG_VERSION"));
    log::info!("Network Slice Admission Control Function (3GPP TS 23.502 4.2.9 / TS 29.536)");

    // Initialize context
    nsacf_context_init(args.max_quotas);
    with_nsacf_context(|c| {
        c.set_eac_threshold(args.eac_threshold);
        if let Some(ref path) = args.state_file {
            c.set_state_file(Some(PathBuf::from(path)));
            c.load_state();
        } else {
            log::warn!(
                "No --state-file: the counts of UEs and PDU sessions start at zero after a \
                 restart, and a full slice then admits its whole quota again"
            );
        }
    });

    let nf_instance_id =
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Nsacf)
            .to_string();

    // Parse the config file for the NRF URI and the OAuth2 enforcement knob
    // (nsacf.sbi.oauth2.require). The CLI --nrf-uri remains the fallback, and
    // --oauth2-require is a dev override of the config value.
    let mut nrf_uri_cfg: Option<String> = Some(args.nrf_uri.clone());
    let mut require_oauth2 = false;
    #[cfg(feature = "sla-observe")]
    let mut sla_raw: Option<serde_yaml::Value> = None;
    if let Ok(content) = std::fs::read_to_string(&args.config) {
        if let Ok(yaml) = serde_yaml::from_str::<NsacfYaml>(&content) {
            if let Some(nsacf) = yaml.nsacf {
                #[cfg(feature = "sla-observe")]
                {
                    sla_raw = nsacf.sla.clone();
                }
                // Provision the locally-configured slice quotas (TS 29.536
                // §6.1.3.4 local NSAC config). Without this, the NSACF starts
                // with an EMPTY quota table and every admission request is
                // rejected SLICE_NOT_AVAILABLE — which breaks the entire PDU
                // establishment chain of any slice the operator intended to
                // admit. An absent max_ues/max_pdu_sessions means that count
                // is not subject to NSAC for the slice (uncapped), per the
                // "only provisioned attributes are controlled" semantic.
                let hierarchy =
                    nsacf.hierarchy(args.state_file.is_some(), |name| std::env::var(name).ok())?;
                let _ = primary::SETTINGS.set(hierarchy);
                for q in nsacf.slice_quotas.as_deref().unwrap_or(&[]) {
                    let s_nssai = q.counted()?;
                    let role = q.role()?;
                    let (max_ues, max_pdu) = if role == Role::Distributed {
                        with_nsacf_context(|c| c.restored_share(&s_nssai)).unwrap_or_default()
                    } else {
                        let or_none = |limit: Option<u64>| limit.unwrap_or(u64::MAX);
                        (or_none(q.max_ues), or_none(q.max_pdu_sessions))
                    };
                    let limits = q.access_limits()?;
                    let roaming = q.roaming()?;
                    let added = with_nsacf_context(|c| {
                        if s_nssai.plmn.is_none() {
                            c.configure_roaming(&s_nssai, roaming);
                        }
                        let added =
                            c.quota_add_with_limits(s_nssai.clone(), max_ues, max_pdu, limits);
                        c.configure_role(&s_nssai, role, q.grant_step, q.reserved_ues);
                        added.is_some()
                    })
                    .unwrap_or(false);
                    if added {
                        log::info!(
                            "Provisioned slice quota from config: S-NSSAI {} max_ues={max_ues} \
                             max_pdu_sessions={max_pdu}",
                            s_nssai.to_key()
                        );
                    } else {
                        log::error!(
                            "Failed to provision slice quota from config: S-NSSAI {}",
                            s_nssai.to_key()
                        );
                    }
                }
                let forgotten = with_nsacf_context(|c| {
                    let is_primary = |(_, role): &(SNssai, Role)| *role == Role::Primary;
                    c.state_is_unreadable() && c.hierarchy().iter().any(is_primary)
                });
                if forgotten.unwrap_or(false) {
                    anyhow::bail!(
                        "The file of --state-file cannot be read, and a primary NSACF does not \
                         start without the shares that it gave. Restore the file, or remove it \
                         when no distributed NSACF has a share"
                    );
                }
                if let Some(uri) = nsacf.nrf.and_then(|n| n.uri) {
                    nrf_uri_cfg = Some(uri);
                }
                require_oauth2 = nsacf
                    .sbi
                    .and_then(|s| s.oauth2)
                    .and_then(|o| o.require)
                    .unwrap_or(false);
            }
        }
    }
    // Dev override: --oauth2-require true|false wins over the config value.
    if let Some(forced) = args.oauth2_require {
        require_oauth2 = forced;
    }

    // Setup shutdown
    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone());

    // Start SBI server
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
        log::info!("TLS enabled: cert={cert}, key={key}");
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
        // NF's own type ("NSACF"). With no NRF URI the server fails closed
        // (503).
        sbi_server_config.require_oauth2 = true;
        sbi_server_config.oauth2_jwks_uri = nrf_uri_cfg
            .as_deref()
            .map(|uri| JwksCache::for_nrf(uri).jwks_uri().to_string());
        sbi_server_config = nsacf_oauth2_claims(sbi_server_config);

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
    let sbi_scheme = sbi_server_config.scheme;
    let sbi_server = SbiServer::new(sbi_server_config);

    log::info!("Starting NSACF SBI server on {addr}");

    sbi_server
        .start(nsacf_sbi_request_handler)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI server: {e}"))?;

    log::info!("SBI HTTP/2 server listening on {addr} ({sbi_scheme})");

    // #1864: the admin extension, on its own loopback listener, only when asked.
    let _admin_server = match args.admin_port {
        Some(port) => {
            let admin_addr = admin_listen_addr(&args.admin_addr, port)?;
            let server = SbiServer::new(NextgcoreSbiServerConfig::new(admin_addr));
            server
                .start(nsacf_admin_request_handler)
                .await
                .map_err(|e| anyhow::anyhow!("Failed to start the admin listener: {e}"))?;
            log::info!("NSACF admin listener (slice-quotas, utilization) on {admin_addr}");
            Some(server)
        }
        None => {
            log::info!("No NSACF admin listener (--admin-port unset)");
            None
        }
    };

    // Register with NRF (config URI if present, else the CLI fallback)
    let sbi_ctx = global_context();
    sbi_ctx
        .set_nrf_uri(nrf_uri_cfg.as_deref().unwrap_or(&args.nrf_uri))
        .await;
    // #1482: a failed attempt is retried in the background, and the heartbeat
    // starts after the one that succeeds.
    match sbi.registration_host() {
        Ok(host) => {
            let (host, id) = (host.to_string(), nf_instance_id.clone());
            let _ = reclaim::OWN_URI.set(reclaim::uri_of(sbi_scheme, &host, sbi_port));
            nextgcore_sbi::heartbeat::register_or_retry(
                "NSACF",
                Default::default(),
                move || {
                    let (host, id) = (host.clone(), id.clone());
                    async move {
                        register_with_nrf(&host, sbi_port, &id, sbi_scheme)
                            .await
                            .map(|()| Some(id))
                    }
                },
                |nf_instance_id| {
                    // G2-2: PATCH a real NFProfile "/load" gauge to NRF each heartbeat
                    // (active admission-control subscriptions, saturated at 100;
                    // TS 29.510 §5.2.2.3.2). Honest subscription-count proxy — no
                    // fabricated CPU numbers.
                    nextgcore_sbi::heartbeat::spawn_heartbeat_worker_with_load(
                        nf_instance_id,
                        5,
                        || {
                            let load = nsacf_self()
                                .read()
                                .map(|c| c.subscription_count())
                                .unwrap_or(0);
                            load.min(100) as u8
                        },
                    );
                },
            )
            .await;
        }
        Err(e) => log::warn!("NRF registration not attempted (will operate without NRF): {e}"),
    }

    // Issue #27: observe-only slice-SLA loop (feature `sla-observe`,
    // off by default). No listener unless nsacf.sla.metrics_port opts in.
    #[cfg(feature = "sla-observe")]
    sla_observe::spawn_if_enabled(sla_raw);

    tokio::spawn(run_periodic_reports());
    moved::release_later();
    if let Some(changed) = with_nsacf_context(|c| c.state_writer()).flatten() {
        let save = || {
            with_nsacf_context(|c| c.save_state());
        };
        tokio::spawn(run_state_writer(changed, save));
    }

    log::info!("NextGCore NSACF ready (instance: {nf_instance_id})");

    // Main event loop
    while !shutdown.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Graceful shutdown
    log::info!("Shutting down...");

    // #235: NFDeregister (TS 29.510 5.2.2.2.3) BEFORE the listener goes
    // away, so the NRF stops handing this profile to consumers instead of
    // waiting out its supervision timer. Stopping the server first would
    // open the bad window: not serving, but still advertised.
    nextgcore_sbi::heartbeat::deregister_self().await;
    with_nsacf_context(|c| c.save_state());
    sbi_server
        .stop()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to stop SBI server: {e}"))?;
    log::info!("SBI HTTP/2 server stopped");

    nsacf_context_final();
    log::info!("NSACF shutdown complete");

    Ok(())
}

/// Build a TS 29.500 ProblemDetails error response
fn problem_details(status: u16, title: &str, detail: &str, cause: Option<&str>) -> SbiResponse {
    let mut body = serde_json::json!({
        "type": "about:blank",
        "title": title,
        "status": status,
        "detail": detail,
    });
    if let Some(c) = cause {
        body["cause"] = serde_json::json!(c);
    }
    SbiResponse::with_status(status).with_body(body.to_string(), "application/problem+json")
}

/// #1864: the NextGCore admin-only extension (NOT TS 29.536 resources): direct
/// slice-quota provisioning and utilization reporting. The spec way to change
/// local NSAC configuration is the `slices/local-configs/update` custom op.
fn is_admin_path(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["nnsacf-nsac", "v1", "slice-quotas"]
            | ["nnsacf-nsac", "v1", "slice-quotas", _]
            | ["nnsacf-nsac", "v1", "utilization"]
    )
}

/// #1864: the admin listener's bind, refused unless it is loopback. The admin
/// extension has no credential of its own, so who can reach the socket is the
/// whole access control: an operator on the host (or in the pod), never a peer
/// NF on the SBI network.
fn admin_listen_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let addr =
        nextgcore_core::sockaddr::parse_listen_addr(host, port).context("Invalid admin address")?;
    if !addr.ip().is_loopback() {
        anyhow::bail!(
            "--admin-addr {host} is not a loopback address: the NSACF admin listener \
             (slice-quota provisioning) has no credential, so it binds loopback only (#1864)"
        );
    }
    Ok(addr)
}

/// #1864: the NSACF admin listener's handler: the admin extension only. Every
/// Nnsacf service is refused here, as the admin resources are on the SBI.
async fn nsacf_admin_request_handler(request: SbiRequest) -> SbiResponse {
    let method = request.header.method.clone();
    let method = method.as_str();
    let uri = request.header.uri.clone();
    // #1867: logged through the redactor, as the SBI handler's line is; the admin
    // listener (#1912) shares the URI shapes, so the same rule applies.
    log::debug!(
        "NSACF admin: {method} {uri}",
        uri = nextgcore_sbi::log_redact::redact_callback_tokens(&uri)
    );
    let path = uri.split('?').next().unwrap_or(&uri);
    let parts: Vec<&str> = path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    match parts.as_slice() {
        ["nnsacf-nsac", "v1", "slice-quotas"] => match method {
            "POST" => handle_slice_quota_create(&request).await,
            "GET" => handle_slice_quota_list().await,
            _ => send_method_not_allowed(method, "slice-quotas"),
        },
        ["nnsacf-nsac", "v1", "slice-quotas", quota_id] => match method {
            "GET" => handle_slice_quota_get(quota_id).await,
            "DELETE" => handle_slice_quota_delete(quota_id).await,
            _ => send_method_not_allowed(method, "slice-quotas/{id}"),
        },
        ["nnsacf-nsac", "v1", "utilization"] => match method {
            "GET" => handle_utilization_report().await,
            _ => send_method_not_allowed(method, "utilization"),
        },
        _ => problem_details(
            404,
            "Not Found",
            &format!("{path} is not an NSACF administration resource"),
            None,
        ),
    }
}

/// NSACF SBI request handler
async fn nsacf_sbi_request_handler(request: SbiRequest) -> SbiResponse {
    let method = request.header.method.clone();
    let method = method.as_str();
    let uri = request.header.uri.clone();

    log::debug!(
        "NSACF SBI: {method} {uri}",
        uri = nextgcore_sbi::log_redact::redact_callback_tokens(&uri)
    );

    // Parse the URI path
    let path = uri.split('?').next().unwrap_or(&uri);
    let parts: Vec<&str> = path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    match parts.as_slice() {
        // ------------------------------------------------------------------
        // Nnsacf_NSAC admission control (TS 29.536 §6.1.3.2 / §6.1.3.3)
        //
        // S-NSSAIs are carried nested in the request body (UeACRequestData /
        // PduACRequestData), NOT in the URI. The admission result is the HTTP
        // status: 204 all-admitted, 200 + acuFailureList partial, 403 total.
        // The PDU resource URI is `/slices/pdus` (TS 29.536 Table 6.1.3.1-1).
        // ------------------------------------------------------------------
        ["nnsacf-nsac", "v1", "slices", "ues"] => match method {
            "POST" => handle_ue_ac_update(&request).await,
            _ => send_method_not_allowed(method, "slices/ues"),
        },
        ["nnsacf-nsac", "v1", "slices", "pdus"] => match method {
            "POST" => handle_pdu_ac_update(&request).await,
            _ => send_method_not_allowed(method, "slices/pdus"),
        },

        // ------------------------------------------------------------------
        // Custom operations (TS 29.536 Table 6.1.3.1-1):
        //  - local-configs `update` (§6.1.3.4): update local NSAC configs.
        //  - roaming-quotas `query` (§6.1.3.5): query roaming quotas at the
        //    central/primary HPLMN NSACF.
        // ------------------------------------------------------------------
        ["nnsacf-nsac", "v1", "slices", "local-configs", "update"] => match method {
            "POST" => match refuse_non_nsacf_certificate(&request).await {
                Some(refusal) => refusal,
                None => handle_local_configs_update(&request).await,
            },
            _ => send_method_not_allowed(method, "slices/local-configs/update"),
        },
        ["nnsacf-nsac", "v1", "slices", "roaming-quotas", "query"] => match method {
            "POST" => handle_roaming_quotas_query(&request).await,
            _ => send_method_not_allowed(method, "slices/roaming-quotas/query"),
        },

        // #1864: the NextGCore admin extension (`slice-quotas`, `utilization`) is
        // not on this listener. Quotas are operator-provisioned (TS 23.501
        // §5.15.11), so an AMF or SMF holding an nnsacf-nsac token must not
        // create or delete one. They are served by `nsacf_admin_request_handler`
        // on the loopback admin listener (`--admin-port`).
        parts if is_admin_path(parts) => problem_details(
            404,
            "Not Found",
            &format!("{path} is an NSACF administration resource, not served on the SBI (#1864)"),
            None,
        ),

        // ------------------------------------------------------------------
        // Nnsacf_SliceEventExposure (TS 29.536)
        // ------------------------------------------------------------------
        ["nnsacf-slice-ee", "v1", "subscriptions"] => match method {
            "POST" => handle_slice_ee_subscribe(&request).await,
            _ => send_method_not_allowed(method, "subscriptions"),
        },
        ["nnsacf-slice-ee", "v1", "subscriptions", sub_id] => match method {
            // TS 29.536 §5.3.2.2.3: PartialModifySubscription (PATCH) and
            // CompleteModifySubscription (PUT). Both used to fall through to 405,
            // so a consumer had to delete and re-create to change anything.
            "PATCH" => handle_slice_ee_modify_partial(sub_id, &request).await,
            "PUT" => handle_slice_ee_modify_complete(sub_id, &request).await,
            "DELETE" => handle_slice_ee_unsubscribe(sub_id, &request).await,
            _ => send_method_not_allowed(method, "subscriptions/{subscriptionId}"),
        },

        _ => {
            log::debug!("Unknown path: {path}");
            problem_details(
                404,
                "Not Found",
                &format!("Resource not found: {path}"),
                None,
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Admission control (TS 29.536 §6.1.3.2/§6.1.3.3): nested request bodies +
// the 204 / 200-acuFailureList / 403 response scheme.
// ---------------------------------------------------------------------------

/// Deserialization shim that parses a TS 29.571 S-NSSAI via [`SNssai::from_json`]
/// (rejecting out-of-range `sst`) so the nested request structs validate it.
struct SNssaiShim(SNssai);

impl<'de> Deserialize<'de> for SNssaiShim {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let v = serde_json::Value::deserialize(deserializer)?;
        SNssai::from_json(&v)
            .map(SNssaiShim)
            .ok_or_else(|| serde::de::Error::custom("invalid snssai"))
    }
}

/// AcuOperationItem (TS 29.536 §6.1.6.2.5): one (`updateFlag`, `snssai`) op.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcuOperationItem {
    update_flag: String,
    snssai: SNssaiShim,
    /// The limit that a distributed NSACF has now, for its primary (#3008). Not of the spec,
    /// see [`primary`]. Read as it is, so that no value of it fails a request.
    #[serde(default)]
    local_max_number: Option<serde_json::Value>,
    /// The UE had this S-NSSAI in another NSAC service area (#3008).
    #[serde(default)]
    ue_reg_ind: Option<bool>,
    /// Roaming information elements. `plmnId` and `servingPlmnId` say whose S-NSSAI it is
    /// ([`counted_slices`]), the others are logged only.
    #[serde(default)]
    plmn_id: Option<serde_json::Value>,
    #[serde(default)]
    plmn_id_nid: Option<serde_json::Value>,
    #[serde(default)]
    serving_plmn_id: Option<serde_json::Value>,
    #[serde(default)]
    nsac_mode: Option<String>,
    #[serde(default)]
    number_exceed_info: Option<serde_json::Value>,
}

/// What each item of `list` is counted under (#4020, TS 23.502 §4.2.11.5.1).
///
/// The mapped S-NSSAI of the home PLMN comes with a `servingPlmnId` (TS 29.536 Table
/// 6.1.6.2.5-1). It is counted apart when there is a maximum for that PLMN, or when the list
/// has the S-NSSAI of the serving PLMN too: an NSACF of the serving PLMN gets both (§5.2.2.4).
/// Alone it can also be for the NSACF of the home PLMN, whose own slice it is.
fn counted_slices(list: &[AcuOperationItem]) -> Vec<SNssai> {
    let plmn = |id: &Option<serde_json::Value>| id.as_ref().and_then(PlmnId::from_json);
    let of = |op: &AcuOperationItem| {
        let home = plmn(&op.plmn_id)?;
        let serving = plmn(&op.serving_plmn_id).filter(|serving| *serving != home)?;
        let both = || {
            list.iter()
                .any(|op| plmn(&op.plmn_id).as_ref() == Some(&serving))
        };
        let limited = with_nsacf_context(|c| c.has_quota_of(&home)) == Some(true);
        (limited || both()).then_some(home)
    };
    list.iter().map(|op| op.snssai.0.of_plmn(of(op))).collect()
}

impl AcuOperationItem {
    /// Whether this operation carries any roaming IE, for the log line.
    fn has_roaming_info(&self) -> bool {
        self.plmn_id.is_some()
            || self.plmn_id_nid.is_some()
            || self.serving_plmn_id.is_some()
            || self.nsac_mode.is_some()
            || self.number_exceed_info.is_some()
    }
}

/// UeACRequestInfo (TS 29.536 §6.1.6.2.9): a SUPI + its operation list.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UeACRequestInfo {
    supi: String,
    /// TS 29.571 AccessType (mandatory in the spec). Kept optional here so an
    /// not-yet-aligned sender is accepted; absent defaults to 3GPP access via
    /// [`AccessType::from_an_type`] (nsacf-05 accept-and-default).
    #[serde(default)]
    an_type: Option<String>,
    /// `additionalAnType` (TS 29.536 Table 6.1.6.2.9-1) — the SECOND access a UE
    /// is registered over, so a UE attached over both 3GPP and non-3GPP access is
    /// recorded on both and survives a DECREASE on one (§5.2.2.2.2). Never
    /// deserialised before #95, so a dual-access UE was modelled as single-access
    /// and deregistered on its first release.
    #[serde(default)]
    additional_an_type: Option<String>,
    acu_operation_list: Vec<AcuOperationItem>,
}

/// The access types a request names: `anType` (defaulting to 3GPP when absent, per
/// nsacf-05) plus `additionalAnType` when present. Never empty, so that no entry is
/// made without an access type.
fn access_set(an_type: Option<&str>, additional_an_type: Option<&str>) -> AccessSet {
    let mut set = AccessSet::single(AccessType::from_an_type(an_type));
    if let Some(additional) = additional_an_type {
        // `from_an_type` defaults an unknown string to 3GPP; for the ADDITIONAL
        // access that default is wrong -- it would silently claim a 3GPP
        // registration the consumer never asserted. Only the two spelled
        // TS 29.571 values are honoured here.
        match AccessType::parse(additional) {
            Some(access) => set.insert(access),
            None => log::warn!(
                "ignoring unrecognised additionalAnType {additional:?} \
                 (expected 3GPP_ACCESS or NON_3GPP_ACCESS)"
            ),
        }
    }
    set
}

/// The access types a **DECREASE** should release.
///
/// When the request names no access at all — neither `anType` nor
/// `additionalAnType` — EVERY access is released rather than the 3GPP default.
/// This is load-bearing for backward compatibility, and it is the one place
/// where the nsacf-05 accept-and-default rule must NOT simply be reused:
/// before #95 a DECREASE removed the whole registration entry, so an
/// access-unaware consumer that omits `anType` would, under a plain default to
/// 3GPP, leave a UE registered over non-3GPP **forever** — the mirror image of
/// the premature-removal bug this issue fixes. A consumer that names an access
/// is stating which one it is deregistering and gets exactly that.
fn release_set(an_type: Option<&str>, additional_an_type: Option<&str>) -> AccessSet {
    if an_type.is_none() && additional_an_type.is_none() {
        AccessSet::all()
    } else {
        access_set(an_type, additional_an_type)
    }
}

impl UeACRequestInfo {
    fn access_set(&self) -> AccessSet {
        access_set(self.an_type.as_deref(), self.additional_an_type.as_deref())
    }

    fn release_set(&self) -> AccessSet {
        release_set(self.an_type.as_deref(), self.additional_an_type.as_deref())
    }
}

/// UeACRequestData (TS 29.536 §6.1.6.2.2). `nfId` is mandatory (nsacf-09): a
/// non-`Option` field, so serde rejects its absence and the parser maps that to
/// 400 `MANDATORY_IE_MISSING`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UeACRequestData {
    // serde's camelCase would render `ue_ac_request_info` as `ueAcRequestInfo`,
    // but the TS 29.536 attribute keeps the "AC" acronym uppercase: rename
    // explicitly so a conformant AMF body deserializes.
    #[serde(rename = "ueACRequestInfo")]
    ue_ac_request_info: Vec<UeACRequestInfo>,
    /// NF instance id of the requesting consumer (M, TS 29.536 §6.1.6.2.2).
    nf_id: String,
    /// EAC notification callback URI (O, TS 29.536 §6.1.6.2.2). Absent = no
    /// change; explicit JSON null = unsubscribe; a value = (implicit) subscribe.
    #[serde(default, deserialize_with = "double_option")]
    eac_notification_uri: Option<Option<String>>,
}

/// PduACRequestInfo (TS 29.536 §6.1.6.2.10): SUPI + pduSessionId + ops.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PduACRequestInfo {
    supi: String,
    #[serde(default)]
    an_type: Option<String>,
    /// The second leg of a multi-access PDU session (#2997).
    #[serde(default)]
    additional_an_type: Option<String>,
    pdu_session_id: u64,
    acu_operation_list: Vec<AcuOperationItem>,
}

/// PduACRequestData (TS 29.536 §6.1.6.2.7). `nfId` mandatory (nsacf-09).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PduACRequestData {
    // Same "AC" acronym caveat as UeACRequestData: TS 29.536 uses
    // `pduACRequestInfo`, not serde's default `pduAcRequestInfo`.
    #[serde(rename = "pduACRequestInfo")]
    pdu_ac_request_info: Vec<PduACRequestInfo>,
    /// `nfId` — **OPTIONAL** here (#95). TS 29.536 Table 6.1.6.2.7-1 lists
    /// `pduACRequestInfo` as the only required attribute of `PduACRequestData`;
    /// `nfId`, `pgwFqdn`, `nsacServiceArea` and `supportedFeatures` are all
    /// optional. It was a non-`Option` `String` here, so a conformant SMF/PGW-C
    /// that identifies itself by `pgwFqdn` was turned away with
    /// `400 MANDATORY_IE_MISSING` and PDU-session number control silently failed
    /// against off-the-shelf core NFs.
    ///
    /// Note the asymmetry with [`UeACRequestData`], which is deliberate and
    /// correct: `nfId` IS mandatory there (nsacf-09), so that one stays required.
    #[serde(default)]
    nf_id: Option<String>,
    /// `pgwFqdn` — the requester's PGW-C/SMF FQDN, the fallback identity when a
    /// consumer omits `nfId` (TS 29.536 Table 6.1.6.2.7-1).
    #[serde(default)]
    pgw_fqdn: Option<String>,
    /// `nsacServiceArea` — the NSAC service area the request applies to.
    #[serde(default)]
    nsac_service_area: Option<serde_json::Value>,
    /// `supportedFeatures` — TS 29.571 `SupportedFeatures` bitmap string.
    #[serde(default)]
    supported_features: Option<String>,
}

impl PduACRequestData {
    /// How to name the requester in a log line: `nfId` if given, else `pgwFqdn`,
    /// else an explicit marker. Never a fabricated identity — the point of #95 is
    /// that a consumer may legitimately supply neither.
    fn requester(&self) -> &str {
        self.nf_id
            .as_deref()
            .or(self.pgw_fqdn.as_deref())
            .unwrap_or("unidentified consumer")
    }
}

/// AcuFailureReason (TS 29.536 §6.1.6.3.5). The aggregate strings plus the
/// per-access-type `_3GPP`/`_N3GPP` variants selected when a per-access ceiling
/// is configured (nsacf-05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcuFailureReason {
    SliceNotFound,
    ExceedMaxUeNum,
    ExceedMaxUeNum3Gpp,
    ExceedMaxUeNumN3Gpp,
    ExceedMaxPduNum,
    ExceedMaxPduNum3Gpp,
    ExceedMaxPduNumN3Gpp,
}

impl AcuFailureReason {
    fn as_str(self) -> &'static str {
        match self {
            AcuFailureReason::SliceNotFound => "SLICE_NOT_FOUND",
            AcuFailureReason::ExceedMaxUeNum => "EXCEED_MAX_UE_NUM",
            AcuFailureReason::ExceedMaxUeNum3Gpp => "EXCEED_MAX_UE_NUM_3GPP",
            AcuFailureReason::ExceedMaxUeNumN3Gpp => "EXCEED_MAX_UE_NUM_N3GPP",
            AcuFailureReason::ExceedMaxPduNum => "EXCEED_MAX_PDU_NUM",
            AcuFailureReason::ExceedMaxPduNum3Gpp => "EXCEED_MAX_PDU_NUM_3GPP",
            AcuFailureReason::ExceedMaxPduNumN3Gpp => "EXCEED_MAX_PDU_NUM_N3GPP",
        }
    }
}

/// A per-(SUPI, S-NSSAI) admission failure aggregated into the AC response.
struct AcFailure {
    supi: String,
    /// AcuFailureItem (TS 29.536 §6.1.6.2.6): `{snssai, reason, pduSessionId?}`.
    item: serde_json::Value,
}

impl AcFailure {
    fn new(
        supi: &str,
        s_nssai: &SNssai,
        reason: AcuFailureReason,
        pdu_session_id: Option<u64>,
    ) -> Self {
        let mut item = serde_json::json!({
            "snssai": s_nssai.to_json(),
            "reason": reason.as_str(),
        });
        if let Some(plmn) = &s_nssai.plmn {
            item["plmnId"] = plmn.to_json();
        }
        if let Some(psi) = pdu_session_id {
            item["pduSessionId"] = serde_json::json!(psi);
        }
        AcFailure {
            supi: supi.to_string(),
            item,
        }
    }
}

/// Map an internal [`AdmissionResult`] rejection to its spec failure reason
/// (TS 29.536 §6.1.6.3.5). `is_pdu` selects EXCEED_MAX_PDU_NUM vs _UE_NUM; a
/// per-access ceiling breach selects the `_3GPP`/`_N3GPP` variant (nsacf-05).
fn rejection_reason(result: AdmissionResult, is_pdu: bool) -> AcuFailureReason {
    use AccessType::{NonThreeGpp, ThreeGpp};
    use AdmissionResult::{RejectedQuotaExceeded, RejectedQuotaExceededPerAccess};
    match (result, is_pdu) {
        (RejectedQuotaExceeded, true) => AcuFailureReason::ExceedMaxPduNum,
        (RejectedQuotaExceeded, false) => AcuFailureReason::ExceedMaxUeNum,
        (RejectedQuotaExceededPerAccess(ThreeGpp), true) => AcuFailureReason::ExceedMaxPduNum3Gpp,
        (RejectedQuotaExceededPerAccess(NonThreeGpp), true) => {
            AcuFailureReason::ExceedMaxPduNumN3Gpp
        }
        (RejectedQuotaExceededPerAccess(ThreeGpp), false) => AcuFailureReason::ExceedMaxUeNum3Gpp,
        (RejectedQuotaExceededPerAccess(NonThreeGpp), false) => {
            AcuFailureReason::ExceedMaxUeNumN3Gpp
        }
        // Slice not NSAC-subject / unknown.
        _ => AcuFailureReason::SliceNotFound,
    }
}

/// Build the TS 29.536 §6.1.3.2.3.1 admission response from the aggregated
/// per-op results:
/// - **204** No Content when every requested op was admitted;
/// - **403** ProblemDetails when *every* op failed (total failure) — cause
///   `SLICE_NOT_FOUND` when all are slice-not-found, else `ALL_SLICE_FAILED`;
/// - **200** `UeACResponseData`/`PduACResponseData` with `acuFailureList`
///   (a map keyed by SUPI) otherwise (partial failure).
fn build_ac_response(failures: Vec<AcFailure>, total_ops: usize) -> SbiResponse {
    if failures.is_empty() {
        // All requested S-NSSAIs admitted.
        return SbiResponse::with_status(204);
    }
    if failures.len() >= total_ops {
        // Total failure: every requested op failed.
        let all_slice_not_found = failures
            .iter()
            .all(|f| f.item.get("reason").and_then(|r| r.as_str()) == Some("SLICE_NOT_FOUND"));
        let cause = if all_slice_not_found {
            "SLICE_NOT_FOUND"
        } else {
            "ALL_SLICE_FAILED"
        };
        return problem_details(
            403,
            "Forbidden",
            "Network slice admission control rejected all requested S-NSSAIs",
            Some(cause),
        );
    }
    // Partial failure: 200 + acuFailureList keyed by SUPI.
    let mut acu_failure_list = serde_json::Map::new();
    for f in failures {
        acu_failure_list
            .entry(f.supi)
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
            .expect("array")
            .push(f.item);
    }
    // UeACResponseData / PduACResponseData (TS 29.536 §6.1.6.2.3/.8). We
    // advertise `supportedFeatures` (HNSAC/VHNSAC bits clear) and never emit
    // `ueAdmissionList` (nsacf-11).
    let body = serde_json::json!({
        "acuFailureList": acu_failure_list,
        "supportedFeatures": primary::supported_features(),
    });
    SbiResponse::with_status(200)
        .with_json_body(&body)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// The element `index` of the list `member` of `request`, as it was received.
fn element_of(request: &SbiRequest, member: &str, index: usize) -> serde_json::Value {
    let body = request.http.content.as_deref().unwrap_or_default();
    let mut body: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    body[member][index].take()
}

fn names_a_limit(operations: &[AcuOperationItem]) -> bool {
    operations.iter().any(|op| op.local_max_number.is_some())
}

/// Whether an UPDATE was refused because the limit of the slice is reached.
fn update_is_full(outcome: &UpdateOutcome) -> bool {
    matches!(
        outcome,
        UpdateOutcome::Rejected(AdmissionResult::RejectedQuotaExceeded)
    )
}

/// Validate every op's `updateFlag` (TS 29.536 §6.1.6.3.4 AcuFlag:
/// INCREASE/DECREASE/UPDATE) before any state mutation.
#[allow(clippy::result_large_err)] // SbiResponse is the natural error type here
fn validate_flags<'a>(ops: impl Iterator<Item = &'a AcuOperationItem>) -> Result<(), SbiResponse> {
    for op in ops {
        if !matches!(op.update_flag.as_str(), "INCREASE" | "DECREASE" | "UPDATE") {
            return Err(problem_details(
                400,
                "Bad Request",
                &format!(
                    "Invalid updateFlag '{}' (expected INCREASE, DECREASE or UPDATE)",
                    op.update_flag
                ),
                Some("INVALID_IE_VALUE"),
            ));
        }
    }
    Ok(())
}

/// serde helper distinguishing an absent field (`None`) from an explicit JSON
/// `null` (`Some(None)`) and a present value (`Some(Some(v))`) — needed so a
/// null `eacNotificationUri` can unsubscribe (TS 29.536 §5.2.2.3.2).
fn double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(de).map(Some)
}

/// Render an [`AccessSet`] for a log line, e.g. `3GPP_ACCESS+NON_3GPP_ACCESS`.
fn access_set_str(set: AccessSet) -> String {
    if set.is_empty() {
        return "<none>".to_string();
    }
    set.iter()
        .map(AccessType::as_str)
        .collect::<Vec<_>>()
        .join("+")
}

/// Parse a request body of type `T` (UeACRequestData / PduACRequestData),
/// mapping a missing mandatory field to `MANDATORY_IE_MISSING` and any other
/// shape/value error to `INVALID_MSG_FORMAT`.
#[allow(clippy::result_large_err)] // SbiResponse is the natural error type here
fn parse_request_body<T: for<'de> Deserialize<'de>>(
    request: &SbiRequest,
) -> Result<T, SbiResponse> {
    let body = request.http.content.as_deref().ok_or_else(|| {
        problem_details(
            400,
            "Bad Request",
            "Missing mandatory request body",
            Some("MANDATORY_IE_MISSING"),
        )
    })?;
    serde_json::from_str::<T>(body).map_err(|e| {
        let msg = e.to_string();
        let cause = if msg.contains("missing field") {
            "MANDATORY_IE_MISSING"
        } else {
            "INVALID_MSG_FORMAT"
        };
        problem_details(
            400,
            "Bad Request",
            &format!("Invalid request body: {msg}"),
            Some(cause),
        )
    })
}

/// The owner to record for the EAC callback of `nf_id`, or the 403 when `request` is not of
/// that NF (#3005). TS 29.536 §5.2.2.2.2: the `nfId` is "the NF Instance ID, identifying the
/// requester NF", so it has to be the instance the client certificate or token names.
fn eac_owner(request: &SbiRequest, nf_id: &str) -> Result<Option<String>, Box<SbiResponse>> {
    const OPERATION: &str = "EAC notification subscription";
    let caller = owner_binding::owner_for_new_resource(request, OPERATION)?;
    if let Some(caller) = &caller {
        if !owner_binding::same_nf_instance_id(caller, nf_id) {
            log::debug!("{OPERATION} refused: nfId {nf_id} is not the requester ({caller})");
            return Err(Box::new(problem_details(
                403,
                "Forbidden",
                "eacNotificationUri: the nfId is not the NF instance of the requester",
                None,
            )));
        }
    }
    let held = with_nsacf_context(|c| c.eac_subscription_owner(nf_id)).flatten();
    if let Some(refused) =
        held.and_then(|owner| owner_binding::refuse_non_owner(owner.as_deref(), request, OPERATION))
    {
        return Err(Box::new(refused));
    }
    Ok(caller)
}

/// Whether an EAC notification can be sent to `uri`. If not, the log says why (#3666).
fn keeps_eac_callback(uri: &str, nf_id: &str) -> bool {
    match CallbackUri::new(uri) {
        Ok(_) => true,
        Err(why) => {
            log::warn!("EAC callback of nfId={nf_id} not kept: {why}");
            false
        }
    }
}

/// POST /nnsacf-nsac/v1/slices/ues  (NumOfUEsUpdate, TS 29.536 §6.1.3.2)
async fn handle_ue_ac_update(request: &SbiRequest) -> SbiResponse {
    let req: UeACRequestData = match parse_request_body(request) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if req.ue_ac_request_info.is_empty() {
        return problem_details(
            400,
            "Bad Request",
            "Missing mandatory attribute: ueACRequestInfo",
            Some("MANDATORY_IE_MISSING"),
        );
    }
    for info in &req.ue_ac_request_info {
        if info.acu_operation_list.is_empty() {
            return problem_details(
                400,
                "Bad Request",
                "Missing mandatory attribute: acuOperationList",
                Some("MANDATORY_IE_MISSING"),
            );
        }
        if let Err(resp) = validate_flags(info.acu_operation_list.iter()) {
            return resp;
        }
    }

    log::debug!("UE AC request from nfId={}", req.nf_id);
    let mut operations = req.ue_ac_request_info.iter();
    let names_a_limit = operations.any(|info| names_a_limit(&info.acu_operation_list));
    let nf_id = Some(req.nf_id.as_str());
    let requested = primary::Requested::by(request, Counted::Ues, nf_id, names_a_limit);
    let mut requested = match requested.await {
        Ok(requested) => requested,
        Err(refused) => return *refused,
    };
    let eac_owner = match &req.eac_notification_uri {
        Some(_) => match eac_owner(request, &req.nf_id) {
            Ok(owner) => owner,
            Err(refused) => return *refused,
        },
        None => None,
    };
    // EAC implicit subscription (TS 29.536 §5.2.2.3.2): a value registers the
    // callback keyed by AMF nfId; an explicit null unsubscribes; absent = no change.
    match &req.eac_notification_uri {
        // The UEs of the request are counted all the same.
        Some(Some(uri)) if !keeps_eac_callback(uri, &req.nf_id) => {}
        Some(Some(uri)) => {
            // TS 29.536 §5.2.2.2.2: on the FIRST subscription the NSACF "shall
            // immediately send an EAC notification ... including the most recent
            // EAC Modes for the subscribed S-NSSAIs". Before #96 the callback was
            // registered and nothing was sent, so a consumer did not learn the
            // current mode until the next TRANSITION — which for a stable slice
            // could be never, leaving admission-control policy out of sync from
            // the moment it subscribed.
            //
            // Only on the first: an AMF that re-sends its eacNotificationUri on
            // every NumOfUEsUpdate must not be re-notified each time.
            let first =
                !with_nsacf_context(|c| c.eac_subscription_exists(&req.nf_id)).unwrap_or(false);
            let held = with_nsacf_context(|c| c.eac_subscription_set(&req.nf_id, uri, eac_owner));
            if held != Some(true) {
                // The UEs of the request are counted all the same.
                log::warn!(
                    "EAC callback of nfId={} not kept: {} are held",
                    req.nf_id,
                    context::MAX_EAC_SUBSCRIPTIONS
                );
            } else if first {
                let modes = with_nsacf_context(|c| c.eac_mode_list()).unwrap_or_default();
                // An NSACF with no configured slice quotas has no modes to report;
                // sending an empty eacModeList would assert "no slices" rather than
                // "nothing configured yet", so nothing is sent.
                if !modes.is_empty() {
                    log::info!(
                        "EAC first subscription from nfId={}: sending immediate EAC \
                         notification with {} slice mode(s)",
                        req.nf_id,
                        modes.len()
                    );
                    let body = serde_json::json!({ "eacModeList": modes });
                    tokio::spawn(notify_eac(req.nf_id.clone(), uri.clone(), body));
                }
            }
        }
        Some(None) => {
            with_nsacf_context(|c| c.eac_subscription_remove(&req.nf_id));
        }
        None => {}
    }
    let mut failures: Vec<AcFailure> = Vec::new();
    let mut total_ops = 0usize;
    let mut waiting = primary::Waiting::default();
    for (index, info) in req.ue_ac_request_info.iter().enumerate() {
        let as_received = || element_of(request, "ueACRequestInfo", index);
        // anType is mandatory in the spec; an absent value defaults to 3GPP
        // (nsacf-05 accept-and-default). #95: `additionalAnType` joins it, so a
        // dual-access UE is recorded on both accesses.
        let accesses = info.access_set();
        let ue = moved::Ue {
            nf_id: &req.nf_id,
            supi: &info.supi,
            accesses,
            registered: false,
        };
        let leaving = moved::Ue {
            accesses: info.release_set(),
            ..ue
        };
        let slices = counted_slices(&info.acu_operation_list);
        for (op, s_nssai) in info.acu_operation_list.iter().zip(&slices) {
            total_ops += 1;
            let ue = moved::Ue {
                registered: op.ue_reg_ind == Some(true),
                ..ue
            };
            if op.has_roaming_info() {
                log::debug!(
                    "[{}] UE AC carries roaming info: plmnId={:?} plmnIdNid={:?} \
                     servingPlmnId={:?} nsacMode={:?} numberExceedInfo={:?}",
                    info.supi,
                    op.plmn_id,
                    op.plmn_id_nid,
                    op.serving_plmn_id,
                    op.nsac_mode,
                    op.number_exceed_info
                );
            }
            log::debug!(
                "[{}] UE AC {} S-NSSAI[SST:{} SD:{:?}] access={}",
                info.supi,
                op.update_flag,
                s_nssai.sst,
                s_nssai.sd,
                access_set_str(accesses)
            );
            match (op.update_flag.as_str(), &mut requested) {
                // Of a distributed NSACF (#3008).
                ("INCREASE", Some(requested)) => {
                    let raised = requested
                        .increase_for(s_nssai, op.local_max_number.as_ref(), ue)
                        .await;
                    if let Err(reason) = raised {
                        failures.push(AcFailure::new(&info.supi, s_nssai, reason, None));
                    }
                }
                ("INCREASE", None) => {
                    let admit = || {
                        with_nsacf_context(|c| {
                            c.admit_ue(s_nssai, &req.nf_id, &info.supi, accesses)
                        })
                        .unwrap_or((AdmissionResult::RejectedSliceNotAvailable, None))
                    };
                    let (result, eac) = waiting.admit_ue(s_nssai, ue, as_received, admit).await;
                    match result {
                        AdmissionResult::Admitted => {
                            if let Some(eac) = eac {
                                spawn_eac_notifications(eac);
                            }
                            spawn_event_reports(s_nssai);
                        }
                        rejected => failures.push(AcFailure::new(
                            &info.supi,
                            s_nssai,
                            rejection_reason(rejected, false),
                            None,
                        )),
                    }
                }
                ("UPDATE", Some(_))
                    if with_nsacf_context(|c| c.is_primary(s_nssai)) != Some(true) =>
                {
                    let reason = AcuFailureReason::SliceNotFound;
                    failures.push(AcFailure::new(&info.supi, s_nssai, reason, None));
                }
                ("UPDATE", _) => {
                    // Set the UE's access set to exactly what the request names
                    // (nsacf-06, generalised to a set by #95).
                    let update = || {
                        with_nsacf_context(|c| {
                            c.update_ue_access(s_nssai, &req.nf_id, &info.supi, accesses)
                        })
                        .unwrap_or(UpdateOutcome::NotFound)
                    };
                    match waiting.update_ue(s_nssai, ue, as_received, update).await {
                        UpdateOutcome::Updated(eac) => {
                            if let Some(eac) = eac {
                                spawn_eac_notifications(eac);
                            }
                            spawn_event_reports(s_nssai)
                        }
                        UpdateOutcome::Rejected(full) => failures.push(AcFailure::new(
                            &info.supi,
                            s_nssai,
                            rejection_reason(full, false),
                            None,
                        )),
                        UpdateOutcome::NotFound => failures.push(AcFailure::new(
                            &info.supi,
                            s_nssai,
                            AcuFailureReason::SliceNotFound,
                            None,
                        )),
                    }
                }
                // DECREASE (validate_flags guarantees the only remaining flag).
                // nsacf-10: clean release / idempotent member-absent → success;
                // S-NSSAI not NSAC-subject → SLICE_NOT_FOUND failure.
                (_, requested) => match match requested {
                    Some(requested) => requested.release(s_nssai, leaving),
                    None => with_nsacf_context(|c| {
                        c.release_ue(s_nssai, &req.nf_id, &info.supi, leaving.accesses)
                    })
                    .unwrap_or(ReleaseOutcome::SliceNotFound),
                } {
                    ReleaseOutcome::Released(eac) => {
                        if let Some(eac) = eac {
                            spawn_eac_notifications(eac);
                        }
                        spawn_event_reports(s_nssai);
                    }
                    // #95: the UE is still registered over another access, so the
                    // aggregate count is unchanged and there is no EAC transition
                    // to report -- but the PER-ACCESS counts moved, so subscribers
                    // watching those still need the event report.
                    ReleaseOutcome::AccessReleased => {
                        log::debug!(
                            "[{}] released {} but still registered on {} -- entry kept \
                             (TS 29.536 §5.2.2.2.2)",
                            info.supi,
                            access_set_str(accesses),
                            with_nsacf_context(|c| c.ue_accesses(s_nssai, &info.supi))
                                .map(access_set_str)
                                .unwrap_or_default()
                        );
                        spawn_event_reports(s_nssai);
                    }
                    // Idempotent: counts as admitted. The primary NSACF may have the entry.
                    ReleaseOutcome::MemberAbsent => {
                        waiting.release_ue(s_nssai, leaving).await;
                    }
                    ReleaseOutcome::SliceNotFound => failures.push(AcFailure::new(
                        &info.supi,
                        s_nssai,
                        AcuFailureReason::SliceNotFound,
                        None,
                    )),
                },
            }
        }
    }
    let response = build_ac_response(failures, total_ops);
    match requested {
        Some(requested) => requested.answer(response).await,
        None => response,
    }
}

/// POST /nnsacf-nsac/v1/slices/pdus  (NumOfPDUsUpdate, TS 29.536 §6.1.3.3)
async fn handle_pdu_ac_update(request: &SbiRequest) -> SbiResponse {
    let req: PduACRequestData = match parse_request_body(request) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if req.pdu_ac_request_info.is_empty() {
        return problem_details(
            400,
            "Bad Request",
            "Missing mandatory attribute: pduACRequestInfo",
            Some("MANDATORY_IE_MISSING"),
        );
    }
    for info in &req.pdu_ac_request_info {
        if info.acu_operation_list.is_empty() {
            return problem_details(
                400,
                "Bad Request",
                "Missing mandatory attribute: acuOperationList",
                Some("MANDATORY_IE_MISSING"),
            );
        }
        if let Err(resp) = validate_flags(info.acu_operation_list.iter()) {
            return resp;
        }
    }

    // #95: the requester may identify itself by nfId OR pgwFqdn OR neither, so
    // the log line names whichever was supplied rather than assuming nfId.
    log::debug!(
        "PDU AC request from {} (nsacServiceArea={:?} supportedFeatures={:?})",
        req.requester(),
        req.nsac_service_area,
        req.supported_features
    );
    let nf_id = req.nf_id.as_deref().unwrap_or_default();
    let mut operations = req.pdu_ac_request_info.iter();
    let names_a_limit = operations.any(|info| names_a_limit(&info.acu_operation_list));
    let of_the_smf = req.nf_id.as_deref();
    let requested =
        primary::Requested::by(request, Counted::PduSessions, of_the_smf, names_a_limit);
    let mut requested = match requested.await {
        Ok(requested) => requested,
        Err(refused) => return *refused,
    };
    let mut failures: Vec<AcFailure> = Vec::new();
    let mut total_ops = 0usize;
    let mut waiting = primary::Waiting::default();
    for (index, info) in req.pdu_ac_request_info.iter().enumerate() {
        let as_received = || element_of(request, "pduACRequestInfo", index);
        let session_key = format!("{}:{}", info.supi, info.pdu_session_id);
        let (first, second) = (info.an_type.as_deref(), info.additional_an_type.as_deref());
        let accesses = access_set(first, second);
        let slices = counted_slices(&info.acu_operation_list);
        for (op, s_nssai) in info.acu_operation_list.iter().zip(&slices) {
            total_ops += 1;
            log::debug!(
                "[{}] PDU AC {} psi={} S-NSSAI[SST:{} SD:{:?}] access={}",
                info.supi,
                op.update_flag,
                info.pdu_session_id,
                s_nssai.sst,
                s_nssai.sd,
                access_set_str(accesses)
            );
            match (op.update_flag.as_str(), &mut requested) {
                // Of a distributed NSACF (#3008).
                ("INCREASE", Some(requested)) => {
                    let raised = requested
                        .increase(s_nssai, op.local_max_number.as_ref())
                        .await;
                    if let Err(reason) = raised {
                        failures.push(AcFailure::new(
                            &info.supi,
                            s_nssai,
                            reason,
                            Some(info.pdu_session_id),
                        ));
                    }
                }
                ("INCREASE", None) => {
                    let admit = || {
                        with_nsacf_context(|c| {
                            c.admit_pdu_session(s_nssai, nf_id, &session_key, accesses)
                        })
                        .unwrap_or(AdmissionResult::RejectedSliceNotAvailable)
                    };
                    let full = |result: &AdmissionResult| {
                        *result == AdmissionResult::RejectedQuotaExceeded
                    };
                    let result = waiting
                        .admit(s_nssai, Counted::PduSessions, as_received, admit, full)
                        .await;
                    match result {
                        AdmissionResult::Admitted => spawn_event_reports(s_nssai),
                        rejected => failures.push(AcFailure::new(
                            &info.supi,
                            s_nssai,
                            rejection_reason(rejected, true),
                            Some(info.pdu_session_id),
                        )),
                    }
                }
                ("UPDATE", _) => {
                    let update = || {
                        with_nsacf_context(|c| {
                            c.update_pdu_access(s_nssai, nf_id, &session_key, accesses)
                        })
                        .unwrap_or(UpdateOutcome::NotFound)
                    };
                    let counted = Counted::PduSessions;
                    match waiting
                        .admit(s_nssai, counted, as_received, update, update_is_full)
                        .await
                    {
                        UpdateOutcome::Updated(_) => spawn_event_reports(s_nssai),
                        UpdateOutcome::Rejected(full) => failures.push(AcFailure::new(
                            &info.supi,
                            s_nssai,
                            rejection_reason(full, true),
                            Some(info.pdu_session_id),
                        )),
                        UpdateOutcome::NotFound => failures.push(AcFailure::new(
                            &info.supi,
                            s_nssai,
                            AcuFailureReason::SliceNotFound,
                            Some(info.pdu_session_id),
                        )),
                    }
                }
                // DECREASE (nsacf-10).
                _ => match with_nsacf_context(|c| {
                    c.release_pdu_session(s_nssai, nf_id, &session_key, release_set(first, second))
                })
                .unwrap_or(ReleaseOutcome::SliceNotFound)
                {
                    ReleaseOutcome::Released(_)
                    | ReleaseOutcome::AccessReleased
                    | ReleaseOutcome::MemberAbsent => spawn_event_reports(s_nssai),
                    ReleaseOutcome::SliceNotFound => failures.push(AcFailure::new(
                        &info.supi,
                        s_nssai,
                        AcuFailureReason::SliceNotFound,
                        Some(info.pdu_session_id),
                    )),
                },
            }
        }
    }
    let response = build_ac_response(failures, total_ops);
    match requested {
        Some(requested) => requested.answer(response).await,
        None => response,
    }
}

// ---------------------------------------------------------------------------
// Quota provisioning handlers
// ---------------------------------------------------------------------------

/// Handle Slice Quota Create
async fn handle_slice_quota_create(request: &SbiRequest) -> SbiResponse {
    log::info!("Slice Quota Create");

    let body = match &request.http.content {
        Some(content) => content,
        None => {
            return problem_details(
                400,
                "Bad Request",
                "Missing mandatory request body",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    };

    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => {
            return problem_details(
                400,
                "Bad Request",
                &format!("Invalid JSON: {e}"),
                Some("INVALID_MSG_FORMAT"),
            )
        }
    };

    let s_nssai = match data.get("sNssai").and_then(SNssai::from_json) {
        Some(s) => s,
        None => {
            return problem_details(
                400,
                "Bad Request",
                "Missing/invalid mandatory attribute sNssai",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    };
    let max_ues = data.get("maxUes").and_then(|v| v.as_u64()).unwrap_or(10000);
    let max_pdu = data
        .get("maxPduSessions")
        .and_then(|v| v.as_u64())
        .unwrap_or(50000);

    let quota = with_nsacf_context(|c| c.quota_add(s_nssai.clone(), max_ues, max_pdu)).flatten();

    match quota {
        Some(quota) => {
            let quota_id = format!("quota-{}", quota.id);
            log::info!(
                "Slice quota created: {quota_id} (SST={} SD={:?} max_ues={max_ues} max_pdu={max_pdu})",
                s_nssai.sst,
                s_nssai.sd
            );

            SbiResponse::with_status(201)
                .with_header(
                    "Location",
                    format!("/nnsacf-nsac/v1/slice-quotas/{quota_id}"),
                )
                .with_json_body(&serde_json::json!({
                    "quotaId": quota_id,
                    "sNssai": s_nssai.to_json(),
                    "maxUes": max_ues,
                    "maxPduSessions": max_pdu,
                    "currentUes": quota.current_ues(),
                    "currentPduSessions": quota.current_pdu_sessions(),
                }))
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        None => problem_details(
            400,
            "Bad Request",
            "Failed to create slice quota (limit reached?)",
            Some("CREATION_FAILED"),
        ),
    }
}

/// Handle Slice Quota List
async fn handle_slice_quota_list() -> SbiResponse {
    log::debug!("Slice Quota List");

    let utilization = with_nsacf_context(|c| c.get_utilization()).unwrap_or_default();

    let quotas: Vec<serde_json::Value> = utilization
        .iter()
        .map(|(snssai, ue_util, pdu_util)| {
            serde_json::json!({
                "sNssai": snssai.to_json(),
                "plmnId": snssai.plmn.as_ref().map(PlmnId::to_json),
                "ueUtilization": ue_util,
                "pduUtilization": pdu_util,
            })
        })
        .collect();

    SbiResponse::with_status(200)
        .with_json_body(&serde_json::json!({"sliceQuotas": quotas}))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// Handle Slice Quota Get
async fn handle_slice_quota_get(quota_id: &str) -> SbiResponse {
    log::debug!("Slice Quota Get: {quota_id}");

    let pool_id = quota_id
        .strip_prefix("quota-")
        .and_then(|s| s.parse::<u64>().ok());

    let quota = pool_id.and_then(|id| with_nsacf_context(|c| c.quota_find_by_id(id)).flatten());

    match quota {
        Some(quota) => SbiResponse::with_status(200)
            .with_json_body(&serde_json::json!({
                "quotaId": quota_id,
                "sNssai": quota.s_nssai.to_json(),
                "plmnId": quota.s_nssai.plmn.as_ref().map(PlmnId::to_json),
                "maxUes": quota.max_ues,
                "maxPduSessions": quota.max_pdu_sessions,
                "currentUes": quota.current_ues(),
                "currentPduSessions": quota.current_pdu_sessions(),
                // #95: the per-access registered counts moved here from the
                // roaming-quotas response, which is now the spec's
                // `QuotaUpdateResponseData` and carries only the ceilings. This is
                // the admin-only inspection resource, so it is the right home --
                // and without it there is no wire-observable way to check that a
                // dual-access UE is counted in both buckets while counting once
                // against the aggregate.
                "currentUes3gpp": quota.current_ues_access(AccessType::ThreeGpp),
                "currentUesN3gpp": quota.current_ues_access(AccessType::NonThreeGpp),
                "utilization": quota.ue_utilization(),
                "eacActive": quota.eac_active(),
            }))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => problem_details(
            404,
            "Not Found",
            &format!("Slice quota {quota_id} not found"),
            Some("QUOTA_NOT_FOUND"),
        ),
    }
}

/// Handle Slice Quota Delete
async fn handle_slice_quota_delete(quota_id: &str) -> SbiResponse {
    log::info!("Slice Quota Delete: {quota_id}");

    let pool_id = quota_id
        .strip_prefix("quota-")
        .and_then(|s| s.parse::<u64>().ok());

    let pool_id = match pool_id {
        Some(id) => id,
        None => {
            return problem_details(
                404,
                "Not Found",
                &format!("Slice quota {quota_id} not found"),
                Some("QUOTA_NOT_FOUND"),
            )
        }
    };

    let removed = with_nsacf_context(|c| c.quota_remove(pool_id)).unwrap_or(false);

    if removed {
        SbiResponse::with_status(204)
    } else {
        problem_details(
            404,
            "Not Found",
            &format!("Slice quota {quota_id} not found"),
            Some("QUOTA_NOT_FOUND"),
        )
    }
}

/// Handle utilization report
async fn handle_utilization_report() -> SbiResponse {
    log::debug!("Utilization Report");

    let utilization = with_nsacf_context(|c| c.get_utilization()).unwrap_or_default();

    let entries: Vec<serde_json::Value> = utilization
        .iter()
        .map(|(snssai, ue_util, pdu_util)| {
            serde_json::json!({
                "sNssai": snssai.to_json(),
                "plmnId": snssai.plmn.as_ref().map(PlmnId::to_json),
                "ueUtilization": ue_util,
                "pduUtilization": pdu_util,
            })
        })
        .collect();

    SbiResponse::with_status(200)
        .with_json_body(&serde_json::json!({"sliceUtilization": entries}))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

// ---------------------------------------------------------------------------
// Custom operations (TS 29.536 §6.1.3.4 / §6.1.3.5)
//
// Field names mirror TS 29.536 LocalConfigurations terminology (the r16/r17
// vendored OpenAPI does not include TS29536_Nnsacf_*.yaml).
// ---------------------------------------------------------------------------

/// Ceilings applied to a slice that `ACUpdateData` did not name and that had no
/// prior quota. Only reachable for a brand-new S-NSSAI: an existing quota keeps
/// its own value (see `handle_local_configs_update`).
const DEFAULT_MAX_UES: u64 = 10000;
const DEFAULT_MAX_PDU_SESSIONS: u64 = 50000;

/// Parse the optional per-access-type ceilings from a config object.
fn parse_access_limits(v: &serde_json::Value) -> AccessLimits {
    AccessLimits {
        max_ues_3gpp: v.get("maxUes3gpp").and_then(|x| x.as_u64()),
        max_ues_n3gpp: v.get("maxUesN3gpp").and_then(|x| x.as_u64()),
        max_pdu_3gpp: v.get("maxPdu3gpp").and_then(|x| x.as_u64()),
        max_pdu_n3gpp: v.get("maxPduN3gpp").and_then(|x| x.as_u64()),
        access_types: None,
    }
}

/// Per-access ceilings from the request, falling back **per field** to whatever
/// the existing quota holds.
///
/// #95: this matters because `ACUpdateData` is a single object rather than a
/// full-configuration array, so an update that names only `maxUesNumber` must not
/// erase per-access ceilings a previous call installed. `parse_access_limits`
/// alone would return all-`None` and silently disable per-access enforcement.
fn parse_access_limits_or_keep(
    v: &serde_json::Value,
    existing: Option<&SliceQuota>,
) -> AccessLimits {
    let requested = parse_access_limits(v);
    AccessLimits {
        max_ues_3gpp: requested
            .max_ues_3gpp
            .or_else(|| existing.and_then(|q| q.max_ues_3gpp)),
        max_ues_n3gpp: requested
            .max_ues_n3gpp
            .or_else(|| existing.and_then(|q| q.max_ues_n3gpp)),
        max_pdu_3gpp: requested
            .max_pdu_3gpp
            .or_else(|| existing.and_then(|q| q.max_pdu_3gpp)),
        max_pdu_n3gpp: requested
            .max_pdu_n3gpp
            .or_else(|| existing.and_then(|q| q.max_pdu_n3gpp)),
        access_types: existing.map(|q| q.access_types),
    }
}

/// Decode the JSON body of a custom operation, or the `ProblemDetails` to return.
#[allow(clippy::result_large_err)] // SbiResponse is the natural error type here
fn custom_op_body(request: &SbiRequest) -> Result<serde_json::Value, SbiResponse> {
    let Some(content) = request.http.content.as_deref() else {
        return Err(problem_details(
            400,
            "Bad Request",
            "Missing mandatory request body",
            Some("MANDATORY_IE_MISSING"),
        ));
    };
    serde_json::from_str(content).map_err(|e| {
        problem_details(
            400,
            "Bad Request",
            &format!("Invalid JSON: {e}"),
            Some("INVALID_MSG_FORMAT"),
        )
    })
}

/// The token claims this NSACF's listener requires once OAuth2 is on: `aud`
/// NSACF, and (#1892) for `slices/local-configs/update` TS 29.536's
/// `nnsacf-nsac:local-configs-update` as well as `nnsacf-nsac`. The NRF grants
/// that scope to an NSACF only (`allowedOperationsPerNfType`, see
/// [`build_nsacf_nf_profile`]); a token without it is refused 403
/// insufficient_scope before the router runs, so no quota changes. One function
/// so the tests run the listener's real posture.
fn nsacf_oauth2_claims(config: NextgcoreSbiServerConfig) -> NextgcoreSbiServerConfig {
    // #1964: nrfd pins a resource-scoped token's `aud` to the NSACF instances it
    // evaluated the scope over, so this NSACF accepts its own instance ID too.
    config
        .with_expected_audience_nf_type(NfType::Nsacf)
        .with_expected_audience_instance(
            nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Nsacf).to_string(),
        )
        .with_oauth2_resource_scopes(nextgcore_sbi::resource_scope::required_resource_scope)
}

/// The `403` for a `local-configs/update` from a caller that is not a verified
/// NSACF (#1892, #2082). TS 29.536 Table 6.1.9-1: the update comes "from a
/// primary NSACF".
///
/// #2082: the shared `owner_binding::nf_type_refusal` (CONVENTIONS), not a local
/// reading of the certificate's NF types: a typed certificate must name NSACF; a
/// token, alone or through an SCP or SEPP, must belong to an instance the NRF
/// lists as an NSACF; under production a certificate without NF types, or a
/// relay's, alone is refused. The listener's `nnsacf-nsac:local-configs-update`
/// scope check still runs first. Under dev an unidentified plaintext caller is
/// admitted as before.
async fn refuse_non_nsacf_certificate(request: &SbiRequest) -> Option<SbiResponse> {
    nextgcore_sbi::owner_binding::nf_type_refusal(
        request,
        NfType::Nsacf,
        "slices/local-configs/update (TS 29.536 Table 6.1.9-1: a primary NSACF only)",
    )
    .await
}

/// POST /nnsacf-nsac/v1/slices/local-configs/update  (TS 29.536 §6.1.3.4)
///
/// Request: `ACUpdateData` — `snssai` (M), `maxUesNumber` (O), `maxPdusNumber`
/// (O). Response: **204 No Content with an empty body** (TS 29.536 §5.2.2.5.2).
///
/// #95 replaced a bespoke wire: it required a `localConfigurations` **array**
/// envelope with `maxUes` / `maxPduSessions`, and answered `200` with a
/// `{localConfigurations, supportedFeatures}` body. An OSS/BSS or OAM system
/// driving slice UE/PDU limits speaks `ACUpdateData` and would not have
/// interworked with either half of that.
///
/// Memberships of an existing quota are preserved across the update.
async fn handle_local_configs_update(request: &SbiRequest) -> SbiResponse {
    log::info!("LocalConfigurations update (ACUpdateData)");

    let data = match custom_op_body(request) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    // `snssai` is the ONLY mandatory member; a missing or malformed one is
    // 400 MANDATORY_IE_MISSING.
    let Some(s_nssai) = data.get("snssai").and_then(SNssai::from_json) else {
        return problem_details(
            400,
            "Bad Request",
            "Missing/invalid mandatory attribute: snssai",
            Some("MANDATORY_IE_MISSING"),
        );
    };

    if let Some(answer) = replace_share(&s_nssai, &data).await {
        return answer;
    }

    // `maxUesNumber` / `maxPdusNumber` are OPTIONAL. When omitted for a slice
    // that already has a quota, its current ceiling is KEPT rather than reset to
    // a default -- an ACUpdateData that names only `maxPdusNumber` must not
    // silently widen the UE ceiling to 10000. Only a brand-new slice falls back
    // to the defaults.
    let existing = with_nsacf_context(|c| c.quota_find_by_snssai(&s_nssai)).flatten();
    let max_ues = data
        .get("maxUesNumber")
        .and_then(|v| v.as_u64())
        .or_else(|| existing.as_ref().map(|q| q.max_ues))
        .unwrap_or(DEFAULT_MAX_UES);
    let max_pdu = data
        .get("maxPdusNumber")
        .and_then(|v| v.as_u64())
        .or_else(|| existing.as_ref().map(|q| q.max_pdu_sessions))
        .unwrap_or(DEFAULT_MAX_PDU_SESSIONS);

    // Per-access ceilings are a NextGCore extension (nsacf-05), not part of
    // `ACUpdateData`. They are read from the same object as additional optional
    // members so the capability the bespoke envelope offered is not lost by
    // becoming conformant; a consumer that sends none is unaffected, and an
    // existing quota keeps the ceilings it has.
    let limits = parse_access_limits_or_keep(&data, existing.as_ref());

    match with_nsacf_context(|c| c.quota_configure(s_nssai.clone(), max_ues, max_pdu, limits))
        .flatten()
    {
        Some((quota, eac)) => {
            // #3007: a limit moves the EAC mode and the thresholds of the event
            // subscriptions as a UE does.
            if let Some(eac) = eac {
                spawn_eac_notifications(eac);
            }
            spawn_event_reports(&s_nssai);
            log::info!(
                "LocalConfigurations applied: S-NSSAI[SST:{} SD:{:?}] maxUes={} maxPdus={}",
                quota.s_nssai.sst,
                quota.s_nssai.sd,
                quota.max_ues,
                quota.max_pdu_sessions
            );
            // §5.2.2.5.2: 204 with NO body. `SbiResponse::with_status` sets no
            // content, which is what makes this an empty body rather than "null".
            SbiResponse::with_status(204)
        }
        None => problem_details(
            500,
            "Internal Server Error",
            "Failed to apply the local NSAC configuration",
            Some("INTERNAL_ERROR"),
        ),
    }
}

/// [`handle_local_configs_update`] for a distributed NSACF (#3008, TS 23.502 §4.2.11.6); `None`
/// when this is none for the slice. The primary gives what it takes back to another NSACF, so the
/// new limit is in the state file before the answer.
async fn replace_share(s_nssai: &SNssai, data: &serde_json::Value) -> Option<SbiResponse> {
    let number = |member: &str| data.get(member).and_then(|v| v.as_u64());
    let replace = |quota: &mut SliceQuota| {
        let limits = parse_access_limits_or_keep(data, Some(quota));
        let max_ues = number("maxUesNumber").unwrap_or(quota.max_ues);
        let max_pdu = number("maxPdusNumber").unwrap_or(quota.max_pdu_sessions);
        quota.configure(max_ues, max_pdu, limits);
        (max_ues, max_pdu)
    };
    let mut now = (0, 0);
    let eac = with_nsacf_context(|c| c.replace_limits(s_nssai, |q| now = replace(q))).flatten()?;
    if let Some(eac) = eac {
        spawn_eac_notifications(eac);
    }
    spawn_event_reports(s_nssai);
    log::info!(
        "The primary NSACF set the share of S-NSSAI[{}] to {} UE(s) and {} PDU session(s)",
        s_nssai.to_key(),
        now.0,
        now.1
    );
    let save = || with_nsacf_context(|c| c.save_state()).unwrap_or(false);
    if tokio::task::spawn_blocking(save).await.unwrap_or(false) {
        return Some(SbiResponse::with_status(204));
    }
    Some(problem_details(
        500,
        "Internal Server Error",
        "The state file cannot be written",
        Some("SYSTEM_FAILURE"),
    ))
}

/// POST /nnsacf-nsac/v1/slices/roaming-quotas/query  (TS 29.536 §6.1.3.5)
///
/// Request: `QuotaUpdateRequestData` — `snssai`, `plmnId` and `quotaType` all
/// **required**. Response: `200` + `QuotaUpdateResponseData`
/// `{snssai, maxUesNumber, maxPdusNumber}` (TS 29.536 §5.2.2.6.2), the numbers that
/// `quotaType` asks for and that are configured for the PLMN; without any, 404.
///
/// #95 replaced a bespoke wire: the body was optional, the three mandatory IEs
/// were ignored, a non-spec `snssais` **array** acted as a filter, and the
/// response was `{roamingQuotas: [...], supportedFeatures}`. A partner HPLMN
/// NSACF exchanging roaming quotas speaks the 3GPP shapes and would not have
/// interworked.
async fn handle_roaming_quotas_query(request: &SbiRequest) -> SbiResponse {
    log::info!("RoamingQuotas update (QuotaUpdateRequestData)");

    let data = match custom_op_body(request) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let Some(s_nssai) = data.get("snssai").and_then(SNssai::from_json) else {
        return problem_details(
            400,
            "Bad Request",
            "Missing/invalid mandatory attribute: snssai",
            Some("MANDATORY_IE_MISSING"),
        );
    };
    // `plmnId` must be present and must be a PLMN (mcc+mnc), not any JSON value:
    // a body carrying `"plmnId": null` or `{}` is naming no PLMN, and accepting it
    // would make the mandatory IE decorative.
    let plmn_id = match data.get("plmnId").and_then(PlmnId::from_json) {
        Some(p) => p,
        None => {
            return problem_details(
                400,
                "Bad Request",
                "Missing/invalid mandatory attribute: plmnId",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    };
    let Some(quota_type) = data.get("quotaType").and_then(|v| v.as_str()) else {
        return problem_details(
            400,
            "Bad Request",
            "Missing/invalid mandatory attribute: quotaType",
            Some("MANDATORY_IE_MISSING"),
        );
    };
    // TS 29.536 Table 6.1.6.3.6-1.
    let (ues, pdus) = match quota_type {
        "MAX_UE_NUM" => (true, false),
        "MAX_PDU_NUM" => (false, true),
        "BOTH" => (true, true),
        _ => {
            return problem_details(
                400,
                "Bad Request",
                "quotaType is not MAX_UE_NUM, MAX_PDU_NUM or BOTH",
                Some("MANDATORY_IE_INCORRECT"),
            )
        }
    };

    let not_found =
        |detail: &str| problem_details(404, "Not Found", detail, Some("QUOTA_NOT_FOUND"));
    let Some((s_nssai, roaming)) =
        with_nsacf_context(|c| c.roaming_quota(&s_nssai, &plmn_id)).flatten()
    else {
        return not_found("No NSAC quota is configured for the requested S-NSSAI");
    };
    // #3002: never the limit of the whole slice, which every partner would then use.
    let max_ues = roaming.as_ref().and_then(|r| r.max_ues).filter(|_| ues);
    let max_pdus = roaming
        .as_ref()
        .and_then(|r| r.max_pdu_sessions)
        .filter(|_| pdus);
    log::info!(
        "RoamingQuotas: S-NSSAI[SST:{} SD:{:?}] plmn={}-{} quotaType={quota_type} -> \
         maxUes={max_ues:?} maxPdus={max_pdus:?}",
        s_nssai.sst,
        s_nssai.sd,
        plmn_id.mcc,
        plmn_id.mnc,
    );
    if max_ues.is_none() && max_pdus.is_none() {
        return not_found("No roaming quota of this type is configured for the requested PLMN");
    }
    let mut answer = serde_json::json!({ "snssai": s_nssai.to_json() });
    if let Some(max) = max_ues {
        answer["maxUesNumber"] = max.into();
    }
    if let Some(max) = max_pdus {
        answer["maxPdusNumber"] = max.into();
    }
    SbiResponse::with_status(200)
        .with_json_body(&answer)
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

// ---------------------------------------------------------------------------
// SliceEventExposure subscriptions + notifications
// ---------------------------------------------------------------------------

/// POST /nnsacf-slice-ee/v1/subscriptions
async fn handle_slice_ee_subscribe(request: &SbiRequest) -> SbiResponse {
    log::info!("SliceEventExposure Subscribe");

    // #1865: bound to the verified identity of the subscriber (never the
    // self-declared nfId), decided before the body is read or anything stored.
    let owner = match owner_binding::owner_for_new_resource(request, "SliceEventExposure Subscribe")
    {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };

    let body = match &request.http.content {
        Some(content) => content,
        None => {
            return problem_details(
                400,
                "Bad Request",
                "Missing mandatory request body",
                Some("MANDATORY_IE_MISSING"),
            )
        }
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(p) => p,
        Err(e) => {
            return problem_details(
                400,
                "Bad Request",
                &format!("Invalid JSON: {e}"),
                Some("INVALID_MSG_FORMAT"),
            )
        }
    };

    let (event_type, snssais) = match validate_subscription_doc(&data) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let subscription_id = uuid::Uuid::new_v4().to_string();
    let mut sub = build_subscription(&subscription_id, &data, &event_type, snssais);
    sub.owner = owner;
    let accepted = accepted_document(data, &sub);
    let immediate = sub.immediate_flag;
    if !with_nsacf_context(|c| c.subscription_add(sub)).unwrap_or(false) {
        log::warn!(
            "SliceEventExposure subscription refused: {} are held",
            context::MAX_SUBSCRIPTIONS
        );
        return problem_details(
            500,
            "Internal Server Error",
            &format!(
                "the NSACF holds the maximum of {} subscriptions",
                context::MAX_SUBSCRIPTIONS
            ),
            Some("INSUFFICIENT_RESOURCES"),
        );
    }

    log::info!("SliceEventExposure subscription created: {subscription_id}");

    SbiResponse::with_status(201)
        .with_header(
            "Location",
            format!("/nnsacf-slice-ee/v1/subscriptions/{subscription_id}"),
        )
        .with_json_body(&subscription_answer(accepted, &subscription_id, immediate))
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// `data` as it was accepted: a `notificationPeriod` below the shortest one is
/// raised to it.
fn accepted_document(mut data: serde_json::Value, sub: &SacSubscription) -> serde_json::Value {
    if let Some(period) = sub.notification_period {
        data["event"]["notificationPeriod"] = serde_json::json!(period);
    }
    data
}

/// The `CreatedSACEventSubscription` (TS 29.536 §6.2.6.2.3) that answers a create
/// or a modification of the subscription, which is stored already.
///
/// With `immediate` it has the current numbers (§5.3.2.2.2, #3000), and nothing is
/// notified. `report` has room for one item; a subscription for more slices or
/// access types gets the others in a notification, which counts as one report
/// together with the answer. Without `immediate` a threshold that is reached
/// already is notified (§5.3.2.4.1, #2998).
fn subscription_answer(
    document: serde_json::Value,
    subscription_id: &str,
    immediate: bool,
) -> serde_json::Value {
    let mut answer = serde_json::json!({
        "subscription": document,
        "subscriptionId": subscription_id,
    });
    let now = nextgcore_sbi::datetime::now_epoch_secs();
    let due = with_nsacf_context(|c| c.reports_after_subscribe(subscription_id, immediate, now))
        .flatten();
    if let Some(mut due) = due {
        if immediate {
            answer["report"] = report_item(&due, &due.items[0]);
            due.items.remove(0);
        }
        spawn_reports(due);
    }
    answer
}

/// Build a `SacSubscription` from a validated `SACEventSubscription` document.
///
/// Factored out so `CompleteModifySubscription` (PUT) replaces a subscription
/// through exactly the same parse as create — two parsers would be two places for
/// a trigger field to be forgotten, which is how all six came to be dropped.
///
/// Note where the members live: `eventTrigger`, `notifThreshold`,
/// `notificationPeriod` and `immediateFlag` are on the nested `event`
/// (`SACEvent`), while `notifyCorrelationId`, `maxReports` and `expiry` are on the
/// TOP-LEVEL `SACEventSubscription`. The issue lists them together; reading them
/// all from one object would have silently found none.
fn build_subscription(
    subscription_id: &str,
    data: &serde_json::Value,
    event_type: &str,
    snssais: Vec<SNssai>,
) -> SacSubscription {
    let event = data.get("event");
    SacSubscription {
        subscription_id: subscription_id.to_string(),
        notification_uri: data
            .get("eventNotifyUri")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        events: vec![event_type.to_string()],
        snssais,
        expiry: data
            .get("expiry")
            .and_then(|v| v.as_str())
            .map(String::from),
        event_trigger: event
            .and_then(|e| e.get("eventTrigger"))
            .and_then(|v| v.as_str())
            .map(String::from),
        notif_threshold: event.and_then(|e| e.get("notifThreshold")).cloned(),
        notification_period: event
            .and_then(|e| e.get("notificationPeriod"))
            .and_then(|v| v.as_u64())
            .map(|period| period.max(context::MIN_NOTIFICATION_PERIOD)),
        immediate_flag: event
            .and_then(|e| e.get("immediateFlag"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        max_reports: data
            .get("maxReports")
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok()),
        report_count: 0,
        notify_correlation_id: data
            .get("notifyCorrelationId")
            .and_then(|v| v.as_str())
            .map(String::from),
        access_filter: event
            .and_then(|e| e.get("accessTypeFilter"))
            .and_then(access_filter),
        over_threshold: Default::default(),
        last_report_at: nextgcore_sbi::datetime::now_epoch_secs(),
        // Set by the caller: create binds the subscriber, modify keeps it.
        owner: None,
    }
}

/// Validate a `SACEventSubscription` document, returning the parsed event type
/// and S-NSSAI filter or a ProblemDetails response.
///
/// The same validation create performs, shared with PUT.
/// `expiry` (TS 29.536 SACEventSubscription, a TS 29.571 DateTime) must be a
/// valid RFC 3339 DateTime when present (#856 review). Stored unvalidated, an
/// unparseable value meant "no deadline", so the subscription never expired.
fn invalid_expiry(data: &serde_json::Value) -> Option<SbiResponse> {
    let e = data.get("expiry")?;
    let ok = e
        .as_str()
        .is_some_and(|s| nextgcore_sbi::datetime::rfc3339_to_epoch(s).is_some());
    (!ok).then(|| {
        problem_details(
            400,
            "Bad Request",
            &format!("expiry is not a valid RFC 3339 DateTime: {e}"),
            Some("MANDATORY_IE_INCORRECT"),
        )
    })
}

/// The access types of an `accessTypeFilter`. `None` when it is not a list of
/// them, or is empty.
fn access_filter(filter: &serde_json::Value) -> Option<context::AccessSet> {
    let mut types = context::AccessSet::empty();
    for name in filter.as_array()? {
        types.insert(context::AccessType::parse(name.as_str()?)?);
    }
    (types != context::AccessSet::empty()).then_some(types)
}

/// What a filter or a trigger of `event` asks for that cannot be done, as the
/// refusal (#2999, #3001). Taken in silence, the consumer would read other
/// numbers than it asked for.
fn refuse_event(event: &serde_json::Value) -> Option<SbiResponse> {
    let incorrect =
        |detail: &str| problem_details(400, "Bad Request", detail, Some("OPTIONAL_IE_INCORRECT"));
    if let Some(filter) = event.get("accessTypeFilter") {
        if access_filter(filter).is_none() {
            return Some(incorrect(
                "event.accessTypeFilter is not a list of AccessType",
            ));
        }
    }
    if event.get("serviceAreaFilter").is_some() {
        return Some(problem_details(
            403,
            "Forbidden",
            "event.serviceAreaFilter is not supported: this NSACF does not count per service area",
            Some("UNSPECIFIED"),
        ));
    }
    let periodic = event.get("eventTrigger").and_then(|v| v.as_str()) == Some("PERIODIC");
    let period = event.get("notificationPeriod");
    if period.is_some_and(|p| p.as_u64().is_none()) {
        return Some(incorrect(
            "event.notificationPeriod is not a number of seconds",
        ));
    }
    if periodic && period.is_none() {
        return Some(problem_details(
            400,
            "Bad Request",
            "Missing mandatory attribute(s): event.notificationPeriod",
            Some("MANDATORY_IE_MISSING"),
        ));
    }
    None
}

fn validate_subscription_doc(
    data: &serde_json::Value,
) -> Result<(String, Vec<SNssai>), Box<SbiResponse>> {
    let mut missing = Vec::new();
    let uri = data.get("eventNotifyUri").and_then(|v| v.as_str());
    if uri.is_none() {
        missing.push("eventNotifyUri");
    }
    if data.get("nfId").and_then(|v| v.as_str()).is_none() {
        missing.push("nfId");
    }
    let event = data.get("event");
    let event_type = event
        .and_then(|e| e.get("eventType"))
        .and_then(|v| v.as_str());
    if event_type.is_none() {
        missing.push("event.eventType");
    }
    let event_filter = event
        .and_then(|e| e.get("eventFilter"))
        .and_then(|v| v.as_array());
    if event_filter.map(|a| a.is_empty()).unwrap_or(true) {
        missing.push("event.eventFilter");
    }
    if !missing.is_empty() {
        return Err(Box::new(problem_details(
            400,
            "Bad Request",
            &format!("Missing mandatory attribute(s): {}", missing.join(", ")),
            Some("MANDATORY_IE_MISSING"),
        )));
    }
    if let Some(Err(why)) = uri.map(CallbackUri::new) {
        return Err(Box::new(problem_details(
            400,
            "Bad Request",
            &format!("eventNotifyUri is {}", why.reason()),
            Some("MANDATORY_IE_INCORRECT"),
        )));
    }
    if let Some(resp) = invalid_expiry(data) {
        return Err(Box::new(resp));
    }
    let event_type = event_type.expect("checked above");
    if event_type != "NUM_OF_REGD_UES" && event_type != "NUM_OF_ESTD_PDU_SESSIONS" {
        return Err(Box::new(problem_details(
            400,
            "Bad Request",
            &format!("Unsupported eventType: {event_type}"),
            Some("INVALID_MSG_FORMAT"),
        )));
    }
    if let Some(refused) = event.and_then(refuse_event) {
        return Err(Box::new(refused));
    }
    let snssais: Option<Vec<SNssai>> = event_filter
        .expect("checked above")
        .iter()
        .map(SNssai::from_json)
        .collect();
    let snssais = snssais.ok_or_else(|| {
        problem_details(
            400,
            "Bad Request",
            "event.eventFilter has a member that is not an S-NSSAI",
            Some("MANDATORY_IE_INCORRECT"),
        )
    })?;
    Ok((event_type.to_string(), snssais))
}

/// `PATCH /nnsacf-slice-ee/v1/subscriptions/{id}` — PartialModifySubscription
/// (TS 29.536 §5.3.2.2.3).
///
/// RFC 6902 JSON Patch (`application/json-patch+json`), per the OpenAPI — NOT an
/// RFC 7396 merge-patch, which is what the issue's "JSON-merge/JSON-patch style"
/// left open. Applied to a CLONE of the stored document and committed only if the
/// result still validates, so a bad patch cannot leave a half-modified
/// subscription.
async fn handle_slice_ee_modify_partial(
    subscription_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    let Some(existing) = with_nsacf_context(|c| c.subscription_get(subscription_id)).flatten()
    else {
        return problem_details(
            404,
            "Not Found",
            &format!("Subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        );
    };
    // #1865: only the subscriber may modify, before the body is read.
    if let Some(refused) = owner_binding::refuse_non_owner(
        existing.owner.as_deref(),
        request,
        "SliceEventExposure PartialModifySubscription",
    ) {
        return refused;
    }

    // TS 29.536 / TS 29.500: the media type is part of the contract, and a
    // consumer sending a merge-patch body under the wrong type must be told so
    // rather than have it applied as something else.
    let ctype = request
        .http
        .get_header("content-type")
        .cloned()
        .unwrap_or_default();
    if !ctype.contains("json-patch+json") {
        return problem_details(
            415,
            "Unsupported Media Type",
            "PartialModifySubscription requires application/json-patch+json (RFC 6902)",
            None,
        );
    }

    let Some(body) = &request.http.content else {
        return problem_details(
            400,
            "Bad Request",
            "Missing mandatory request body",
            Some("MANDATORY_IE_MISSING"),
        );
    };
    let patch: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return problem_details(
                400,
                "Bad Request",
                &format!("Invalid JSON patch: {e}"),
                Some("INVALID_MSG_FORMAT"),
            )
        }
    };

    let mut doc = subscription_to_document(&existing);
    if let Err(e) = nextgcore_sbi::json_patch::apply_patch(&mut doc, &patch) {
        return problem_details(
            400,
            "Bad Request",
            &format!("Patch could not be applied: {e}"),
            Some("INVALID_MSG_FORMAT"),
        );
    }

    let (event_type, snssais) = match validate_subscription_doc(&doc) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let updated = build_subscription(subscription_id, &doc, &event_type, snssais);
    let accepted = accepted_document(doc, &updated);
    // The numbers were in the answer to the create, if it asked for them.
    modified(subscription_id, updated, accepted, false)
}

/// Store a modified subscription, and answer with it.
fn modified(
    subscription_id: &str,
    updated: SacSubscription,
    accepted: serde_json::Value,
    immediate: bool,
) -> SbiResponse {
    if !with_nsacf_context(|c| c.subscription_replace(updated)).unwrap_or(false) {
        return problem_details(
            404,
            "Not Found",
            &format!("Subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        );
    }
    log::info!("SliceEventExposure subscription {subscription_id} modified");
    SbiResponse::with_status(200)
        .with_json_body(&subscription_answer(accepted, subscription_id, immediate))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// `PUT /nnsacf-slice-ee/v1/subscriptions/{id}` — CompleteModifySubscription
/// (TS 29.536 §5.3.2.2.3): full replacement.
async fn handle_slice_ee_modify_complete(
    subscription_id: &str,
    request: &SbiRequest,
) -> SbiResponse {
    let Some(existing) = with_nsacf_context(|c| c.subscription_get(subscription_id)).flatten()
    else {
        return problem_details(
            404,
            "Not Found",
            &format!("Subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        );
    };
    // #1865: only the subscriber may replace, before the body is read.
    if let Some(refused) = owner_binding::refuse_non_owner(
        existing.owner.as_deref(),
        request,
        "SliceEventExposure CompleteModifySubscription",
    ) {
        return refused;
    }

    let Some(body) = &request.http.content else {
        return problem_details(
            400,
            "Bad Request",
            "Missing mandatory request body",
            Some("MANDATORY_IE_MISSING"),
        );
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return problem_details(
                400,
                "Bad Request",
                &format!("Invalid JSON: {e}"),
                Some("INVALID_MSG_FORMAT"),
            )
        }
    };
    let (event_type, snssais) = match validate_subscription_doc(&data) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let updated = build_subscription(subscription_id, &data, &event_type, snssais);
    let accepted = accepted_document(data, &updated);
    let immediate = updated.immediate_flag;
    modified(subscription_id, updated, accepted, immediate)
}

/// Rebuild the `SACEventSubscription` document a stored subscription represents,
/// so a PATCH has something RFC 6902 pointers can address.
fn subscription_to_document(sub: &SacSubscription) -> serde_json::Value {
    let mut event = serde_json::json!({
        "eventType": sub.events.first().cloned().unwrap_or_default(),
        "eventFilter": sub.snssais.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
        "immediateFlag": sub.immediate_flag,
    });
    if let Some(ref t) = sub.event_trigger {
        event["eventTrigger"] = serde_json::json!(t);
    }
    if let Some(ref th) = sub.notif_threshold {
        event["notifThreshold"] = th.clone();
    }
    if let Some(p) = sub.notification_period {
        event["notificationPeriod"] = serde_json::json!(p);
    }
    if let Some(types) = sub.access_filter {
        event["accessTypeFilter"] = types.to_json();
    }
    let mut doc = serde_json::json!({
        "event": event,
        "eventNotifyUri": sub.notification_uri,
        // `nfId` is mandatory on the schema and is not otherwise stored; the
        // subscription id stands in so a round-tripped document still validates.
        "nfId": sub.subscription_id,
    });
    if let Some(ref e) = sub.expiry {
        doc["expiry"] = serde_json::json!(e);
    }
    if let Some(m) = sub.max_reports {
        doc["maxReports"] = serde_json::json!(m);
    }
    if let Some(ref c) = sub.notify_correlation_id {
        doc["notifyCorrelationId"] = serde_json::json!(c);
    }
    doc
}

/// DELETE /nnsacf-slice-ee/v1/subscriptions/{subscriptionId}
async fn handle_slice_ee_unsubscribe(subscription_id: &str, request: &SbiRequest) -> SbiResponse {
    log::info!("SliceEventExposure Unsubscribe: {subscription_id}");

    // #1865: only the subscriber may unsubscribe, checked before the removal.
    // An unknown id falls through to the 404 below.
    if let Some(existing) = with_nsacf_context(|c| c.subscription_get(subscription_id)).flatten() {
        if let Some(refused) = owner_binding::refuse_non_owner(
            existing.owner.as_deref(),
            request,
            "SliceEventExposure Unsubscribe",
        ) {
            return refused;
        }
    }

    let removed = with_nsacf_context(|c| c.subscription_remove(subscription_id)).unwrap_or(false);

    if removed {
        SbiResponse::with_status(204)
    } else {
        problem_details(
            404,
            "Not Found",
            &format!("Subscription {subscription_id} not found"),
            Some("SUBSCRIPTION_NOT_FOUND"),
        )
    }
}

/// POST one notification body to a subscriber with bounded timeouts. Whether it was
/// taken.
async fn deliver_notification(
    callback: nextgcore_sbi::callback::Callback,
    notification_uri: String,
    body: serde_json::Value,
) -> bool {
    let to = match CallbackUri::new(&notification_uri) {
        Ok(to) => to,
        Err(why) => {
            let shown = nextgcore_sbi::log_redact::redact_last_segment(&notification_uri);
            log::warn!("No notification to {shown}: {why}");
            return false;
        }
    };
    let client = SbiClient::new(
        to.client_config()
            .with_connect_timeout(NOTIFY_CONNECT_TIMEOUT)
            .with_request_timeout(NOTIFY_REQUEST_TIMEOUT),
    );
    // Slice-event-exposure notifications are consumed by AMFs; attach an
    // NRF-issued token when OAuth2 enforcement is on (no-op otherwise).
    let client = attach_oauth2(client, NfType::Amf);
    let taken = match client.notify_json(callback, to.path(), &body).await {
        Ok(resp) if resp.status == 204 || resp.is_success() => {
            log::debug!(
                "Notification delivered to {notification_uri}",
                notification_uri =
                    nextgcore_sbi::log_redact::redact_last_segment(&notification_uri)
            );
            true
        }
        Ok(resp) => {
            log::warn!(
                "Notification to {notification_uri} returned {}",
                resp.status,
                notification_uri =
                    nextgcore_sbi::log_redact::redact_last_segment(&notification_uri)
            );
            false
        }
        Err(e) => {
            log::warn!(
                "Notification to {notification_uri} failed: {e}",
                notification_uri =
                    nextgcore_sbi::log_redact::redact_last_segment(&notification_uri)
            );
            false
        }
    };
    client.close().await;
    taken
}

/// [`deliver_notification`] to the EAC callback `uri` of the AMF `nf_id`.
async fn notify_eac(nf_id: String, uri: String, body: serde_json::Value) {
    let taken = deliver_notification(
        nextgcore_sbi::callback::Callback::NNSACF_EAC,
        uri.clone(),
        body,
    )
    .await;
    let now = nextgcore_sbi::datetime::now_epoch_secs();
    with_nsacf_context(|c| c.eac_notified(&nf_id, &uri, taken, now));
}

/// Fire EAC (early admission control) mode notifications to subscribers
/// interested in the slice (TS 23.502 §4.2.9.5). The body is an
/// `EacNotification` (TS 29.536 §6.1.6.2.4): an `eacModeList` map keyed by the
/// S-NSSAI with an `EACMode` value `"ACTIVE"`/`"DEACTIVE"` (§6.1.6.3.3) — NOT
/// the old `eacMode: "EAC_ACTIVE"/"EAC_INACTIVE"` scalar (nsacf-07). The
/// subscription's notificationUri is the EAC callback URI conveyed at
/// subscription time. `plmnIdNid` is optional and omitted (not tracked here).
fn spawn_eac_notifications(eac: EacTransition) {
    // EAC is an IMPLICIT subscription (TS 29.536 §5.2.2.3.2): the AMF supplies
    // eacNotificationUri in NumOfUEsUpdate; deliver to every registered EAC
    // callback URI, keyed by AMF nfId at subscription time.
    let callbacks = with_nsacf_context(|c| c.eac_callbacks()).unwrap_or_default();
    if callbacks.is_empty() {
        return;
    }
    let mode = if eac.activated { "ACTIVE" } else { "DEACTIVE" };
    log::info!(
        "EAC mode {} for S-NSSAI[SST:{} SD:{:?}] -> notifying {} subscriber(s)",
        mode,
        eac.s_nssai.sst,
        eac.s_nssai.sd,
        callbacks.len()
    );
    let mut eac_mode_list = serde_json::Map::new();
    eac_mode_list.insert(
        eac.s_nssai.to_key(),
        serde_json::Value::String(mode.to_string()),
    );
    // Bare EacNotification (TS 29.536 §6.1.6.2.4): { eacModeList: map(EACMode) }.
    let body = serde_json::json!({ "eacModeList": eac_mode_list });
    for (nf_id, uri) in callbacks {
        tokio::spawn(notify_eac(nf_id, uri, body.clone()));
    }
}

/// Send the reports that are due after a change of the counts or limits of
/// `s_nssai`.
fn spawn_event_reports(s_nssai: &SNssai) {
    let now = nextgcore_sbi::datetime::now_epoch_secs();
    let due = with_nsacf_context(|c| c.reports_after_change(s_nssai, now)).unwrap_or_default();
    due.into_iter().for_each(spawn_reports);
}

/// The shortest time from one write of the state file to the next.
const STATE_WRITE_PAUSE: Duration = Duration::from_secs(1);

/// Write the state file after a change, for all changes since the last write together (#3006).
/// The pause is ten times what the write took, if that is longer. Never ends.
async fn run_state_writer(
    changed: Arc<tokio::sync::Notify>,
    save: impl Fn() + Clone + Send + 'static,
) {
    loop {
        changed.notified().await;
        let save = save.clone();
        let write = tokio::task::spawn_blocking(move || {
            let started = std::time::Instant::now();
            save();
            started.elapsed()
        });
        let took = write.await.unwrap_or_default();
        tokio::time::sleep(STATE_WRITE_PAUSE.max(took * 10)).await;
    }
}

/// Send the periodic reports as they are due, and remove expired subscriptions
/// (#2999, TS 29.536 §5.3.2.2.2). Never ends.
async fn run_periodic_reports() {
    let mut second = tokio::time::interval(Duration::from_secs(1));
    second.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        second.tick().await;
        let now = nextgcore_sbi::datetime::now_epoch_secs();
        let due = with_nsacf_context(|c| c.reports_after_time(now)).unwrap_or_default();
        due.into_iter().for_each(spawn_reports);
    }
}

/// The `SACEventReportItem` (TS 29.536 §6.2.6.2.6) of `status`. Note the spec's
/// `sliceStautsInfo` typo, emitted verbatim.
fn report_item(due: &context::DueReports, status: &context::SliceStatus) -> serde_json::Value {
    let mut item = serde_json::json!({
        "eventType": due.event_type,
        "eventState": { "active": due.remaining != Some(0) },
        "timeStamp": chrono::Utc::now().to_rfc3339(),
        "eventFilter": status.s_nssai.to_json(),
        "sliceStautsInfo": {
            "reachedNumUes": {
                "numericValNumUes": status.num_ues,
                "percValueNumUes": status.perc_ues,
            },
            "reachedNumPduSess": {
                "numericValNumPduSess": status.num_pdu,
                "percValueNumPduSess": status.perc_pdu,
            },
        },
    });
    if let Some(remaining) = due.remaining {
        item["eventState"]["remainReports"] = serde_json::json!(remaining);
    }
    if let Some(access) = status.access {
        item["accessType"] = serde_json::json!(access.as_str());
    }
    item
}

/// Notify the reports of `due` in one `SACEventReport` (TS 29.536 §6.2.6.2.4).
fn spawn_reports(due: context::DueReports) {
    let mut items = due.items.iter().map(|status| report_item(&due, status));
    let Some(first) = items.next() else {
        return;
    };
    let mut body = serde_json::json!({ "report": first });
    let others: Vec<serde_json::Value> = items.collect();
    if !others.is_empty() {
        body["additionReports"] = serde_json::Value::Array(others);
    }
    // Echoed so the consumer can tie the notification to the subscription
    // that produced it (TS 29.536 §5.3.2.2.2). Absent when the consumer set
    // none, rather than invented.
    if let Some(ref cid) = due.notify_correlation_id {
        body["notifyCorrelationId"] = serde_json::json!(cid);
    }
    tokio::spawn(deliver_notification(
        nextgcore_sbi::callback::Callback::NNSACF_SLICE_EVENT,
        due.notification_uri.clone(),
        body,
    ));
}

// ---------------------------------------------------------------------------
// NRF interaction
// ---------------------------------------------------------------------------

/// `apiFullVersion` advertised for both Nnsacf services.
///
/// TS 29.536 is a single specification covering `Nnsacf_NSAC` and
/// `Nnsacf_SliceEventExposure`, and both vendored OpenAPI documents carry
/// `info.version: 1.3.0-alpha.1`. The profile hardcoded `1.1.0`, which told the
/// NRF (and any consumer reading the profile) that this NSACF implements an older
/// revision than the contract it is built against. Kept as one named constant so
/// the two services cannot drift apart, and so the next vendored-spec bump has a
/// single place to change.
const NSACF_API_FULL_VERSION: &str = "1.3.0";

/// The NF types allowed Nnsacf_NSAC (TS 29.536 §5.2.1, #1892): the AMF and the
/// SMF, an SCP forwarding for them, and a primary NSACF for the
/// `local-configs/update` custom operation.
const NNSACF_NSAC_CONSUMERS: &[&str] = &["AMF", "SMF", "SCP", "NSACF"];

/// Nnsacf_NSAC's `allowedOperationsPerNfType` (#1892): every allowed type gets
/// the service-level scope, and only the NSACF also gets
/// `nnsacf-nsac:local-configs-update`.
fn nnsacf_nsac_allowed_operations() -> serde_json::Value {
    let service = nextgcore_sbi::types::SbiServiceType::NnsacfNsac.to_name();
    let map: serde_json::Map<String, serde_json::Value> = NNSACF_NSAC_CONSUMERS
        .iter()
        .map(|nf_type| {
            let mut scopes = vec![service.to_string()];
            if *nf_type == "NSACF" {
                scopes.push(
                    nextgcore_sbi::resource_scope::NNSACF_NSAC_LOCAL_CONFIGS_UPDATE.to_string(),
                );
            }
            (nf_type.to_string(), serde_json::json!(scopes))
        })
        .collect();
    serde_json::Value::Object(map)
}

/// The NSACF NFProfile (TS 29.510 §6.1.6.2.2) registered with the NRF; its host
/// sits where its type belongs (#1324).
fn build_nsacf_nf_profile(
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    scheme: nextgcore_sbi::types::UriScheme,
) -> serde_json::Value {
    nextgcore_sbi::nf_addressing::classify_profile_host(
        serde_json::json!({
            "nfInstanceId": nf_instance_id,
            "nfType": "NSACF",
            "nfStatus": "REGISTERED",
            "ipv4Addresses": [sbi_addr],
            "nfServices": [{
                "serviceInstanceId": format!("{}-nnsacf-nsac", nf_instance_id),
                "serviceName": nextgcore_sbi::types::SbiServiceType::NnsacfNsac.to_name(),
                "versions": [{"apiVersionInUri": "v1", "apiFullVersion": NSACF_API_FULL_VERSION}],
                "scheme": scheme.as_str(),
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}],
                // nsacf-11: advertise SupportedFeatures with HNSAC/VHNSAC bits clear
                // so consumers never expect home/visited delegation (ueAdmissionList).
                "supportedFeatures": SUPPORTED_FEATURES,
                // TS 29.510 §6.1.6.2.3: per-service scoping. NSAC is consumed by the
                // AMF/SMF (and an SCP forwarding for them), and by a primary NSACF
                // updating this one's local configuration (#1892).
                "allowedNfTypes": NNSACF_NSAC_CONSUMERS,
                // #1892, TS 29.510 Table 6.1.6.2.3-1 NOTE 11: the NRF grants
                // `nnsacf-nsac:local-configs-update` to an NSACF only. Once the map
                // is present it must name every allowed type with all its scopes.
                "allowedOperationsPerNfType": nnsacf_nsac_allowed_operations()
            }, {
                "serviceInstanceId": format!("{}-nnsacf-slice-ee", nf_instance_id),
                // Named from the typed service enum rather than a literal, so the
                // registered name cannot drift from the one consumers select by.
                "serviceName": nextgcore_sbi::types::SbiServiceType::NnsacfSliceEe.to_name(),
                "versions": [{"apiVersionInUri": "v1", "apiFullVersion": NSACF_API_FULL_VERSION}],
                "scheme": scheme.as_str(),
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}],
                "supportedFeatures": SUPPORTED_FEATURES,
                // #96: AF and DCCF added. TS 29.536 §5.3.2.2.2 names both among the
                // legitimate Slice-EE consumers, and omitting them meant the NRF would
                // not issue either a token scoped to this service.
                // And a primary NSACF, for the numbers of this one (TS 29.536 §5.3.2.2.1).
                "allowedNfTypes": ["NEF", "NWDAF", "AF", "DCCF", "SCP", "NSACF"]
            }],
            // The NF-level list is the UNION over the services: a consumer type barred
            // here can never reach any of them.
            "allowedNfTypes": ["AMF", "SMF", "SCP", "NSACF", "NEF", "NWDAF", "AF", "DCCF"],
            "heartBeatTimer": 10
        }),
        sbi_addr,
    )
}

/// Register NSACF with NRF
async fn register_with_nrf(
    sbi_addr: &str,
    sbi_port: u16,
    nf_instance_id: &str,
    sbi_scheme: nextgcore_sbi::types::UriScheme,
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

    log::info!("Registering NSACF with NRF at {nrf_uri}");

    let (nrf_host, nrf_port) = parse_host_port(&nrf_uri).ok_or("Invalid NRF URI")?;
    let client = sbi_ctx.get_client(&nrf_host, nrf_port).await;

    let mut nf_profile = build_nsacf_nf_profile(nf_instance_id, sbi_addr, sbi_port, sbi_scheme);
    let slices = with_nsacf_context(|c| c.hierarchy()).unwrap_or_default();
    let areas = primary::SETTINGS.get().map(|s| s.areas.as_slice());
    primary::complete_profile(&mut nf_profile, &slices, areas.unwrap_or_default());

    let path = format!("/nnrf-nfm/v1/nf-instances/{nf_instance_id}");
    log::debug!("NRF registration: PUT {path}");

    let response = client
        .put_json(&path, &nf_profile)
        .await
        .map_err(|e| format!("NRF registration failed: {e}"))?;

    match response.status {
        200 | 201 => {
            log::info!("NSACF registered with NRF successfully (id={nf_instance_id})");
            // #434: what a 404 heartbeat re-registers if the NRF loses us.
            nextgcore_sbi::heartbeat::set_registered_profile(&nf_profile);

            let mut self_instance = nextgcore_sbi::context::NfInstance::new(
                nf_instance_id,
                nextgcore_sbi::types::NfType::Nsacf,
            );
            nextgcore_sbi::nf_addressing::set_instance_host(&mut self_instance, sbi_addr);
            let mut svc = nextgcore_sbi::context::NfService::new(
                "nnsacf-nsac",
                nextgcore_sbi::types::SbiServiceType::NnsacfNsac,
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
    mod home_slice;
    mod requester;
    /// #1865: the verified subscriber the handler-level tests act as, so they
    /// pass under both SBI profiles (production refuses an anonymous
    /// subscribe and freezes an ownerless subscription).
    const TEST_NF_1865: &str = "aaaaaaaa-1865-4000-8000-0000000000c1";

    fn as_nf_1865(mut r: nextgcore_sbi::message::SbiRequest) -> nextgcore_sbi::message::SbiRequest {
        r.oauth2_subject = Some(TEST_NF_1865.to_string());
        r
    }

    /// Issue #27: the `nsacf.sla` field is a raw Value precisely so a
    /// malformed block can NEVER fail the whole config parse (which would
    /// silently drop slice_quotas provisioning and reject every admission).
    #[test]
    fn test_malformed_sla_block_does_not_break_config_parse() {
        let yaml = r#"
nsacf:
  slice_quotas:
    - sst: 1
      max_ues: 10
  sla: "this is not a mapping"
"#;
        let parsed: NsacfYaml = serde_yaml::from_str(yaml).expect("whole parse must survive");
        let nsacf = parsed.nsacf.expect("nsacf section");
        assert_eq!(nsacf.slice_quotas.as_deref().map(|q| q.len()), Some(1));
        assert!(nsacf.sla.is_some(), "raw sla value captured verbatim");
    }
    use super::*;

    /// **#1964.** nrfd pins a resource-scoped token's `aud` to the NSACF
    /// instances it evaluated the scope over (#1892's `local-configs-update`),
    /// so the listener accepts this NSACF's own instance ID as well as its NF
    /// type. The audience semantics are nextgcore-sbi's
    /// `a_token_pinned_to_this_instance_is_accepted_and_one_pinned_elsewhere_is_not_1964`.
    ///
    /// REVERT-VERIFIED: with `.with_expected_audience_instance(..)` removed from
    /// `nsacf_oauth2_claims`, this fails.
    #[test]
    fn the_listener_accepts_its_own_instance_as_audience_1964() {
        let cfg = nsacf_oauth2_claims(NextgcoreSbiServerConfig::new(
            "127.0.0.1:0".parse().expect("addr"),
        ));
        assert_eq!(
            cfg.oauth2_expected_audience_instance.as_deref(),
            Some(nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Nsacf))
        );
        assert_eq!(cfg.oauth2_expected_audience.as_deref(), Some("NSACF"));
    }
    use nextgcore_sbi::client::SbiClient;
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use serde_json::json;

    /// #1308: with no flag the SBI listener binds loopback, not every interface.
    #[test]
    fn sbi_listener_defaults_to_loopback_1308() {
        let args = Args::parse_from(["nextgcore-nsacfd"]);
        assert_eq!(args.sbi_addr, None);
    }

    #[test]
    fn test_args_default() {
        let args = Args::parse_from(["nextgcore-nsacfd"]);
        assert_eq!(args.config, "/etc/nextgcore/nsacf.yaml");
        assert_eq!(args.log_level, None);
        assert_eq!(args.sbi_port, None);
        assert_eq!(args.max_quotas, 64);
        assert_eq!(args.eac_threshold, 80);
        assert!(args.state_file.is_none());
    }

    #[test]
    fn test_args_custom() {
        let args = Args::parse_from([
            "nextgcore-nsacfd",
            "--sbi-port",
            "8813",
            "--max-quotas",
            "128",
            "--nrf-uri",
            "http://nrf:7777",
            "--state-file",
            "/var/lib/nextgcore/nsacf-state.json",
            "--eac-threshold",
            "90",
        ]);
        assert_eq!(args.sbi_port, Some(8813));
        assert_eq!(args.max_quotas, 128);
        assert_eq!(args.nrf_uri, "http://nrf:7777");
        assert_eq!(
            args.state_file.as_deref(),
            Some("/var/lib/nextgcore/nsacf-state.json")
        );
        assert_eq!(args.eac_threshold, 90);
    }

    // -----------------------------------------------------------------
    // HTTP-level tests (ephemeral ports, bounded timeouts)
    // -----------------------------------------------------------------

    /// Serializes every test that touches the PROCESS-GLOBAL NSACF context.
    /// `start_nsacf_server*` re-inits (wipes) the shared store, so two such
    /// tests running on parallel test threads corrupt each other's quota/UE
    /// counts mid-flight — the CI-flaky EAC-notification failure (and the
    /// occasional HTTP/2 connection error) were exactly this race. The guard
    /// is returned and must be held for the whole test (bind it, even as
    /// `_ctx_guard` — a bare `_` would drop it immediately).
    static GLOBAL_CTX_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// The SBI and the #1864 admin listener behind one test port, so a test can
    /// provision through the admin extension and then drive admission control
    /// with one client. Production serves them on two listeners; the split is
    /// pinned by `the_admin_extension_is_not_on_the_sbi_1864`.
    async fn sbi_and_admin_for_tests(request: SbiRequest) -> SbiResponse {
        let path = request
            .header
            .uri
            .split('?')
            .next()
            .unwrap_or("")
            .to_string();
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        if is_admin_path(&parts) {
            nsacf_admin_request_handler(request).await
        } else {
            nsacf_sbi_request_handler(request).await
        }
    }

    async fn start_nsacf_server() -> (SbiServer, u16, tokio::sync::MutexGuard<'static, ()>) {
        let guard = GLOBAL_CTX_TEST_LOCK.lock().await;
        // #2082: a plaintext loopback listener is a dev-profile deployment, and
        // the local-configs gate reads the profile: set Dev and leave it set
        // (CONVENTIONS), so its callers do not depend on a sibling having done so.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        nsacf_context_init(64);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let server = SbiServer::on_listener(
            SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], port))),
            port_listener,
        );
        server
            .start(sbi_and_admin_for_tests)
            .await
            .expect("server start");
        (server, port, guard)
    }

    /// #1864 (TS 23.501 §5.15.11: quotas are operator-provisioned): the SBI
    /// handler does not serve the admin extension to any NF, token or not; the
    /// admin handler serves it and nothing else; the admin listener binds
    /// loopback only.
    #[tokio::test]
    async fn the_admin_extension_is_not_on_the_sbi_1864() {
        let _guard = GLOBAL_CTX_TEST_LOCK.lock().await;
        nsacf_context_init(64);
        let create = || {
            let mut r = SbiRequest::post("/nnsacf-nsac/v1/slice-quotas").with_body(
                json!({"sNssai": {"sst": 1}, "maxUes": 5, "maxPduSessions": 5}).to_string(),
                "application/json",
            );
            // An AMF with a verified token: still not an operator.
            r.oauth2_subject = Some("aaaaaaaa-1864-4000-8000-00000000000a".into());
            r
        };
        let count = || nsacf_self().read().unwrap().quota_count();
        let before = count();
        for req in [
            create(),
            SbiRequest::get("/nnsacf-nsac/v1/slice-quotas"),
            SbiRequest::delete("/nnsacf-nsac/v1/slice-quotas/quota-1"),
            SbiRequest::get("/nnsacf-nsac/v1/utilization"),
        ] {
            let uri = req.header.uri.clone();
            let resp = nsacf_sbi_request_handler(req).await;
            assert_eq!(resp.status, 404, "{uri}");
            assert!(
                resp.http
                    .content
                    .as_deref()
                    .unwrap_or_default()
                    .contains("administration resource, not served on the SBI"),
                "{uri}: {:?}",
                resp.http.content
            );
        }
        assert_eq!(count(), before, "the SBI created no quota");

        // The admin listener's handler serves it ...
        let resp = nsacf_admin_request_handler(create()).await;
        assert_eq!(resp.status, 201, "{:?}", resp.http.content);
        assert_eq!(count(), before + 1);
        // ... and no Nnsacf service.
        let resp =
            nsacf_admin_request_handler(SbiRequest::post("/nnsacf-nsac/v1/slices/ues")).await;
        assert_eq!(resp.status, 404);

        assert!(admin_listen_addr("127.0.0.1", 7790).is_ok());
        assert!(admin_listen_addr("::1", 7790).is_ok());
        for host in ["0.0.0.0", "10.0.0.5", "::"] {
            let err = admin_listen_addr(host, 7790).expect_err(host).to_string();
            assert!(err.contains("loopback only"), "{host}: {err}");
        }
    }

    // -----------------------------------------------------------------
    // OAuth2 enforcement (T1.1): server-side require_oauth2 + aud check
    // -----------------------------------------------------------------

    /// Mint an ES256 access token (matching the NRF's token shape) with the
    /// given `aud`, signed by `sk` and tagged with `kid`.
    fn build_es256_token(sk: &p256::ecdsa::SigningKey, kid: &str, aud: &str) -> String {
        build_es256_token_scoped(sk, kid, aud, "nnsacf-nsac")
    }

    /// [`build_es256_token`] with the `scope` claim given (#1892).
    fn build_es256_token_scoped(
        sk: &p256::ecdsa::SigningKey,
        kid: &str,
        aud: &str,
        scope: &str,
    ) -> String {
        build_es256_token_for(sk, kid, aud, scope, "amf-1")
    }

    /// [`build_es256_token_scoped`] for the consumer `sub` (#2082).
    fn build_es256_token_for(
        sk: &p256::ecdsa::SigningKey,
        kid: &str,
        aud: &str,
        scope: &str,
        sub: &str,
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
            "iss": "NRF", "sub": sub, "aud": aud,
            "scope": scope, "exp": exp, "iat": 0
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

    /// Start an NSACF SBI server with OAuth2 enforcement keyed to a static
    /// JWKS and the NSACF audience.
    async fn start_nsacf_server_oauth2(
        jwks: serde_json::Value,
    ) -> (SbiServer, u16, tokio::sync::MutexGuard<'static, ()>) {
        let guard = GLOBAL_CTX_TEST_LOCK.lock().await;
        nsacf_context_init(64);
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let mut cfg = SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], port)));
        cfg.require_oauth2 = true;
        cfg.oauth2_jwks = Some(jwks);
        cfg = nsacf_oauth2_claims(cfg);
        let server = SbiServer::on_listener(cfg, port_listener);
        server
            .start(nsacf_sbi_request_handler)
            .await
            .expect("server start");
        (server, port, guard)
    }

    /// #1892, TS 29.536 Table 6.1.9-1: `slices/local-configs/update` needs
    /// `nnsacf-nsac:local-configs-update` on top of the service scope. A token
    /// carrying `nnsacf-nsac` alone (what the NRF grants an AMF or SMF) is
    /// refused 403 insufficient_scope by the listener and the slice's ceiling is
    /// unchanged; the same request with the resource scope (a primary NSACF's
    /// token) is applied. The AMF's own NSAC operation still needs only the
    /// service scope.
    #[tokio::test]
    async fn local_configs_update_needs_the_resource_scope_1892() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let (server, port, _ctx_guard) =
            start_nsacf_server_oauth2(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        // #2082: the update is a verified NSACF's: the NRF lists this token's
        // subject as one (seeded here, as the NRF's answer).
        const PRIMARY: &str = "cccccccc-2082-4000-8000-00000000000c";
        nextgcore_sbi::owner_binding::seed_nf_type_for_test(PRIMARY, NfType::Nsacf);
        let send = |scope: &str, path: &str, body: serde_json::Value| {
            let token = build_es256_token_for(&sk, "nrf-es256", "NSACF", scope, PRIMARY);
            let req = SbiRequest::post(path)
                .with_body(body.to_string(), "application/json")
                .with_header("Authorization", format!("Bearer {token}"));
            let client = &client;
            async move {
                tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
                    .await
                    .expect("bounded")
                    .expect("response")
            }
        };
        let update = "/nnsacf-nsac/v1/slices/local-configs/update";
        let full = "nnsacf-nsac nnsacf-nsac:local-configs-update";
        let ceiling = || {
            let slice = SNssai::new(92, None);
            let quota = with_nsacf_context(|c| c.quota_find_by_snssai(&slice)).flatten();
            quota.unwrap().max_ues
        };

        assert_eq!(
            send(full, update, ac_update_data(92, 7, 9)).await.status,
            204
        );
        assert_eq!(ceiling(), 7);

        let resp = send("nnsacf-nsac", update, ac_update_data(92, 1000, 1000)).await;
        assert_eq!(resp.status, 403, "{:?}", resp.http.content);
        let problem: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap_or("{}")).unwrap_or_default();
        assert!(
            problem.to_string().contains("local-configs-update"),
            "the refusal names the missing scope: {problem}"
        );
        assert_eq!(ceiling(), 7, "the refused update changed nothing");

        // #1934 review M1: no other spelling of the route reaches it with the
        // service scope alone. nsacfd's router drops empty segments where the scope
        // table does not, so `//` used to be routed here unscoped (204). The SBI
        // server now refuses every such path 400 before the scope check and the
        // router. (`%2F` is the #1939 case below: one segment to both.)
        for spelling in [
            "/nnsacf-nsac/v1//slices/local-configs/update",
            "/nnsacf-nsac/v1/slices//local-configs/update",
            "//nnsacf-nsac/v1/slices/local-configs/update",
            "/nnsacf-nsac/v1/slices/local-configs/update/",
            "/nnsacf-nsac/v1/slices/./local-configs/update",
        ] {
            let resp = send("nnsacf-nsac", spelling, ac_update_data(92, 1000, 1000)).await;
            assert_eq!(resp.status, 400, "{spelling}: {:?}", resp.http.content);
        }
        // #1939 item 1: an encoded `/` is accepted by the server inside a segment
        // (identifiers may carry one), and is ONE segment to the scope table and
        // to the router alike: no route matches it, so it is the router's 404,
        // and nothing changes.
        let resp = send(
            "nnsacf-nsac",
            "/nnsacf-nsac/v1/slices/local-configs%2Fupdate",
            ac_update_data(92, 1000, 1000),
        )
        .await;
        assert_eq!(resp.status, 404, "{:?}", resp.http.content);
        assert_eq!(ceiling(), 7, "no spelling changed the ceiling");

        // The service scope alone still serves an AMF's NSAC operation.
        let resp = send(
            "nnsacf-nsac",
            "/nnsacf-nsac/v1/slices/ues",
            serde_json::json!({}),
        )
        .await;
        assert_ne!(resp.status, 401);
        assert!(
            !resp
                .http
                .content
                .as_deref()
                .unwrap_or("")
                .contains("insufficient_scope"),
            "{:?}",
            resp.http.content
        );

        server.stop().await.expect("stop");
    }

    /// #1892: a verified client certificate that names a type other than NSACF
    /// (an AMF holding an nnsacf-nsac token) cannot update local configuration;
    /// an NSACF, a relay (SCP) or no certificate (`dev`) passes to the handler.
    ///
    /// #2082: the gate is the shared `owner_binding::nf_type_refusal`, so the
    /// certificates carry an NF Instance ID as a verified one does; the router
    /// reads the process profile, so this asserts the dev routing (Dev set and
    /// left set); `local_configs_update_refuses_what_proves_no_nsacf_2082`
    /// pins production.
    #[tokio::test]
    async fn local_configs_update_refuses_a_non_nsacf_certificate_1892() {
        let _guard = GLOBAL_CTX_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        nsacf_context_init(64);
        let update = |types: &[&str], max_ues: u64| {
            let mut req = SbiRequest::post("/nnsacf-nsac/v1/slices/local-configs/update")
                .with_body(
                    ac_update_data(93, max_ues, 9).to_string(),
                    "application/json",
                );
            req.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
            if !types.is_empty() {
                req.peer_cert_nf_instance_id =
                    Some("dddddddd-1892-4000-8000-00000000000d".to_string());
            }
            req
        };
        let resp = nsacf_sbi_request_handler(update(&["AMF"], 1000)).await;
        assert_eq!(resp.status, 403);
        assert!(
            resp.http
                .content
                .as_deref()
                .unwrap_or("")
                .contains("primary NSACF only"),
            "{:?}",
            resp.http.content
        );
        for (types, n) in [(&["NSACF"][..], 3), (&["SCP"][..], 4), (&[][..], 5)] {
            let resp = nsacf_sbi_request_handler(update(types, n)).await;
            assert_eq!(resp.status, 204, "{types:?}: {:?}", resp.http.content);
        }
    }

    /// #2082: under production the local-configs update is refused, before the
    /// quota is touched, to every caller that is not a verified NSACF: a
    /// certificate without NF types alone, a relay's certificate alone, an
    /// anonymous caller, and a token the NRF does not list as an NSACF. A typed
    /// NSACF certificate is admitted. Run through the gate with the profile
    /// given, so no process-wide override is read.
    ///
    /// REVERT-VERIFIED: with the gate back to the pre-#2082 local rule (an
    /// empty NF-type list passes), the untyped-certificate case is admitted.
    #[tokio::test]
    async fn local_configs_update_refuses_what_proves_no_nsacf_2082() {
        let req = |cert: Option<&str>, types: &[&str], sub: Option<&str>| {
            let mut r = SbiRequest::post("/nnsacf-nsac/v1/slices/local-configs/update");
            r.peer_cert_nf_instance_id = cert.map(str::to_string);
            r.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
            r.oauth2_subject = sub.map(str::to_string);
            r
        };
        const ID: &str = "eeeeeeee-2082-4000-8000-00000000000e";
        const NOT_LISTED: &str = "ffffffff-2082-4000-8000-00000000000f";
        let gate = |r: SbiRequest| async move {
            nextgcore_sbi::owner_binding::nf_type_refusal_with(
                &r,
                NfType::Nsacf,
                "slices/local-configs/update",
                true,
            )
            .await
            .map(|resp| resp.status)
        };
        for (what, r) in [
            ("an untyped certificate alone", req(Some(ID), &[], None)),
            ("a relay's certificate alone", req(Some(ID), &["SCP"], None)),
            ("an anonymous caller", req(None, &[], None)),
            (
                "a token the NRF does not list",
                req(None, &[], Some(NOT_LISTED)),
            ),
            ("an AMF certificate", req(Some(ID), &["AMF"], None)),
        ] {
            assert_eq!(gate(r).await, Some(403), "{what}");
        }
        assert_eq!(gate(req(Some(ID), &["NSACF"], None)).await, None);
    }

    /// #1892, TS 29.510 Table 6.1.6.2.3-1 NOTE 11: the profile lets the NRF grant
    /// `nnsacf-nsac:local-configs-update` to an NSACF only, and still grants every
    /// allowed type the service scope.
    #[test]
    fn the_profile_grants_the_local_configs_scope_to_an_nsacf_only_1892() {
        let p = build_nsacf_nf_profile(
            "nsacf-1892",
            "127.0.0.1",
            7777,
            nextgcore_sbi::types::UriScheme::Http,
        );
        let nsac = &p["nfServices"][0];
        assert_eq!(nsac["serviceName"], "nnsacf-nsac");
        let allowed = nsac["allowedNfTypes"].as_array().unwrap();
        assert!(allowed.contains(&serde_json::json!("NSACF")), "{allowed:?}");
        let ops = &nsac["allowedOperationsPerNfType"];
        assert_eq!(
            ops["NSACF"],
            serde_json::json!(["nnsacf-nsac", "nnsacf-nsac:local-configs-update"])
        );
        for t in ["AMF", "SMF", "SCP"] {
            assert_eq!(ops[t], serde_json::json!(["nnsacf-nsac"]), "{t}");
        }
        assert!(p["allowedNfTypes"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("NSACF")));
    }

    #[test]
    fn test_yaml_oauth2_require_parses() {
        let yaml =
            "nsacf:\n  sbi:\n    oauth2:\n      require: true\n  nrf:\n    uri: http://nrf:7777\n";
        let parsed: NsacfYaml = serde_yaml::from_str(yaml).unwrap();
        let nsacf = parsed.nsacf.unwrap();
        let require = nsacf
            .sbi
            .and_then(|s| s.oauth2)
            .and_then(|o| o.require)
            .unwrap_or(false);
        assert!(require, "oauth2.require should parse to true");
        assert_eq!(
            nsacf.nrf.and_then(|n| n.uri).as_deref(),
            Some("http://nrf:7777")
        );
    }

    #[test]
    fn test_yaml_slice_quotas_parse() {
        // Regression: the docker/E2E config provisions quotas via
        // nsacf.slice_quotas; before this parse existed the NSACF booted with
        // an empty quota table and 403'd every PDU-session admission.
        let yaml = "nsacf:\n  slice_quotas:\n    - sst: 1\n      max_ues: 1000\n    - sst: 2\n      sd: \"00007b\"\n      max_ues: 500\n      max_pdu_sessions: 200\n";
        let parsed: NsacfYaml = serde_yaml::from_str(yaml).unwrap();
        let quotas = parsed.nsacf.unwrap().slice_quotas.unwrap();
        assert_eq!(quotas.len(), 2);
        assert_eq!(quotas[0].sst, 1);
        assert_eq!(quotas[0].sd, None);
        assert_eq!(quotas[0].max_ues, Some(1000));
        assert_eq!(quotas[0].max_pdu_sessions, None); // absent => uncapped, NOT zero
        assert_eq!(quotas[1].sst, 2);
        assert_eq!(
            u32::from_str_radix(quotas[1].sd.as_deref().unwrap(), 16).unwrap(),
            0x7b
        );
        assert_eq!(quotas[1].max_pdu_sessions, Some(200));
    }

    /// #3004: the access types of a slice and the limits of each, from the file. A
    /// wrong access type is an error, not a slice without a quota.
    #[test]
    fn yaml_slice_quota_access_types_3004() {
        let limits = |more: &str| {
            let yaml = format!("nsacf:\n  slice_quotas:\n    - sst: 1\n{more}");
            let parsed: NsacfYaml = serde_yaml::from_str(&yaml).unwrap();
            parsed.nsacf.unwrap().slice_quotas.unwrap()[0].access_limits()
        };
        let both = limits("").unwrap();
        assert_eq!(both.access_types, Some(AccessSet::all()));
        assert_eq!(both.max_ues_3gpp, None);
        let one = limits(
            "      access_types: [3GPP_ACCESS]\n      max_ues_3gpp: 7\n      max_pdu_n3gpp: 8\n",
        );
        let one = one.unwrap();
        assert_eq!(
            one.access_types,
            Some(AccessSet::single(AccessType::ThreeGpp))
        );
        assert_eq!((one.max_ues_3gpp, one.max_pdu_n3gpp), (Some(7), Some(8)));
        for bad in ["[WIFI]", "[]"] {
            limits(&format!("      access_types: {bad}\n")).unwrap_err();
        }
    }

    #[test]
    fn test_yaml_oauth2_absent_defaults_off() {
        let yaml = "nsacf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: 7813\n";
        let parsed: NsacfYaml = serde_yaml::from_str(yaml).unwrap();
        let require = parsed
            .nsacf
            .and_then(|n| n.sbi)
            .and_then(|s| s.oauth2)
            .and_then(|o| o.require)
            .unwrap_or(false);
        assert!(!require, "absent oauth2 block must default to off");
    }

    #[tokio::test]
    async fn test_oauth2_missing_token_rejected() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let (server, port, _ctx_guard) =
            start_nsacf_server_oauth2(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);

        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            client.get("/nnsacf-nsac/v1/slice-quotas"),
        )
        .await
        .expect("bounded")
        .expect("response");
        assert_eq!(resp.status, 401, "unauthenticated request must be 401");

        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn test_oauth2_valid_token_accepted() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let (server, port, _ctx_guard) =
            start_nsacf_server_oauth2(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);

        // Valid token whose aud includes "NSACF" reaches the router: an unknown
        // resource is the router's own 404, NOT the gate's 401/403. (#1864: the
        // slice-quota list this used is no longer on the SBI.)
        let token = build_es256_token(&sk, "nrf-es256", "NSACF");
        let req = SbiRequest::get("/nnsacf-nsac/v1/no-such-resource")
            .with_header("Authorization", format!("Bearer {token}"));
        let resp = tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
            .await
            .expect("bounded")
            .expect("response");
        assert_eq!(resp.status, 404, "valid token reaches the router");
        assert!(resp
            .http
            .content
            .as_deref()
            .unwrap_or_default()
            .contains("Resource not found"));

        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn test_oauth2_wrong_audience_rejected() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let (server, port, _ctx_guard) =
            start_nsacf_server_oauth2(jwks_for(&sk, "nrf-es256")).await;
        let client = SbiClient::with_host_port("127.0.0.1", port);

        // Token addressed to a different NF (aud="UDM") is rejected (401).
        let token = build_es256_token(&sk, "nrf-es256", "UDM");
        let req = SbiRequest::get("/nnsacf-nsac/v1/slice-quotas")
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

    /// Create a slice quota via the admin extension, returning its `quotaId` so a
    /// test can `GET /slice-quotas/{id}` to inspect membership counts (#95: the
    /// per-access counts live there now that `roaming-quotas` carries the spec's
    /// `QuotaUpdateResponseData`, which has ceilings only).
    async fn create_quota(client: &SbiClient, sst: u8, max_ues: u64, max_pdu: u64) -> String {
        // The context is one for all tests, and a quota keeps its members (#2996).
        with_nsacf_context(|c| {
            if let Some(old) = c.quota_find_by_snssai(&SNssai::new(sst, None)) {
                c.quota_remove(old.id);
            }
        });
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slice-quotas",
                &json!({"sNssai": {"sst": sst}, "maxUes": max_ues, "maxPduSessions": max_pdu}),
            )
            .await
            .expect("quota create");
        assert_eq!(resp.status, 201);
        let v: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        v["quotaId"].as_str().expect("quotaId").to_string()
    }

    /// Read a quota's membership state from the admin extension.
    async fn get_quota(client: &SbiClient, quota_id: &str) -> serde_json::Value {
        let resp = client
            .get(&format!("/nnsacf-nsac/v1/slice-quotas/{quota_id}"))
            .await
            .expect("quota get");
        assert_eq!(resp.status, 200);
        serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap()
    }

    /// A spec `ACUpdateData` body (TS 29.536 §5.2.2.5.2), optionally carrying the
    /// NextGCore per-access ceiling extension.
    fn ac_update_data(sst: u8, max_ues: u64, max_pdu: u64) -> serde_json::Value {
        json!({
            "snssai": {"sst": sst},
            "maxUesNumber": max_ues,
            "maxPdusNumber": max_pdu,
        })
    }

    /// A spec `QuotaUpdateRequestData` body (TS 29.536 §5.2.2.6.2): all three
    /// members are required.
    fn quota_update_request(sst: u8) -> serde_json::Value {
        json!({
            "snssai": {"sst": sst},
            "plmnId": {"mcc": "262", "mnc": "01"},
            "quotaType": "BOTH",
        })
    }

    /// Build a single-UE, single-op UeACRequestData body (TS 29.536 §6.1.6.2.2).
    fn ue_ac_body(supi: &str, flag: &str, sst: u8) -> serde_json::Value {
        json!({
            "nfId": "amf-1",
            "ueACRequestInfo": [{
                "supi": supi,
                "anType": "3GPP_ACCESS",
                "acuOperationList": [{ "updateFlag": flag, "snssai": {"sst": sst} }]
            }]
        })
    }

    /// #2995, #2997, #3003: the requester NF, the second leg of a PDU session and the
    /// limit of the target access type arrive at the counts, through the SBI.
    #[tokio::test]
    async fn the_sbi_counts_per_requester_and_leg_2995_2997_3003() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let quota = create_quota(&client, 195, 10, 10).await;

        for (nf, flag, left) in [
            ("amf-a", "INCREASE", 1),
            ("amf-b", "INCREASE", 1),
            ("amf-a", "DECREASE", 1),
            ("amf-b", "DECREASE", 0),
        ] {
            let mut body = ue_ac_body("imsi-1951", flag, 195);
            body["nfId"] = json!(nf);
            let resp = client.post_json("/nnsacf-nsac/v1/slices/ues", &body);
            assert_eq!(resp.await.expect("response").status, 204);
            let now = get_quota(&client, &quota).await;
            assert_eq!(now["currentUes"], left, "{flag} of {nf}");
        }

        let pdu = |psi: u8, flag: &str, access: &[&str]| {
            let mut info = json!({"supi": "imsi-1951", "pduSessionId": psi, "anType": access[0],
                "acuOperationList": [{"updateFlag": flag, "snssai": {"sst": 195}}]});
            if let Some(second) = access.get(1) {
                info["additionalAnType"] = json!(second);
            }
            let body = json!({"nfId": "smf-1", "pduACRequestInfo": [info]});
            let client = SbiClient::with_host_port("127.0.0.1", port);
            async move {
                client
                    .post_json("/nnsacf-nsac/v1/slices/pdus", &body)
                    .await
                    .expect("response")
            }
        };
        const G: &str = "3GPP_ACCESS";
        const N: &str = "NON_3GPP_ACCESS";
        for (flag, access, left) in [
            ("INCREASE", &[G, N][..], 1),
            ("DECREASE", &[N], 1),
            ("DECREASE", &[G], 0),
        ] {
            assert_eq!(pdu(1, flag, access).await.status, 204);
            let now = get_quota(&client, &quota).await;
            assert_eq!(now["currentPduSessions"], left, "{flag} {access:?}");
        }

        let mut limit = ac_update_data(195, 10, 10);
        limit["maxPdu3gpp"] = json!(1);
        let resp = client.post_json("/nnsacf-nsac/v1/slices/local-configs/update", &limit);
        assert_eq!(resp.await.expect("response").status, 204);
        assert_eq!(pdu(1, "INCREASE", &[G]).await.status, 204);
        assert_eq!(pdu(2, "INCREASE", &[N]).await.status, 204);
        let mut body = json!({"nfId": "smf-1", "pduACRequestInfo": []});
        for (psi, access) in [(1, G), (2, G)] {
            body["pduACRequestInfo"].as_array_mut().unwrap().push(
                json!({"supi": "imsi-1951", "pduSessionId": psi, "anType": access,
                "acuOperationList": [{"updateFlag": "UPDATE", "snssai": {"sst": 195}}]}),
            );
        }
        let resp = client.post_json("/nnsacf-nsac/v1/slices/pdus", &body);
        let resp = resp.await.expect("response");
        assert_eq!(resp.status, 200, "one of the two is refused");
        let v: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let failed = &v["acuFailureList"]["imsi-1951"];
        assert_eq!(failed.as_array().unwrap().len(), 1);
        assert_eq!(failed[0]["reason"], "EXCEED_MAX_PDU_NUM_3GPP");
        assert_eq!(failed[0]["pduSessionId"], 2);
        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn test_http_ue_admission_lifecycle() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);

        create_quota(&client, 71, 2, 100).await;

        let post_ue = |supi: &str, flag: &str| {
            let body = ue_ac_body(supi, flag, 71);
            let client = SbiClient::with_host_port("127.0.0.1", port);
            async move {
                client
                    .post_json("/nnsacf-nsac/v1/slices/ues", &body)
                    .await
                    .expect("response")
            }
        };

        // INCREASE within quota -> 204 No Content, empty body (no admittedFlag).
        let resp = post_ue("imsi-71-1", "INCREASE").await;
        assert_eq!(resp.status, 204, "all-admitted is 204 No Content");
        assert!(
            resp.http.content.as_deref().unwrap_or("").is_empty(),
            "204 carries no body"
        );

        // Idempotent INCREASE for the same SUPI -> still 204.
        let resp = post_ue("imsi-71-1", "INCREASE").await;
        assert_eq!(resp.status, 204);

        let resp = post_ue("imsi-71-2", "INCREASE").await;
        assert_eq!(resp.status, 204);

        // Quota full, single requested op all failing -> 403 ProblemDetails
        // (total failure). The over-quota EXCEED reason is NOT an HTTP error
        // cause; for a single-op total failure the cause is ALL_SLICE_FAILED.
        let resp = post_ue("imsi-71-3", "INCREASE").await;
        assert_eq!(resp.status, 403, "every requested S-NSSAI failed -> 403");
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "ALL_SLICE_FAILED");
        assert!(
            !resp
                .http
                .content
                .as_deref()
                .unwrap()
                .contains("admittedFlag"),
            "admittedFlag must not appear"
        );

        // DECREASE frees capacity (idempotent release) -> 204, then INCREASE 204.
        let resp = post_ue("imsi-71-2", "DECREASE").await;
        assert_eq!(resp.status, 204, "DECREASE acknowledged as 204");
        let resp = post_ue("imsi-71-3", "INCREASE").await;
        assert_eq!(resp.status, 204);

        // Unknown slice (single op) -> 403 ProblemDetails cause SLICE_NOT_FOUND.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &ue_ac_body("imsi-x", "INCREASE", 99),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 403);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "SLICE_NOT_FOUND");

        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn test_http_ue_ac_missing_mandatory() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);

        // Missing snssai inside an acuOperationList op -> 400 MANDATORY_IE_MISSING.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "supi": "imsi-1", "anType": "3GPP_ACCESS",
                    "acuOperationList": [{ "updateFlag": "INCREASE" }]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 400);
        let body = resp.http.content.as_deref().unwrap();
        assert!(body.contains("snssai"));
        assert!(body.contains("MANDATORY_IE_MISSING"));

        // Missing supi in a UeACRequestInfo -> 400 MANDATORY_IE_MISSING.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "anType": "3GPP_ACCESS",
                    "acuOperationList": [{ "updateFlag": "INCREASE", "snssai": {"sst": 72} }]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 400);
        let body = resp.http.content.as_deref().unwrap();
        assert!(body.contains("MANDATORY_IE_MISSING"));
        assert!(body.contains("supi"));

        // Empty ueACRequestInfo array -> 400 MANDATORY_IE_MISSING.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": []}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 400);
        assert!(resp
            .http
            .content
            .as_deref()
            .unwrap()
            .contains("MANDATORY_IE_MISSING"));

        // Empty acuOperationList -> 400 MANDATORY_IE_MISSING.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "supi": "imsi-1", "anType": "3GPP_ACCESS", "acuOperationList": []
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 400);
        assert!(resp
            .http
            .content
            .as_deref()
            .unwrap()
            .contains("MANDATORY_IE_MISSING"));

        // Unknown updateFlag (not INCREASE/DECREASE/UPDATE) -> 400 INVALID_IE_VALUE.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &ue_ac_body("imsi-1", "BOGUS", 72),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 400);
        assert!(resp
            .http
            .content
            .as_deref()
            .unwrap()
            .contains("INVALID_IE_VALUE"));

        // Invalid snssai value (sst > 255) -> 400 (INVALID_MSG_FORMAT).
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "supi": "imsi-1", "anType": "3GPP_ACCESS",
                    "acuOperationList": [{ "updateFlag": "INCREASE", "snssai": {"sst": 9999} }]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 400);

        server.stop().await.expect("stop");
    }

    /// Build a single-UE, single-op PduACRequestData body (TS 29.536 §6.1.6.2.7).
    fn pdu_ac_body(supi: &str, flag: &str, sst: u8, psi: u64) -> serde_json::Value {
        json!({
            "nfId": "smf-1",
            "pduACRequestInfo": [{
                "supi": supi,
                "anType": "3GPP_ACCESS",
                "pduSessionId": psi,
                "acuOperationList": [{ "updateFlag": flag, "snssai": {"sst": sst} }]
            }]
        })
    }

    #[tokio::test]
    async fn test_http_pdu_session_admission() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);

        create_quota(&client, 73, 100, 1).await;

        // Missing pduSessionId -> 400 MANDATORY_IE_MISSING.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/pdus",
                &json!({"nfId": "smf-1", "pduACRequestInfo": [{
                    "supi": "imsi-73-1", "anType": "3GPP_ACCESS",
                    "acuOperationList": [{ "updateFlag": "INCREASE", "snssai": {"sst": 73} }]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 400);
        assert!(resp
            .http
            .content
            .as_deref()
            .unwrap()
            .contains("pduSessionId"));

        // INCREASE within quota -> 204 No Content.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/pdus",
                &pdu_ac_body("imsi-73-1", "INCREASE", 73, 1),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);

        // Quota full, single op -> 403 (total failure, ALL_SLICE_FAILED).
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/pdus",
                &pdu_ac_body("imsi-73-2", "INCREASE", 73, 5),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 403);
        let body: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "ALL_SLICE_FAILED");

        // DECREASE frees the slot -> 204, then INCREASE 204.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/pdus",
                &pdu_ac_body("imsi-73-1", "DECREASE", 73, 1),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/pdus",
                &pdu_ac_body("imsi-73-2", "INCREASE", 73, 5),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);

        server.stop().await.expect("stop");
    }

    /// Closes the #96 verification ceiling: BOTH spawned dispatches are observed
    /// arriving at a real receiver, not merely constructed.
    ///
    /// `test_http_slice_ee_subscription_and_eac_notification` below sees an EAC
    /// notification that follows a mode TRANSITION, and
    /// `eac_mode_list_and_first_subscription_detection` covers the mode-list
    /// construction and the first/repeat decision as pure logic. Neither observes
    /// the two dispatches that happen at SUBSCRIBE time, both of which go through
    /// `tokio::spawn` and so are invisible to a test that only checks the 201:
    ///
    /// 1. the report of a threshold that is reached already (TS 29.536
    ///    §5.3.2.4.1, #2998), and
    /// 2. the immediate EAC notification on a FIRST subscription (5.2.2.2.2).
    ///
    /// The two negatives are what make the positives mean something: below the
    /// threshold nothing is reported at subscribe time, and a REPEAT EAC subscription
    /// from the same `nfId` is not re-notified.
    #[tokio::test]
    async fn subscribe_time_dispatches_actually_arrive_at_the_consumer() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);

        let (recv_listener, recv_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let recv_port = recv_addr.port();
        let receiver = SbiServer::on_listener(
            SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], recv_port))),
            recv_listener,
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        receiver
            .start(move |req: SbiRequest| {
                let tx = tx.clone();
                async move {
                    let body = req.http.content.clone().unwrap_or_default();
                    let kind = if body.contains("eacModeList") {
                        "Nnsacf_NSAC_eacNotification"
                    } else {
                        "Nnsacf_SliceEventExposure_eventReport"
                    };
                    nextgcore_sbi::test_support::assert_callback(&req, Some(kind));
                    let _ = tx.send(body);
                    SbiResponse::with_status(204)
                }
            })
            .await
            .expect("receiver start");
        let cb = format!("http://127.0.0.1:{recv_port}/cb");

        // A quota so the slice has a mode to report at all. Without one,
        // `eac_mode_list()` is empty and the immediate EAC notification is
        // deliberately NOT sent (an empty eacModeList would assert "no slices"
        // rather than "nothing configured yet").
        create_quota(&client, 96, 10, 100).await;

        // ── 1. a reached threshold: a report must arrive with no admission at all ──
        let resp = client
            .post_json(
                "/nnsacf-slice-ee/v1/subscriptions",
                &json!({
                    "eventNotifyUri": cb,
                    "nfId": "amf-96-reached",
                    "notifyCorrelationId": "corr-96-reached",
                    "event": {
                        "eventType": "NUM_OF_REGD_UES",
                        "eventFilter": [{"sst": 96}],
                        "eventTrigger": "THRESHOLD",
                        "notifThreshold": {"numericValNumUes": 0}
                    }
                }),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 201);

        let mut reached: Option<serde_json::Value> = None;
        for _ in 0..8 {
            let Ok(Some(text)) = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await
            else {
                break;
            };
            let v: serde_json::Value = serde_json::from_str(&text).expect("JSON body");
            if v["notifyCorrelationId"] == "corr-96-reached" {
                reached = Some(v);
                break;
            }
        }
        let report = reached.expect("a threshold that is reached is told at subscribe time");
        // The SACEventReport shape (TS 29.536 6.2.6.2.4), so this cannot pass on a
        // bare POST that carries nothing useful.
        assert_eq!(report["report"]["eventFilter"]["sst"], 96);
        assert!(
            report["report"]["sliceStautsInfo"]["reachedNumUes"]["numericValNumUes"].is_number(),
            "the report carries the CURRENT counts: {report}"
        );

        // ── 2. the negative: below the threshold, nothing at subscribe time ──
        let resp = client
            .post_json(
                "/nnsacf-slice-ee/v1/subscriptions",
                &json!({
                    "eventNotifyUri": cb,
                    "nfId": "amf-96-quiet",
                    "notifyCorrelationId": "corr-96-quiet",
                    "event": {
                        "eventType": "NUM_OF_REGD_UES",
                        "eventFilter": [{"sst": 96}],
                        "eventTrigger": "THRESHOLD",
                        "notifThreshold": {"percValueNumUes": 90}
                    }
                }),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 201);
        // A short window is enough: the dispatch is a spawned task that would run
        // immediately, and the previous report proves the receiver is live.
        let quiet = tokio::time::timeout(Duration::from_millis(400), rx.recv()).await;
        if let Ok(Some(text)) = quiet {
            let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
            assert_ne!(
                v["notifyCorrelationId"], "corr-96-quiet",
                "a subscription below its threshold must not report at subscribe time: {v}"
            );
        }

        // ── 3. the immediate EAC notification on a FIRST subscription ──
        //
        // A NumOfUEsUpdate carrying `eacNotificationUri` is the implicit EAC
        // subscription. This nfId has not subscribed before, so 5.2.2.2.2 requires
        // the current modes immediately — again a spawned dispatch.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({
                    "nfId": "amf-96-eac",
                    "eacNotificationUri": cb,
                    "ueACRequestInfo": [{
                        "supi": "imsi-96-1",
                        "anType": "3GPP_ACCESS",
                        "acuOperationList": [{ "updateFlag": "INCREASE", "snssai": {"sst": 96} }]
                    }]
                }),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);

        let mut saw_mode_list = false;
        for _ in 0..8 {
            let Ok(Some(text)) = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await
            else {
                break;
            };
            let v: serde_json::Value = serde_json::from_str(&text).expect("JSON body");
            if v.get("eacModeList").is_some() {
                // The 6.1.6.2.4 shape: a map keyed by S-NSSAI, not the old
                // `eacMode` scalar.
                assert!(
                    v["eacModeList"].is_object(),
                    "eacModeList is a map(EACMode): {v}"
                );
                assert!(
                    v["eacModeList"]["96"].is_string(),
                    "the immediate notification names the subscribed S-NSSAI's mode: {v}"
                );
                saw_mode_list = true;
                break;
            }
        }
        assert!(
            saw_mode_list,
            "a FIRST EAC subscription must immediately receive the current EAC modes"
        );

        // ── 4. the negative: a REPEAT subscription from the same nfId is silent ──
        //
        // An AMF re-sends its eacNotificationUri on every NumOfUEsUpdate, so
        // re-notifying each time would flood it.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({
                    "nfId": "amf-96-eac",
                    "eacNotificationUri": cb,
                    "ueACRequestInfo": [{
                        "supi": "imsi-96-2",
                        "anType": "3GPP_ACCESS",
                        "acuOperationList": [{ "updateFlag": "INCREASE", "snssai": {"sst": 96} }]
                    }]
                }),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        // Drain briefly: an occupancy report may legitimately arrive for the
        // immediateFlag subscription, but no second eacModeList may.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
        while tokio::time::Instant::now() < deadline {
            let Ok(Some(text)) = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await
            else {
                continue;
            };
            let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
            assert!(
                v.get("eacModeList").is_none(),
                "a repeat EAC subscription from the same nfId must not be re-notified: {v}"
            );
        }

        receiver.stop().await.expect("receiver stops");
        server.stop().await.expect("server stops");
    }

    #[tokio::test]
    async fn test_http_slice_ee_subscription_and_eac_notification() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);

        // Notification receiver
        let (recv_listener, recv_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let recv_port = recv_addr.port();
        let receiver = SbiServer::on_listener(
            SbiServerConfig::new(SocketAddr::from(([127, 0, 0, 1], recv_port))),
            recv_listener,
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        receiver
            .start(move |req: SbiRequest| {
                let tx = tx.clone();
                async move {
                    let body = req.http.content.clone().unwrap_or_default();
                    let kind = if body.contains("eacModeList") {
                        "Nnsacf_NSAC_eacNotification"
                    } else {
                        "Nnsacf_SliceEventExposure_eventReport"
                    };
                    nextgcore_sbi::test_support::assert_callback(&req, Some(kind));
                    let _ = tx.send(body);
                    SbiResponse::with_status(204)
                }
            })
            .await
            .expect("receiver start");

        // Missing mandatory nfId/event -> 400
        let resp = client
            .post_json(
                "/nnsacf-slice-ee/v1/subscriptions",
                &json!({"eventNotifyUri": format!("http://127.0.0.1:{recv_port}/cb")}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 400);
        assert!(resp.http.content.as_deref().unwrap().contains("nfId"));

        // Valid SACEventSubscription for slice 74 (TS 29.536 §6.2.6.2.2)
        let resp = client
            .post_json(
                "/nnsacf-slice-ee/v1/subscriptions",
                &json!({
                    "eventNotifyUri": format!("http://127.0.0.1:{recv_port}/cb"),
                    "nfId": "amf-1",
                    "event": {
                        "eventType": "NUM_OF_REGD_UES",
                        "eventFilter": [{"sst": 74}]
                    }
                }),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 201);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        // 201 CreatedSACEventSubscription echoes the SACEventSubscription.
        assert_eq!(
            created["subscription"]["event"]["eventType"],
            "NUM_OF_REGD_UES"
        );
        let sub_id = created["subscriptionId"].as_str().unwrap().to_string();
        let location = resp
            .http
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        assert!(location.contains(&sub_id));

        // Quota of 5 with default EAC threshold 80% -> 4th admission activates EAC
        create_quota(&client, 74, 5, 100).await;
        for i in 1..=4 {
            // Each NumOfUEsUpdate carries the EAC callback URI -> implicit EAC
            // subscription for amf-1 (TS 29.536 §5.2.2.3.2).
            let resp = client
                .post_json(
                    "/nnsacf-nsac/v1/slices/ues",
                    &json!({
                        "nfId": "amf-1",
                        "eacNotificationUri": format!("http://127.0.0.1:{recv_port}/cb"),
                        "ueACRequestInfo": [{
                            "supi": format!("imsi-74-{i}"),
                            "anType": "3GPP_ACCESS",
                            "acuOperationList": [{ "updateFlag": "INCREASE", "snssai": {"sst": 74} }]
                        }]
                    }),
                )
                .await
                .expect("response");
            assert_eq!(resp.status, 204);
        }

        // Expect at least one EacNotification with eacModeList["74"]=="ACTIVE"
        // (TS 29.536 §6.1.6.2.4 shape, nsacf-07). Count reports may arrive
        // first; parse each and scan until found, bounded by timeout per recv.
        // The old `eacMode: "EAC_ACTIVE"` scalar must NOT appear.
        let mut saw_eac_active = false;
        for _ in 0..8 {
            let Ok(Some(notif)) = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await
            else {
                break;
            };
            assert!(
                !notif.contains("EAC_ACTIVE") && !notif.contains("eacMode\""),
                "old EAC scalar shape must be gone"
            );
            let v: serde_json::Value = serde_json::from_str(&notif).unwrap();
            // A SACEventReport (TS 29.536 §6.2.6.2.4), when present, must carry the
            // spec shape: report.eventState.active + sliceStautsInfo counts.
            if v.get("report").is_some() {
                assert_eq!(v["report"]["eventState"]["active"], true);
                assert_eq!(v["report"]["eventFilter"]["sst"], 74);
                assert!(
                    v["report"]["sliceStautsInfo"]["reachedNumUes"]["numericValNumUes"].is_number()
                );
            }
            if v["eacModeList"]["74"] == "ACTIVE" {
                saw_eac_active = true;
                break;
            }
        }
        assert!(
            saw_eac_active,
            "expected EacNotification eacModeList ACTIVE"
        );

        // Release below threshold -> EacNotification eacModeList "DEACTIVE"
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &ue_ac_body("imsi-74-4", "DECREASE", 74),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);

        let mut saw_eac_inactive = false;
        for _ in 0..8 {
            let Ok(Some(notif)) = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await
            else {
                break;
            };
            let v: serde_json::Value = serde_json::from_str(&notif).unwrap();
            if v["eacModeList"]["74"] == "DEACTIVE" {
                saw_eac_inactive = true;
                break;
            }
        }
        assert!(
            saw_eac_inactive,
            "expected EacNotification eacModeList DEACTIVE"
        );

        // Unsubscribe -> 204, repeat -> 404
        let resp = client
            .delete(&format!("/nnsacf-slice-ee/v1/subscriptions/{sub_id}"))
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        let resp = client
            .delete(&format!("/nnsacf-slice-ee/v1/subscriptions/{sub_id}"))
            .await
            .expect("response");
        assert_eq!(resp.status, 404);

        server.stop().await.expect("stop");
        receiver.stop().await.expect("stop receiver");
    }

    // -----------------------------------------------------------------
    // nsacf-02 / nsacf-03: three-way response builder (pure unit)
    // -----------------------------------------------------------------

    #[test]
    fn test_acu_failure_reason_strings() {
        // TS 29.536 §6.1.6.3.5 exact enum strings.
        assert_eq!(AcuFailureReason::SliceNotFound.as_str(), "SLICE_NOT_FOUND");
        assert_eq!(
            AcuFailureReason::ExceedMaxUeNum.as_str(),
            "EXCEED_MAX_UE_NUM"
        );
        assert_eq!(
            AcuFailureReason::ExceedMaxPduNum.as_str(),
            "EXCEED_MAX_PDU_NUM"
        );
    }

    #[test]
    fn test_build_ac_response_three_way() {
        let snssai = SNssai::new(1, None);

        // All admitted -> 204 No Content.
        let r = build_ac_response(vec![], 2);
        assert_eq!(r.status, 204);

        // Partial failure -> 200 + acuFailureList keyed by SUPI; no admittedFlag.
        let r = build_ac_response(
            vec![AcFailure::new(
                "imsi-1",
                &snssai,
                AcuFailureReason::ExceedMaxUeNum,
                None,
            )],
            2,
        );
        assert_eq!(r.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(r.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            body["acuFailureList"]["imsi-1"][0]["reason"],
            "EXCEED_MAX_UE_NUM"
        );
        assert!(!r.http.content.as_deref().unwrap().contains("admittedFlag"));

        // Total failure, all SLICE_NOT_FOUND -> 403 cause SLICE_NOT_FOUND.
        let r = build_ac_response(
            vec![AcFailure::new(
                "imsi-1",
                &snssai,
                AcuFailureReason::SliceNotFound,
                None,
            )],
            1,
        );
        assert_eq!(r.status, 403);
        let body: serde_json::Value =
            serde_json::from_str(r.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "SLICE_NOT_FOUND");

        // Total failure with a quota reason -> 403 cause ALL_SLICE_FAILED.
        let r = build_ac_response(
            vec![AcFailure::new(
                "imsi-1",
                &snssai,
                AcuFailureReason::ExceedMaxPduNum,
                Some(3),
            )],
            1,
        );
        assert_eq!(r.status, 403);
        let body: serde_json::Value =
            serde_json::from_str(r.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "ALL_SLICE_FAILED");
    }

    // -----------------------------------------------------------------
    // nsacf-01: nested ueACRequestInfo[] x acuOperationList[] iteration
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn test_http_ue_nested_two_supis_two_ops() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);

        // Two NSAC-subject slices, each with room for exactly 2 UEs.
        create_quota(&client, 81, 2, 100).await;
        create_quota(&client, 82, 2, 100).await;

        // One spec-shaped request: two UeACRequestInfo (2 SUPIs), each a 2-op
        // acuOperationList (sst 81 AND sst 82). All four (supi x snssai)
        // admissions must apply -> 204.
        let body = json!({
            "nfId": "amf-1",
            "ueACRequestInfo": [
                { "supi": "imsi-A", "anType": "3GPP_ACCESS", "acuOperationList": [
                    { "updateFlag": "INCREASE", "snssai": {"sst": 81} },
                    { "updateFlag": "INCREASE", "snssai": {"sst": 82} }
                ]},
                { "supi": "imsi-B", "anType": "3GPP_ACCESS", "acuOperationList": [
                    { "updateFlag": "INCREASE", "snssai": {"sst": 81} },
                    { "updateFlag": "INCREASE", "snssai": {"sst": 82} }
                ]}
            ]
        });
        let resp = client
            .post_json("/nnsacf-nsac/v1/slices/ues", &body)
            .await
            .expect("response");
        assert_eq!(resp.status, 204, "all four admissions applied");

        // Both slices are now full (2/2): a 3rd UE on either -> 403 (total
        // failure), proving every (supi x snssai) op was counted.
        for sst in [81u8, 82u8] {
            let resp = client
                .post_json(
                    "/nnsacf-nsac/v1/slices/ues",
                    &ue_ac_body("imsi-C", "INCREASE", sst),
                )
                .await
                .expect("response");
            assert_eq!(resp.status, 403, "slice {sst} should be full");
        }

        server.stop().await.expect("stop");
    }

    // -----------------------------------------------------------------
    // nsacf-02 (partial 200) + nsacf-03 (AcuFailureReason production)
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn test_http_ue_partial_failure_200_acu_failure_list() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        create_quota(&client, 83, 1, 100).await; // room for exactly 1 UE

        // imsi-83-A admits, imsi-83-B is over quota -> partial failure (200).
        let body = json!({
            "nfId": "amf-1",
            "ueACRequestInfo": [
                { "supi": "imsi-83-A", "anType": "3GPP_ACCESS", "acuOperationList": [
                    { "updateFlag": "INCREASE", "snssai": {"sst": 83} } ]},
                { "supi": "imsi-83-B", "anType": "3GPP_ACCESS", "acuOperationList": [
                    { "updateFlag": "INCREASE", "snssai": {"sst": 83} } ]}
            ]
        });
        let resp = client
            .post_json("/nnsacf-nsac/v1/slices/ues", &body)
            .await
            .expect("response");
        assert_eq!(resp.status, 200, "partial failure -> 200");
        let v: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        // Admitted SUPI absent; over-quota SUPI carries EXCEED_MAX_UE_NUM.
        assert!(v["acuFailureList"]["imsi-83-A"].is_null());
        assert_eq!(
            v["acuFailureList"]["imsi-83-B"][0]["reason"],
            "EXCEED_MAX_UE_NUM"
        );
        assert_eq!(v["acuFailureList"]["imsi-83-B"][0]["snssai"]["sst"], 83);
        assert!(!resp
            .http
            .content
            .as_deref()
            .unwrap()
            .contains("admittedFlag"));

        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn test_http_ue_partial_failure_slice_not_found() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        create_quota(&client, 84, 10, 100).await;

        // One op admits (sst 84), one op targets an unconfigured slice (sst 98)
        // -> 1 of 2 ops fails -> partial 200 with reason SLICE_NOT_FOUND.
        let body = json!({
            "nfId": "amf-1",
            "ueACRequestInfo": [{ "supi": "imsi-84", "anType": "3GPP_ACCESS", "acuOperationList": [
                { "updateFlag": "INCREASE", "snssai": {"sst": 84} },
                { "updateFlag": "INCREASE", "snssai": {"sst": 98} }
            ]}]
        });
        let resp = client
            .post_json("/nnsacf-nsac/v1/slices/ues", &body)
            .await
            .expect("response");
        assert_eq!(resp.status, 200);
        let v: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            v["acuFailureList"]["imsi-84"][0]["reason"],
            "SLICE_NOT_FOUND"
        );
        assert_eq!(v["acuFailureList"]["imsi-84"][0]["snssai"]["sst"], 98);

        server.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn test_http_pdu_partial_failure_exceed_max_pdu_num() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        create_quota(&client, 85, 100, 1).await; // room for exactly 1 PDU session

        let body = json!({
            "nfId": "smf-1",
            "pduACRequestInfo": [
                { "supi": "imsi-85-A", "anType": "3GPP_ACCESS", "pduSessionId": 1, "acuOperationList": [
                    { "updateFlag": "INCREASE", "snssai": {"sst": 85} } ]},
                { "supi": "imsi-85-B", "anType": "3GPP_ACCESS", "pduSessionId": 2, "acuOperationList": [
                    { "updateFlag": "INCREASE", "snssai": {"sst": 85} } ]}
            ]
        });
        let resp = client
            .post_json("/nnsacf-nsac/v1/slices/pdus", &body)
            .await
            .expect("response");
        assert_eq!(resp.status, 200);
        let v: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(v["acuFailureList"]["imsi-85-A"].is_null());
        assert_eq!(
            v["acuFailureList"]["imsi-85-B"][0]["reason"],
            "EXCEED_MAX_PDU_NUM"
        );
        // AcuFailureItem.pduSessionId present for the PDU AC failure (§6.1.6.2.6).
        assert_eq!(v["acuFailureList"]["imsi-85-B"][0]["pduSessionId"], 2);

        server.stop().await.expect("stop");
    }

    // -----------------------------------------------------------------
    // nsacf-04: PDU resource URI is /slices/pdus (not /slices/pdu-sessions)
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn test_http_pdu_uri_is_slices_pdus() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        create_quota(&client, 86, 100, 100).await;

        // Conformant /slices/pdus is routed (admits -> 204, not 404).
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/pdus",
                &pdu_ac_body("imsi-86", "INCREASE", 86, 1),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204, "/slices/pdus must be routed");

        // The legacy /slices/pdu-sessions is no longer a resource -> 404.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/pdu-sessions",
                &pdu_ac_body("imsi-86", "INCREASE", 86, 2),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 404, "/slices/pdu-sessions must 404");

        server.stop().await.expect("stop");
    }

    // -----------------------------------------------------------------
    // nsacf-05: per-access-type counting + _3GPP/_N3GPP reason over the wire
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn test_http_per_access_ue_counting_and_reason() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);

        // Provision per-access ceilings via the local-configs custom op: 1 UE
        // per access, aggregate room for 10. #95: the request is now a spec
        // `ACUpdateData` object and the response is 204 with no body, so the
        // ceilings are read back from the admin resource instead.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/local-configs/update",
                &json!({
                    "snssai": {"sst": 90}, "maxUesNumber": 10, "maxPdusNumber": 50,
                    "maxUes3gpp": 1, "maxUesN3gpp": 1
                }),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        assert!(
            resp.http.content.as_deref().unwrap_or("").is_empty(),
            "§5.2.2.5.2 requires an EMPTY body"
        );

        // First 3GPP UE admits -> the 3GPP bucket is now full (1/1).
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "supi": "imsi-90-a", "anType": "3GPP_ACCESS",
                    "acuOperationList": [{"updateFlag": "INCREASE", "snssai": {"sst": 90}}]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);

        // Mixed request: an N3GPP UE admits (its bucket has room) while a 2nd
        // 3GPP UE fails per-access -> partial 200 with EXCEED_MAX_UE_NUM_3GPP.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [
                    {"supi": "imsi-90-c", "anType": "NON_3GPP_ACCESS",
                     "acuOperationList": [{"updateFlag": "INCREASE", "snssai": {"sst": 90}}]},
                    {"supi": "imsi-90-d", "anType": "3GPP_ACCESS",
                     "acuOperationList": [{"updateFlag": "INCREASE", "snssai": {"sst": 90}}]}
                ]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 200);
        let v: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert!(
            v["acuFailureList"]["imsi-90-c"].is_null(),
            "the N3GPP UE admitted"
        );
        assert_eq!(
            v["acuFailureList"]["imsi-90-d"][0]["reason"],
            "EXCEED_MAX_UE_NUM_3GPP"
        );

        server.stop().await.expect("stop");
    }

    // -----------------------------------------------------------------
    // nsacf-06: AcuFlag UPDATE moves the access bucket without double-counting
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn test_http_ue_update_moves_access_bucket() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let quota_id = create_quota(&client, 91, 10, 100).await;

        // Admit imsi-91 on 3GPP.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &ue_ac_body("imsi-91", "INCREASE", 91),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);

        // UPDATE to non-3GPP -> 204 (entry located and moved).
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "supi": "imsi-91", "anType": "NON_3GPP_ACCESS",
                    "acuOperationList": [{"updateFlag": "UPDATE", "snssai": {"sst": 91}}]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204, "UPDATE of a known member -> 204");

        // The admin quota resource confirms: aggregate unchanged (1), 3GPP=0,
        // N3GPP=1. #95 moved the per-access counts here from the roaming-quotas
        // response, which is now the spec's ceilings-only QuotaUpdateResponseData.
        let v = get_quota(&client, &quota_id).await;
        assert_eq!(v["currentUes"], 1, "no double-count");
        assert_eq!(v["currentUes3gpp"], 0, "UPDATE moved the UE out of 3GPP");
        assert_eq!(v["currentUesN3gpp"], 1);

        // Mixed request: a fresh INCREASE + an UPDATE for an unknown member ->
        // partial 200 with acuFailureList SLICE_NOT_FOUND for the unknown.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [
                    {"supi": "imsi-91-b", "anType": "3GPP_ACCESS",
                     "acuOperationList": [{"updateFlag": "INCREASE", "snssai": {"sst": 91}}]},
                    {"supi": "imsi-unknown", "anType": "3GPP_ACCESS",
                     "acuOperationList": [{"updateFlag": "UPDATE", "snssai": {"sst": 91}}]}
                ]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 200);
        let v: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            v["acuFailureList"]["imsi-unknown"][0]["reason"],
            "SLICE_NOT_FOUND"
        );
        assert!(v["acuFailureList"]["imsi-91-b"].is_null());

        server.stop().await.expect("stop");
    }

    // -----------------------------------------------------------------
    // nsacf-08 / #95: custom operations local-configs/update +
    // roaming-quotas/query, on the TS 29.536 wire shapes
    // -----------------------------------------------------------------

    /// **Issue #95, gap 2.** LocalConfigurations update takes an `ACUpdateData`
    /// and answers `204 No Content` with an **empty** body (§5.2.2.5.2).
    ///
    /// It used to require a bespoke `localConfigurations` ARRAY envelope with
    /// `maxUes`/`maxPduSessions` and answer `200` with a
    /// `{localConfigurations, supportedFeatures}` body. An OSS/BSS or OAM system
    /// driving slice limits speaks `ACUpdateData` and would not have interworked
    /// with either half of that.
    #[tokio::test]
    async fn test_http_local_configs_update_is_ac_update_data_and_204() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);

        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/local-configs/update",
                &ac_update_data(65, 7, 9),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204, "§5.2.2.5.2 requires 204 No Content");
        assert!(
            resp.http.content.as_deref().unwrap_or("").is_empty(),
            "§5.2.2.5.2 requires an empty body, got {:?}",
            resp.http.content
        );

        // The update really applied: read it back.
        let slice = SNssai::new(65, None);
        let quota = with_nsacf_context(|c| c.quota_find_by_snssai(&slice).unwrap()).unwrap();
        assert_eq!(quota.max_ues, 7);
        assert_eq!(quota.max_pdu_sessions, 9);

        // `snssai` is the only mandatory member -> its absence is 400
        // MANDATORY_IE_MISSING. The bespoke `localConfigurations` envelope is now
        // just an unknown member, so a body carrying ONLY it is also rejected:
        // that is the discriminating case, because a handler that still accepted
        // the old shape would pass the plain-`{}` check while ignoring the spec.
        for body in [
            json!({}),
            json!({"localConfigurations": [{"snssai": {"sst": 65}}]}),
        ] {
            let resp = client
                .post_json("/nnsacf-nsac/v1/slices/local-configs/update", &body)
                .await
                .expect("response");
            assert_eq!(resp.status, 400, "body {body} must be rejected");
            assert!(resp
                .http
                .content
                .as_deref()
                .unwrap()
                .contains("MANDATORY_IE_MISSING"));
        }

        // An update naming only maxPdusNumber must NOT reset the UE ceiling.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/local-configs/update",
                &json!({"snssai": {"sst": 65}, "maxPdusNumber": 11}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        let slice = SNssai::new(65, None);
        let quota = with_nsacf_context(|c| c.quota_find_by_snssai(&slice).unwrap()).unwrap();
        assert_eq!(quota.max_ues, 7, "the omitted UE ceiling must be KEPT");
        assert_eq!(quota.max_pdu_sessions, 11);

        // And the per-access ceilings survive an update that names none of them.
        // `ACUpdateData` is a single OBJECT rather than the old full-configuration
        // array, so a partial update must not erase what a previous call installed.
        // Asserted through BEHAVIOUR rather than by reading the ceiling back,
        // because the per-access limits are not on any response body: install
        // maxUes3gpp=1, then send a ceiling-free update, then check the ceiling
        // still bites. (This test exists because reverting the carry-over broke
        // nothing at first — the `maxUesNumber` assertion above did not cover it.)
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/local-configs/update",
                &json!({"snssai": {"sst": 65}, "maxUesNumber": 10, "maxUes3gpp": 1}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/local-configs/update",
                &json!({"snssai": {"sst": 65}, "maxPdusNumber": 12}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);

        let admit = |supi: &'static str| {
            let client = &client;
            async move {
                client
                    .post_json(
                        "/nnsacf-nsac/v1/slices/ues",
                        &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                            "supi": supi, "anType": "3GPP_ACCESS",
                            "acuOperationList": [
                                {"updateFlag": "INCREASE", "snssai": {"sst": 65}}
                            ]
                        }]}),
                    )
                    .await
                    .expect("response")
            }
        };
        assert_eq!(
            admit("imsi-65-a").await.status,
            204,
            "1/1 of the 3GPP ceiling"
        );
        let resp = admit("imsi-65-b").await;
        assert_eq!(
            resp.status, 403,
            "the maxUes3gpp=1 ceiling must survive a ceiling-free ACUpdateData"
        );
        assert!(resp
            .http
            .content
            .as_deref()
            .unwrap()
            .contains("ALL_SLICE_FAILED"));

        server.stop().await.expect("stop");
    }

    /// **Issue #95, gap 3.** RoamingQuotas takes a `QuotaUpdateRequestData` with
    /// `snssai`, `plmnId` and `quotaType` all **required**, and answers with a
    /// `QuotaUpdateResponseData` `{snssai, maxUesNumber, maxPdusNumber}`
    /// (§5.2.2.6.2 / §5.3.2.4.1).
    ///
    /// It used to treat the body as optional, ignore all three mandatory IEs, read
    /// a bespoke `snssais` array as a filter, and answer
    /// `{roamingQuotas: [...], supportedFeatures}`.
    #[tokio::test]
    async fn test_http_roaming_quotas_is_quota_update_data() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        create_quota(&client, 63, 100, 100).await;
        with_nsacf_context(|c| {
            let quota = RoamingQuota {
                plmn: PlmnId {
                    mcc: "262".into(),
                    mnc: "01".into(),
                },
                max_ues: Some(7),
                max_pdu_sessions: Some(9),
            };
            c.configure_roaming(&SNssai::new(63, None), vec![quota]);
        });

        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/roaming-quotas/query",
                &quota_update_request(63),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 200);
        let v: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(v["snssai"]["sst"], 63);
        assert_eq!(v["maxUesNumber"], 7);
        assert_eq!(v["maxPdusNumber"], 9);
        // The bespoke response shape is gone, not merely joined by the new one:
        // a peer NSACF that still reads `roamingQuotas` must fail loudly.
        assert!(v.get("roamingQuotas").is_none());
        assert!(v.get("supportedFeatures").is_none());

        // Each mandatory IE, dropped one at a time -> 400 MANDATORY_IE_MISSING.
        // Dropping them one at a time rather than all together is what pins that
        // ALL THREE are enforced: an implementation checking only `snssai` would
        // pass an all-empty body check.
        for missing in ["snssai", "plmnId", "quotaType"] {
            let mut body = quota_update_request(63);
            body.as_object_mut().unwrap().remove(missing);
            let resp = client
                .post_json("/nnsacf-nsac/v1/slices/roaming-quotas/query", &body)
                .await
                .expect("response");
            assert_eq!(
                resp.status, 400,
                "a body with no {missing} must be rejected"
            );
            assert!(
                resp.http
                    .content
                    .as_deref()
                    .unwrap()
                    .contains("MANDATORY_IE_MISSING"),
                "missing {missing} must be MANDATORY_IE_MISSING"
            );
        }

        // A `plmnId` that is present but names no PLMN is not a plmnId: the
        // mandatory IE must not be satisfiable by an empty object.
        for bad_plmn in [
            json!({}),
            json!(null),
            json!({"mcc": "262"}),
            json!({"mcc": "", "mnc": "01"}),
        ] {
            let mut body = quota_update_request(63);
            body["plmnId"] = bad_plmn.clone();
            let resp = client
                .post_json("/nnsacf-nsac/v1/slices/roaming-quotas/query", &body)
                .await
                .expect("response");
            assert_eq!(resp.status, 400, "plmnId {bad_plmn} must be rejected");
        }

        // An unconfigured S-NSSAI is 404, not an empty 200: "no quota" and "a
        // quota of zero" are different answers to a partner NSACF.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/roaming-quotas/query",
                &quota_update_request(64),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 404);

        server.stop().await.expect("stop");
    }

    // -----------------------------------------------------------------
    // nsacf-09 / #95 gap 1: nfId is mandatory on the UE resource and OPTIONAL on
    // the PDU resource — the asymmetry TS 29.536 actually specifies
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn test_http_ac_missing_nf_id() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        create_quota(&client, 66, 10, 100).await;

        // UE AC body WITHOUT nfId -> 400 MANDATORY_IE_MISSING. `nfId` IS mandatory
        // in `UeACRequestData` (nsacf-09), and #95 does not touch that.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"ueACRequestInfo": [{
                    "supi": "imsi-1", "anType": "3GPP_ACCESS",
                    "acuOperationList": [{"updateFlag": "INCREASE", "snssai": {"sst": 66}}]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 400);
        assert!(resp
            .http
            .content
            .as_deref()
            .unwrap()
            .contains("MANDATORY_IE_MISSING"));

        // **Issue #95, gap 1.** PDU AC body WITHOUT nfId is ACCEPTED: Table
        // 6.1.6.2.7-1 lists `pduACRequestInfo` as the ONLY required attribute of
        // `PduACRequestData`. It used to be a non-Option String, so a conformant
        // SMF/PGW-C identifying itself by `pgwFqdn` was turned away with 400 and
        // PDU-session number control silently failed against off-the-shelf NFs.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/pdus",
                &json!({"pduACRequestInfo": [{
                    "supi": "imsi-1", "anType": "3GPP_ACCESS", "pduSessionId": 1,
                    "acuOperationList": [{"updateFlag": "INCREASE", "snssai": {"sst": 66}}]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(
            resp.status, 204,
            "a PduACRequestData with no nfId is conformant and must be admitted"
        );

        // The other three optional members round-trip rather than being rejected
        // as unknown, and `pgwFqdn` is the fallback identity.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/pdus",
                &json!({
                    "pgwFqdn": "smf1.5gc.mnc001.mcc262.3gppnetwork.org",
                    "nsacServiceArea": {"taiList": [{"tac": "000001"}]},
                    "supportedFeatures": "1",
                    "pduACRequestInfo": [{
                        "supi": "imsi-2", "anType": "3GPP_ACCESS", "pduSessionId": 1,
                        "acuOperationList": [{"updateFlag": "INCREASE", "snssai": {"sst": 66}}]
                    }]
                }),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);

        server.stop().await.expect("stop");
    }

    // -----------------------------------------------------------------
    // #95 gap 4: multi-access UE registration (TS 29.536 §5.2.2.2.2)
    // -----------------------------------------------------------------

    /// **Issue #95, gap 4.** A UE admitted over BOTH accesses survives a DECREASE
    /// on one and leaves the counted set only on the second.
    ///
    /// TS 29.536 §5.2.2.2.2: the NSACF records the access type(s) used by the UE
    /// and removes the registration entry only when the UE deregisters from **all**
    /// of them. Before #95 membership was one `AccessType` per SUPI and the first
    /// DECREASE dropped the entry, so the slice under-counted its registered UEs
    /// the moment a dual-access UE detached from one access — and could then exceed
    /// its admission ceiling.
    #[tokio::test]
    async fn test_http_dual_access_ue_survives_first_decrease() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let quota_id = create_quota(&client, 60, 10, 100).await;

        // INCREASE naming anType + additionalAnType: one aggregate count, both
        // per-access buckets.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "supi": "imsi-99", "anType": "3GPP_ACCESS",
                    "additionalAnType": "NON_3GPP_ACCESS",
                    "acuOperationList": [{"updateFlag": "INCREASE", "snssai": {"sst": 60}}]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        let v = get_quota(&client, &quota_id).await;
        assert_eq!(v["currentUes"], 1, "one UE, counted once");
        assert_eq!(v["currentUes3gpp"], 1);
        assert_eq!(v["currentUesN3gpp"], 1);

        // DECREASE on 3GPP only: still registered over non-3GPP, so the count
        // STAYS AT 1. This is the assertion the old model could not satisfy.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "supi": "imsi-99", "anType": "3GPP_ACCESS",
                    "acuOperationList": [{"updateFlag": "DECREASE", "snssai": {"sst": 60}}]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        let v = get_quota(&client, &quota_id).await;
        assert_eq!(
            v["currentUes"], 1,
            "§5.2.2.2.2: the entry is removed only when ALL accesses are released"
        );
        assert_eq!(v["currentUes3gpp"], 0, "the 3GPP registration is gone");
        assert_eq!(v["currentUesN3gpp"], 1, "the non-3GPP one survives");

        // DECREASE on the remaining access: now the entry goes.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "supi": "imsi-99", "anType": "NON_3GPP_ACCESS",
                    "acuOperationList": [{"updateFlag": "DECREASE", "snssai": {"sst": 60}}]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        let v = get_quota(&client, &quota_id).await;
        assert_eq!(v["currentUes"], 0, "last access released -> deregistered");
        assert_eq!(v["currentUesN3gpp"], 0);

        server.stop().await.expect("stop");
    }

    /// A DECREASE that names NO access releases every access, so an access-unaware
    /// consumer cannot strand a registration.
    ///
    /// This is the mirror-image hazard the gap-4 fix creates: with per-access
    /// releases, a consumer that omits `anType` for a UE registered over non-3GPP
    /// would — under the plain nsacf-05 default-to-3GPP rule — release nothing and
    /// leave the UE registered forever.
    #[tokio::test]
    async fn test_http_decrease_without_an_type_releases_every_access() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let quota_id = create_quota(&client, 61, 10, 100).await;

        // Register over non-3GPP only.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "supi": "imsi-89", "anType": "NON_3GPP_ACCESS",
                    "acuOperationList": [{"updateFlag": "INCREASE", "snssai": {"sst": 61}}]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        assert_eq!(get_quota(&client, &quota_id).await["currentUes"], 1);

        // DECREASE with NO anType at all.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "supi": "imsi-89",
                    "acuOperationList": [{"updateFlag": "DECREASE", "snssai": {"sst": 61}}]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        let v = get_quota(&client, &quota_id).await;
        assert_eq!(
            v["currentUes"], 0,
            "an access-unaware DECREASE must not strand the registration"
        );
        assert_eq!(v["currentUesN3gpp"], 0);

        server.stop().await.expect("stop");
    }

    /// **Issue #95, gap 4 (parse half).** `additionalAnType` and every roaming IE
    /// deserialise rather than being rejected as unknown, and the request applies.
    #[tokio::test]
    async fn test_http_ue_ac_roaming_ies_round_trip() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        let quota_id = create_quota(&client, 62, 10, 100).await;

        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "supi": "imsi-88",
                    "anType": "3GPP_ACCESS",
                    "additionalAnType": "NON_3GPP_ACCESS",
                    "acuOperationList": [{
                        "updateFlag": "INCREASE",
                        "snssai": {"sst": 62},
                        "plmnId": {"mcc": "262", "mnc": "01"},
                        "plmnIdNid": {"mcc": "262", "mnc": "01", "nid": "000000000000000000000000000000000"},
                        "ueRegInd": true,
                        "servingPlmnId": {"mcc": "310", "mnc": "260"},
                        "nsacMode": "NSAC_MODE_1",
                        "numberExceedInfo": {"numberOfUEsExceed": false}
                    }]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(
            resp.status, 204,
            "a request carrying every IE of Table 6.1.6.2.5-1 must be admitted"
        );

        // Positive proof the body was really applied rather than silently dropped:
        // both per-access buckets hold the UE, which only `additionalAnType` can
        // produce from this single operation.
        let v = get_quota(&client, &quota_id).await;
        assert_eq!(v["currentUes"], 1);
        assert_eq!(v["currentUes3gpp"], 1);
        assert_eq!(v["currentUesN3gpp"], 1);

        // An unrecognised additionalAnType is IGNORED, not defaulted to 3GPP:
        // claiming a registration the consumer never asserted would be worse than
        // dropping it.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [{
                    "supi": "imsi-88-b",
                    "anType": "NON_3GPP_ACCESS",
                    "additionalAnType": "WIRELINE_ACCESS",
                    "acuOperationList": [{"updateFlag": "INCREASE", "snssai": {"sst": 62}}]
                }]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        let v = get_quota(&client, &quota_id).await;
        assert_eq!(v["currentUes"], 2);
        assert_eq!(
            v["currentUes3gpp"], 1,
            "the unknown additionalAnType must NOT have added a 3GPP registration"
        );
        assert_eq!(v["currentUesN3gpp"], 2);

        server.stop().await.expect("stop");
    }

    // -----------------------------------------------------------------
    // nsacf-10: DECREASE 204 (clean / idempotent) vs SLICE_NOT_FOUND
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn test_http_ue_decrease_membership_and_cause() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        create_quota(&client, 94, 10, 100).await;

        // Admit then DECREASE a known member -> clean release 204.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &ue_ac_body("imsi-94", "INCREASE", 94),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204);
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &ue_ac_body("imsi-94", "DECREASE", 94),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 204, "clean release -> 204");

        // DECREASE an already-absent member -> idempotent 204.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &ue_ac_body("imsi-94", "DECREASE", 94),
            )
            .await
            .expect("response");
        assert_eq!(
            resp.status, 204,
            "idempotent release of absent member -> 204"
        );

        // Mixed: DECREASE on a known slice + DECREASE on an unconfigured slice
        // -> partial 200 with acuFailureList reason SLICE_NOT_FOUND for the
        // S-NSSAI that is not NSAC-subject.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [
                    {"supi": "imsi-94", "anType": "3GPP_ACCESS",
                     "acuOperationList": [{"updateFlag": "DECREASE", "snssai": {"sst": 94}}]},
                    {"supi": "imsi-x", "anType": "3GPP_ACCESS",
                     "acuOperationList": [{"updateFlag": "DECREASE", "snssai": {"sst": 95}}]}
                ]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 200);
        let v: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            v["acuFailureList"]["imsi-x"][0]["reason"],
            "SLICE_NOT_FOUND"
        );
        assert!(v["acuFailureList"]["imsi-94"].is_null());

        server.stop().await.expect("stop");
    }

    // -----------------------------------------------------------------
    // nsacf-11: SupportedFeatures advertised with HNSAC/VHNSAC bits clear;
    // ueAdmissionList never emitted.
    // -----------------------------------------------------------------

    #[test]
    fn test_supported_features_hnsac_vhnsac_clear() {
        let v = u32::from_str_radix(SUPPORTED_FEATURES, 16).expect("valid hex");
        assert_eq!(
            v & (FEAT_HNSAC_BIT | FEAT_VHNSAC_BIT),
            0,
            "HNSAC/VHNSAC delegation must not be advertised"
        );
    }

    #[tokio::test]
    async fn test_http_ac_response_features_no_ue_admission_list() {
        let (server, port, _ctx_guard) = start_nsacf_server().await;
        let client = SbiClient::with_host_port("127.0.0.1", port);
        create_quota(&client, 96, 1, 100).await; // room for exactly 1 UE

        // Force a partial 200 (one admit + one over-quota) and inspect the body.
        let resp = client
            .post_json(
                "/nnsacf-nsac/v1/slices/ues",
                &json!({"nfId": "amf-1", "ueACRequestInfo": [
                    {"supi": "imsi-96-a", "anType": "3GPP_ACCESS",
                     "acuOperationList": [{"updateFlag": "INCREASE", "snssai": {"sst": 96}}]},
                    {"supi": "imsi-96-b", "anType": "3GPP_ACCESS",
                     "acuOperationList": [{"updateFlag": "INCREASE", "snssai": {"sst": 96}}]}
                ]}),
            )
            .await
            .expect("response");
        assert_eq!(resp.status, 200);
        let raw = resp.http.content.as_deref().unwrap();
        let v: serde_json::Value = serde_json::from_str(raw).unwrap();
        let feat = u32::from_str_radix(v["supportedFeatures"].as_str().unwrap(), 16).unwrap();
        assert_eq!(feat & (FEAT_HNSAC_BIT | FEAT_VHNSAC_BIT), 0);
        assert!(
            !raw.contains("ueAdmissionList"),
            "ueAdmissionList must never be emitted"
        );

        server.stop().await.expect("stop");
    }

    // ── #96: modify, report triggers, immediate EAC, typed service ────────────

    fn subscription_doc(
        uri: &str,
        extra_event: serde_json::Value,
        extra_top: serde_json::Value,
    ) -> serde_json::Value {
        let mut event = json!({
            "eventType": "NUM_OF_REGD_UES",
            "eventFilter": [{"sst": 96}],
        });
        if let Some(o) = extra_event.as_object() {
            for (k, v) in o {
                event[k] = v.clone();
            }
        }
        let mut doc = json!({
            "eventNotifyUri": uri,
            "nfId": "amf-96",
            "event": event,
        });
        if let Some(o) = extra_top.as_object() {
            for (k, v) in o {
                doc[k] = v.clone();
            }
        }
        doc
    }

    /// The numbers of slice 96 with `ues` of 100.
    fn status_96(ues: u64) -> context::SliceStatus {
        context::SliceStatus {
            s_nssai: SNssai::new(96, None),
            access: None,
            num_ues: ues,
            perc_ues: ues,
            num_pdu: 0,
            perc_pdu: 0,
        }
    }

    fn subscription_96(event: serde_json::Value, top: serde_json::Value) -> SacSubscription {
        let doc = subscription_doc("http://127.0.0.1:9/cb", event, top);
        let (event_type, snssais) = validate_subscription_doc(&doc).expect("valid");
        build_subscription("sub-96", &doc, &event_type, snssais)
    }

    /// #96, #2998: a threshold is reported each time it is reached or left, and
    /// not in between. The numbers are the example of TS 29.536 §5.3.2.4.1.
    #[test]
    fn a_threshold_is_reported_in_both_directions_2998() {
        nextgcore_sbi::test_support::use_dev_profile();
        use context::ReportCause::{Change, Subscribed, Tick};
        for threshold in [
            json!({"numericValNumUes": 100}),
            json!({"percValueNumUes": 100}),
            // ANY met member reaches it: a consumer that set two is not silenced.
            json!({"numericValNumUes": 100, "percValueNumPduSess": 90}),
        ] {
            let mut sub = subscription_96(
                json!({"eventTrigger": "THRESHOLD", "notifThreshold": threshold}),
                json!({}),
            );
            assert_eq!(sub.due(Subscribed, vec![status_96(100)], 1_000).len(), 1);
            let told: Vec<u64> = [99, 90, 100, 110]
                .into_iter()
                .filter(|n| !sub.due(Change, vec![status_96(*n)], 1_000).is_empty())
                .collect();
            assert_eq!(told, [99, 100], "{threshold}");
        }
        // Below it at the start there is nothing to tell.
        let mut sub = subscription_96(
            json!({"eventTrigger": "SOME_LATER_TRIGGER", "notifThreshold": {"numericValNumUes": 5}}),
            json!({}),
        );
        assert!(sub.due(Subscribed, vec![status_96(4)], 1_000).is_empty());
        assert_eq!(sub.due(Change, vec![status_96(5)], 1_000).len(), 1);
        // Without a threshold each change is reported, and only a change.
        let mut sub = subscription_96(json!({}), json!({}));
        assert!(sub.due(Subscribed, vec![status_96(4)], 1_000).is_empty());
        assert!(sub.due(Tick, vec![status_96(4)], 1_000).is_empty());
        for _ in 0..2 {
            assert_eq!(sub.due(Change, vec![status_96(4)], 1_000).len(), 1);
        }
    }

    /// #2999: PERIODIC is paced by the clock and not by the event.
    #[test]
    fn a_periodic_subscription_is_paced_by_the_clock_2999() {
        nextgcore_sbi::test_support::use_dev_profile();
        use context::ReportCause::{Change, Tick};
        let mut sub = subscription_96(
            json!({"eventTrigger": "PERIODIC", "notificationPeriod": 30}),
            json!({}),
        );
        sub.last_report_at = 1_000;
        assert!(sub.due(Change, vec![status_96(99)], 2_000).is_empty());
        assert!(sub.due(Tick, vec![status_96(1)], 1_029).is_empty());
        assert_eq!(sub.due(Tick, vec![status_96(1)], 1_030).len(), 1);
    }

    /// The expiry of a subscription, whatever zone it is written in. One that
    /// cannot be read has passed (#856 review), and `maxReports` is a limit.
    #[test]
    fn a_subscription_is_over_at_its_expiry_or_its_last_report() {
        nextgcore_sbi::test_support::use_dev_profile();
        let mut sub = subscription_96(json!({}), json!({"maxReports": 2}));
        assert!(!sub.is_expired(1_000));
        for (expiry, over) in [
            ("1970-01-01T00:08:20Z", true),
            ("1970-01-01T02:08:20+02:00", true),
            ("1970-01-01T02:08:20+0200", true),
            ("1970-01-01T02:33:20+02:00", false),
            ("2026-6-1T00:00:00Z", true),
            ("2026-02-30T00:00:00Z", true),
            ("not a date", true),
        ] {
            sub.expiry = Some(expiry.to_string());
            assert_eq!(sub.is_expired(1_000), over, "{expiry}");
        }
        sub.report_count = 1;
        assert!(!sub.is_spent());
        sub.report_count = 2;
        assert!(sub.is_spent());
    }

    /// #856 review: a create or modify whose `expiry` is not an RFC 3339
    /// DateTime is refused with 400 MANDATORY_IE_INCORRECT.
    #[test]
    fn an_unreadable_expiry_is_refused() {
        for bad in [
            json!("2026-6-1T00:00:00Z"),
            json!("+2026-01-01T00:00:00Z"),
            json!(1),
        ] {
            let doc =
                subscription_doc("http://127.0.0.1:9/cb", json!({}), json!({ "expiry": bad }));
            let resp = invalid_expiry(&doc).unwrap_or_else(|| panic!("{bad} accepted"));
            assert_eq!(resp.status, 400);
            assert!(
                resp.http
                    .content
                    .as_deref()
                    .unwrap_or("")
                    .contains("MANDATORY_IE_INCORRECT"),
                "{bad}"
            );
            assert!(validate_subscription_doc(&doc).is_err(), "{bad} via modify");
        }
        let ok = subscription_doc(
            "http://127.0.0.1:9/cb",
            json!({}),
            json!({ "expiry": "2030-01-01T00:00:00+02:00" }),
        );
        assert!(invalid_expiry(&ok).is_none());
    }

    /// #856 follow-up: the CREATE handler itself refuses an unreadable `expiry`.
    /// `an_unreadable_expiry_is_refused` pins the helper and the modify
    /// validator, but not that `handle_slice_ee_subscribe` calls it, so dropping
    /// that call (and storing a subscription that would then never expire) went
    /// unnoticed.
    ///
    /// Revert-verified: without the `invalid_expiry` call in the create handler,
    /// a bad expiry gets 201.
    #[tokio::test]
    async fn subscribe_refuses_an_unreadable_expiry() {
        nextgcore_sbi::test_support::use_dev_profile();
        let _ctx_guard = GLOBAL_CTX_TEST_LOCK.lock().await;
        nsacf_context_init(64);
        let post = |doc: &serde_json::Value| {
            as_nf_1865(SbiRequest::post("/nnsacf-slice-ee/v1/subscriptions"))
                .with_body(doc.to_string(), "application/json")
        };
        for bad in [
            json!("2026-6-1T00:00:00Z"),
            json!("+2026-01-01T00:00:00Z"),
            json!("2026-01-01T00:00Z"),
            json!(1),
        ] {
            let doc =
                subscription_doc("http://127.0.0.1:9/cb", json!({}), json!({ "expiry": bad }));
            let resp = handle_slice_ee_subscribe(&post(&doc)).await;
            assert_eq!(
                resp.status, 400,
                "{bad}: a create with this expiry was accepted"
            );
            assert!(
                resp.http
                    .content
                    .as_deref()
                    .unwrap_or("")
                    .contains("MANDATORY_IE_INCORRECT"),
                "{bad}"
            );
            assert!(
                !resp.http.headers.contains_key("Location"),
                "{bad}: no subscription resource for a refused create"
            );
        }
        // The positive control: the same document with a valid expiry is created,
        // so the 400s above are the expiry check and not some other refusal.
        let ok = subscription_doc(
            "http://127.0.0.1:9/cb",
            json!({}),
            json!({ "expiry": "2030-01-01T00:00:00+02:00" }),
        );
        assert_eq!(handle_slice_ee_subscribe(&post(&ok)).await.status, 201);
    }

    /// Every trigger field is parsed, and from the RIGHT object: `eventTrigger`,
    /// `notifThreshold`, `notificationPeriod` and `immediateFlag` live on the
    /// nested `event`, while `notifyCorrelationId`, `maxReports` and `expiry` are
    /// top-level. Reading them all from one object would find none.
    #[test]
    fn every_trigger_field_is_parsed_from_its_own_object() {
        let doc = subscription_doc(
            "http://127.0.0.1:9/cb",
            json!({
                "eventTrigger": "PERIODIC",
                "notificationPeriod": 45,
                "notifThreshold": {"percValueNumUes": 75},
                "immediateFlag": true
            }),
            json!({
                "notifyCorrelationId": "corr-96",
                "maxReports": 7,
                "expiry": "2030-01-01T00:00:00Z"
            }),
        );
        let sub = build_subscription(
            "sub-96b",
            &doc,
            "NUM_OF_REGD_UES",
            vec![SNssai::new(96, None)],
        );
        assert_eq!(sub.event_trigger.as_deref(), Some("PERIODIC"));
        assert_eq!(sub.notification_period, Some(45));
        assert_eq!(sub.notif_threshold.as_ref().unwrap()["percValueNumUes"], 75);
        assert!(sub.immediate_flag);
        assert_eq!(sub.notify_correlation_id.as_deref(), Some("corr-96"));
        assert_eq!(sub.max_reports, Some(7));
        assert_eq!(sub.expiry.as_deref(), Some("2030-01-01T00:00:00Z"));
        assert_eq!(sub.report_count, 0);
    }

    /// #96 criteria 1+2: PATCH and PUT modify an existing subscription instead of
    /// answering 405, and neither resets the report budget.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn subscription_modify_patch_and_put_are_implemented() {
        nextgcore_sbi::test_support::use_dev_profile();
        nsacf_context_init(64);
        let doc = subscription_doc(
            "http://127.0.0.1:9/cb",
            json!({"eventTrigger": "THRESHOLD", "notifThreshold": {"percValueNumUes": 50}}),
            json!({"maxReports": 9}),
        );
        let (event_type, snssais) = validate_subscription_doc(&doc).expect("valid");
        let mut stored = build_subscription("sub-96c", &doc, &event_type, snssais);
        stored.owner = Some(TEST_NF_1865.to_string());
        // Pretend two reports have already been sent.
        stored.report_count = 2;
        with_nsacf_context(|c| c.subscription_add(stored));

        // PATCH (RFC 6902) raises the threshold.
        let patch = json!([{"op": "replace", "path": "/event/notifThreshold/percValueNumUes", "value": 80}]);
        let req = as_nf_1865(SbiRequest::patch(
            "/nnsacf-slice-ee/v1/subscriptions/sub-96c",
        ))
        .with_body(patch.to_string(), "application/json-patch+json");
        let resp = handle_slice_ee_modify_partial("sub-96c", &req).await;
        assert_eq!(resp.status, 200, "PATCH must modify, not 405");
        let after = with_nsacf_context(|c| c.subscription_get("sub-96c"))
            .flatten()
            .expect("still there");
        assert_eq!(
            after.notif_threshold.as_ref().unwrap()["percValueNumUes"],
            80
        );
        assert_eq!(
            after.report_count, 2,
            "a modification must not reset the maxReports budget"
        );

        // The wrong media type is refused rather than applied as something else.
        let bad = as_nf_1865(SbiRequest::patch(
            "/nnsacf-slice-ee/v1/subscriptions/sub-96c",
        ))
        .with_body(patch.to_string(), "application/merge-patch+json");
        assert_eq!(
            handle_slice_ee_modify_partial("sub-96c", &bad).await.status,
            415
        );

        // A patch that breaks the document is refused and does NOT commit.
        let destructive = json!([{"op": "remove", "path": "/eventNotifyUri"}]);
        let req = as_nf_1865(SbiRequest::patch(
            "/nnsacf-slice-ee/v1/subscriptions/sub-96c",
        ))
        .with_body(destructive.to_string(), "application/json-patch+json");
        assert_eq!(
            handle_slice_ee_modify_partial("sub-96c", &req).await.status,
            400
        );
        let unchanged = with_nsacf_context(|c| c.subscription_get("sub-96c"))
            .flatten()
            .expect("still there");
        assert_eq!(
            unchanged.notification_uri, "http://127.0.0.1:9/cb",
            "a rejected patch must not have been committed"
        );

        // PUT replaces the whole subscription.
        let replacement = subscription_doc(
            "http://127.0.0.1:9/moved",
            json!({"eventTrigger": "PERIODIC", "notificationPeriod": 60}),
            json!({"maxReports": 9}),
        );
        let req = as_nf_1865(SbiRequest::put("/nnsacf-slice-ee/v1/subscriptions/sub-96c"))
            .with_json_body(&replacement)
            .expect("body");
        let resp = handle_slice_ee_modify_complete("sub-96c", &req).await;
        assert_eq!(resp.status, 200, "PUT must replace, not 405");
        let after = with_nsacf_context(|c| c.subscription_get("sub-96c"))
            .flatten()
            .expect("still there");
        assert_eq!(after.notification_uri, "http://127.0.0.1:9/moved");
        assert_eq!(after.event_trigger.as_deref(), Some("PERIODIC"));
        assert_eq!(after.notification_period, Some(60));
        assert_eq!(
            after.report_count, 2,
            "PUT must not reset the budget either"
        );
        // The threshold from the old document is gone: PUT is a replacement.
        assert!(after.notif_threshold.is_none());

        // An unknown subscription is 404 on both verbs, not 405 and not 500.
        let req = SbiRequest::put("/nnsacf-slice-ee/v1/subscriptions/nope")
            .with_json_body(&replacement)
            .expect("body");
        assert_eq!(
            handle_slice_ee_modify_complete("nope", &req).await.status,
            404
        );
        let req = SbiRequest::patch("/nnsacf-slice-ee/v1/subscriptions/nope")
            .with_body(patch.to_string(), "application/json-patch+json");
        assert_eq!(
            handle_slice_ee_modify_partial("nope", &req).await.status,
            404
        );

        with_nsacf_context(|c| c.subscription_remove("sub-96c"));
    }

    /// A context of its own with slice 96 for 100 UEs, `n` of them registered.
    fn context_96(n: u64) -> NsacfContext {
        let mut ctx = NsacfContext::new();
        ctx.init(64);
        ctx.quota_add(SNssai::new(96, None), 100, 100);
        (0..n).for_each(|i| admit_96(&ctx, i, context::AccessType::ThreeGpp));
        ctx
    }

    fn admit_96(ctx: &NsacfContext, i: u64, access: context::AccessType) {
        let admitted = ctx.admit_ue(
            &SNssai::new(96, None),
            "amf-96",
            &format!("imsi-96-{i}"),
            context::AccessSet::single(access),
        );
        assert!(matches!(admitted.0, AdmissionResult::Admitted));
    }

    fn ues_of(due: &[context::DueReports]) -> Vec<u64> {
        let items = due.iter().flat_map(|d| &d.items);
        items.map(|i| i.num_ues).collect()
    }

    /// #2999: periodic reports come without any admission, `maxReports` ends the
    /// subscription with its last one, and an expired one is removed in silence.
    #[test]
    fn time_alone_sends_periodic_reports_and_ends_subscriptions_2999() {
        nextgcore_sbi::test_support::use_dev_profile();
        let ctx = context_96(3);
        let mut sub = subscription_96(
            json!({"eventTrigger": "PERIODIC", "notificationPeriod": 60}),
            json!({"maxReports": 2}),
        );
        sub.last_report_at = 1_000;
        assert!(ctx.subscription_add(sub));
        let mut quiet = subscription_96(json!({}), json!({"expiry": "1970-01-01T00:20:00Z"}));
        quiet.subscription_id = "quiet".to_string();
        assert!(ctx.subscription_add(quiet));

        assert!(ctx.reports_after_time(1_059).is_empty());
        let due = ctx.reports_after_time(1_060);
        assert_eq!((ues_of(&due), due[0].remaining), (vec![3], Some(1)));
        assert!(ctx.reports_after_time(1_119).is_empty());
        assert!(ctx.subscription_get("quiet").is_some());
        let due = ctx.reports_after_time(1_200);
        assert_eq!((ues_of(&due), due[0].remaining), (vec![3], Some(0)));
        assert_eq!(
            report_item(&due[0], &due[0].items[0])["eventState"]["active"],
            false
        );
        assert_eq!(
            ctx.subscription_count(),
            0,
            "one is spent, the other expired"
        );
        assert!(ctx.reports_after_time(9_999).is_empty());
    }

    /// #2999: the number of subscriptions has a limit.
    #[test]
    fn subscriptions_have_a_limit_2999() {
        nextgcore_sbi::test_support::use_dev_profile();
        let ctx = context_96(0);
        let mut sub = subscription_96(json!({}), json!({}));
        for i in 0..context::MAX_SUBSCRIPTIONS {
            sub.subscription_id = i.to_string();
            assert!(ctx.subscription_add(sub.clone()));
        }
        sub.subscription_id = "one more".to_string();
        assert!(!ctx.subscription_add(sub));
        assert!(ctx.subscription_remove("0"));
    }

    /// #2998: the store keeps the threshold state from the subscription on, over
    /// releases and a new limit.
    #[test]
    fn a_reached_threshold_is_told_at_once_and_after_a_new_limit_2998() {
        nextgcore_sbi::test_support::use_dev_profile();
        let ctx = context_96(4);
        let slice = SNssai::new(96, None);
        let sub = subscription_96(
            json!({"eventTrigger": "THRESHOLD", "notifThreshold": {"percValueNumUes": 4}}),
            json!({}),
        );
        ctx.subscription_add(sub);
        let due = ctx.reports_after_subscribe("sub-96", false, 1_000);
        assert_eq!(ues_of(due.as_slice()), [4]);
        assert!(ctx.reports_after_change(&slice, 1_000).is_empty());
        // 4 of 200 is 2 percent.
        ctx.quota_configure(slice.clone(), 200, 100, Default::default());
        assert_eq!(ues_of(&ctx.reports_after_change(&slice, 1_000)), [4]);
        assert!(ctx.reports_after_change(&slice, 1_000).is_empty());
        // Another slice is not evaluated.
        ctx.quota_configure(slice.clone(), 100, 100, Default::default());
        assert!(ctx
            .reports_after_change(&SNssai::new(97, None), 1_000)
            .is_empty());
        assert_eq!(ues_of(&ctx.reports_after_change(&slice, 1_000)), [4]);
    }

    /// #3001: a filter gets the numbers of its access type, with the type; so does
    /// each access type of a slice with a limit per access type.
    #[test]
    fn reports_are_per_access_type_3001() {
        nextgcore_sbi::test_support::use_dev_profile();
        use context::AccessType::{NonThreeGpp, ThreeGpp};
        let ctx = context_96(3);
        admit_96(&ctx, 7, NonThreeGpp);
        let slice = SNssai::new(96, None);
        let numbers = |event: serde_json::Value| -> Vec<(Option<context::AccessType>, u64, u64)> {
            let id = uuid::Uuid::new_v4().to_string();
            let mut sub = subscription_96(event, json!({}));
            sub.subscription_id = id.clone();
            ctx.subscription_add(sub);
            let due = ctx
                .reports_after_subscribe(&id, true, 1_000)
                .expect("a report");
            ctx.subscription_remove(&id);
            due.items
                .iter()
                .map(|i| (i.access, i.num_ues, i.perc_ues))
                .collect()
        };
        let only = |access: &str| json!({ "accessTypeFilter": [access] });
        assert_eq!(numbers(json!({})), [(None, 4, 4)]);
        assert_eq!(numbers(only("3GPP_ACCESS")), [(Some(ThreeGpp), 3, 3)]);
        assert_eq!(
            numbers(only("NON_3GPP_ACCESS")),
            [(Some(NonThreeGpp), 1, 1)]
        );
        // The threshold is compared with the number of the filter.
        let mut sub = subscription_96(
            json!({"accessTypeFilter": ["NON_3GPP_ACCESS"], "notifThreshold": {"numericValNumUes": 2}}),
            json!({}),
        );
        sub.event_trigger = Some("THRESHOLD".to_string());
        ctx.subscription_add(sub);
        assert!(ctx
            .reports_after_subscribe("sub-96", false, 1_000)
            .is_none());
        admit_96(&ctx, 8, NonThreeGpp);
        let due = ctx.reports_after_change(&slice, 1_000);
        assert_eq!(ues_of(&due), [2]);
        assert_eq!(
            report_item(&due[0], &due[0].items[0])["accessType"],
            "NON_3GPP_ACCESS"
        );
        // A limit for one access type: the slice is reported per access type.
        let limits = parse_access_limits_or_keep(&json!({"maxUes3gpp": 6}), None);
        ctx.quota_configure(slice, 100, 100, limits);
        let got = numbers(json!({}));
        assert_eq!(
            got.iter().map(|n| (n.0, n.1)).collect::<Vec<_>>(),
            [(Some(ThreeGpp), 3), (Some(NonThreeGpp), 2)]
        );
    }

    /// #2999, #3001: what cannot be done is refused, and a period that is too short
    /// is raised, which the answer shows.
    #[tokio::test]
    async fn an_event_that_cannot_be_served_is_refused_3001() {
        nextgcore_sbi::test_support::use_dev_profile();
        for (event, status, cause) in [
            (
                json!({"accessTypeFilter": []}),
                400,
                "OPTIONAL_IE_INCORRECT",
            ),
            (
                json!({"accessTypeFilter": ["WIFI"]}),
                400,
                "OPTIONAL_IE_INCORRECT",
            ),
            (json!({"serviceAreaFilter": ["a1"]}), 403, "UNSPECIFIED"),
            (
                json!({"eventTrigger": "PERIODIC"}),
                400,
                "MANDATORY_IE_MISSING",
            ),
            (
                json!({"notificationPeriod": "60"}),
                400,
                "OPTIONAL_IE_INCORRECT",
            ),
            (
                json!({"eventFilter": [{"sd": "000001"}]}),
                400,
                "MANDATORY_IE_INCORRECT",
            ),
        ] {
            let doc = subscription_doc("http://127.0.0.1:9/cb", event.clone(), json!({}));
            let refused = validate_subscription_doc(&doc).expect_err("refused");
            assert_eq!(refused.status, status, "{event}");
            assert!(refused.http.content.unwrap().contains(cause), "{event}");
        }
        let _ctx_guard = GLOBAL_CTX_TEST_LOCK.lock().await;
        nsacf_context_init(64);
        let doc = subscription_doc(
            "http://127.0.0.1:9/cb",
            json!({"eventTrigger": "PERIODIC", "notificationPeriod": 1}),
            json!({}),
        );
        let request = as_nf_1865(SbiRequest::post("/nnsacf-slice-ee/v1/subscriptions"))
            .with_body(doc.to_string(), "application/json");
        let created = handle_slice_ee_subscribe(&request).await;
        let created: serde_json::Value =
            serde_json::from_str(created.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            created["subscription"]["event"]["notificationPeriod"],
            context::MIN_NOTIFICATION_PERIOD
        );
        let id = created["subscriptionId"].as_str().unwrap();
        with_nsacf_context(|c| c.subscription_remove(id));
    }

    /// #3000: `immediateFlag` puts the numbers into the answer, and nothing is
    /// notified. With `maxReports` 1 the subscription is over with it. A PUT with the
    /// flag gets them too, and charges them.
    #[tokio::test]
    async fn an_immediate_report_is_in_the_answer_3000() {
        let _ctx_guard = GLOBAL_CTX_TEST_LOCK.lock().await;
        nsacf_context_init(64);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let slice = SNssai::new(230, None);
        with_nsacf_context(|c| {
            c.quota_add(slice.clone(), 10, 10);
            let access = context::AccessSet::single(context::AccessType::ThreeGpp);
            c.admit_ue(&slice, "amf-98", "imsi-98-1", access);
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let callback = format!("http://{}/cb", listener.local_addr().unwrap());
        let doc = |max: u32| {
            let event = json!({"eventFilter": [{"sst": 230}], "immediateFlag": true});
            subscription_doc(&callback, event, json!({ "maxReports": max }))
        };
        let body = |r: &SbiResponse| -> serde_json::Value {
            serde_json::from_str(r.http.content.as_deref().unwrap()).unwrap()
        };
        let post = |doc: serde_json::Value| {
            as_nf_1865(SbiRequest::post("/nnsacf-slice-ee/v1/subscriptions"))
                .with_body(doc.to_string(), "application/json")
        };
        let stored = |id: &str| with_nsacf_context(|c| c.subscription_get(id)).flatten();

        let once = handle_slice_ee_subscribe(&post(doc(1))).await;
        assert_eq!(once.status, 201);
        let once = body(&once);
        let report = &once["report"];
        assert_eq!(
            report["sliceStautsInfo"]["reachedNumUes"]["numericValNumUes"],
            1
        );
        assert_eq!(
            report["eventState"],
            json!({"active": false, "remainReports": 0})
        );
        assert!(stored(once["subscriptionId"].as_str().unwrap()).is_none());

        let more = body(&handle_slice_ee_subscribe(&post(doc(3))).await);
        let id = more["subscriptionId"].as_str().unwrap();
        assert_eq!(more["report"]["eventState"]["remainReports"], 2);
        let put = as_nf_1865(SbiRequest::put(format!(
            "/nnsacf-slice-ee/v1/subscriptions/{id}"
        )))
        .with_body(doc(3).to_string(), "application/json");
        let put = handle_slice_ee_modify_complete(id, &put).await;
        assert_eq!(put.status, 200);
        assert_eq!(body(&put)["report"]["eventState"]["remainReports"], 1);
        assert_eq!(stored(id).expect("two of three").report_count, 2);

        let told = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
        assert!(told.is_err(), "nothing is notified");
        with_nsacf_context(|c| c.subscription_remove(id));
    }

    /// #96 criterion 4: the current EAC modes are available for the immediate
    /// notification, and a first subscription is distinguishable from a repeat.
    #[test]
    fn eac_mode_list_and_first_subscription_detection() {
        // #2196: it read and wrote the process-wide context without the lock
        // every other context test holds, and with S-NSSAI 96 and AMF "amf-96e",
        // which the #96 EAC notification tests drive to ACTIVE: under one thread
        // their spawned notification work could still run here, and in parallel
        // they ran alongside. So hold the lock and use a slice and an AMF of its
        // own.
        let _guard = GLOBAL_CTX_TEST_LOCK.blocking_lock();
        nsacf_context_init(64);
        let slice = SNssai::new(96, Some(0x002196));
        with_nsacf_context(|c| {
            c.quota_add(slice.clone(), 10, 10);
        });

        // The mode list covers every NSAC-subject slice, not only the one that
        // most recently transitioned -- §5.2.2.2.2 says "the most recent EAC Modes
        // for the subscribed S-NSSAIs".
        let modes = with_nsacf_context(|c| c.eac_mode_list()).expect("ctx");
        assert!(
            modes.contains_key(&slice.to_key()),
            "every configured slice must have a mode: {modes:?}"
        );
        assert_eq!(modes[&slice.to_key()], "DEACTIVE");

        // First-subscription detection: false before, true after.
        const AMF: &str = "amf-2196-eac";
        assert!(!with_nsacf_context(|c| c.eac_subscription_exists(AMF)).unwrap());
        with_nsacf_context(|c| c.eac_subscription_set(AMF, "http://127.0.0.1:9/eac", None));
        assert!(
            with_nsacf_context(|c| c.eac_subscription_exists(AMF)).unwrap(),
            "a re-registering AMF must be recognised as already subscribed, so it \
             is not re-notified on every NumOfUEsUpdate"
        );
        with_nsacf_context(|c| c.eac_subscription_remove(AMF));
    }

    /// #96 criterion 8: the typed service variant round-trips.
    #[test]
    fn nnsacf_slice_ee_service_type_round_trips() {
        use nextgcore_sbi::types::SbiServiceType;
        assert_eq!(SbiServiceType::NnsacfSliceEe.to_name(), "nnsacf-slice-ee");
        assert_eq!(
            SbiServiceType::from_name("nnsacf-slice-ee"),
            Some(SbiServiceType::NnsacfSliceEe)
        );
        // The sibling NSAC service is unaffected.
        assert_eq!(SbiServiceType::NnsacfNsac.to_name(), "nnsacf-nsac");
        assert_eq!(
            SbiServiceType::from_name("nnsacf-nsac"),
            Some(SbiServiceType::NnsacfNsac)
        );
        // They are distinct: before #96 a consumer had only NnsacfNsac and could
        // not select the exposure service by type at all.
        assert_ne!(SbiServiceType::NnsacfSliceEe, SbiServiceType::NnsacfNsac);
    }

    /// #96 criteria 1+2 at the ROUTER: PATCH and PUT reach their handlers instead
    /// of the 405 the dispatch used to give them.
    ///
    /// The handler-level test above proves the handlers work; only this one proves
    /// they are REACHABLE. Deleting a route arm leaves that test green, which is
    /// the recorded "the helper is tested and the wiring is not" gap.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn modify_verbs_are_routed_not_405() {
        nextgcore_sbi::test_support::use_dev_profile();
        nsacf_context_init(64);
        let doc = subscription_doc("http://127.0.0.1:9/cb", json!({}), json!({}));
        let (event_type, snssais) = validate_subscription_doc(&doc).expect("valid");
        with_nsacf_context(|c| {
            let mut sub = build_subscription("sub-96r", &doc, &event_type, snssais);
            sub.owner = Some(TEST_NF_1865.to_string());
            c.subscription_add(sub)
        });

        // PATCH through the router.
        let patch = json!([{"op": "replace", "path": "/event/eventType", "value": "NUM_OF_ESTD_PDU_SESSIONS"}]);
        let req = as_nf_1865(SbiRequest::patch(
            "/nnsacf-slice-ee/v1/subscriptions/sub-96r",
        ))
        .with_body(patch.to_string(), "application/json-patch+json");
        let resp = nsacf_sbi_request_handler(req).await;
        assert_ne!(
            resp.status, 405,
            "PATCH must be routed to PartialModifySubscription, not rejected as \
             method-not-allowed"
        );
        assert_eq!(resp.status, 200);

        // PUT through the router.
        let req = as_nf_1865(SbiRequest::put("/nnsacf-slice-ee/v1/subscriptions/sub-96r"))
            .with_json_body(&doc)
            .expect("body");
        let resp = nsacf_sbi_request_handler(req).await;
        assert_ne!(
            resp.status, 405,
            "PUT must be routed to CompleteModifySubscription"
        );
        assert_eq!(resp.status, 200);

        // A verb the resource genuinely does not support is still 405.
        let resp = nsacf_sbi_request_handler(as_nf_1865(SbiRequest::get(
            "/nnsacf-slice-ee/v1/subscriptions/sub-96r",
        )))
        .await;
        assert_eq!(resp.status, 405, "GET is not defined on this resource");

        with_nsacf_context(|c| c.subscription_remove("sub-96r"));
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
            let profile =
                build_nsacf_nf_profile("id", host, 7777, nextgcore_sbi::types::UriScheme::Http);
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

    /// Under the `production` profile this NSACF installs its token client with
    /// the `sbi.oauth2.require` knob off, so its service requests to the AMF, AUSF,
    /// SMF and UDM (which require a bearer under that profile, #63) carry one
    /// (TS 33.501 §13.4.1.1.2). Before #1665 it installed it only under the knob.
    #[test]
    fn the_production_profile_installs_the_outbound_oauth2_client_without_the_knob() {
        let oauth2 = super::outbound_oauth2_client(SbiProfile::Production, false, Some(NRF))
            .expect("production profile, knob off: the outbound OAuth2 client is installed");
        assert_eq!(oauth2.self_consumer().nf_type, NfType::Nsacf);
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
            let profile = build_nsacf_nf_profile("nsacf-1791", "10.0.0.1", 7777, cfg.scheme);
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

/// #1865: a SliceEventExposure subscription is modified, replaced or cancelled
/// only by the consumer that created it (TS 33.501 §13.4.1), never by whoever
/// learns its ID or claims its `nfId`. Every request goes through
/// `nsacf_sbi_request_handler`, so the routing that hands the caller to each
/// handler is covered as well as the check.
#[cfg(test)]
mod subscription_owner_tests_1865 {
    use super::*;
    use serde_json::json;

    const OWNER: &str = "aaaaaaaa-1865-4000-8000-0000000000d1";
    const OTHER: &str = "bbbbbbbb-1865-4000-8000-0000000000d2";

    fn with_identity(mut r: SbiRequest, cert: Option<&str>, token: Option<&str>) -> SbiRequest {
        r.peer_cert_nf_instance_id = cert.map(str::to_string);
        if cert.is_some() {
            // #2065: a consumer's certificate names its NF type (RFC 9310); an
            // untyped one is no identity under the production profile.
            r.peer_cert_nf_types = vec!["NEF".into()];
        }
        r.oauth2_subject = token.map(str::to_string);
        r
    }

    fn doc(uri: &str) -> serde_json::Value {
        json!({
            "eventNotifyUri": uri,
            // The self-declared nfId names the OWNER: claiming it proves nothing.
            "nfId": OWNER,
            "notifyCorrelationId": "orig",
            "event": {"eventType": "NUM_OF_REGD_UES", "eventFilter": [{"sst": 18}]}
        })
    }

    fn uri(id: &str) -> String {
        format!("/nnsacf-slice-ee/v1/subscriptions/{id}")
    }

    /// REVERT-VERIFIED: with `sub.owner = owner` dropped at create the
    /// bound-owner assertion fails; with the PartialModify check removed the
    /// intruder PATCH gets 200; with the CompleteModify check removed the
    /// intruder PUT gets 200; with the Unsubscribe check removed the intruder
    /// DELETE gets 204; with `updated.owner = existing.owner` dropped the
    /// owner's second PATCH (after its own PUT) gets 403.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_the_subscriber_manages_its_slice_ee_subscription_1865() {
        nextgcore_sbi::test_support::use_dev_profile();
        nsacf_context_init(64);
        let rsp = nsacf_sbi_request_handler(with_identity(
            SbiRequest::post("/nnsacf-slice-ee/v1/subscriptions").with_body(
                doc("http://127.0.0.1:9/own-1865").to_string(),
                "application/json",
            ),
            Some(OWNER),
            None,
        ))
        .await;
        assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
        let body: serde_json::Value =
            serde_json::from_str(rsp.http.content.as_deref().unwrap()).unwrap();
        let id = body["subscriptionId"].as_str().unwrap().to_string();
        let stored = || {
            with_nsacf_context(|c| c.subscription_get(&id))
                .flatten()
                .expect("still stored")
        };
        assert_eq!(stored().owner.as_deref(), Some(OWNER));

        let patch = json!([{"op": "replace", "path": "/notifyCorrelationId", "value": "hijacked"}]);
        for (cert, token) in [
            (Some(OTHER), None),
            (None, Some(OTHER)),
            (None, None),
            (Some(OWNER), Some(OTHER)),
        ] {
            let r = nsacf_sbi_request_handler(with_identity(
                SbiRequest::patch(uri(&id))
                    .with_body(patch.to_string(), "application/json-patch+json"),
                cert,
                token,
            ))
            .await;
            assert_eq!(r.status, 403, "PATCH by cert={cert:?} token={token:?}");
            let r = nsacf_sbi_request_handler(with_identity(
                SbiRequest::put(uri(&id))
                    .with_json_body(&doc("http://127.0.0.1:9/hijacked"))
                    .unwrap(),
                cert,
                token,
            ))
            .await;
            assert_eq!(r.status, 403, "PUT by cert={cert:?} token={token:?}");
            let r =
                nsacf_sbi_request_handler(with_identity(SbiRequest::delete(uri(&id)), cert, token))
                    .await;
            assert_eq!(r.status, 403, "DELETE by cert={cert:?} token={token:?}");
            let s = stored();
            assert_eq!(s.notify_correlation_id.as_deref(), Some("orig"));
            assert_eq!(s.notification_uri, "http://127.0.0.1:9/own-1865");
        }

        // The owner replaces, then patches (the PUT kept the owner), then cancels.
        let r = nsacf_sbi_request_handler(with_identity(
            SbiRequest::put(uri(&id))
                .with_json_body(&doc("http://127.0.0.1:9/moved-1865"))
                .unwrap(),
            None,
            Some(OWNER),
        ))
        .await;
        assert_eq!(r.status, 200);
        let r = nsacf_sbi_request_handler(with_identity(
            SbiRequest::patch(uri(&id)).with_body(patch.to_string(), "application/json-patch+json"),
            Some(OWNER),
            None,
        ))
        .await;
        assert_eq!(r.status, 200, "the owner survives its own PUT");
        assert_eq!(stored().owner.as_deref(), Some(OWNER));
        let r = nsacf_sbi_request_handler(with_identity(
            SbiRequest::delete(uri(&id)),
            Some(&OWNER.to_uppercase()),
            None,
        ))
        .await;
        assert_eq!(r.status, 204);
        assert!(with_nsacf_context(|c| c.subscription_get(&id))
            .flatten()
            .is_none());
        // Gone is 404, for anyone.
        let r = nsacf_sbi_request_handler(with_identity(
            SbiRequest::delete(uri(&id)),
            Some(OTHER),
            None,
        ))
        .await;
        assert_eq!(r.status, 404);
    }

    /// REVERT-VERIFIED: with the create-side `owner_for_new_resource` replaced
    /// by `Ok(None)` the mismatched subscribe gets 201 and is stored.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_subscriber_whose_identities_disagree_stores_nothing_1865() {
        nsacf_context_init(64);
        let mut d = doc("http://127.0.0.1:9/mixed-1865");
        d["event"]["eventFilter"] = json!([{"sst": 19}]);
        let r = nsacf_sbi_request_handler(with_identity(
            SbiRequest::post("/nnsacf-slice-ee/v1/subscriptions")
                .with_body(d.to_string(), "application/json"),
            Some(OWNER),
            Some(OTHER),
        ))
        .await;
        assert_eq!(r.status, 403);
        let stored = with_nsacf_context(|c| c.subscription_uris()).unwrap_or_default();
        assert!(
            !stored.iter().any(|uri| uri.ends_with("/mixed-1865")),
            "nothing stored for a refused subscribe"
        );
    }
}

/// #1795: the listener `main` builds follows the SBI security profile.
#[cfg(test)]
mod sbi_profile_tests_1795 {
    /// REVERT-VERIFIED: with `sbi_listener_config` returning its input, the
    /// production half serves cleartext and the helper fails naming NSACF.
    #[test]
    fn the_listener_follows_the_sbi_profile_1795() {
        nextgcore_sbi::test_support::assert_listener_follows_sbi_profile(
            nextgcore_sbi::types::NfType::Nsacf,
            super::sbi_listener_config,
        );
    }
}
