//! NextGCore SEPP (Security Edge Protection Proxy)
//!
//! The SEPP is a 5G core network function responsible for:
//! - Securing inter-PLMN communication (roaming)
//! - N32c handshake for security capability negotiation
//! - N32f forwarding of SBI messages between PLMNs
//! - TLS/PRINS security scheme negotiation

use anyhow::{Context, Result};
use clap::Parser;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

mod client_pool;
mod context;
mod enc_block_index;
mod event;
mod handshake_sm;
mod indirect;
mod intermediary;
mod jose;
mod n32_server;
mod n32c_build;
mod n32c_handler;
mod network_id;
mod peer_link;
mod peer_policy;
mod prins;
mod protection_policy;
mod rate_limit;
mod request_uri;
mod sbi_path;
mod sbi_response;
mod sepp_sm;
mod telescopic;
#[cfg(test)]
mod test_dir;
mod timer;
mod topology;

// Re-export specific items to avoid ambiguous glob re-exports
pub use context::{
    sepp_context_final, sepp_context_init, sepp_self, NfType, PlmnId, SbiServiceType,
    SecurityCapability, SecurityCapabilityConfig, SeppAssoc, SeppContext, SeppNode,
};
pub use event::{SeppEvent, SeppEventId, SeppTimerId};
pub use handshake_sm::{HandshakeSmContext, HandshakeState};
pub use n32c_build::{
    build_security_capability_request, build_security_capability_response,
    build_security_capability_sbi_request,
};
pub use n32c_handler::{handle_security_capability_request, handle_security_capability_response};
pub use sbi_path::{
    handle_request, handle_response, sepp_sbi_close, sepp_sbi_is_running, sepp_sbi_open,
    RequestHandlerResult, SbiRequest, SbiResponse, SbiServerConfig,
};
pub use sepp_sm::SeppSmContext;
pub use timer::{sepp_timer_get_name, timer_manager, TimerConfig, TimerManager};

/// NextGCore SEPP - Security Edge Protection Proxy
#[derive(Parser, Debug)]
#[command(name = "nextgcore-seppd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core Security Edge Protection Proxy", long_about = None)]
#[command(group(
    clap::ArgGroup::new("n32_lists").args(["n32_crl", "n32_crl_host"]).multiple(true)
))]
struct Args {
    /// Configuration file path
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/sepp.yaml")]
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

    /// SBI server address
    #[arg(long, default_value = "127.0.0.1")]
    sbi_addr: String,

    /// SBI server port
    #[arg(long, default_value = "7777")]
    sbi_port: u16,

    /// N32 interface address (for peer SEPP communication)
    #[arg(long)]
    n32_addr: Option<String>,

    /// N32 interface port
    #[arg(long)]
    n32_port: Option<u16>,

    /// Enable TLS
    #[arg(long)]
    tls: bool,

    /// TLS certificate path
    #[arg(long)]
    tls_cert: Option<String>,

    /// TLS key path
    #[arg(long)]
    tls_key: Option<String>,

    /// Sender FQDN (this SEPP's identifier)
    #[arg(long)]
    sender: Option<String>,

    /// Maximum number of peer SEPP nodes
    #[arg(long, default_value = "16")]
    max_node: usize,

    /// Maximum number of associations
    #[arg(long, default_value = "8192")]
    max_assoc: usize,

    /// Serving PLMN IDs as "mcc:mnc" (repeatable, e.g. --serving-plmn 999:70).
    /// #2115: a malformed one fails the command line, so the SEPP does not start
    /// serving fewer PLMNs than it was given.
    #[arg(long = "serving-plmn", value_parser = parse_plmn)]
    serving_plmn: Vec<PlmnId>,

    /// Enable PRINS security capability (in addition to TLS)
    #[arg(long)]
    prins: bool,

    /// Peer SEPP to handshake with, as "fqdn=apiroot"
    /// (repeatable, e.g. --peer-sepp sepp.visited.com=http://10.0.0.2:7778)
    #[arg(long = "peer-sepp")]
    peer_sepp: Vec<String>,

    /// The CA bundle (PEM) of one peer SEPP, as "fqdn=path" (repeatable, one per
    /// peer). A certificate that names this peer is verified against this CA
    /// only, on the N32 listener and when dialling. A peer without one is
    /// verified against --n32-mtls-cacert / --n32-ca-cert. Not read from the
    /// configuration file.
    #[arg(long = "peer-ca", value_parser = parse_peer_ca)]
    peer_ca: Vec<(String, String)>,

    /// The security mechanism with one peer SEPP, as "fqdn=tls" or "fqdn=prins"
    /// (repeatable, one per peer). seppd announces only this one to the peer and
    /// refuses a handshake without it. `prins` needs --prins, and TLS on N32 for
    /// its keys. Without an entry both SEPPs' announcements decide, TLS before
    /// PRINS. Not read from the configuration file.
    #[arg(long = "peer-security", value_parser = parse_peer_security)]
    peer_security: Vec<(String, context::SecurityCapability)>,

    /// What one peer SEPP must encrypt in PRINS mode, as "fqdn=TYPE,TYPE" with the
    /// IE types of TS 29.573, for example UEID,OTHER (repeatable, one per peer).
    /// AUTHENTICATION_MATERIAL, KEY_MATERIAL, LOCATION and AUTHORIZATION_TOKEN are
    /// always demanded. A peer whose policy does not list all of them gets no PRINS
    /// context. Needs --prins. Not read from the configuration file.
    #[arg(long = "peer-encryption", value_parser = parse_peer_encryption)]
    peer_encryption: Vec<(String, Vec<n32c_handler::IeType>)>,

    /// The roaming intermediary on the way to one peer SEPP in PRINS mode, as
    /// "fqdn=path" of a JSON file (repeatable, one per peer): `operator`, `nodes` with
    /// their keys, `modifiable` with the IEs that they may change, and `peerNodes` with
    /// keys for nodes on the side of the peer. Without one no intermediary may change
    /// a message. Needs --prins. Not read from the configuration file.
    #[arg(long = "peer-intermediary", value_parser = parse_peer_intermediary)]
    peer_intermediary: Vec<(String, String)>,

    /// The --serving-plmn, as mcc:mnc, that this SEPP writes into
    /// 3gpp-Sbi-Originating-Network-Id when a message for a peer has none and
    /// there are several serving PLMNs. With one serving PLMN it is that one.
    /// Not read from the configuration file.
    #[arg(long = "originating-plmn", value_parser = parse_originating_plmn)]
    originating_plmn: Option<PlmnId>,

    /// A PLMN ID that a peer SEPP may represent, as "fqdn=mcc:mnc" (repeatable,
    /// e.g. --peer-plmn sepp.visited.com=001:01). The FQDN is a DNS name of the
    /// peer's certificate. Also for a peer that only connects to this SEPP. Under
    /// the `production` SBI profile a peer without one is refused, and every
    /// --peer-sepp needs one. Not read from the configuration file.
    #[arg(long = "peer-plmn", value_parser = parse_peer_plmn)]
    peer_plmn: Vec<(String, PlmnId)>,

    /// CA bundle for verifying peer-SEPP client certificates on the N32
    /// listener (enables mTLS; requires --tls/--tls-cert/--tls-key)
    #[arg(long)]
    n32_mtls_cacert: Option<String>,

    /// Client certificate presented on outgoing N32 connections (mTLS)
    #[arg(long)]
    n32_client_cert: Option<String>,

    /// Client private key for outgoing N32 connections (mTLS)
    #[arg(long)]
    n32_client_key: Option<String>,

    /// CA bundle for verifying peer-SEPP server certificates
    #[arg(long)]
    n32_ca_cert: Option<String>,

    /// Certificate revocation lists the certificates of peer SEPPs are checked
    /// with on N32, in both directions (TS 33.310 §5.2.2.2): a file, PEM or DER,
    /// or a directory of them, read again when it changes. A peer is refused when
    /// its certificate is revoked, and when the check cannot be made: a list that
    /// cannot be read or is past its nextUpdate, or none from the peer's CA.
    /// The `production` SBI profile does not start without this option or
    /// --n32-crl-host; under `dev` nothing is checked for revocation then.
    #[arg(long)]
    n32_crl: Option<String>,

    /// A host of a CRL distribution point, as host or host:port (repeatable):
    /// the revocation lists that the certificates of peer SEPPs name there are
    /// fetched over HTTP and renewed (TS 33.310 6.1a). Besides or instead of
    /// --n32-crl. A peer is refused until its list is there.
    #[arg(long)]
    n32_crl_host: Vec<String>,

    /// Accept a peer SEPP when the check for revocation cannot be made (LAB USE
    /// ONLY; a revoked certificate is still refused). Refused at startup under
    /// the `production` SBI profile.
    #[arg(long, requires = "n32_lists")]
    n32_allow_insecure_crl_failure: bool,

    /// Disable mandatory mTLS on the N32-c listener (LAB USE ONLY). N32-c is
    /// a mutually-authenticated TLS connection per TS 33.501; mTLS is on by
    /// default whenever --tls is set and a client CA is available. Refused at
    /// startup under the `production` SBI profile (#1848).
    #[arg(long)]
    n32_allow_insecure_no_mtls: bool,

    /// Permit deriving the N32-f key hierarchy from a deterministic, no-TLS
    /// fallback when the N32-c TLS RFC 5705 exporter secret is unavailable
    /// (LAB/TEST ONLY). Strict-by-default (off): in production the N32-f master
    /// MUST come from the TLS exporter per TS 33.501 §13.2.4.4.1, else
    /// exchange-params fails (sepp-10). Refused at startup under the
    /// `production` SBI profile (#1848).
    #[arg(long)]
    allow_insecure_no_tls: bool,

    /// A target NF inside this PLMN that a reconstructed N32-f request may be
    /// forwarded to under the production SBI profile, besides hosts under the
    /// serving PLMNs' 5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org domains (#1870):
    /// `host`, `host:port`, `[v6]:port`, or `.domain` for every host under it.
    /// Repeatable. Every target must also be https.
    #[arg(long = "n32f-target-allow")]
    n32f_target_allow: Vec<String>,

    /// The SBI port a home-domain host, a bare `--n32f-target-allow` host or a
    /// `.domain` entry is admitted on (#1870). Repeatable; default 443. A
    /// `host:port` entry names its own port.
    #[arg(long = "n32f-target-port")]
    n32f_target_port: Vec<u16>,

    /// The apiRoot of an SCP of this PLMN, for requests of a peer SEPP that name no
    /// target NF, or have 3gpp-Sbi-Discovery or 3gpp-Sbi-Routing-Binding headers for an
    /// SCP to select another one (TS 29.500 §6.10.12.3.4). Repeatable, the preferred one
    /// first; the next one is used when one cannot be reached. Must be https under the
    /// `production` SBI profile. Not read from the configuration file.
    #[arg(long = "scp")]
    scp: Vec<String>,

    /// Write telescopic FQDNs, `<label>.<sender>`, for the names of other PLMNs into
    /// discovery answers and the URIs in the body of requests that come over N32-f (TS
    /// 33.501 §13.1.1.1), for NFs that do not use 3gpp-Sbi-Target-apiRoot. Needs --sender,
    /// and a server certificate for `*.<sender>`. Not read from the configuration file.
    #[arg(long = "telescopic-fqdn", requires = "sender")]
    telescopic_fqdn: bool,

    /// Topology hiding (TS 33.501 §5.9.3.2): peer SEPPs get another name for each host
    /// under this domain, as `amf1.core.example` for `core.example`. Repeatable. Needs
    /// --topology-hiding-key and --serving-plmn. Not read from the configuration file.
    #[arg(long = "hide-domain", requires = "topology_hiding_key")]
    hide_domain: Vec<String>,

    /// The same for the addresses of a network, `<address>/<prefix>`, in URIs, in the
    /// profiles of NFs and in the text of an error. Repeatable.
    #[arg(long = "hide-network", requires = "topology_hiding_key")]
    hide_network: Vec<String>,

    /// A file with at least 32 random octets that the names for hidden hosts are made
    /// with. The SEPPs of this PLMN share it. With another key the names that peers
    /// still have are of no use.
    #[arg(long = "topology-hiding-key", value_name = "FILE")]
    topology_hiding_key: Option<String>,

    /// The most N32-c messages (handshakes, error reports, terminations) taken per
    /// second, as <per peer SEPP>:<all peers together>, with 0 for no limit. Twice as
    /// many may come at once. Above it: 429 with Retry-After (TS 33.501 §5.9.3.2). A peer
    /// is the SEPP its certificate names, else its address. Not read from the
    /// configuration file.
    #[arg(long = "n32c-rate-limit", default_value_t = rate_limit::DEFAULT_N32C)]
    n32c_rate_limit: rate_limit::Limits,

    /// The same for N32-f messages, which go to the NFs of this PLMN.
    #[arg(long = "n32f-rate-limit", default_value_t = rate_limit::DEFAULT_N32F)]
    n32f_rate_limit: rate_limit::Limits,
}

/// #1848: the SEPP's lab/test flags weaken N32 below what TS 33.501 requires,
/// so under the `production` SBI profile starting with any of them is an
/// error, not a warning: N32-c is mutually authenticated TLS between the SEPPs
/// (§13.1, §13.2.2.2), and the N32-f key hierarchy comes from that TLS
/// session's exporter (§13.2.4.4.1). Under `dev` they still work, for the
/// plaintext lab stacks.
fn refuse_lab_flags_under_production(
    profile: nextgcore_sbi::security::SbiProfile,
    n32_allow_insecure_no_mtls: bool,
    allow_insecure_no_tls: bool,
    n32_allow_insecure_crl_failure: bool,
) -> Result<(), String> {
    if !profile.is_production() {
        return Ok(());
    }
    let set: Vec<&str> = [
        (
            n32_allow_insecure_no_mtls,
            "--n32-allow-insecure-no-mtls (N32-c without mutual TLS, TS 33.501 §13.2.2.2)",
        ),
        (
            allow_insecure_no_tls,
            "--allow-insecure-no-tls (N32-f keys without the N32-c TLS exporter, TS 33.501 \
             §13.2.4.4.1)",
        ),
        (
            n32_allow_insecure_crl_failure,
            "--n32-allow-insecure-crl-failure (peers that are not checked for revocation, TS \
             33.310 §5.2.2.2)",
        ),
    ]
    .into_iter()
    .filter_map(|(on, name)| on.then_some(name))
    .collect();
    if set.is_empty() {
        return Ok(());
    }
    Err(format!(
        "the SBI profile is production, which does not run the SEPP's lab-only flags: {}. \
         Remove them, or select {}=dev explicitly",
        set.join(", "),
        nextgcore_sbi::security::SBI_PROFILE_ENV
    ))
}

/// #1848: the client TLS every peer SEPP is dialled with. Under the
/// `production` SBI profile:
/// - each `--peer-sepp` apiRoot must be `https`: N32-c is mutually authenticated TLS
///   between the SEPPs (TS 33.501 §13.1, §13.2.2.2), so an `http` peer is a
///   startup error rather than a cleartext N32;
/// - the SEPP presents its own client certificate, `--n32-client-cert` /
///   `--n32-client-key`, else the profile's (`NEXTGCORE_SBI_TLS_CLIENT_*`);
/// - the peer is verified against `--n32-ca-cert`, else the profile's CA,
///   and only that CA: with a CA configured the client never falls back to
///   the public web roots;
/// - the peer is checked for revocation, so `--n32-crl` (#3340) or `--n32-crl-host`
///   (#3456) is set;
/// - each of those files must exist, named when one does not.
///
/// `Ok(Some)` is the TLS to dial with (whatever `--tls` says, which governs the
/// listener). `Ok(None)` under `dev`: as before. #1870: this applies with no
/// `--peer-sepp` too, because a receiving SEPP dials its peers for the N32-f
/// error report, and that call uses the same TLS (`set_n32_client_tls`).
fn n32_peer_client_tls(
    profile: nextgcore_sbi::security::SbiProfile,
    peers: &[String],
    given: &n32_server::N32TlsConfig,
    defaults: &nextgcore_sbi::security::TlsPaths,
) -> Result<Option<n32_server::N32TlsConfig>, String> {
    if !profile.is_production() {
        return Ok(None);
    }
    for peer in peers {
        let api_root = peer.split_once('=').map_or(peer.as_str(), |(_, r)| r);
        if !api_root
            .get(..8)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
        {
            return Err(format!(
                "the SBI profile is production and --peer-sepp {peer} is not https: N32-c is \
                 mutually authenticated TLS between the SEPPs (TS 33.501 §13.2.2.2)"
            ));
        }
    }
    let mut tls = given.clone();
    tls.client_cert = tls.client_cert.or_else(|| defaults.client_cert.clone());
    tls.client_key = tls.client_key.or_else(|| defaults.client_key.clone());
    tls.ca_cert = tls.ca_cert.or_else(|| Some(defaults.ca_cert.clone()));
    for (label, path) in [
        ("client certificate (--n32-client-cert)", &tls.client_cert),
        ("client key (--n32-client-key)", &tls.client_key),
        ("peer CA (--n32-ca-cert)", &tls.ca_cert),
    ] {
        match path {
            Some(p) if std::path::Path::new(p).is_file() => {}
            Some(p) => {
                return Err(format!(
                    "the SBI profile is production and the N32 {label} {p} does not exist. \
                     {}",
                    nextgcore_sbi::security::LAB_PROFILE_HINT
                ))
            }
            None => {
                return Err(format!(
                    "the SBI profile is production and no N32 {label} is configured, so the \
                     peer SEPPs could not be dialled with mutual TLS"
                ))
            }
        }
    }
    // TS 33.310 §5.2.2.2: a TLS peer that cannot make the revocation check aborts the
    // handshake, so without lists there is no N32.
    match &tls.revocation.path {
        Some(p) if std::path::Path::new(p).exists() => {}
        Some(p) => {
            return Err(format!(
                "the SBI profile is production and the N32 revocation lists (--n32-crl) {p} do \
                 not exist"
            ))
        }
        None if tls.revocation.fetcher.is_some() => {}
        None => {
            return Err(
                "the SBI profile is production and no revocation lists for N32 are configured: \
                 the certificate of a peer SEPP must be checked for revocation (TS 33.310 \
                 §5.2.2.2). Set --n32-crl to a file or a directory with a list of the CA of \
                 every peer, or --n32-crl-host to the hosts that they are fetched from"
                    .to_string(),
            )
        }
    }
    Ok(Some(tls))
}

/// Parse "mcc:mnc" into a PlmnId. An MCC is exactly 3 digits and an MNC 2 or 3
/// (TS 23.003 §2.2): anything else is refused rather than padded, since `1:01`
/// would otherwise become MCC 001 and MNC 70 and 070 are different PLMNs (#2115).
fn parse_plmn(spec: &str) -> Result<PlmnId, String> {
    let (mcc, mnc) = spec
        .split_once(':')
        .ok_or_else(|| format!("--serving-plmn={spec:?}: want mcc:mnc"))?;
    peer_policy::plmn_from_digits("--serving-plmn", mcc, mnc)
}

/// Parse "mcc:mnc" (`--originating-plmn`), as `--serving-plmn`.
fn parse_originating_plmn(spec: &str) -> Result<PlmnId, String> {
    let (mcc, mnc) = spec
        .split_once(':')
        .ok_or_else(|| format!("--originating-plmn={spec:?}: want mcc:mnc"))?;
    peer_policy::plmn_from_digits("--originating-plmn", mcc, mnc)
}

/// `--originating-plmn` is a `--serving-plmn` (TS 33.501 §5.9.3.2: the SEPP
/// states a PLMN ID it represents).
fn check_originating_plmn(serving: &[PlmnId], originating: Option<&PlmnId>) -> Result<(), String> {
    match originating {
        Some(plmn) if !serving.contains(plmn) => Err(format!(
            "--originating-plmn {} is not a --serving-plmn of this SEPP",
            peer_policy::plmn_text(plmn)
        )),
        _ => Ok(()),
    }
}

/// The start-up warning when this SEPP cannot tell the originating PLMN of a
/// message that does not state it: which requests `production` will refuse, and
/// the flag that fixes it. Not a start-up error, as received N32 traffic is not
/// affected.
fn unknown_originating_plmn(serving: &[PlmnId], originating: Option<&PlmnId>) -> Option<String> {
    match (serving, originating) {
        ([_], _) | (_, Some(_)) => None,
        ([], None) => Some(
            "there is no --serving-plmn: every request of a home NF to a peer SEPP will be \
             refused, with 403 if it has 3gpp-Sbi-Originating-Network-Id, else with 500 \
             SYSTEM_FAILURE. Give --serving-plmn <mcc>:<mnc>"
                .to_string(),
        ),
        (_, None) => Some(
            "there are several --serving-plmn and no --originating-plmn: a request of a home \
             NF to a peer SEPP without 3gpp-Sbi-Originating-Network-Id will be refused with \
             500 SYSTEM_FAILURE. Give --originating-plmn <mcc>:<mnc>, one of the --serving-plmn"
                .to_string(),
        ),
    }
}

/// Parse "fqdn=mcc:mnc" (`--peer-plmn`), with the digits as strict as
/// `--serving-plmn`.
fn parse_peer_plmn(spec: &str) -> Result<(String, PlmnId), String> {
    let want = || format!("--peer-plmn={spec:?}: want fqdn=mcc:mnc");
    let (fqdn, plmn) = spec.split_once('=').ok_or_else(want)?;
    let (mcc, mnc) = plmn.split_once(':').ok_or_else(want)?;
    let fqdn = context::normalized_sepp_fqdn(fqdn);
    if fqdn.is_empty() {
        return Err(want());
    }
    Ok((
        fqdn,
        peer_policy::plmn_from_digits("--peer-plmn", mcc, mnc)?,
    ))
}

/// Parse "fqdn=path" (`--peer-ca`).
fn parse_peer_ca(spec: &str) -> Result<(String, String), String> {
    match spec.split_once('=') {
        Some((fqdn, path)) if !fqdn.trim().is_empty() && !path.is_empty() => {
            Ok((fqdn.to_string(), path.to_string()))
        }
        _ => Err(format!("--peer-ca={spec:?}: want fqdn=path")),
    }
}

/// Parse "fqdn=tls" or "fqdn=prins" (`--peer-security`).
fn parse_peer_security(spec: &str) -> Result<(String, context::SecurityCapability), String> {
    let want = || format!("--peer-security={spec:?}: want fqdn=tls or fqdn=prins");
    let (fqdn, security) = spec.split_once('=').ok_or_else(want)?;
    let security = match security {
        "tls" => context::SecurityCapability::Tls,
        "prins" => context::SecurityCapability::Prins,
        _ => return Err(want()),
    };
    if fqdn.trim().is_empty() {
        return Err(want());
    }
    Ok((fqdn.to_string(), security))
}

/// Parse "fqdn=path" (`--peer-intermediary`): the FQDN and the content of the file.
fn parse_peer_intermediary(spec: &str) -> Result<(String, String), String> {
    let (fqdn, path) = spec
        .split_once('=')
        .filter(|(fqdn, path)| !fqdn.trim().is_empty() && !path.is_empty())
        .ok_or_else(|| format!("--peer-intermediary={spec:?}: want fqdn=path"))?;
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("--peer-intermediary of {fqdn}: {path}: {e}"))?;
    Ok((fqdn.to_string(), text))
}

/// Parse "fqdn=TYPE,TYPE" (`--peer-encryption`).
fn parse_peer_encryption(spec: &str) -> Result<(String, Vec<n32c_handler::IeType>), String> {
    let want = || format!("--peer-encryption={spec:?}: want fqdn=TYPE,TYPE");
    let (fqdn, types) = spec.split_once('=').ok_or_else(want)?;
    if fqdn.trim().is_empty() {
        return Err(want());
    }
    let kind = |name: &str| {
        protection_policy::ie_type(name)
            .filter(protection_policy::is_offered)
            .ok_or_else(|| format!("{}; {name:?} is no type of TS 29.573 for it", want()))
    };
    let types = types.split(',').map(kind).collect::<Result<_, _>>()?;
    Ok((fqdn.to_string(), types))
}

/// The keys of PRINS come from the TLS connection of N32-c (TS 33.501
/// §13.2.4.4.1), so a peer with `--peer-security <fqdn>=prins` needs TLS wherever
/// N32-c with it can run: a cleartext handshake would always fail.
fn check_prins_has_tls(args: &Args) -> Result<(), String> {
    use context::{normalized_sepp_fqdn, SecurityCapability};
    if args.allow_insecure_no_tls {
        return Ok(());
    }
    for (fqdn, _) in args
        .peer_security
        .iter()
        .filter(|(_, security)| *security == SecurityCapability::Prins)
    {
        let cleartext =
            args.peer_sepp
                .iter()
                .filter_map(|p| p.split_once('='))
                .any(|(name, root)| {
                    normalized_sepp_fqdn(name) == normalized_sepp_fqdn(fqdn)
                        && !root.starts_with("https://")
                });
        if cleartext || (args.n32_port.is_some() && !args.tls) {
            return Err(format!(
                "--peer-security {fqdn}=prins needs TLS on N32, which gives PRINS its keys (TS \
                 33.501 §13.2.4.4.1): an https --peer-sepp, and --tls for the N32 listener"
            ));
        }
    }
    Ok(())
}

/// The dialled peers (`--peer-sepp`) that have no `--peer-plmn`: a start-up error
/// under `production`, naming all of them, since each handshake would be refused
/// (TS 33.501 §5.9.3.2). Under `dev` their own PLMN lists are taken, with a WARN.
fn check_dialled_peers(
    profile: nextgcore_sbi::security::SbiProfile,
    peers: &[String],
    policy: &peer_policy::PeerPolicy,
) -> Result<(), String> {
    let without: Vec<&str> = peers
        .iter()
        .filter_map(|p| p.split_once('=').map(|(fqdn, _)| fqdn))
        .filter(|fqdn| !policy.is_configured(fqdn))
        .collect();
    if without.is_empty() {
        return Ok(());
    }
    let named = without.join(", ");
    if profile.is_production() {
        return Err(format!(
            "the SBI profile is production and these --peer-sepp have no PLMN ID configured: \
             {named}. Give each one --peer-plmn <fqdn>=<mcc>:<mnc> (TS 33.501 §5.9.3.2)"
        ));
    }
    log::warn!(
        "no --peer-plmn for peer SEPP {named}: the PLMN IDs they claim are taken unchecked \
         (dev SBI profile)"
    );
    Ok(())
}

/// Store every `--peer-sepp` with its apiRoot. Returns the FQDNs and apiRoots.
fn configure_peers(peers: &[String]) -> Result<Vec<(&str, &str)>, String> {
    let mut configured: Vec<(&str, &str)> = Vec::new();
    for peer in peers {
        let (fqdn, api_root) = peer
            .split_once('=')
            .filter(|(fqdn, _)| !fqdn.trim().is_empty())
            .ok_or_else(|| format!("--peer-sepp {peer}: expected fqdn=apiroot"))?;
        let name = context::normalized_sepp_fqdn(fqdn);
        if configured
            .iter()
            .any(|(other, _)| context::normalized_sepp_fqdn(other) == name)
        {
            return Err(format!("two --peer-sepp for {fqdn}: one per peer SEPP"));
        }
        n32_server::configure_peer(fqdn, api_root)
            .map_err(|e| format!("--peer-sepp of {fqdn}: {e}"))?;
        configured.push((fqdn, api_root));
    }
    Ok(configured)
}

/// What `args` say of topology hiding.
fn topology_hiding(args: &Args) -> Result<Option<topology::Hiding>, String> {
    let Some(path) = &args.topology_hiding_key else {
        return Ok(None);
    };
    if args.hide_domain.is_empty() && args.hide_network.is_empty() {
        return Err("--topology-hiding-key needs --hide-domain or --hide-network".to_string());
    }
    let plmn = args.serving_plmn.first().ok_or(
        "--hide-domain and --hide-network need --serving-plmn: hidden hosts get names under \
         its domain",
    )?;
    let secret = std::fs::read(path)
        .map(zeroize::Zeroizing::new)
        // Not the value: it could be the key itself, given by mistake.
        .map_err(|e| format!("--topology-hiding-key: the file cannot be read: {e}"))?;
    topology::Hiding::new(
        &args.hide_domain,
        &args.hide_network,
        &secret,
        &n32_server::home_network_domain(plmn),
        args.sender.as_deref(),
    )
    .map(Some)
}

/// Global shutdown flag
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // Initialize logging
    init_logging(&args)?;
    // #1848: the lab flags that weaken N32 do not run under production.
    refuse_lab_flags_under_production(
        nextgcore_sbi::security::SbiProfile::resolve(),
        args.n32_allow_insecure_no_mtls,
        args.allow_insecure_no_tls,
        args.n32_allow_insecure_crl_failure,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    nextgcore_metrics::otel::log_otel_state();

    log::info!("NextGCore SEPP v{} starting...", env!("CARGO_PKG_VERSION"));

    // Issue: `--kill` was advertised as "Kill running instance" and did
    // NOTHING -- it logged an intention and returned success, so the process
    // exited 0 while the instance kept serving. Fail loudly instead.
    if args.kill {
        return Err(nextgcore_core::signal::kill_unsupported().into());
    }

    // Set up signal handlers
    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone())?;

    // Initialize SEPP context
    sepp_context_init(args.max_node, args.max_assoc);
    log::info!(
        "SEPP context initialized (max_node={}, max_assoc={})",
        args.max_node,
        args.max_assoc
    );

    // Set sender FQDN if provided
    if let Some(ref sender) = args.sender {
        let ctx = sepp_self();
        if let Ok(mut context) = ctx.write() {
            context.set_sender(sender);
            log::info!("SEPP sender FQDN: {sender}");
        };
    }

    // Serving PLMN list and security capabilities (from configuration)
    {
        // Parsed and checked with the command line (#2115).
        let plmn_ids: Vec<PlmnId> = args.serving_plmn.clone();
        let ctx = sepp_self();
        if let Ok(mut context) = ctx.write() {
            if !plmn_ids.is_empty() {
                log::info!("Serving PLMNs: {plmn_ids:?}");
                context.set_serving_plmn_ids(plmn_ids);
            }
            if args.prins {
                context.security_capability.prins = true;
                log::info!("PRINS security capability enabled");
            }
        };
    }

    // TS 33.501 §5.9.3.2, §13.1.2: the PLMN IDs each peer SEPP may represent.
    {
        let profile = nextgcore_sbi::security::SbiProfile::resolve();
        let dialled: Vec<&str> = args
            .peer_sepp
            .iter()
            .filter_map(|p| p.split_once('=').map(|(fqdn, _)| fqdn))
            .collect();
        let policy = peer_policy::PeerPolicy::new(&args.peer_plmn, &args.serving_plmn)
            .and_then(|policy| policy.with_cas(&dialled, &args.peer_ca))
            .and_then(|policy| {
                let own = context::SecurityCapabilityConfig {
                    tls: true,
                    prins: args.prins,
                };
                policy
                    .with_security(&args.peer_security, &own)?
                    .with_encryption(&args.peer_encryption, &own)?
                    .with_intermediaries(&args.peer_intermediary, &own)
            })
            .and_then(|policy| check_prins_has_tls(&args).map(|()| policy))
            .map_err(|e| anyhow::anyhow!(e))?;
        for (fqdn, path) in &args.peer_ca {
            nextgcore_sbi::tls::load_certs(path)
                .map_err(|e| anyhow::anyhow!("--peer-ca of {fqdn}: {e}"))?;
        }
        if let Some(warning) = policy
            .common_ca_warning()
            .filter(|_| profile.is_production())
        {
            log::warn!("{warning}");
        }
        check_dialled_peers(profile, &args.peer_sepp, &policy).map_err(|e| anyhow::anyhow!(e))?;
        if profile.is_production() && args.n32_port.is_some() && policy.is_empty() {
            log::warn!(
                "the N32 listener has no --peer-plmn, so every peer SEPP's handshake will be \
                 refused"
            );
        }
        check_originating_plmn(&args.serving_plmn, args.originating_plmn.as_ref())
            .map_err(|e| anyhow::anyhow!(e))?;
        if profile.is_production() && (args.n32_port.is_some() || !args.peer_sepp.is_empty()) {
            if let Some(warning) =
                unknown_originating_plmn(&args.serving_plmn, args.originating_plmn.as_ref())
            {
                log::warn!("{warning}");
            }
        }
        let hiding = topology_hiding(&args).map_err(|e| anyhow::anyhow!(e))?;
        match &hiding {
            Some(hiding) => log::info!(
                "Topology hiding: peers get names under {} for {:?} and {:?}",
                hiding.suffix(),
                args.hide_domain,
                args.hide_network
            ),
            None if profile.is_production() => log::warn!(
                "Topology hiding is off: peers get the names and addresses of the NFs of this \
                 PLMN (TS 33.501 §5.9.3.2); set --hide-domain, --hide-network and \
                 --topology-hiding-key"
            ),
            None => {}
        }
        if let Ok(mut context) = sepp_self().write() {
            context.peer_policy = policy;
            context.originating_plmn = args.originating_plmn.clone();
            context.telescopic_port = args.telescopic_fqdn.then_some(args.sbi_port);
            context.topology = hiding.map(Arc::new);
        };
    }

    // sepp-10: the N32-f no-TLS key-derivation fallback is strict-by-default
    // (off). Enable only for plaintext lab/test transports.
    if args.allow_insecure_no_tls {
        n32c_handler::set_allow_insecure_no_tls(true);
        log::warn!(
            "N32-f no-TLS key-derivation fallback ENABLED (allow_insecure_no_tls); \
             LAB/TEST ONLY — production requires the N32-c TLS RFC 5705 exporter"
        );
    }

    // Initialize SEPP state machine
    let mut sepp_sm = SeppSmContext::new();
    sepp_sm.init();
    log::info!("SEPP state machine initialized");

    // Parse configuration (if file exists)
    if std::path::Path::new(&args.config).exists() {
        log::info!("Loading configuration from {}", args.config);
        // Parse YAML configuration file
        // In C: sepp_context_parse_config()
        match std::fs::read_to_string(&args.config) {
            Ok(content) => {
                log::debug!("Configuration file loaded ({} bytes)", content.len());
            }
            Err(e) => {
                log::warn!("Failed to read configuration file: {e}");
            }
        }
    } else {
        log::debug!("Configuration file not found: {}", args.config);
    }

    // Build SBI server configuration
    let sbi_config = sbi_path::SbiServerConfig {
        addr: args.sbi_addr.clone(),
        port: args.sbi_port,
        tls_enabled: args.tls,
        tls_cert: args.tls_cert.clone(),
        tls_key: args.tls_key.clone(),
        n32_addr: args.n32_addr.clone(),
        n32_port: args.n32_port,
    };

    // Mark SBI state open (context-level bookkeeping)
    sepp_sbi_open(Some(sbi_config)).map_err(|e| anyhow::anyhow!(e))?;

    let crl_fetcher = (!args.n32_crl_host.is_empty())
        .then(|| nextgcore_sbi::crl_fetch::CrlFetcher::new(&args.n32_crl_host))
        .transpose()
        .map_err(|e| anyhow::anyhow!("--n32-crl-host: {e}"))?;
    // N32 TLS/mTLS settings shared by the listener and the N32-c client.
    // mTLS is mandatory by default whenever TLS is enabled (TS 33.501).
    let n32_tls = n32_server::N32TlsConfig {
        cert: args.tls_cert.clone(),
        key: args.tls_key.clone(),
        verify_client_cacert: args.n32_mtls_cacert.clone(),
        client_cert: args.n32_client_cert.clone(),
        client_key: args.n32_client_key.clone(),
        ca_cert: args.n32_ca_cert.clone(),
        allow_insecure_no_mtls: args.n32_allow_insecure_no_mtls,
        revocation: nextgcore_sbi::revocation::Revocation {
            path: args.n32_crl.clone(),
            lenient: args.n32_allow_insecure_crl_failure,
            fetcher: crl_fetcher,
        },
    };
    let n32_tls_opt = if args.tls { Some(&n32_tls) } else { None };
    // #1848: under production every peer SEPP is dialled over mutually
    // authenticated TLS with this SEPP's own certificate and a configured CA,
    // never cleartext and never the public web roots. Checked before anything
    // listens or dials.
    let peer_tls = n32_peer_client_tls(
        nextgcore_sbi::security::SbiProfile::resolve(),
        &args.peer_sepp,
        &n32_tls,
        &nextgcore_sbi::security::TlsPaths::from_env(),
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    let peer_tls_opt = peer_tls.as_ref().or(n32_tls_opt);
    if peer_tls_opt.is_some_and(|tls| tls.revocation.is_off()) {
        log::warn!(
            "N32: the certificates of peer SEPPs are not checked for revocation, which TS 33.310 \
             §5.2.2.2 requires; set --n32-crl or --n32-crl-host"
        );
    }
    // #1870 (R26 on #1881): the n32f-error report and the SBI-side forward dial
    // the peer SEPP with the same TLS as the N32-c handshake: under production
    // this SEPP's own certificate and a configured CA (#1881's
    // `n32_peer_client_tls`, which now applies whether or not a --peer-sepp is
    // given, because a receiving SEPP dials its peers too), else the --tls flags.
    n32_server::set_n32_client_tls(peer_tls_opt.cloned());

    // #1870: where a peer-supplied N32-f target may point, and over what.
    let home_domains: Vec<String> = sepp_self()
        .read()
        .map(|c| {
            c.serving_plmn_ids
                .iter()
                .map(n32_server::home_network_domain)
                .collect()
        })
        .unwrap_or_default();
    let forward_policy = n32_server::N32fForwardPolicy::new(
        nextgcore_sbi::security::SbiProfile::resolve(),
        home_domains,
        args.n32f_target_allow.clone(),
    )
    .with_allowed_ports(args.n32f_target_port.clone())
    .with_scps(&args.scp)
    .map_err(|e| anyhow::anyhow!(e))?;
    forward_policy
        .check_files()
        .map_err(|e| anyhow::anyhow!(e))?;
    if forward_policy.profile.is_production() {
        log::info!(
            "N32-f forwarding: production SBI profile, https targets only, under {:?} or in \
             --n32f-target-allow {:?}; CA={} client certificate={}",
            forward_policy.home_domains,
            forward_policy.allowed_targets,
            forward_policy.tls.ca_cert,
            forward_policy.tls.client_cert.as_deref().unwrap_or("NONE"),
        );
        if forward_policy.home_domains.is_empty() && forward_policy.allowed_targets.is_empty() {
            log::warn!(
                "N32-f forwarding: no --serving-plmn and no --n32f-target-allow, so every \
                 reconstructed N32-f request will be refused"
            );
        }
    } else {
        log::warn!(
            "N32-f forwarding: dev SBI profile, any peer-supplied target is dialled over its \
             own scheme"
        );
    }
    n32_server::set_n32f_forward_policy(forward_policy);

    // Before anything listens or dials: a peer SEPP may start the handshake
    // itself, and its requests go to the configured address then too.
    let peers = configure_peers(&args.peer_sepp).map_err(|e| anyhow::anyhow!(e))?;

    // Start the consumer-facing SBI server (C8): home-PLMN NFs send outbound
    // roaming requests here; the handler runs the forwarding pipeline through
    // the selected peer SEPP over N32-f.
    // #1795: the listener follows the SBI security profile.
    let sbi_profile = nextgcore_sbi::security::SbiProfile::resolve();
    let sbi_config = n32_server::sbi_server_config(
        &args.sbi_addr,
        args.sbi_port,
        n32_tls_opt,
        sbi_profile,
        &nextgcore_sbi::security::SbiSecurityPolicy::for_profile(sbi_profile),
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    if args.n32_addr.is_some() && args.n32_port.is_some() {
        n32_server::check_n32_transport(sbi_profile, n32_tls_opt)
            .map_err(|e| anyhow::anyhow!(e))?;
    }
    let sbi_server = n32_server::start_sbi_server(sbi_config)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    // #1308: loopback by default; say which setting opens it to remote peers.
    if let Ok(addr) = nextgcore_core::sockaddr::parse_listen_addr(&args.sbi_addr, args.sbi_port) {
        nextgcore_core::sockaddr::warn_if_loopback_listener("SBI", &addr, "--sbi-addr");
    }
    log::info!(
        "SBI server listening on {}:{}",
        args.sbi_addr,
        args.sbi_port
    );

    // Start the N32 listener (N32-c handshake + N32-f forwarding endpoints)
    rate_limit::set_limits(args.n32c_rate_limit, args.n32f_rate_limit);
    let mut n32_listener = None;
    if let (Some(n32_addr), Some(n32_port)) = (&args.n32_addr, args.n32_port) {
        let server = n32_server::start_n32_listener(n32_addr, n32_port, n32_tls_opt)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        log::info!(
            "N32 interface listening on {n32_addr}:{n32_port}; messages per second and peer \
             SEPP, and for all: N32-c {}, N32-f {} (0: no limit)",
            args.n32c_rate_limit,
            args.n32f_rate_limit
        );
        n32_listener = Some(server);
    }

    // Prometheus `/metrics`, on NEXTGCORE_METRICS_BIND (loopback by default) and
    // SEPP_METRICS_PORT (9090).
    let _metrics = nextgcore_metrics::nf::serve_nf_metrics(
        "SEPP",
        "SEPP_METRICS_PORT",
        Arc::new(peer_link::render_prometheus),
    )
    .await;

    // Initiate the N32-c handshake towards configured peer SEPPs
    // and start another one whenever the peer needs it.
    let peer_links: Vec<_> = peers
        .iter()
        .map(|(fqdn, api_root)| {
            tokio::spawn(peer_link::keep_established(
                fqdn.to_string(),
                api_root.to_string(),
                peer_tls_opt.cloned(),
            ))
        })
        .collect();

    log::info!("NextGCore SEPP ready");

    // Main event loop (async)
    run_event_loop_async(&mut sepp_sm, shutdown).await?;

    // Graceful shutdown: first the consumer-facing SBI server, so that no request needs the
    // N32-f contexts any more.
    log::info!("Shutting down...");
    let _ = sbi_server.stop().await;
    log::info!("SBI server closed");
    peer_link::end(peer_links, n32_listener.take()).await;
    sepp_sbi_close();

    // Cleanup state machine
    sepp_sm.fini();
    log::info!("SEPP state machine finalized");

    // Cleanup context
    sepp_context_final();
    log::info!("SEPP context finalized");

    log::info!("NextGCore SEPP stopped");
    Ok(())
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

/// Async main event loop with timer integration
async fn run_event_loop_async(
    sepp_sm: &mut SeppSmContext,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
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
                "SEPP timer expired: id={} type={:?} data={:?}",
                entry.id,
                entry.timer_type,
                entry.data
            );

            // Create timer event and dispatch to state machine
            let mut event = SeppEvent::sbi_timer(entry.timer_type);
            if let Some(ref nf_id) = entry.data {
                event = event.with_nf_instance(nf_id.clone());
            }

            sepp_sm.dispatch(&mut event);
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
mod lab_flag_tests_1848 {
    use super::{n32_peer_client_tls, refuse_lab_flags_under_production};
    use crate::n32_server::N32TlsConfig;
    use nextgcore_sbi::security::{SbiProfile, TlsPaths};

    fn files() -> (std::path::PathBuf, TlsPaths) {
        let dir = crate::test_dir::test_dir("seppd-1848");
        let file = |n: &str| {
            let p = dir.join(n);
            std::fs::write(&p, "pem").unwrap();
            p.display().to_string()
        };
        let paths = TlsPaths {
            cert: file("server.crt"),
            key: file("server.key"),
            ca_cert: file("profile-ca.crt"),
            client_cert: Some(file("profile-client.crt")),
            client_key: Some(file("profile-client.key")),
        };
        (dir, paths)
    }

    /// N32 settings with revocation lists, which production needs.
    fn with_lists(dir: &std::path::Path) -> N32TlsConfig {
        let list = dir.join("peers.crl");
        std::fs::write(&list, "crl").unwrap();
        N32TlsConfig {
            revocation: lists_at(&list),
            ..Default::default()
        }
    }

    fn lists_at(path: &std::path::Path) -> nextgcore_sbi::revocation::Revocation {
        nextgcore_sbi::revocation::Revocation {
            path: Some(path.display().to_string()),
            lenient: false,
            fetcher: None,
        }
    }

    /// #3340, TS 33.310 §5.2.2.2: production has no N32 without a revocation check,
    /// with a configured peer and without one. A file and a directory will do.
    #[test]
    fn production_needs_the_revocation_lists_3340() {
        let (dir, paths) = files();
        let peer = vec!["sepp.peer.example=https://10.0.0.9:443".to_string()];
        let tls = |peers: &[String], given: &N32TlsConfig, profile| {
            n32_peer_client_tls(profile, peers, given, &paths)
        };
        let without = N32TlsConfig::default();
        for peers in [&[][..], &peer[..]] {
            let err = tls(peers, &without, SbiProfile::Production)
                .expect_err("no N32 without a revocation check");
            assert!(err.contains("--n32-crl"), "{err}");
            assert!(tls(peers, &without, SbiProfile::Dev).unwrap().is_none());
        }
        let mut given = with_lists(&dir);
        for path in [dir.join("peers.crl"), dir.clone()] {
            given.revocation = lists_at(&path);
            let used = tls(&peer, &given, SbiProfile::Production).unwrap().unwrap();
            assert_eq!(used.revocation, given.revocation);
        }
        // #3456: or the hosts that they are fetched from.
        let fetcher = nextgcore_sbi::crl_fetch::CrlFetcher::new(&["crl.peer.example"]).unwrap();
        (given.revocation.path, given.revocation.fetcher) = (None, Some(fetcher));
        let used = tls(&peer, &given, SbiProfile::Production).unwrap().unwrap();
        assert_eq!(used.revocation, given.revocation);
        given.revocation = lists_at(&dir.join("absent.crl"));
        let err = tls(&peer, &given, SbiProfile::Production).expect_err("no such file");
        assert!(err.contains("absent.crl do not exist"), "{err}");
        // #3991: a missing file is named, and how to run a lab.
        given.client_cert = Some(dir.join("absent.crt").display().to_string());
        let err = tls(&peer, &given, SbiProfile::Production).expect_err("no such file");
        assert!(err.contains("absent.crt does not exist"), "{err}");
        assert!(err.contains("NEXTGCORE_SBI_PROFILE=dev"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1870: with no `--peer-sepp` (a receiving SEPP), production still
    /// yields the SEPP's own client certificate and the profile CA, which the
    /// n32f-error report and the SBI-side forward are dialled with.
    #[test]
    fn production_peer_tls_applies_without_a_configured_peer_1870() {
        let (dir, paths) = files();
        let tls = n32_peer_client_tls(SbiProfile::Production, &[], &with_lists(&dir), &paths)
            .expect("files exist")
            .expect("production always has peer TLS");
        assert_eq!(tls.client_cert, paths.client_cert);
        assert_eq!(tls.ca_cert.as_deref(), Some(paths.ca_cert.as_str()));
        assert!(
            n32_peer_client_tls(SbiProfile::Dev, &[], &with_lists(&dir), &paths)
                .unwrap()
                .is_none()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// REVERT-VERIFIED: with the scheme check removed, an `http` peer is
    /// admitted under production and the first assertion fails.
    #[test]
    fn production_refuses_a_cleartext_peer_sepp_1848() {
        let (dir, paths) = files();
        let peers = vec!["sepp.peer.example=http://10.0.0.9:7777".to_string()];
        let err = n32_peer_client_tls(SbiProfile::Production, &peers, &with_lists(&dir), &paths)
            .expect_err("no cleartext N32 under production");
        assert!(err.contains("is not https"), "{err}");
        assert!(
            n32_peer_client_tls(SbiProfile::Dev, &peers, &with_lists(&dir), &paths)
                .unwrap()
                .is_none(),
            "dev dials as before"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// REVERT-VERIFIED: with the profile defaults not filled in, the client
    /// certificate is `None` and the first assertion fails; with the file
    /// check removed, a missing CA is admitted.
    #[test]
    fn production_dials_peers_with_its_own_certificate_and_a_configured_ca_1848() {
        let (dir, paths) = files();
        let peers = vec!["sepp.peer.example=https://10.0.0.9:443".to_string()];
        let tls = n32_peer_client_tls(SbiProfile::Production, &peers, &with_lists(&dir), &paths)
            .unwrap()
            .expect("production dials with TLS whatever --tls says");
        assert_eq!(
            tls.client_cert, paths.client_cert,
            "the SEPP's own certificate"
        );
        assert_eq!(tls.client_key, paths.client_key);
        assert_eq!(
            tls.ca_cert.as_deref(),
            Some(paths.ca_cert.as_str()),
            "a configured CA, so never the public web roots"
        );

        // Explicit N32 material wins over the profile's.
        let n32_ca = dir.join("inter-plmn-ca.crt");
        std::fs::write(&n32_ca, "pem").unwrap();
        let given = N32TlsConfig {
            ca_cert: Some(n32_ca.display().to_string()),
            ..with_lists(&dir)
        };
        let tls = n32_peer_client_tls(SbiProfile::Production, &peers, &given, &paths)
            .unwrap()
            .unwrap();
        assert_eq!(tls.ca_cert, given.ca_cert);

        // A missing file is named.
        let absent = TlsPaths {
            ca_cert: dir.join("absent-ca.crt").display().to_string(),
            ..paths.clone()
        };
        let err = n32_peer_client_tls(SbiProfile::Production, &peers, &with_lists(&dir), &absent)
            .expect_err("a missing CA is refused");
        assert!(err.contains("absent-ca.crt"), "{err}");
        let no_client = TlsPaths {
            client_cert: None,
            ..paths.clone()
        };
        let err = n32_peer_client_tls(
            SbiProfile::Production,
            &peers,
            &with_lists(&dir),
            &no_client,
        )
        .expect_err("no client certificate is refused");
        assert!(err.contains("client certificate"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// REVERT-VERIFIED: with the production check short-circuited to `Ok(())`,
    /// both flags start under production and the first assertion fails.
    #[test]
    fn production_refuses_the_lab_flags_1848() {
        let err = refuse_lab_flags_under_production(SbiProfile::Production, true, false, false)
            .expect_err("no N32-c without mutual TLS under production");
        assert!(err.contains("--n32-allow-insecure-no-mtls"), "{err}");
        let err = refuse_lab_flags_under_production(SbiProfile::Production, false, true, false)
            .expect_err("no exporter-less N32-f keys under production");
        assert!(err.contains("--allow-insecure-no-tls"), "{err}");
        let err = refuse_lab_flags_under_production(SbiProfile::Production, true, true, false)
            .expect_err("both");
        assert!(
            err.contains("--n32-allow-insecure-no-mtls") && err.contains("--allow-insecure-no-tls"),
            "both are named: {err}"
        );
        refuse_lab_flags_under_production(SbiProfile::Production, false, false, false)
            .expect("production without the flags starts");
        let err = refuse_lab_flags_under_production(SbiProfile::Production, false, false, true)
            .expect_err("no peer without the revocation check under production");
        assert!(err.contains("--n32-allow-insecure-crl-failure"), "{err}");
        refuse_lab_flags_under_production(SbiProfile::Dev, true, true, true)
            .expect("dev keeps the lab flags");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #2115: `--serving-plmn` takes exactly a 3-digit MCC and a 2-3 digit MNC.
    /// A short MCC used to be parsed as a number and padded (`1:01` served MCC
    /// 001); it is refused now, as is a 4-digit MNC or a non-digit.
    #[test]
    fn serving_plmn_takes_only_ts_23_003_digits_2115() {
        let p = parse_plmn("001:01").expect("2-digit MNC");
        assert_eq!((p.mcc, p.mnc, p.mnc_len), (1, 1, 2));
        let p = parse_plmn("999:070").expect("3-digit MNC");
        assert_eq!((p.mcc, p.mnc, p.mnc_len), (999, 70, 3));
        for (spec, want) in [
            ("1:01", "an MCC is 3 digits"),
            ("0011:01", "an MCC is 3 digits"),
            ("+01:01", "an MCC is 3 digits"),
            ("001:1", "an MNC is 2 or 3 digits"),
            ("001:0700", "an MNC is 2 or 3 digits"),
            ("001:7a", "an MNC is 2 or 3 digits"),
            ("00101", "want mcc:mnc"),
        ] {
            let err = parse_plmn(spec).expect_err(spec);
            assert!(err.contains(want), "{spec}: {err}");
        }
    }

    fn peers(args: &[&str]) -> Args {
        let mut line = vec!["nextgcore-seppd"];
        line.extend(args);
        Args::try_parse_from(line).expect("command line")
    }

    #[test]
    fn peer_plmn_is_fqdn_and_ts_23_003_digits() {
        let args = peers(&["--peer-plmn", "SEPP.b.example.=001:01"]);
        assert_eq!(
            args.peer_plmn,
            [("sepp.b.example".to_string(), PlmnId::new(1, 1, 2))]
        );
        for (spec, want) in [
            ("sepp.b.example", "want fqdn=mcc:mnc"),
            ("sepp.b.example=00101", "want fqdn=mcc:mnc"),
            ("=001:01", "want fqdn=mcc:mnc"),
            ("sepp.b.example=1:01", "an MCC is 3 digits"),
            ("sepp.b.example=001:1", "an MNC is 2 or 3 digits"),
        ] {
            let err = Args::try_parse_from(["nextgcore-seppd", "--peer-plmn", spec])
                .expect_err(spec)
                .to_string();
            assert!(err.contains(want), "{spec}: {err}");
        }
    }

    #[test]
    fn originating_plmn_is_a_serving_plmn() {
        let args = peers(&["--serving-plmn=999:70", "--originating-plmn=999:70"]);
        let originating = args.originating_plmn.as_ref();
        check_originating_plmn(&args.serving_plmn, originating).expect("a serving PLMN");
        let err = check_originating_plmn(&[PlmnId::new(1, 1, 2)], originating).unwrap_err();
        assert!(err.contains("999-70 is not a --serving-plmn"), "{err}");
        assert!(
            Args::try_parse_from(["nextgcore-seppd", "--originating-plmn", "999:7"]).is_err(),
            "digits as --serving-plmn"
        );
    }

    /// The warning says which requests will be refused and which flag fixes it,
    /// and there is none when the originating PLMN is known.
    #[test]
    fn an_unknown_originating_plmn_is_warned_about_at_startup() {
        let (one, two) = (PlmnId::new(999, 70, 2), PlmnId::new(999, 71, 2));
        let both = [one.clone(), two];
        assert_eq!(unknown_originating_plmn(&both[..1], None), None);
        assert_eq!(unknown_originating_plmn(&both, Some(&one)), None);
        let none = unknown_originating_plmn(&[], None).expect("no serving PLMN");
        assert!(none.contains("every request of a home NF"), "{none}");
        assert!(none.ends_with("Give --serving-plmn <mcc>:<mnc>"), "{none}");
        let several = unknown_originating_plmn(&both, None).expect("several");
        assert!(
            several.contains("without 3gpp-Sbi-Originating-Network-Id"),
            "{several}"
        );
        assert!(several.contains("Give --originating-plmn"), "{several}");
        for warning in [none, several] {
            assert!(warning.contains("500 SYSTEM_FAILURE"), "{warning}");
        }
    }

    /// Production does not start with a dialled peer whose PLMN IDs are not
    /// configured, and names every such peer; dev starts.
    #[test]
    fn production_needs_the_plmns_of_every_dialled_peer() {
        use nextgcore_sbi::security::SbiProfile;
        let args = peers(&[
            "--peer-sepp=sepp.a.example=https://sepp.a.example",
            "--peer-sepp=SEPP.b.example=https://sepp.b.example",
            "--peer-sepp=sepp.c.example=https://sepp.c.example",
            "--peer-plmn=sepp.b.example=001:01",
        ]);
        let policy = peer_policy::PeerPolicy::new(&args.peer_plmn, &[]).unwrap();
        let err =
            check_dialled_peers(SbiProfile::Production, &args.peer_sepp, &policy).unwrap_err();
        assert!(err.contains("sepp.a.example, sepp.c.example."), "{err}");
        assert!(!err.contains("SEPP.b.example"), "{err}");
        check_dialled_peers(SbiProfile::Dev, &args.peer_sepp, &policy).expect("dev starts");
        check_dialled_peers(SbiProfile::Production, &args.peer_sepp[1..2], &policy)
            .expect("a configured peer starts");
    }

    /// #2115 (R41 on #2127): a malformed `--serving-plmn` fails the command
    /// line, naming the rule, instead of being dropped with a WARN; well-formed
    /// ones reach `Args` parsed.
    ///
    /// REVERT-VERIFIED: with the flag back to `Vec<String>` and no
    /// `value_parser`, `1:01` parses and the `unwrap_err` panics.
    #[test]
    fn a_malformed_serving_plmn_fails_the_command_line_2115() {
        let err = Args::try_parse_from(["nextgcore-seppd", "--serving-plmn", "1:01"])
            .unwrap_err()
            .to_string();
        assert!(err.contains("an MCC is 3 digits"), "{err}");
        let args = Args::try_parse_from([
            "nextgcore-seppd",
            "--serving-plmn",
            "001:01",
            "--serving-plmn",
            "999:070",
        ])
        .expect("well-formed");
        let plmns: Vec<(u16, u16, u8)> = args
            .serving_plmn
            .iter()
            .map(|p| (p.mcc, p.mnc, p.mnc_len))
            .collect();
        assert_eq!(plmns, [(1, 1, 2), (999, 70, 3)]);
    }

    #[test]
    fn test_args_default() {
        let args = Args::parse_from(["nextgcore-seppd"]);
        assert_eq!(args.config, "/etc/nextgcore/sepp.yaml");
        assert_eq!(args.log_level, None);
        assert_eq!(args.sbi_addr, "127.0.0.1");
        assert_eq!(args.sbi_port, 7777);
        assert!(!args.tls);
        assert_eq!(args.max_node, 16);
        assert_eq!(args.max_assoc, 8192);
    }

    #[test]
    fn test_args_custom() {
        let args = Args::parse_from([
            "nextgcore-seppd",
            "-c",
            "/custom/sepp.yaml",
            "-e",
            "debug",
            "--sbi-addr",
            "0.0.0.0",
            "--sbi-port",
            "8080",
            "--sender",
            "sepp.example.com",
            "--max-node",
            "32",
            "--max-assoc",
            "16384",
        ]);
        assert_eq!(args.config, "/custom/sepp.yaml");
        assert_eq!(args.log_level.as_deref(), Some("debug"));
        assert_eq!(args.sbi_addr, "0.0.0.0");
        assert_eq!(args.sbi_port, 8080);
        assert_eq!(args.sender, Some("sepp.example.com".to_string()));
        assert_eq!(args.max_node, 32);
        assert_eq!(args.max_assoc, 16384);
    }

    #[test]
    fn test_args_tls() {
        let args = Args::parse_from([
            "nextgcore-seppd",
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
    fn test_args_n32() {
        let args = Args::parse_from([
            "nextgcore-seppd",
            "--n32-addr",
            "192.168.1.1",
            "--n32-port",
            "7778",
        ]);
        assert_eq!(args.n32_addr, Some("192.168.1.1".to_string()));
        assert_eq!(args.n32_port, Some(7778));
    }

    /// #2954: the options of topology hiding go together, and an error names the one that
    /// is wrong.
    #[test]
    fn topology_hiding_needs_all_its_options_2954() {
        let parse =
            |rest: &[&str]| Args::try_parse_from(["nextgcore-seppd"].iter().chain(rest).copied());
        let dir = test_dir::test_dir("seppd-hiding-2954");
        let (key, short) = (dir.join("key"), dir.join("short"));
        std::fs::write(&key, [b'k'; 32]).unwrap();
        std::fs::write(&short, b"k").unwrap();
        let (key, short) = (key.to_str().unwrap(), short.to_str().unwrap());

        assert!(topology_hiding(&parse(&[]).unwrap()).unwrap().is_none());
        assert!(parse(&["--hide-domain", "core.example"]).is_err());
        assert!(parse(&["--hide-network", "10.0.0.0/8"]).is_err());

        let plmn = ["--serving-plmn", "999:70"];
        let hide = ["--hide-domain", "core.example"];
        let with_key = |path| ["--topology-hiding-key", path];
        for (args, wrong) in [
            ([&plmn[..], &with_key(key)].concat(), "--hide-domain"),
            ([&hide[..], &with_key(key)].concat(), "--serving-plmn"),
            (
                [&plmn[..], &hide, &with_key("a-key-and-no-path")].concat(),
                "--topology-hiding-key: the file cannot be read",
            ),
            (
                [&plmn[..], &hide, &with_key(short)].concat(),
                "--topology-hiding-key",
            ),
        ] {
            let error = topology_hiding(&parse(&args).unwrap()).unwrap_err();
            assert!(error.contains(wrong), "{error}");
            assert!(!error.contains("a-key-and-no-path"), "{error}");
        }
        let args = parse(&[&plmn[..], &hide, &with_key(key)].concat()).unwrap();
        let hiding = topology_hiding(&args).unwrap().expect("on");
        assert_eq!(hiding.suffix(), "hidden.5gc.mnc070.mcc999.3gppnetwork.org");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
