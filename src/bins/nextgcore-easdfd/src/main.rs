//! NextGCore EASDF — Edge Application Server Discovery Function
//! (TS 23.548 §6.2; service API TS 29.556).
//!
//! Phase 1 (issue #21): a control-plane EASDF that registers with the NRF
//! as `nfType: EASDF` advertising `neasdf-dnscontext`, and serves:
//!
//! - **Neasdf_DNSContext** (TS 29.556): `POST /neasdf-dnscontext/v1/dns-contexts`, and
//!   `PUT`, `PATCH` and `DELETE /neasdf-dnscontext/v1/dns-contexts/{ctxId}`. See
//!   [`dns_rules`] for the rules that are served. The body of earlier releases is still
//!   accepted (#3326).
//! - **Edge DNS resolution** over SBI:
//!   `GET /neasdf-dnscontext/v1/dns-queries?fqdn=<name>` answers from a
//!   static FQDN → EAS-address map loaded from the YAML config; a miss
//!   either reports the configured upstream DNS server (`FORWARD`) or a
//!   404 (`FQDN_NOT_FOUND`).
//! - **Edge DNS resolution over UDP/53** (#276, `dns-udp` cargo feature, off
//!   by default): the transport a UE or stub resolver actually speaks. The
//!   query is decoded by [`dns_wire`] (RFC 1035 + EDNS(0)), scoped to a PDU
//!   session by the query's **source address**, answered with `A`/`AAAA`
//!   records, forwarded verbatim to the configured upstream on a miss, or
//!   answered `NXDOMAIN` when no upstream is configured. See `dns_udp` for
//!   why this half is a cargo feature while the codec is not. The same address and
//!   port serve TCP, for the answers that do not fit into a datagram (#3055).
//!
//! Off by default: the NF exits immediately unless enabled via `--enabled`
//! or `easdf.enabled: true` in the YAML config (and, like every NF binary,
//! it is inert unless deployed).
//!
//! Distinct from `nextgcore-eesd`: the EES is the SA6 application-layer
//! Edge Enabler Server of TS 23.558, not this 5GC NF.
//!
//! Deferred per issue #21 (follow-ups): SMF UL-CL / branching-point
//! insertion, PCF traffic-influence rules, and latency-aware UPF/PSA
//! selection. (DNS message-handling-rule enforcement landed in #114; the
//! UDP/53 listener in #276.)

use anyhow::{Context, Result};
use clap::Parser;
use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::context::SbiContext;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::owner_binding;
use nextgcore_sbi::server::{
    send_bad_request, send_error, send_internal_error, send_method_not_allowed, send_not_found,
    SbiServer, SbiServerConfig,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

mod context;
mod data_network;
mod dns_buffer;
mod dns_ecs;
#[cfg(feature = "dns-udp")]
mod dns_limits;
mod dns_report;
mod dns_rules;
use dns_rules::base_patterns;
#[cfg(feature = "dns-udp")]
mod dns_tcp;
#[cfg(feature = "dns-udp")]
mod dns_tls;
#[cfg(feature = "dns-udp")]
mod dns_udp;
mod dns_wire;
mod metrics;
mod smf_watch;

pub use context::*;

/// NextGCore EASDF - Edge Application Server Discovery Function
#[derive(Parser, Debug)]
#[command(name = "nextgcore-easdfd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core Edge Application Server Discovery Function (TS 23.548)", long_about = None)]
struct Args {
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/easdf.yaml")]
    config: String,

    #[arg(short = 'l', long)]
    log_file: Option<String>,

    #[arg(short = 'e', long)]
    log_level: Option<String>,

    #[arg(short = 'm', long)]
    no_color: bool,

    #[arg(long, default_value = nextgcore_core::sockaddr::DEFAULT_LISTEN_HOST)]
    sbi_addr: String,

    #[arg(long, default_value = "7818")]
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

    /// NF instance ID
    #[arg(long)]
    nf_instance_id: Option<String>,

    /// Off-by-default toggle (issue #21 acceptance): the EASDF starts only
    /// when this flag or `easdf.enabled: true` in the YAML config is set.
    #[arg(long, default_value = "false")]
    enabled: bool,

    /// Maximum stored Neasdf_DNSContext resources.
    #[arg(long, default_value = "4096")]
    max_dns_contexts: usize,

    /// Bind address for the DNS/UDP listener (#276, `dns-udp` feature).
    #[cfg(feature = "dns-udp")]
    #[arg(long, default_value = nextgcore_core::sockaddr::DEFAULT_LISTEN_HOST)]
    dns_udp_addr: String,

    /// Bind port for the DNS/UDP listener. 53 needs `CAP_NET_BIND_SERVICE`;
    /// override it to run the plane on an unprivileged port behind a redirect.
    #[cfg(feature = "dns-udp")]
    #[arg(long, default_value = "53")]
    dns_udp_port: u16,
}

// ─── YAML config (local serde structs, nssfd pattern) ───────────────────────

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
}

#[derive(Debug, Default, Deserialize)]
struct SbiYaml {
    server: Option<Vec<SbiServerYaml>>,
    client: Option<SbiClientYaml>,
}

#[derive(Debug, Default, Deserialize)]
struct EasMapEntryYaml {
    fqdn: String,
    addresses: Vec<String>,
}

/// One DNS listener of a data network (#3051).
#[cfg(feature = "dns-udp")]
#[derive(Debug, Deserialize)]
struct DnsListenerYaml {
    address: String,
    port: Option<u16>,
    dnn: Option<String>,
    s_nssai: Option<SnssaiYaml>,
}

#[cfg(feature = "dns-udp")]
#[derive(Debug, Deserialize)]
struct SnssaiYaml {
    sst: u8,
    sd: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct DnsYaml {
    /// "forward" (report `upstream` on a miss) or "nxdomain" (default).
    miss_action: Option<String>,
    upstream: Option<String>,
    /// #3326: where a UE reaches the DNS listener that has no address of its own, such as one
    /// on `0.0.0.0`.
    advertise_addresses: Option<Vec<std::net::IpAddr>>,
    /// How long a DNS answer waits for the report to the SMF (#3048).
    report_wait_ms: Option<u64>,
    /// How long a DNS message that a rule holds waits for the SMF (#3330).
    buffer_wait_ms: Option<u64>,
    /// How long an SMF is unknown to the NRF before its DNS contexts are removed (#3049).
    smf_lost_grace_s: Option<u64>,
    /// DNS/UDP listener overrides (#276). Present only with the `dns-udp`
    /// feature; on a default build these keys are simply ignored, since the
    /// config structs do not deny unknown fields.
    #[cfg(feature = "dns-udp")]
    udp_address: Option<String>,
    #[cfg(feature = "dns-udp")]
    udp_port: Option<u16>,
    /// A listener for each data network (#3051), instead of `udp_address` and `udp_port`.
    #[cfg(feature = "dns-udp")]
    listeners: Option<Vec<DnsListenerYaml>>,
    /// The networks that may ask, beside the UEs with a DNS context (#3047).
    #[cfg(feature = "dns-udp")]
    allowed_sources: Option<Vec<String>>,
    /// The limits on queries in progress (#3047).
    #[cfg(feature = "dns-udp")]
    max_queries: Option<usize>,
    #[cfg(feature = "dns-udp")]
    max_queries_per_source: Option<usize>,
    #[cfg(feature = "dns-udp")]
    max_forwards: Option<usize>,
    /// The limits on open TCP connections (#3055).
    #[cfg(feature = "dns-udp")]
    max_tcp_connections: Option<usize>,
    #[cfg(feature = "dns-udp")]
    max_tcp_connections_per_source: Option<usize>,
    /// DNS over TLS (#3054).
    #[cfg(feature = "dns-udp")]
    tls: Option<DnsTlsYaml>,
}

/// DNS over TLS, on the addresses of the DNS listeners (#3054).
#[cfg(feature = "dns-udp")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsTlsYaml {
    cert: String,
    key: String,
    port: Option<u16>,
    /// The name in the certificate, for the SMF to tell to the UE (#3326).
    server_name: Option<String>,
    /// No listener for unprotected queries.
    #[serde(default)]
    only: bool,
}

/// Who may ask the DNS listener, and how much.
#[cfg(feature = "dns-udp")]
struct DnsAccess {
    sources: dns_limits::SourcePolicy,
    limits: Arc<dns_limits::QueryLimits>,
    connections: Arc<dns_limits::QueryLimits>,
}

/// The limits and the source rule of the DNS listener (#3047). A value that cannot be
/// used is a startup error: a listener that serves more, or less, than the configuration
/// says must not start.
#[cfg(feature = "dns-udp")]
fn dns_access(
    dns: Option<&DnsYaml>,
    profile: nextgcore_sbi::security::SbiProfile,
) -> Result<DnsAccess> {
    let limit = |name: &str, value: Option<usize>, default: usize| match value {
        Some(0) => Err(anyhow::anyhow!("easdf.dns.{name} must be at least 1")),
        Some(n) if n > tokio::sync::Semaphore::MAX_PERMITS => {
            Err(anyhow::anyhow!("easdf.dns.{name} is too large"))
        }
        value => Ok(value.unwrap_or(default)),
    };
    let limits = dns_limits::QueryLimits::new(
        limit(
            "max_queries",
            dns.and_then(|d| d.max_queries),
            dns_limits::DEFAULT_MAX_QUERIES,
        )?,
        limit(
            "max_queries_per_source",
            dns.and_then(|d| d.max_queries_per_source),
            dns_limits::DEFAULT_MAX_QUERIES_PER_SOURCE,
        )?,
        limit(
            "max_forwards",
            dns.and_then(|d| d.max_forwards),
            dns_limits::DEFAULT_MAX_FORWARDS,
        )?,
    );
    let connections = dns_limits::QueryLimits::new(
        limit(
            "max_tcp_connections",
            dns.and_then(|d| d.max_tcp_connections),
            dns_tcp::DEFAULT_MAX_CONNECTIONS,
        )?,
        limit(
            "max_tcp_connections_per_source",
            dns.and_then(|d| d.max_tcp_connections_per_source),
            dns_tcp::DEFAULT_MAX_CONNECTIONS_PER_SOURCE,
        )?,
        0,
    );
    let networks = dns
        .and_then(|d| d.allowed_sources.as_deref())
        .unwrap_or_default()
        .iter()
        .map(|raw| raw.parse())
        .collect::<Result<Vec<dns_limits::Network>, String>>()
        .map_err(|e| anyhow::anyhow!("easdf.dns.allowed_sources: {e}"))?;
    let open = networks.is_empty() && !profile.is_production();
    Ok(DnsAccess {
        sources: dns_limits::SourcePolicy { networks, open },
        limits,
        connections,
    })
}

#[derive(Debug, Default, Deserialize)]
struct EasdfSection {
    enabled: Option<bool>,
    sbi: Option<SbiYaml>,
    eas_map: Option<Vec<EasMapEntryYaml>>,
    dns: Option<DnsYaml>,
}

#[derive(Debug, Default, Deserialize)]
struct EasdfYaml {
    easdf: Option<EasdfSection>,
}

/// DNS over TLS as configured (#3054).
#[cfg(feature = "dns-udp")]
struct DnsOverTls {
    acceptor: tokio_rustls::TlsAcceptor,
    port: u16,
    only: bool,
    /// The `dnsSecurityInfo` for the SMF.
    security_info: Vec<String>,
}

/// `easdf.dns.tls`. A certificate or key that cannot be used is a startup error.
#[cfg(feature = "dns-udp")]
fn dns_over_tls(dns: Option<&DnsYaml>) -> Result<Option<DnsOverTls>> {
    let Some(tls) = dns.and_then(|d| d.tls.as_ref()) else {
        return Ok(None);
    };
    let acceptor = dns_tls::acceptor(&tls.cert, &tls.key)
        .map_err(|e| anyhow::anyhow!("easdf.dns.tls: {e}"))?;
    let port = tls.port.unwrap_or(dns_tls::DEFAULT_PORT);
    let security_info = dns_tls::security_info(port, tls.server_name.as_deref())
        .map_err(|e| anyhow::anyhow!("easdf.dns.tls: {e}"))?;
    Ok(Some(DnsOverTls {
        acceptor,
        port,
        security_info,
        only: tls.only,
    }))
}

/// The DNS listeners to open: those of `easdf.dns.listeners`, else the one of `udp_address` and
/// `udp_port` (or of the command line) for every data network.
#[cfg(feature = "dns-udp")]
fn dns_listeners(
    dns: Option<&DnsYaml>,
    default_address: &str,
    default_port: u16,
) -> Result<Vec<(SocketAddr, data_network::DataNetwork)>> {
    let parse = |address: &str, port| {
        nextgcore_core::sockaddr::parse_listen_addr(address, port)
            .context("Invalid DNS/UDP bind address")
    };
    let port = dns.and_then(|d| d.udp_port).unwrap_or(default_port);
    let configured = dns.and_then(|d| d.listeners.as_deref()).unwrap_or_default();
    if configured.is_empty() {
        let address = dns.and_then(|d| d.udp_address.as_deref());
        let bind = parse(address.unwrap_or(default_address), port)?;
        return Ok(vec![(bind, Default::default())]);
    }
    configured
        .iter()
        .map(|l| {
            let s_nssai = l.s_nssai.as_ref().map(|s| (s.sst, s.sd.as_deref()));
            let network =
                data_network::DataNetwork::new(l.dnn.as_deref(), s_nssai).with_context(|| {
                    format!(
                        "easdf.dns.listeners: {}: dnn must not be empty, and sd is six \
                         hexadecimal digits",
                        l.address
                    )
                })?;
            Ok((parse(&l.address, l.port.unwrap_or(port))?, network))
        })
        .collect()
}

/// The addresses at which a UE reaches `listener`: its own, or the `advertised` ones for a
/// wildcard address. A loopback address says nothing to a UE.
fn ue_side_addresses(
    listener: &SocketAddr,
    advertised: &[std::net::IpAddr],
) -> Vec<std::net::IpAddr> {
    let ip = listener.ip().to_canonical();
    if ip.is_unspecified() {
        advertised.to_vec()
    } else if ip.is_loopback() {
        Vec::new()
    } else {
        vec![ip]
    }
}

/// The `easdfInfoList` of the NF profile (TS 29.510 §6.1.6.2.77): for each listener its
/// address, for the SMF to give to the UE as DNS server (#3059), its data network, and TLS.
#[cfg(feature = "dns-udp")]
fn easdf_info_list(
    listeners: &[(SocketAddr, data_network::DataNetwork)],
    advertised: &[std::net::IpAddr],
    tls: bool,
) -> Option<serde_json::Value> {
    let mut list = serde_json::Map::new();
    for (address, network) in listeners {
        let mut info = serde_json::Map::new();
        let reached = ue_side_addresses(address, advertised);
        if !reached.is_empty() {
            let kind = |ip: &std::net::IpAddr| if ip.is_ipv4() { "ipv4Addr" } else { "ipv6Addr" };
            let list = reached.iter().map(|ip| serde_json::json!({ kind(ip): ip }));
            info.insert("easdfN6IpAddressList".into(), list.collect());
        }
        if tls {
            info.insert("dnsSecurityProtocols".into(), serde_json::json!(["TLS"]));
        }
        match network.info_items() {
            Ok(Some(items)) => {
                info.insert("sNssaiEasdfInfoList".into(), items);
            }
            Ok(None) => {}
            Err(why) => {
                log::warn!("DNS listener {address} is not in the NF profile: {why}");
                continue;
            }
        }
        // Also without anything to say: it is for every data network, and the SMF would take
        // the others for all there are (#3060).
        list.insert((list.len() + 1).to_string(), info.into());
    }
    let says_something = |info: &serde_json::Value| info != &serde_json::json!({});
    list.values().any(says_something).then(|| list.into())
}

/// Load the YAML config. Without the file all settings come from CLI flags and defaults. One
/// that cannot be read or parsed is a startup error (#3054): with the defaults instead, the
/// DNS traffic would go unprotected although the file asks for TLS.
fn load_config(path: &str) -> Result<Option<EasdfYaml>> {
    let content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {path}")),
    };
    serde_yaml::from_str(&content).with_context(|| format!("{path} is not a valid configuration"))
}

/// Derive the miss behavior from the YAML `dns` section: `forward` needs an
/// `upstream`; anything else (or nothing) is NXDOMAIN.
fn miss_behavior_from(dns: Option<&DnsYaml>) -> DnsMissBehavior {
    match dns {
        Some(dns) if dns.miss_action.as_deref() == Some("forward") => match &dns.upstream {
            Some(upstream) if !upstream.is_empty() => {
                if parse_dns_server(upstream).is_none() {
                    log::warn!(
                        "dns.upstream '{upstream}' is not an IP address or address:port: a DNS \
                         query it is meant for is answered SERVFAIL"
                    );
                }
                DnsMissBehavior::Forward(upstream.clone())
            }
            _ => {
                log::warn!(
                    "dns.miss_action=forward without dns.upstream; falling back to nxdomain"
                );
                DnsMissBehavior::NxDomain
            }
        },
        _ => DnsMissBehavior::NxDomain,
    }
}

/// Off-by-default toggle resolution (issue #21 acceptance): enabled only
/// when the CLI flag or `easdf.enabled: true` in the YAML says so.
fn resolve_enabled(cli_enabled: bool, yaml_enabled: Option<bool>) -> bool {
    cli_enabled || yaml_enabled.unwrap_or(false)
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

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    init_logging(&nextgcore_core::log::nf_log_level(
        args.log_level.as_deref(),
        Some(&args.config),
    ));
    nextgcore_metrics::otel::log_otel_state();

    let config = load_config(&args.config)?;
    let section = config.as_ref().and_then(|c| c.easdf.as_ref());

    // Issue #21 acceptance: off-by-default toggle.
    let enabled = resolve_enabled(args.enabled, section.and_then(|s| s.enabled));
    if !enabled {
        log::info!(
            "EASDF is disabled (enable with --enabled or easdf.enabled: true in {}); exiting",
            args.config
        );
        return Ok(());
    }

    log::info!("NextGCore EASDF v{}", env!("CARGO_PKG_VERSION"));
    log::info!(
        "Edge Application Server Discovery Function (TS 23.548; Neasdf_DNSContext TS 29.556)"
    );

    easdf_context_init(args.max_dns_contexts);

    // Static FQDN → EAS map + miss behavior from YAML.
    let eas_map: Vec<EasMapEntry> = section
        .and_then(|s| s.eas_map.as_ref())
        .map(|entries| {
            entries
                .iter()
                .map(|e| EasMapEntry {
                    fqdn: e.fqdn.clone(),
                    addresses: e.addresses.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    let miss_behavior = miss_behavior_from(section.and_then(|s| s.dns.as_ref()));
    log::info!(
        "EAS map: {} entr{} loaded; miss behavior: {miss_behavior:?}",
        eas_map.len(),
        if eas_map.len() == 1 { "y" } else { "ies" }
    );
    {
        let ctx = easdf_self();
        if let Ok(mut context) = ctx.write() {
            context.set_dns_config(eas_map, miss_behavior);
            if let Some(ms) = section
                .and_then(|s| s.dns.as_ref())
                .and_then(|d| d.report_wait_ms)
            {
                context.set_report_wait(Duration::from_millis(ms));
            }
            if let Some(ms) = section
                .and_then(|s| s.dns.as_ref())
                .and_then(|d| d.buffer_wait_ms)
            {
                context.set_buffer_wait(Duration::from_millis(ms));
            }
        };
    }

    // YAML sbi.server[0] overrides the CLI bind address (nssfd pattern, so
    // the NRF profile advertises a routable address).
    let (sbi_addr, sbi_port) = {
        let server = section
            .and_then(|s| s.sbi.as_ref())
            .and_then(|s| s.server.as_ref())
            .and_then(|v| v.first());
        (
            server
                .and_then(|s| s.address.clone())
                .unwrap_or_else(|| args.sbi_addr.clone()),
            server.and_then(|s| s.port).unwrap_or(args.sbi_port),
        )
    };
    let nrf_uri = section
        .and_then(|s| s.sbi.as_ref())
        .and_then(|s| s.client.as_ref())
        .and_then(|c| c.nrf.as_ref())
        .and_then(|v| v.first())
        .map(|n| n.uri.clone())
        .unwrap_or_else(|| args.nrf_uri.clone());

    // Issue #187: the flag seeds the shared resolver (so it still wins) and the
    // fallback resolves there rather than minting locally.
    if let Some(id) = args.nf_instance_id.as_deref() {
        nextgcore_sbi::nf_instance_id::seed(id);
    }
    let nf_instance_id =
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Easdf)
            .to_string();

    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone());

    let addr: SocketAddr = nextgcore_core::sockaddr::parse_listen_addr(&sbi_addr, sbi_port)
        .context("Invalid SBI address")?;
    // #1308: loopback by default; say which setting opens it to remote peers.
    nextgcore_core::sockaddr::warn_if_loopback_listener(
        "SBI",
        &addr,
        "--sbi-addr (or easdf.sbi.server[0].address in the config file)",
    );

    // #1677: the listener follows NEXTGCORE_SBI_PROFILE like the core NFs: under
    // `production`, TLS with mTLS and OAuth2 (TS 33.501 §13.1.0, §13.4.1), which
    // is what smfd dials since #1669. `--tls` still turns TLS on under `dev`.
    let sbi_profile = nextgcore_sbi::security::SbiProfile::resolve();
    let tls = args.tls.then(|| {
        (
            args.tls_key
                .clone()
                .unwrap_or_else(|| "/etc/nextgcore/tls/server.key".into()),
            args.tls_cert
                .clone()
                .unwrap_or_else(|| "/etc/nextgcore/tls/server.crt".into()),
        )
    });
    let sbi_server_config = easdf_server_config(
        SbiServerConfig::new(addr),
        tls,
        sbi_profile,
        &nextgcore_sbi::security::SbiSecurityPolicy::for_profile(sbi_profile),
        &nrf_uri,
    )
    .map_err(|e| anyhow::anyhow!("SBI security profile: {e}"))?;
    // The NRF calls (registration, heartbeat) carry an access token for the NRF
    // when the profile asks for OAuth2 (#1665, #1667), as every other NF's do.
    nextgcore_sbi::nrf_tls::set_nrf_oauth2_client(easdf_nrf_oauth2_client(sbi_profile, &nrf_uri));

    // #1791: the NFProfile advertises the scheme this listener serves.
    let sbi_scheme = sbi_server_config.scheme;
    let sbi_server = SbiServer::new(sbi_server_config);
    log::info!("Starting EASDF SBI server on {addr}");
    sbi_server
        .start(easdf_sbi_request_handler)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI server: {e}"))?;

    // #1334: the Prometheus endpoint, on NEXTGCORE_METRICS_BIND (loopback by default)
    // and EASDF_METRICS_PORT (9090).
    let _metrics = nextgcore_metrics::nf::serve_nf_metrics(
        "EASDF",
        "EASDF_METRICS_PORT",
        Arc::new(metrics::render_prometheus),
    )
    .await;

    // #3054: read before the registration, which says that it is there.
    #[cfg(feature = "dns-udp")]
    let dns_tls = dns_over_tls(section.and_then(|s| s.dns.as_ref()))?;
    #[cfg(feature = "dns-udp")]
    let dns_listeners = dns_listeners(
        section.and_then(|s| s.dns.as_ref()),
        &args.dns_udp_addr,
        args.dns_udp_port,
    )?;
    #[cfg(not(feature = "dns-udp"))]
    let dns_listeners = [(
        SocketAddr::from(([0, 0, 0, 0], 53)),
        data_network::DataNetwork::default(),
    )];
    let advertised = section
        .and_then(|s| s.dns.as_ref()?.advertise_addresses.clone())
        .unwrap_or_default();
    if let Ok(mut context) = easdf_self().write() {
        #[cfg(feature = "dns-udp")]
        context.set_info_list(easdf_info_list(
            &dns_listeners,
            &advertised,
            dns_tls.is_some(),
        ));
        #[cfg(feature = "dns-udp")]
        context.set_dns_security(
            dns_tls
                .as_ref()
                .map(|tls| tls.security_info.clone())
                .unwrap_or_default(),
        );
        let addresses = dns_listeners.iter().flat_map(|(listener, network)| {
            let reached = ue_side_addresses(listener, &advertised);
            reached.into_iter().map(|a| (a, network.clone()))
        });
        context.set_dns_addresses(addresses.collect());
    }

    // Register with NRF as nfType EASDF advertising neasdf-dnscontext
    // (registration failure is non-fatal, mirroring nwdafd/nefd).
    let sbi_ctx = nextgcore_sbi::context::global_context();
    sbi_ctx.set_nrf_uri(&nrf_uri).await;
    // #1322: the advertised host, never a wildcard.
    // #1482: a failed attempt is retried in the background, and the heartbeat
    // starts after the one that succeeds.
    match nrf_registration_host(
        &sbi_addr,
        sbi_port,
        args.sbi_advertise.as_deref(),
        std::env::var(nextgcore_core::sockaddr::SBI_ADVERTISE_ENV)
            .ok()
            .as_deref(),
    ) {
        Ok(host) => {
            let id = nf_instance_id.clone();
            nextgcore_sbi::heartbeat::register_or_retry(
                "EASDF",
                Default::default(),
                move || {
                    let (ctx, host, id) = (sbi_ctx.clone(), host.clone(), id.clone());
                    async move {
                        register_with_nrf(ctx, &host, sbi_port, &id, sbi_scheme)
                            .await
                            .map(|()| Some(id))
                    }
                },
                |nf_instance_id| {
                    // PATCH a real NFProfile "/load" gauge each heartbeat: stored DNS
                    // contexts, saturated at 100 (TS 29.510 §5.2.2.3.2).
                    nextgcore_sbi::heartbeat::spawn_heartbeat_worker_with_load(
                        nf_instance_id,
                        5,
                        || {
                            let load = easdf_self()
                                .read()
                                .map(|c| c.dns_context_count())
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

    // #3049: remove the DNS contexts of an SMF that is gone.
    let _smf_watch = tokio::spawn(smf_watch::run(
        nrf_uri.clone(),
        section
            .and_then(|s| s.dns.as_ref())
            .and_then(|d| d.smf_lost_grace_s)
            .map_or(smf_watch::DEFAULT_GRACE, Duration::from_secs),
    ));

    // ---- #276: the DNS/UDP plane ----
    //
    // Started AFTER the SBI server and the NRF registration, so a DNS query can
    // never arrive before the resolution engine's configuration is installed --
    // answering from a half-configured EAS map would send a UE to the wrong EAS.
    // A bind failure is FATAL, unlike the non-fatal NRF registration: the
    // operator compiled the feature in and asked for the port, so silently
    // running without the listener would be an EASDF that looks up and answers
    // nothing. Port 53 needs CAP_NET_BIND_SERVICE and the failure is almost
    // always that.
    #[cfg(feature = "dns-udp")]
    let _dns_udp = {
        let dns = section.and_then(|s| s.dns.as_ref());
        let access = dns_access(dns, sbi_profile)?;
        if dns_tls.is_none() && sbi_profile.is_production() {
            log::warn!(
                "no easdf.dns.tls: the DNS traffic of the UEs is not protected (TS 33.501 T.3)"
            );
        }
        let mut handles = Vec::new();
        for (bind, network) in dns_listeners {
            nextgcore_core::sockaddr::warn_if_loopback_listener(
                "DNS/UDP",
                &bind,
                "--dns-udp-addr (or easdf.dns.udp_address in the config file)",
            );
            let config = dns_udp::DnsUdpConfig {
                bind,
                network: network.clone(),
                sources: access.sources.clone(),
                limits: access.limits.clone(),
                connections: access.connections.clone(),
            };
            if let Some(tls) = &dns_tls {
                let bind = SocketAddr::new(bind.ip(), tls.port);
                let config = dns_udp::DnsUdpConfig {
                    bind,
                    ..config.clone()
                };
                let (bound, handle) = dns_tls::spawn(config, tls.acceptor.clone())
                    .await
                    .with_context(|| {
                        format!(
                            "failed to bind DNS over TLS on {bind} (port 853 needs \
                             CAP_NET_BIND_SERVICE; easdf.dns.tls.port sets another)"
                        )
                    })?;
                log::info!("EASDF DNS over TLS serving on {bound}, data network {network:?}");
                handles.push(handle);
                if tls.only {
                    continue;
                }
            }
            let (bound, handle) = dns_udp::spawn(config).await.with_context(|| {
                format!(
                    "failed to bind the DNS listener (UDP and TCP) on {bind} \
                     (port 53 needs CAP_NET_BIND_SERVICE; set easdf.dns.udp_port \
                     or --dns-udp-port to use an unprivileged port)"
                )
            })?;
            log::info!("EASDF DNS/UDP plane serving on {bound}, data network {network:?}");
            handles.push(handle);
        }
        handles
    };

    log::info!("NextGCore EASDF ready (instance: {nf_instance_id})");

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
    easdf_context_final();
    log::info!("EASDF shutdown complete");

    Ok(())
}

/// EASDF SBI request handler
async fn easdf_sbi_request_handler(request: SbiRequest) -> SbiResponse {
    let method = request.header.method.as_str();
    let uri = &request.header.uri;

    log::debug!(
        "EASDF SBI: {method} {uri}",
        uri = nextgcore_sbi::log_redact::redact_callback_tokens(uri)
    );

    let path = uri.split('?').next().unwrap_or(uri);
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    match parts.as_slice() {
        // Neasdf_DNSContext (TS 29.556)
        ["neasdf-dnscontext", "v1", "dns-contexts"] => match method {
            "POST" => handle_dns_context_create(&request).await,
            _ => send_method_not_allowed(method, "dns-contexts"),
        },
        ["neasdf-dnscontext", "v1", "dns-contexts", ctx_id] => match method {
            "PUT" => handle_dns_context_update(ctx_id, &request).await,
            "PATCH" => handle_dns_context_patch(ctx_id, &request).await,
            "DELETE" => handle_dns_context_delete(ctx_id, &request).await,
            _ => send_method_not_allowed(method, "dns-contexts/{dnsContextId}"),
        },
        // Phase-1 edge DNS resolution over SBI (no UDP/53 listener).
        ["neasdf-dnscontext", "v1", "dns-queries"] => match method {
            "GET" => handle_dns_query(&request).await,
            _ => send_method_not_allowed(method, "dns-queries"),
        },
        // #3331: Neasdf_BaselineDNSPattern as in TS 29.556.
        ["neasdf-baselinednspattern", "v1", "base-dns-patterns", _, segments @ ..]
            if segments.iter().any(|s| !s.is_empty()) =>
        {
            let of = path.split_once(base_patterns::PATH);
            let pattern = of.map(|(_, pattern)| pattern).unwrap_or_default();
            match method {
                "PUT" => handle_base_pattern_put(pattern, &request),
                "PATCH" => handle_base_pattern_patch(pattern, &request),
                "DELETE" => handle_base_pattern_delete(pattern, &request),
                _ => send_method_not_allowed(method, "base-dns-patterns/{smfId}/{segments}"),
            }
        }
        // The resource of earlier releases, kept for one more.
        // #114: Neasdf_BaselineDNSPattern (TS 23.501 Table 7.2.25-1) -- the
        // second EASDF service, previously absent entirely.
        ["neasdf-baselinednspattern", "v1", "baseline-dns-patterns"] => match method {
            "POST" => handle_baseline_pattern_create(&request).await,
            "GET" => handle_baseline_pattern_list().await,
            _ => send_method_not_allowed(method, "baseline-dns-patterns"),
        },
        ["neasdf-baselinednspattern", "v1", "baseline-dns-patterns", pattern_id] => match method {
            "GET" => handle_baseline_pattern_read(pattern_id, &request).await,
            "PUT" => handle_baseline_pattern_replace(pattern_id, &request).await,
            "DELETE" => handle_baseline_pattern_delete(pattern_id, &request).await,
            _ => send_method_not_allowed(method, "baseline-dns-patterns/{patternId}"),
        },
        _ => send_not_found(&format!("Resource not found: {path}"), None),
    }
}

/// The refusal of a DNS context body.
fn refused_body(status: u16, detail: &str, cause: Option<&'static str>) -> Box<SbiResponse> {
    Box::new(match status {
        501 => send_error(501, "Not Implemented", detail, cause),
        403 => send_error(403, "Forbidden", detail, cause),
        _ => send_bad_request(detail, cause),
    })
}

/// Read the JSON body of `request`.
fn parse_json_body(request: &SbiRequest) -> Result<serde_json::Value, Box<SbiResponse>> {
    let body = request
        .http
        .content
        .as_deref()
        .ok_or_else(|| refused_body(400, "Missing request body", Some("MISSING_BODY")))?;
    serde_json::from_str(body)
        .map_err(|e| refused_body(400, &format!("Invalid JSON: {e}"), Some("INVALID_JSON")))
}

/// Read a DNS context body: a `DnsContextCreateData` (TS 29.556 §6.1.6.2.2), or the body of
/// earlier releases, which has mandatory `supi` and `pduSessionId` (#3326).
fn read_dns_context(data: &serde_json::Value) -> Result<EasdfDnsContext, Box<SbiResponse>> {
    if dns_rules::is_standard(data) {
        return dns_rules::read_context(data)
            .map_err(|r| refused_body(r.status, &r.detail, r.cause));
    }
    check_forward_addresses(data)
        .map_err(|why| refused_body(400, &why, Some("OPTIONAL_IE_INCORRECT")))?;
    let missing = |what: &str| {
        let detail = format!("{what} is mandatory");
        refused_body(400, &detail, Some("MANDATORY_IE_MISSING"))
    };
    let supi = data["supi"].as_str().filter(|s| !s.is_empty());
    let supi = supi.ok_or_else(|| missing("supi"))?;
    let pdu_session_id = data["pduSessionId"].as_u64();
    let pdu_session_id = pdu_session_id.ok_or_else(|| missing("pduSessionId"))?;
    // #114: the rules and the report callback are read too, or the context has no effect on
    // what this EASDF answers.
    Ok(EasdfDnsContext::new(supi, pdu_session_id, data.to_string()).with_parsed(data))
}

/// The answer body of the API of earlier releases: the request with the context ID.
fn echoed_context(mut data: serde_json::Value, ctx_id: &str) -> serde_json::Value {
    if let Some(obj) = data.as_object_mut() {
        obj.insert("dnsContextId".to_string(), serde_json::json!(ctx_id));
        obj.insert(
            "self".to_string(),
            serde_json::json!(format!("/neasdf-dnscontext/v1/dns-contexts/{ctx_id}")),
        );
    }
    data
}

fn dns_context_not_found(ctx_id: &str) -> SbiResponse {
    send_not_found(
        &format!("DNS context {ctx_id} not found"),
        Some("DNS_CONTEXT_NOT_FOUND"),
    )
}

/// POST /neasdf-dnscontext/v1/dns-contexts — Neasdf_DNSContext_Create
/// (TS 29.556 §5.2.2.2): validate, store, 201 + Location.
async fn handle_dns_context_create(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the SMF this EASDF verified, refused before anything is
    // read or stored.
    let owner = match owner_binding::owner_for_new_resource(request, "DNS context Create") {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let read = parse_json_body(request).and_then(|data| Ok((read_dns_context(&data)?, data)));
    let (dns_context, data) = match read {
        Ok((context, _)) if !context.one_time.is_empty() => {
            return send_bad_request(
                "a one-time rule is for a DNS message that waits, and a new context has none",
                Some("OPTIONAL_IE_INCORRECT"),
            )
        }
        Ok((context, data)) => (context.with_owner(owner), data),
        Err(response) => return *response,
    };
    let ctx_id = dns_context.id.clone();
    let network = dns_context.network.clone();

    let ctx = easdf_self();
    let (insert, addresses, security) = match ctx.read() {
        Ok(c) => (
            c.dns_context_insert(dns_context),
            c.dns_addresses(&network),
            c.dns_security(),
        ),
        Err(_) => (Err(EasdfContextError::LockPoisoned), Vec::new(), Vec::new()),
    };
    match insert {
        Ok(()) => {}
        Err(err @ EasdfContextError::MaxDnsContextsReached) => {
            return send_error(507, "Insufficient Storage", err.detail(), Some(err.cause()))
        }
        Err(err) => return send_internal_error(err.detail()),
    }

    log::info!("DNS context created: id={ctx_id}");
    let created = if dns_rules::is_standard(&data) {
        if addresses.is_empty() {
            log::warn!(
                "DNS context {ctx_id}: the SMF gets no DNS server address for the UE. Give a DNS \
                 listener a specific address, or set easdf.dns.advertise_addresses"
            );
        }
        dns_rules::created_data(&data, &addresses, &security)
    } else {
        echoed_context(data, &ctx_id)
    };
    SbiResponse::with_status(201)
        .with_header(
            "Location",
            format!("/neasdf-dnscontext/v1/dns-contexts/{ctx_id}"),
        )
        .with_json_body(&created)
        .unwrap_or_else(|_| SbiResponse::with_status(201))
}

/// #1865: refuse `request` unless it comes from the SMF that created DNS
/// context `ctx_id`. `None` for an unknown id: the handler's 404 comes first.
fn refuse_non_owner_of_dns_context(
    ctx_id: &str,
    request: &SbiRequest,
    operation: &str,
) -> Option<SbiResponse> {
    let owner = easdf_self().read().ok()?.dns_context_owner(ctx_id)?;
    owner_binding::refuse_non_owner(owner.as_deref(), request, operation)
}

/// #1865: [`refuse_non_owner_of_dns_context`] for a baseline DNS pattern.
fn refuse_non_owner_of_pattern(
    id: &str,
    request: &SbiRequest,
    operation: &str,
) -> Option<SbiResponse> {
    let owner = {
        let ctx = easdf_self();
        let c = ctx.read().ok()?;
        c.baseline_pattern_find(id)?;
        c.baseline_pattern_owner(id)
    };
    owner_binding::refuse_non_owner(owner.as_deref(), request, operation)
}

/// PUT /neasdf-dnscontext/v1/dns-contexts/{ctxId}: replace the whole context (TS 29.556
/// §5.2.2.3.1).
async fn handle_dns_context_update(ctx_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the SMF that created it, before the body is read.
    if let Some(refused) = refuse_non_owner_of_dns_context(ctx_id, request, "DNS context Update") {
        return refused;
    }
    let read = parse_json_body(request).and_then(|data| Ok((read_dns_context(&data)?, data)));
    let (replacement, data) = match read {
        Ok(read) => read,
        Err(response) => return *response,
    };
    let ctx = easdf_self();
    let replaced = match ctx.read() {
        Ok(c) => c.dns_context_replace(ctx_id, replacement),
        Err(_) => return send_internal_error("EASDF context lock poisoned"),
    };
    match replaced {
        Ok(true) => {}
        Ok(false) => return dns_context_not_found(ctx_id),
        Err(refused) => return *refused_body(refused.status, &refused.detail, refused.cause),
    }

    log::info!("DNS context updated: id={ctx_id}");
    if dns_rules::is_standard(&data) {
        return SbiResponse::with_status(204);
    }
    SbiResponse::with_status(200)
        .with_json_body(&echoed_context(data, ctx_id))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// PATCH /neasdf-dnscontext/v1/dns-contexts/{ctxId}: change a part of the context with a JSON
/// Patch (TS 29.556 §5.2.2.3.1). All of it is applied, or nothing.
async fn handle_dns_context_patch(ctx_id: &str, request: &SbiRequest) -> SbiResponse {
    if let Some(refused) = refuse_non_owner_of_dns_context(ctx_id, request, "DNS context Update") {
        return refused;
    }
    let patch = match parse_json_body(request) {
        Ok(patch) => patch,
        Err(response) => return *response,
    };
    let ctx = easdf_self();
    // Again when another update came in between: the patch is for the context as it is then.
    loop {
        let found = ctx.read().ok().and_then(|c| c.dns_context_find(ctx_id));
        let Some(before) = found else {
            return dns_context_not_found(ctx_id);
        };
        let mut data = serde_json::from_str(&before.raw).unwrap_or_default();
        if let Err(why) = nextgcore_sbi::json_patch::apply_patch(&mut data, &patch) {
            return send_bad_request(
                &format!("The patch cannot be applied: {why}"),
                Some("INVALID_MSG_FORMAT"),
            );
        }
        let replacement = match read_dns_context(&data) {
            Ok(replacement) => replacement,
            Err(response) => return *response,
        };
        let replaced = match ctx.read() {
            Ok(c) => c.dns_context_replace_body(ctx_id, Some(&before.raw), replacement),
            Err(_) => return send_internal_error("EASDF context lock poisoned"),
        };
        match replaced {
            Ok(true) => {
                log::info!("DNS context modified: id={ctx_id}");
                return SbiResponse::with_status(204);
            }
            Ok(false) => {}
            Err(refused) => return *refused_body(refused.status, &refused.detail, refused.cause),
        }
    }
}

/// DELETE /neasdf-dnscontext/v1/dns-contexts/{ctxId} — 204 / 404.
async fn handle_dns_context_delete(ctx_id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the SMF that created it, before anything is removed.
    if let Some(refused) = refuse_non_owner_of_dns_context(ctx_id, request, "DNS context Delete") {
        return refused;
    }
    let ctx = easdf_self();
    let removed = match ctx.read() {
        Ok(c) => {
            let removed = c.dns_context_remove(ctx_id).is_some();
            if removed {
                metrics::CONTEXTS_REMOVED.inc(&["deleted"]);
            }
            // #3049: a context removed because its UE address was taken over is gone, as
            // its SMF wants it to be.
            removed || c.forget_taken_over(ctx_id)
        }
        Err(_) => return send_internal_error("EASDF context lock poisoned"),
    };
    if removed {
        log::info!("DNS context removed: id={ctx_id}");
        SbiResponse::with_status(204)
    } else {
        dns_context_not_found(ctx_id)
    }
}

/// GET `/neasdf-dnscontext/v1/dns-queries?fqdn=<name>` — resolve an FQDN
/// against the static EAS map. Hit → 200 RESOLVE with the EAS addresses;
/// miss → 200 FORWARD with the configured upstream, or 404 FQDN_NOT_FOUND.
async fn handle_dns_query(request: &SbiRequest) -> SbiResponse {
    // In production the SBI server strips the query string from header.uri
    // and delivers query pairs in http.params (issue #21 review finding), so
    // params is the primary source; the raw-URI parse is a fallback for
    // requests built without the server glue.
    let fqdn = request
        .http
        .get_param("fqdn")
        .filter(|v| !v.is_empty())
        .cloned()
        .or_else(|| {
            request
                .header
                .uri
                .split_once('?')
                .map(|(_, query)| query)
                .and_then(|query| {
                    query.split('&').find_map(|kv| {
                        kv.strip_prefix("fqdn=")
                            .filter(|v| !v.is_empty())
                            .map(str::to_string)
                    })
                })
        });
    let Some(fqdn) = fqdn else {
        return send_bad_request(
            "fqdn query parameter is mandatory",
            Some("MANDATORY_IE_MISSING"),
        );
    };

    // #114: an optional `dns-context-id` scopes the query to a session's own DNS
    // handling rules. Unscoped queries are answered from the static EAS map only
    // -- consulting some other session's rules would leak one subscriber's edge
    // steering into another subscriber's answer.
    let ctx_id = request
        .http
        .get_param("dns-context-id")
        .filter(|v| !v.is_empty())
        .cloned();

    let ctx = easdf_self();
    let ((mut outcome, report), handling) = match ctx.read() {
        Ok(c) => match &ctx_id {
            Some(id) => (c.resolve_in_context(id, &fqdn), c.dns_handling(id, &fqdn)),
            None => ((c.resolve_fqdn(&fqdn), false), None),
        },
        Err(_) => return send_internal_error("EASDF context lock poisoned"),
    };
    // #3326: a query that the caller forwards gets its response there, out of reach of the
    // rules for responses.
    let mut subnet = None;
    if let Some(mut handling) = handling {
        if handling.on_query().await {
            outcome = handling.outcome().unwrap_or_else(|| static_outcome(&fqdn));
        }
        subnet = handling.client_subnet();
        let addresses = match &outcome {
            ResolveOutcome::Resolved(addresses) => Some(addresses.as_slice()),
            ResolveOutcome::Miss => Some(&[][..]),
            _ => None,
        };
        if let Some(addresses) = addresses {
            if !handling.on_response(addresses, None).await {
                outcome = ResolveOutcome::Discard;
            }
        }
    }

    // TS 23.548 §6.2.3.2.2 DNS message reporting: a matching rule that asked for
    // a report gets one, sent to the callback the SMF supplied on create. The answer
    // waits for it, for a short time (#3048): an SMF that must install a UL-CL for the
    // resolved EAS should not learn of it after the UE already has the address.
    if report {
        if let Some(id) = &ctx_id {
            let uri = ctx.read().ok().and_then(|c| c.dns_context_notify_uri(id));
            match uri {
                Some(uri) => {
                    // A forward is the caller's to do here, so there is no address yet.
                    let addresses = match &outcome {
                        ResolveOutcome::Resolved(addresses) => addresses.as_slice(),
                        _ => &[],
                    };
                    let action = report_action(&outcome);
                    send_dns_message_report(&uri, id, &fqdn, action, addresses).await
                }
                None => log::warn!(
                    "DNS context {id} has a rule requesting a report but no notification URI: \
                     the report cannot be delivered"
                ),
            }
        }
    }

    let outcome = match outcome {
        // The caller has one server to ask; the first is the preferred one.
        ResolveOutcome::ForwardToAny(servers) => {
            ResolveOutcome::Forward(servers.into_iter().next().unwrap_or_default())
        }
        other => other,
    };
    match outcome {
        ResolveOutcome::Resolved(addresses) => SbiResponse::with_status(200)
            .with_json_body(&serde_json::json!({
                "fqdn": fqdn,
                "action": "RESOLVE",
                "easAddresses": addresses,
            }))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        ResolveOutcome::Forward(upstream) => {
            let mut answer = serde_json::json!({
                "fqdn": fqdn,
                "action": "FORWARD",
                "dnsServer": upstream,
            });
            if let Some(subnet) = subnet {
                answer["ecsOption"] = subnet.instruction();
            }
            SbiResponse::with_status(200)
                .with_json_body(&answer)
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        ResolveOutcome::ForwardToAny(_) | ResolveOutcome::Discard => SbiResponse::with_status(200)
            .with_json_body(&serde_json::json!({ "fqdn": fqdn, "action": "DISCARD" }))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        ResolveOutcome::Miss => send_not_found(
            &format!("FQDN {fqdn} is not edge-served and no upstream DNS is configured"),
            Some("FQDN_NOT_FOUND"),
        ),
    }
}

/// What a query gets that no DNS rule decides on.
fn static_outcome(fqdn: &str) -> ResolveOutcome {
    let context = easdf_self();
    let outcome = context.read().map(|c| c.resolve_fqdn(fqdn));
    outcome.unwrap_or(ResolveOutcome::Discard)
}

/// The `action` of a DNS message report.
fn report_action(outcome: &ResolveOutcome) -> &'static str {
    match outcome {
        ResolveOutcome::Resolved(_) => "RESOLVE",
        ResolveOutcome::Forward(_) | ResolveOutcome::ForwardToAny(_) => "FORWARD",
        ResolveOutcome::Miss => "MISS",
        ResolveOutcome::Discard => "DISCARD",
    }
}

/// Send a DNS-message report to the SMF's callback URI (#114, TS 23.548
/// §6.2.3.2.2).
///
/// This is the leg the EASDF had no equivalent of at all: the SMF could create a
/// context and was never told what the EASDF resolved, so it could not drive the
/// UL-CL / PSA re-selection that edge steering exists for.
///
/// The body carries the context id, the queried FQDN, the action taken and the
/// addresses in the answer, also when an upstream gave it (#3045). TS 29.556 is not vendored, so the member names follow
/// the same convention as the rest of this crate's northbound bodies; the shape
/// is asserted by `a_reporting_rule_emits_a_dns_message_report`.
///
/// The answer waits for it at most `easdf.dns.report_wait_ms`; see [`dns_report`].
async fn send_dns_message_report(
    notify_uri: &str,
    ctx_id: &str,
    fqdn: &str,
    action: &str,
    addresses: &[String],
) {
    let body = serde_json::json!({
        "dnsContextId": ctx_id,
        "fqdn": fqdn,
        "action": action,
        "easIpAddresses": addresses,
    });
    dns_report::send(notify_uri, ctx_id, body).await;
}

/// The client of a report: it follows the SBI security profile (#1666).
fn report_client(host: &str, port: u16) -> SbiClient {
    SbiClient::for_peer(host, port)
}

/// Split `scheme://host:port/path` into `(host, port, path)`.
fn split_uri(uri: &str) -> Option<(String, u16, String)> {
    let (default_port, rest) = if let Some(r) = uri.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = uri.strip_prefix("http://") {
        (80u16, r)
    } else {
        (80u16, uri)
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap_or(default_port)),
        None => (authority.to_string(), default_port),
    };
    (!host.is_empty()).then_some((host, port, path))
}

// ---------------------------------------------------------------------------
// #114: Neasdf_BaselineDNSPattern (TS 23.501 Table 7.2.25-1)
// ---------------------------------------------------------------------------

fn base_pattern_not_found() -> SbiResponse {
    let cause = Some("BASELINE_DNS_PATTERN_NOT_FOUND");
    send_not_found("The baseline DNS pattern is not found", cause)
}

/// PUT `.../base-dns-patterns/{smfId}/{smfImplementationSegmentPaths}`: create the pattern at the
/// URI that the SMF chose, or replace its content (TS 29.556 §5.3.2.2, §5.3.2.3).
fn handle_base_pattern_put(pattern: &str, request: &SbiRequest) -> SbiResponse {
    let ctx = easdf_self();
    let Ok(c) = ctx.read() else {
        return send_internal_error("EASDF context lock poisoned");
    };
    let owner = match c.base_patterns().owner(pattern) {
        Some(owner) => {
            let operation = "Baseline DNS pattern Update";
            let refused = owner_binding::refuse_non_owner(owner.as_deref(), request, operation);
            if let Some(refused) = refused {
                return refused;
            }
            owner
        }
        None => {
            let operation = "Baseline DNS pattern Create";
            match owner_binding::owner_for_new_resource(request, operation) {
                Ok(owner) => owner,
                Err(refused) => return *refused,
            }
        }
    };
    let body = match parse_json_body(request) {
        Ok(body) => body,
        Err(refused) => return *refused,
    };
    // This API has no optional feature.
    let features = body.get("supportedFeatures").map(|_| "0");
    let content = base_patterns::check_smf_id(pattern, owner.as_deref())
        .and_then(|()| base_patterns::Content::read(body));
    let content = match content {
        Ok(content) => content,
        Err(r) => return *refused_body(r.status, &r.detail, r.cause),
    };
    let max = c.max_dns_contexts();
    match c.base_patterns().put(pattern, owner, content, max) {
        base_patterns::Put::Created => {
            log::info!("Baseline DNS pattern created");
            let created = match features {
                Some(features) => serde_json::json!({ "supportedFeatures": features }),
                None => serde_json::json!({}),
            };
            SbiResponse::with_status(201)
                .with_header("Location", format!("{}{pattern}", base_patterns::PATH))
                .with_json_body(&created)
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        base_patterns::Put::Replaced => SbiResponse::with_status(204),
        base_patterns::Put::Taken => send_error(
            403,
            "Forbidden",
            "the baseline DNS pattern belongs to another SMF",
            Some("MODIFICATION_NOT_ALLOWED"),
        ),
        base_patterns::Put::Full => {
            let err = EasdfContextError::MaxDnsContextsReached;
            send_error(507, "Insufficient Storage", err.detail(), Some(err.cause()))
        }
    }
}

/// The owner check of a PATCH or DELETE; an unknown pattern is answered with 404.
fn refuse_base_pattern(
    pattern: &str,
    request: &SbiRequest,
    operation: &str,
) -> Option<SbiResponse> {
    let owner = easdf_self().read().ok()?.base_patterns().owner(pattern);
    match owner {
        Some(owner) => owner_binding::refuse_non_owner(owner.as_deref(), request, operation),
        None => Some(base_pattern_not_found()),
    }
}

/// PATCH: change a part of the pattern with a JSON Patch. All of it is applied, or nothing.
fn handle_base_pattern_patch(pattern: &str, request: &SbiRequest) -> SbiResponse {
    if let Some(refused) = refuse_base_pattern(pattern, request, "Baseline DNS pattern Update") {
        return refused;
    }
    let patch = match parse_json_body(request) {
        Ok(patch) => patch,
        Err(refused) => return *refused,
    };
    let ctx = easdf_self();
    // Again when another update came in between.
    loop {
        let Ok(c) = ctx.read() else {
            return send_internal_error("EASDF context lock poisoned");
        };
        let Some(before) = c.base_patterns().raw(pattern) else {
            return base_pattern_not_found();
        };
        let mut body = before.clone();
        if let Err(why) = nextgcore_sbi::json_patch::apply_patch(&mut body, &patch) {
            return send_bad_request(
                &format!("The patch cannot be applied: {why}"),
                Some("INVALID_MSG_FORMAT"),
            );
        }
        let content = match base_patterns::Content::read(body) {
            Ok(content) => content,
            Err(r) => return *refused_body(r.status, &r.detail, r.cause),
        };
        match c.base_patterns().change(pattern, &before, content) {
            Some(true) => return SbiResponse::with_status(204),
            Some(false) => {}
            None => return base_pattern_not_found(),
        }
    }
}

fn handle_base_pattern_delete(pattern: &str, request: &SbiRequest) -> SbiResponse {
    if let Some(refused) = refuse_base_pattern(pattern, request, "Baseline DNS pattern Delete") {
        return refused;
    }
    let ctx = easdf_self();
    if ctx.read().is_ok_and(|c| c.base_patterns().remove(pattern)) {
        log::info!("Baseline DNS pattern removed");
        SbiResponse::with_status(204)
    } else {
        base_pattern_not_found()
    }
}

/// Resource collection path for baseline DNS patterns.
const BASELINE_PATTERNS_PATH: &str = "/neasdf-baselinednspattern/v1/baseline-dns-patterns";

/// `POST .../baseline-dns-patterns` — create a baseline DNS pattern (#114).
///
/// The second EASDF service in TS 23.501 Table 7.2.25-1 was absent entirely: not
/// implemented, not routed, and not advertised in the NFProfile, so an SMF
/// discovering this EASDF saw an NF that claims to be an EASDF and offers half of
/// what one offers.
///
/// A baseline pattern is EASDF-wide (not per-session): it is the fallback
/// forwarding/answering configuration a DNS query falls through to when no
/// session context rule and no static EAS-map entry matched. Mandatory member:
/// a non-empty domain pattern.
async fn handle_baseline_pattern_create(request: &SbiRequest) -> SbiResponse {
    // #1865: bound to the consumer this EASDF verified.
    let owner = match owner_binding::owner_for_new_resource(request, "Baseline DNS pattern Create")
    {
        Ok(owner) => owner,
        Err(refused) => return *refused,
    };
    let (data, rule) = match parse_baseline_pattern(request) {
        Ok(parsed) => parsed,
        Err(refused) => return *refused,
    };

    let ctx = easdf_self();
    let created = match ctx.read() {
        Ok(c) => c.baseline_pattern_insert_owned(rule, owner),
        Err(_) => return send_internal_error("EASDF context lock poisoned"),
    };
    match created {
        Ok(id) => {
            let location = format!("{BASELINE_PATTERNS_PATH}/{id}");
            log::info!("Baseline DNS pattern created: id={id}");
            SbiResponse::with_status(201)
                .with_header("Location", location)
                .with_json_body(&stored_pattern(data, &id))
                .unwrap_or_else(|_| SbiResponse::with_status(201))
        }
        Err(err @ EasdfContextError::MaxDnsContextsReached) => {
            send_error(507, "Insufficient Storage", err.detail(), Some(err.cause()))
        }
        Err(err) => send_internal_error(err.detail()),
    }
}

/// The body of a baseline DNS pattern and its rule, or the refusal.
fn parse_baseline_pattern(
    request: &SbiRequest,
) -> Result<(serde_json::Value, context::DnsHandlingRule), Box<SbiResponse>> {
    let refuse = |why: &str, cause| Err(Box::new(send_bad_request(why, Some(cause))));
    let Some(body) = request.http.content.as_deref() else {
        return refuse("Missing request body", "MANDATORY_IE_MISSING");
    };
    let data: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => return refuse(&format!("Invalid JSON: {e}"), "INVALID_JSON"),
    };
    if let Err(why) = check_forward_address(&data) {
        return refuse(&why, "OPTIONAL_IE_INCORRECT");
    }
    match context::DnsHandlingRule::from_json(&data) {
        Some(rule) => Ok((data, rule)),
        None => refuse(
            "A baseline DNS pattern needs a domain pattern (domainNames / dnsQueryMdt / fqdn) \
             and an action (easIpAddresses, forwardTo, or reportInd)",
            "MANDATORY_IE_MISSING",
        ),
    }
}

/// The body `data` of pattern `id`, as the answer to its creation or replacement.
fn stored_pattern(mut data: serde_json::Value, id: &str) -> serde_json::Value {
    if let Some(obj) = data.as_object_mut() {
        obj.insert("patternId".to_string(), serde_json::json!(id));
        let location = format!("{BASELINE_PATTERNS_PATH}/{id}");
        obj.insert("self".to_string(), serde_json::json!(location));
    }
    data
}

/// `PUT .../baseline-dns-patterns/{id}` — replace one baseline DNS pattern in one step
/// (#3057). DELETE and POST instead leave a time in which queries miss.
async fn handle_baseline_pattern_replace(id: &str, request: &SbiRequest) -> SbiResponse {
    if let Some(refused) = refuse_non_owner_of_pattern(id, request, "Baseline DNS pattern Update") {
        return refused;
    }
    let (data, rule) = match parse_baseline_pattern(request) {
        Ok(parsed) => parsed,
        Err(refused) => return *refused,
    };
    let ctx = easdf_self();
    let replaced = ctx
        .read()
        .is_ok_and(|c| c.baseline_pattern_replace(id, rule));
    if !replaced {
        return send_not_found(
            &format!("Baseline DNS pattern {id} not found"),
            Some("PATTERN_NOT_FOUND"),
        );
    }
    log::info!("Baseline DNS pattern replaced: id={id}");
    SbiResponse::with_status(200)
        .with_json_body(&stored_pattern(data, id))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// `GET .../baseline-dns-patterns/{id}` — read one baseline DNS pattern (#114).
async fn handle_baseline_pattern_read(id: &str, request: &SbiRequest) -> SbiResponse {
    if let Some(refused) = refuse_non_owner_of_pattern(id, request, "Baseline DNS pattern Read") {
        return refused;
    }
    let ctx = easdf_self();
    let found = ctx.read().ok().and_then(|c| c.baseline_pattern_find(id));
    match found {
        Some(rule) => SbiResponse::with_status(200)
            .with_json_body(&serde_json::json!({
                "patternId": id,
                "self": format!("{BASELINE_PATTERNS_PATH}/{id}"),
                "domainNames": rule.domain_patterns,
                "easIpAddresses": rule.eas_addresses,
                "reportInd": rule.report,
                "forwardTo": rule.forward_to,
            }))
            .unwrap_or_else(|_| SbiResponse::with_status(200)),
        None => send_not_found(
            &format!("Baseline DNS pattern {id} not found"),
            Some("PATTERN_NOT_FOUND"),
        ),
    }
}

/// `GET .../baseline-dns-patterns` — list the baseline DNS patterns (#114).
async fn handle_baseline_pattern_list() -> SbiResponse {
    let ctx = easdf_self();
    let ids = ctx
        .read()
        .map(|c| c.baseline_pattern_ids())
        .unwrap_or_default();
    SbiResponse::with_status(200)
        .with_json_body(&serde_json::json!({"patternIds": ids}))
        .unwrap_or_else(|_| SbiResponse::with_status(200))
}

/// `DELETE .../baseline-dns-patterns/{id}` — 204 / 404 (#114).
async fn handle_baseline_pattern_delete(id: &str, request: &SbiRequest) -> SbiResponse {
    // #1865: only the consumer that created it, before anything is removed.
    if let Some(refused) = refuse_non_owner_of_pattern(id, request, "Baseline DNS pattern Delete") {
        return refused;
    }
    let ctx = easdf_self();
    let removed = ctx.read().ok().and_then(|c| c.baseline_pattern_remove(id));
    match removed {
        Some(_) => {
            log::info!("Baseline DNS pattern removed: id={id}");
            SbiResponse::with_status(204)
        }
        None => send_not_found(
            &format!("Baseline DNS pattern {id} not found"),
            Some("PATTERN_NOT_FOUND"),
        ),
    }
}

/// The EASDF's SBI listener configuration (#1677): `--tls` first, when given
/// (`tls` is its `(key, cert)`), then the SBI security `profile`, which under
/// `production` sets TLS from `policy`'s certificate paths, mTLS and OAuth2 with
/// the EASDF as the expected audience, and fails, naming the path, when a
/// certificate file is missing rather than serving cleartext. Under `dev` the
/// config is left as `--tls` made it.
fn easdf_server_config(
    mut config: SbiServerConfig,
    tls: Option<(String, String)>,
    profile: nextgcore_sbi::security::SbiProfile,
    policy: &nextgcore_sbi::security::SbiSecurityPolicy,
    nrf_uri: &str,
) -> nextgcore_sbi::SbiResult<SbiServerConfig> {
    if let Some((key, cert)) = tls {
        config = config.with_tls(key, cert);
    }
    nextgcore_sbi::security::apply_sbi_security_policy(
        config,
        profile,
        policy,
        nextgcore_sbi::types::NfType::Easdf,
        nrf_uri,
    )
}

/// The OAuth2 client the EASDF's own NRF calls (registration, heartbeat) use
/// (#1665, #1667): under `production`, one that asks `nrf_uri` for an access
/// token as consumer nfType EASDF, so an NRF that gates nnrf-nfm does not lock
/// the EASDF out of registration. `None` under `dev`, or without an NRF.
fn easdf_nrf_oauth2_client(
    profile: nextgcore_sbi::security::SbiProfile,
    nrf_uri: &str,
) -> Option<std::sync::Arc<nextgcore_sbi::oauth::OAuth2Client>> {
    nextgcore_sbi::oauth::outbound_oauth2_client(
        profile,
        false,
        Some(nrf_uri),
        nextgcore_sbi::types::NfType::Easdf,
    )
}

/// Build the NFProfile registered with the NRF (TS 29.510): nfType EASDF
/// advertising the neasdf-dnscontext service (TS 29.556).
fn build_nf_profile(
    nf_instance_id: &str,
    sbi_addr: &str,
    sbi_port: u16,
    scheme: nextgcore_sbi::types::UriScheme,
    info_list: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut profile = nextgcore_sbi::nf_profiles::visible_to_nwdaf(
        nextgcore_sbi::nf_addressing::classify_profile_host(
            serde_json::json!({
                "nfInstanceId": nf_instance_id,
                "nfType": "EASDF",
                "nfStatus": "REGISTERED",
                "ipv4Addresses": [sbi_addr],
                "nfServices": [
                    {
                        "serviceInstanceId": format!("{nf_instance_id}-neasdf-dnscontext"),
                        "serviceName": "neasdf-dnscontext",
                        "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                        "scheme": scheme.as_str(),
                        "nfServiceStatus": "REGISTERED",
                        "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}]
                    },
                    // #114: TS 23.501 Table 7.2.25-1 lists BOTH EASDF services. Only the
                    // first was advertised, so an SMF discovering this EASDF was told it
                    // offers half of what an EASDF offers.
                    {
                        "serviceInstanceId": format!("{nf_instance_id}-neasdf-baselinednspattern"),
                        "serviceName": "neasdf-baselinednspattern",
                        "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                        "scheme": scheme.as_str(),
                        "nfServiceStatus": "REGISTERED",
                        "ipEndPoints": [{"ipv4Address": sbi_addr, "port": sbi_port}]
                    }
                ],
                "allowedNfTypes": ["SMF", "AMF", "SCP"],
                "heartBeatTimer": 10
            }),
            sbi_addr,
        ),
    );
    if let Some(info_list) = info_list {
        profile["easdfInfoList"] = info_list;
    }
    profile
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

/// Register EASDF with NRF (PUT /nnrf-nfm/v1/nf-instances/{id}, nwdafd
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

    log::info!("Registering EASDF with NRF at {nrf_uri}");

    let (nrf_host, nrf_port) = parse_host_port(&nrf_uri).ok_or("Invalid NRF URI")?;
    let client = sbi_ctx.get_client(&nrf_host, nrf_port).await;

    let info_list = easdf_self().read().ok().and_then(|c| c.info_list());
    let nf_profile = build_nf_profile(nf_instance_id, sbi_addr, sbi_port, sbi_scheme, info_list);

    let path = format!("/nnrf-nfm/v1/nf-instances/{nf_instance_id}");
    log::debug!("NRF registration: PUT {path}");

    let response = client
        .put_json(&path, &nf_profile)
        .await
        .map_err(|e| format!("NRF registration failed: {e}"))?;

    match response.status {
        200 | 201 => {
            log::info!("EASDF registered with NRF successfully (id={nf_instance_id})");
            // #434: what a 404 heartbeat re-registers if the NRF loses us.
            nextgcore_sbi::heartbeat::set_registered_profile(&nf_profile);

            let mut self_instance = nextgcore_sbi::context::NfInstance::new(
                nf_instance_id,
                nextgcore_sbi::types::NfType::Easdf,
            );
            nextgcore_sbi::nf_addressing::set_instance_host(&mut self_instance, sbi_addr);
            let mut svc = nextgcore_sbi::context::NfService::new(
                "neasdf-dnscontext",
                nextgcore_sbi::types::SbiServiceType::NeasdfDnscontext,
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

    /// #1677/#1667: under `production` the EASDF's NRF calls get an OAuth2
    /// client that asks the configured NRF for a token as consumer nfType
    /// EASDF; under `dev`, and with no NRF configured, they get none. The source
    /// guard `every_nf_with_an_outbound_oauth2_client_gives_it_to_its_nrf_calls_1667`
    /// (nextgcore-sbi security.rs) pins that `main` installs this client.
    ///
    /// REVERT-VERIFIED: with the helper passing `SbiProfile::Dev` instead of
    /// `profile`, the production assertion fails.
    #[test]
    fn production_nrf_calls_carry_an_easdf_oauth2_client_1677() {
        use nextgcore_sbi::security::SbiProfile;
        let nrf = "https://nrf.example:7777";
        let client = easdf_nrf_oauth2_client(SbiProfile::Production, nrf)
            .expect("production gives the NRF calls an OAuth2 client");
        assert_eq!(
            client.nrf_uri(),
            nrf,
            "the token is asked of the configured NRF"
        );
        assert_eq!(
            client.self_consumer().nf_type,
            nextgcore_sbi::types::NfType::Easdf,
            "the EASDF asks for the token as itself"
        );
        assert!(
            easdf_nrf_oauth2_client(SbiProfile::Dev, nrf).is_none(),
            "dev sends no token"
        );
        assert!(
            easdf_nrf_oauth2_client(SbiProfile::Production, "  ").is_none(),
            "no NRF, no Authorization Server to ask"
        );
    }

    /// #1677: the EASDF listener follows the SBI security profile. Under
    /// `production`: TLS from the policy's paths, mTLS against its CA, and OAuth2
    /// with the EASDF as audience and the NRF's JWKS, whatever `--tls` said. A
    /// missing certificate is a startup error naming it, never cleartext. Under
    /// `dev`: cleartext, or TLS without mTLS when `--tls` is given, as before.
    ///
    /// REVERT-VERIFIED: with `easdf_server_config` not applying the profile, the
    /// production case serves cleartext and the first assertion fails.
    #[test]
    fn the_listener_follows_the_sbi_profile_1677() {
        use nextgcore_sbi::security::{SbiProfile, SbiSecurityPolicy, TlsPaths};
        use nextgcore_sbi::types::UriScheme;
        let dir = std::env::temp_dir().join(format!(
            "easdf-1677-{}-{}",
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
                cert: file("easdf.crt"),
                key: file("easdf.key"),
                ca_cert: file("ca.crt"),
                client_cert: Some(file("client.crt")),
                client_key: Some(file("client.key")),
            },
            ..SbiSecurityPolicy::production()
        };
        let addr: SocketAddr = "127.0.0.1:7777".parse().unwrap();
        let nrf = "http://127.0.0.10:7777";

        let prod = easdf_server_config(
            SbiServerConfig::new(addr),
            None,
            SbiProfile::Production,
            &policy,
            nrf,
        )
        .expect("production applies");
        assert_eq!(prod.scheme, UriScheme::Https, "production serves TLS");
        assert_eq!(prod.cert.as_deref(), Some(policy.tls_paths.cert.as_str()));
        assert!(prod.verify_client, "and verifies the client certificate");
        assert_eq!(
            prod.verify_client_cacert.as_deref(),
            Some(policy.tls_paths.ca_cert.as_str())
        );
        assert!(prod.require_oauth2, "and requires an access token");
        assert_eq!(prod.oauth2_expected_audience.as_deref(), Some("EASDF"));
        assert_eq!(
            prod.oauth2_jwks_uri.as_deref(),
            Some(nextgcore_sbi::oauth::JwksCache::for_nrf(nrf).jwks_uri())
        );

        // `--tls` under production: the profile's certificate wins.
        let both = easdf_server_config(
            SbiServerConfig::new(addr),
            Some(("/x/k".into(), "/x/c".into())),
            SbiProfile::Production,
            &policy,
            nrf,
        )
        .expect("production applies");
        assert_eq!(both.cert.as_deref(), Some(policy.tls_paths.cert.as_str()));

        // A missing certificate fails closed, naming it.
        let missing = SbiSecurityPolicy {
            tls_paths: TlsPaths {
                cert: dir.join("absent.crt").display().to_string(),
                ..policy.tls_paths.clone()
            },
            ..SbiSecurityPolicy::production()
        };
        let err = easdf_server_config(
            SbiServerConfig::new(addr),
            None,
            SbiProfile::Production,
            &missing,
            nrf,
        )
        .expect_err("no cleartext fallback");
        assert!(err.to_string().contains("absent.crt"), "{err}");

        // Dev: cleartext, or `--tls` without mTLS or OAuth2.
        let dev_policy = SbiSecurityPolicy::development();
        let dev = easdf_server_config(
            SbiServerConfig::new(addr),
            None,
            SbiProfile::Dev,
            &dev_policy,
            nrf,
        )
        .unwrap();
        assert_eq!(dev.scheme, UriScheme::Http);
        assert!(!dev.verify_client && !dev.require_oauth2);
        let dev_tls = easdf_server_config(
            SbiServerConfig::new(addr),
            Some(("/x/k".into(), "/x/c".into())),
            SbiProfile::Dev,
            &dev_policy,
            nrf,
        )
        .unwrap();
        assert_eq!(dev_tls.scheme, UriScheme::Https);
        assert_eq!(dev_tls.cert.as_deref(), Some("/x/c"));
        assert!(!dev_tls.verify_client && !dev_tls.require_oauth2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    use std::sync::Mutex;

    /// Serializes tests that touch the process-global EASDF context.
    ///
    /// The lock itself now lives in `context.rs`, beside the global it protects,
    /// because `dns_udp`'s tests need the SAME one (#276) and a sibling module
    /// cannot reach a static declared inside this test submodule. Re-exported
    /// under the local name so the call sites below are unchanged.
    use crate::context::lock_globals;

    /// Reset the process-global context to a fresh, initialized state with
    /// a small EAS map. Callers must hold [`lock_globals`].
    fn reset_context(miss: DnsMissBehavior) {
        easdf_context_final();
        easdf_context_init(1024);
        let ctx = easdf_self();
        if let Ok(mut context) = ctx.write() {
            context.set_dns_config(
                vec![EasMapEntry {
                    fqdn: "app.edge.example.com".to_string(),
                    addresses: vec!["10.60.0.10".to_string()],
                }],
                miss,
            );
        };
    }

    /// Drive an async handler on a fresh current-thread runtime (the
    /// handlers under test do no real I/O).
    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("build current-thread runtime")
            .block_on(fut)
    }

    /// #1865: the SMF every test acts as. A verified identity, so the tests
    /// pass under both SBI profiles (`production` refuses an anonymous create).
    const TEST_SMF: &str = "5mf00000-1865-4000-8000-00000000000a";

    /// `request` as [`TEST_SMF`], by its verified access token.
    fn as_smf(mut request: SbiRequest) -> SbiRequest {
        request.oauth2_subject = Some(TEST_SMF.to_string());
        request
    }

    fn create_request(body: serde_json::Value) -> SbiRequest {
        as_smf(
            SbiRequest::post("/neasdf-dnscontext/v1/dns-contexts")
                .with_json_body(&body)
                .expect("serialize test body"),
        )
    }

    fn valid_body() -> serde_json::Value {
        serde_json::json!({
            "supi": "imsi-001010000000001",
            "pduSessionId": 5,
            "dnsRules": [{"precedence": 1}],
        })
    }

    /// #1308: with no flag the SBI listener binds loopback, not every interface.
    #[test]
    fn sbi_listener_defaults_to_loopback_1308() {
        let args = Args::parse_from(["nextgcore-easdfd"]);
        assert_eq!(args.sbi_addr, "127.0.0.1");
    }

    /// #1308: with no flag the DNS/UDP listener binds loopback, not every interface.
    #[cfg(feature = "dns-udp")]
    #[test]
    fn dns_udp_listener_defaults_to_loopback_1308() {
        let args = Args::parse_from(["nextgcore-easdfd"]);
        assert_eq!(args.dns_udp_addr, "127.0.0.1");
    }

    #[test]
    fn test_args_default() {
        let args = Args::parse_from(["nextgcore-easdfd"]);
        assert_eq!(args.config, "/etc/nextgcore/easdf.yaml");
        assert_eq!(args.sbi_port, 7818);
        assert_eq!(args.max_dns_contexts, 4096);
        assert!(!args.enabled, "EASDF must be off by default");
    }

    // ── NRF registration profile (acceptance: nfType EASDF registered) ──────
    #[test]
    fn nf_profile_advertises_easdf_and_dnscontext_service() {
        let profile = build_nf_profile(
            "easdf-test-1",
            "10.0.0.7",
            7818,
            nextgcore_sbi::types::UriScheme::Http,
            None,
        );
        assert!(profile.get("easdfInfoList").is_none());
        assert_eq!(profile["nfType"], "EASDF");
        assert_eq!(profile["nfStatus"], "REGISTERED");
        assert_eq!(profile["nfServices"][0]["serviceName"], "neasdf-dnscontext");
        assert_eq!(
            profile["nfServices"][0]["serviceInstanceId"],
            "easdf-test-1-neasdf-dnscontext"
        );
        assert_eq!(profile["nfServices"][0]["ipEndPoints"][0]["port"], 7818);
        // The lib service enum round-trips the wire name (SCP routing key).
        assert_eq!(
            nextgcore_sbi::types::SbiServiceType::from_name("neasdf-dnscontext"),
            Some(nextgcore_sbi::types::SbiServiceType::NeasdfDnscontext)
        );
        assert_eq!(
            nextgcore_sbi::types::SbiServiceType::NeasdfDnscontext.to_name(),
            "neasdf-dnscontext"
        );
    }

    // ── YAML config parsing ──────────────────────────────────────────────────
    #[test]
    fn yaml_config_parses_full_section() {
        let yaml = r#"
easdf:
  enabled: true
  sbi:
    server:
      - address: 10.0.0.7
        port: 7818
    client:
      nrf:
        - uri: http://10.0.0.10:7777
  eas_map:
    - fqdn: app.edge.example.com
      addresses: ["10.60.0.10", "10.60.0.11"]
    - fqdn: "*.media.example.com"
      addresses: ["10.61.0.5"]
  dns:
    miss_action: forward
    upstream: "10.0.0.53:53"
"#;
        let parsed: EasdfYaml = serde_yaml::from_str(yaml).expect("parse");
        let section = parsed.easdf.expect("easdf section");
        assert_eq!(section.enabled, Some(true));
        let map = section.eas_map.expect("eas_map");
        assert_eq!(map.len(), 2);
        assert_eq!(map[0].fqdn, "app.edge.example.com");
        assert_eq!(map[1].addresses, vec!["10.61.0.5".to_string()]);
        let behavior = miss_behavior_from(section.dns.as_ref());
        assert_eq!(
            behavior,
            DnsMissBehavior::Forward("10.0.0.53:53".to_string())
        );
        assert_eq!(
            section
                .sbi
                .as_ref()
                .and_then(|s| s.server.as_ref())
                .and_then(|v| v.first())
                .and_then(|s| s.port),
            Some(7818)
        );
        assert_eq!(
            section
                .sbi
                .and_then(|s| s.client)
                .and_then(|c| c.nrf)
                .and_then(|mut n| n.pop())
                .map(|n| n.uri),
            Some("http://10.0.0.10:7777".to_string())
        );
    }

    #[test]
    fn miss_behavior_defaults_and_guards() {
        assert_eq!(miss_behavior_from(None), DnsMissBehavior::NxDomain);
        // forward without upstream falls back to nxdomain.
        let dns = DnsYaml {
            miss_action: Some("forward".to_string()),
            upstream: None,
            ..Default::default()
        };
        assert_eq!(miss_behavior_from(Some(&dns)), DnsMissBehavior::NxDomain);
        // unknown action is nxdomain.
        let dns = DnsYaml {
            miss_action: Some("drop".to_string()),
            upstream: Some("10.0.0.53:53".to_string()),
            ..Default::default()
        };
        assert_eq!(miss_behavior_from(Some(&dns)), DnsMissBehavior::NxDomain);
    }

    // ── Neasdf_DNSContext Create / Update / Delete ───────────────────────────
    #[test]
    fn dns_context_create_returns_201_and_stores() {
        let _guard = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);

        let response = block_on(handle_dns_context_create(&create_request(valid_body())));
        assert_eq!(response.status, 201);
        let location = response
            .http
            .get_header("location")
            .expect("201 must carry Location")
            .clone();
        assert!(location.starts_with("/neasdf-dnscontext/v1/dns-contexts/"));
        let ctx_id = location.rsplit('/').next().unwrap().to_string();

        let body: serde_json::Value =
            serde_json::from_str(response.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["dnsContextId"], ctx_id);
        assert_eq!(body["self"], location);
        assert_eq!(body["supi"], "imsi-001010000000001");

        let stored = easdf_self()
            .read()
            .unwrap()
            .dns_context_find(&ctx_id)
            .expect("stored");
        assert_eq!(stored.supi, "imsi-001010000000001");
        assert_eq!(stored.pdu_session_id, 5);
    }

    #[test]
    fn dns_context_create_missing_mandatory_ies_returns_400() {
        let no_body = as_smf(SbiRequest::post("/neasdf-dnscontext/v1/dns-contexts"));
        assert_eq!(block_on(handle_dns_context_create(&no_body)).status, 400);

        let missing_supi = create_request(serde_json::json!({"pduSessionId": 5}));
        let response = block_on(handle_dns_context_create(&missing_supi));
        assert_eq!(response.status, 400, "missing supi must be 400");
        let body: serde_json::Value =
            serde_json::from_str(response.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "MANDATORY_IE_MISSING");

        let missing_psi = create_request(serde_json::json!({"supi": "imsi-1"}));
        assert_eq!(
            block_on(handle_dns_context_create(&missing_psi)).status,
            400,
            "missing pduSessionId must be 400"
        );
    }

    #[test]
    fn dns_context_update_replaces_and_404s_unknown() {
        let _guard = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);

        let created = block_on(handle_dns_context_create(&create_request(valid_body())));
        let ctx_id = created
            .http
            .get_header("location")
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();

        let update = as_smf(
            SbiRequest::put(format!("/neasdf-dnscontext/v1/dns-contexts/{ctx_id}"))
                .with_json_body(
                    &serde_json::json!({"supi": "imsi-002020000000002", "pduSessionId": 7}),
                )
                .expect("serialize"),
        );
        let response = block_on(handle_dns_context_update(&ctx_id, &update));
        assert_eq!(response.status, 200);
        let stored = easdf_self()
            .read()
            .unwrap()
            .dns_context_find(&ctx_id)
            .expect("still stored");
        assert_eq!(stored.supi, "imsi-002020000000002");
        assert_eq!(stored.pdu_session_id, 7);
        assert_eq!(stored.id, ctx_id, "resource ID survives the replace");

        let response = block_on(handle_dns_context_update("absent", &update));
        assert_eq!(response.status, 404, "unknown context must be 404");
    }

    #[test]
    fn dns_context_delete_returns_204_then_404() {
        let _guard = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);

        let created = block_on(handle_dns_context_create(&create_request(valid_body())));
        let ctx_id = created
            .http
            .get_header("location")
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();

        let delete = as_smf(SbiRequest::delete(format!(
            "/neasdf-dnscontext/v1/dns-contexts/{ctx_id}"
        )));
        assert_eq!(
            block_on(handle_dns_context_delete(&ctx_id, &delete)).status,
            204
        );
        assert!(easdf_self()
            .read()
            .unwrap()
            .dns_context_find(&ctx_id)
            .is_none());
        assert_eq!(
            block_on(handle_dns_context_delete(&ctx_id, &delete)).status,
            404
        );
    }

    #[test]
    fn a_late_delete_of_a_taken_over_context_is_204_3049() {
        let _g = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);
        let create = || {
            let mut body = valid_body();
            body["ueIpv4Address"] = "10.45.0.2".into();
            let resp = block_on(easdf_sbi_request_handler(create_request(body)));
            assert_eq!(resp.status, 201);
            resp.http.get_header("Location").cloned().expect("Location")
        };
        let (stale, live) = (create(), create());
        let delete = |location: &str, smf: &str| {
            let mut request = SbiRequest::delete(location);
            request.oauth2_subject = Some(smf.to_string());
            block_on(easdf_sbi_request_handler(request)).status
        };
        assert_eq!(delete(&stale, "5mf00000-3049-4000-8000-00000000000b"), 403);
        assert_eq!(delete(&stale, TEST_SMF), 204);
        assert_eq!(delete(&stale, TEST_SMF), 404, "known once");
        assert_eq!(delete(&live, TEST_SMF), 204);

        let page = metrics::render_prometheus();
        for name in [
            "easdf_dns_contexts",
            "easdf_dns_contexts_limit",
            "easdf_dns_context_creates_total",
            "easdf_dns_contexts_removed_total",
        ] {
            assert!(nextgcore_metrics::nf::has_series(&page, name), "{name}");
        }
        easdf_context_final();
    }

    #[test]
    fn dns_context_create_at_capacity_returns_507() {
        let _guard = lock_globals();
        easdf_context_final();
        easdf_context_init(1);

        let first = block_on(handle_dns_context_create(&create_request(valid_body())));
        assert_eq!(first.status, 201);
        let second = block_on(handle_dns_context_create(&create_request(valid_body())));
        assert_eq!(second.status, 507, "cap exhaustion must be 507");
        let body: serde_json::Value =
            serde_json::from_str(second.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "MAX_DNS_CONTEXTS_REACHED");

        // Restore default test capacity.
        easdf_context_final();
        easdf_context_init(1024);
    }

    // ── DNS query endpoint (acceptance: configured FQDN resolves; miss has
    //    defined behavior) ────────────────────────────────────────────────────

    /// Build a dns-query request the way the production SBI server delivers
    /// it: path-only URI with the query pairs in `http.params` (issue #21
    /// review finding — `header.uri` carries no query string in production).
    fn dns_query_request(fqdn: Option<&str>) -> SbiRequest {
        let mut request = SbiRequest::get("/neasdf-dnscontext/v1/dns-queries");
        if let Some(fqdn) = fqdn {
            request.http.set_param("fqdn", fqdn);
        }
        request
    }

    #[test]
    fn dns_query_hit_returns_eas_addresses() {
        let _guard = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);

        let response = block_on(handle_dns_query(&dns_query_request(Some(
            "app.edge.example.com",
        ))));
        assert_eq!(response.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(response.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["action"], "RESOLVE");
        assert_eq!(body["easAddresses"][0], "10.60.0.10");

        // Fallback surface: a raw URI query (requests built without the
        // server glue) still resolves.
        let raw = SbiRequest::get("/neasdf-dnscontext/v1/dns-queries?fqdn=app.edge.example.com");
        assert_eq!(block_on(handle_dns_query(&raw)).status, 200);
    }

    #[test]
    fn dns_query_miss_behaviors_and_missing_param() {
        let _guard = lock_globals();

        // NXDOMAIN miss → 404 FQDN_NOT_FOUND.
        reset_context(DnsMissBehavior::NxDomain);
        let request = dns_query_request(Some("other.example.org"));
        let response = block_on(handle_dns_query(&request));
        assert_eq!(response.status, 404);
        let body: serde_json::Value =
            serde_json::from_str(response.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "FQDN_NOT_FOUND");

        // Forward miss → 200 FORWARD with the upstream.
        reset_context(DnsMissBehavior::Forward("10.0.0.53:53".to_string()));
        let response = block_on(handle_dns_query(&request));
        assert_eq!(response.status, 200);
        let body: serde_json::Value =
            serde_json::from_str(response.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["action"], "FORWARD");
        assert_eq!(body["dnsServer"], "10.0.0.53:53");

        // Missing/empty fqdn → 400 (both the params and raw-URI surfaces).
        assert_eq!(
            block_on(handle_dns_query(&dns_query_request(None))).status,
            400
        );
        assert_eq!(
            block_on(handle_dns_query(&dns_query_request(Some("")))).status,
            400
        );
        let raw = SbiRequest::get("/neasdf-dnscontext/v1/dns-queries?fqdn=");
        assert_eq!(block_on(handle_dns_query(&raw)).status, 400);
    }

    #[test]
    fn enabled_toggle_resolution_is_off_by_default() {
        assert!(!resolve_enabled(false, None), "off by default");
        assert!(!resolve_enabled(false, Some(false)));
        assert!(resolve_enabled(true, None), "CLI flag enables");
        assert!(resolve_enabled(false, Some(true)), "YAML enables");
    }

    #[test]
    fn dns_context_create_malformed_json_returns_400() {
        let request = as_smf(
            SbiRequest::post("/neasdf-dnscontext/v1/dns-contexts")
                .with_body("{not json", "application/json"),
        );
        let response = block_on(handle_dns_context_create(&request));
        assert_eq!(response.status, 400, "malformed JSON must be 400");
        let body: serde_json::Value =
            serde_json::from_str(response.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["cause"], "INVALID_JSON");
    }

    /// #1865: a DNS context and a baseline DNS pattern are bound to the SMF
    /// that created them (verified certificate NF Instance ID, else token
    /// `sub`), and only that SMF may update, read or delete them. Through the
    /// real router.
    ///
    /// A create whose certificate and token disagree is 403 and stores
    /// nothing. A foreign token, a foreign certificate, a mismatch and an
    /// anonymous caller each get 403 on every routed method and leave the
    /// resource as it was. The owner then succeeds, and a replace keeps the
    /// binding.
    ///
    /// REVERT-VERIFIED, each separately: the DNS-context check dropped
    /// (`refuse_non_owner_of_dns_context` always `None`: the foreign PUT gets
    /// 200); the pattern check dropped (the foreign GET gets 200); the owner
    /// not recorded (`with_owner` ignores it: `stored.owner` is None); the
    /// replace not carrying the owner (`ctx.owner` left None: the owner is lost
    /// after the PUT); and the create refusal ignored (`Err(_) => None`: the
    /// mixed create stores a context).
    #[test]
    fn dns_contexts_and_baseline_patterns_are_managed_only_by_their_creator_1865() {
        let _guard = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);
        const OTHER: &str = "0be50000-1865-4000-8000-00000000000b";
        let intruders = || {
            let foreign_token = |mut r: SbiRequest| {
                r.oauth2_subject = Some(OTHER.into());
                r
            };
            let foreign_cert = |mut r: SbiRequest| {
                r.peer_cert_nf_instance_id = Some(OTHER.into());
                // #2065: typed, as a consumer's certificate is (RFC 9310).
                r.peer_cert_nf_types = vec!["SMF".into()];
                r
            };
            let mismatch = |mut r: SbiRequest| {
                r.peer_cert_nf_instance_id = Some(OTHER.into());
                // #2065: typed, as a consumer's certificate is (RFC 9310).
                r.peer_cert_nf_types = vec!["SMF".into()];
                r.oauth2_subject = Some(TEST_SMF.into());
                r
            };
            let anonymous = |r: SbiRequest| r;
            [
                (
                    "foreign token",
                    Box::new(foreign_token) as Box<dyn Fn(SbiRequest) -> SbiRequest>,
                ),
                ("foreign certificate", Box::new(foreign_cert)),
                ("certificate/token mismatch", Box::new(mismatch)),
                ("anonymous", Box::new(anonymous)),
            ]
        };
        let ctx_count = || easdf_self().read().unwrap().dns_context_count();

        // DNS context: a mismatched create stores nothing.
        let before = ctx_count();
        let mut mixed = create_request(valid_body());
        mixed.peer_cert_nf_instance_id = Some(OTHER.into());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        mixed.peer_cert_nf_types = vec!["SMF".into()];
        assert_eq!(block_on(easdf_sbi_request_handler(mixed)).status, 403);
        assert_eq!(ctx_count(), before, "a refused create stores nothing");

        let created = block_on(easdf_sbi_request_handler(create_request(valid_body())));
        assert_eq!(created.status, 201);
        let location = created.http.get_header("location").cloned().unwrap();
        let ctx_id = location.rsplit('/').next().unwrap().to_string();
        let stored = || easdf_self().read().unwrap().dns_context_find(&ctx_id);
        assert_eq!(stored().unwrap().owner.as_deref(), Some(TEST_SMF));
        let raw_before = stored().unwrap().raw;
        let put = || {
            SbiRequest::put(location.clone())
                .with_json_body(&serde_json::json!({"supi": "imsi-1865", "pduSessionId": 9}))
                .unwrap()
        };
        for (who, as_who) in intruders() {
            for req in [put(), SbiRequest::delete(location.clone())] {
                let method = req.header.method.clone();
                let resp = block_on(easdf_sbi_request_handler(as_who(req)));
                assert_eq!(resp.status, 403, "DNS context {method} by {who}");
                let now = stored().unwrap_or_else(|| panic!("{method} by {who} removed it"));
                assert_eq!(now.raw, raw_before, "{method} by {who} changed it");
            }
        }
        // The owner may; a replace keeps the binding.
        assert_eq!(
            block_on(easdf_sbi_request_handler(as_smf(put()))).status,
            200
        );
        assert_eq!(stored().unwrap().supi, "imsi-1865");
        assert_eq!(stored().unwrap().owner.as_deref(), Some(TEST_SMF));
        let delete = as_smf(SbiRequest::delete(location.clone()));
        assert_eq!(block_on(easdf_sbi_request_handler(delete)).status, 204);
        assert!(stored().is_none());

        // Baseline DNS pattern.
        let body = serde_json::json!({
            "domainNames": ["*.b1865.example.com"], "easIpAddresses": ["10.18.6.5"]
        });
        let create = || {
            SbiRequest::post(BASELINE_PATTERNS_PATH)
                .with_json_body(&body)
                .unwrap()
        };
        let patterns = || easdf_self().read().unwrap().baseline_pattern_count();
        let before = patterns();
        let mut mixed = as_smf(create());
        mixed.peer_cert_nf_instance_id = Some(OTHER.into());
        // #2065: typed, as a consumer's certificate is (RFC 9310).
        mixed.peer_cert_nf_types = vec!["SMF".into()];
        assert_eq!(block_on(easdf_sbi_request_handler(mixed)).status, 403);
        assert_eq!(patterns(), before, "a refused create stores nothing");
        let resp = block_on(easdf_sbi_request_handler(as_smf(create())));
        assert_eq!(resp.status, 201);
        let location = resp.http.get_header("location").cloned().unwrap();
        let id = location.rsplit('/').next().unwrap().to_string();
        assert_eq!(
            easdf_self()
                .read()
                .unwrap()
                .baseline_pattern_owner(&id)
                .as_deref(),
            Some(TEST_SMF)
        );
        for (who, as_who) in intruders() {
            for req in [
                SbiRequest::get(location.clone()),
                SbiRequest::put(location.clone())
                    .with_json_body(&serde_json::json!({
                        "domainNames": ["*.b1865.example.com"], "easIpAddresses": ["10.66.6.6"]
                    }))
                    .unwrap(),
                SbiRequest::delete(location.clone()),
            ] {
                let method = req.header.method.clone();
                let resp = block_on(easdf_sbi_request_handler(as_who(req)));
                assert_eq!(resp.status, 403, "baseline pattern {method} by {who}");
                let rule = easdf_self().read().unwrap().baseline_pattern_find(&id);
                assert_eq!(
                    rule.unwrap().eas_addresses,
                    ["10.18.6.5"],
                    "{method} by {who}"
                );
                assert!(
                    easdf_self()
                        .read()
                        .unwrap()
                        .baseline_pattern_find(&id)
                        .is_some(),
                    "{method} by {who} removed it"
                );
            }
        }
        let read = as_smf(SbiRequest::get(location.clone()));
        assert_eq!(block_on(easdf_sbi_request_handler(read)).status, 200);
        let delete = as_smf(SbiRequest::delete(location.clone()));
        assert_eq!(block_on(easdf_sbi_request_handler(delete)).status, 204);
        assert_eq!(
            easdf_self().read().unwrap().baseline_pattern_owner(&id),
            None,
            "a removed pattern's owner is forgotten"
        );
    }

    /// #3047: under `production` the listener serves only known sources; under `dev`
    /// everybody, until networks are configured. A value that cannot be used is an error.
    #[cfg(feature = "dns-udp")]
    #[test]
    fn the_dns_listener_is_open_only_under_dev_3047() {
        use nextgcore_sbi::security::SbiProfile::{Dev, Production};
        let stranger = "198.51.100.1".parse().unwrap();
        let admits = |yaml: &str, profile| {
            let dns: DnsYaml = serde_yaml::from_str(yaml).expect("yaml");
            dns_access(Some(&dns), profile).map(|a| a.sources.admits(stranger, false))
        };
        assert!(admits("{}", Dev).unwrap());
        assert!(!admits("{}", Production).unwrap());
        assert!(!admits("allowed_sources: [10.45.0.0/16]", Dev).unwrap());
        assert!(admits("allowed_sources: [198.51.100.0/24]", Production).unwrap());
        for bad in [
            "allowed_sources: [ue-pool]",
            "max_queries: 0",
            "max_queries_per_source: 0",
            "max_forwards: 0",
            "max_tcp_connections: 0",
            "max_tcp_connections_per_source: 0",
        ] {
            assert!(admits(bad, Dev).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_malformed_configuration_file_is_an_error_3054() {
        let path = std::env::temp_dir().join(format!("easdf-{}.yaml", uuid::Uuid::new_v4()));
        let path = path.to_str().unwrap();
        assert!(load_config(path).unwrap().is_none(), "no file");
        for (content, good) in [
            ("# nothing\n", true),
            ("easdf: {enabled: true}", true),
            ("easdf: {enabled: maybe}", false),
        ] {
            std::fs::write(path, content).unwrap();
            assert_eq!(load_config(path).is_ok(), good, "{content}");
        }
        std::fs::remove_file(path).unwrap();
    }

    /// #3054: a certificate that cannot be read, or an unknown key, stops the start.
    #[cfg(feature = "dns-udp")]
    #[test]
    fn dns_over_tls_is_off_until_it_can_be_served_3054() {
        let read = |yaml: &str| {
            let dns: DnsYaml = serde_yaml::from_str(yaml).map_err(|e| anyhow::anyhow!(e))?;
            dns_over_tls(Some(&dns))
        };
        assert!(read("{}").unwrap().is_none());
        for bad in [
            "tls: {cert: /nonexistent/a.crt, key: /nonexistent/a.key}",
            "tls: {cert: /nonexistent/a.crt}",
            "tls: {cert: a, key: b, ports: 853}",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    /// #3054, #3059: what the NF profile says of the listeners.
    #[cfg(feature = "dns-udp")]
    #[test]
    fn the_profile_names_the_dns_listeners_3059() {
        use serde_json::json;
        let info = |yaml: &str, tls| {
            let dns: DnsYaml = serde_yaml::from_str(yaml).expect("yaml");
            easdf_info_list(&dns_listeners(Some(&dns), "0.0.0.0", 53).unwrap(), &[], tls)
        };
        assert_eq!(info("{}", false), None);
        assert_eq!(info("{udp_address: 127.0.0.1}", false), None);
        // #3326: a wildcard address stands for the advertised ones.
        let advertised = ["10.0.0.9".parse().unwrap()];
        let listeners = dns_listeners(None, "0.0.0.0", 53).unwrap();
        assert_eq!(
            easdf_info_list(&listeners, &advertised, false),
            Some(json!({ "1": { "easdfN6IpAddressList": [{ "ipv4Addr": "10.0.0.9" }] } }))
        );
        assert_eq!(
            info("{}", true),
            Some(json!({ "1": { "dnsSecurityProtocols": ["TLS"] } }))
        );
        // #3060: the data network of a listener without an address, and one for all.
        let yaml = "listeners: [{address: 127.0.0.1}, \
             {address: 127.0.0.2, dnn: b, s_nssai: {sst: 1}}]";
        assert_eq!(
            info(yaml, false),
            Some(json!({ "1": {}, "2": { "sNssaiEasdfInfoList": [{
                "sNssai": { "sst": 1 }, "dnnEasdfInfoList": [{ "dnn": "b" }],
            }] } }))
        );
        // A DNN alone cannot be said in the profile, and is not made to look like all.
        let yaml = "listeners: [{address: 10.0.0.1}, {address: 10.0.0.2, dnn: a}, \
             {address: '2001:db8::1', dnn: b, s_nssai: {sst: 1, sd: '00000a'}}, \
             {address: 10.0.0.4, s_nssai: {sst: 2}}]";
        assert_eq!(
            info(yaml, false),
            Some(json!({
                "1": { "easdfN6IpAddressList": [{ "ipv4Addr": "10.0.0.1" }] },
                "2": {
                    "easdfN6IpAddressList": [{ "ipv6Addr": "2001:db8::1" }],
                    "sNssaiEasdfInfoList": [{
                        "sNssai": { "sst": 1, "sd": "00000A" },
                        "dnnEasdfInfoList": [{ "dnn": "b" }],
                    }],
                },
                "3": {
                    "easdfN6IpAddressList": [{ "ipv4Addr": "10.0.0.4" }],
                    "sNssaiEasdfInfoList": [{
                        "sNssai": { "sst": 2 },
                        "dnnEasdfInfoList": [{ "dnn": "*" }],
                    }],
                },
            }))
        );
    }

    /// #3051: the listeners of the configuration, each with its data network. Without a list
    /// there is one for every network, as before.
    #[cfg(feature = "dns-udp")]
    #[test]
    fn dns_listeners_are_read_with_their_data_network_3051() {
        let read = |yaml: &str| {
            let dns: DnsYaml = serde_yaml::from_str(yaml).expect("yaml");
            dns_listeners(Some(&dns), "127.0.0.1", 53)
        };
        let one = read("{udp_address: 10.0.0.1, udp_port: 5353}").unwrap();
        assert_eq!(
            one,
            vec![("10.0.0.1:5353".parse().unwrap(), Default::default())]
        );
        let two = read(
            "listeners: [{address: 10.0.0.1, dnn: internet}, \
             {address: 10.0.0.2, port: 5353, dnn: corp, s_nssai: {sst: 1, sd: '00000a'}}]",
        )
        .unwrap();
        let network = |dnn, s_nssai| data_network::DataNetwork::new(Some(dnn), s_nssai).unwrap();
        assert_eq!(
            two,
            vec![
                ("10.0.0.1:53".parse().unwrap(), network("internet", None)),
                (
                    "10.0.0.2:5353".parse().unwrap(),
                    network("corp", Some((1, Some("00000A"))))
                ),
            ]
        );
        assert!(read("listeners: [{address: 10.0.0.1, dnn: ''}]").is_err());
        assert!(read("listeners: [{address: easdf.example.com}]").is_err());
    }

    /// #3048: an SMF that takes the connection and never answers does not hold back the
    /// answer: it comes after `report_wait_ms`. After three such reports the answers do
    /// not wait for that SMF at all.
    ///
    /// REVERT-VERIFIED: with the report awaited to its end, the first query takes the 5 s
    /// of the report's own limit.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_hanging_smf_does_not_hold_back_the_answer_3048() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _g = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);
        if let Ok(mut c) = easdf_self().write() {
            c.set_report_wait(Duration::from_millis(100));
        }
        // Connections stay in the backlog: accepted by the kernel, never answered.
        let smf = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let body = serde_json::json!({
            "supi": "imsi-001010000000001",
            "pduSessionId": 5,
            "notificationUri": format!("http://{}/report/t", smf.local_addr().unwrap()),
            "dnsHandlingRules": [{"domainNames": ["*.edge.example.com"], "reportInd": true}],
        });
        let created = easdf_sbi_request_handler(create_request(body)).await;
        let created: serde_json::Value =
            serde_json::from_str(created.http.content.as_deref().unwrap()).unwrap();
        let mut query = SbiRequest::get("/neasdf-dnscontext/v1/dns-queries");
        query.http.set_param("fqdn", "app.edge.example.com");
        query
            .http
            .set_param("dns-context-id", created["dnsContextId"].as_str().unwrap());

        let waits = |outcome| metrics::REPORT_WAITS.get(&[outcome]);
        let (late, skipped) = (waits("late"), waits("skipped"));
        for _ in 0..4 {
            let started = std::time::Instant::now();
            assert_eq!(easdf_sbi_request_handler(query.clone()).await.status, 200);
            assert!(started.elapsed() < Duration::from_secs(2));
        }
        assert_eq!(waits("late") - late, 3);
        assert_eq!(waits("skipped") - skipped, 1);
        easdf_context_final();
    }

    /// #3046: a DNS server address that cannot be used is refused when the rule is
    /// created or updated, and nothing is stored.
    ///
    /// REVERT-VERIFIED: without the check the create is answered 201.
    #[test]
    fn a_rule_with_an_unusable_dns_server_is_refused_3046() {
        let _g = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);
        let body = |server: serde_json::Value| {
            serde_json::json!({
                "supi": "imsi-001010000000001",
                "pduSessionId": 5,
                "dnsHandlingRules": [
                    {"domainNames": ["a.example.com"], "reportInd": true},
                    {"domainNames": ["b.example.com"], "forwardTo": server},
                ],
            })
        };
        let post = |b| block_on(easdf_sbi_request_handler(create_request(b)));
        for bad in [
            serde_json::json!("dns.example.com"),
            serde_json::json!("10.0.0.300"),
            serde_json::json!(53),
        ] {
            let resp = post(body(bad.clone()));
            assert_eq!(resp.status, 400, "{bad}");
            assert!(resp
                .http
                .content
                .as_deref()
                .is_some_and(|c| c.contains("OPTIONAL_IE_INCORRECT") && c.contains("forwardTo")));
        }
        let count = || easdf_self().read().map(|c| c.dns_context_count()).ok();
        assert_eq!(count(), Some(0));

        let created = post(body(serde_json::json!("10.0.0.53:5353")));
        assert_eq!(created.status, 201);
        let location = created
            .http
            .get_header("Location")
            .cloned()
            .expect("Location");
        let mut put = create_request(body(serde_json::json!("not-an-address")));
        put.header.method = "PUT".into();
        put.header.uri = location;
        assert_eq!(block_on(easdf_sbi_request_handler(put)).status, 400);

        let pattern = as_smf(
            SbiRequest::post(BASELINE_PATTERNS_PATH)
                .with_json_body(&serde_json::json!({
                    "domainNames": ["c.example.com"], "forwardTo": "dns.example.com"
                }))
                .expect("body"),
        );
        assert_eq!(block_on(easdf_sbi_request_handler(pattern)).status, 400);
        easdf_context_final();
    }

    // ── Router ───────────────────────────────────────────────────────────────
    #[test]
    fn router_unknown_path_404_and_wrong_method_405() {
        let unknown = SbiRequest::get("/neasdf-baseline/v1/whatever");
        assert_eq!(block_on(easdf_sbi_request_handler(unknown)).status, 404);

        let wrong = SbiRequest::get("/neasdf-dnscontext/v1/dns-contexts");
        assert_eq!(block_on(easdf_sbi_request_handler(wrong)).status, 405);
    }

    // ─── #114: rule evaluation, DNS-message report, baseline patterns ────────

    /// #114 acceptance: a context's handling rule answers a query for an FQDN
    /// that is **absent from the static EAS map**.
    ///
    /// That absence is the point: before this, resolution consulted only the
    /// static map, so a per-session context had no effect on any answer. An FQDN
    /// present in the map could not distinguish the two.
    #[test]
    fn a_context_rule_answers_an_fqdn_absent_from_the_eas_map() {
        let _g = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);

        // Sanity: the FQDN is NOT in the static map, so without the rule this is
        // a miss. Asserted, so the test cannot pass because the map happened to
        // contain it.
        let ctx = easdf_self();
        assert_eq!(
            ctx.read().unwrap().resolve_fqdn("shop.edge2.example.com"),
            ResolveOutcome::Miss,
            "the FQDN must be absent from the static map for this test to mean anything"
        );

        let body = serde_json::json!({
            "supi": "imsi-001010000000001",
            "pduSessionId": 5,
            "dnsHandlingRules": [{
                "domainNames": ["*.edge2.example.com"],
                "easIpAddresses": ["10.70.0.7"]
            }]
        });
        let resp = block_on(easdf_sbi_request_handler(create_request(body)));
        assert_eq!(resp.status, 201);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let ctx_id = created["dnsContextId"].as_str().unwrap().to_string();

        // Scoped to the context, the rule answers.
        let mut query = SbiRequest::get("/neasdf-dnscontext/v1/dns-queries");
        query.http.set_param("fqdn", "shop.edge2.example.com");
        query.http.set_param("dns-context-id", &ctx_id);
        let resp = block_on(easdf_sbi_request_handler(query));
        assert_eq!(resp.status, 200);
        let answer: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(answer["action"], "RESOLVE");
        assert_eq!(answer["easAddresses"][0], "10.70.0.7");

        // UNSCOPED, the same query is still a miss: one session's rules must not
        // answer another's (or an anonymous) query.
        let mut query = SbiRequest::get("/neasdf-dnscontext/v1/dns-queries");
        query.http.set_param("fqdn", "shop.edge2.example.com");
        assert_eq!(
            block_on(easdf_sbi_request_handler(query)).status,
            404,
            "an unscoped query must not be answered from some session's rules"
        );
    }

    /// #114: a rule can forward, and an update REPARSES the rules — storing the
    /// new body while keeping the old rules would pass a read-back assertion and
    /// change nothing about what the EASDF answers.
    #[test]
    fn an_update_reparses_the_handling_rules() {
        let _g = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);

        let body = serde_json::json!({
            "supi": "imsi-1", "pduSessionId": 1,
            "dnsHandlingRules": [{
                "domainNames": ["a.edge3.example.com"], "easIpAddresses": ["10.1.1.1"]
            }]
        });
        let resp = block_on(easdf_sbi_request_handler(create_request(body)));
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let ctx_id = created["dnsContextId"].as_str().unwrap().to_string();

        // Replace the rule with a FORWARD rule for a different name.
        let update = as_smf(
            SbiRequest::put(format!("/neasdf-dnscontext/v1/dns-contexts/{ctx_id}"))
                .with_json_body(&serde_json::json!({
                    "supi": "imsi-1", "pduSessionId": 1,
                    "dnsHandlingRules": [{
                        "domainNames": ["b.edge3.example.com"],
                        "forwardTo": "10.0.0.53"
                    }]
                }))
                .unwrap(),
        );
        assert_eq!(block_on(easdf_sbi_request_handler(update)).status, 200);

        let resolve = |fqdn: &str| {
            let ctx = easdf_self();
            let guard = ctx.read().unwrap();
            guard.resolve_in_context(&ctx_id, fqdn).0
        };
        assert_eq!(
            resolve("b.edge3.example.com"),
            ResolveOutcome::Forward("10.0.0.53".to_string()),
            "the new rule must be in effect"
        );
        assert_eq!(
            resolve("a.edge3.example.com"),
            ResolveOutcome::Miss,
            "the replaced rule must be gone, not merely shadowed"
        );
    }

    /// #114 acceptance: a reporting-enabled rule emits a DNS-message report to
    /// the SMF's callback URI, carrying the FQDN and the resolved EAS address(es).
    // The `GLOBAL_TEST_LOCK` is a `std::sync::Mutex` shared with this module's
    // SYNCHRONOUS tests, which cannot await. Two locks -- a std one for the sync
    // tests and a tokio one for this -- would be two disjoint agreements about the
    // same process-global context, which is the bug the single lock exists to
    // prevent. Holding it across the awaits below is safe here because these tests
    // are its only holders and none of them blocks on another.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_reporting_rule_emits_a_dns_message_report() {
        // #1666: the notification client follows the SBI profile, and this
        // drives it at a loopback plaintext peer, i.e. a dev deployment.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let _g = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);

        // A loopback "SMF" that records the report it receives.
        let seen: std::sync::Arc<Mutex<Vec<serde_json::Value>>> =
            std::sync::Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let (port_listener, port_addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let port = port_addr.port();
        let smf = nextgcore_sbi::server::SbiServer::on_listener(
            nextgcore_sbi::server::SbiServerConfig::new(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                port,
            ))),
            port_listener,
        );
        smf.start(move |req: SbiRequest| {
            let sink = sink.clone();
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
        .expect("smf sink start");

        let body = serde_json::json!({
            "supi": "imsi-001010000000001",
            "pduSessionId": 5,
            "notificationUri": format!("http://127.0.0.1:{port}/nsmf-pdusession/v1/easdf-dns-reports"),
            "dnsHandlingRules": [{
                "domainNames": ["*.edge4.example.com"],
                "easIpAddresses": ["10.80.0.8"],
                "reportInd": true
            }]
        });
        let resp = easdf_sbi_request_handler(create_request(body)).await;
        assert_eq!(resp.status, 201);
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let ctx_id = created["dnsContextId"].as_str().unwrap().to_string();

        let mut query = SbiRequest::get("/neasdf-dnscontext/v1/dns-queries");
        query.http.set_param("fqdn", "vr.edge4.example.com");
        query.http.set_param("dns-context-id", &ctx_id);
        assert_eq!(easdf_sbi_request_handler(query).await.status, 200);

        // The handler waits for the report, so it is already delivered.
        let reports = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(reports.len(), 1, "exactly one report, got {reports:?}");
        assert_eq!(reports[0]["fqdn"], "vr.edge4.example.com");
        assert_eq!(reports[0]["action"], "RESOLVE");
        assert_eq!(reports[0]["easIpAddresses"][0], "10.80.0.8");
        assert_eq!(reports[0]["dnsContextId"], ctx_id);

        // A rule WITHOUT reportInd emits nothing.
        let body = serde_json::json!({
            "supi": "imsi-2", "pduSessionId": 6,
            "notificationUri": format!("http://127.0.0.1:{port}/nsmf-pdusession/v1/easdf-dns-reports"),
            "dnsHandlingRules": [{
                "domainNames": ["*.quiet.example.com"], "easIpAddresses": ["10.80.0.9"]
            }]
        });
        let resp = easdf_sbi_request_handler(create_request(body)).await;
        let created: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        let quiet_id = created["dnsContextId"].as_str().unwrap().to_string();
        let mut query = SbiRequest::get("/neasdf-dnscontext/v1/dns-queries");
        query.http.set_param("fqdn", "x.quiet.example.com");
        query.http.set_param("dns-context-id", &quiet_id);
        assert_eq!(easdf_sbi_request_handler(query).await.status, 200);
        assert_eq!(
            seen.lock().unwrap_or_else(|e| e.into_inner()).len(),
            1,
            "a rule without reportInd must not report"
        );

        smf.stop().await.expect("stop");
    }

    /// #3057: PUT replaces a baseline pattern, and a query gets the old or the new answer at
    /// every moment. A body that cannot be used changes nothing, and an unknown ID is 404.
    #[test]
    fn a_baseline_pattern_is_replaced_in_one_step_3057() {
        let _g = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);
        let body = |address: &str| serde_json::json!({"domainNames": ["*.b3057.example.com"], "easIpAddresses": [address]});
        let send = |request: SbiRequest, body: &serde_json::Value| {
            block_on(easdf_sbi_request_handler(as_smf(
                request.with_json_body(body).unwrap(),
            )))
        };
        let created = send(SbiRequest::post(BASELINE_PATTERNS_PATH), &body("10.0.0.1"));
        let location = created.http.get_header("location").cloned().unwrap();
        let resolve = || {
            let ctx = easdf_self();
            let ctx = ctx.read().unwrap();
            match ctx.resolve_fqdn("a.b3057.example.com") {
                context::ResolveOutcome::Resolved(addresses) => addresses,
                other => panic!("a query missed: {other:?}"),
            }
        };

        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let queries = scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    let answer = resolve();
                    assert!(
                        answer == ["10.0.0.1"] || answer == ["10.0.0.2"],
                        "{answer:?}"
                    );
                }
            });
            for i in 0..100 {
                let address = if i % 2 == 0 { "10.0.0.1" } else { "10.0.0.2" };
                let resp = send(SbiRequest::put(location.clone()), &body(address));
                assert_eq!(resp.status, 200);
            }
            done.store(true, Ordering::SeqCst);
            queries.join().unwrap();
        });
        assert_eq!(resolve(), ["10.0.0.2"]);

        let refused = send(
            SbiRequest::put(location.clone()),
            &serde_json::json!({"domainNames": ["*.b3057.example.com"]}),
        );
        assert_eq!(refused.status, 400);
        assert_eq!(resolve(), ["10.0.0.2"]);
        let unknown = SbiRequest::put(format!("{BASELINE_PATTERNS_PATH}/none"));
        assert_eq!(send(unknown, &body("10.0.0.3")).status, 404);
    }

    /// #114 acceptance: `Neasdf_BaselineDNSPattern` Create/Read/Delete, and the
    /// service appears in the NFProfile registration payload.
    #[test]
    fn baseline_dns_pattern_crud_and_nf_profile_advertisement() {
        let _g = lock_globals();
        reset_context(DnsMissBehavior::NxDomain);

        // Create.
        let create = as_smf(
            SbiRequest::post("/neasdf-baselinednspattern/v1/baseline-dns-patterns")
                .with_json_body(&serde_json::json!({
                    "domainNames": ["*.baseline.example.com"],
                    "easIpAddresses": ["10.90.0.9"]
                }))
                .unwrap(),
        );
        let resp = block_on(easdf_sbi_request_handler(create));
        assert_eq!(resp.status, 201);
        let location = resp.http.get_header("location").cloned().expect("Location");
        assert!(
            location.starts_with(BASELINE_PATTERNS_PATH),
            "got {location}"
        );
        let id = location.rsplit('/').next().unwrap().to_string();

        // Read.
        let read = as_smf(SbiRequest::get(format!("{BASELINE_PATTERNS_PATH}/{id}")));
        let resp = block_on(easdf_sbi_request_handler(read));
        assert_eq!(resp.status, 200);
        let got: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(got["domainNames"][0], "*.baseline.example.com");
        assert_eq!(got["easIpAddresses"][0], "10.90.0.9");

        // The pattern actually participates in resolution, after the static map.
        let mut query = SbiRequest::get("/neasdf-dnscontext/v1/dns-queries");
        query.http.set_param("fqdn", "a.baseline.example.com");
        let resp = block_on(easdf_sbi_request_handler(query));
        assert_eq!(resp.status, 200);
        let answer: serde_json::Value =
            serde_json::from_str(resp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            answer["easAddresses"][0], "10.90.0.9",
            "a baseline pattern must answer a query the static map missed"
        );

        // A body with no domain pattern is refused.
        let bad = as_smf(
            SbiRequest::post("/neasdf-baselinednspattern/v1/baseline-dns-patterns")
                .with_json_body(&serde_json::json!({"easIpAddresses": ["10.0.0.1"]}))
                .unwrap(),
        );
        assert_eq!(block_on(easdf_sbi_request_handler(bad)).status, 400);

        // Delete, then 404.
        let del = as_smf(SbiRequest::delete(format!("{BASELINE_PATTERNS_PATH}/{id}")));
        assert_eq!(block_on(easdf_sbi_request_handler(del)).status, 204);
        let read = as_smf(SbiRequest::get(format!("{BASELINE_PATTERNS_PATH}/{id}")));
        assert_eq!(block_on(easdf_sbi_request_handler(read)).status, 404);

        // ...and the service is advertised to the NRF. TS 23.501 Table 7.2.25-1
        // lists both EASDF services; only the first used to appear.
        let profile = build_nf_profile(
            "easdf-1",
            "127.0.0.1",
            7777,
            nextgcore_sbi::types::UriScheme::Http,
            Some(serde_json::json!({ "1": { "dnsSecurityProtocols": ["TLS"] } })),
        );
        assert_eq!(
            profile["easdfInfoList"],
            serde_json::json!({ "1": { "dnsSecurityProtocols": ["TLS"] } })
        );
        let names: Vec<&str> = profile["nfServices"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["serviceName"].as_str())
            .collect();
        assert!(names.contains(&"neasdf-dnscontext"), "got {names:?}");
        assert!(
            names.contains(&"neasdf-baselinednspattern"),
            "the second EASDF service must be advertised, got {names:?}"
        );
    }
}

/// #1322 review: easdfd skips NRF registration with a wildcard bind and nothing to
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
            let profile = build_nf_profile(
                "id",
                host,
                7777,
                nextgcore_sbi::types::UriScheme::Http,
                None,
            );
            let problems =
                nextgcore_sbi::nf_addressing::profile_addressing_problems(&profile, host);
            assert!(problems.is_empty(), "{host}: {problems:?}\n{profile}");
        }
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
            let profile = build_nf_profile("easdf-1791", "10.0.0.1", 7777, cfg.scheme, None);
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
