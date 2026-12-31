//! NextGCore UPF (User Plane Function)
//!
//! Port of src/upf/ - User Plane Function for 5G/LTE core network
//!
//! The UPF is responsible for:
//! - User plane packet routing and forwarding
//! - QoS handling
//! - Traffic usage reporting
//! - Uplink/downlink traffic detection

// `dead_code` is `allow` workspace-wide (`Cargo.toml`, "Future-use code for
// Rel-17/18/20 features"), and #335 asked whether that is what hid two parallel
// models in `context.rs`. Measured: it is not. At `warn` the workspace emits 277
// warnings and upfd emits NONE of them, because the lint does not fire on a `pub`
// item — a `pub fn` added to `context.rs` warns not at all, while the same
// function written `pub(crate)` warns immediately. So the blind spot is
// visibility, not the lint level, and `pub mod` is what created it: it gives
// every item inside an effective visibility of `pub`, in a crate that has no
// external consumers to be `pub` FOR.
//
// `mod context` (crate-private) drops those items to an effective `pub(crate)`,
// which the lint does cover, and the local level re-enables it over the workspace
// `allow`. Together they are what would have caught #325 and #335. Verified by
// probe: a `pub(crate)` method with no caller now fails the build here; before
// this change it was silent.
//
// `deny` and not `warn`, because CI runs `cargo clippy --workspace` with no
// `-D warnings` ("Gate on errors only", `.github/workflows/ci.yml`) -- a `warn`
// here would print into a log nobody reads and gate nothing, which is the same
// mistake as the retry that hid a 20% flake (#308). At `deny` this crate is at
// zero today, so the gate costs nothing to adopt, and future-use code has to say
// what it is waiting for in an `#[allow(dead_code)]` reason rather than resting on
// a workspace-wide blanket -- which is #335's option 2, enforced instead of asked
// for. Scoped to upfd: the workspace has 277 such items, 121 of them in smfd's
// tracked #223, so a workspace sweep is a different change.
#![deny(dead_code)]

use nextgcore_upfd::*;

mod demo_config;

use anyhow::{Context, Result};
use clap::Parser;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use data_plane::DataPlane;
use event::UpfEvent;
use gtp_path::{upf_gtp_close, upf_gtp_final, upf_gtp_init, upf_gtp_open};
use pfcp_path::{pfcp_close, pfcp_open, PfcpPathContext, PfcpServer, PfcpSessionEvent};
use upf_sm::UpfSmContext;

/// NextGCore UPF - User Plane Function
#[derive(Parser, Debug)]
#[command(name = "nextgcore-upfd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "5G Core User Plane Function", long_about = None)]
struct Args {
    /// Configuration file path
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/upf.yaml")]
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

    /// PFCP server address
    #[arg(long, default_value = "127.0.0.4")]
    pfcp_addr: String,

    /// PFCP server port
    #[arg(long, default_value = "8805")]
    pfcp_port: u16,

    /// CP functions (SMF / PGW-C) allowed to set up a PFCP association: IP addresses,
    /// CIDR prefixes or host names, comma-separated (e.g. `172.23.0.4`, `10.0.0.0/8`,
    /// `smf-pfcp.nextg-system.svc.cluster.local`; names are re-resolved every 10 s).
    /// Only the source IP is compared, never the port. Each CP function (Node ID) gets
    /// an association of its own; a listed host may also move the live association of
    /// its Node ID (CP failover). FAIL CLOSED: unset refuses every
    /// Association Setup; `0.0.0.0/0` / `::/0` admit any host (labs only). Security,
    /// TS 29.244 §6.2.6 / TS 33.501 §9.9. `UPF_PFCP_ALLOWED_PEERS` is read when this
    /// flag is not given.
    #[arg(long, default_value = "")]
    pfcp_allowed_peers: String,

    /// GTP-U address the N3/N9 socket is bound to, and the one the F-TEIDs this UPF
    /// chooses carry. With 0.0.0.0, `--gtpu-advertise-addr` is needed too.
    #[arg(long, default_value = "127.0.0.4")]
    gtpu_addr: String,

    /// IPv4 address the GTP-U peers (gNBs, other UPFs) send to, when it is not
    /// `--gtpu-addr`: the UPF binds 0.0.0.0, or is behind an address translation.
    #[arg(long)]
    gtpu_advertise_addr: Option<Ipv4Addr>,

    /// GTP-U port
    #[arg(long, default_value = "2152")]
    gtpu_port: u16,

    /// IPv6 GTP-U address (N3 over IPv6, #918). Optional: without it, downlink to an
    /// IPv6 gNB is dropped and counted.
    #[arg(long)]
    gtpu_addr6: Option<std::net::Ipv6Addr>,

    /// TUN interface name
    #[arg(long, default_value = "ogstun")]
    tun_ifname: String,

    /// TUN interface IP address
    #[arg(long, default_value = "10.45.0.1")]
    tun_ip: String,

    /// TUN interface prefix length
    #[arg(long, default_value = "16", value_parser = clap::value_parser!(u8).range(0..=32))]
    tun_prefix: u8,

    /// IPv6 subnets of the UEs, comma-separated, such as `2001:db8:45::/48`: those that the SMF
    /// has in `smf.session`. The UPF routes them to its TUN device at its start.
    /// `UPF_UE_IPV6_SUBNETS` is read when the flag is not given.
    #[arg(long, default_value = "")]
    ue_ipv6_subnets: String,

    /// Maximum number of sessions [default: 1024]. The load this UPF reports (Load
    /// Control Information, NRF `load`) is the session count as a percentage of it;
    /// 0 means no ceiling, and the load is then the raw session count.
    /// `UPF_MAX_SESSIONS` is read when the flag is not given (nextgsim#476: a
    /// wrapper that execs a fixed command line can still set it).
    #[arg(long)]
    max_sessions: Option<usize>,

    /// How many tasks forward packets (#2766) [default: the CPUs the process may use, at most
    /// 4]. The packets of one tunnel, and the downlink packets of one UE, stay on one of them.
    /// `UPF_WORKERS` is read when the flag is not given.
    #[arg(long)]
    workers: Option<usize>,

    /// Disable data plane (TUN device) - useful for control plane testing
    #[arg(long, default_value = "false")]
    no_dataplane: bool,

    /// NRF base URI (e.g. http://127.0.0.10:7777). G2-2: when set, the UPF
    /// registers a UPF NFProfile with the NRF and reports a real PFCP-session
    /// `/load` gauge on every heartbeat (TS 29.510 §5.2.2.3.2). Empty (the
    /// default) disables the SBI/NRF plane entirely — the UPF then behaves
    /// exactly as before (data-plane-only), so the matched-sim E2E default
    /// path is unchanged.
    #[arg(long, default_value = "")]
    nrf_uri: String,

    /// Per GTP-U path QoS monitoring (TS 29.244 §5.24.5, GPQM; #1389). Off by
    /// default: only when set does this UPF advertise GPQM and act on the GTP-U
    /// Path QoS Control Information an SMF provisions, timing Echo Request probes
    /// of the monitored N3 paths and reporting the delay (RTT/2) in Node Reports.
    /// `UPF_GTPU_PATH_QOS_MONITORING=true` is read when the flag is not given.
    #[arg(long, default_value = "false")]
    gtpu_path_qos_monitoring: bool,

    /// Seconds after the start in which a G-PDU on an unknown TEID is dropped without a
    /// GTP-U Error Indication (TS 23.527 §4.3.2, #2746), so that an SMF can restore its
    /// PFCP sessions before the 5G-AN releases theirs. 0 sends them from the start.
    #[arg(long, default_value = "60")]
    error_indication_holdoff_secs: u64,

    /// DSCP (0-63) of the outer header of the GTP-U packets of a FAR for which the SMF
    /// gives no Transport Level Marking (TS 29.244 §5.4.13, #2757).
    #[arg(long, default_value = "0", value_parser = clap::value_parser!(u8).range(0..=63))]
    default_dscp: u8,

    /// The most memory for downlink packets waiting under BUFF, over all sessions, in
    /// bytes (#2751); each packet counts 256 more than its length. Beyond it the oldest
    /// packets are dropped.
    #[arg(long, default_value = "268435456", value_parser = clap::value_parser!(u64).range(1..))]
    dl_buffer_max_bytes: u64,

    /// The longest a downlink packet waits under BUFF, in seconds (#2751). A later
    /// packet for the UE is then reported to the SMF anew.
    #[arg(long, default_value = "60", value_parser = clap::value_parser!(u64).range(1..))]
    dl_buffer_max_age_secs: u64,

    /// Interval between GTP-U path QoS probes, in milliseconds (with
    /// `--gtpu-path-qos-monitoring`).
    #[arg(long, default_value = "1000")]
    gtpu_path_qos_probe_interval_ms: u64,

    /// N6 delay measurement and reporting (TS 29.244 §5.33.8, UN6DM; #1389).
    /// Off by default: only when set does this UPF advertise UN6DM (the UP
    /// Function Features IE then grows to 10 octets) and STAMP, and act on the
    /// N6 Delay Measurement Control Information an SMF provisions, probing the
    /// measurement endpoints as an unauthenticated STAMP Session-Sender (RFC 8762)
    /// and reporting the one-way delay in Node Reports.
    /// `UPF_N6_DELAY_MEASUREMENT=true` is read when the flag is not given.
    #[arg(long, default_value = "false")]
    n6_delay_measurement: bool,

    /// Interval between STAMP probes to a healthy measurement endpoint, in
    /// milliseconds (with `--n6-delay-measurement`).
    #[arg(long, default_value = "1000")]
    n6_delay_probe_interval_ms: u64,

    /// Per QoS flow per UE QoS monitoring for packet delay (TS 29.244 §5.24.4,
    /// QFQM; #1389 part 3). Off by default: only when set does this UPF advertise
    /// QFQM and act on the QoS Monitoring per QoS flow Control Information of an
    /// SRR, marking downlink G-PDUs (or dummy G-PDUs) of the monitored flows with
    /// QMP and a time stamp, measuring the delay from the NG-RAN's answer and
    /// reporting it in Session Reports. `UPF_QOS_FLOW_MONITORING=true` is read
    /// when the flag is not given.
    #[arg(long, default_value = "false")]
    qos_flow_monitoring: bool,

    /// Interval between QoS Monitoring Packets on a monitored QoS flow, in
    /// milliseconds (with `--qos-flow-monitoring`).
    #[arg(long, default_value = "1000")]
    qos_flow_monitoring_probe_interval_ms: u64,

    /// The NG-RAN and this UPF are time synchronised (with
    /// `--qos-flow-monitoring`): the one-way N3 delays are then T2-T1 and T4-T3.
    /// Without it they are taken as equal, (T2-T1+T4-T3)/2 (TS 23.501 §5.33.3.2).
    /// `UPF_QOS_FLOW_MONITORING_CLOCK_SYNCED=true` is read when not given.
    #[arg(long, default_value = "false")]
    qos_flow_monitoring_clock_synced: bool,

    /// DN prefixes NOT source-NATed (#1455): comma-separated IPv4 prefixes or
    /// addresses (e.g. `10.60.0.0/24`). Traffic from the UE subnet to them leaves
    /// with the UE's own address (ACCEPTs in the `UPF-NAT-EXCLUDE` nat chain,
    /// jumped to from the head of POSTROUTING, so they also win over a MASQUERADE
    /// installed before the UPF), so a DN server can identify the UE by it. The DN
    /// must route the UE subnet back via the UPF. Unset (the default): everything
    /// is masqueraded, as before. A bad entry, or a rule that cannot be installed,
    /// refuses to start.
    /// `UPF_NAT_EXCLUDE` is read when the flag is not given.
    #[arg(long, default_value = "")]
    nat_exclude: String,

    /// Per-session byte counters on `/metrics` (#1455): `off` (the default; the
    /// endpoint is unchanged), `seid` (`upf_session_{ul,dl}_bytes_total{seid}`) or
    /// `seid-ue-ip` (also a `ue_ipv4` label, which puts UE addresses on the
    /// unauthenticated `/metrics`). Never a SUPI. One series per live session,
    /// unbounded: opt-in for small deployments.
    /// `UPF_SESSION_METRICS` is read when the flag is not given.
    #[arg(long)]
    session_metrics: Option<String>,

    /// Network instances with Ethernet PDU sessions (#3509), each with its TAP device:
    /// `name=device`, with commas between them, such as `factory=tap0`. The UPF creates the
    /// device, or opens it when it is there; a bridge is to connect it to the data network.
    /// Unset (the default): no Ethernet PDU sessions.
    /// `UPF_ETHERNET_TAP` is read when the flag is not given.
    #[arg(long, default_value = "")]
    ethernet_tap: String,

    /// Whether frames go from one Ethernet PDU session to another of the network instance
    /// (TS 23.501 §5.8.2.5.3). `UPF_ETHERNET_UE_TO_UE` when the flag is not given, else true.
    #[arg(long)]
    ethernet_ue_to_ue: Option<bool>,

    /// Keep a MAC address where it was learned, behind a PDU session or N6, until it is not used
    /// for `--ethernet-ageing-secs`. Else it moves to where it is used. `UPF_ETHERNET_PIN_ADDRESSES`
    /// when the flag is not given, else false.
    #[arg(long)]
    ethernet_pin_addresses: Option<bool>,

    /// The most MAC addresses that are learned behind one PDU session.
    /// `UPF_ETHERNET_MAX_ADDRESSES` when the flag is not given, else 64.
    #[arg(long)]
    ethernet_max_addresses: Option<u32>,

    /// How many MAC addresses may move to one PDU session in a minute.
    /// `UPF_ETHERNET_MAX_MOVES` when the flag is not given, else 10.
    #[arg(long)]
    ethernet_max_moves: Option<u32>,

    /// How many broadcast, multicast and unknown unicast frames one PDU session may send in a
    /// second; from N6 come ten times as many. `UPF_ETHERNET_MAX_FLOODS` when the flag is not
    /// given, else 200.
    #[arg(long)]
    ethernet_max_floods: Option<u32>,

    /// How long a MAC address is known without use. `UPF_ETHERNET_AGEING_SECS` when the flag is
    /// not given, else 300.
    #[arg(long)]
    ethernet_ageing_secs: Option<u32>,
}

/// A setting of the Ethernet switch: its flag, else the variable `UPF_ETHERNET_<name>`, else
/// `default`.
fn ethernet_setting<T: std::str::FromStr>(
    flag: Option<T>,
    name: &str,
    env: impl Fn(&str) -> Option<String>,
    default: T,
) -> Result<T, String> {
    let name = format!("UPF_ETHERNET_{name}");
    match (flag, env(&name).filter(|v| !v.trim().is_empty())) {
        (Some(value), _) => Ok(value),
        (None, None) => Ok(default),
        (None, Some(v)) => (v.trim().parse()).map_err(|_| format!("{name} {v:?} is no such value")),
    }
}

/// The network instances with Ethernet and their TAP devices, and how the switches work (#3509).
#[allow(clippy::type_complexity)]
fn ethernet_settings(
    args: &Args,
    env: impl Fn(&str) -> Option<String>,
) -> Result<(Vec<(String, String)>, ethernet::Settings), String> {
    let flag = Some(args.ethernet_tap.clone()).filter(|v| !v.trim().is_empty());
    let taps = ethernet_setting(flag, "TAP", &env, String::new())?;
    let taps = ethernet::taps_setting(&taps).map_err(|e| format!("--ethernet-tap: {e}"))?;
    if taps.iter().any(|(_, device)| *device == args.tun_ifname) {
        return Err(format!(
            "--ethernet-tap: {} is the TUN device",
            args.tun_ifname
        ));
    }
    let d = ethernet::Settings::default();
    let addresses = args.ethernet_max_addresses;
    let addresses = ethernet_setting(addresses, "MAX_ADDRESSES", &env, d.max_addresses as u32)?;
    let ageing = args.ethernet_ageing_secs;
    let ageing = ethernet_setting(ageing, "AGEING_SECS", &env, d.ageing.as_secs() as u32)?;
    let settings = ethernet::Settings {
        ue_to_ue: ethernet_setting(args.ethernet_ue_to_ue, "UE_TO_UE", &env, d.ue_to_ue)?,
        pin: ethernet_setting(args.ethernet_pin_addresses, "PIN_ADDRESSES", &env, d.pin)?,
        max_addresses: addresses as usize,
        max_moves: ethernet_setting(args.ethernet_max_moves, "MAX_MOVES", &env, d.max_moves)?,
        max_floods: ethernet_setting(args.ethernet_max_floods, "MAX_FLOODS", &env, d.max_floods)?,
        ageing: std::time::Duration::from_secs(ageing.into()),
    };
    if addresses == 0 || ageing == 0 {
        return Err(
            "--ethernet-max-addresses and --ethernet-ageing-secs: 0 is no limit \
                    that a session works with"
                .into(),
        );
    }
    Ok((taps, settings))
}

/// The PFCP peer allowlist (#968): `--pfcp-allowed-peers`, else `UPF_PFCP_ALLOWED_PEERS`.
/// A bad entry is an error, so the UPF refuses to start rather than run open.
fn allowed_peers_setting(
    flag: &str,
    env: Option<String>,
) -> Result<nextgcore_pfcp::peer_policy::PeerAllowlist, String> {
    let list = if flag.trim().is_empty() {
        env.unwrap_or_default()
    } else {
        flag.to_string()
    };
    nextgcore_pfcp::peer_policy::PeerAllowlist::parse(&list)
}

/// The IPv4 address of the F-TEIDs this UPF chooses, of its Error Indications and of
/// its N3 interface in the NRF (#2742, TS 29.244 §5.5.3): `--gtpu-advertise-addr`,
/// else the address the GTP-U socket is bound to. An error when neither is one a
/// peer can send to, so the UPF refuses to start rather than lose all uplink.
///
/// Without a data plane no GTP-U socket exists and no uplink is lost: an unspecified
/// `--gtpu-addr` then falls back to the N4 address.
fn n3_ipv4_setting(
    advertise: Option<Ipv4Addr>,
    gtpu: std::net::IpAddr,
    pfcp: std::net::IpAddr,
    data_plane: bool,
) -> Result<Ipv4Addr, String> {
    use std::net::IpAddr;
    if let Some(a) = advertise {
        if a.is_unspecified() || a.is_multicast() || a.is_broadcast() {
            return Err(format!(
                "--gtpu-advertise-addr {a} is not an address a GTP-U peer can send to"
            ));
        }
        return Ok(a);
    }
    match gtpu {
        IpAddr::V4(a) if !a.is_unspecified() => Ok(a),
        _ if !data_plane => Ok(match pfcp {
            IpAddr::V4(a) => a,
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        }),
        IpAddr::V4(a) => Err(format!(
            "--gtpu-addr {a} binds every interface, and is no address a GTP-U peer can send \
             to: give the N3 address with --gtpu-advertise-addr, or bind it with --gtpu-addr"
        )),
        IpAddr::V6(a) => Err(format!(
            "--gtpu-addr {a} is an IPv6 address: give the IPv4 one there, and this one with \
             --gtpu-addr6"
        )),
    }
}

/// `--max-sessions` when it is not given and `UPF_MAX_SESSIONS` is unset or empty.
const DEFAULT_MAX_SESSIONS: usize = 1024;

/// The session ceiling (nextgsim#476): `--max-sessions`, else `UPF_MAX_SESSIONS`, else
/// [`DEFAULT_MAX_SESSIONS`], with where it came from. An env value that is not a
/// non-negative integer is an error, so the UPF refuses to start rather than run
/// with a ceiling it was not given, as the sibling settings (`UPF_NAT_EXCLUDE`,
/// `UPF_PFCP_ALLOWED_PEERS`, `UPF_SESSION_METRICS`) do.
fn max_sessions_setting(
    flag: Option<usize>,
    env: Option<String>,
) -> Result<(usize, &'static str), String> {
    if let Some(n) = flag {
        return Ok((n, "--max-sessions"));
    }
    match env.as_deref().map(str::trim) {
        None | Some("") => Ok((DEFAULT_MAX_SESSIONS, "default")),
        Some(v) => v
            .parse::<usize>()
            .map(|n| (n, "UPF_MAX_SESSIONS"))
            .map_err(|e| {
                format!(
                    "UPF_MAX_SESSIONS={v:?} is not a session count (a non-negative integer): {e}"
                )
            }),
    }
}

/// The most forwarding workers without a setting. With 4, a UPF on a cluster forwarded about
/// twice as many packets of 64 UEs as with 1, and took no more CPU time when idle (#2766).
const MAX_DEFAULT_WORKERS: usize = 4;

/// The number of forwarding workers (#2766), and where it comes from: `--workers`, else
/// `UPF_WORKERS` (a wrapper that execs a fixed command line can set it), else one for each
/// of the `cpus` that the process may use, up to [`MAX_DEFAULT_WORKERS`]. A value outside 1
/// to 64 is an error.
fn workers_setting(
    flag: Option<usize>,
    env: Option<String>,
    cpus: usize,
) -> Result<(usize, String), String> {
    let (value, from) = match (flag, env.as_deref().map(str::trim)) {
        (Some(n), _) => (n.to_string(), "--workers"),
        (None, None | Some("")) => {
            let n = cpus.clamp(1, MAX_DEFAULT_WORKERS);
            return Ok((n, format!("the default with {cpus} CPU(s)")));
        }
        (None, Some(v)) => (v.to_string(), "UPF_WORKERS"),
    };
    match value.parse() {
        Ok(n @ 1..=64) => Ok((n, from.to_string())),
        _ => Err(format!(
            "--workers / UPF_WORKERS {value:?}: a number from 1 to 64 is needed"
        )),
    }
}

/// The CPUs that the process may use: those of its affinity mask, and on Linux at most its CPU
/// limit (cgroup v1 or v2) in whole CPUs, rounded down, but 1 for a limit below that.
fn usable_cpus() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// Global shutdown flag
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// The live runtime state the Prometheus render reads (#380).
///
/// Handles rather than values: both are owned by the `PfcpServer`, and a copy here would
/// be the second store #325 rejected. Installed once, after the server exists.
struct MetricsSources {
    associations: Arc<std::sync::atomic::AtomicUsize>,
    sessions: Arc<std::sync::atomic::AtomicUsize>,
    /// The forwarding data plane whose `stats` are rendered as the
    /// `upf_dataplane_*_total` counters (#581). The same `Arc` the forwarding task runs.
    data_plane: Arc<DataPlane>,
    /// #2287: how long PFCP responses waited for the data plane to apply their
    /// change. The server's own handle.
    apply_wait: Arc<pfcp_path::ApplyWaitStats>,
}

static METRICS_SOURCES: std::sync::OnceLock<MetricsSources> = std::sync::OnceLock::new();

/// Where the Prometheus endpoint listens (`UPF_METRICS_PORT`, default 9090 — the port
/// `sgwud` uses and the port `configs/observability/prometheus.yml` already scrapes).
fn metrics_addr() -> SocketAddr {
    let port: u16 = std::env::var("UPF_METRICS_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(9090);
    // Loopback unless NEXTGCORE_METRICS_BIND says otherwise (#837).
    nextgcore_metrics::nes_energy::metrics_bind_addr(port)
}

/// Render this UPF/PGW-U's runtime state in Prometheus text format (#380).
///
/// `upf_pfcp_associations` is the user-plane counterpart of `sgwu_pfcp_associations`, and
/// exists for the same reason: TS 29.244 §6.2.6.2 forbids session signalling without an
/// association, so a UPF whose N4/Sxb association never came up cannot carry a single
/// session — and `kill -0 1` reports it healthy anyway.
///
/// A count: one association for each CP function (#2760, TS 29.244 §5.8.1).
fn render_metrics() -> String {
    let (associations, sessions) = match METRICS_SOURCES.get() {
        Some(src) => (
            src.associations.load(Ordering::Relaxed),
            src.sessions.load(Ordering::Relaxed),
        ),
        // Before the PFCP server exists there is genuinely no association and no
        // session; reporting zero is accurate rather than a placeholder.
        None => (0, 0),
    };
    let kernel_drops = METRICS_SOURCES
        .get()
        .map(|src| src.data_plane.render_kernel_drops() + &src.data_plane.render_framed_routes())
        .unwrap_or_default();
    // #581: the user-plane counters. Before install there is no data plane and no
    // packet has been forwarded, so a zeroed set is the accurate rendering.
    let dataplane = match METRICS_SOURCES.get() {
        Some(src) => {
            src.data_plane.stats.render_prometheus()
                + &ethernet::render_prometheus(src.data_plane.switches())
        }
        None => data_plane::DataPlaneStats::default().render_prometheus(),
    };
    let buffered = METRICS_SOURCES
        .get()
        .map_or(0, |src| src.data_plane.dl_buffers.bytes());
    let (queued, queue_limit) = METRICS_SOURCES
        .get()
        .map_or((0, 0), |src| src.data_plane.queued_bytes());
    // #1455: the per-session families, only when `--session-metrics` asks for them.
    let per_session = match (session_metrics::mode(), METRICS_SOURCES.get()) {
        (session_metrics::Mode::Off, _) | (_, None) => String::new(),
        (mode, Some(src)) => {
            session_metrics::render(mode, &src.data_plane.sessions.sessions_snapshot())
        }
    };
    // #2287: before install no response has waited, so zeros are accurate.
    let apply_wait = match METRICS_SOURCES.get() {
        Some(src) => src.apply_wait.render_prometheus(),
        None => pfcp_path::ApplyWaitStats::default().render_prometheus(),
    };
    let unauthorized = pfcp_path::PFCP_UNAUTHORIZED.load(Ordering::Relaxed);
    let refused = pfcp_path::SESSION_REPORTS_REFUSED.load(Ordering::Relaxed);
    let unknown = pfcp_path::UNKNOWN_SESSIONS_DELETED.load(Ordering::Relaxed);
    // #1368: the families every NF serves first (NRF client, process; the UPF serves
    // no SBI, so its SBI families stay empty), then the UPF's own.
    let mut body = nextgcore_metrics::nf::render_common(&nextgcore_metrics::nf::NfIdentity {
        nf: "upf",
        version: env!("CARGO_PKG_VERSION"),
        nrf_client: true,
    });
    body.push_str(&format!(
        "# HELP upf_pfcp_associations CP functions associated on N4/Sxb\n\
         # TYPE upf_pfcp_associations gauge\n\
         upf_pfcp_associations {associations}\n\
         # HELP upf_pfcp_sessions Number of PFCP sessions held on N4/Sxb\n\
         # TYPE upf_pfcp_sessions gauge\n\
         upf_pfcp_sessions {sessions}\n\
         # HELP upf_pfcp_unauthorized_messages_total PFCP messages refused for not coming from an associated CP function, or not from the one that controls the session\n\
         # TYPE upf_pfcp_unauthorized_messages_total counter\n\
         upf_pfcp_unauthorized_messages_total {unauthorized}\n\
         # HELP upf_pfcp_session_reports_refused_total Session Reports the CP function answered with a cause other than success\n\
         # TYPE upf_pfcp_session_reports_refused_total counter\n\
         upf_pfcp_session_reports_refused_total {refused}\n\
         # HELP upf_pfcp_unknown_sessions_deleted_total Sessions deleted because the CP function does not know them (cause 65)\n\
         # TYPE upf_pfcp_unknown_sessions_deleted_total counter\n\
         upf_pfcp_unknown_sessions_deleted_total {unknown}\n\
         # HELP upf_dataplane_dl_buffered_bytes Memory held by downlink packets waiting under BUFF, over all sessions\n\
         # TYPE upf_dataplane_dl_buffered_bytes gauge\n\
         upf_dataplane_dl_buffered_bytes {buffered}\n\
         # HELP upf_dataplane_queued_bytes Memory held by packets waiting for a forwarding worker\n\
         # TYPE upf_dataplane_queued_bytes gauge\n\
         upf_dataplane_queued_bytes {queued}\n\
         # HELP upf_dataplane_queue_limit_bytes The most upf_dataplane_queued_bytes can be; packets beyond the limit of their queue are dropped as queue_full\n\
         # TYPE upf_dataplane_queue_limit_bytes gauge\n\
         upf_dataplane_queue_limit_bytes {queue_limit}\n\
         # HELP upf_up 1 when the UPF runtime is serving\n\
         # TYPE upf_up gauge\n\
         upf_up 1\n"
    ));
    body.push_str(&apply_wait);
    body.push_str(&dataplane);
    body.push_str(&kernel_drops);
    body.push_str(&per_session);
    // nextgsim#476: nothing unless the d443f demo is on.
    #[cfg(feature = "demo-d443f-compute-upf")]
    demo_d443f::render_metrics(&mut body);
    body
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // Initialize logging
    init_logging(&args)?;
    // #1004 review: an unset clock makes a wrong PFCP Recovery Time Stamp.
    nextgcore_pfcp::recovery_time::check_local_clock().map_err(|e| anyhow::anyhow!(e))?;
    nextgcore_metrics::otel::log_otel_state();

    log::info!("NextGCore UPF v{} starting...", env!("CARGO_PKG_VERSION"));

    // Issue: `--kill` was advertised as "Kill running instance" and did
    // NOTHING -- it logged an intention and returned success, so the process
    // exited 0 while the instance kept serving. Fail loudly instead.
    if args.kill {
        return Err(nextgcore_core::signal::kill_unsupported().into());
    }

    // nextgsim#476: the session ceiling, resolved once, before anything that reads it.
    let (max_sessions, max_sessions_from) =
        max_sessions_setting(args.max_sessions, std::env::var("UPF_MAX_SESSIONS").ok())
            .map_err(|e| anyhow::anyhow!("Invalid --max-sessions / UPF_MAX_SESSIONS: {e}"))?;

    // #2322 (nextgsim#458): the config file's demo: block, checked against the
    // demos this build was compiled with (none), so a demo block fails start-up
    // with a named error instead of being ignored. Before the NRF registration
    // and the PFCP and GTP-U listeners below. upfd's other settings come from
    // its command line.
    let config_root = demo_config::config_root(&args.config).map_err(|e| anyhow::anyhow!(e))?;
    nextgcore_demo::init_from_root(&config_root, &demo_config::demo_registry())
        .map_err(|e| anyhow::anyhow!("{e} ({e:?})"))?;
    // nextgsim#476: `upf.d443f` is checked whenever the demo is built, and the
    // demo is installed when its block is on.
    #[cfg(feature = "demo-d443f-compute-upf")]
    demo_d443f::configure(
        nextgcore_demo::active_mode(demo_d443f::DEMO_KEY),
        &config_root,
        max_sessions,
    )
    .map_err(|e| anyhow::anyhow!(e))?;

    // Set up signal handlers
    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone())?;
    // nextgsim#476: the EAS load file's refresher, off the heartbeat path.
    #[cfg(feature = "demo-d443f-compute-upf")]
    demo_d443f::spawn_refresher(shutdown.clone());

    // Initialize UPF context
    process::init(max_sessions);
    log::info!("UPF context initialized (max_sessions={max_sessions}, from {max_sessions_from})");

    // Parse PFCP and GTP-U addresses
    let pfcp_addr: SocketAddr = format!("{}:{}", args.pfcp_addr, args.pfcp_port)
        .parse()
        .context("Invalid PFCP address")?;
    let gtpu_addr: SocketAddr = format!("{}:{}", args.gtpu_addr, args.gtpu_port)
        .parse()
        .context("Invalid GTP-U address")?;
    let n3_ipv4 = n3_ipv4_setting(
        args.gtpu_advertise_addr,
        gtpu_addr.ip(),
        pfcp_addr.ip(),
        !args.no_dataplane,
    )
    .map_err(|e| anyhow::anyhow!(e))?;

    // G2-2: opt-in NRF registration + heartbeat `/load` PATCH
    // (TS 29.510 §5.2.2.3.2). This is OFF by default: when `--nrf-uri` is
    // empty the UPF never touches the SBI/NRF plane, so the default
    // data-plane path (and the matched-sim E2E) is byte-identical to before.
    // When an NRF is configured the UPF registers a UPF NFProfile and reports
    // a real PFCP-session occupancy gauge on every heartbeat. All failures
    // are log-only and never affect UPF packet forwarding.
    if !args.nrf_uri.trim().is_empty() {
        let nf_instance_id =
            nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Upf)
                .to_string();
        let sbi_ctx = nextgcore_sbi::context::global_context();
        sbi_ctx.set_nrf_uri(&args.nrf_uri).await;
        // #1482: a failed attempt is retried in the background (never blocking
        // the data plane), and the heartbeat starts after the one that succeeds.
        let (pfcp, gtpu) = (args.pfcp_addr.clone(), n3_ipv4.to_string());
        nextgcore_sbi::heartbeat::register_or_retry(
            "UPF",
            Default::default(),
            move || {
                let (id, pfcp, gtpu) = (nf_instance_id.clone(), pfcp.clone(), gtpu.clone());
                async move {
                    register_upf_with_nrf(&id, &pfcp, &gtpu)
                        .await
                        .map(|()| Some(id))
                }
            },
            |nf_instance_id| {
                // G2-2: PATCH a real NFProfile "/load" gauge to NRF each
                // heartbeat — PFCP-session occupancy, recomputed each tick.
                log::info!("UPF NRF heartbeat started (instance: {nf_instance_id})");
                nextgcore_sbi::heartbeat::spawn_heartbeat_worker_with_load(
                    nf_instance_id,
                    5,
                    process::load,
                );
            },
        )
        .await;
    } else {
        log::debug!("No NRF URI configured (--nrf-uri empty); UPF runs data-plane-only");
    }

    // Initialize GTP-U path
    upf_gtp_init().map_err(|e| anyhow::anyhow!("Failed to initialize GTP path: {e}"))?;
    log::info!("GTP-U path initialized");

    // Initialize UPF state machine
    let mut upf_sm = UpfSmContext::new();
    upf_sm.init();
    log::info!("UPF state machine initialized");

    // Initialize PFCP path context
    let mut pfcp_ctx = PfcpPathContext::new();
    let tun_ip: Ipv4Addr = args.tun_ip.parse().context("Invalid TUN IP address")?;

    // Initialize legacy PFCP path context (for compatibility)
    pfcp_open(&mut pfcp_ctx, pfcp_addr)
        .map_err(|e| anyhow::anyhow!("Failed to open PFCP path: {e}"))?;
    log::info!("PFCP path context initialized on {pfcp_addr}");

    // Open GTP-U path (control plane)
    upf_gtp_open().map_err(|e| anyhow::anyhow!("Failed to open GTP path: {e}"))?;
    log::info!("GTP-U path opened on {gtpu_addr}");

    // Initialize data plane (optional based on --no-dataplane flag)
    let mut data_plane = DataPlane::new(shutdown.clone());
    let data_plane_enabled = !args.no_dataplane;
    data_plane.error_indication_holdoff =
        std::time::Duration::from_secs(args.error_indication_holdoff_secs);
    data_plane.default_dscp = args.default_dscp;
    (data_plane.workers, data_plane.workers_from) = workers_setting(
        args.workers,
        std::env::var("UPF_WORKERS").ok(),
        usable_cpus(),
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    data_plane.dl_buffers.set_limits(dl_buffer::Limits {
        max_bytes: usize::try_from(args.dl_buffer_max_bytes).unwrap_or(usize::MAX),
        max_age: std::time::Duration::from_secs(args.dl_buffer_max_age_secs),
    });
    // #1455: both refuse to start on a bad value rather than run with less than asked.
    data_plane.nat_exclude =
        nat_exclude::setting(&args.nat_exclude, std::env::var("UPF_NAT_EXCLUDE").ok())
            .map_err(|e| anyhow::anyhow!("--nat-exclude: {e}"))?;
    data_plane.ue_ipv6_subnets = ue_ipv6_subnets::setting(
        &args.ue_ipv6_subnets,
        std::env::var("UPF_UE_IPV6_SUBNETS").ok(),
    )
    .map_err(|e| anyhow::anyhow!("--ue-ipv6-subnets: {e}"))?;
    session_metrics::set_mode(
        session_metrics::Mode::setting(
            args.session_metrics.as_deref(),
            std::env::var("UPF_SESSION_METRICS").ok(),
        )
        .map_err(|e| anyhow::anyhow!(e))?,
    );

    let (taps, ethernet) = ethernet_settings(&args, |name| std::env::var(name).ok())
        .map_err(|e| anyhow::anyhow!(e))?;
    if !data_plane_enabled && !taps.is_empty() {
        log::warn!("--ethernet-tap has no effect with --no-dataplane: no Ethernet PDU sessions");
    }

    if data_plane_enabled {
        let mut switches = Vec::new();
        for (network, device) in &taps {
            let tap = data_plane::TunDevice::create_tap(device).with_context(|| {
                format!("Failed to open the TAP device {device} (--ethernet-tap)")
            })?;
            log::info!("Ethernet PDU sessions of network instance {network} on {device}");
            switches.push(ethernet::Switch::new(network, ethernet, tap));
        }
        data_plane.set_switches(switches);
        // Initialize data plane (TUN + GTP-U socket)
        data_plane
            .init(&args.tun_ifname, tun_ip, args.tun_prefix, gtpu_addr)
            .await
            .context("Failed to initialize data plane")?;
        if let Some(addr6) = args.gtpu_addr6 {
            data_plane
                .bind_gtpu6(SocketAddr::new(std::net::IpAddr::V6(addr6), args.gtpu_port))
                .await
                .context("Failed to bind the IPv6 GTP-U socket")?;
        }
    } else {
        log::warn!("Data plane disabled (--no-dataplane flag set)");
        log::warn!("UPF running in control plane only mode - no user traffic forwarding");
    }

    *data_plane.local_gtpu_addr.write().unwrap() = n3_ipv4;
    log::info!("N3 address of the F-TEIDs this UPF chooses: {n3_ipv4}");

    // Transition to operational state
    let entry_event = UpfEvent::entry();
    upf_sm.dispatch(&entry_event);

    log::info!("NextGCore UPF ready");

    // Create PFCP session event channel
    let (pfcp_session_tx, pfcp_session_rx) = tokio::sync::mpsc::channel::<PfcpSessionEvent>(100);

    // Create async PFCP server
    let pfcp_server = PfcpServer::new(pfcp_addr, shutdown.clone(), pfcp_session_tx)
        .await
        .context("Failed to create PFCP server")?;
    let allowed_peers = allowed_peers_setting(
        &args.pfcp_allowed_peers,
        std::env::var("UPF_PFCP_ALLOWED_PEERS").ok(),
    )
    .map_err(|e| anyhow::anyhow!("Invalid --pfcp-allowed-peers / UPF_PFCP_ALLOWED_PEERS: {e}"))?;
    if allowed_peers.is_configured() {
        log::info!("PFCP associations accepted only from: {allowed_peers}");
    } else {
        log::error!(
            "--pfcp-allowed-peers / UPF_PFCP_ALLOWED_PEERS is not set: EVERY PFCP \
             Association Setup will be refused, so no SMF can use this UPF. Set it to the \
             SMF/PGW-C address(es), CIDR or host name (0.0.0.0/0 admits any host)."
        );
    }
    // Host-name entries are re-resolved off the receive path (#968).
    allowed_peers.spawn_host_refresh(std::time::Duration::from_secs(10));
    pfcp_server.set_allowed_peers(allowed_peers);
    let path_qos_monitoring = args.gtpu_path_qos_monitoring
        || std::env::var("UPF_GTPU_PATH_QOS_MONITORING").is_ok_and(|v| v == "true" || v == "1");
    pfcp_server.set_path_qos_monitoring(path_qos_monitoring);
    let n6_delay_measurement = args.n6_delay_measurement
        || std::env::var("UPF_N6_DELAY_MEASUREMENT").is_ok_and(|v| v == "true" || v == "1");
    pfcp_server.set_n6_delay_measurement(n6_delay_measurement);
    let qos_flow_monitoring = args.qos_flow_monitoring
        || std::env::var("UPF_QOS_FLOW_MONITORING").is_ok_and(|v| v == "true" || v == "1");
    pfcp_server.set_qos_flow_monitoring(qos_flow_monitoring);
    let qos_flow_clock_synced = args.qos_flow_monitoring_clock_synced
        || std::env::var("UPF_QOS_FLOW_MONITORING_CLOCK_SYNCED")
            .is_ok_and(|v| v == "true" || v == "1");
    let pfcp_server = Arc::new(pfcp_server);

    // #325: point the NFProfile/LCI load gauge at the N4 session census. It used to
    // read `UpfContext::sess_list`, which nothing outside `mod tests` ever wrote, so
    // this UPF advertised `load: 0` to the NRF and to the SMF however many sessions
    // it was carrying. The handle is taken from the server rather than the count
    // being pushed into the context, so there is one store and one reader of it.
    //
    // The NRF heartbeat worker was spawned above with a closure that calls
    // `get_load()` per tick, so it picks this up on its next tick; the load reported
    // in the registration itself is 0, which is correct at start-up.
    process::set_session_gauge(pfcp_server.session_count_handle());

    // #380: the Prometheus endpoint. Its sources (installed below, once the data plane
    // is shared) are the SAME handles the load gauge uses, so the metric and the NRF
    // `/load` report can never disagree about how many sessions this UPF holds.
    // #2056: a busy port is fatal at start-up under the production profile, before the
    // UPF forwards anything; under dev it runs on without metrics, as it always did.
    let upf_metrics_addr = metrics_addr();
    match nextgcore_metrics::nes_energy::serve_metrics(upf_metrics_addr, Arc::new(render_metrics))
        .await
    {
        Ok((bound, _handle)) => log::info!("UPF metrics endpoint on http://{bound}/metrics"),
        Err(e) => {
            nextgcore_metrics::nf::listener_bind_failed("UPF", "metrics", upf_metrics_addr, &e)
        }
    }

    // Run data plane (if enabled)
    let data_plane = Arc::new(data_plane);

    // Installed once the data plane is shared (#581), so `/metrics` reads the counters
    // of the very `DataPlane` the forwarding task below increments. A scrape before this
    // point renders honest zeros.
    let _ = METRICS_SOURCES.set(MetricsSources {
        associations: pfcp_server.association_count_handle(),
        sessions: pfcp_server.session_count_handle(),
        data_plane: data_plane.clone(),
        apply_wait: pfcp_server.apply_wait_handle(),
    });

    // #2208: the UPF's tasks, started by the library so an in-process test runs the
    // same ones.
    let mut runtime = runtime::start(
        pfcp_server.clone(),
        data_plane.clone(),
        pfcp_session_rx,
        shutdown.clone(),
        runtime::RuntimeOptions {
            n6: if data_plane_enabled {
                runtime::N6::Tun
            } else {
                runtime::N6::Disabled
            },
            path_qos_probe_interval: path_qos_monitoring.then(|| {
                std::time::Duration::from_millis(args.gtpu_path_qos_probe_interval_ms.max(100))
            }),
            qos_flow_monitoring: qos_flow_monitoring.then(|| {
                (
                    std::time::Duration::from_millis(
                        args.qos_flow_monitoring_probe_interval_ms.max(100),
                    ),
                    qos_flow_clock_synced,
                )
            }),
            n6_delay_probe_interval: n6_delay_measurement.then(|| {
                std::time::Duration::from_millis(args.n6_delay_probe_interval_ms.max(100))
            }),
        },
    );

    // #3142: `Err` when a task the UPF cannot serve without has ended: the UPF then
    // shuts down in the same order, and exits with a failure for its supervisor.
    let served =
        run_async_event_loop(&mut upf_sm, &mut pfcp_ctx, shutdown.clone(), &mut runtime).await;
    shutdown.store(true, Ordering::SeqCst);

    // Stop all tasks, the data plane among them
    runtime.abort();

    // Graceful shutdown
    log::info!("Shutting down...");

    // #235: NFDeregister (TS 29.510 5.2.2.2.3) BEFORE the listener goes
    // away, so the NRF stops handing this profile to consumers instead of
    // waiting out its supervision timer. Stopping the server first would
    // open the bad window: not serving, but still advertised.
    nextgcore_sbi::heartbeat::deregister_self().await;

    // Close GTP-U path
    upf_gtp_close().map_err(|e| anyhow::anyhow!("Failed to close GTP path: {e}"))?;
    log::info!("GTP-U path closed");

    // Close PFCP path
    pfcp_close(&mut pfcp_ctx);
    log::info!("PFCP path closed");

    // Finalize GTP-U
    upf_gtp_final().map_err(|e| anyhow::anyhow!("Failed to finalize GTP path: {e}"))?;
    log::info!("GTP-U path finalized");

    // Cleanup state machine
    upf_sm.fini();
    log::info!("UPF state machine finalized");

    // Cleanup context
    process::finish();
    log::info!("UPF context finalized");

    log::info!("NextGCore UPF stopped");
    served
}

// ---------------------------------------------------------------------------
// G2-2: NRF registration + heartbeat /load PATCH (opt-in)
// ---------------------------------------------------------------------------

/// The N3 InterfaceUpfInfoItem for `gtpu_addr`, its address by type (#1324).
fn n3_interface(gtpu_addr: &str) -> serde_json::Value {
    let mut item = nextgcore_sbi::nf_addressing::interface_upf_endpoint(gtpu_addr);
    item.insert("interfaceType".into(), "N3".into());
    serde_json::Value::Object(item)
}

/// Build the UPF `NFProfile` sent to the NRF on registration
/// (TS 29.510 §6.1.6.2.2). The UPF exposes no SBI service, so `nfServices` is
/// omitted — consumers (SMF) reach it over N4/PFCP. `upfInfo`
/// (TS 29.510 §6.1.6.2.10) advertises the N3 (GTP-U) interface endpoint. The
/// `load` field carries the initial PFCP-session occupancy gauge; it is
/// refreshed by the heartbeat PATCH (`build_load_patch`, `/load` 0..=100).
fn build_upf_nf_profile(
    nf_instance_id: &str,
    pfcp_addr: &str,
    gtpu_addr: &str,
    load: u8,
) -> serde_json::Value {
    nextgcore_sbi::nf_addressing::classify_profile_host(
        serde_json::json!({
            "nfInstanceId": nf_instance_id,
            "nfType": "UPF",
            "nfStatus": "REGISTERED",
            "ipv4Addresses": [pfcp_addr],
            "load": load,
            "upfInfo": {
                "sNssaiUpfInfoList": [{
                    "sNssai": { "sst": 1 },
                    "dnnUpfInfoList": [{ "dnn": "internet" }]
                }],
                // #1324: the N3 address by type (TS 29.510 §6.1.6.2.12).
                "interfaceUpfInfoList": [n3_interface(gtpu_addr)]
            },
            "heartBeatTimer": 10
        }),
        pfcp_addr,
    )
}

/// Register the UPF with the NRF via `PUT /nnrf-nfm/v1/nf-instances/{id}`
/// (TS 29.510 §5.2.2.2). Fail-closed only in the sense that a non-2xx status
/// is reported as an error to the caller, which logs it and continues — UPF
/// packet forwarding is never blocked by NRF availability.
async fn register_upf_with_nrf(
    nf_instance_id: &str,
    pfcp_addr: &str,
    gtpu_addr: &str,
) -> Result<(), String> {
    let sbi_ctx = nextgcore_sbi::context::global_context();

    let nrf_uri = match sbi_ctx.get_nrf_uri().await {
        Some(uri) => uri,
        None => {
            log::debug!("No NRF URI configured, skipping NRF registration");
            return Ok(());
        }
    };

    log::info!("Registering UPF with NRF at {nrf_uri}");
    let (nrf_host, nrf_port) = parse_host_port(&nrf_uri).ok_or("Invalid NRF URI")?;
    let client = sbi_ctx.get_client(&nrf_host, nrf_port).await;

    let nf_profile = build_upf_nf_profile(nf_instance_id, pfcp_addr, gtpu_addr, process::load());

    let path = format!("/nnrf-nfm/v1/nf-instances/{nf_instance_id}");
    log::debug!("NRF registration: PUT {path}");

    let response = client
        .put_json(&path, &nf_profile)
        .await
        .map_err(|e| format!("NRF registration request failed: {e}"))?;

    match response.status {
        200 | 201 => {
            log::info!("UPF registered with NRF successfully (id={nf_instance_id})");
            // #434: what a 404 heartbeat re-registers if the NRF loses us.
            nextgcore_sbi::heartbeat::set_registered_profile(&nf_profile);
            Ok(())
        }
        s => Err(format!("NRF registration returned status {s}")),
    }
}

/// Parse host and port from a URI string (e.g., "http://127.0.0.10:7777").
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

/// Main async event loop using tokio
async fn run_async_event_loop(
    upf_sm: &mut UpfSmContext,
    pfcp_ctx: &mut PfcpPathContext,
    shutdown: Arc<AtomicBool>,
    runtime: &mut runtime::Runtime,
) -> Result<()> {
    log::debug!("Entering async event loop");

    // Heartbeat tracking
    let mut heartbeat_interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
    let mut stats_interval = tokio::time::interval(tokio::time::Duration::from_secs(30));

    loop {
        tokio::select! {
            ended = runtime.task_ended() => {
                log::error!("{ended}; the UPF shuts down");
                return Err(ended.into());
            }

            // Periodic heartbeat and transaction maintenance
            _ = heartbeat_interval.tick() => {
                if shutdown.load(Ordering::SeqCst) || SHUTDOWN.load(Ordering::SeqCst) {
                    break;
                }

                // Check if state machine is still operational
                if !upf_sm.is_operational() && !upf_sm.is_final() {
                    let entry_event = UpfEvent::entry();
                    upf_sm.dispatch(&entry_event);
                }

                // Peer-failure detection lives in PfcpServer::close_heartbeat_round
                // (TS 23.007 Section 19A), which counts consecutive UNANSWERED
                // heartbeat rounds and declares the peer down.
                //
                // The sweep that used to sit here iterated `pfcp_ctx.peer_nodes`,
                // a map nothing in the crate ever inserted into, and guarded on
                // `last_heartbeat_check.elapsed() > heartbeat_timeout` -- elapsed
                // time, not missed responses -- so even with the map populated it
                // would have signalled failure against a healthy peer. Both
                // defects are why it is gone rather than repaired: the state it
                // needed already exists on the server, next to the socket that
                // sends and receives the heartbeats.
                //
                // `peer_nodes` itself is now deleted too (#81): leaving an
                // unpopulated per-peer registry behind reads as a peer table the
                // UPF maintains, and the next person to add heartbeat state would
                // reasonably put it there -- back into the map with no readers.

                // Process pending PFCP transactions (check for timeouts)
                let stale_seqs: Vec<u32> = pfcp_ctx
                    .transactions
                    .iter()
                    .filter(|(_, xact)| xact.state == pfcp_path::XactState::Pending)
                    .map(|(seq, _)| *seq)
                    .collect();
                for seq in stale_seqs {
                    if let Some(xact) = pfcp_ctx.find_xact(seq) {
                        if xact.state == pfcp_path::XactState::Pending {
                            log::debug!("Cleaning up stale PFCP transaction seq={seq}");
                            xact.state = pfcp_path::XactState::Timeout;
                        }
                    }
                }
            }

            // Periodic stats reporting and URR threshold checks
            _ = stats_interval.tick() => {
                if shutdown.load(Ordering::SeqCst) || SHUTDOWN.load(Ordering::SeqCst) {
                    break;
                }
                update_session_stats().await;
            }
        }
    }

    log::debug!("Exiting async event loop");
    Ok(())
}

/// Update session statistics, check URR thresholds, and trigger usage reports
async fn update_session_stats() {
    let sess_count = process::session_count();
    if sess_count > 0 {
        log::debug!("Active sessions: {sess_count}");
    }

    // Note: URR threshold reporting is handled in the data plane via
    // DataPlane::collect_urr_reports(). When the PFCP session event handler
    // detects exceeded URR thresholds, it generates Session Report Requests
    // via pfcp_path::send_session_report_request() to notify the SMF.
    // The data plane's 30-second stats interval provides periodic measurement
    // period checks as well.
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the main loop over one watched task `work`, with the shutdown requested
    /// or not.
    async fn main_loop_over_3142(
        shutdown: bool,
        work: impl std::future::Future<Output = std::io::Result<()>> + Send + 'static,
    ) -> Result<()> {
        let shutdown = Arc::new(AtomicBool::new(shutdown));
        let mut runtime = runtime::Runtime::new(shutdown.clone());
        runtime.spawn_watched("data plane", work);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run_async_event_loop(
                &mut UpfSmContext::new(),
                &mut PfcpPathContext::new(),
                shutdown,
                &mut runtime,
            ),
        )
        .await
        .expect("the main loop ends")
    }

    /// **#3142.** A data plane task that returns an error, or panics, ends the main
    /// loop with an error, which `main` returns after the ordered shutdown. Before,
    /// the UPF went on answering PFCP and forwarded nothing.
    #[tokio::test]
    async fn an_ended_task_ends_the_main_loop_3142() {
        let failed = main_loop_over_3142(false, async { Err(std::io::Error::other("no TUN")) });
        let e = failed.await.unwrap_err().to_string();
        assert_eq!(e, "the data plane task ended: no TUN");
        let e = main_loop_over_3142(false, async { panic!("bad packet") })
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(e, "the data plane task ended: panic: bad packet");
        let e = main_loop_over_3142(false, async { Ok(()) })
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(e, "the data plane task ended: it returned");
    }

    /// **#3142.** A requested shutdown, on which the tasks end, is still no error.
    #[tokio::test]
    async fn a_requested_shutdown_is_no_error_3142() {
        assert!(main_loop_over_3142(true, async { Ok(()) }).await.is_ok());
    }

    #[test]
    fn test_args_default() {
        let args = Args::parse_from(["nextgcore-upfd"]);
        assert_eq!(args.config, "/etc/nextgcore/upf.yaml");
        assert_eq!(args.log_level, None);
        assert_eq!(args.pfcp_addr, "127.0.0.4");
        assert_eq!(args.pfcp_port, 8805);
        assert_eq!(args.gtpu_addr, "127.0.0.4");
        assert_eq!(args.gtpu_port, 2152);
        assert_eq!(args.tun_ifname, "ogstun");
        assert_eq!(args.max_sessions, None);
        assert_eq!(
            max_sessions_setting(args.max_sessions, None),
            Ok((1024, "default"))
        );
        assert!(!args.kill);
        assert!(!args.no_color);
    }

    #[test]
    fn test_args_custom() {
        let args = Args::parse_from([
            "nextgcore-upfd",
            "-c",
            "/custom/upf.yaml",
            "-e",
            "debug",
            "--pfcp-addr",
            "10.0.0.1",
            "--pfcp-port",
            "8806",
            "--gtpu-addr",
            "10.0.0.2",
            "--gtpu-port",
            "2153",
            "--tun-ifname",
            "mytun",
            "--max-sessions",
            "2048",
        ]);
        assert_eq!(args.config, "/custom/upf.yaml");
        assert_eq!(args.log_level.as_deref(), Some("debug"));
        assert_eq!(args.pfcp_addr, "10.0.0.1");
        assert_eq!(args.pfcp_port, 8806);
        assert_eq!(args.gtpu_addr, "10.0.0.2");
        assert_eq!(args.gtpu_port, 2153);
        assert_eq!(args.tun_ifname, "mytun");
        assert_eq!(args.max_sessions, Some(2048));
    }

    /// #2742: the N3 address is the GTP-U socket's, never the N4 one while there is a
    /// data plane, and a UPF bound to every interface does not start without one.
    #[test]
    fn the_n3_address_is_the_gtpu_one_2742() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let v4 = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let (n4, n3) = (ip("192.0.2.1"), ip("198.51.100.1"));
        assert_eq!(n3_ipv4_setting(None, n3, n4, true), Ok(v4("198.51.100.1")));
        assert_eq!(
            n3_ipv4_setting(Some(v4("203.0.113.9")), ip("0.0.0.0"), n4, true),
            Ok(v4("203.0.113.9"))
        );
        let refused = n3_ipv4_setting(None, ip("0.0.0.0"), n4, true).unwrap_err();
        assert!(refused.contains("--gtpu-advertise-addr"), "{refused}");
        let refused = n3_ipv4_setting(None, ip("2001:db8::1"), n4, true).unwrap_err();
        assert!(refused.contains("--gtpu-addr6"), "{refused}");
        for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
            assert!(
                n3_ipv4_setting(Some(v4(bad)), n3, n4, true).is_err(),
                "{bad}"
            );
        }
        // Control plane only (`--no-dataplane`): no socket, so nothing is lost.
        assert_eq!(
            n3_ipv4_setting(None, ip("0.0.0.0"), ip("0.0.0.0"), false),
            Ok(Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(
            n3_ipv4_setting(None, ip("0.0.0.0"), n4, false),
            Ok(v4("192.0.2.1"))
        );
    }

    /// #3509: each from its flag, else from the environment, else the default.
    #[test]
    fn the_ethernet_settings_3509() {
        let parse = |flags: &[&str], env: &[(&str, &str)]| {
            let args = Args::parse_from([&["nextgcore-upfd"], flags].concat());
            ethernet_settings(&args, |name| {
                let found = env.iter().find(|(n, _)| *n == name);
                found.map(|(_, v)| v.to_string())
            })
        };
        let (taps, s) = parse(&[], &[]).unwrap();
        assert!(taps.is_empty());
        assert!(s.ue_to_ue && !s.pin);
        let numbers = |s: &ethernet::Settings| {
            let secs = s.ageing.as_secs();
            (s.max_addresses, s.max_moves, s.max_floods, secs)
        };
        assert_eq!(numbers(&s), (64, 10, 200, 300));
        let env = [
            ("UPF_ETHERNET_TAP", "factory=tap1"),
            ("UPF_ETHERNET_UE_TO_UE", "false"),
            ("UPF_ETHERNET_PIN_ADDRESSES", " true "),
            ("UPF_ETHERNET_MAX_ADDRESSES", "1"),
            ("UPF_ETHERNET_MAX_MOVES", "2"),
            ("UPF_ETHERNET_MAX_FLOODS", "3"),
            ("UPF_ETHERNET_AGEING_SECS", "4"),
        ];
        let (taps, s) = parse(&[], &env).unwrap();
        assert_eq!(taps, [("factory".to_string(), "tap1".to_string())]);
        assert!(!s.ue_to_ue && s.pin);
        assert_eq!(numbers(&s), (1, 2, 3, 4));
        let flags = [
            "--ethernet-tap=lab=tap0",
            "--ethernet-ue-to-ue=true",
            "--ethernet-pin-addresses=false",
            "--ethernet-max-addresses=5",
            "--ethernet-max-moves=6",
            "--ethernet-max-floods=7",
            "--ethernet-ageing-secs=8",
        ];
        let (taps, s) = parse(&flags, &env).unwrap();
        assert_eq!(taps, [("lab".to_string(), "tap0".to_string())]);
        assert!(s.ue_to_ue && !s.pin);
        assert_eq!(numbers(&s), (5, 6, 7, 8));
        for bad in [
            ("UPF_ETHERNET_TAP", "tap0"),
            ("UPF_ETHERNET_TAP", "factory=ogstun"),
            ("UPF_ETHERNET_UE_TO_UE", "no"),
            ("UPF_ETHERNET_MAX_ADDRESSES", "0"),
            ("UPF_ETHERNET_MAX_MOVES", "-1"),
            ("UPF_ETHERNET_AGEING_SECS", "0"),
        ] {
            assert!(parse(&[], &[bad]).is_err(), "{bad:?}");
        }
    }

    /// **#2766**: the flag, else the environment, else the default; no other number.
    #[test]
    fn the_workers_come_from_the_flag_then_the_environment_2766() {
        let env = |v: &str| Some(v.to_string());
        let set = |n, from: &str| Ok((n, from.to_string()));
        for cpus in [1, 16] {
            assert_eq!(
                workers_setting(Some(2), env("7"), cpus),
                set(2, "--workers")
            );
            assert_eq!(
                workers_setting(None, env(" 7 "), cpus),
                set(7, "UPF_WORKERS")
            );
        }
        assert!(workers_setting(Some(0), None, 4).is_err());
        for bad in ["0", "65", "-1", "four"] {
            assert!(workers_setting(None, env(bad), 4).is_err(), "{bad}");
        }
    }

    /// **#2766**: without a setting there is a worker for each CPU, up to 4.
    #[test]
    fn the_default_workers_fit_the_cpus_2766() {
        for (cpus, workers) in [(1, 1), (2, 2), (4, 4), (16, 4)] {
            for unset in [None, Some(String::new())] {
                let from = format!("the default with {cpus} CPU(s)");
                assert_eq!(workers_setting(None, unset, cpus), Ok((workers, from)));
            }
        }
    }

    /// **#2766**: the affinity mask counts, not the CPUs of the machine. The mask is that of
    /// one thread, so no other test sees it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_bound_to_one_cpu_has_one_2766() {
        std::thread::spawn(|| {
            // SAFETY: both calls get a mask of the size given, of the calling thread.
            let one = unsafe {
                let mut mask: libc::cpu_set_t = std::mem::zeroed();
                let size = std::mem::size_of_val(&mask);
                assert_eq!(libc::sched_getaffinity(0, size, &mut mask), 0);
                let of_mask = |cpu: &usize| libc::CPU_ISSET(*cpu, &mask);
                let first = (0..libc::CPU_SETSIZE as usize).find(of_mask).unwrap();
                libc::CPU_ZERO(&mut mask);
                libc::CPU_SET(first, &mut mask);
                libc::sched_setaffinity(0, size, &mask)
            };
            assert_eq!(one, 0);
            assert_eq!(usable_cpus(), 1);
        })
        .join()
        .unwrap();
    }

    /// nextgsim#476: the ceiling comes from `--max-sessions`, else `UPF_MAX_SESSIONS`,
    /// else 1024; the flag wins over the environment.
    #[test]
    fn the_max_sessions_come_from_the_flag_then_the_environment_476() {
        let flag = |argv: &[&str]| {
            let mut v = vec!["nextgcore-upfd"];
            v.extend_from_slice(argv);
            Args::parse_from(v).max_sessions
        };
        // Flag only.
        assert_eq!(
            max_sessions_setting(flag(&["--max-sessions", "10"]), None),
            Ok((10, "--max-sessions"))
        );
        // Environment only.
        assert_eq!(
            max_sessions_setting(flag(&[]), Some("10".into())),
            Ok((10, "UPF_MAX_SESSIONS"))
        );
        assert_eq!(
            max_sessions_setting(flag(&[]), Some(" 10 ".into())),
            Ok((10, "UPF_MAX_SESSIONS"))
        );
        // Both: the flag wins, even over an env value that would not parse.
        assert_eq!(
            max_sessions_setting(flag(&["--max-sessions", "2048"]), Some("10".into())),
            Ok((2048, "--max-sessions"))
        );
        assert_eq!(
            max_sessions_setting(flag(&["--max-sessions", "10"]), Some("ten".into())),
            Ok((10, "--max-sessions"))
        );
        // Neither, or an empty env value: the default.
        assert_eq!(max_sessions_setting(None, None), Ok((1024, "default")));
        assert_eq!(
            max_sessions_setting(None, Some("  ".into())),
            Ok((1024, "default"))
        );
        // 0 is no ceiling, from either source, as before.
        assert_eq!(
            max_sessions_setting(flag(&["--max-sessions", "0"]), None),
            Ok((0, "--max-sessions"))
        );
        assert_eq!(
            max_sessions_setting(None, Some("0".into())),
            Ok((0, "UPF_MAX_SESSIONS"))
        );
        // An EXPLICIT --max-sessions wins even when it is 0 or the old default: the flag has
        // no clap default, so "given" is never confused with "defaulted".
        assert_eq!(
            max_sessions_setting(flag(&["--max-sessions", "0"]), Some("10".into())),
            Ok((0, "--max-sessions"))
        );
        assert_eq!(
            max_sessions_setting(flag(&["--max-sessions", "1024"]), Some("10".into())),
            Ok((1024, "--max-sessions"))
        );
        assert_eq!(flag(&[]), None);
    }

    /// nextgsim#476: an env value that is not a session count refuses to start, naming
    /// the variable and the value, as the sibling env settings do.
    #[test]
    fn an_invalid_upf_max_sessions_refuses_to_start_476() {
        for bad in ["ten", "-1", "10.5", "1e3", "99999999999999999999999"] {
            let err = max_sessions_setting(None, Some(bad.into())).unwrap_err();
            assert!(err.contains("UPF_MAX_SESSIONS"), "{err}");
            assert!(err.contains(&format!("{bad:?}")), "{err}");
        }
    }

    #[test]
    fn the_pfcp_allowed_peers_come_from_the_flag_then_the_environment() {
        let args = Args::parse_from([
            "nextgcore-upfd",
            "--pfcp-allowed-peers",
            "172.23.0.4,10.0.0.0/8",
        ]);
        let a = allowed_peers_setting(&args.pfcp_allowed_peers, Some("192.0.2.1".into())).unwrap();
        assert!(a.permits("10.1.2.3".parse().unwrap()));
        assert!(!a.permits("192.0.2.1".parse().unwrap()), "the flag wins");

        let args = Args::parse_from(["nextgcore-upfd"]);
        let a = allowed_peers_setting(&args.pfcp_allowed_peers, Some("192.0.2.1".into())).unwrap();
        assert!(a.permits("192.0.2.1".parse().unwrap()));
        assert!(!a.permits("192.0.2.2".parse().unwrap()));
        assert!(!allowed_peers_setting("", None).unwrap().is_configured());
        assert!(allowed_peers_setting("10.0.0.0/33", None).is_err());
        assert_eq!(
            allowed_peers_setting("smf.example", None).unwrap().hosts(),
            ["smf.example"],
            "a host name is an entry"
        );
    }

    #[test]
    fn test_args_kill_flag() {
        let args = Args::parse_from(["nextgcore-upfd", "-k"]);
        assert!(args.kill);
    }

    #[test]
    fn test_args_no_color() {
        let args = Args::parse_from(["nextgcore-upfd", "-m"]);
        assert!(args.no_color);
    }

    #[test]
    fn test_args_log_file() {
        let args = Args::parse_from(["nextgcore-upfd", "-l", "/var/log/upf.log"]);
        assert_eq!(args.log_file, Some("/var/log/upf.log".to_string()));
    }

    // ------------------------------------------------------------------
    // #380: the Prometheus endpoint the EPC readiness gate polls
    // ------------------------------------------------------------------

    /// The render emits the families the gate and the healthcheck grep for, in Prometheus
    /// text format, and reports the association state it is HANDED rather than a constant.
    ///
    /// Asserted on the rendered body rather than on the listener binding, because a body
    /// that reports nothing is the failure worth catching. The 0-and-1 pair matters: a
    /// render that hard-coded `upf_pfcp_associations 1` would satisfy a
    /// contains-the-metric-name test and make the gate meaningless.
    #[test]
    fn the_metrics_render_reports_the_association_and_session_state() {
        // `METRICS_SOURCES` is a process-global `OnceLock`, so this asserts the
        // pre-install rendering (honest zeros) and then the rendering against installed
        // handles, in that order, inside ONE test — a sibling test racing the install
        // would see whichever half ran first.
        let body = render_metrics();
        for expected in [
            "# TYPE upf_pfcp_associations gauge",
            "upf_pfcp_associations 0",
            // #1368: the shared families.
            "# TYPE nextgcore_nrf_registered gauge",
            "# TYPE nextgcore_uptime_seconds gauge",
            "nextgcore_build_info{nf=\"upf\"",
            "upf_pfcp_sessions 0",
            "upf_up 1",
            "# TYPE upf_dataplane_ul_packets_total counter",
            "upf_dataplane_ul_packets_total 0",
            "upf_dataplane_dl_packets_total 0",
            // #2287: no response has waited for the data plane yet.
            "# TYPE upf_pfcp_apply_wait_seconds histogram",
            "upf_pfcp_apply_wait_seconds_count 0",
            "upf_pfcp_responses_awaiting_apply 0",
        ] {
            assert!(
                body.contains(expected),
                "missing {expected} before install, in:\n{body}"
            );
        }

        let associations = Arc::new(std::sync::atomic::AtomicUsize::new(2));
        let sessions = Arc::new(std::sync::atomic::AtomicUsize::new(7));
        // #581: the data-plane counters come from the installed `DataPlane`, not a copy.
        let dp = Arc::new(DataPlane::new(Arc::new(AtomicBool::new(false))));
        dp.stats.ul_packets.store(20, Ordering::Relaxed);
        dp.stats.ul_bytes.store(1680, Ordering::Relaxed);
        dp.stats.dl_packets.store(19, Ordering::Relaxed);
        // #2751: 4 bytes and what is kept about the packet.
        dp.dl_buffers
            .push(1, (2, None), &[1; 4], 8, std::time::Instant::now());
        let apply_wait = Arc::new(pfcp_path::ApplyWaitStats::default());
        let _ = METRICS_SOURCES.set(MetricsSources {
            associations: associations.clone(),
            sessions,
            data_plane: dp.clone(),
            apply_wait: apply_wait.clone(),
        });
        let body = render_metrics();
        assert!(
            body.contains("\nupf_dataplane_dl_buffered_bytes 260\n"),
            "{body}"
        );
        // #2766: no worker runs here.
        assert!(
            body.contains("\nupf_dataplane_queued_bytes 0\n")
                && body.contains("\nupf_dataplane_queue_limit_bytes 0\n"),
            "{body}"
        );
        assert!(
            body.contains("upf_pfcp_associations 2"),
            "every association must be reported (#2760), in:\n{body}"
        );
        assert!(
            body.contains("upf_pfcp_sessions 7"),
            "the live session count must be reported, in:\n{body}"
        );

        // And it must come back down: a render that ignored the handle would pass the
        // assertion above and still report a dead association as up forever.
        associations.store(0, Ordering::Relaxed);
        assert!(
            render_metrics().contains("upf_pfcp_associations 0"),
            "the render must re-read the handle on every scrape"
        );

        let body = render_metrics();
        for expected in [
            "upf_dataplane_ul_packets_total 20",
            "upf_dataplane_ul_bytes_total 1680",
            "upf_dataplane_dl_packets_total 19",
        ] {
            assert!(
                body.contains(expected),
                "missing {expected} after install, in:\n{body}"
            );
        }
        // Live, like the association: the next forwarded packet is in the next scrape.
        dp.stats.dl_packets.fetch_add(1, Ordering::Relaxed);
        assert!(
            render_metrics().contains("upf_dataplane_dl_packets_total 20"),
            "the data-plane counters must be re-read on every scrape"
        );

        // #2287: the apply waits come from the server's installed handle, live.
        apply_wait.observe(std::time::Duration::from_millis(40));
        let body = render_metrics();
        for expected in [
            "upf_pfcp_apply_wait_seconds_bucket{le=\"0.01\"} 0",
            "upf_pfcp_apply_wait_seconds_bucket{le=\"0.05\"} 1",
            "upf_pfcp_apply_wait_seconds_bucket{le=\"+Inf\"} 1",
            "upf_pfcp_apply_wait_seconds_count 1",
        ] {
            assert!(
                body.contains(expected),
                "missing {expected} after an apply wait, in:\n{body}"
            );
        }

        // #1455: the per-session families. In this test because they read the same
        // once-installed `METRICS_SOURCES`. They set the library's mode, so they take
        // its `MODE_TEST_LOCK`, which this binary's tests see only under the
        // library's test-support feature (#2308: enabled by `--features`, not by a
        // self dev-dependency). The workspace test run in CI passes it; a lone
        // `cargo test -p nextgcore-upfd` needs `--features test-support` for them.
        #[cfg(feature = "test-support")]
        per_session_families(&dp);
    }

    /// #1455: the per-session families on the endpoint, against the installed
    /// `METRICS_SOURCES` (so only from the test that installs them, above).
    #[cfg(feature = "test-support")]
    fn per_session_families(dp: &DataPlane) {
        let _mode = session_metrics::MODE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let session = dp
            .sessions
            .add_session(data_plane::DataPlaneSession::new_empty(
                0x1455,
                1,
                Some(std::net::Ipv4Addr::new(10, 45, 0, 55)),
                0x1455,
                0x2455,
                SocketAddr::from(([127, 0, 0, 1], 2152)),
                Some(1),
                Some(9),
            ));
        session.ul_bytes.store(4200, Ordering::Relaxed);
        session_metrics::set_mode(session_metrics::Mode::Off);
        let off = render_metrics();
        assert!(
            !off.contains("upf_session_"),
            "off (the default): no per-session family at all, in:\n{off}"
        );
        session_metrics::set_mode(session_metrics::Mode::Seid);
        let on = render_metrics();
        assert!(
            on.contains("upf_session_ul_bytes_total{seid=\"0x1455\"} 4200\n"),
            "in:\n{on}"
        );
        // Appended after every family the endpoint already had (the process gauges
        // move between scrapes, so the bodies are compared by position, not bytes).
        assert!(
            on.find("# HELP upf_session_ul_bytes_total")
                > on.find("upf_dataplane_ul_packets_total"),
            "the families come last, in:\n{on}"
        );
        assert!(!on.contains("10.45.0.55"), "seid mode carries no address");
        session_metrics::set_mode(session_metrics::Mode::SeidUeIp);
        assert!(render_metrics()
            .contains("upf_session_ul_bytes_total{seid=\"0x1455\",ue_ipv4=\"10.45.0.55\"} 4200\n"));
        // A deleted session's series is gone from the next scrape (the render reads
        // the live table; PFCP Session Deletion and peer failure both remove from it).
        session_metrics::set_mode(session_metrics::Mode::Seid);
        assert!(dp.sessions.remove_session_by_seid(0x1455));
        let after = render_metrics();
        assert!(
            !after.contains("seid=\"0x1455\""),
            "the deleted session's series must go, in:\n{after}"
        );
        session_metrics::set_mode(session_metrics::Mode::Off);
    }

    #[test]
    fn the_metrics_port_is_9090_unless_overridden() {
        // The port `sgwud` uses, the port `prometheus.yml` scrapes, and the port the
        // healthcheck curls. A default that drifted from those would leave the gate
        // polling a closed socket.
        assert_eq!(metrics_addr().port(), 9090);
        // #837: unauthenticated, so loopback unless the deployment opts in.
        if std::env::var_os(nextgcore_metrics::nes_energy::METRICS_BIND_ENV).is_none() {
            assert!(metrics_addr().ip().is_loopback(), "{}", metrics_addr());
        }
    }

    // ------------------------------------------------------------------
    // G2-2: NRF /load heartbeat wiring
    // ------------------------------------------------------------------

    #[test]
    fn test_nrf_uri_defaults_empty_and_is_settable() {
        // Default: SBI/NRF plane OFF (data-plane-only) — no behavior change.
        let args = Args::parse_from(["nextgcore-upfd"]);
        assert_eq!(args.nrf_uri, "");
        assert!(args.nrf_uri.trim().is_empty(), "default must disable NRF");

        // Opt-in: explicit --nrf-uri enables registration + heartbeat.
        let args = Args::parse_from(["nextgcore-upfd", "--nrf-uri", "http://127.0.0.10:7777"]);
        assert_eq!(args.nrf_uri, "http://127.0.0.10:7777");
        assert!(!args.nrf_uri.trim().is_empty());
    }

    #[test]
    fn test_build_upf_nf_profile_shape() {
        // TS 29.510 §6.1.6.2.2/§6.1.6.2.10: UPF NFProfile with upfInfo N3 endpoint.
        let p = build_upf_nf_profile("upf-abc", "127.0.0.4", "127.0.0.4", 42);
        assert_eq!(p["nfInstanceId"], "upf-abc");
        assert_eq!(p["nfType"], "UPF");
        assert_eq!(p["nfStatus"], "REGISTERED");
        // Honest load gauge carried in the initial profile (0..=100).
        assert_eq!(p["load"], serde_json::json!(42));
        // UPF has NO SBI service — nfServices must be absent.
        assert!(p.get("nfServices").is_none(), "UPF exposes no SBI service");
        // upfInfo advertises the N3 (GTP-U) interface endpoint.
        let iface = &p["upfInfo"]["interfaceUpfInfoList"][0];
        assert_eq!(iface["interfaceType"], "N3");
        assert_eq!(iface["ipv4EndpointAddresses"][0], "127.0.0.4");
    }

    #[test]
    fn test_parse_host_port() {
        assert_eq!(
            parse_host_port("http://127.0.0.10:7777"),
            Some(("127.0.0.10".to_string(), 7777))
        );
        assert_eq!(
            parse_host_port("https://nrf.example:443/nnrf-nfm/v1"),
            Some(("nrf.example".to_string(), 443))
        );
        // No explicit port → scheme default.
        assert_eq!(
            parse_host_port("http://nrf.local"),
            Some(("nrf.local".to_string(), 80))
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
            // The N3 address varies too: it is typed the same way.
            let profile = build_upf_nf_profile("id", host, host, 0);
            let problems =
                nextgcore_sbi::nf_addressing::profile_addressing_problems(&profile, host);
            assert!(problems.is_empty(), "{host}: {problems:?}\n{profile}");
        }
    }
}
