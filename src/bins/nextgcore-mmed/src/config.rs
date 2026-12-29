//! Configuration file parsing (issue #157).
//!
//! ## Why this module exists
//!
//! `MmeApp::init` took the `--config` path as `_config_path` and discarded it,
//! and the crate had no serde dependency at all. Every field of the shipped
//! `mme.yaml` was inert — most damagingly `mme.gummei`, because
//! `handle_s1_setup_request` answers **S1 Setup Failure** when
//! `served_gummei` is empty, which in production it always was. The daemon bound
//! S1-MME and then refused every eNB association, so nothing downstream of S1
//! Setup could run.
//!
//! ## Shape
//!
//! The serde types mirror `docker/rust/configs/epc/mme.yaml` exactly. Every
//! field is optional: a partial file configures what it names and leaves the rest
//! at its default, and a missing or malformed file logs a warning and changes
//! nothing (the behaviour amfd's loader already has).
//!
//! ## What is deliberately not read here
//!
//! `mme.freeDiameter` names a file in freeDiameter's own `.conf` format, which
//! nothing in this tree parses — so the path is *recorded* in `diam_conf_path`
//! for diagnosis and the Diameter identity still comes from built-in defaults.
//! That is why mmed has no HSS address and its S6a peer stays unconnected; see
//! the filed follow-up. `mme.gtpc` clients wait on S11 (#51).

use nextgcore_gtp::v2::peers::{Peer, PeerSet};
use serde::Deserialize;

use crate::context::{EpsTai0List, MmeContext, NetworkName, PlmnId, ServedGummei, ServedTai};

// ============================================================================
// YAML shape
// ============================================================================

#[derive(Debug, Default, Deserialize)]
struct PlmnIdYaml {
    mcc: Option<serde_yaml::Value>,
    mnc: Option<serde_yaml::Value>,
}

#[derive(Debug, Default, Deserialize)]
struct GummeiYaml {
    plmn_id: Option<PlmnIdYaml>,
    mme_gid: Option<u16>,
    mme_code: Option<u8>,
}

#[derive(Debug, Default, Deserialize)]
struct TaiYaml {
    plmn_id: Option<PlmnIdYaml>,
    tac: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
struct SecurityYaml {
    integrity_order: Option<Vec<String>>,
    ciphering_order: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
struct NetworkNameYaml {
    full: Option<String>,
    short: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ServerYaml {
    address: Option<String>,
    port: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
struct S1apYaml {
    server: Option<Vec<ServerYaml>>,
}

/// `mme.sbcap`: SBc-AP toward the CBC (#1071, TS 29.168 §4.1.3).
///
/// ```yaml
/// mme:
///   sbcap:
///     server:
///       - address: 10.10.0.5     # required: no default, never a wildcard default
///         port: 29168            # the default
///     cbc:
///       - address: 10.10.0.9     # the CBCs allowed to associate
///     max_associations: 4        # the default
/// ```
#[derive(Debug, Default, Deserialize)]
struct SbcapYaml {
    server: Option<Vec<ServerYaml>>,
    cbc: Option<Vec<ServerYaml>>,
    max_associations: Option<usize>,
}

/// `mme.gtpc`: the S11 interface (#51).
///
/// `server` is what the MME binds; `client.sgwc` is the Serving GW it sends a
/// Create Session Request to. Both were unread until #51, because until then no
/// socket existed to bind and no message ever left the MME.
#[derive(Debug, Default, Deserialize)]
struct GtpcYaml {
    server: Option<Vec<ServerYaml>>,
    client: Option<GtpcClientYaml>,
}

#[derive(Debug, Default, Deserialize)]
struct GtpcClientYaml {
    sgwc: Option<Vec<ServerYaml>>,
    /// Present in the shipped config and deliberately unused: the MME's S11 peer is
    /// the SGW-C. An `smf` entry describes the PGW-C the SGW-C talks to over S5/S8
    /// (#52), which is not an MME peer.
    #[allow(dead_code)]
    smf: Option<Vec<ServerYaml>>,
}

/// `mme.n26`: the N26 interface toward an AMF (#347).
///
/// Shaped like [`GtpcYaml`] on purpose — `server` is what the MME binds, `client.amf` is
/// the AMF a Context Request is sent to — so an operator who has configured S11 already
/// knows this grammar.
///
/// Reading these addresses does **not** bind anything: the `MME_N26_INTERWORKING` runtime
/// switch gates that, so a config carrying an N26 block is still a standalone-EPC
/// deployment until the switch is set. That ordering is what makes #347's criterion 8
/// ("standalone EPC unchanged with the switch off") hold even for a config that has been
/// prepared for interworking.
#[derive(Debug, Default, Deserialize)]
struct N26Yaml {
    server: Option<Vec<ServerYaml>>,
    client: Option<N26ClientYaml>,
}

#[derive(Debug, Default, Deserialize)]
struct N26ClientYaml {
    amf: Option<Vec<ServerYaml>>,
}

/// A single `<timer>: { value: <seconds> }` entry under `mme.time`, matching the
/// nesting the 5GC configs use for `amf.time`.
#[derive(Debug, Default, Deserialize)]
struct TimerValueYaml {
    value: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct TimeYaml {
    t3402: Option<TimerValueYaml>,
    t3412: Option<TimerValueYaml>,
    t3423: Option<TimerValueYaml>,
}

/// `mme.overload`: when the MME asks eNBs to shed load (TS 36.413 §8.7.6).
///
/// Absent or `max_ue: 0` leaves overload signalling off, which is the default —
/// mmed has no load metric other than the attached-UE count, so what counts as
/// overload is a deployment decision rather than something to guess.
#[derive(Debug, Default, Deserialize)]
struct OverloadYaml {
    max_ue: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
struct MmeSection {
    #[serde(rename = "freeDiameter")]
    free_diameter: Option<String>,
    s1ap: Option<S1apYaml>,
    sbcap: Option<SbcapYaml>,
    gtpc: Option<GtpcYaml>,
    n26: Option<N26Yaml>,
    gummei: Option<Vec<GummeiYaml>>,
    tai: Option<Vec<TaiYaml>>,
    security: Option<SecurityYaml>,
    network_name: Option<NetworkNameYaml>,
    mme_name: Option<String>,
    time: Option<TimeYaml>,
    overload: Option<OverloadYaml>,
}

#[derive(Debug, Default, Deserialize)]
struct MmeYaml {
    mme: Option<MmeSection>,
}

// ============================================================================
// Loading
// ============================================================================

/// Apply `path` to `ctx`.
///
/// Returns `false` when nothing was applied — a missing file, unparsable YAML, or
/// no `mme:` section — which is a warning rather than a failure so a mis-typed
/// config cannot take the daemon down. The warning names the file, because the
/// previous silence is what let this go unnoticed.
pub fn load_config(ctx: &mut MmeContext, path: &str) -> bool {
    load_config_checked(ctx, path).unwrap_or_else(|why| {
        log::error!("{why}");
        true
    })
}

/// [`load_config`], refusing the one outcome its fail-soft contract must not
/// cover (#2115, R41 on #2127): a file whose `mme.gummei` entries were ALL
/// dropped, a malformed PLMN among the reasons. The MME would start serving no
/// GUMMEI and answer every S1 Setup with S1 Setup Failure (TS 36.413
/// §8.7.3.4). `Err` fails start-up; a file that names no GUMMEI at all is
/// still accepted, as before.
pub fn load_config_checked(ctx: &mut MmeContext, path: &str) -> Result<bool, String> {
    let content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(e) => {
            log::warn!("Could not read config file '{path}': {e}. Using defaults.");
            return Ok(false);
        }
    };

    let yaml: MmeYaml = match serde_yaml::from_str(&content) {
        Ok(yaml) => yaml,
        Err(e) => {
            log::warn!("Failed to parse YAML config '{path}': {e}. Using defaults.");
            return Ok(false);
        }
    };

    let Some(mme) = yaml.mme else {
        log::warn!("Config '{path}' has no 'mme' section. Using defaults.");
        return Ok(false);
    };

    let dropped_gummei = apply(ctx, mme);
    if dropped_gummei > 0 && ctx.served_gummei.is_empty() {
        return Err(format!(
            "{path}: all {dropped_gummei} mme.gummei entries were refused (no usable PLMN), so \
             the MME would serve no GUMMEI and fail every S1 Setup (TS 36.413 §8.7.3.4)"
        ));
    }
    log::info!("Configuration loaded from {path}");
    Ok(true)
}

/// Apply `mme` to `ctx`. Returns how many GUMMEI entries were dropped for
/// having no usable PLMN (#2115).
fn apply(ctx: &mut MmeContext, mme: MmeSection) -> usize {
    let mut dropped_gummei = 0usize;
    if let Some(name) = mme.mme_name {
        log::info!("MME name: {name}");
        ctx.mme_name = Some(name);
    }

    if let Some(network_name) = mme.network_name {
        if let Some(full) = network_name.full {
            ctx.full_name = NetworkName {
                name: full,
                ..Default::default()
            };
        }
        if let Some(short) = network_name.short {
            ctx.short_name = NetworkName {
                name: short,
                ..Default::default()
            };
        }
    }

    // Overload threshold. Left at 0 (disabled) when the key is absent, so an
    // existing deployment's behaviour is unchanged by this key existing.
    if let Some(max_ue) = mme.overload.and_then(|overload| overload.max_ue) {
        if max_ue == 0 {
            log::info!("Overload signalling disabled (mme.overload.max_ue: 0)");
        } else {
            log::info!("Overload threshold: {max_ue} attached UEs");
        }
        ctx.overload_max_ue = max_ue;
    }

    // The Diameter identity, realm, listener and HSS peer live in this file's
    // own format. It is mounted into the container and is what an operator
    // edits, so it is read rather than merely recorded.
    if let Some(free_diameter) = mme.free_diameter {
        apply_fd_conf(ctx, &free_diameter);
        ctx.diam_conf_path = Some(free_diameter);
    }

    // S11 GTP-C bind addresses and the Serving GW peer (#51). Same shape and same
    // one-address-is-bound rule as S1AP below.
    if let Some(gtpc) = mme.gtpc {
        for server in gtpc.server.unwrap_or_default() {
            let Some(address) = server.address else {
                continue;
            };
            let port = server.port.unwrap_or(ctx.gtpc_port);
            match parse_socket_addr(&address, port) {
                Some(addr) => {
                    log::info!("S11 GTP-C server address: {addr}");
                    ctx.gtpc_list.push(addr);
                }
                None => log::warn!("Ignoring unparsable GTP-C server address '{address}'"),
            }
        }
        if let (true, Some(bound)) = (ctx.gtpc_list.len() > 1, preferred_listen(&ctx.gtpc_list)) {
            log::warn!(
                "{} S11 GTP-C server addresses configured; only {bound} is bound (the first \
                 IPv4, else the first IPv6)",
                ctx.gtpc_list.len()
            );
        }

        for peer in gtpc
            .client
            .and_then(|client| client.sgwc)
            .unwrap_or_default()
        {
            let Some(address) = peer.address else {
                continue;
            };
            let port = peer.port.unwrap_or(ctx.gtpc_port);
            match parse_socket_addr(&address, port) {
                Some(addr) => {
                    log::info!("S11 Serving GW peer: {addr}");
                    ctx.sgwc_list.push(addr);
                }
                None => log::warn!("Ignoring unparsable SGW-C address '{address}'"),
            }
        }
        if ctx.sgwc_list.len() > 1 {
            log::warn!(
                "{} SGW-C peers configured; the first is used for every session because \
                 TS 23.401 §4.3.8.1 SGW selection (DNS by TAI/APN) is not implemented",
                ctx.sgwc_list.len()
            );
        }
    }

    // N26 bind addresses and the AMF peer (#347). Read unconditionally: whether the
    // socket is actually bound is the `MME_N26_INTERWORKING` switch's decision, made in
    // `n26_path::n26_open`, and a config parsed only when the switch is on would be a
    // second thing to get right at deploy time.
    if let Some(n26) = mme.n26 {
        for server in n26.server.unwrap_or_default() {
            let Some(address) = server.address else {
                continue;
            };
            // Same default port as S11: TS 29.274 §4.1 puts every GTPv2-C interface on
            // UDP 2123, so an N26 socket on a different port needs an explicit `port:`.
            // In practice a single host running both wants distinct ports, which is why
            // this is configurable rather than fixed.
            let port = server.port.unwrap_or(ctx.gtpc_port);
            match parse_socket_addr(&address, port) {
                Some(addr) => {
                    log::info!("N26 GTP-C server address: {addr}");
                    ctx.n26_list.push(addr);
                }
                None => log::warn!("Ignoring unparsable N26 server address '{address}'"),
            }
        }
        if let (true, Some(bound)) = (ctx.n26_list.len() > 1, preferred_listen(&ctx.n26_list)) {
            log::warn!(
                "{} N26 server addresses configured; only {bound} is bound (the first IPv4, \
                 else the first IPv6)",
                ctx.n26_list.len()
            );
        }

        let mut amfs = Vec::new();
        for peer in n26.client.and_then(|client| client.amf).unwrap_or_default() {
            let Some(address) = peer.address else {
                continue;
            };
            let port = peer.port.unwrap_or(ctx.gtpc_port);
            match Peer::parse(&address, port) {
                Ok(peer) => {
                    log::info!("N26 AMF peer: {peer}");
                    amfs.push(peer);
                }
                Err(e) => log::warn!("mme.n26.client.amf: {e}; the entry is ignored"),
            }
        }
        if amfs.len() > 1 {
            log::warn!(
                "{} AMF N26 peers configured; the first is used for every Context Request \
                 because TS 23.401 §4.3.19 old-CN-node resolution (by the GUTI's MME Group \
                 ID, via DNS) is not implemented",
                amfs.len()
            );
        }
        ctx.amf_n26 = PeerSet::new(amfs);
    }

    // S1AP bind addresses. `S1apServer::bind` takes one address, so the first
    // entry is what gets bound; the rest are recorded and named in a warning
    // rather than dropped silently.
    if let Some(s1ap) = mme.s1ap {
        for server in s1ap.server.unwrap_or_default() {
            let Some(address) = server.address else {
                continue;
            };
            let port = server.port.unwrap_or(ctx.s1ap_port);
            match parse_socket_addr(&address, port) {
                Some(addr) => {
                    log::info!("S1AP server address: {addr}");
                    // IPv4 in `s1ap_list`, IPv6 in `s1ap_list6`, as the fields say.
                    if addr.is_ipv4() {
                        ctx.s1ap_list.push(addr);
                    } else {
                        ctx.s1ap_list6.push(addr);
                    }
                }
                None => log::warn!("Ignoring unparsable S1AP server address '{address}'"),
            }
        }
        let configured = ctx.s1ap_list.len() + ctx.s1ap_list6.len();
        // No `expect` in a config-reachable log path (#1314 review).
        if let (true, Some(bound)) = (
            configured > 1,
            ctx.s1ap_list.first().or(ctx.s1ap_list6.first()),
        ) {
            log::warn!("{configured} S1AP server addresses configured; only {bound} is bound");
        }
    }

    if let Some(sbcap) = mme.sbcap {
        ctx.sbcap = sbcap_config(sbcap);
    }

    // Served GUMMEI. Without at least one of these the MME rejects every S1
    // Setup (TS 36.413 §8.7.3.4), which is the headline defect in #157.
    for (index, entry) in mme.gummei.unwrap_or_default().into_iter().enumerate() {
        let Some(plmn_id) = usable_plmn_id(&format!("mme.gummei[{index}]"), entry.plmn_id) else {
            dropped_gummei += 1;
            continue;
        };
        let mme_gid = entry.mme_gid.unwrap_or(0);
        let mme_code = entry.mme_code.unwrap_or(0);
        log::info!(
            "Configured GUMMEI: PLMN {}, MME group {mme_gid}, MME code {mme_code}",
            plmn_id.to_bcd()
        );
        ctx.served_gummei.push(ServedGummei {
            num_of_plmn_id: 1,
            plmn_id: vec![plmn_id],
            num_of_mme_gid: 1,
            mme_gid: vec![mme_gid],
            num_of_mme_code: 1,
            mme_code: vec![mme_code],
        });
        ctx.num_of_served_gummei += 1;
    }

    // Served TAI, as a TAI0 list (one PLMN, a list of TACs) which is what
    // `find_served_tai` matches against.
    for (index, entry) in mme.tai.unwrap_or_default().into_iter().enumerate() {
        let Some(plmn_id) = usable_plmn_id(&format!("mme.tai[{index}]"), entry.plmn_id) else {
            continue;
        };
        let tac = entry.tac.unwrap_or(0);
        log::info!("Configured TAI: PLMN {}, TAC {tac}", plmn_id.to_bcd());
        ctx.served_tai.push(ServedTai {
            list0: EpsTai0List {
                type_: 0,
                num: 1,
                plmn_id,
                tac: vec![tac],
            },
            ..Default::default()
        });
        ctx.num_of_served_tai += 1;
    }

    // Algorithm order. REPLACES the built-in defaults rather than appending to
    // them: `MmeContext::new` seeds both vectors (issue #44), so pushing would
    // leave the defaults ahead of the configured entries and the configuration
    // would be silently ineffective.
    if let Some(security) = mme.security {
        if let Some(order) = security.integrity_order {
            ctx.integrity_order = order.iter().map(|name| parse_eia(name)).collect();
            log::info!("NAS integrity order: {:?}", ctx.integrity_order);
        }
        if let Some(order) = security.ciphering_order {
            ctx.ciphering_order = order.iter().map(|name| parse_eea(name)).collect();
            log::info!("NAS ciphering order: {:?}", ctx.ciphering_order);
        }
    }

    if let Some(time) = mme.time {
        if let Some(value) = time.t3402.and_then(|t| t.value) {
            ctx.time.t3402 = value;
        }
        if let Some(value) = time.t3412.and_then(|t| t.value) {
            ctx.time.t3412 = value;
        }
        if let Some(value) = time.t3423.and_then(|t| t.value) {
            ctx.time.t3423 = value;
        }
    }
    dropped_gummei
}

/// Read the freeDiameter `.conf` at `path` into the S6a fields of the context.
///
/// The MME is the S6a *client*, so the peer that matters is the one it dials:
/// `ConnectPeer = "hss.localdomain" { ConnectTo = "172.24.0.8"; }` becomes
/// `hss_peer`, which is the address `mme_fd_connect` needs and which mmed
/// previously had no way to learn.
fn apply_fd_conf(ctx: &mut MmeContext, path: &str) {
    let conf = match nextgcore_diameter::fd_conf::FreeDiameterConf::load(path) {
        Ok(conf) => conf,
        Err(e) => {
            log::warn!("Could not read freeDiameter config '{path}': {e}");
            return;
        }
    };

    // #1536 review: a recognised directive whose value does not parse sets
    // nothing; said, naming what was written, as pcrfd does.
    for statement in &conf.malformed {
        log::warn!("{path}: '{statement}' does not parse; the directive is not applied");
    }
    if !conf.ignored.is_empty() {
        log::info!(
            "{path}: directives not interpreted: {}",
            conf.ignored
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    if let Some(identity) = conf.identity.clone() {
        log::info!("Diameter identity: {identity}");
        ctx.diam_identity = Some(identity);
    }
    ctx.diam_realm = conf.realm.clone();
    ctx.diam_addr = conf.listen_address().map(str::to_string);

    // Port is optional in the shipped files; RFC 6733 §2.1 puts unsecured
    // Diameter on 3868.
    let default_port = conf.port.unwrap_or(DIAMETER_PORT);
    match conf.first_connect_peer() {
        Some((identity, address, port)) => {
            let port = port.unwrap_or(default_port);
            match parse_socket_addr(address, port) {
                Some(addr) => {
                    log::info!("S6a peer: {identity} at {addr}");
                    ctx.hss_peer = Some((identity.to_string(), addr));
                }
                None => log::warn!(
                    "{path}: peer '{identity}' has unusable ConnectTo address '{address}'"
                ),
            }
        }
        None => log::warn!(
            "{path}: no ConnectPeer with a ConnectTo address, so no S6a peer can be dialled"
        ),
    }
}

/// Default unsecured Diameter port (RFC 6733 §2.1).
const DIAMETER_PORT: u16 = 3868;

/// The PLMN ID of the GUMMEI or TAI entry `entry` (e.g. `mme.gummei[0]`), or
/// `None` when the entry has none the MME may serve, in which case the entry is
/// dropped with a log line saying why. The MME's load is fail-soft (see
/// [`load_config`]), so a refused PLMN drops its entry rather than the file.
fn usable_plmn_id(entry: &str, plmn: Option<PlmnIdYaml>) -> Option<PlmnId> {
    let field = format!("{entry}.plmn_id");
    match plmn.map(|plmn| resolve_plmn_id(&field, plmn)) {
        Some(Ok(Some(plmn_id))) => Some(plmn_id),
        Some(Err(why)) => {
            log::error!("Ignoring {entry}: {why}");
            None
        }
        None | Some(Ok(None)) => {
            log::warn!("Ignoring {entry} with no usable plmn_id");
            None
        }
    }
}

/// Build a `PlmnId` from the YAML `plmn_id` block named `field`.
///
/// `Ok(None)` when the block leaves the MCC or the MNC out. `Err` when either
/// is present but malformed (#2115): a YAML number, or a string that is not 3
/// (MCC) / 2-3 (MNC) digits (TS 23.003 §2.2). A number is never read as digits:
/// its leading zeros, if it had any, are already lost, and MNC 70 and 070 are
/// different PLMNs; `PlmnId::new` reads digits from the left, so `mcc: 1` used
/// to configure MCC 100. See [`nextgcore_core::plmn`].
fn resolve_plmn_id(field: &str, plmn: PlmnIdYaml) -> Result<Option<PlmnId>, String> {
    use nextgcore_core::plmn::{config_digits, PlmnPart};
    let digits = |value: Option<serde_yaml::Value>, part: PlmnPart| {
        value
            .map(|v| config_digits(&format!("{field}.{}", part.key()), part, &v))
            .transpose()
    };
    let mcc = digits(plmn.mcc, PlmnPart::Mcc)?;
    let mnc = digits(plmn.mnc, PlmnPart::Mnc)?;
    Ok(match (mcc, mnc) {
        (Some(mcc), Some(mnc)) => Some(PlmnId::new(&mcc, &mnc)),
        _ => None,
    })
}

/// `<host>` or `<host>:<port>` to a socket address, defaulting the port.
/// Resolve `mme.sbcap` (#1071). `None` (no listener) unless one server address
/// and at least one CBC parse: an SBc-AP listener nobody may use is not bound.
fn sbcap_config(y: SbcapYaml) -> Option<crate::sbcap_path::SbcapConfig> {
    let servers: Vec<std::net::SocketAddr> = y
        .server
        .unwrap_or_default()
        .into_iter()
        .filter_map(|s| {
            let address = s.address?;
            let parsed =
                parse_socket_addr(&address, s.port.unwrap_or(crate::sbcap_path::SBCAP_PORT));
            if parsed.is_none() {
                log::warn!("Ignoring unparsable SBc-AP server address '{address}'");
            }
            parsed
        })
        .collect();
    let Some(server) = preferred_listen(&servers) else {
        log::error!("mme.sbcap has no server address: SBc-AP is NOT bound (there is no default)");
        return None;
    };
    if servers.len() > 1 {
        log::warn!(
            "{} SBc-AP server addresses configured; only {server} is bound (the first IPv4, \
             else the first IPv6)",
            servers.len()
        );
    }
    let cbc: Vec<std::net::IpAddr> = y
        .cbc
        .unwrap_or_default()
        .into_iter()
        .filter_map(|c| {
            let address = c.address?;
            // Bare or bracketed IPv6, as the listen addresses (#1314 review).
            let parsed = nextgcore_core::sockaddr::parse_listen_addr(&address, 0)
                .ok()
                .map(|a| a.ip());
            if parsed.is_none() {
                log::warn!("Ignoring unparsable CBC address '{address}'");
            }
            parsed
        })
        .collect();
    if cbc.is_empty() {
        log::error!(
            "mme.sbcap names no CBC (mme.sbcap.cbc): every association would be aborted, so              SBc-AP is NOT bound"
        );
        return None;
    }
    let max_associations = y
        .max_associations
        .unwrap_or(crate::sbcap_path::DEFAULT_MAX_ASSOCIATIONS)
        .max(1);
    Some(crate::sbcap_path::SbcapConfig {
        server,
        cbc,
        max_associations,
    })
}

/// The address a listener binds out of its configured list (#1314 review): the first
/// IPv4 entry, else the first IPv6 one, as S1-MME does (#1314) with its two lists.
/// S11, N26 and SBc-AP keep both families in one list each.
pub(crate) fn preferred_listen(list: &[std::net::SocketAddr]) -> Option<std::net::SocketAddr> {
    list.iter()
        .find(|a| a.is_ipv4())
        .or_else(|| list.first())
        .copied()
}

/// `address` as `ip:port` (`[v6]:port` for IPv6), or as an IP literal with `port`. An
/// IPv6 literal may be bare or bracketed (`fd00::5`, `[fd00::5]`); before, a bracketed
/// one without a port was dropped as unparsable.
fn parse_socket_addr(address: &str, port: u16) -> Option<std::net::SocketAddr> {
    if let Ok(addr) = address.parse::<std::net::SocketAddr>() {
        return Some(addr);
    }
    nextgcore_core::sockaddr::parse_listen_addr(address, port).ok()
}

/// EPS integrity algorithm name to identity (TS 33.401 Annex B).
fn parse_eia(name: &str) -> u8 {
    match name.to_uppercase().as_str() {
        "EIA1" | "128-EIA1" => 1,
        "EIA2" | "128-EIA2" => 2,
        "EIA3" | "128-EIA3" => 3,
        // EIA0 and anything unrecognised map to null integrity, which
        // `nas_security::select_nas_algorithms` refuses to select.
        _ => 0,
    }
}

/// EPS ciphering algorithm name to identity (TS 33.401 Annex B).
fn parse_eea(name: &str) -> u8 {
    match name.to_uppercase().as_str() {
        "EEA1" | "128-EEA1" => 1,
        "EEA2" | "128-EEA2" => 2,
        "EEA3" | "128-EEA3" => 3,
        _ => 0,
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// The configuration the Docker EPC actually ships, read from the tree so
    /// config drift breaks this test instead of going unnoticed.
    const SHIPPED_CONFIG: &str = "../../../docker/rust/configs/epc/mme.yaml";

    /// Under the process id (#934): `temp_dir()` is shared by every test process
    /// on the host, and two concurrent runs of this suite (parallel worktrees, a
    /// workspace run beside a crate run) otherwise overwrite each other's files.
    fn write_temp(name: &str, content: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("{}-{name}", std::process::id()));
        std::fs::write(&path, content).unwrap();
        path
    }

    /// `mme.overload.max_ue` must actually be parsed, and must default to
    /// disabled so no existing deployment starts shedding load because the key
    /// now exists.
    #[test]
    fn test_overload_threshold_is_parsed_and_defaults_to_disabled() {
        let mut ctx = MmeContext::new();
        assert!(
            load_config(&mut ctx, SHIPPED_CONFIG),
            "the shipped config must parse"
        );
        assert_eq!(
            ctx.overload_max_ue, 0,
            "the shipped config declares no threshold, so overload stays off"
        );

        let path = write_temp(
            "mme-overload.yaml",
            "mme:\n  mme_name: test\n  overload:\n    max_ue: 5000\n",
        );
        let mut ctx = MmeContext::new();
        assert!(load_config(&mut ctx, path.to_str().unwrap()));
        assert_eq!(ctx.overload_max_ue, 5000);

        // An explicit 0 is a valid way to say "off".
        let path = write_temp(
            "mme-overload-off.yaml",
            "mme:\n  mme_name: test\n  overload:\n    max_ue: 0\n",
        );
        let mut ctx = MmeContext::new();
        assert!(load_config(&mut ctx, path.to_str().unwrap()));
        assert_eq!(ctx.overload_max_ue, 0);
    }

    #[test]
    fn test_shipped_config_populates_the_context() {
        let mut ctx = MmeContext::new();
        assert!(
            load_config(&mut ctx, SHIPPED_CONFIG),
            "the shipped config must parse"
        );

        assert_eq!(ctx.mme_name.as_deref(), Some("nextgcore-mme0"));
        assert_eq!(ctx.full_name.name, "NextGCore");
        assert_eq!(ctx.short_name.name, "Next");
        assert_eq!(
            ctx.diam_conf_path.as_deref(),
            Some("/etc/freeDiameter/mme.conf")
        );
        // The .conf lives at an absolute path that only exists inside the
        // container, so the shipped config cannot populate the identity here;
        // `test_freediameter_conf_supplies_the_identity_and_peer` covers that
        // mapping against the file as shipped in the tree.
        assert_eq!(ctx.diam_identity, None);
        assert_eq!(ctx.hss_peer, None);

        // The headline fix: a served GUMMEI, without which S1 Setup always fails.
        assert_eq!(ctx.num_of_served_gummei, 1);
        let gummei = &ctx.served_gummei[0];
        assert_eq!(gummei.plmn_id[0].to_bcd(), "99970");
        assert_eq!(gummei.mme_gid[0], 2);
        assert_eq!(gummei.mme_code[0], 1);

        assert_eq!(ctx.num_of_served_tai, 1);
        assert_eq!(ctx.served_tai[0].list0.plmn_id.to_bcd(), "99970");
        assert_eq!(ctx.served_tai[0].list0.tac, vec![1]);

        // The S1AP bind address comes from the file.
        assert_eq!(
            ctx.s1ap_list,
            vec![std::net::SocketAddr::from(([172, 24, 0, 5], 36412))]
        );

        // [EIA2, EIA1, EIA0] / [EEA0, EEA1, EEA2] as declared.
        assert_eq!(ctx.integrity_order, vec![2, 1, 0]);
        assert_eq!(ctx.ciphering_order, vec![0, 1, 2]);
    }

    #[test]
    fn test_configured_algorithm_order_replaces_the_defaults() {
        let mut ctx = MmeContext::new();
        assert_eq!(
            ctx.integrity_order,
            crate::context::DEFAULT_INTEGRITY_ORDER.to_vec(),
            "the defaults are seeded by MmeContext::new"
        );

        let path = write_temp(
            "nextgcore-mmed-order.yaml",
            "mme:\n  security:\n    integrity_order: [EIA1, EIA2]\n    ciphering_order: [EEA2]\n",
        );
        assert!(load_config(&mut ctx, path.to_str().unwrap()));

        // Appending instead of replacing would leave [2, 1, 0, 1, 2] here, and
        // the default EIA2 would still win the selection.
        assert_eq!(ctx.integrity_order, vec![1, 2]);
        assert_eq!(ctx.ciphering_order, vec![2]);
    }

    #[test]
    fn test_missing_and_malformed_files_leave_defaults() {
        let mut ctx = MmeContext::new();
        assert!(!load_config(&mut ctx, "/nonexistent/nextgcore/mme.yaml"));
        assert!(ctx.served_gummei.is_empty());
        assert_eq!(
            ctx.integrity_order,
            crate::context::DEFAULT_INTEGRITY_ORDER.to_vec()
        );

        let path = write_temp("nextgcore-mmed-bad.yaml", "mme: [this is not a mapping\n");
        assert!(!load_config(&mut ctx, path.to_str().unwrap()));
        assert!(ctx.served_gummei.is_empty());

        // A file that parses but configures nothing is also reported.
        let path = write_temp("nextgcore-mmed-empty.yaml", "logger:\n  level: info\n");
        assert!(!load_config(&mut ctx, path.to_str().unwrap()));
        assert!(ctx.served_gummei.is_empty());
    }

    #[test]
    fn test_partial_config_leaves_the_rest_alone() {
        let mut ctx = MmeContext::new();
        let path = write_temp(
            "nextgcore-mmed-partial.yaml",
            "mme:\n  mme_name: only-a-name\n",
        );
        assert!(load_config(&mut ctx, path.to_str().unwrap()));

        assert_eq!(ctx.mme_name.as_deref(), Some("only-a-name"));
        assert!(ctx.served_gummei.is_empty());
        assert_eq!(ctx.s1ap_port, 36412, "untouched defaults survive");
        assert_eq!(
            ctx.integrity_order,
            crate::context::DEFAULT_INTEGRITY_ORDER.to_vec()
        );
    }

    /// A PLMN written as strings keeps its leading zeros. serde_yaml 0.9 reads an
    /// unquoted `001` as the string "001" (YAML 1.2), so that form works too.
    #[test]
    fn test_plmn_id_keeps_the_leading_zeros_as_written() {
        let mut unquoted = MmeContext::new();
        let path = write_temp(
            "nextgcore-mmed-plmn-num.yaml",
            "mme:\n  gummei:\n    - plmn_id:\n        mcc: 001\n        mnc: 01\n",
        );
        assert!(load_config(&mut unquoted, path.to_str().unwrap()));
        assert_eq!(unquoted.served_gummei[0].plmn_id[0].to_bcd(), "00101");

        let mut quoted = MmeContext::new();
        let path = write_temp(
            "nextgcore-mmed-plmn-str.yaml",
            "mme:\n  gummei:\n    - plmn_id:\n        mcc: \"001\"\n        mnc: \"010\"\n",
        );
        assert!(load_config(&mut quoted, path.to_str().unwrap()));
        assert_eq!(quoted.served_gummei[0].plmn_id[0].to_bcd(), "001010");
    }

    /// #2115: a GUMMEI or TAI whose MCC or MNC is a YAML number, or a string of
    /// the wrong length, is dropped with an ERROR naming the field, instead of
    /// being read from the left (`mcc: 1` used to configure MCC 100). Its
    /// well-formed siblings are still served: the MME's load is fail-soft.
    #[test]
    fn test_a_numeric_or_malformed_plmn_drops_its_entry_2115() {
        nextgcore_core::test_log::init();
        let path = write_temp(
            "nextgcore-mmed-plmn-2115.yaml",
            "mme:\n  gummei:\n    - plmn_id: { mcc: 1, mnc: \"01\" }\n      mme_gid: 1\n    \
             - plmn_id: { mcc: \"999\", mnc: \"70\" }\n      mme_gid: 2\n  tai:\n    \
             - plmn_id: { mcc: \"999\", mnc: 70 }\n      tac: 1\n    \
             - plmn_id: { mcc: \"9999\", mnc: \"70\" }\n      tac: 2\n    \
             - plmn_id: { mcc: \"001\", mnc: \"01\" }\n      tac: 3\n",
        );
        let watch_number = nextgcore_core::test_log::watch("reached the configuration as a number");
        let watch_length = nextgcore_core::test_log::watch("an MCC is 3 digits");
        let mut ctx = MmeContext::new();
        assert!(load_config(&mut ctx, path.to_str().unwrap()));

        let gummei: Vec<(String, u16)> = ctx
            .served_gummei
            .iter()
            .map(|g| (g.plmn_id[0].to_bcd(), g.mme_gid[0]))
            .collect();
        assert_eq!(gummei, [("99970".to_string(), 2)], "only the quoted GUMMEI");
        let tai: Vec<(String, u16)> = ctx
            .served_tai
            .iter()
            .map(|t| (t.list0.plmn_id.to_bcd(), t.list0.tac[0]))
            .collect();
        assert_eq!(tai, [("00101".to_string(), 3)], "only the well-formed TAI");

        let numbers = watch_number.records();
        for field in ["mme.gummei[0].plmn_id.mcc=1 ", "mme.tai[0].plmn_id.mnc=70 "] {
            assert!(
                numbers.iter().any(|r| r.contains(field)),
                "an ERROR names {field}: {numbers:?}"
            );
        }
        let lengths = watch_length.records();
        assert!(
            lengths
                .iter()
                .any(|r| r.contains("mme.tai[1].plmn_id.mcc=\"9999\"")),
            "an ERROR names the 4-digit MCC: {lengths:?}"
        );
    }

    /// #2115 (R41 on #2127): when every GUMMEI the file names is refused for its
    /// PLMN, the checked load (start-up) fails, naming the count and the
    /// consequence. One usable GUMMEI among refused ones loads as before, and a
    /// file naming no GUMMEI at all is still accepted.
    ///
    /// REVERT-VERIFIED: with the empty-after-refusal check removed, the
    /// all-refused file loads and the `expect_err` panics.
    #[test]
    fn test_a_file_whose_every_gummei_is_refused_fails_start_up_2115() {
        let refused = write_temp(
            "nextgcore-mmed-2115-no-gummei.yaml",
            "mme:\n  gummei:\n    - plmn_id: { mcc: 1, mnc: \"01\" }\n    \
             - plmn_id: { mcc: \"999\", mnc: 70 }\n",
        );
        let err = load_config_checked(&mut MmeContext::new(), refused.to_str().unwrap())
            .expect_err("no GUMMEI left");
        assert!(
            err.contains("all 2 mme.gummei entries were refused (no usable PLMN)"),
            "{err}"
        );
        assert!(err.contains("fail every S1 Setup"), "{err}");

        let one_left = write_temp(
            "nextgcore-mmed-2115-one-gummei.yaml",
            "mme:\n  gummei:\n    - plmn_id: { mcc: 1, mnc: \"01\" }\n    \
             - plmn_id: { mcc: \"999\", mnc: \"70\" }\n",
        );
        let mut ctx = MmeContext::new();
        assert_eq!(
            load_config_checked(&mut ctx, one_left.to_str().unwrap()),
            Ok(true)
        );
        assert_eq!(ctx.served_gummei[0].plmn_id[0].to_bcd(), "99970");

        let none = write_temp("nextgcore-mmed-2115-none.yaml", "mme:\n  mme_name: x\n");
        assert_eq!(
            load_config_checked(&mut MmeContext::new(), none.to_str().unwrap()),
            Ok(true)
        );
    }

    /// #1071: SBc-AP is off unless configured, binds only the configured address
    /// (port 29168 by default), and is not bound without a CBC to allow.
    #[test]
    fn sbcap_is_off_by_default_and_needs_a_server_and_a_cbc() {
        let load = |name: &str, yaml: &str| {
            let mut ctx = MmeContext::new();
            let path = write_temp(name, yaml);
            assert!(load_config(&mut ctx, path.to_str().unwrap()));
            ctx.sbcap
        };
        assert_eq!(
            load("nextgcore-mmed-no-sbcap.yaml", "mme:\n  mme_name: m\n"),
            None
        );
        assert_eq!(
            load(
                "nextgcore-mmed-sbcap-no-cbc.yaml",
                "mme:\n  sbcap:\n    server:\n      - address: 10.10.0.5\n"
            ),
            None,
            "nobody may associate: not bound"
        );
        assert_eq!(
            load(
                "nextgcore-mmed-sbcap-no-server.yaml",
                "mme:\n  sbcap:\n    cbc:\n      - address: 10.10.0.9\n"
            ),
            None,
            "no default address"
        );
        let c = load(
            "nextgcore-mmed-sbcap.yaml",
            "mme:\n  sbcap:\n    server:\n      - address: 10.10.0.5\n    cbc:\n      - \
             address: 10.10.0.9\n      - address: bogus\n",
        )
        .expect("configured");
        assert_eq!(c.server, "10.10.0.5:29168".parse().unwrap());
        assert_eq!(
            c.cbc,
            vec!["10.10.0.9".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(
            c.max_associations,
            crate::sbcap_path::DEFAULT_MAX_ASSOCIATIONS
        );
    }

    /// An IPv6 S1-MME address, bare, bracketed or with a port, is kept in
    /// `s1ap_list6`, never dropped; IPv4 stays in `s1ap_list`.
    #[test]
    fn test_ipv6_s1ap_server_addresses_are_kept() {
        for (address, want) in [
            ("fd00::5", "[fd00::5]:36412"),
            ("'[fd00::5]'", "[fd00::5]:36412"),
            ("'[fd00::5]:36999'", "[fd00::5]:36999"),
        ] {
            let mut ctx = MmeContext::new();
            let path = write_temp(
                "nextgcore-mmed-s1ap-v6.yaml",
                &format!("mme:\n  s1ap:\n    server:\n      - address: {address}\n"),
            );
            assert!(load_config(&mut ctx, path.to_str().unwrap()));
            assert!(ctx.s1ap_list.is_empty(), "{address}");
            assert_eq!(
                ctx.s1ap_list6,
                vec![want.parse::<std::net::SocketAddr>().unwrap()],
                "{address}"
            );
        }
    }

    /// #1314 review: S11, N26 and SBc-AP bind the first IPv4 address of their list,
    /// else the first IPv6 one, as S1-MME does; a bracketed IPv6 address is kept.
    #[test]
    fn an_amf_of_n26_is_an_address_or_a_name_3837() {
        let path = write_temp(
            "nextgcore-mmed-3837.yaml",
            "mme:\n  n26:\n    client:\n      amf:\n        - address: amf.core\n          \
             port: 2124\n        - address: not a name\n        - address: 10.0.0.5:2125\n        \
             - address: '[fd00::5]'\n",
        );
        let mut ctx = MmeContext::new();
        assert!(load_config(&mut ctx, path.to_str().unwrap()));
        let peers: Vec<_> = ctx.amf_n26.peers().iter().map(Peer::to_string).collect();
        assert_eq!(peers, ["amf.core:2124", "10.0.0.5:2125", "[fd00::5]:2123"]);
    }

    #[test]
    fn s11_n26_and_sbcap_bind_ipv4_first_else_ipv6() {
        assert_eq!(preferred_listen(&[]), None);
        let v6: std::net::SocketAddr = "[fd00::5]:2123".parse().unwrap();
        let v4: std::net::SocketAddr = "10.0.0.5:2123".parse().unwrap();
        assert_eq!(preferred_listen(&[v6]), Some(v6), "IPv6 only");
        assert_eq!(
            preferred_listen(&[v6, v4]),
            Some(v4),
            "IPv4 first, as S1-MME"
        );

        let mut ctx = MmeContext::new();
        let path = write_temp(
            "nextgcore-mmed-v6-lists.yaml",
            "mme:\n  gtpc:\n    server:\n      - address: '[fd00::5]'\n  n26:\n    server:\n      \
             - address: '[fd00::6]'\n      - address: 10.0.0.6\n  sbcap:\n    server:\n      \
             - address: '[fd00::7]'\n    cbc:\n      - address: '[fd00::9]'\n",
        );
        assert!(load_config(&mut ctx, path.to_str().unwrap()));
        assert_eq!(preferred_listen(&ctx.gtpc_list), Some(v6));
        assert_eq!(
            preferred_listen(&ctx.n26_list).map(|a| a.ip()),
            Some("10.0.0.6".parse().unwrap())
        );
        let sbcap = ctx.sbcap.expect("SBc-AP configured");
        assert_eq!(sbcap.server, "[fd00::7]:29168".parse().unwrap());
        assert_eq!(
            sbcap.cbc,
            vec!["fd00::9".parse::<std::net::IpAddr>().unwrap()]
        );
    }

    #[test]
    fn test_unusable_entries_are_skipped_not_fatal() {
        let mut ctx = MmeContext::new();
        let path = write_temp(
            "nextgcore-mmed-partial-entries.yaml",
            "mme:\n  gummei:\n    - mme_gid: 7\n    - plmn_id:\n        mcc: \"999\"\n        mnc: \"70\"\n      \
             mme_gid: 2\n  s1ap:\n    server:\n      - address: not-an-address\n      - address: 10.0.0.1\n",
        );
        assert!(load_config(&mut ctx, path.to_str().unwrap()));

        // The GUMMEI with no PLMN is dropped; the usable one survives.
        assert_eq!(ctx.num_of_served_gummei, 1);
        assert_eq!(ctx.served_gummei[0].mme_gid[0], 2);
        // An unparsable address is skipped, not fatal.
        assert_eq!(
            ctx.s1ap_list,
            vec![std::net::SocketAddr::from(([10, 0, 0, 1], 36412))]
        );
    }

    #[test]
    fn test_freediameter_conf_supplies_the_identity_and_peer() {
        // Point `freeDiameter:` at the file as it ships in the tree, standing in
        // for the container path the compose deployment mounts it to.
        let path = write_temp(
            "nextgcore-mmed-fd.yaml",
            "mme:\n  freeDiameter: ../../../docker/rust/configs/epc/freeDiameter/mme.conf\n",
        );
        let mut ctx = MmeContext::new();
        assert!(load_config(&mut ctx, path.to_str().unwrap()));

        assert_eq!(ctx.diam_identity.as_deref(), Some("mme.localdomain"));
        assert_eq!(ctx.diam_realm.as_deref(), Some("localdomain"));
        assert_eq!(ctx.diam_addr.as_deref(), Some("172.24.0.5"));
        // The HSS address mmed previously had no way to learn, defaulted to the
        // RFC 6733 port because the shipped file leaves `Port` commented out.
        assert_eq!(
            ctx.hss_peer,
            Some((
                "hss.localdomain".to_string(),
                std::net::SocketAddr::from(([172, 24, 0, 8], 3868))
            ))
        );
    }

    /// #1536 review: a freeDiameter directive whose value does not parse is
    /// warned about, one WARN per entry naming the directive and its value. A bad
    /// `ConnectTo` matters here: it leaves mmed with no S6a peer, which used to be
    /// silent.
    ///
    /// REVERT-VERIFIED: without the warning loop, no record names the directive.
    #[test]
    fn test_a_free_diameter_directive_that_does_not_parse_is_warned_about() {
        nextgcore_core::test_log::init();
        let conf = write_temp(
            "nextgcore-mmed-fd-bad.conf",
            "Identity = \"mme.localdomain\";\nPort = \"abc\";\n\
             ConnectPeer = \"hss.localdomain\" { ConnectTo = \"\"; };\n",
        );
        let path = write_temp(
            "nextgcore-mmed-fd-bad.yaml",
            &format!("mme:\n  freeDiameter: {}\n", conf.to_str().unwrap()),
        );
        let watch = nextgcore_core::test_log::watch("does not parse");
        let mut ctx = MmeContext::new();
        assert!(load_config(&mut ctx, path.to_str().unwrap()));
        let records = watch.records();
        for statement in [
            "'Port = \"abc\"'",
            "'ConnectPeer \"hss.localdomain\" ConnectTo = \"\"'",
        ] {
            assert!(
                records.iter().any(|r| r.contains(statement)),
                "a WARN names {statement}: {records:?}"
            );
        }
        assert_eq!(ctx.diam_identity.as_deref(), Some("mme.localdomain"));
        assert_eq!(ctx.hss_peer, None, "no S6a peer from a bad ConnectTo");
    }

    #[test]
    fn test_unreadable_freediameter_conf_is_recorded_but_not_fatal() {
        let path = write_temp(
            "nextgcore-mmed-fd-missing.yaml",
            "mme:\n  mme_name: still-configured\n  freeDiameter: /nonexistent/mme.conf\n",
        );
        let mut ctx = MmeContext::new();
        assert!(load_config(&mut ctx, path.to_str().unwrap()));

        // The rest of the file still applies, and the path is recorded so the
        // deployment can be diagnosed.
        assert_eq!(ctx.mme_name.as_deref(), Some("still-configured"));
        assert_eq!(ctx.diam_conf_path.as_deref(), Some("/nonexistent/mme.conf"));
        assert_eq!(ctx.diam_identity, None);
        assert_eq!(ctx.hss_peer, None);
    }

    #[test]
    fn test_peer_without_connect_to_yields_no_s6a_peer() {
        let conf = write_temp(
            "nextgcore-mmed-noconnect.conf",
            "Identity = \"mme.localdomain\";\nConnectPeer = \"hss.localdomain\";\n",
        );
        let path = write_temp(
            "nextgcore-mmed-noconnect.yaml",
            &format!("mme:\n  freeDiameter: {}\n", conf.to_str().unwrap()),
        );
        let mut ctx = MmeContext::new();
        assert!(load_config(&mut ctx, path.to_str().unwrap()));

        assert_eq!(ctx.diam_identity.as_deref(), Some("mme.localdomain"));
        assert_eq!(
            ctx.hss_peer, None,
            "a peer with no address is not something to dial"
        );
    }

    /// The MME of `deploy/eks/profiles/interworking` is that of the EPC with N26, on a port
    /// that S11 leaves free.
    #[test]
    fn the_interworking_profile_is_the_shipped_config_with_n26_3835() {
        const INTERWORKING: &str = "../../../deploy/eks/profiles/interworking/mme.yaml";
        let mut ctx = MmeContext::new();
        assert!(load_config(&mut ctx, INTERWORKING));
        let addr = |last: u8, port: u16| std::net::SocketAddr::from(([172, 24, 0, last], port));
        assert_eq!(ctx.n26_list, [addr(5, 2124)]);
        let amf: Vec<_> = ctx.amf_n26.peers().iter().map(Peer::to_string).collect();
        assert_eq!(amf, ["amf.nextg-system.svc.cluster.local:2123"]);
        assert!(!ctx.gtpc_list.contains(&ctx.n26_list[0]));

        let read = |path| -> serde_yaml::Value {
            serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
        };
        let mut with_n26 = read(INTERWORKING);
        with_n26["mme"].as_mapping_mut().unwrap().remove("n26");
        assert_eq!(
            with_n26,
            read(SHIPPED_CONFIG),
            "the two files differ in more than N26"
        );
    }

    #[test]
    fn test_algorithm_name_parsing() {
        assert_eq!(parse_eia("EIA2"), 2);
        assert_eq!(parse_eia("128-EIA1"), 1);
        assert_eq!(parse_eia("eia3"), 3);
        assert_eq!(parse_eia("EIA0"), 0);
        assert_eq!(parse_eia("nonsense"), 0);
        assert_eq!(parse_eea("EEA2"), 2);
        assert_eq!(parse_eea("128-EEA3"), 3);
        assert_eq!(parse_eea("EEA0"), 0);
    }

    #[test]
    fn test_socket_addr_parsing() {
        assert_eq!(
            parse_socket_addr("10.0.0.1", 36412),
            Some(std::net::SocketAddr::from(([10, 0, 0, 1], 36412)))
        );
        assert_eq!(
            parse_socket_addr("10.0.0.1:1234", 36412),
            Some(std::net::SocketAddr::from(([10, 0, 0, 1], 1234))),
            "an explicit port in the address wins"
        );
        assert!(parse_socket_addr("example.invalid", 36412).is_none());
    }
}
