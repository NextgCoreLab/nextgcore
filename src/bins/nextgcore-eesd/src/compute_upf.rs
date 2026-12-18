//! nextgsim#476 (D443F, P5): demo d443f-compute-upf in eesd. The SMF picks a UPF
//! by the compute load of the EAS co-located with it; eesd then keeps, among the
//! EASes an EEC registration matched, only those in the edge data network (EDN)
//! behind that UPF, before d443a-edge-budget ranks them.
//!
//! eesd cannot see the UE's address: the UPF source-NATs the EEC's calls onto the
//! core network. The EES local policy `ees.edn_policy` therefore maps the address
//! a request arrives from (`SbiRequest::peer_addr`, #2321) to an EDN and that
//! EDN's EASes. This stands in for the 3GPP ways of learning the UE's location
//! (TS 23.558 §8.10.3, N6 tunnel information via NEF, DNAIs in `appLocs`) and is
//! labelled non-normative. The peer address feeds this policy only, never
//! authorisation.
//!
//! ```yaml
//! ees:
//!   edn_policy:
//!     service_cidr: 10.96.0.0/12   # optional; the Service VIP range a source must not be in
//!     edns:
//!       dn-a: {sources: [upf-a-pods], eas: [eas-a]}
//!       dn-b: {sources: [172.23.0.8], eas: [eas-b]}
//! ```
//!
//! - A source is an IP address or a host name. Names are re-resolved every
//!   [`RESOLVE_INTERVAL`]; when a resolution fails, the last good addresses are
//!   kept and one WARN is logged per change. On kind a source must be a headless
//!   Service, which resolves to pod IPs. A ClusterIP Service resolves to its VIP,
//!   which a NATed request never comes from, so an IP literal inside
//!   `service_cidr` is refused at start-up, and a resolved VIP is not used.
//! - A request from a source in no EDN, or with no peer address, is left
//!   unfiltered, with a WARN at most once a minute per source.
//! - The block is validated whenever the feature is built, so a typo fails
//!   start-up even with the demo off. It is used only with the demo on.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::types::EasProfile;

/// The demo's key under `demo:`.
pub const DEMO_KEY: &str = "d443f-compute-upf";
/// `colocated-eas` (the demo) and `sessions` (the baseline). eesd behaves the
/// same in both: the modes differ in what upfd reports to the SMF.
pub const MODES: &[&str] = &["colocated-eas", "sessions"];

/// What this binary registers under the `demo-d443f-compute-upf` feature. The
/// ranking after the EDN filter is d443a-edge-budget's, so it must be active too.
pub const DEMO_SPEC: nextgcore_demo::DemoSpec = nextgcore_demo::DemoSpec {
    key: DEMO_KEY,
    modes: MODES,
    requires: &[crate::edge_budget::DEMO_KEY],
};

/// How often a source host name is resolved again.
pub const RESOLVE_INTERVAL: Duration = Duration::from_secs(10);
/// How long one resolution may take.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);
/// At most one "not in edn_policy" WARN per source in this period.
const UNMAPPED_WARN_EVERY: Duration = Duration::from_secs(60);
/// Sources remembered for that rate limit; the memory is cleared when full.
const UNMAPPED_WARN_CAP: usize = 256;
/// The `edn` label of a request left unfiltered.
pub const UNMAPPED: &str = "unmapped";
/// kubeadm's and kind's default Service CIDR.
const DEFAULT_SERVICE_CIDR: &str = "10.96.0.0/12";

/// Where an EDN's EEC requests come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Ip(IpAddr),
    Host(String),
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::Ip(ip) => write!(f, "{ip}"),
            Source::Host(h) => f.write_str(h),
        }
    }
}

/// One EDN of the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edn {
    /// The EDN's name, used in the log and as the metric label.
    pub name: &'static str,
    pub sources: Vec<Source>,
    /// The `easId`s of the EASes in this EDN.
    pub eas: Vec<String>,
}

/// `ees.edn_policy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub edns: Vec<Edn>,
    /// `(network, prefix length)` of the Service VIP range.
    pub service_cidr: (IpAddr, u8),
}

impl Policy {
    fn hosts(&self) -> Vec<String> {
        let mut hosts: Vec<String> = self
            .edns
            .iter()
            .flat_map(|e| e.sources.iter())
            .filter_map(|s| match s {
                Source::Host(h) => Some(h.clone()),
                Source::Ip(_) => None,
            })
            .collect();
        hosts.dedup();
        hosts
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_canonical(),
        v4 => v4,
    }
}

fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (net, len) = s.split_once('/')?;
    let net: IpAddr = net.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let max = if net.is_ipv4() { 32 } else { 128 };
    (len <= max).then_some((canonical(net), len))
}

fn in_cidr(ip: IpAddr, (net, len): (IpAddr, u8)) -> bool {
    match (canonical(ip), net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

/// An EDN name: it is a log token and a metric label value.
fn is_edn_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// A DNS host name (RFC 1123 characters).
fn is_host_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn string_list(v: &serde_yaml::Value, what: &str) -> Result<Vec<String>, String> {
    let seq = v
        .as_sequence()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{what} must be a non-empty list"))?;
    seq.iter()
        .map(|item| {
            item.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .ok_or_else(|| format!("{what}: every entry must be a non-empty string"))
        })
        .collect()
}

/// `ees.edn_policy` from the config root: `Ok(None)` when absent or null.
pub fn config_from_root(root: &serde_yaml::Value) -> Result<Option<Policy>, String> {
    let Some(block) = root.get("ees").and_then(|e| e.get("edn_policy")) else {
        return Ok(None);
    };
    if block.is_null() {
        return Ok(None);
    }
    let map = block
        .as_mapping()
        .ok_or("ees.edn_policy must be a mapping")?;
    let mut service_cidr = parse_cidr(DEFAULT_SERVICE_CIDR).expect("the default CIDR parses");
    let mut edns_block = None;
    for (k, v) in map {
        match k.as_str() {
            Some("service_cidr") => {
                service_cidr = v.as_str().and_then(parse_cidr).ok_or(
                    "ees.edn_policy.service_cidr must be an address/prefix-length, e.g. 10.96.0.0/12",
                )?;
            }
            Some("edns") => edns_block = Some(v),
            _ => return Err(format!("unknown key ees.edn_policy.{k:?}")),
        }
    }
    let edns_map = edns_block
        .and_then(|v| v.as_mapping())
        .filter(|m| !m.is_empty())
        .ok_or("ees.edn_policy.edns must be a non-empty mapping <edn>: {sources, eas}")?;
    let mut edns = Vec::new();
    let mut seen_sources: Vec<(Source, String)> = Vec::new();
    let mut seen_eas: Vec<(String, String)> = Vec::new();
    for (name, body) in edns_map {
        let name = name.as_str().filter(|n| is_edn_name(n)).ok_or_else(|| {
            format!(
                "ees.edn_policy.edns: EDN name {name:?} must be 1-63 characters of \
                     [A-Za-z0-9._-]"
            )
        })?;
        if name == UNMAPPED {
            return Err(format!(
                "ees.edn_policy.edns: {UNMAPPED:?} is reserved (the metric label of an \
                 unfiltered request)"
            ));
        }
        let body = body.as_mapping().ok_or_else(|| {
            format!("ees.edn_policy.edns.{name} must be a mapping {{sources, eas}}")
        })?;
        let mut sources = None;
        let mut eas = None;
        for (k, v) in body {
            match k.as_str() {
                Some("sources") => {
                    sources = Some(string_list(
                        v,
                        &format!("ees.edn_policy.edns.{name}.sources"),
                    )?)
                }
                Some("eas") => {
                    eas = Some(string_list(v, &format!("ees.edn_policy.edns.{name}.eas"))?)
                }
                _ => return Err(format!("unknown key ees.edn_policy.edns.{name}.{k:?}")),
            }
        }
        let sources =
            sources.ok_or_else(|| format!("ees.edn_policy.edns.{name}.sources is missing"))?;
        let eas = eas.ok_or_else(|| format!("ees.edn_policy.edns.{name}.eas is missing"))?;
        let mut parsed = Vec::new();
        for s in sources {
            let source = if let Ok(ip) = s.parse::<IpAddr>() {
                let ip = canonical(ip);
                if in_cidr(ip, service_cidr) {
                    return Err(format!(
                        "ees.edn_policy.edns.{name}.sources: {ip} is in the Service CIDR {}/{}, so \
                         it looks like a Service VIP, which a NATed request never comes from; use \
                         the pod address or a headless Service name",
                        service_cidr.0, service_cidr.1
                    ));
                }
                Source::Ip(ip)
            } else if is_host_name(&s) {
                Source::Host(s.to_ascii_lowercase())
            } else {
                return Err(format!(
                    "ees.edn_policy.edns.{name}.sources: {s:?} is neither an IP address nor a host name"
                ));
            };
            if let Some((_, other)) = seen_sources.iter().find(|(o, _)| *o == source) {
                return Err(format!(
                    "ees.edn_policy: source {source} is in both {other} and {name}"
                ));
            }
            seen_sources.push((source.clone(), name.to_string()));
            parsed.push(source);
        }
        for id in &eas {
            if let Some((_, other)) = seen_eas.iter().find(|(o, _)| o == id) {
                return Err(format!(
                    "ees.edn_policy: EAS {id:?} is in both {other} and {name}"
                ));
            }
            seen_eas.push((id.clone(), name.to_string()));
        }
        edns.push(Edn {
            // Leaked once at start-up (one per configured EDN): the metric label
            // needs a 'static value.
            name: Box::leak(name.to_string().into_boxed_str()),
            sources: parsed,
            eas,
        });
    }
    Ok(Some(Policy { edns, service_cidr }))
}

/// What the demo runs with: the policy (or none) and what the resolver learnt.
#[derive(Debug)]
pub struct Plan {
    policy: Option<Policy>,
    /// Host name -> the last good addresses, and whether the last attempt failed.
    resolved: Mutex<HashMap<String, (BTreeSet<IpAddr>, bool)>>,
    /// Source -> when it was last warned about as unmapped.
    unmapped_warned: Mutex<HashMap<String, Instant>>,
}

impl Plan {
    pub fn new(policy: Option<Policy>) -> Self {
        Self {
            policy,
            resolved: Mutex::new(HashMap::new()),
            unmapped_warned: Mutex::new(HashMap::new()),
        }
    }

    /// The EDN `ip` belongs to, if any. `ip` is canonical: an IPv4 peer of a
    /// dual-stack listener arrives v4-mapped, and [`Self::filter`] unmaps it.
    fn edn_for(&self, ip: IpAddr) -> Option<&Edn> {
        let policy = self.policy.as_ref()?;
        let resolved = self.resolved.lock().unwrap_or_else(|e| e.into_inner());
        policy.edns.iter().find(|edn| {
            edn.sources.iter().any(|s| match s {
                Source::Ip(a) => *a == ip,
                Source::Host(h) => resolved
                    .get(h)
                    .is_some_and(|(addrs, _)| addrs.contains(&ip)),
            })
        })
    }

    /// Record one resolution of `host`, keeping the last good addresses on a
    /// failure, and say what changed.
    pub fn record(&self, host: &str, result: Result<Vec<IpAddr>, String>) -> Resolution {
        let service_cidr = self
            .policy
            .as_ref()
            .map(|p| p.service_cidr)
            .unwrap_or_else(|| parse_cidr(DEFAULT_SERVICE_CIDR).expect("the default CIDR parses"));
        let result = result.and_then(|addrs| {
            let (vips, usable): (Vec<IpAddr>, Vec<IpAddr>) = addrs
                .into_iter()
                .map(canonical)
                .partition(|ip| in_cidr(*ip, service_cidr));
            if usable.is_empty() {
                Err(if vips.is_empty() {
                    "no address".to_string()
                } else {
                    format!(
                        "it resolves only to Service VIPs {vips:?}; a NATed request comes from a \
                         pod address, so use a headless Service"
                    )
                })
            } else {
                Ok(usable.into_iter().collect::<BTreeSet<IpAddr>>())
            }
        });
        let mut resolved = self.resolved.lock().unwrap_or_else(|e| e.into_inner());
        let entry = resolved.entry(host.to_string());
        match (result, entry) {
            (Ok(addrs), std::collections::hash_map::Entry::Vacant(v)) => {
                v.insert((addrs.clone(), false));
                Resolution::Changed(addrs)
            }
            (Ok(addrs), std::collections::hash_map::Entry::Occupied(mut o)) => {
                let (last, failing) = o.get_mut();
                let changed = *last != addrs || *failing;
                *last = addrs.clone();
                *failing = false;
                if changed {
                    Resolution::Changed(addrs)
                } else {
                    Resolution::Unchanged
                }
            }
            (Err(why), std::collections::hash_map::Entry::Vacant(v)) => {
                v.insert((BTreeSet::new(), true));
                Resolution::Failed {
                    why,
                    kept: BTreeSet::new(),
                }
            }
            (Err(why), std::collections::hash_map::Entry::Occupied(mut o)) => {
                let (last, failing) = o.get_mut();
                if *failing {
                    Resolution::StillFailing
                } else {
                    *failing = true;
                    Resolution::Failed {
                        why,
                        kept: last.clone(),
                    }
                }
            }
        }
    }

    /// Whether to WARN about the unmapped source `src` now.
    fn warn_unmapped(&self, src: &str, now: Instant) -> bool {
        let mut warned = self
            .unmapped_warned
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(at) = warned.get(src) {
            if now.duration_since(*at) < UNMAPPED_WARN_EVERY {
                return false;
            }
        } else if warned.len() >= UNMAPPED_WARN_CAP {
            warned.clear();
        }
        warned.insert(src.to_string(), now);
        true
    }

    /// Keep the EASes of the request's EDN. See [`filter`].
    pub fn filter(&self, peer: Option<SocketAddr>, matched: Vec<EasProfile>) -> Vec<EasProfile> {
        let src = peer.map(|p| canonical(p.ip()));
        let Some(edn) = src.and_then(|ip| self.edn_for(ip)) else {
            let src_str = src.map_or_else(|| "none".to_string(), |ip| ip.to_string());
            EDN.inc(&[UNMAPPED]);
            if self.warn_unmapped(&src_str, Instant::now()) {
                nextgcore_demo::demo_log!(
                    warn,
                    DEMO_KEY,
                    "EES-EDN src={src_str} (not in edn_policy): unfiltered, candidates=[{}] \
                     (at most one such line per source a minute; eees_d443f_edn_total{{edn=\"{UNMAPPED}\"}} counts them all)",
                    ids(&matched).join(",")
                );
            }
            return matched;
        };
        let (kept, dropped): (Vec<EasProfile>, Vec<EasProfile>) = matched
            .into_iter()
            .partition(|eas| edn.eas.contains(&eas.eas_id));
        EDN.inc(&[edn.name]);
        nextgcore_demo::demo_log!(
            info,
            DEMO_KEY,
            "EES-EDN src={} edn={} kept=[{}] dropped=[{}]",
            src.map_or_else(String::new, |ip| ip.to_string()),
            edn.name,
            ids(&kept).join(","),
            ids(&dropped).join(",")
        );
        kept
    }
}

fn ids(list: &[EasProfile]) -> Vec<&str> {
    list.iter().map(|e| e.eas_id.as_str()).collect()
}

/// What one resolution changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// New addresses (or the first, or a recovery).
    Changed(BTreeSet<IpAddr>),
    Unchanged,
    /// The first failure after a success (or the first attempt failed): the
    /// last good addresses are kept.
    Failed {
        why: String,
        kept: BTreeSet<IpAddr>,
    },
    /// Failing again: nothing to log.
    StillFailing,
}

static PLAN: RwLock<Option<Arc<Plan>>> = RwLock::new(None);

/// Serialises the tests that install a [`PLAN`].
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take [`TEST_LOCK`], recovering a poisoned guard. Taken after
/// `edge_budget::lock_for_test` when a test holds both.
#[cfg(test)]
pub(crate) fn lock_for_test() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn plan() -> Option<Arc<Plan>> {
    PLAN.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Install the demo: `Some` with the demo on, `None` off.
pub fn install(plan: Option<Plan>) {
    if let Some(p) = &plan {
        match &p.policy {
            Some(policy) => {
                let edns: Vec<String> = policy
                    .edns
                    .iter()
                    .map(|e| {
                        let sources: Vec<String> =
                            e.sources.iter().map(|s| s.to_string()).collect();
                        format!(
                            "{} <- [{}] eas=[{}]",
                            e.name,
                            sources.join(","),
                            e.eas.join(",")
                        )
                    })
                    .collect();
                nextgcore_demo::demo_log!(
                    warn,
                    DEMO_KEY,
                    "edn filter: on, EES local policy by request source (non-normative): {}; \
                     source names re-resolved every {} s",
                    edns.join("; "),
                    RESOLVE_INTERVAL.as_secs()
                );
            }
            None => nextgcore_demo::demo_log!(
                warn,
                DEMO_KEY,
                "edn filter: on, but no ees.edn_policy: every selection is unfiltered"
            ),
        }
    }
    *PLAN.write().unwrap_or_else(|e| e.into_inner()) = plan.map(Arc::new);
}

/// With the demo on, keep the matched EASes of the EDN the request came from
/// (`peer`, the address eesd sees after the UPF's NAT), and log `EES-EDN`. A
/// source in no EDN leaves `matched` as it is. With the demo off, `matched`
/// is returned untouched and nothing is logged.
pub fn filter(peer: Option<SocketAddr>, matched: Vec<EasProfile>) -> Vec<EasProfile> {
    match plan() {
        Some(p) => p.filter(peer, matched),
        None => matched,
    }
}

/// With the demo on and host-name sources in the policy, resolve them now and
/// every [`RESOLVE_INTERVAL`]. Must run inside the tokio runtime.
pub fn spawn_resolver() -> Option<tokio::task::JoinHandle<()>> {
    let plan = plan()?;
    let hosts = plan.policy.as_ref()?.hosts();
    if hosts.is_empty() {
        return None;
    }
    Some(tokio::spawn(async move {
        loop {
            for host in &hosts {
                log_resolution(host, plan.record(host, resolve(host).await));
            }
            tokio::time::sleep(RESOLVE_INTERVAL).await;
        }
    }))
}

/// One lookup of `host`, bounded by [`RESOLVE_TIMEOUT`].
pub async fn resolve(host: &str) -> Result<Vec<IpAddr>, String> {
    match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, 0))).await {
        Ok(Ok(addrs)) => Ok(addrs.map(|a| a.ip()).collect()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("timed out after {} s", RESOLVE_TIMEOUT.as_secs())),
    }
}

fn log_resolution(host: &str, r: Resolution) {
    match r {
        Resolution::Changed(addrs) => {
            nextgcore_demo::demo_log!(info, DEMO_KEY, "edn_policy source {host} -> {addrs:?}")
        }
        Resolution::Failed { why, kept } => nextgcore_demo::demo_log!(
            warn,
            DEMO_KEY,
            "edn_policy source {host} did not resolve ({why}); keeping {kept:?}"
        ),
        Resolution::Unchanged | Resolution::StillFailing => {}
    }
}

/// EEC registrations by the EDN their candidates were filtered to.
pub static EDN: nextgcore_metrics::nf::CounterFamily = nextgcore_metrics::nf::CounterFamily::new(
    "eees_d443f_edn_total",
    "EAS selections filtered to the EDN of the request's source; edn=\"unmapped\" is a source \
     in no EDN, left unfiltered (nextgsim#476 demo)",
    &["edn"],
);

/// The demo's own `/metrics` families.
pub fn render_metrics() -> String {
    let mut out = String::new();
    EDN.render(&mut out);
    out
}

#[cfg(test)]
#[path = "compute_upf_tests.rs"]
mod tests;
