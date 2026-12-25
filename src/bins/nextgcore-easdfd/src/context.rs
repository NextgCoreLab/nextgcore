//! EASDF Context Management
//!
//! Edge Application Server Discovery Function context (TS 23.548 §6.2):
//! the per-PDU-session DNS contexts managed via `Neasdf_DNSContext`
//! (TS 29.556), and the static FQDN → EAS-address map that answers edge
//! DNS resolution in Phase 1 (issue #21).
//!
//! All state is in-memory (`RwLock<HashMap<..>>`), matching the other small
//! NFs (pind, nefd); the EAS map and miss behavior are set once at startup
//! from the YAML config.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use uuid::Uuid;

use crate::data_network::DataNetwork;
use crate::dns_buffer::{HeldMessages, DEFAULT_BUFFER_WAIT};
use crate::dns_report::DEFAULT_REPORT_WAIT;
use crate::dns_rules::base_patterns::BasePatterns;
use crate::dns_rules::{Act, Handling, Refused, RuleSet};
use crate::metrics;

/// One static FQDN → EAS mapping entry. An `fqdn` starting with `*.`
/// matches any subdomain of the remainder (e.g. `*.edge.example.com`
/// matches `app.edge.example.com` but not `edge.example.com` itself);
/// otherwise the match is exact. Matching is case-insensitive and ignores a
/// trailing dot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EasMapEntry {
    pub fqdn: String,
    pub addresses: Vec<String>,
}

/// What the EASDF does with a DNS query whose FQDN is not in the EAS map
/// (the "defined miss/forward behavior" of issue #21).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DnsMissBehavior {
    /// Report the configured upstream DNS server the querier should forward
    /// to (TS 23.548 §6.2.3.2.2 baseline DNS-forwarding role).
    Forward(String),
    /// Report a miss (NXDOMAIN-equivalent at the SBI level).
    #[default]
    NxDomain,
}

/// Outcome of an FQDN resolution against the EAS map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveOutcome {
    /// FQDN is edge-served: the configured EAS addresses.
    Resolved(Vec<String>),
    /// Not edge-served: forward to this upstream DNS server.
    Forward(String),
    /// Forward to the first of these DNS servers that answers: a DNS rule names them.
    ForwardToAny(Vec<String>),
    /// A DNS rule says that there is no answer.
    Discard,
    /// Not edge-served and no upstream configured.
    Miss,
}

/// One parsed DNS message-handling rule (#114).
///
/// This is the rule of the body that was used before #3326, and of the baseline DNS
/// patterns; [`crate::dns_rules`] has that of TS 29.556. The member names
/// follow TS 23.548 §6.2.3.2.2's description of a DNS message-handling rule
/// and accept several spellings for the same thing (see
/// [`DnsHandlingRule::from_json`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsHandlingRule {
    /// FQDN patterns this rule applies to. `*.` prefix is a subdomain wildcard,
    /// matching [`EasdfContext::resolve_fqdn`]'s existing EAS-map semantics so a
    /// rule and a static entry mean the same thing by the same syntax.
    pub domain_patterns: Vec<String>,
    /// EAS addresses to answer a matching query with. Empty means the rule does
    /// not itself answer (it may still ask for a report, or a forward).
    pub eas_addresses: Vec<String>,
    /// Report a matching DNS message to the SMF (TS 23.548 §6.2.3.2.2 DNS
    /// message reporting).
    pub report: bool,
    /// Forward a matching query to this upstream DNS server instead of
    /// answering it.
    pub forward_to: Option<String>,
}

impl DnsHandlingRule {
    /// Parse one rule from its JSON object.
    ///
    /// Several key spellings are accepted for each member because the normative
    /// names cannot be verified here: `domainNames` / `dnsQueryMdt` / `fqdnList` /
    /// `fqdn` for the patterns, `easIpAddresses` / `easAddresses` / `easIpv4Addrs`
    /// for the addresses. Accepting a superset is the safer error: rejecting a
    /// conformant spelling would silently drop the rule and leave the context
    /// inert, which is the defect being fixed.
    pub fn from_json(value: &serde_json::Value) -> Option<Self> {
        let obj = value.as_object()?;
        let strings = |keys: &[&str]| -> Vec<String> {
            for key in keys {
                match obj.get(*key) {
                    Some(serde_json::Value::Array(items)) => {
                        let out: Vec<String> = items
                            .iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect();
                        if !out.is_empty() {
                            return out;
                        }
                    }
                    Some(serde_json::Value::String(s)) if !s.is_empty() => return vec![s.clone()],
                    _ => {}
                }
            }
            Vec::new()
        };
        let domain_patterns = strings(&["domainNames", "dnsQueryMdt", "fqdnList", "fqdn"]);
        let eas_addresses = strings(&["easIpAddresses", "easAddresses", "easIpv4Addrs"]);
        let report = ["reportInd", "dnsMessageReportInd", "report"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(|v| v.as_bool()))
            .unwrap_or(false);
        let forward_to = FORWARD_KEYS
            .iter()
            .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        // A rule that names no domain cannot be matched against a query, and a
        // rule that neither answers, forwards nor reports has no effect. Either
        // way it is dropped with a warn rather than stored as a rule that looks
        // active and is not.
        if domain_patterns.is_empty() {
            log::warn!("DNS handling rule names no domain pattern; ignoring it: {value}");
            return None;
        }
        if eas_addresses.is_empty() && forward_to.is_none() && !report {
            log::warn!("DNS handling rule has no action (no EAS address, no forward, no report); ignoring it: {value}");
            return None;
        }
        Some(Self {
            domain_patterns,
            eas_addresses,
            report,
            forward_to,
        })
    }

    /// Does this rule apply to `query` (already lowercased and dot-trimmed)?
    pub fn matches(&self, query: &str) -> bool {
        self.exactness(query).is_some()
    }

    /// How exactly this rule names `query`, `None` when it does not: a full name is more
    /// than a wildcard, and a longer wildcard more than a shorter one.
    fn exactness(&self, query: &str) -> Option<(bool, usize)> {
        self.domain_patterns
            .iter()
            .filter(|pattern| fqdn_pattern_matches(pattern, query))
            .map(|pattern| {
                let pattern = pattern.trim_end_matches('.');
                (!pattern.starts_with("*."), pattern.len())
            })
            .max()
    }
}

/// A baseline DNS pattern of the whole EASDF.
#[derive(Debug, Clone)]
struct BaselinePattern {
    rule: DnsHandlingRule,
    /// #1865: the verified consumer that created it, the only one that may read, replace
    /// or delete it.
    owner: Option<String>,
    /// Larger than that of every pattern created before.
    age: u64,
}

/// The accepted spellings of a rule's DNS server address.
const FORWARD_KEYS: [&str; 3] = ["forwardTo", "dnsServerAddress", "upstreamDns"];

/// The accepted spellings of a DNS context's rule list.
const RULE_LIST_KEYS: [&str; 3] = [
    "dnsHandlingRules",
    "dnsMessageHandlingRules",
    "handlingRules",
];

/// Parse a DNS server address: an IP address (port 53) or `address:port`.
///
/// A host name is refused: the EASDF would have to ask a resolver to find its own
/// resolver. So are the unspecified and multicast addresses and port 0, to which no
/// query can be sent.
pub fn parse_dns_server(raw: &str) -> Option<SocketAddr> {
    let raw = raw.trim();
    let addr = raw
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| raw.parse::<IpAddr>().ok().map(|ip| (ip, 53).into()))?;
    let usable = addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast();
    usable.then_some(addr)
}

/// #3046: refuse a rule whose DNS server address cannot be used, when the rule is
/// created. Otherwise the fault shows only as failed queries of a UE. `Err` names
/// the member.
pub fn check_forward_address(rule: &serde_json::Value) -> Result<(), String> {
    for key in FORWARD_KEYS {
        match rule.get(key) {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(s)) if s.is_empty() || parse_dns_server(s).is_some() => {
            }
            Some(_) => {
                return Err(format!(
                    "{key} must be an IP address or address:port of a DNS server"
                ))
            }
        }
    }
    Ok(())
}

/// [`check_forward_address`] for every rule of a DNS context body.
pub fn check_forward_addresses(body: &serde_json::Value) -> Result<(), String> {
    RULE_LIST_KEYS
        .iter()
        .find_map(|k| body.get(*k).and_then(|v| v.as_array()))
        .into_iter()
        .flatten()
        .try_for_each(check_forward_address)
}

/// Shared FQDN pattern match, used by both the EAS map and the handling rules so
/// `*.edge.example.com` cannot mean two different things in the two places.
///
/// A `*.` prefix matches any **subdomain** of the remainder, not the remainder
/// itself; otherwise the match is exact. Case-insensitive, trailing dot ignored.
pub fn fqdn_pattern_matches(pattern: &str, query: &str) -> bool {
    let key = pattern.trim_end_matches('.').to_ascii_lowercase();
    let query = query.trim_end_matches('.').to_ascii_lowercase();
    match key.strip_prefix("*.") {
        Some(suffix) => query.len() > suffix.len() + 1 && query.ends_with(&format!(".{suffix}")),
        None => query == key,
    }
}

/// A stored `Neasdf_DNSContext` (TS 29.556 §5.2): the per-PDU-session DNS
/// handling context an SMF creates toward the EASDF.
#[derive(Debug, Clone)]
pub struct EasdfDnsContext {
    /// EASDF-assigned DNS-context ID (the northbound resource ID).
    pub id: String,
    /// UE identity (SUPI) the context belongs to.
    pub supi: String,
    /// PDU session the context belongs to.
    pub pdu_session_id: u64,
    /// Raw DnsContext JSON as received. Still kept after #114 added typed rule
    /// parsing: the parse recognises a documented subset, and the raw body is
    /// what makes the unrecognised remainder recoverable rather than lost.
    pub raw: String,
    /// DNS message-handling rules, PARSED (#114).
    ///
    /// Previously the rules existed only inside `raw` and were never consulted,
    /// so a per-session context had no effect on what the EASDF answered — the
    /// EASDF's entire reason for existing.
    pub handling_rules: Vec<DnsHandlingRule>,
    /// Where to send a DNS-message report for this context (#114). Taken from
    /// the SMF's callback member in the create body; without it a rule asking for
    /// a report has nowhere to send one.
    pub notify_uri: Option<String>,
    /// The UE's own IP address(es) for this PDU session (#276).
    ///
    /// Needed only by the UDP/53 plane, and needed absolutely there: a DNS query
    /// arriving on a socket carries no context id, so the **source address** is
    /// the only thing that can associate it with a session. Without this a UDP
    /// query can be answered from the static EAS map and from nothing else, which
    /// makes the per-session handling rules #114 added unreachable over the one
    /// transport a resolver actually speaks.
    pub ue_addresses: Vec<IpAddr>,
    /// The IPv6 prefixes of the session (#3052). The UE chooses the rest of its address.
    pub ue_prefixes: Vec<UeSource>,
    /// The data network the UE addresses belong to (#3051).
    pub network: DataNetwork,
    /// #1865: the verified NF Instance ID of the SMF that created this context
    /// (`nextgcore_sbi::owner_binding`), the only consumer that may update or
    /// delete it. `None` when created with no verified identity (`dev`).
    pub owner: Option<String>,
    /// #3326: the rules of a `DnsContextCreateData` (TS 29.556). Such a context has no
    /// `supi`, `pdu_session_id` and `handling_rules`.
    pub rules: Option<Arc<RuleSet>>,
    /// #3330: the messages that wait for the SMF.
    pub held: Arc<HeldMessages>,
    /// The one-time rules of the request, for [`EasdfContext::dns_context_replace_body`].
    /// None in a stored context.
    pub one_time: Vec<(String, Act)>,
}

impl EasdfDnsContext {
    pub fn new(supi: impl Into<String>, pdu_session_id: u64, raw: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            supi: supi.into(),
            pdu_session_id,
            raw: raw.into(),
            handling_rules: Vec::new(),
            notify_uri: None,
            ue_addresses: Vec::new(),
            ue_prefixes: Vec::new(),
            network: DataNetwork::default(),
            owner: None,
            rules: None,
            held: HeldMessages::new(None),
            one_time: Vec::new(),
        }
    }

    /// #1865: bind the context to the consumer that created it.
    pub fn with_owner(mut self, owner: Option<String>) -> Self {
        self.owner = owner;
        self
    }

    /// Parse the handling rules and the notify URI out of a create/update body
    /// (#114).
    ///
    /// As with the rule members, several spellings of each container key are
    /// accepted because TS 29.556 is not vendored here.
    pub fn with_parsed(mut self, body: &serde_json::Value) -> Self {
        let rules = RULE_LIST_KEYS
            .iter()
            .find_map(|k| body.get(*k).and_then(|v| v.as_array()));
        if let Some(rules) = rules {
            self.handling_rules = rules
                .iter()
                .filter_map(DnsHandlingRule::from_json)
                .collect();
            log::info!(
                "DNS context {}: {} of {} handling rule(s) parsed",
                self.id,
                self.handling_rules.len(),
                rules.len()
            );
        }
        self.notify_uri = [
            "notificationUri",
            "notifyUri",
            "smfCallbackUri",
            "dnsMessageReportUri",
        ]
        .iter()
        .find_map(|k| body.get(*k).and_then(|v| v.as_str()))
        .filter(|s| !s.is_empty())
        .map(str::to_string);
        self.ue_addresses = parse_ue_addresses(body);
        let prefix = body.get("ueIpv6Prefix").and_then(|v| v.as_str());
        self.ue_prefixes = prefix.and_then(UeSource::of_prefix).into_iter().collect();
        self.network = DataNetwork::from_context_body(body);
        self
    }

    /// The sources whose queries belong to this context.
    fn sources(&self) -> Vec<UeSource> {
        let addresses = self.ue_addresses.iter().copied().map(UeSource::Address);
        addresses.chain(self.ue_prefixes.iter().copied()).collect()
    }
}

/// Pull the UE's IP address(es) out of a DnsContext body (#276).
///
/// Same multi-spelling stance as the rules, and for the same reason: TS 29.556 is
/// not vendored here, so `ueIpv4Address` / `ueIpv6Address` / `ueIpAddress` are all
/// accepted, singly or as arrays. An unparseable address is **skipped with a
/// warn** rather than failing the create: a context with no usable UE address is
/// still a working context for the SBI shim, and refusing it would turn a
/// cosmetic SMF bug into a session-establishment failure.
///
/// `ueIpv6Prefix` is read by [`UeSource::of_prefix`].
fn parse_ue_addresses(body: &serde_json::Value) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        if raw.is_empty() {
            return;
        }
        match raw.parse::<IpAddr>() {
            Ok(ip) => {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
            Err(_) => log::warn!(
                "DNS context carries an unparseable UE address '{raw}'; \
                 UDP queries from that UE will not be scoped to this context"
            ),
        }
    };
    for key in [
        "ueIpv4Address",
        "ueIpv6Address",
        "ueIpAddress",
        "ueIpAddresses",
    ] {
        match body.get(key) {
            Some(serde_json::Value::String(s)) => push(s),
            Some(serde_json::Value::Array(items)) => {
                for item in items {
                    if let Some(s) = item.as_str() {
                        push(s);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// The source of a UE's DNS queries: the key by which a query finds its context. Only
/// addresses and /64 prefixes are keys, so that a query needs two lookups however many
/// contexts there are (#3052).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UeSource {
    Address(IpAddr),
    /// The first 64 bits.
    Prefix64(u64),
}

impl UeSource {
    /// The IPv6 prefix of a PDU session, a /64 (TS 23.501 §5.8.2.2.3); a /128 is an address.
    /// None, with a warning, for one of another length or that cannot be read. The
    /// unspecified prefix says that it is not known yet.
    pub fn of_prefix(prefix: &str) -> Option<Self> {
        let read = prefix.split_once('/').and_then(|(address, len)| {
            Some((address.parse::<Ipv6Addr>().ok()?, len.parse::<u8>().ok()?))
        });
        match read {
            Some((address, 64 | 128)) if address.is_unspecified() => None,
            Some((address, 128)) => Some(Self::Address(address.into())),
            Some((address, 64)) => Some(Self::Prefix64(first_64_bits(address))),
            _ => {
                log::warn!(
                    "A DNS context has a ueIpv6Prefix that is no /64: queries from it are \
                     answered as without a context"
                );
                None
            }
        }
    }
}

fn first_64_bits(address: Ipv6Addr) -> u64 {
    (address.to_bits() >> 64) as u64
}

/// EASDF context errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EasdfContextError {
    MaxDnsContextsReached,
    LockPoisoned,
}

impl EasdfContextError {
    pub fn detail(&self) -> &'static str {
        match self {
            Self::MaxDnsContextsReached => "Maximum number of DNS contexts reached",
            Self::LockPoisoned => "EASDF context lock poisoned",
        }
    }

    pub fn cause(&self) -> &'static str {
        match self {
            Self::MaxDnsContextsReached => "MAX_DNS_CONTEXTS_REACHED",
            Self::LockPoisoned => "INTERNAL",
        }
    }
}

/// A DNS context's claim on a UE address.
#[derive(Debug, Clone)]
struct Claim {
    id: String,
    network: DataNetwork,
}

/// Which DNS context a query's source address belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceMatch {
    /// None: the source is not a UE this EASDF has a session of.
    Unknown,
    /// This one.
    One(String),
    /// Several fit, and the listener does not tell them apart (#3051).
    Ambiguous,
}

/// EASDF Context
pub struct EasdfContext {
    /// DNS contexts (by EASDF-assigned context ID).
    dns_contexts: RwLock<HashMap<String, EasdfDnsContext>>,
    /// Static FQDN → EAS map (set once at startup from YAML).
    eas_map: Vec<EasMapEntry>,
    /// Behavior for FQDNs not present in the EAS map.
    miss_behavior: DnsMissBehavior,
    /// Maximum stored DNS contexts.
    max_dns_contexts: usize,
    /// Baseline DNS patterns (`Neasdf_BaselineDNSPattern`, #114), keyed by a
    /// server-minted pattern id. EASDF-wide rather than per-session: these are
    /// the fallback a query falls through to when no session context rule and no
    /// static EAS-map entry matched.
    baseline_patterns: RwLock<HashMap<String, BaselinePattern>>,
    /// #3331: the baseline DNS patterns of TS 29.556, which only the DNS rules that refer to
    /// them use.
    base_patterns: BasePatterns,
    /// UE IP → the DNS contexts that claim it (#276, #3051), the index the UDP plane resolves
    /// through.
    ///
    /// Derived from `dns_contexts` and maintained by every mutation of it, never
    /// loaded from anywhere: this store is memory-only, so there is no snapshot
    /// for a persisted index to disagree with. It exists because a UDP query
    /// carries no context id and a linear scan of the context map per query would
    /// put the cost of every DNS answer on the number of live sessions.
    ue_ip_index: RwLock<HashMap<UeSource, Vec<Claim>>>,
    /// The ID and owner of contexts removed because their UE address was taken over
    /// (#3049), oldest first, at most `max_dns_contexts`.
    taken_over: Mutex<VecDeque<(String, Option<String>)>>,
    /// How long a DNS answer waits for the report to the SMF (#3048).
    report_wait: Duration,
    buffer_wait: Duration,
    /// The `easdfInfoList` of the NF profile: the DNS listeners (#3054, #3059).
    info_list: Option<serde_json::Value>,
    /// The addresses a UE reaches the DNS listeners at, with their data network (#3326).
    dns_addresses: Vec<(IpAddr, DataNetwork)>,
    /// The `dnsSecurityInfo` for the UEs, empty without DNS over TLS.
    dns_security: Vec<String>,
    /// Context initialized flag
    initialized: AtomicBool,
}

impl EasdfContext {
    pub fn new() -> Self {
        Self {
            dns_contexts: RwLock::new(HashMap::new()),
            eas_map: Vec::new(),
            miss_behavior: DnsMissBehavior::default(),
            max_dns_contexts: 0,
            baseline_patterns: RwLock::new(HashMap::new()),
            base_patterns: BasePatterns::default(),
            ue_ip_index: RwLock::new(HashMap::new()),
            taken_over: Mutex::default(),
            report_wait: DEFAULT_REPORT_WAIT,
            buffer_wait: DEFAULT_BUFFER_WAIT,
            info_list: None,
            dns_addresses: Vec::new(),
            dns_security: Vec::new(),
            initialized: AtomicBool::new(false),
        }
    }

    pub fn init(&mut self, max_dns_contexts: usize) {
        if self.initialized.load(Ordering::SeqCst) {
            return;
        }
        self.max_dns_contexts = max_dns_contexts;
        self.initialized.store(true, Ordering::SeqCst);
        log::info!("EASDF context initialized (max {max_dns_contexts} DNS contexts)");
    }

    pub fn fini(&mut self) {
        if !self.initialized.load(Ordering::SeqCst) {
            return;
        }
        if let Ok(mut contexts) = self.dns_contexts.write() {
            contexts.clear();
        }
        if let Ok(mut patterns) = self.baseline_patterns.write() {
            patterns.clear();
        }
        self.base_patterns.clear();
        if let Ok(mut index) = self.ue_ip_index.write() {
            index.clear();
        }
        if let Ok(mut taken_over) = self.taken_over.lock() {
            taken_over.clear();
        }
        self.eas_map.clear();
        self.miss_behavior = DnsMissBehavior::default();
        self.report_wait = DEFAULT_REPORT_WAIT;
        self.buffer_wait = DEFAULT_BUFFER_WAIT;
        self.initialized.store(false, Ordering::SeqCst);
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// Install the static EAS map and miss behavior (once, from `main()`).
    pub fn set_dns_config(&mut self, eas_map: Vec<EasMapEntry>, miss_behavior: DnsMissBehavior) {
        self.eas_map = eas_map;
        self.miss_behavior = miss_behavior;
    }

    pub fn report_wait(&self) -> Duration {
        self.report_wait
    }

    /// `easdf.dns.buffer_wait_ms`: how long a DNS message waits for the SMF at most.
    pub fn buffer_wait(&self) -> Duration {
        self.buffer_wait
    }

    pub fn set_buffer_wait(&mut self, wait: Duration) {
        self.buffer_wait = wait;
    }

    pub fn set_report_wait(&mut self, wait: Duration) {
        self.report_wait = wait;
    }

    /// #3326: the DNS server addresses for a session of `network`: those of the listeners of
    /// that network, or else those of the listeners for every network.
    pub fn dns_addresses(&self, network: &DataNetwork) -> Vec<IpAddr> {
        let of = |every: bool| -> Vec<IpAddr> {
            self.dns_addresses
                .iter()
                .filter(|(_, n)| (*n == DataNetwork::default()) == every && n.serves(network))
                .map(|(address, _)| *address)
                .collect()
        };
        Some(of(false))
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| of(true))
    }

    pub fn dns_security(&self) -> Vec<String> {
        self.dns_security.clone()
    }

    #[cfg(any(test, feature = "dns-udp"))]
    pub fn set_dns_security(&mut self, info: Vec<String>) {
        self.dns_security = info;
    }

    pub fn set_dns_addresses(&mut self, addresses: Vec<(IpAddr, DataNetwork)>) {
        self.dns_addresses = addresses;
    }

    pub fn info_list(&self) -> Option<serde_json::Value> {
        self.info_list.clone()
    }

    #[cfg(feature = "dns-udp")]
    pub fn set_info_list(&mut self, info_list: Option<serde_json::Value>) {
        self.info_list = info_list;
    }

    /// Whether a name nobody serves here is forwarded (the `RA` bit of an answer).
    pub fn forwards_misses(&self) -> bool {
        matches!(self.miss_behavior, DnsMissBehavior::Forward(_))
    }

    pub fn eas_map_len(&self) -> usize {
        self.eas_map.len()
    }

    /// Resolve an FQDN against the static EAS map (TS 23.548 edge DNS
    /// handling, Phase-1 static-map variant).
    pub fn resolve_fqdn(&self, fqdn: &str) -> ResolveOutcome {
        let query = fqdn.trim_end_matches('.').to_ascii_lowercase();
        for entry in &self.eas_map {
            if fqdn_pattern_matches(&entry.fqdn, &query) {
                return ResolveOutcome::Resolved(entry.addresses.clone());
            }
        }
        // #114: baseline DNS patterns are the last stop before the configured
        // miss behaviour.
        if let Some(outcome) = self.resolve_baseline(&query) {
            return outcome;
        }
        match &self.miss_behavior {
            DnsMissBehavior::Forward(upstream) => ResolveOutcome::Forward(upstream.clone()),
            DnsMissBehavior::NxDomain => ResolveOutcome::Miss,
        }
    }

    /// Resolve `fqdn` **in the scope of a DNS context** (#114): the context's
    /// own handling rules first, then the static EAS map, then the miss
    /// behaviour.
    ///
    /// This is the ordering TS 23.548 §6.2.3.2.2 implies: a rule the SMF
    /// installed for this session is more specific than the EASDF's static
    /// configuration, so it wins.
    ///
    /// Returns the outcome plus whether a matching rule asked for a DNS-message
    /// report, so the caller can emit one without re-evaluating the rules.
    ///
    /// Scoped deliberately: an unscoped query is answered from the static map
    /// only ([`Self::resolve_fqdn`]). Consulting *some other session's* rules for
    /// an unscoped query would leak one subscriber's edge steering into
    /// another's answer.
    pub fn resolve_in_context(&self, ctx_id: &str, fqdn: &str) -> (ResolveOutcome, bool) {
        let query = fqdn.trim_end_matches('.').to_ascii_lowercase();
        let Some(ctx) = self.dns_context_find(ctx_id) else {
            // Unknown context: fall back to the static map rather than refusing,
            // so a stale context id degrades to the pre-#114 answer.
            return (self.resolve_fqdn(fqdn), false);
        };
        if let Some(handling) = Handling::of(&ctx, fqdn) {
            let outcome = handling.outcome();
            return (outcome.unwrap_or_else(|| self.resolve_fqdn(fqdn)), false);
        }
        for rule in &ctx.handling_rules {
            if !rule.matches(&query) {
                continue;
            }
            let outcome = if !rule.eas_addresses.is_empty() {
                ResolveOutcome::Resolved(rule.eas_addresses.clone())
            } else if let Some(upstream) = &rule.forward_to {
                ResolveOutcome::Forward(upstream.clone())
            } else {
                // A report-only rule states no answer, so the static map decides
                // what the answer is while the rule still drives the report.
                self.resolve_fqdn(fqdn)
            };
            return (outcome, rule.report);
        }
        (self.resolve_fqdn(fqdn), false)
    }

    /// #3326: what the TS 29.556 rules of a context say of a query for `fqdn`, `None` for a
    /// context without such rules.
    pub fn dns_handling(&self, ctx_id: &str, fqdn: &str) -> Option<Handling> {
        let contexts = self.dns_contexts.read().ok()?;
        Handling::of(contexts.get(ctx_id)?, fqdn)
    }

    /// The notify URI recorded for a context, if any (#114).
    pub fn dns_context_notify_uri(&self, ctx_id: &str) -> Option<String> {
        self.dns_context_find(ctx_id).and_then(|c| c.notify_uri)
    }

    /// Insert a DNS context, enforcing the capacity cap.
    ///
    /// #3049: first removes the contexts whose UE address the new one takes over
    /// ([`Self::remove_taken_over`]), so those cannot fill the store.
    pub fn dns_context_insert(&self, ctx: EasdfDnsContext) -> Result<(), EasdfContextError> {
        let mut contexts = self
            .dns_contexts
            .write()
            .map_err(|_| EasdfContextError::LockPoisoned)?;
        self.remove_taken_over(&mut contexts, &ctx);
        if contexts.len() >= self.max_dns_contexts {
            metrics::CONTEXT_CREATES.inc(&["refused_full"]);
            return Err(EasdfContextError::MaxDnsContextsReached);
        }
        let id = ctx.id.clone();
        self.ue_ip_index_update(&id, &[], Some(&ctx));
        contexts.insert(id.clone(), ctx);
        metrics::CONTEXT_CREATES.inc(&["created"]);
        log::debug!("EASDF DNS context inserted (id={id})");
        Ok(())
    }

    /// Remove the contexts whose UE address `newer` claims (#3049).
    ///
    /// An SMF gives a UE address of one data network to one live session at a time, so the
    /// older context is that of a session that ended, and its DELETE was lost. A context of
    /// another data network can be live (#3051) and stays. So does one of another SMF: a
    /// consumer may not remove another one's (#1865). The IDs are remembered, so that a
    /// DELETE that comes after all is answered 204.
    fn remove_taken_over(
        &self,
        contexts: &mut HashMap<String, EasdfDnsContext>,
        newer: &EasdfDnsContext,
    ) {
        let stale: Vec<String> = {
            let Ok(index) = self.ue_ip_index.read() else {
                return;
            };
            let sources = newer.sources();
            let claims = sources.iter().filter_map(|a| index.get(a));
            claims
                .flatten()
                .filter(|claim| claim.id != newer.id && claim.network == newer.network)
                .filter(|claim| {
                    contexts
                        .get(&claim.id)
                        .is_some_and(|c| c.owner == newer.owner)
                })
                .map(|claim| claim.id.clone())
                .collect()
        };
        for id in stale {
            let Some(old) = contexts.remove(&id) else {
                continue; // it had two of the addresses
            };
            old.held.end();
            self.ue_ip_index_update(&id, &old.sources(), None);
            metrics::CONTEXTS_REMOVED.inc(&["taken_over"]);
            log::warn!(
                "DNS context {id} removed: its UE address now belongs to {}, so its DELETE was \
                 lost",
                newer.id
            );
            if let Ok(mut taken_over) = self.taken_over.lock() {
                while taken_over.len() >= self.max_dns_contexts.max(1) {
                    taken_over.pop_front();
                }
                taken_over.push_back((id, old.owner));
            }
        }
    }

    /// The SMF that created DNS context `id`, also when the context was taken over.
    /// `None` for an ID that is not known.
    pub fn dns_context_owner(&self, id: &str) -> Option<Option<String>> {
        if let Some(ctx) = self.dns_context_find(id) {
            return Some(ctx.owner);
        }
        let taken_over = self.taken_over.lock().ok()?;
        let found = taken_over.iter().find(|(known, _)| known == id);
        found.map(|(_, owner)| owner.clone())
    }

    /// Forget a context that was taken over. True when `id` was one.
    pub fn forget_taken_over(&self, id: &str) -> bool {
        let Ok(mut taken_over) = self.taken_over.lock() else {
            return false;
        };
        let before = taken_over.len();
        taken_over.retain(|(known, _)| known != id);
        taken_over.len() < before
    }

    /// The SMFs that own a DNS context, each once (#3049).
    pub fn dns_context_owners(&self) -> Vec<String> {
        let Ok(contexts) = self.dns_contexts.read() else {
            return Vec::new();
        };
        let owners: std::collections::BTreeSet<&String> =
            contexts.values().filter_map(|c| c.owner.as_ref()).collect();
        owners.into_iter().cloned().collect()
    }

    /// Remove every DNS context of the SMF `owner`; returns how many.
    pub fn dns_contexts_remove_owned_by(&self, owner: &str) -> usize {
        let ids: Vec<String> = self
            .dns_contexts
            .read()
            .map(|contexts| {
                contexts
                    .values()
                    .filter(|c| c.owner.as_deref() == Some(owner))
                    .map(|c| c.id.clone())
                    .collect()
            })
            .unwrap_or_default();
        let removed = ids.iter().filter_map(|id| self.dns_context_remove(id));
        let removed = removed.count();
        for _ in 0..removed {
            metrics::CONTEXTS_REMOVED.inc(&["smf_lost"]);
        }
        removed
    }

    /// Replace the claims of context `id` on `old` addresses by those of `new` (#276), in one
    /// step, so that no query finds the UE without a context in between.
    ///
    /// An address can have claims of several contexts: of other data networks, or of another
    /// SMF (#3051). [`Self::context_for_source`] decides which one a query belongs to.
    fn ue_ip_index_update(&self, id: &str, old: &[UeSource], new: Option<&EasdfDnsContext>) {
        let Ok(mut index) = self.ue_ip_index.write() else {
            return;
        };
        for addr in old {
            if let Some(claims) = index.get_mut(addr) {
                claims.retain(|c| c.id != id);
                if claims.is_empty() {
                    index.remove(addr);
                }
            }
        }
        for addr in new.iter().flat_map(|ctx| ctx.sources()) {
            index.entry(addr).or_default().push(Claim {
                id: id.to_string(),
                network: new.map(|c| c.network.clone()).unwrap_or_default(),
            });
        }
    }

    /// The DNS context a query from `source` belongs to (#276), when it arrives on a
    /// listener of the data network `listener` (#3051).
    pub fn context_for_source(&self, source: IpAddr, listener: &DataNetwork) -> SourceMatch {
        let Ok(index) = self.ue_ip_index.read() else {
            return SourceMatch::Unknown;
        };
        let fitting = |key: UeSource| {
            let claims = index.get(&key).into_iter().flatten();
            let mut claims = claims.filter(|claim| listener.serves(&claim.network));
            match (claims.next(), claims.next()) {
                (None, _) => SourceMatch::Unknown,
                (Some(claim), None) => SourceMatch::One(claim.id.clone()),
                (Some(_), Some(_)) => SourceMatch::Ambiguous,
            }
        };
        match (fitting(UeSource::Address(source)), source) {
            (SourceMatch::Unknown, IpAddr::V6(v6)) => {
                fitting(UeSource::Prefix64(first_64_bits(v6)))
            }
            (exact, _) => exact,
        }
    }

    /// Number of indexed UE addresses. Exposed so a test can assert the index
    /// does not leak entries across a replace or a remove.
    pub fn ue_ip_index_len(&self) -> usize {
        self.ue_ip_index.read().map(|i| i.len()).unwrap_or(0)
    }

    /// Resolve `fqdn` for a query that arrived from `source` (#276): the UDP
    /// plane's entry point.
    ///
    /// Returns the outcome, whether a matching rule asked for a report, and the
    /// context id the answer was scoped to — the caller needs the id to send the
    /// report, and returning it here means the source lookup happens once.
    ///
    /// A source with no context falls through to [`Self::resolve_fqdn`] (static
    /// map, then baseline patterns, then the miss behaviour), which is the same
    /// answer an unscoped SBI query gets. It does NOT consult some other
    /// session's rules — the same leak `resolve_in_context` refuses. Neither does a source
    /// that several contexts fit (#3051): one of them is another subscriber's.
    pub fn resolve_for_source(
        &self,
        source: IpAddr,
        listener: &DataNetwork,
        fqdn: &str,
    ) -> (ResolveOutcome, bool, Option<String>) {
        let why = match self.context_for_source(source, listener) {
            SourceMatch::One(id) => {
                let (outcome, report) = self.resolve_in_context(&id, fqdn);
                return (outcome, report, Some(id));
            }
            SourceMatch::Unknown => "no_context",
            SourceMatch::Ambiguous => "ambiguous",
        };
        metrics::QUERIES_WITHOUT_SESSION.inc(&[why]);
        (self.resolve_fqdn(fqdn), false, None)
    }

    /// Find a DNS context by ID.
    pub fn dns_context_find(&self, id: &str) -> Option<EasdfDnsContext> {
        let contexts = self.dns_contexts.read().ok()?;
        contexts.get(id).cloned()
    }

    /// Replace an existing DNS context (Neasdf_DNSContext Update). Returns
    /// false when the ID is unknown; the stored ID is preserved.
    pub fn dns_context_replace(&self, id: &str, ctx: EasdfDnsContext) -> Result<bool, Refused> {
        self.dns_context_replace_body(id, None, ctx)
    }

    /// [`Self::dns_context_replace`], but with `body` only when the context still has that
    /// one: a PATCH changes the body it has read.
    ///
    /// The DNS messages that wait are told what `ctx` says of them (#3330). Refused, and
    /// nothing is changed, when a one-time rule is for none of them.
    pub fn dns_context_replace_body(
        &self,
        id: &str,
        body: Option<&str>,
        mut ctx: EasdfDnsContext,
    ) -> Result<bool, Refused> {
        let Ok(mut contexts) = self.dns_contexts.write() else {
            return Ok(false);
        };
        let Some(before) = contexts.get(id) else {
            return Ok(false);
        };
        if body.is_some_and(|body| body != before.raw) {
            return Ok(false);
        }
        if let (Some(new), Some(old)) = (&ctx.rules, &before.rules) {
            new.keep_reported(old);
            let one_time = std::mem::take(&mut ctx.one_time);
            let told = before.held.update(new.clone(), &one_time);
            told.map_err(crate::dns_rules::incorrect)?;
            ctx.held = before.held.clone();
        } else if !ctx.one_time.is_empty() {
            return Err(crate::dns_rules::incorrect("no DNS message waits"));
        } else {
            before.held.end();
        }
        ctx.id = id.to_string();
        // #1865: a replace never rebinds the context; its creator still owns it.
        ctx.owner = contexts.get(id).and_then(|c| c.owner.clone());
        self.remove_taken_over(&mut contexts, &ctx);
        // #276: the old claims go with the old body, or a reassigned address keeps
        // resolving through the session that no longer holds it.
        let old = contexts.get(id).map(EasdfDnsContext::sources);
        self.ue_ip_index_update(id, &old.unwrap_or_default(), Some(&ctx));
        contexts.insert(id.to_string(), ctx);
        Ok(true)
    }

    /// Remove a DNS context by ID.
    pub fn dns_context_remove(&self, id: &str) -> Option<EasdfDnsContext> {
        let removed = {
            let mut contexts = self.dns_contexts.write().ok()?;
            contexts.remove(id)?
        };
        removed.held.end();
        self.ue_ip_index_update(id, &removed.sources(), None);
        Some(removed)
    }

    /// The most DNS contexts stored.
    pub fn max_dns_contexts(&self) -> usize {
        self.max_dns_contexts
    }

    /// Number of stored DNS contexts (NRF `/load` gauge source).
    pub fn dns_context_count(&self) -> usize {
        self.dns_contexts.read().map(|c| c.len()).unwrap_or(0)
    }

    /// The baseline DNS patterns of TS 29.556. At most as many as DNS contexts are stored.
    pub fn base_patterns(&self) -> &BasePatterns {
        &self.base_patterns
    }

    // ---- #114: Neasdf_BaselineDNSPattern -------------------------------------

    /// Store a baseline DNS pattern; returns its minted id.
    ///
    /// Shares `max_dns_contexts` as its ceiling: both stores are remote-driven,
    /// and a second unbounded map on a network-facing NF is the resource-growth
    /// concern the first one already has a cap for.
    pub fn baseline_pattern_insert(
        &self,
        rule: DnsHandlingRule,
    ) -> Result<String, EasdfContextError> {
        self.baseline_pattern_insert_owned(rule, None)
    }

    /// [`Self::baseline_pattern_insert`] bound to `owner` (#1865).
    pub fn baseline_pattern_insert_owned(
        &self,
        rule: DnsHandlingRule,
        owner: Option<String>,
    ) -> Result<String, EasdfContextError> {
        let mut patterns = self
            .baseline_patterns
            .write()
            .map_err(|_| EasdfContextError::LockPoisoned)?;
        if patterns.len() >= self.max_dns_contexts {
            return Err(EasdfContextError::MaxDnsContextsReached);
        }
        let id = Uuid::new_v4().to_string();
        let newest = patterns.values().map(|p| p.age).max().unwrap_or(0);
        let age = newest + 1;
        patterns.insert(id.clone(), BaselinePattern { rule, owner, age });
        Ok(id)
    }

    /// Replace the rule of baseline pattern `id` in one step (#3057): a query gets the old
    /// or the new answer. Its creator and its age stay. `false` when there is none.
    pub fn baseline_pattern_replace(&self, id: &str, rule: DnsHandlingRule) -> bool {
        let Ok(mut patterns) = self.baseline_patterns.write() else {
            return false;
        };
        let Some(pattern) = patterns.get_mut(id) else {
            return false;
        };
        pattern.rule = rule;
        true
    }

    /// #1865: the verified consumer that created baseline pattern `id`.
    pub fn baseline_pattern_owner(&self, id: &str) -> Option<String> {
        self.baseline_patterns.read().ok()?.get(id)?.owner.clone()
    }

    pub fn baseline_pattern_find(&self, id: &str) -> Option<DnsHandlingRule> {
        let patterns = self.baseline_patterns.read().ok()?;
        patterns.get(id).map(|p| p.rule.clone())
    }

    pub fn baseline_pattern_ids(&self) -> Vec<String> {
        self.baseline_patterns
            .read()
            .map(|p| p.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub fn baseline_pattern_remove(&self, id: &str) -> Option<DnsHandlingRule> {
        let mut patterns = self.baseline_patterns.write().ok()?;
        patterns.remove(id).map(|p| p.rule)
    }

    pub fn baseline_pattern_count(&self) -> usize {
        self.baseline_patterns.read().map(|p| p.len()).unwrap_or(0)
    }

    /// Resolve against the baseline patterns — the last stop before the
    /// configured miss behaviour (#114).
    ///
    /// Consulted by [`Self::resolve_in_context`] and [`Self::resolve_fqdn`] only
    /// after the session rules and the static map have both missed, which is the
    /// precedence order TS 23.548 implies: session-specific beats
    /// EASDF-configured, and explicit configuration beats a baseline default.
    ///
    /// Of several patterns that match, the most exact one answers, and of equal ones the
    /// oldest (#3058). One that only asks for a report has no answer to give.
    pub fn resolve_baseline(&self, fqdn: &str) -> Option<ResolveOutcome> {
        let query = fqdn.trim_end_matches('.').to_ascii_lowercase();
        let patterns = self.baseline_patterns.read().ok()?;
        let outcome = |rule: &DnsHandlingRule| {
            if !rule.eas_addresses.is_empty() {
                return Some(ResolveOutcome::Resolved(rule.eas_addresses.clone()));
            }
            rule.forward_to.clone().map(ResolveOutcome::Forward)
        };
        patterns
            .values()
            .filter_map(|p| {
                let rank = (p.rule.exactness(&query)?, std::cmp::Reverse(p.age));
                Some((rank, outcome(&p.rule)?))
            })
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, outcome)| outcome)
    }
}

impl Default for EasdfContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Global EASDF context
static GLOBAL_EASDF_CONTEXT: std::sync::OnceLock<Arc<RwLock<EasdfContext>>> =
    std::sync::OnceLock::new();

pub fn easdf_self() -> Arc<RwLock<EasdfContext>> {
    GLOBAL_EASDF_CONTEXT
        .get_or_init(|| Arc::new(RwLock::new(EasdfContext::new())))
        .clone()
}

pub fn easdf_context_init(max_dns_contexts: usize) {
    let ctx = easdf_self();
    if let Ok(mut context) = ctx.write() {
        context.init(max_dns_contexts);
    };
}

/// The ONE agreement about the process-global EASDF context, for tests.
///
/// It lives here, beside the global it protects, rather than in whichever module
/// happened to need it first. #276 learned that the hard way: the UDP plane's
/// tests started with a `tokio::Mutex` of their own while `main.rs`'s tests
/// already had a `std::Mutex`, and two locks are two disjoint agreements about
/// one variable. The symptom was not a flaky assertion but a HANG -- a UDP test
/// called `easdf_context_final()` while a sibling was mid-flight, the sibling's
/// miss became a hit, and the fake upstream it was waiting on never received a
/// forward.
///
/// A `std::sync::Mutex` even though async tests hold it across awaits (they carry
/// `#[allow(clippy::await_holding_lock)]` and say why): every holder is a test in
/// this crate, none blocks on another, and a second `tokio` lock for the async
/// half would recreate exactly the split this comment exists to prevent.
#[cfg(test)]
pub(crate) static GLOBAL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take [`GLOBAL_TEST_LOCK`], recovering from a poisoned guard so one failing
/// test does not cascade into every sibling.
#[cfg(test)]
pub(crate) fn lock_globals() -> std::sync::MutexGuard<'static, ()> {
    GLOBAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn easdf_context_final() {
    let ctx = easdf_self();
    if let Ok(mut context) = ctx.write() {
        context.fini();
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    // Local `EasdfContext` instances — race-free without a global test lock.

    fn ctx_with_map(max: usize) -> EasdfContext {
        let mut context = EasdfContext::new();
        context.init(max);
        context.set_dns_config(
            vec![
                EasMapEntry {
                    fqdn: "app.edge.example.com".to_string(),
                    addresses: vec!["10.60.0.10".to_string(), "10.60.0.11".to_string()],
                },
                EasMapEntry {
                    fqdn: "*.media.example.com".to_string(),
                    addresses: vec!["10.61.0.5".to_string()],
                },
            ],
            DnsMissBehavior::NxDomain,
        );
        context
    }

    fn dns_ctx(supi: &str) -> EasdfDnsContext {
        EasdfDnsContext::new(supi, 5, "{}")
    }

    #[test]
    fn dns_context_insert_find_remove_roundtrip() {
        let context = ctx_with_map(16);
        let c = dns_ctx("imsi-001010000000001");
        let id = c.id.clone();

        context.dns_context_insert(c).expect("insert");
        assert_eq!(context.dns_context_count(), 1);

        let found = context.dns_context_find(&id).expect("find");
        assert_eq!(found.supi, "imsi-001010000000001");
        assert_eq!(found.pdu_session_id, 5);

        let removed = context.dns_context_remove(&id).expect("remove");
        assert_eq!(removed.id, id);
        assert_eq!(context.dns_context_count(), 0);
        assert!(context.dns_context_find(&id).is_none());
    }

    #[test]
    fn dns_context_replace_preserves_id_and_rejects_unknown() {
        let context = ctx_with_map(16);
        let original = dns_ctx("imsi-a");
        let id = original.id.clone();
        context.dns_context_insert(original).expect("insert");

        let replacement = EasdfDnsContext::new("imsi-b", 9, r#"{"v":2}"#);
        assert_eq!(context.dns_context_replace(&id, replacement), Ok(true));
        let stored = context.dns_context_find(&id).expect("still there");
        assert_eq!(stored.id, id, "stored ID must be preserved on replace");
        assert_eq!(stored.supi, "imsi-b");
        assert_eq!(stored.pdu_session_id, 9);

        assert!(
            context.dns_context_replace("absent", dns_ctx("imsi-c")) == Ok(false),
            "replacing an unknown ID must fail"
        );
        assert_eq!(context.dns_context_count(), 1);
    }

    #[test]
    fn dns_context_cap_is_enforced() {
        let context = ctx_with_map(1);
        context.dns_context_insert(dns_ctx("imsi-a")).expect("fits");
        let err = context
            .dns_context_insert(dns_ctx("imsi-b"))
            .expect_err("cap");
        assert_eq!(err, EasdfContextError::MaxDnsContextsReached);
        assert_eq!(err.cause(), "MAX_DNS_CONTEXTS_REACHED");
    }

    #[test]
    fn resolve_exact_match_case_and_trailing_dot_insensitive() {
        let context = ctx_with_map(4);
        let expected =
            ResolveOutcome::Resolved(vec!["10.60.0.10".to_string(), "10.60.0.11".to_string()]);
        assert_eq!(context.resolve_fqdn("app.edge.example.com"), expected);
        assert_eq!(context.resolve_fqdn("APP.Edge.Example.COM."), expected);
    }

    #[test]
    fn resolve_wildcard_matches_subdomains_only() {
        let context = ctx_with_map(4);
        assert_eq!(
            context.resolve_fqdn("cdn1.media.example.com"),
            ResolveOutcome::Resolved(vec!["10.61.0.5".to_string()])
        );
        assert_eq!(
            context.resolve_fqdn("a.b.media.example.com"),
            ResolveOutcome::Resolved(vec!["10.61.0.5".to_string()])
        );
        // The wildcard base itself is NOT covered by `*.`.
        assert_eq!(
            context.resolve_fqdn("media.example.com"),
            ResolveOutcome::Miss
        );
    }

    #[test]
    fn resolve_miss_behaviors() {
        // Default NxDomain → Miss.
        let context = ctx_with_map(4);
        assert_eq!(
            context.resolve_fqdn("other.example.org"),
            ResolveOutcome::Miss
        );

        // Forward → the configured upstream.
        let mut fwd = EasdfContext::new();
        fwd.init(4);
        fwd.set_dns_config(
            Vec::new(),
            DnsMissBehavior::Forward("10.0.0.53:53".to_string()),
        );
        assert_eq!(
            fwd.resolve_fqdn("anything.example.org"),
            ResolveOutcome::Forward("10.0.0.53:53".to_string())
        );
    }

    #[test]
    fn init_guards_reinit_and_fini_clears() {
        let mut context = EasdfContext::new();
        assert!(!context.is_initialized());
        context.init(8);
        assert!(context.is_initialized());
        context.init(1); // guarded no-op
        context.dns_context_insert(dns_ctx("a")).expect("insert");
        context
            .dns_context_insert(dns_ctx("b"))
            .expect("cap kept from first init");

        context.fini();
        assert!(!context.is_initialized());
        assert_eq!(context.dns_context_count(), 0);
        assert_eq!(context.eas_map_len(), 0);
    }

    #[test]
    fn uninitialized_context_rejects_inserts() {
        let context = EasdfContext::new();
        let err = context.dns_context_insert(dns_ctx("a")).expect_err("cap 0");
        assert_eq!(err, EasdfContextError::MaxDnsContextsReached);
    }

    #[test]
    fn generated_ids_are_unique() {
        assert_ne!(dns_ctx("a").id, dns_ctx("a").id);
    }

    /// #3058: of several baseline patterns that match, the most exact one answers, in
    /// whatever order they were created. Of equal ones it is the oldest, also after it was
    /// replaced.
    #[test]
    fn the_most_exact_baseline_pattern_answers_3058() {
        let pattern = |name: &str, eas: &str| DnsHandlingRule {
            domain_patterns: vec![name.to_string()],
            eas_addresses: vec![eas.to_string()],
            ..Default::default()
        };
        let patterns = [
            ("*.example.com", "10.0.0.1"),
            ("*.edge.example.com", "10.0.0.2"),
            ("app.edge.example.com.", "10.0.0.3"),
        ];
        let backwards: Vec<_> = patterns.iter().rev().copied().collect();
        for order in [&patterns[..], &backwards[..]] {
            let mut ctx = EasdfContext::new();
            ctx.init(8);
            for (name, eas) in order {
                ctx.baseline_pattern_insert(pattern(name, eas)).unwrap();
            }
            for (query, eas) in [
                ("app.edge.example.com", "10.0.0.3"),
                ("other.edge.example.com", "10.0.0.2"),
                ("www.example.com", "10.0.0.1"),
            ] {
                let expected = Some(ResolveOutcome::Resolved(vec![eas.to_string()]));
                assert_eq!(ctx.resolve_baseline(query), expected, "{query}");
            }
        }

        let mut ctx = EasdfContext::new();
        ctx.init(32);
        let first = ctx
            .baseline_pattern_insert(pattern("*.example.com", "10.0.1.0"))
            .unwrap();
        for i in 1..20 {
            let eas = format!("10.0.1.{i}");
            ctx.baseline_pattern_insert(pattern("*.example.com", &eas))
                .unwrap();
        }
        assert!(ctx.baseline_pattern_replace(&first, pattern("*.EXAMPLE.com", "10.0.2.0")));
        assert_eq!(
            ctx.resolve_baseline("www.example.com"),
            Some(ResolveOutcome::Resolved(vec!["10.0.2.0".to_string()]))
        );
    }

    // ---- #276: the UE-address index the UDP plane resolves through -----------

    fn ctx_for_ue(ue: &[&str], pattern: &str, eas: &str) -> EasdfDnsContext {
        let mut c = EasdfDnsContext::new("imsi-1", 5, "{}");
        c.handling_rules = vec![DnsHandlingRule {
            domain_patterns: vec![pattern.to_string()],
            eas_addresses: vec![eas.to_string()],
            report: false,
            forward_to: None,
        }];
        c.ue_addresses = ue
            .iter()
            .map(|a| a.parse().expect("test address"))
            .collect();
        c
    }

    /// The one context of `source`, on a listener for every data network.
    fn id_for(context: &EasdfContext, source: IpAddr) -> Option<String> {
        match context.context_for_source(source, &DataNetwork::default()) {
            SourceMatch::One(id) => Some(id),
            _ => None,
        }
    }

    /// #3051: two sessions with one address in two data networks. A listener of a network
    /// gets that network's session; one for all networks gets neither, because it cannot
    /// tell which subscriber asks. A new context takes over an address only in its own
    /// network.
    ///
    /// REVERT-VERIFIED: with the first claim taken instead of `Ambiguous`, the listener for
    /// all networks answers with one session's rule.
    #[test]
    fn one_address_in_two_data_networks_is_two_sessions_3051() {
        let context = ctx_with_map(8);
        let add = |dnn: &str, eas: &str| {
            let mut ctx = ctx_for_ue(&["10.45.0.2"], "app.edge.example.com", eas);
            ctx.network = DataNetwork::new(Some(dnn), None).expect("dnn");
            let id = ctx.id.clone();
            context.dns_context_insert(ctx).expect("insert");
            id
        };
        let (a, b) = (add("internet", "10.60.0.201"), add("corp", "10.60.0.202"));
        let resolve = |dnn: Option<&str>| {
            let listener = DataNetwork::new(dnn, None).expect("dnn");
            context.resolve_for_source(
                "10.45.0.2".parse().expect("v4"),
                &listener,
                "app.edge.example.com",
            )
        };
        let eas = |address: &str| ResolveOutcome::Resolved(vec![address.into()]);
        assert_eq!(
            resolve(Some("internet")),
            (eas("10.60.0.201"), false, Some(a.clone()))
        );
        assert_eq!(
            resolve(Some("corp")),
            (eas("10.60.0.202"), false, Some(b.clone()))
        );
        let from_map = context.resolve_fqdn("app.edge.example.com");
        assert_eq!(resolve(None), (from_map.clone(), false, None));
        assert_eq!(resolve(Some("ims")), (from_map, false, None));

        let newer = add("internet", "10.60.0.203");
        assert!(context.dns_context_find(&a).is_none(), "taken over");
        assert!(context.dns_context_find(&b).is_some(), "another network's");
        assert_eq!(resolve(Some("internet")).2, Some(newer));

        // With one session left in all networks, the address is clear again.
        context.dns_context_remove(&b);
        assert!(resolve(None).2.is_some());
    }

    /// A UE address is accepted in each spelling the SMF might use, singly or as
    /// an array, and a malformed one is skipped rather than failing the create.
    #[test]
    fn ue_addresses_are_parsed_from_every_accepted_spelling() {
        let both = parse_ue_addresses(&serde_json::json!({
            "ueIpv4Address": "10.45.0.2",
            "ueIpv6Address": "2001:db8::2",
        }));
        assert_eq!(
            both,
            vec![
                "10.45.0.2".parse::<IpAddr>().expect("v4"),
                "2001:db8::2".parse::<IpAddr>().expect("v6")
            ]
        );

        assert_eq!(
            parse_ue_addresses(&serde_json::json!({
                "ueIpAddresses": ["10.45.0.3", "not-an-address", "10.45.0.3"]
            })),
            vec!["10.45.0.3".parse::<IpAddr>().expect("v4")],
            "a malformed entry is skipped and a duplicate is not stored twice"
        );

        assert!(parse_ue_addresses(&serde_json::json!({"supi": "imsi-1"})).is_empty());
    }

    /// #3052: a UE has a /64 and chooses the rest of the address.
    #[test]
    fn every_address_of_the_prefix_finds_the_context_3052() {
        let context = ctx_with_map(8);
        let new = |body: serde_json::Value| {
            EasdfDnsContext::new("imsi-1", 5, body.to_string()).with_parsed(&body)
        };
        let id = |source: &str| id_for(&context, source.parse().unwrap());
        let home = new(serde_json::json!({"ueIpv6Prefix": "2001:db8:0:1::/64"}));
        let home_id = home.id.clone();
        context.dns_context_insert(home).unwrap();
        for inside in [
            "2001:db8:0:1::",
            "2001:db8:0:1::1",
            "2001:db8:0:1:ffff:ffff:ffff:ffff",
        ] {
            assert_eq!(id(inside), Some(home_id.clone()), "{inside}");
        }
        for outside in ["2001:db8::1", "2001:db8:0:2::1", "10.45.0.2"] {
            assert_eq!(id(outside), None, "{outside}");
        }

        // The exact address of another session goes before the prefix.
        let exact = new(serde_json::json!({"ueIpv6Address": "2001:db8:0:1::7"}));
        let exact_id = exact.id.clone();
        context.dns_context_insert(exact).unwrap();
        assert_eq!(id("2001:db8:0:1::7"), Some(exact_id));
        assert_eq!(id("2001:db8:0:1::8"), Some(home_id.clone()));

        // A new prefix, a session that takes it over, and the end.
        let moved = new(serde_json::json!({"ueIpv6Prefix": "2001:db8:0:2::/64"}));
        assert!(context.dns_context_replace(&home_id, moved).unwrap());
        assert_eq!(id("2001:db8:0:1::8"), None);
        assert_eq!(id("2001:db8:0:2::8"), Some(home_id.clone()));
        let next = new(serde_json::json!({"ueIpv6Prefix": "2001:db8:0:2::/64"}));
        let next_id = next.id.clone();
        context.dns_context_insert(next).unwrap();
        assert_eq!(id("2001:db8:0:2::8"), Some(next_id.clone()));
        assert!(context.dns_context_find(&home_id).is_none(), "taken over");
        context.dns_context_remove(&next_id);
        assert_eq!(id("2001:db8:0:2::8"), None);
        assert_eq!(context.ue_ip_index_len(), 1, "the exact address");
    }

    #[test]
    fn only_a_64_or_an_address_is_a_source_3052() {
        let address = |a: &str| Some(UeSource::Address(a.parse().unwrap()));
        let prefix = Some(UeSource::Prefix64(0x2001_0db8_0000_0001));
        assert_eq!(UeSource::of_prefix("2001:db8:0:1::/64"), prefix);
        assert_eq!(UeSource::of_prefix("2001:db8:0:1::9/64"), prefix);
        assert_eq!(
            UeSource::of_prefix("2001:db8::9/128"),
            address("2001:db8::9")
        );
        for none in [
            "::/64",
            "::/0",
            "2001:db8::/48",
            "2001:db8::/65",
            "2001:db8::",
            "10.0.0.0/64",
            "",
        ] {
            assert_eq!(UeSource::of_prefix(none), None, "{none}");
        }
    }

    /// The index is what the UDP plane resolves through, so an entry that
    /// outlives its context would steer a reassigned UE address through a dead
    /// session's rules. Remove and replace are both checked, because they are the
    /// two ways an entry can be left behind.
    #[test]
    fn the_ue_address_index_does_not_outlive_its_context() {
        let context = ctx_with_map(8);
        let first = ctx_for_ue(&["10.45.0.2"], "*.edge.example.com", "10.60.0.201");
        let id = first.id.clone();
        context.dns_context_insert(first).expect("insert");
        assert_eq!(context.ue_ip_index_len(), 1);
        assert_eq!(
            id_for(&context, "10.45.0.2".parse().expect("v4")),
            Some(id.clone())
        );

        // An update that MOVES the UE address must release the old claim.
        let moved = ctx_for_ue(&["10.45.0.9"], "*.edge.example.com", "10.60.0.201");
        assert_eq!(context.dns_context_replace(&id, moved), Ok(true));
        assert_eq!(
            id_for(&context, "10.45.0.2".parse().expect("v4")),
            None,
            "the old address must stop resolving to this context"
        );
        assert_eq!(
            id_for(&context, "10.45.0.9".parse().expect("v4")),
            Some(id.clone())
        );
        assert_eq!(
            context.ue_ip_index_len(),
            1,
            "the index must not grow on a move"
        );

        // Removal releases the claim.
        assert!(context.dns_context_remove(&id).is_some());
        assert_eq!(context.ue_ip_index_len(), 0);
        assert_eq!(id_for(&context, "10.45.0.9".parse().expect("v4")), None);
    }

    /// #3049: a context whose UE address a newer one of the same SMF claims is removed,
    /// on create and on update, also when the store is full. Its late DELETE is known, and
    /// does not touch the live context. A context of another SMF is not removed.
    ///
    /// REVERT-VERIFIED: without `remove_taken_over` the second insert is refused as full.
    #[test]
    fn a_context_whose_ue_address_is_taken_over_is_removed_3049() {
        let context = ctx_with_map(2);
        let owned = |owner: &str, ue: &str| {
            ctx_for_ue(&[ue], "*.edge.example.com", "10.60.0.111")
                .with_owner(Some(owner.to_string()))
        };
        let (stale, other) = (owned("smf-a", "10.45.0.2"), owned("smf-b", "10.45.0.3"));
        let (stale_id, other_id) = (stale.id.clone(), other.id.clone());
        context.dns_context_insert(stale).expect("insert");
        context.dns_context_insert(other).expect("insert");

        let live = owned("smf-a", "10.45.0.2");
        let live_id = live.id.clone();
        context
            .dns_context_insert(live)
            .expect("makes its own room");
        let addr: IpAddr = "10.45.0.2".parse().expect("v4");
        assert!(context.dns_context_find(&stale_id).is_none());
        assert_eq!(context.dns_context_count(), 2);
        assert_eq!(id_for(&context, addr), Some(live_id.clone()));

        assert_eq!(
            context.dns_context_owner(&stale_id),
            Some(Some("smf-a".into()))
        );
        assert!(context.forget_taken_over(&stale_id));
        assert!(!context.forget_taken_over(&stale_id), "known once");
        assert_eq!(context.dns_context_owner(&stale_id), None);
        assert_eq!(id_for(&context, addr), Some(live_id.clone()));

        // An update to an address of another SMF's context removes nothing.
        assert_eq!(
            context.dns_context_replace(&live_id, owned("smf-a", "10.45.0.3")),
            Ok(true)
        );
        assert!(context.dns_context_find(&other_id).is_some());

        // An update to an address of an own context removes that one.
        assert!(context.dns_context_remove(&other_id).is_some());
        let second = owned("smf-a", "10.45.0.4");
        let second_id = second.id.clone();
        context.dns_context_insert(second).expect("insert");
        assert_eq!(
            context.dns_context_replace(&live_id, owned("smf-a", "10.45.0.4")),
            Ok(true)
        );
        assert!(context.dns_context_find(&second_id).is_none());
        assert_eq!(context.dns_context_count(), 1);
    }

    /// End to end through the resolution entry point the UDP plane calls: the
    /// context's rule wins for its own UE, and an unknown source gets the static
    /// map rather than anyone's rules.
    #[test]
    fn resolve_for_source_scopes_to_the_sources_own_context() {
        let context = ctx_with_map(8);
        let any = DataNetwork::default();
        let a = ctx_for_ue(&["10.45.0.2"], "app.edge.example.com", "10.60.0.201");
        let b = ctx_for_ue(&["10.45.0.3"], "app.edge.example.com", "10.60.0.202");
        let a_id = a.id.clone();
        context.dns_context_insert(a).expect("insert");
        context.dns_context_insert(b).expect("insert");

        let (outcome, _, id) = context.resolve_for_source(
            "10.45.0.2".parse().expect("v4"),
            &any,
            "app.edge.example.com",
        );
        assert_eq!(
            outcome,
            ResolveOutcome::Resolved(vec!["10.60.0.201".into()])
        );
        assert_eq!(id.as_deref(), Some(a_id.as_str()));

        let (outcome, _, id) = context.resolve_for_source(
            "10.45.0.3".parse().expect("v4"),
            &any,
            "app.edge.example.com",
        );
        assert_eq!(
            outcome,
            ResolveOutcome::Resolved(vec!["10.60.0.202".into()])
        );
        assert!(id.is_some());

        // No context for this source: the static map, and no context id -- so no
        // report is attributed to a session that did not ask.
        let (outcome, report, id) = context.resolve_for_source(
            "10.45.0.99".parse().expect("v4"),
            &any,
            "app.edge.example.com",
        );
        assert_eq!(
            outcome,
            ResolveOutcome::Resolved(vec!["10.60.0.10".into(), "10.60.0.11".into()])
        );
        assert!(!report);
        assert!(id.is_none());
    }

    #[test]
    fn a_dns_server_address_gets_the_default_port_and_a_bad_one_is_refused() {
        assert_eq!(parse_dns_server("8.8.8.8"), Some(([8, 8, 8, 8], 53).into()));
        assert_eq!(
            parse_dns_server("127.0.0.1:5353"),
            Some(([127, 0, 0, 1], 5353).into())
        );
        assert_eq!(
            parse_dns_server("[2001:db8::1]:5353").map(|a| a.to_string()),
            Some("[2001:db8::1]:5353".to_string())
        );
        for bad in ["", "dns.example.com", "8.8.8.8:0", "0.0.0.0", "224.0.0.1"] {
            assert_eq!(parse_dns_server(bad), None, "{bad:?}");
        }
    }
}
