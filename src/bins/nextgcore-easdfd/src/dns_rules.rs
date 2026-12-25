//! The DNS context of TS 29.556 (`DnsContextCreateData`): its rules, how a DNS message is
//! matched against them (§5.2.3), and the reports (`DnsContextNotification`).
//!
//! The body of earlier releases, with `supi` and `dnsHandlingRules`, is still accepted;
//! [`is_standard`] tells the two apart.
//!
//! Not served, and refused with 501 rather than stored without effect:
//! SEND_ANOTHER_DNS_QUERY, a report by a one-time rule,
//! and the source address of a DNS server.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base_patterns::{AitId, AitRef, MdtId, MdtRef};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::context::{parse_dns_server, EasdfDnsContext, ResolveOutcome};
use crate::dns_buffer::{End, HeldMessages, Hold, Message};
use crate::dns_ecs::ClientSubnet;
use crate::metrics;

#[path = "base_patterns.rs"]
pub mod base_patterns;

/// The most rules of a context, and the most FQDN patterns of all of them.
const MAX_RULES: usize = 128;
const MAX_PATTERNS: usize = 1024;

/// The most templates of a rule, its own and those of baseline DNS patterns.
const MAX_TEMPLATES: usize = 64;

/// The most regular expressions of a context, and the size of a compiled one.
const MAX_REGEXES: usize = 32;
const REGEX_SIZE_LIMIT: usize = 256 * 1024;

/// Why a body is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub status: u16,
    pub cause: Option<&'static str>,
    pub detail: String,
}

pub fn incorrect(detail: impl Into<String>) -> Refused {
    Refused {
        status: 400,
        cause: Some("OPTIONAL_IE_INCORRECT"),
        detail: detail.into(),
    }
}

fn missing(detail: impl Into<String>) -> Refused {
    Refused {
        status: 400,
        cause: Some("MANDATORY_IE_MISSING"),
        detail: detail.into(),
    }
}

fn unsupported(what: impl std::fmt::Display) -> Refused {
    Refused {
        status: 501,
        cause: None,
        detail: format!("{what} is not supported by this EASDF"),
    }
}

/// Whether `body` is a `DnsContextCreateData` and not the body of earlier releases, which
/// always has a `supi`.
pub fn is_standard(body: &Value) -> bool {
    body.get("supi").is_none()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateData {
    ue_ipv4_addr: Option<Ipv4Addr>,
    ue_ipv6_prefix: Option<String>,
    dnn: String,
    s_nssai: SNssai,
    dns_rules: BTreeMap<String, DnsRule>,
    notify_uri: Option<String>,
}

#[derive(Deserialize)]
struct SNssai {
    sst: u8,
    sd: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DnsRule {
    dns_rule_id: Option<String>,
    precedence: Option<u32>,
    dns_query_mdt_list: Option<BTreeMap<String, QueryMdt>>,
    base_dns_query_mdt_list: Option<Vec<BaseMdtInfo>>,
    dns_rsp_mdt_list: Option<BTreeMap<String, RspMdt>>,
    base_dns_rsp_mdt_list: Option<Vec<BaseMdtInfo>>,
    dns_msg_id: Option<String>,
    action_list: BTreeMap<String, Action>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct QueryMdt {
    #[serde(rename = "mdtId")]
    _mdt_id: String,
    source_ipv4_addr: Option<Ipv4Addr>,
    source_ipv6_prefix: Option<String>,
    fqdn_pattern_list: Option<Vec<FqdnPattern>>,
}

/// `BaselineDnsQueryMdtInfo`, and `BaselineDnsRspMdtInfo`, which has only the list.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BaseMdtInfo {
    source_ipv4_addr: Option<Ipv4Addr>,
    source_ipv6_prefix: Option<String>,
    base_dns_mdt_list: Vec<MdtId>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RspMdt {
    #[serde(rename = "mdtId")]
    _mdt_id: String,
    fqdn_pattern_list: Option<Vec<FqdnPattern>>,
    eas_ipv4_addr_ranges: Option<Vec<Range<Ipv4Addr>>>,
    eas_ipv6_prefix_ranges: Option<Vec<Range<String>>>,
    dns_server_src_addr_list: Option<Value>,
}

#[derive(Deserialize)]
struct Range<T> {
    start: T,
    end: T,
}

/// `FqdnPatternMatchingRule` (TS 29.571).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FqdnPattern {
    regex: Option<String>,
    string_matching_rule: Option<StringMatchingRule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StringMatchingRule {
    string_matching_conditions: Vec<StringMatchingCondition>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StringMatchingCondition {
    matching_string: Option<String>,
    matching_operator: Operator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Operator {
    FullMatch,
    MatchAll,
    StartsWith,
    NotStartWith,
    EndsWith,
    NotEndWith,
    Contains,
    NotContain,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Action {
    apply_action: String,
    fwd_paras: Option<ForwardingParameters>,
    #[serde(default)]
    reporting_once_ind: bool,
    #[serde(default)]
    reset_reporting_once_ind: bool,
    resp_paras: Option<RespondParameters>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ForwardingParameters {
    ecs_option_info: Option<EcsOptionInfo>,
    dns_server_address_info: Option<DnsServerAddressInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EcsOptionInfo {
    ecs_option: Option<EcsOption>,
    base_dns_ait_id: Option<AitId>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EcsOption {
    source_prefix_length: u8,
    ip_addr: ServerAddress,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DnsServerAddressInfo {
    dns_server_address_list: Option<Vec<ServerAddress>>,
    base_dns_ait_id: Option<AitId>,
}

/// `IpAddr` (TS 29.571).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerAddress {
    ipv4_addr: Option<Ipv4Addr>,
    ipv6_addr: Option<Ipv6Addr>,
}

impl ServerAddress {
    fn one(self) -> Option<IpAddr> {
        match (self.ipv4_addr, self.ipv6_addr) {
            (Some(ip), None) => Some(ip.into()),
            (None, Some(ip)) => Some(ip.into()),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RespondParameters {
    #[serde(default)]
    eas_ipv4_addresses: Vec<Ipv4Addr>,
    #[serde(default)]
    eas_ipv6_addresses: Vec<Ipv6Addr>,
}

/// Which names a pattern takes.
#[derive(Debug)]
enum Names {
    Regex(Regex),
    /// All of these hold.
    Conditions(Vec<(Operator, String)>),
}

impl Names {
    fn read(pattern: FqdnPattern) -> Result<Self, Refused> {
        match (pattern.regex, pattern.string_matching_rule) {
            (Some(regex), None) => {
                let build = |regex: &str| {
                    RegexBuilder::new(regex)
                        .case_insensitive(true)
                        .size_limit(REGEX_SIZE_LIMIT)
                        .dfa_size_limit(REGEX_SIZE_LIMIT)
                        .nest_limit(32)
                        .build()
                        .map_err(|_| {
                            incorrect("regex is not a regular expression, or is too large")
                        })
                };
                // Alone first: an unbalanced `)` would end the group early.
                build(&regex)?;
                build(&format!("^(?:{regex})$")).map(Self::Regex)
            }
            (None, Some(rule)) if !rule.string_matching_conditions.is_empty() => rule
                .string_matching_conditions
                .into_iter()
                .map(|c| match (c.matching_operator, c.matching_string) {
                    (Operator::MatchAll, _) => Ok((Operator::MatchAll, String::new())),
                    (operator, Some(text)) if !text.is_empty() => {
                        let mut text = text.to_ascii_lowercase();
                        // The dot of an absolute name, which a name here is without.
                        if matches!(
                            operator,
                            Operator::FullMatch | Operator::EndsWith | Operator::NotEndWith
                        ) && text.len() > 1
                        {
                            text.truncate(text.trim_end_matches('.').len());
                        }
                        Ok((operator, text))
                    }
                    _ => Err(incorrect(
                        "a matchingOperator other than MATCH_ALL needs a matchingString",
                    )),
                })
                .collect::<Result<_, _>>()
                .map(Self::Conditions),
            _ => Err(incorrect(
                "an FQDN pattern has either a regex or a stringMatchingRule with conditions",
            )),
        }
    }

    /// `name` is in lower case and has no dot at its end.
    fn take(&self, name: &str) -> bool {
        match self {
            Self::Regex(regex) => regex.is_match(name),
            Self::Conditions(conditions) => conditions.iter().all(|(operator, text)| {
                let text = text.as_str();
                match operator {
                    Operator::FullMatch => name == text,
                    Operator::MatchAll => true,
                    Operator::StartsWith => name.starts_with(text),
                    Operator::NotStartWith => !name.starts_with(text),
                    Operator::EndsWith => name.ends_with(text),
                    Operator::NotEndWith => !name.ends_with(text),
                    Operator::Contains => name.contains(text),
                    Operator::NotContain => !name.contains(text),
                }
            }),
        }
    }
}

/// A message detection template: each part that is there has to fit.
#[derive(Debug, Default)]
struct Template {
    names: Vec<Names>,
    /// The first and the last address of each range, IPv4 and IPv6.
    ranges: Vec<(IpAddr, IpAddr)>,
}

impl Template {
    fn fits(&self, name: &str, addresses: &[IpAddr]) -> bool {
        (self.names.is_empty() || self.names.iter().any(|n| n.take(name)))
            && (self.ranges.is_empty()
                || addresses.iter().any(|a| {
                    // IpAddr orders every IPv4 address before the IPv6 ones.
                    self.ranges
                        .iter()
                        .any(|(first, last)| first <= a && a <= last)
                }))
    }
}

/// What becomes of a message, beside the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// Nothing is said: as without a rule.
    Default,
    /// A query to the first of these servers that answers, or to the configured one when
    /// there is none, with this ECS option; a response to the UE.
    Forward(Vec<String>, Option<ClientSubnet>),
    Respond(Vec<String>),
    Discard,
    /// Hold it until the SMF says more.
    Buffer,
}

impl Act {
    /// Whether it can be applied to a response, too.
    pub fn is_for_responses(&self) -> bool {
        match self {
            Self::Forward(servers, ecs) => servers.is_empty() && ecs.is_none(),
            Self::Respond(_) => false,
            Self::Default | Self::Discard | Self::Buffer => true,
        }
    }
}

/// The actions of a rule.
struct Actions {
    act: Act,
    base: BaseForward,
    report: bool,
    once: bool,
    reset: bool,
}

impl Actions {
    fn read(key: &str, list: BTreeMap<String, Action>) -> Result<Self, Refused> {
        if list.is_empty() {
            return Err(incorrect(format!("actionList is empty in rule {key}")));
        }
        let mut read = Self {
            act: Act::Default,
            base: BaseForward::default(),
            report: false,
            once: false,
            reset: false,
        };
        for action in list.into_values() {
            let next = match action.apply_action.as_str() {
                "REPORT" => {
                    read.report = true;
                    read.once |= action.reporting_once_ind;
                    read.reset |= action.reset_reporting_once_ind;
                    continue;
                }
                "FORWARD" => {
                    let (act, base) = forward(action.fwd_paras)?;
                    read.base = base;
                    act
                }
                "RESPOND" => {
                    let paras = action
                        .resp_paras
                        .ok_or_else(|| missing("respParas is missing for RESPOND"))?;
                    let v4 = paras.eas_ipv4_addresses.iter().map(ToString::to_string);
                    let v6 = paras.eas_ipv6_addresses.iter().map(ToString::to_string);
                    let addresses: Vec<String> = v4.chain(v6).collect();
                    if addresses.is_empty() {
                        return Err(missing("respParas has no EAS address"));
                    }
                    Act::Respond(addresses)
                }
                "DISCARD" => Act::Discard,
                "BUFFER" => Act::Buffer,
                "SEND_ANOTHER_DNS_QUERY" => {
                    return Err(unsupported("the action SEND_ANOTHER_DNS_QUERY"))
                }
                _ => return Err(unsupported("an applyAction of the request")),
            };
            if read.act != Act::Default {
                return Err(incorrect(format!(
                    "rule {key} has more than one of BUFFER, FORWARD, RESPOND and DISCARD"
                )));
            }
            read.act = next;
        }
        Ok(read)
    }
}

/// A one-time rule: the `dnsMsgId`, and what to do with that message.
fn one_time(key: &str, id: String, rule: DnsRule) -> Result<(String, Act), Refused> {
    if rule.dns_rule_id.is_some()
        || rule.precedence.is_some()
        || rule.dns_query_mdt_list.is_some()
        || rule.dns_rsp_mdt_list.is_some()
        || rule.base_dns_query_mdt_list.is_some()
        || rule.base_dns_rsp_mdt_list.is_some()
    {
        return Err(incorrect(format!(
            "the one-time rule {key} has a dnsRuleId, a precedence or a template"
        )));
    }
    let actions = Actions::read(key, rule.action_list)?;
    if actions.report {
        return Err(unsupported("the action REPORT in a one-time rule"));
    }
    if actions.act == Act::Buffer {
        return Err(incorrect(format!(
            "the one-time rule {key} is for a message that waits already"
        )));
    }
    // It applies now, so what the pattern says later does not matter.
    Ok((id, actions.base.complete(&actions.act)))
}

#[derive(Debug)]
struct Rule {
    id: String,
    precedence: u32,
    for_responses: bool,
    templates: Vec<Template>,
    base_templates: Vec<MdtRef>,
    act: Act,
    base: BaseForward,
    report: bool,
    /// `reportingOnceInd`.
    once: bool,
    /// `resetReportingOnceInd`.
    reset: bool,
    /// With `once`: the report is sent.
    reported: AtomicBool,
}

/// The rules of a DNS context, the one that is tried first in front.
#[derive(Debug)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

/// The first and the last address of an IPv6 prefix.
fn prefix_bounds(prefix: &str) -> Result<(Ipv6Addr, Ipv6Addr), Refused> {
    let parsed = prefix.split_once('/').and_then(|(address, len)| {
        let len: u32 = len.parse().ok().filter(|len| *len <= 128)?;
        Some((u128::from(address.parse::<Ipv6Addr>().ok()?), len))
    });
    let (address, len) = parsed.ok_or_else(|| incorrect("an IPv6 prefix cannot be read"))?;
    let host = u128::MAX.checked_shr(len).unwrap_or(0);
    Ok(((address & !host).into(), (address | host).into()))
}

fn names(patterns: Option<Vec<FqdnPattern>>) -> Result<Vec<Names>, Refused> {
    match patterns {
        None => Ok(Vec::new()),
        // An empty list would read as "every name".
        Some(p) if p.is_empty() => Err(incorrect("fqdnPatternList is empty")),
        Some(p) => p.into_iter().map(Names::read).collect(),
    }
}

fn range<A: Into<IpAddr> + PartialOrd>(first: A, last: A) -> Result<(IpAddr, IpAddr), Refused> {
    if first > last {
        return Err(incorrect("an address range ends before it starts"));
    }
    Ok((first.into(), last.into()))
}

fn response_template(mdt: RspMdt) -> Result<Template, Refused> {
    if mdt.dns_server_src_addr_list.is_some() {
        return Err(unsupported("dnsServerSrcAddrList"));
    }
    let mut ranges = Vec::new();
    for r in mdt.eas_ipv4_addr_ranges.unwrap_or_default() {
        ranges.push(range(r.start, r.end)?);
    }
    for r in mdt.eas_ipv6_prefix_ranges.unwrap_or_default() {
        ranges.push(range(prefix_bounds(&r.start)?.0, prefix_bounds(&r.end)?.1)?);
    }
    Ok(Template {
        names: names(mdt.fqdn_pattern_list)?,
        ranges,
    })
}

fn ecs_option(option: EcsOption) -> Result<ClientSubnet, Refused> {
    let source = option.source_prefix_length;
    let address = option.ip_addr.one();
    let subnet = address.and_then(|address| ClientSubnet::new(address, source));
    subnet.ok_or_else(|| {
        incorrect("ecsOption needs one IP address and a sourcePrefixLength that fits it")
    })
}

fn server_addresses(list: Vec<ServerAddress>) -> Result<Vec<String>, Refused> {
    if list.is_empty() {
        return Err(incorrect("dnsServerAddressList is empty"));
    }
    list.into_iter()
        .map(|address| {
            let ip = address.one();
            ip.map(|ip| ip.to_string())
                .filter(|ip| parse_dns_server(ip).is_some())
                .ok_or_else(|| incorrect("dnsServerAddressList has no usable server address"))
        })
        .collect()
}

/// The parts of a FORWARD action that are in a baseline DNS pattern.
#[derive(Debug, Default)]
struct BaseForward {
    servers: Option<AitRef>,
    ecs: Option<AitRef>,
}

impl BaseForward {
    /// The action of a rule, with what the pattern says now.
    fn complete(&self, act: &Act) -> Act {
        let Act::Forward(servers, ecs) = act else {
            return act.clone();
        };
        let base = self.servers.as_ref().map(AitRef::servers);
        let ecs = match &self.ecs {
            Some(base) => base.client_subnet(),
            None => *ecs,
        };
        Act::Forward(base.unwrap_or_else(|| servers.clone()), ecs)
    }
}

/// A FORWARD action.
fn forward(paras: Option<ForwardingParameters>) -> Result<(Act, BaseForward), Refused> {
    let (mut servers, mut ecs, mut base) = (Vec::new(), None, BaseForward::default());
    let (ecs_info, server_info) = match paras {
        Some(p) => (p.ecs_option_info, p.dns_server_address_info),
        None => (None, None),
    };
    if let Some(info) = ecs_info {
        match (info.ecs_option, info.base_dns_ait_id) {
            (Some(option), None) => ecs = Some(ecs_option(option)?),
            (None, Some(id)) => base.ecs = Some(AitRef::find(id)?),
            _ => return Err(incorrect("ecsOptionInfo has not one of its members")),
        }
    }
    if let Some(info) = server_info {
        match (info.dns_server_address_list, info.base_dns_ait_id) {
            (Some(list), None) => servers = server_addresses(list)?,
            (None, Some(id)) => base.servers = Some(AitRef::find(id)?),
            _ => return Err(incorrect("dnsServerAddressInfo has not one of its members")),
        }
    }
    Ok((Act::Forward(servers, ecs), base))
}

impl Rule {
    fn read(key: &str, rule: DnsRule, data: &UeAddresses) -> Result<Self, Refused> {
        let id = rule
            .dns_rule_id
            .ok_or_else(|| missing(format!("dnsRuleId is missing in rule {key}")))?;
        let precedence = rule
            .precedence
            .ok_or_else(|| missing(format!("precedence is missing in rule {key}")))?;
        let for_queries =
            rule.dns_query_mdt_list.is_some() || rule.base_dns_query_mdt_list.is_some();
        let for_responses = rule.dns_rsp_mdt_list.is_some() || rule.base_dns_rsp_mdt_list.is_some();
        if for_queries == for_responses {
            return Err(incorrect(format!(
                "rule {key} needs templates either for DNS queries or for DNS responses"
            )));
        }
        let mut templates = Vec::new();
        for mdt in rule.dns_query_mdt_list.into_iter().flatten() {
            let mdt = mdt.1;
            data.check_source(mdt.source_ipv4_addr, mdt.source_ipv6_prefix.as_deref())?;
            templates.push(Template {
                names: names(mdt.fqdn_pattern_list)?,
                ranges: Vec::new(),
            });
        }
        for mdt in rule.dns_rsp_mdt_list.into_iter().flatten() {
            templates.push(response_template(mdt.1)?);
        }
        let mut base_ids = Vec::new();
        for info in rule.base_dns_query_mdt_list.into_iter().flatten() {
            data.check_source(info.source_ipv4_addr, info.source_ipv6_prefix.as_deref())?;
            base_ids.extend(info.base_dns_mdt_list);
        }
        for info in rule.base_dns_rsp_mdt_list.into_iter().flatten() {
            base_ids.extend(info.base_dns_mdt_list);
        }
        if templates.len() + base_ids.len() > MAX_TEMPLATES {
            return Err(incorrect(format!(
                "rule {key} has more than {MAX_TEMPLATES} templates"
            )));
        }
        let base_templates = base_ids
            .into_iter()
            .map(|id| MdtRef::find(id, for_responses))
            .collect::<Result<Vec<_>, _>>()?;
        if templates.is_empty() && base_templates.is_empty() {
            return Err(incorrect(format!("rule {key} has no template")));
        }

        let Actions {
            act,
            base,
            report,
            once,
            reset,
        } = Actions::read(key, rule.action_list)?;
        if for_responses && !base.complete(&act).is_for_responses() {
            return Err(incorrect(format!(
                "rule {key} for DNS responses has an action that is for a DNS query"
            )));
        }
        Ok(Self {
            id,
            precedence,
            for_responses,
            templates,
            base_templates,
            act,
            base,
            report,
            once,
            reset,
            reported: AtomicBool::new(false),
        })
    }

    /// What becomes of a message that fits.
    fn act(&self) -> Act {
        self.base.complete(&self.act)
    }

    /// Whether the rule is for this message.
    fn fits(&self, for_responses: bool, name: &str, addresses: &[IpAddr]) -> bool {
        let base = || self.base_templates.iter();
        self.for_responses == for_responses
            && (self.templates.iter().any(|t| t.fits(name, addresses))
                || base().any(|t| t.fits(for_responses, name, addresses)))
    }

    /// Whether this message is to be reported. With `reportingOnceInd` only the first is.
    fn report_now(&self) -> bool {
        self.report && !(self.once && self.reported.swap(true, Ordering::Relaxed))
    }
}

/// The addresses of the UE in the context.
struct UeAddresses {
    v4: Option<Ipv4Addr>,
    v6: Option<(Ipv6Addr, Ipv6Addr)>,
}

impl UeAddresses {
    /// A template may name the UE address. The context is found by its own address, so
    /// another one would never match.
    fn check_source(&self, v4: Option<Ipv4Addr>, v6: Option<&str>) -> Result<(), Refused> {
        let v6 = v6.map(prefix_bounds).transpose()?;
        if v4.is_some_and(|a| Some(a) != self.v4) || v6.is_some_and(|p| Some(p) != self.v6) {
            return Err(unsupported(
                "a template for another UE address than that of the context",
            ));
        }
        Ok(())
    }
}

/// Read a `DnsContextCreateData` as a context without an owner.
pub fn read_context(body: &Value) -> Result<EasdfDnsContext, Refused> {
    let data = CreateData::deserialize(body).map_err(|e| {
        let detail = format!("DnsContextCreateData cannot be read: {e}");
        if detail.contains("missing field") {
            missing(detail)
        } else {
            incorrect(detail)
        }
    })?;
    let network = crate::data_network::DataNetwork::new(
        Some(&data.dnn),
        Some((data.s_nssai.sst, data.s_nssai.sd.as_deref())),
    )
    .ok_or_else(|| incorrect("dnn is empty, or sd is not six hexadecimal digits"))?;
    if data.ue_ipv4_addr.is_none() && data.ue_ipv6_prefix.is_none() {
        return Err(missing("ueIpv4Addr or ueIpv6Prefix is mandatory"));
    }
    let addresses = UeAddresses {
        v4: data.ue_ipv4_addr,
        v6: data
            .ue_ipv6_prefix
            .as_deref()
            .map(prefix_bounds)
            .transpose()?,
    };

    if data.dns_rules.is_empty() {
        return Err(missing("dnsRules is empty"));
    }
    if data.dns_rules.len() > MAX_RULES {
        return Err(incorrect(format!("more than {MAX_RULES} DNS rules")));
    }
    let patterns = || {
        data.dns_rules.values().flat_map(|r| {
            let query = r.dns_query_mdt_list.iter().flat_map(BTreeMap::values);
            let query = query.map(|m| &m.fqdn_pattern_list);
            let response = r.dns_rsp_mdt_list.iter().flat_map(BTreeMap::values);
            let response = response.map(|m| &m.fqdn_pattern_list);
            query.chain(response).flatten().flatten()
        })
    };
    if patterns().count() > MAX_PATTERNS
        || patterns().filter(|p| p.regex.is_some()).count() > MAX_REGEXES
    {
        return Err(incorrect(format!(
            "more than {MAX_PATTERNS} FQDN patterns, or more than {MAX_REGEXES} with a regex"
        )));
    }
    let mut rules = Vec::new();
    let mut one_time_rules = Vec::new();
    // A one-time rule is not stored (§5.2.3.2.4).
    let mut one_time_keys = BTreeSet::new();
    for (key, mut rule) in data.dns_rules {
        if let Some(id) = rule.dns_msg_id.take() {
            one_time_rules.push(one_time(&key, id, rule)?);
            one_time_keys.insert(key);
        } else {
            rules.push(Rule::read(&key, rule, &addresses)?);
        }
    }
    if rules.is_empty() {
        return Err(missing("dnsRules has only one-time rules"));
    }
    let ids: BTreeSet<&str> = rules.iter().map(|r| r.id.as_str()).collect();
    if ids.len() != rules.len() {
        return Err(incorrect("two DNS rules have the same dnsRuleId"));
    }
    // The lower value comes first (Table 6.1.6.2.4-1); equal ones keep the order of the keys.
    rules.sort_by_key(|r| r.precedence);

    match &data.notify_uri {
        Some(uri) if crate::split_uri(uri).is_none() => {
            return Err(incorrect("notifyUri cannot be read"))
        }
        None if rules.iter().any(|r| r.report) => {
            return Err(missing("notifyUri is needed for the action REPORT"))
        }
        _ => {}
    }

    // A reset is an instruction of this request and not part of the context.
    let mut stored = body.clone();
    if let Some(rules) = stored.get_mut("dnsRules").and_then(Value::as_object_mut) {
        rules.retain(|key, _| !one_time_keys.contains(key));
    }
    for action in stored
        .get_mut("dnsRules")
        .and_then(Value::as_object_mut)
        .into_iter()
        .flat_map(|rules| rules.values_mut())
        .filter_map(|rule| rule.get_mut("actionList")?.as_object_mut())
        .flat_map(|actions| actions.values_mut())
        .filter_map(Value::as_object_mut)
    {
        action.remove("resetReportingOnceInd");
    }

    let mut context = EasdfDnsContext::new("", 0, stored.to_string());
    context.notify_uri = data.notify_uri;
    // The unspecified address says that the address is not known yet: it matches no query.
    context.ue_addresses = data
        .ue_ipv4_addr
        .filter(|a| !a.is_unspecified())
        .map(IpAddr::from)
        .into_iter()
        .collect();
    if data.ue_ipv6_prefix.is_some() {
        log::debug!(
            "DNS context {}: queries from its IPv6 prefix are answered as without a context",
            context.id
        );
    }
    context.network = network;
    let rules = Arc::new(RuleSet { rules });
    context.held = HeldMessages::new(Some(rules.clone()));
    context.rules = Some(rules);
    context.one_time = one_time_rules;
    Ok(context)
}

/// The `DnsContextCreatedData` for `request`: the DNS server addresses for the UE, what it
/// needs for a protected query (`dnsSecurityInfo`), and of the features the SMF named those that are served (§6.1.8: CEASD, the action RESPOND).
pub fn created_data(request: &Value, addresses: &[IpAddr], security: &[String]) -> Value {
    let mut created = serde_json::Map::new();
    let v4 = addresses.iter().find(|a| a.is_ipv4());
    let v6 = addresses.iter().find(|a| a.is_ipv6());
    if let Some(address) = v4 {
        created.insert("easdfIpv4Addr".into(), json!(address));
    }
    if let Some(address) = v6 {
        created.insert("easdfIpv6Addr".into(), json!(address));
    }
    if !security.is_empty() {
        created.insert("dnsSecurityInfo".into(), json!(security));
    }
    if let Some(features) = request.get("supportedFeatures").and_then(Value::as_str) {
        let last = features.chars().last().and_then(|c| c.to_digit(16));
        let served = last.unwrap_or(0) & 1;
        created.insert("supportedFeatures".into(), json!(served.to_string()));
    }
    created.into()
}

impl RuleSet {
    fn first(&self, for_responses: bool, name: &str, addresses: &[IpAddr]) -> Option<usize> {
        let fits = |r: &Rule| r.fits(for_responses, name, addresses);
        self.rules.iter().position(fits)
    }

    /// What becomes of `message`.
    pub fn act_for(&self, message: &Message) -> Act {
        let rule = self.first(message.response, &message.name, &message.addresses);
        rule.map_or(Act::Default, |i| self.rules[i].act())
    }

    /// Keep what `old`, the rules these replace, has reported with `reportingOnceInd`, except
    /// for a rule that asks for one more report.
    pub fn keep_reported(&self, old: &Self) {
        for rule in self.rules.iter().filter(|r| r.once && !r.reset) {
            let before = old.rules.iter().find(|r| r.id == rule.id);
            if before.is_some_and(|r| r.reported.load(Ordering::Relaxed)) {
                rule.reported.store(true, Ordering::Relaxed);
            }
        }
    }
}

/// The rules for one query, from the query until the response has gone out.
#[derive(Debug, Clone)]
pub struct Handling {
    rules: Arc<RuleSet>,
    held: Arc<HeldMessages>,
    context: String,
    notify_uri: Option<String>,
    /// The name asked for, in lower case and without a dot at its end.
    name: String,
    /// What becomes of the query.
    act: Act,
    /// How long the query and its response have waited for the SMF.
    waited: Duration,
}

impl Handling {
    /// `None` when `context` has not the rules of TS 29.556.
    pub fn of(context: &EasdfDnsContext, name: &str) -> Option<Self> {
        let rules = context.rules.clone()?;
        let mut handling = Self {
            held: context.held.clone(),
            context: context.id.clone(),
            notify_uri: context.notify_uri.clone(),
            name: name.trim_end_matches('.').to_ascii_lowercase(),
            act: Act::Default,
            waited: Duration::ZERO,
            rules,
        };
        handling.act = handling.rules.act_for(&handling.message(None));
        Some(handling)
    }

    /// The query, or a response with these addresses.
    fn message(&self, response: Option<Vec<IpAddr>>) -> Message {
        Message {
            response: response.is_some(),
            name: self.name.clone(),
            addresses: response.unwrap_or_default(),
        }
    }

    /// What the rule says of the query; `None`: resolve it as without a rule.
    pub fn outcome(&self) -> Option<ResolveOutcome> {
        match &self.act {
            Act::Default | Act::Buffer => None,
            Act::Forward(servers, _) if servers.is_empty() => None,
            Act::Forward(servers, _) => Some(ResolveOutcome::ForwardToAny(servers.clone())),
            Act::Respond(addresses) => Some(ResolveOutcome::Resolved(addresses.clone())),
            Act::Discard => Some(ResolveOutcome::Discard),
        }
    }

    /// The ECS option for the query when it is forwarded.
    pub fn client_subnet(&self) -> Option<ClientSubnet> {
        match self.act {
            Act::Forward(_, ecs) => ecs,
            _ => None,
        }
    }

    /// Report the query, if its rule asks for it, and hold it, if its rule says so. Then
    /// `outcome` has to be asked again: `true`.
    pub async fn on_query(&mut self) -> bool {
        let report = json!({ "dnsQueryReport": { "fqdn": self.name } });
        let was = self.act.clone();
        self.act = self.apply(self.message(None), report).await;
        was == Act::Buffer
    }

    /// Apply the rules for responses to a response with `addresses` and maybe an ECS option,
    /// and report it if its rule asks for it. `false`: the UE does not get it.
    ///
    /// An answer that a rule for queries gave with RESPOND is no response from a DNS server.
    pub async fn on_response(&mut self, addresses: &[String], ecs: Option<ClientSubnet>) -> bool {
        if matches!(self.act, Act::Respond(_)) {
            return true;
        }
        let addresses: Vec<IpAddr> = addresses.iter().filter_map(|a| a.parse().ok()).collect();
        let mut report = json!({ "fqdn": self.name });
        for (member, v4) in [("easIpv4Addresses", true), ("easIpv6Addresses", false)] {
            let of_family: Vec<_> = addresses.iter().filter(|a| a.is_ipv4() == v4).collect();
            if !of_family.is_empty() {
                report[member] = json!(of_family);
            }
        }
        if let Some(ecs) = ecs {
            report["ecsOption"] = ecs.report();
        }
        let message = self.message(Some(addresses));
        let act = self.apply(message, json!({ "dnsRspReport": report })).await;
        act != Act::Discard
    }

    /// What becomes of `message`, after its report and after the SMF has decided, where the
    /// rule asks for these.
    async fn apply(&mut self, message: Message, mut report: Value) -> Act {
        let rules = self.rules.clone();
        let rule = rules.first(message.response, &message.name, &message.addresses);
        let Some(rule) = rule.and_then(|i| rules.rules.get(i)) else {
            return Act::Default;
        };
        let report_now = rule.report_now();
        let hold = (rule.act == Act::Buffer).then(|| self.held.hold(message));
        if let Some(Hold::Waiting(waiting)) = &hold {
            report["dnsMsgId"] = json!(waiting.id);
        }
        let send = async {
            if report_now {
                self.send(rule, report).await;
            }
        };
        let (act, how) = match hold {
            None => {
                send.await;
                return rule.act();
            }
            Some(Hold::Waiting(waiting)) => {
                let easdf = crate::easdf_self();
                let limit = easdf.read().map(|c| c.buffer_wait()).unwrap_or_default();
                let limit = limit.saturating_sub(self.waited);
                let since = Instant::now();
                let mut wait = std::pin::pin!(waiting.wait(limit));
                // The SMF can decide before it has answered the report.
                let end = tokio::select! {
                    end = &mut wait => end,
                    () = send => wait.await,
                };
                self.waited += since.elapsed();
                match end {
                    End::Instructed((act, rules)) => {
                        self.rules = rules;
                        (act, "instructed")
                    }
                    End::Ended => (Act::Discard, "context_gone"),
                    End::Late => (Act::Default, "late"),
                }
            }
            Some(Hold::Now((act, rules))) => {
                send.await;
                self.rules = rules;
                (act, "instructed")
            }
            Some(Hold::Ended) => (Act::Discard, "context_gone"),
            Some(Hold::Full) => {
                send.await;
                (Act::Default, "limit")
            }
        };
        metrics::HELD_MESSAGES.inc(&[how]);
        act
    }

    async fn send(&self, rule: &Rule, mut report: Value) {
        let Some(uri) = &self.notify_uri else {
            return;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        report["timestamp"] = json!(nextgcore_sbi::datetime::epoch_to_rfc3339(now.as_secs()));
        // A string in the rule and a Uint32 in the report: only a number can be repeated.
        if let Ok(id) = rule.id.parse::<u32>() {
            report["dnsRuleId"] = json!(id);
        }
        let body = json!({ "eventreportList": [report] });
        crate::dns_report::send(uri, &self.context, body).await;
    }
}

#[cfg(test)]
#[path = "dns_rules_tests.rs"]
mod tests;
