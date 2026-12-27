//! Which subscribers an NF serves (#3511): the SUPI and GPSI ranges and the Routing
//! Indicators in the `ausfInfo`, `udmInfo` or `udrInfo` of its profile (TS 29.510 §6.1.6.2.6
//! to §6.1.6.2.10). The NRF compares them in a discovery, and an NF that selects a producer by
//! itself compares them the same way. [`ServedSubscribers`] is the setting of the producer.

use std::collections::HashMap;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::client::InstanceFilter;
use crate::context::NfInstance;
use crate::delegated::{Factor, Wanted};
use crate::types::NfType;

/// A `GroupId` (TS 29.571 Table 5.3.2-1): Group Service Identifier, MCC, MNC and Local Group
/// ID (TS 23.003 §19.9).
pub fn is_group_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split('-').collect();
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    matches!(parts[..], [service, mcc, mnc, local]
        if service.len() == 8 && hex(service)
            && mcc.len() == 3 && digits(mcc)
            && matches!(mnc.len(), 2 | 3) && digits(mnc)
            && matches!(local.len(), 2..=20) && local.len() % 2 == 0 && hex(local))
}

/// The entries of the list `name` of `v`. An empty list counts as absent (`minItems: 1`).
pub fn list<'a>(v: &'a Value, name: &str) -> Option<&'a Vec<Value>> {
    v.get(name)?.as_array().filter(|l| !l.is_empty())
}

/// The `name` data of a profile: the single attribute (`smfInfo`) and each entry of the
/// map (`smfInfoList`).
pub fn infos<'a>(profile: &'a Value, name: &str) -> Vec<&'a Value> {
    let map = profile
        .get(format!("{name}List"))
        .and_then(Value::as_object);
    let entries = map.into_iter().flat_map(Map::values);
    profile.get(name).into_iter().chain(entries).collect()
}

/// The data of a profile that says which subscribers the NF serves, by the NF type:
/// `udmInfo` and `udmInfoList` of a UDM, and so on.
pub fn subscriber_infos(profile: &Value) -> Vec<&Value> {
    infos(profile, &subscriber_info_name(profile))
}

fn subscriber_info_name(profile: &Value) -> String {
    let nf_type = profile.get("nfType").and_then(Value::as_str);
    let mut name: String = nf_type
        .unwrap_or_default()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    name.push_str("Info");
    name
}

/// The subscription data of a UDR, a `DataSetId` (TS 29.510 Table 6.1.6.3.8-1).
pub const SUBSCRIPTION_DATA: &str = "SUBSCRIPTION";
/// The policy data of UEs, a `DataSetId`.
pub const UE_POLICY_DATA: &str = "P_UE";

/// Whether a UDR has the data set `wanted`, by `info`, one entry of its `udrInfo`: it names
/// this one or the whole that this one is a part of. "If not provided, the UDR supports all
/// data sets" (TS 29.510 Table 6.1.6.2.6-1).
pub fn has_data_set(info: &Value, wanted: &str) -> bool {
    let whole = match wanted.split_once('_') {
        Some(("A", _)) => "APPLICATION",
        Some(("P", _)) => "POLICY",
        _ => wanted,
    };
    list(info, "supportedDataSets")
        .is_none_or(|sets| sets.iter().any(|set| set == wanted || set == whole))
}

/// The attributes with the SUPI ranges, and those with the GPSI ranges. The CHF names
/// its own differently (TS 29.510 Table 6.1.6.2.32-1).
pub const SUPI_RANGES: [&str; 2] = ["supiRanges", "supiRangeList"];
pub const GPSI_RANGES: [&str; 2] = ["gpsiRanges", "gpsiRangeList"];

/// Every list of SUPI or GPSI ranges in the profile's subscriber data, with its JSON
/// Pointer.
pub fn range_lists(profile: &Value) -> Vec<(String, &Vec<Value>)> {
    let mut lists = Vec::new();
    for (at, info) in infos_at(profile, &subscriber_info_name(profile)) {
        for ranges in SUPI_RANGES.iter().chain(&GPSI_RANGES) {
            if let Some(l) = list(info, ranges) {
                lists.push((format!("{at}/{ranges}"), l));
            }
        }
    }
    lists
}

/// As [`infos`], each with its JSON Pointer.
pub fn infos_at<'a>(profile: &'a Value, name: &str) -> Vec<(String, &'a Value)> {
    let single = profile.get(name).map(|info| (format!("/{name}"), info));
    let map = profile
        .get(format!("{name}List"))
        .and_then(Value::as_object);
    let entries = map.into_iter().flatten().map(|(key, info)| {
        let key = key.replace('~', "~0").replace('/', "~1");
        (format!("/{name}List/{key}"), info)
    });
    single.into_iter().chain(entries).collect()
}

/// Of `profile` what [`Subscriber::is_served_by`] reads, for [`NfInstance::subscriber_info`].
/// `None` when it says nothing about subscribers.
pub fn of_profile(profile: &Value) -> Option<Value> {
    let name = subscriber_info_name(profile);
    let names = [format!("{name}List"), name];
    let of: Map<String, Value> = names
        .into_iter()
        .filter_map(|name| Some((name.clone(), profile.get(&name)?.clone())))
        .collect();
    if of.is_empty() {
        return None;
    }
    let mut of = Value::Object(of);
    of["nfType"] = profile["nfType"].clone();
    Some(of)
}

/// The Routing Indicator of a SUCI, `suci-0-<mcc>-<mnc>-<routing indicator>-...` or
/// `suci-<type>-<home network>-<routing indicator>-<scheme>-<key>-<output>` (TS 29.571
/// `SupiOrSuci`). The home network of the second form can have a `-`.
fn routing_indicator_of(suci: &str) -> Option<&str> {
    let parts: Vec<&str> = suci.split('-').collect();
    let is_one = |at: usize| {
        let part = |at: usize| parts.get(at).copied().unwrap_or_default();
        is_routing_indicator(part(at)) && part(at + 1).len() == 1 && is_number(part(at + 2))
    };
    let at = match *parts.get(1)? {
        "0" => Some(4).filter(|at| is_one(*at)),
        _ => (3..parts.len()).find(|at| is_one(*at)),
    };
    parts.get(at?).copied()
}

/// Whom a producer is looked for. An attribute that is `None` is not compared.
///
/// Not `Debug`: a subscriber's identity goes into no log.
#[derive(Clone, Copy, Default)]
pub struct Subscriber<'a> {
    pub supi: Option<&'a str>,
    pub gpsi: Option<&'a str>,
    /// The Routing Indicator of the SUCI (TS 23.003 §2.2B).
    pub routing_indicator: Option<&'a str>,
    /// The `DataSetId` of what a UDR has to have of the subscriber ([`has_data_set`]).
    pub data_set: Option<&'a str>,
}

impl<'a> Subscriber<'a> {
    /// The one that `ue_id` names, a SUPI, a GPSI or a SUCI as in the path of a request. Of a
    /// SUCI only the Routing Indicator is known. Any other text names nobody.
    pub fn named(ue_id: &'a str) -> Self {
        let mut named = Self::default();
        match ue_id.split_once('-').map(|(kind, _)| kind) {
            Some("imsi" | "nai" | "gci" | "gli") => named.supi = Some(ue_id),
            Some("msisdn" | "extid") => named.gpsi = Some(ue_id),
            Some("suci") => named.routing_indicator = routing_indicator_of(ue_id),
            _ => {}
        }
        named
    }

    /// For the choice of a UDM: with the default Routing Indicator it can be any (TS 23.501
    /// §6.3.8). The default is "0" (TS 23.003 §2.2B).
    pub fn at_a_udm(mut self) -> Self {
        self.routing_indicator = self.routing_indicator.filter(|v| *v != "0");
        self
    }

    /// Of `ausfs`, in their order, the one for the subscriber. With the default Routing
    /// Indicator it is one that names this value, else any (TS 23.501 §6.3.4).
    pub fn ausf_of<'n>(&self, ausfs: &'n [NfInstance]) -> Option<&'n NfInstance> {
        let any = self.at_a_udm();
        let mut serving = ausfs.iter().filter(|ausf| any.is_served_at(ausf));
        let names_the_default = |ausf: &&NfInstance| {
            let infos = ausf.subscriber_info.iter().flat_map(subscriber_infos);
            infos
                .filter_map(|info| list(info, "routingIndicators"))
                .any(|named| named.iter().any(|v| v == "0"))
        };
        if self.routing_indicator == Some("0") {
            let named = serving.clone().find(names_the_default);
            return named.or_else(|| serving.next());
        }
        serving.next()
    }

    /// Whether `nf`, found by a discovery, serves the subscriber.
    pub fn is_served_at(&self, nf: &NfInstance) -> bool {
        let info = nf.subscriber_info.as_ref();
        info.is_none_or(|info| self.is_served_by(info))
    }

    /// `wanted`, for the subscriber.
    pub fn add_to(&self, wanted: Wanted) -> Wanted {
        [
            (Factor::DataSet, self.data_set),
            (Factor::RoutingIndicator, self.routing_indicator),
            (Factor::Supi, self.supi),
            (Factor::Gpsi, self.gpsi),
        ]
        .into_iter()
        .fold(wanted, |wanted, (factor, value)| {
            wanted.with(factor, value.unwrap_or_default())
        })
    }

    /// For [`crate::client::SbiClient::with_failover_among`]: the instances that serve the
    /// subscriber.
    pub fn instances(&self) -> InstanceFilter {
        let owned = |v: Option<&str>| v.map(str::to_string);
        let (supi, gpsi) = (owned(self.supi), owned(self.gpsi));
        let routing_indicator = owned(self.routing_indicator);
        let data_set = owned(self.data_set);
        Arc::new(move |nf| {
            let subscriber = Subscriber {
                supi: supi.as_deref(),
                gpsi: gpsi.as_deref(),
                routing_indicator: routing_indicator.as_deref(),
                data_set: data_set.as_deref(),
            };
            subscriber.is_served_at(nf)
        })
    }

    /// Whether the NF of `profile` serves the subscriber: one entry of its subscriber data
    /// covers it in all that is asked for (TS 29.510 Table 6.2.3.2.3.1-1). A profile without
    /// such data serves everybody.
    pub fn is_served_by(&self, profile: &Value) -> bool {
        // R32 on #1957: one over the limit is excluded rather than compiled.
        if (self.supi.is_some() || self.gpsi.is_some()) && too_many_range_patterns(profile) {
            return false;
        }
        let infos = subscriber_infos(profile);
        infos.is_empty() || infos.iter().any(|info| self.is_in(info))
    }

    /// Whether `info`, one entry of an NF's subscriber data, covers the subscriber.
    ///
    /// **An entry that declares no ranges covers everybody.** A deployment with one instance
    /// normally declares nothing, so failing closed here would turn the first query with a
    /// SUPI into an outage rather than a refinement. One that does declare ranges, but none
    /// covering the subscriber, does not cover it: that is the point of the comparison.
    pub fn is_in(&self, info: &Value) -> bool {
        // Each is `^[0-9]{1,4}$`; every digit counts, "012" is not "12" (TS 23.003 §2.2B).
        let routing_indicator = |wanted: &str| {
            list(info, "routingIndicators")
                .is_none_or(|l| l.iter().filter_map(Value::as_str).any(|v| v == wanted))
        };
        self.supi.is_none_or(|id| in_ranges(info, id, SUPI_RANGES))
            && self.gpsi.is_none_or(|id| in_ranges(info, id, GPSI_RANGES))
            && self.routing_indicator.is_none_or(routing_indicator)
            && self
                .data_set
                .is_none_or(|wanted| has_data_set(info, wanted))
    }
}

/// The ranges that `info` has under `names`.
fn ranges_of<'a>(info: &'a Value, names: [&str; 2]) -> Vec<&'a Value> {
    let lists = names.iter().filter_map(|name| list(info, name));
    lists.flatten().collect()
}

/// The `groupId` of `info` when it has no ranges under `names` ([`SUPI_RANGES`] or
/// [`GPSI_RANGES`]): "the SUPIs served by this UDM instance are determined by the NRF" then
/// (TS 29.510 Table 6.1.6.2.7-1 NOTE 1).
pub fn group_without_ranges<'a>(info: &'a Value, names: [&str; 2]) -> Option<&'a str> {
    let group = info.get("groupId")?.as_str()?;
    ranges_of(info, names).is_empty().then_some(group)
}

/// Whether the ranges that `info` has under `names` cover `id`. One that has none covers
/// everybody; the others only whom a range names (NOTE 1 of the tables).
///
/// `start` and `end` are for a numeric range, "e.g., IMSI ranges" (TS 29.510 Table
/// 6.1.6.2.9-1): only a `pattern` has a NAI or an External Identifier (#3540).
fn in_ranges(info: &Value, id: &str, names: [&str; 2]) -> bool {
    let ranges = ranges_of(info, names);
    let digits = identity_digits(id);
    ranges.is_empty()
        || ranges.into_iter().any(|range| {
            identity_in_pattern(id, range)
                .or_else(|| identity_in_range(digits?, range))
                .unwrap_or(false)
        })
}

/// Whether `id` is no number, and `info` has only ranges of numbers under `names`: then they
/// do not have it, and say nothing of it either.
pub(crate) fn only_numbers_for(info: &Value, id: &str, names: [&str; 2]) -> bool {
    let ranges = ranges_of(info, names);
    identity_digits(id).is_none() && ranges.iter().all(|range| range.get("pattern").is_none())
}

/// The number of an identity that is one: `imsi-001010000000001`, `msisdn-14155550100`, or the
/// digits alone. `None` for any other, also for `nai-001010000000001@example.com`.
fn identity_digits(id: &str) -> Option<&str> {
    let kinds = ["imsi-", "msisdn-"];
    let number = kinds.iter().find_map(|kind| id.strip_prefix(kind));
    Some(number.unwrap_or(id)).filter(|number| is_number(number))
}

/// Whether `digits` falls inside one `SupiRange`/`IdentityRange`
/// (TS29510_Nnrf_NFManagement.yaml SupiRange: `oneOf [{start,end}, {pattern}]`).
///
/// Comparison is NUMERIC, not lexical: both bounds are constrained to
/// `^[0-9]+$` precisely so they denote numbers, and `"100" < "99"` as strings
/// would silently mis-bucket subscribers. Identities exceeding u128 are
/// compared by (length, lexical) order, which is equivalent for digit strings.
///
/// The `pattern` alternative is [`identity_in_pattern`]'s; this returns `None`
/// for it (and for a range whose bounds are not digit strings).
fn identity_in_range(digits: &str, range: &Value) -> Option<bool> {
    let start = range.get("start").and_then(|v| v.as_str())?;
    let end = range.get("end").and_then(|v| v.as_str())?;
    if !start.bytes().all(|b| b.is_ascii_digit()) || !end.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let cmp = |a: &str, b: &str| {
        let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
        a.len().cmp(&b.len()).then_with(|| a.cmp(b))
    };
    Some(cmp(digits, start).is_ge() && cmp(digits, end).is_le())
}

/// Longest `SupiRange`/`IdentityRange` `pattern` that is compiled (#1879).
/// TS 29.510 sets no limit; real patterns are a PLMN prefix and a digit class.
pub const MAX_RANGE_PATTERN_LEN: usize = 512;
/// Most `pattern` ranges one profile may declare across all its SUPI and GPSI
/// ranges (R32 on #1957 M1): the NRF refuses more at NFRegister/NFUpdate
/// (400), and a profile over it is excluded rather than compiled. Real profiles declare a
/// handful.
pub const MAX_RANGE_PATTERNS_PER_PROFILE: usize = 64;

/// Whether the profile declares more patterns than [`MAX_RANGE_PATTERNS_PER_PROFILE`].
pub fn too_many_range_patterns(profile: &Value) -> bool {
    let lists = range_lists(profile);
    let ranges = lists.iter().flat_map(|(_, ranges)| ranges.iter());
    ranges.filter(|r| r.get("pattern").is_some()).count() > MAX_RANGE_PATTERNS_PER_PROFILE
}

/// Compiled-program and lazy-DFA budgets per pattern, so one registered profile
/// cannot make every selection that reaches it expensive (#1879).
const RANGE_PATTERN_SIZE_LIMIT: usize = 256 * 1024;
/// Patterns kept compiled; the cache is cleared rather than grown past this.
const RANGE_PATTERN_CACHE_CAP: usize = 1024;

/// A range `pattern` compiled for a full match, or `None` when it cannot be
/// evaluated faithfully: too long, beyond the size budgets, or using ECMA-262
/// syntax the linear-time engine does not have (backreferences, lookaround).
///
/// TS 29.510 §6.1.6.2.9 / §6.1.6.2.10: the pattern is "a regular expression
/// according to the ECMA-262 dialect", and an identity is in the range "if and
/// only if the SUPI \[GPSI\] string fully matches" it, hence `^(?:...)$`. The
/// engine is the `regex` crate in byte mode without Unicode, so `\d`, `\w` and
/// `\s` are ASCII classes as in ECMA-262 (without the `u` flag), and matching
/// is linear in the identity's length whatever the pattern: no catastrophic
/// backtracking for a peer to trigger.
pub fn range_pattern(pattern: &str) -> Option<std::sync::Arc<regex::bytes::Regex>> {
    use std::sync::{Arc, Mutex, OnceLock};
    type Cache = HashMap<String, Option<Arc<regex::bytes::Regex>>>;
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    if pattern.len() > MAX_RANGE_PATTERN_LEN {
        return None;
    }
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(hit) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(pattern) {
        return hit.clone();
    }
    // R32 on #1957 M1: compiled OUTSIDE the lock, so one slow compile never
    // serialises other discoveries behind it.
    let build = |re: &str| {
        regex::bytes::RegexBuilder::new(re)
            .unicode(false)
            .size_limit(RANGE_PATTERN_SIZE_LIMIT)
            .dfa_size_limit(RANGE_PATTERN_SIZE_LIMIT)
            .nest_limit(32)
            .build()
    };
    // R32 on #1957: the pattern must parse ON ITS OWN first. An unbalanced
    // `)` would otherwise close the `^(?:` wrap early (`imsi-001)|(?:` became
    // `^(?:imsi-001)|(?:)$`, matching every identity); ECMA-262 rejects such a
    // pattern too. A pattern that parses alone is balanced, so wrapping it
    // cannot change its grouping.
    let compiled = build(pattern)
        .and_then(|_| build(&format!("^(?:{pattern})$")))
        .map_err(|e| {
            // debug, not warn: the pattern is whatever a registrant sent.
            log::debug!("Range pattern {pattern:?} is not evaluated: {e}");
        })
        .ok()
        .map(Arc::new);
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= RANGE_PATTERN_CACHE_CAP {
        cache.clear();
    }
    cache.insert(pattern.to_string(), compiled.clone());
    compiled
}

/// Whether the full identity string `id` (`imsi-...`, `msisdn-...`, `nai-...`)
/// is in a `pattern` range (#1879): `None` when `range` is not the pattern form.
/// A pattern that cannot be evaluated is `Some(false)`: it excludes the
/// candidate rather than letting it serve identities it may not own, since
/// serving one tenant's SUPI from another tenant's UDM is the failure this
/// filter exists to prevent.
fn identity_in_pattern(id: &str, range: &Value) -> Option<bool> {
    let pattern = range.get("pattern").and_then(|v| v.as_str())?;
    Some(range_pattern(pattern).is_some_and(|re| re.is_match(id.as_bytes())))
}

/// The setting `served_subscribers` of an AUSF, a UDM or a UDR: what its profile says about
/// the subscribers it serves. What is not given is not restricted.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedSubscribers {
    supi_ranges: Option<Vec<ServedRange>>,
    gpsi_ranges: Option<Vec<ServedRange>>,
    routing_indicators: Option<Vec<String>>,
    group_id: Option<String>,
    any_ue: Option<bool>,
}

/// One range: `start` and `end`, or a `pattern` (TS 29.510 §6.1.6.2.9).
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServedRange {
    start: Option<String>,
    end: Option<String>,
    pattern: Option<String>,
}

impl ServedSubscribers {
    /// The `ausfInfo`, `udmInfo` or `udrInfo` of an NF of type `nf`; `None` when nothing is
    /// set. An error says which part of the setting is wrong.
    pub fn info(&self, nf: NfType) -> Result<Option<Value>, String> {
        let not_for = |given: bool, name: &str| match given {
            true => Err(format!("{name}: the {} profile has none", nf.to_str())),
            false => Ok(()),
        };
        // TS 29.510 Tables 6.1.6.2.6-1 and 6.1.6.2.8-1.
        not_for(
            nf == NfType::Ausf && self.gpsi_ranges.is_some(),
            "gpsi_ranges",
        )?;
        let of_a_udr = nf == NfType::Udr && self.routing_indicators.is_some();
        not_for(of_a_udr, "routing_indicators")?;
        not_for(nf != NfType::Udr && self.any_ue.is_some(), "any_ue")?;

        let mut info = Map::new();
        let lists = [
            ("supi_ranges", "supiRanges", &self.supi_ranges),
            ("gpsi_ranges", "gpsiRanges", &self.gpsi_ranges),
        ];
        let mut patterns = 0;
        for (name, attribute, ranges) in lists {
            let Some(ranges) = ranges else { continue };
            not_empty(name, ranges.len())?;
            let range = |(at, r): (usize, &ServedRange)| {
                r.checked().map_err(|why| format!("{name}[{at}]: {why}"))
            };
            let checked: Result<Vec<Value>, String> =
                ranges.iter().enumerate().map(range).collect();
            info.insert(attribute.to_string(), checked?.into());
            patterns += ranges.iter().filter(|r| r.pattern.is_some()).count();
        }
        if patterns > MAX_RANGE_PATTERNS_PER_PROFILE {
            return Err(format!(
                "{patterns} patterns, at most {MAX_RANGE_PATTERNS_PER_PROFILE} are possible"
            ));
        }
        if let Some(indicators) = &self.routing_indicators {
            not_empty("routing_indicators", indicators.len())?;
            if let Some(wrong) = indicators.iter().find(|v| !is_routing_indicator(v)) {
                return Err(format!(
                    "routing_indicators: {wrong:?} is not 1 to 4 digits"
                ));
            }
            info.insert("routingIndicators".to_string(), json!(indicators));
        }
        if let Some(group) = &self.group_id {
            if group.trim().is_empty() {
                return Err("group_id: is empty".to_string());
            }
            info.insert("groupId".to_string(), json!(group));
        }
        // Absent is false.
        if self.any_ue == Some(true) {
            info.insert("anyUeInd".to_string(), json!(true));
        }
        Ok((!info.is_empty()).then_some(Value::Object(info)))
    }
}

/// `minItems: 1`. An empty list could be meant as "nobody", and the profile cannot say that.
fn not_empty(name: &str, len: usize) -> Result<(), String> {
    match len {
        0 => Err(format!("{name}: is empty; leave it out to serve all")),
        _ => Ok(()),
    }
}

/// Whether `v` is a Routing Indicator, 1 to 4 digits (TS 23.003 §2.2B).
pub fn is_routing_indicator(v: &str) -> bool {
    v.len() <= 4 && is_number(v)
}

fn is_number(v: &str) -> bool {
    !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())
}

impl ServedRange {
    fn checked(&self) -> Result<Value, String> {
        match (&self.start, &self.end, &self.pattern) {
            (Some(start), Some(end), None) => {
                if !is_number(start) || !is_number(end) {
                    return Err("start and end are digits only, without \"imsi-\"".to_string());
                }
                let range = json!({ "start": start, "end": end });
                match identity_in_range(start, &range) {
                    Some(true) => Ok(range),
                    _ => Err("start is after end".to_string()),
                }
            }
            (None, None, Some(pattern)) => match range_pattern(pattern) {
                Some(_) => Ok(json!({ "pattern": pattern })),
                None => Err(format!(
                    "the pattern cannot be used: no valid expression, longer than \
                     {MAX_RANGE_PATTERN_LEN} characters, or with a look-around or a back-reference"
                )),
            },
            _ => Err("either start and end, or pattern".to_string()),
        }
    }
}

/// `profile` with the `info` of [`ServedSubscribers::info`], as `ausfInfo` of an AUSF.
pub fn with_info(mut profile: Value, info: Option<Value>) -> Value {
    if let Some(info) = info {
        let name = subscriber_info_name(&profile);
        profile[name] = info;
    }
    profile
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_id_is_as_ts_23_003_has_it_2833() {
        for id in [
            "0000000a-001-01-0A",
            "FFFFFFFF-310-410-00112233445566778899",
        ] {
            assert!(is_group_id(id), "{id}");
        }
        for id in [
            "",
            "group-1",
            "0000000-001-01-0A",
            "0000000g-001-01-0A",
            "0000000a-01-01-0A",
            "0000000a-001-1-0A",
            "0000000a-001-0a-0A",
            "0000000a-001-01-",
            "0000000a-001-01-0",
            "0000000a-001-01-0A1",
            "0000000a-001-01-0g",
            "0000000a-001-01-0011223344556677889900",
            "0000000a-001-01-0A-0A",
        ] {
            assert!(!is_group_id(id), "{id}");
        }
    }

    #[test]
    fn test_identity_range_numeric_not_lexical() {
        // The trap this guards: as STRINGS "100" < "99", so a lexical compare
        // would place 100 outside {99..101}. Both bounds are ^[0-9]+$ precisely
        // because they denote numbers.
        let range = json!({"start": "99", "end": "101"});
        assert_eq!(identity_in_range("100", &range), Some(true));
        assert_eq!(identity_in_range("98", &range), Some(false));
        assert_eq!(identity_in_range("102", &range), Some(false));
        // Inclusive at both bounds.
        assert_eq!(identity_in_range("99", &range), Some(true));
        assert_eq!(identity_in_range("101", &range), Some(true));
        // Leading zeros do not change the value.
        let padded = json!({"start": "0099", "end": "0101"});
        assert_eq!(identity_in_range("00100", &padded), Some(true));
        // A pattern-only range is not evaluatable => None, never a false verdict.
        assert_eq!(identity_in_range("100", &json!({"pattern": "^1.*$"})), None);
        // Identities far beyond u128 still order correctly (length, then lexical).
        let big = json!({
            "start": "100000000000000000000000000000000000000000",
            "end":   "300000000000000000000000000000000000000000"
        });
        assert_eq!(
            identity_in_range("200000000000000000000000000000000000000000", &big),
            Some(true)
        );
        assert_eq!(
            identity_in_range("400000000000000000000000000000000000000000", &big),
            Some(false)
        );
    }

    /// #1879: the `pattern` form matches the WHOLE identity string as an
    /// ECMA-262 expression; anything it cannot evaluate faithfully is a
    /// non-match, never "serves everyone".
    /// REVERT-VERIFIED: with the `^(?:...)$` anchoring dropped the partial
    /// matches ("imsi-0010" inside a longer SUPI) are accepted; with
    /// `identity_in_pattern` returning `None` every assertion on a pattern
    /// range fails.
    #[test]
    fn a_pattern_range_is_a_full_ecma_match_1879() {
        let p = |pattern: &str| json!({ "pattern": pattern });
        let tenant_a = p("imsi-00101[0-9]{10}");
        assert_eq!(
            identity_in_pattern("imsi-001010000000001", &tenant_a),
            Some(true)
        );
        assert_eq!(
            identity_in_pattern("imsi-001020000000001", &tenant_a),
            Some(false)
        );
        // A full match: neither a prefix nor a substring is enough.
        assert_eq!(
            identity_in_pattern("imsi-0010100000000012", &tenant_a),
            Some(false)
        );
        assert_eq!(
            identity_in_pattern("imsi-00101", &p("imsi-0010")),
            Some(false)
        );
        // ECMA-262 classes are ASCII without the u flag.
        assert_eq!(
            identity_in_pattern("msisdn-4915112345", &p(r"msisdn-49\d+")),
            Some(true)
        );
        assert_eq!(
            identity_in_pattern("msisdn-49\u{0663}", &p(r"msisdn-49\d+")),
            Some(false)
        );
        // Alternation is grouped, so the anchors bind both arms.
        let either = p("imsi-001.*|imsi-002.*");
        assert_eq!(identity_in_pattern("imsi-0021", &either), Some(true));
        assert_eq!(identity_in_pattern("xx-imsi-0021", &either), Some(false));
        // Not the pattern form.
        assert_eq!(
            identity_in_pattern("imsi-1", &json!({"start": "1", "end": "2"})),
            None
        );
        // Unevaluatable: a backreference, lookahead, invalid, oversize or
        // over-budget pattern is a non-match, each against an identity it
        // WOULD match if it were evaluated.
        let long = "a".repeat(MAX_RANGE_PATTERN_LEN + 1);
        for (bad, id) in [
            (r"(a)\1", "aa"),
            ("imsi-(?=001).*", "imsi-001"),
            ("(", "("),
            (long.as_str(), long.as_str()),
            ("(?:[0-9]{1,1000}){1,1000}", "1"),
        ] {
            assert_eq!(identity_in_pattern(id, &p(bad)), Some(false), "{bad}");
        }
        // R32 on #1957: an unbalanced `)` cannot escape the full-match wrap.
        // REVERT-VERIFIED: with the bare-pattern parse removed this matches
        // every identity (`^(?:imsi-001)|(?:)$`).
        assert_eq!(
            identity_in_pattern("imsi-999990000000001", &p("imsi-001)|(?:")),
            Some(false)
        );
        assert_eq!(
            identity_in_pattern("imsi-001", &p("imsi-001)|(?:")),
            Some(false)
        );
        // The same shapes within budget do match, so the refusals above are the
        // budget's and not the identity's.
        assert_eq!(
            identity_in_pattern("1", &p("(?:[0-9]{1,10}){1,10}")),
            Some(true)
        );
        assert_eq!(identity_in_pattern("aaa", &p(&"a".repeat(3))), Some(true));
    }

    #[test]
    fn test_identity_digits_strips_scheme_prefix() {
        assert_eq!(
            identity_digits("imsi-001010000000001"),
            Some("001010000000001")
        );
        assert_eq!(identity_digits("msisdn-14155550100"), Some("14155550100"));
        // Bare digits (no prefix) are accepted as-is.
        assert_eq!(identity_digits("001010000000001"), Some("001010000000001"));
        for no_number in [
            "nai-user@example.com",
            "nai-001010000000001@example.com",
            "extid-14155550100@example.com",
            "imsi-00101000000000x",
            "imsi-",
            "",
        ] {
            assert_eq!(identity_digits(no_number), None, "{no_number}");
        }
    }

    /// #3540: `start` and `end` name numbers, so a NAI or an External Identifier is in none of
    /// them, whatever digits it has. A `pattern` names any identity.
    #[test]
    fn only_a_pattern_has_an_identity_that_is_no_number_3540() {
        let digits = json!({"start": "001010000000000", "end": "001010000000999"});
        let numbers = json!({"start": "4915100", "end": "4915199"});
        let of_a_domain = json!({"pattern": "^(nai|extid)-.+@a\\.example$"});
        let letters = json!({"start": "a", "end": "z"});
        // Whether it is served with digits, with a pattern, and with both.
        for (id, expected) in [
            ("imsi-001010000000001", [true, false, true]),
            ("imsi-001010000001000", [false, false, false]),
            ("nai-u@a.example", [false, true, true]),
            ("nai-001010000000001@a.example", [false, true, true]),
            ("nai-001010000000001@b.example", [false, false, false]),
            ("gci-001010000000001", [false, false, false]),
            ("msisdn-4915150", [true, false, true]),
            ("extid-u@a.example", [false, true, true]),
            ("extid-4915150@b.example", [false, false, false]),
        ] {
            let subscriber = Subscriber::named(id);
            for (names, range) in [(SUPI_RANGES, &digits), (GPSI_RANGES, &numbers)] {
                let is_supi = names == SUPI_RANGES;
                if subscriber.supi.is_some() != is_supi {
                    continue;
                }
                for name in names {
                    let with = |ranges: Value| subscriber.is_in(&json!({ name: ranges }));
                    let got = [
                        with(json!([range])),
                        with(json!([of_a_domain])),
                        with(json!([range, of_a_domain])),
                    ];
                    assert_eq!(got, expected, "{id} {name}");
                    // Bounds that are no numbers have nobody, as a pattern that cannot be read.
                    assert!(!with(json!([letters])), "{id}");
                    assert!(!with(json!([{"start": "1"}])), "{id}");
                    assert!(with(json!([])), "{id}");
                }
                assert!(subscriber.is_in(&json!({"groupId": "g"})), "{id}");
            }
        }
    }

    /// #3528: a group says whom an NF serves where the profile has no ranges for the identity.
    #[test]
    fn a_group_stands_for_the_ranges_that_are_absent_3528() {
        let ranges = json!([{"pattern": "x"}]);
        for (info, supi, gpsi) in [
            (json!({"groupId": "g"}), Some("g"), Some("g")),
            (
                json!({"groupId": "g", "supiRanges": ranges}),
                None,
                Some("g"),
            ),
            (
                json!({"groupId": "g", "gpsiRangeList": ranges}),
                Some("g"),
                None,
            ),
            (
                json!({"groupId": "g", "supiRanges": []}),
                Some("g"),
                Some("g"),
            ),
            (json!({"supiRanges": ranges}), None, None),
        ] {
            assert_eq!(group_without_ranges(&info, SUPI_RANGES), supi, "{info}");
            assert_eq!(group_without_ranges(&info, GPSI_RANGES), gpsi, "{info}");
        }
    }

    fn of(supi: &str) -> Subscriber<'_> {
        Subscriber {
            supi: Some(supi),
            ..Default::default()
        }
    }

    #[test]
    fn a_profile_serves_the_subscribers_that_one_entry_covers_3511() {
        let ranges = |start: &str, end: &str| json!([{ "start": start, "end": end }]);
        let two = json!({"nfType": "UDM", "udmInfoList": {
            "a": {"supiRanges": ranges("999700000000000", "999700000000999"),
                  "routingIndicators": ["12"]},
            "b": {"supiRanges": [{"pattern": "^nai-.+@b\\.example$"}],
                  "gpsiRanges": ranges("4915100", "4915199"),
                  "routingIndicators": ["0012", "7"]},
        }});
        assert!(of("imsi-999700000000999").is_served_by(&two));
        assert!(!of("imsi-999700000001000").is_served_by(&two));
        assert!(of("nai-u@b.example").is_served_by(&two));
        let only = |ranges: Value| json!({"nfType": "UDM", "udmInfo": {"supiRanges": ranges}});
        let b = only(json!([{"pattern": "^nai-.+@b\\.example$"}]));
        assert!(!of("nai-u@c.example").is_served_by(&b));
        let digits = only(ranges("1", "2"));
        assert!(!of("nai-u@c.example").is_served_by(&digits));

        let with_ri = |supi, ri| Subscriber {
            supi: Some(supi),
            routing_indicator: Some(ri),
            ..Default::default()
        };
        assert!(with_ri("imsi-999700000000001", "12").is_served_by(&two));
        assert!(!with_ri("imsi-999700000000001", "0012").is_served_by(&two));
        assert!(
            !with_ri("imsi-999700000000001", "7").is_served_by(&two),
            "the Routing Indicator of the other entry"
        );
        let gpsi = Subscriber {
            gpsi: Some("msisdn-4915200"),
            ..Default::default()
        };
        assert!(gpsi.is_served_by(&two), "entry a says nothing of GPSIs");

        // Nothing is said: everybody is served.
        for profile in [
            json!({"nfType": "UDM"}),
            json!({"nfType": "UDM", "udmInfo": {"groupId": "g"}}),
            json!({"nfType": "UDM", "udmInfo": {"supiRanges": []}}),
            // Not the data of this NF type.
            json!({"nfType": "UDM", "ausfInfo": {"supiRanges": ranges("1", "2")}}),
        ] {
            assert!(with_ri("imsi-1", "9").is_served_by(&profile), "{profile}");
        }

        let patterns = vec![json!({"pattern": "imsi-.*"}); MAX_RANGE_PATTERNS_PER_PROFILE + 1];
        let many = json!({"nfType": "AUSF", "ausfInfo": {"supiRanges": patterns}});
        assert!(!of("imsi-1").is_served_by(&many));
        assert!(Subscriber::default().is_served_by(&many));
    }

    fn info(nf: NfType, setting: Value) -> Result<Option<Value>, String> {
        let setting: ServedSubscribers =
            serde_json::from_value(setting).map_err(|e| format!("not read: {e}"))?;
        setting.info(nf)
    }

    #[test]
    fn the_setting_becomes_the_info_of_the_profile_3511() {
        let ranges = json!([{"start": "001010000000000", "end": "001010000000999"},
                            {"pattern": "^imsi-00102[0-9]{10}$"}]);
        let setting = json!({"supi_ranges": ranges, "gpsi_ranges": [{"start": "49", "end": "50"}],
                             "routing_indicators": ["0", "0012"], "group_id": "udm-1"});
        let expected = json!({"supiRanges": ranges, "gpsiRanges": [{"start": "49", "end": "50"}],
                              "routingIndicators": ["0", "0012"], "groupId": "udm-1"});
        assert_eq!(
            info(NfType::Udm, setting).as_ref(),
            Ok(&Some(expected.clone()))
        );
        let profile = with_info(json!({"nfType": "UDM"}), Some(expected.clone()));
        assert_eq!(profile, json!({"nfType": "UDM", "udmInfo": expected}));

        assert_eq!(info(NfType::Udr, json!({})), Ok(None));
        assert_eq!(
            with_info(json!({"nfType": "UDR"}), None),
            json!({"nfType": "UDR"})
        );

        // TS 29.510 Table 6.1.6.2.6-1 (#3602). Absent is false.
        let any_ue = |any: bool| json!({"group_id": "g", "any_ue": any});
        let expected = json!({"groupId": "g", "anyUeInd": true});
        assert_eq!(info(NfType::Udr, any_ue(true)), Ok(Some(expected)));
        let expected = json!({"groupId": "g"});
        assert_eq!(info(NfType::Udr, any_ue(false)), Ok(Some(expected)));

        let most = vec![json!({"pattern": "imsi-1"}); MAX_RANGE_PATTERNS_PER_PROFILE];
        assert!(info(NfType::Udm, json!({"supi_ranges": most})).is_ok());
    }

    #[test]
    fn a_wrong_setting_is_refused_with_its_place_3511() {
        let one = json!([{"start": "1", "end": "2"}]);
        let half = vec![json!({"pattern": "imsi-1"}); MAX_RANGE_PATTERNS_PER_PROFILE / 2 + 1];
        let long = "1".repeat(MAX_RANGE_PATTERN_LEN + 1);
        for (nf, setting, place) in [
            (
                NfType::Ausf,
                json!({"gpsi_ranges": one}),
                "gpsi_ranges: the AUSF",
            ),
            (
                NfType::Udr,
                json!({"routing_indicators": ["1"]}),
                "routing_indicators: the UDR",
            ),
            (NfType::Ausf, json!({"any_ue": false}), "any_ue: the AUSF"),
            (NfType::Udm, json!({"any_ue": true}), "any_ue: the UDM"),
            (
                NfType::Udm,
                json!({"supi_ranges": []}),
                "supi_ranges: is empty",
            ),
            (
                NfType::Udm,
                json!({"routing_indicators": []}),
                "routing_indicators: is empty",
            ),
            (
                NfType::Udm,
                json!({"routing_indicators": [""]}),
                "is not 1 to 4 digits",
            ),
            (
                NfType::Udm,
                json!({"routing_indicators": ["1", "12345"]}),
                "\"12345\"",
            ),
            (NfType::Udm, json!({"routing_indicators": ["1a"]}), "\"1a\""),
            (NfType::Udm, json!({"group_id": " "}), "group_id"),
            (
                NfType::Udm,
                json!({"supi_ranges": [{"start": "1", "end": "2"}, {"start": "3"}]}),
                "supi_ranges[1]: either",
            ),
            (
                NfType::Udm,
                json!({"supi_ranges": [{"start": "1", "end": "2", "pattern": "1"}]}),
                "supi_ranges[0]: either",
            ),
            (
                NfType::Udm,
                json!({"supi_ranges": [{"start": "imsi-1", "end": "imsi-2"}]}),
                "digits only",
            ),
            (
                NfType::Udm,
                json!({"supi_ranges": [{"start": "10", "end": "9"}]}),
                "after end",
            ),
            (
                NfType::Udm,
                json!({"supi_ranges": [{"pattern": "imsi-("}]}),
                "cannot be used",
            ),
            (
                NfType::Udm,
                json!({"supi_ranges": [{"pattern": "(a)\\1"}]}),
                "cannot be used",
            ),
            (
                NfType::Udm,
                json!({"supi_ranges": [{"pattern": long}]}),
                "cannot be used",
            ),
            (
                NfType::Udm,
                json!({"supi_ranges": half, "gpsi_ranges": half}),
                "at most 64",
            ),
            (NfType::Udm, json!({"supi_range": one}), "unknown field"),
            (
                NfType::Udm,
                json!({"supi_ranges": [{"from": "1", "end": "2"}]}),
                "unknown field",
            ),
        ] {
            let refused = info(nf, setting.clone()).expect_err(&setting.to_string());
            assert!(refused.contains(place), "{setting}: {refused}");
        }
    }

    #[test]
    fn an_identity_names_the_subscriber_3511() {
        let named = |id: &'static str| {
            let s = Subscriber::named(id);
            (s.supi, s.gpsi, s.routing_indicator)
        };
        for id in ["imsi-001010000000001", "nai-a@b.example", "gci-1", "gli-1"] {
            assert_eq!(named(id), (Some(id), None, None));
        }
        for id in ["msisdn-4915100000000", "extid-a@b.example"] {
            assert_eq!(named(id), (None, Some(id), None));
        }
        for (suci, routing_indicator) in [
            ("suci-0-001-01-0012-0-0-0000000001", Some("0012")),
            ("suci-0-001-001-7-1-27-ab12", Some("7")),
            ("suci-1-example.com-12-0-0-user", Some("12")),
            ("suci-1-my-net.example-12-0-0-a-3-0-1", Some("12")),
            ("suci-0-001-01-00123-0-0-1", None),
            ("suci-0-001-01-x-0-0-1", None),
            ("suci-0-001-01", None),
            ("suci-unknown", None),
            ("suci-", None),
        ] {
            assert_eq!(named(suci), (None, None, routing_indicator), "{suci}");
        }
        for id in ["subs-to-notify", "shared-data", "imsi", ""] {
            assert_eq!(named(id), (None, None, None), "{id}");
        }
    }

    #[test]
    fn the_default_routing_indicator_prefers_the_ausf_that_names_it_3511() {
        let ausf = |id: &str, info: Value| {
            let mut nf = NfInstance::new(id, NfType::Ausf);
            nf.subscriber_info = of_profile(&json!({"nfType": "AUSF", "ausfInfo": info}));
            nf
        };
        let of = |indicator: &'static str, ausfs: &[NfInstance]| {
            let suci = format!("suci-0-001-01-{indicator}-0-0-1");
            let found = Subscriber::named(&suci).ausf_of(ausfs);
            found.map(|nf| nf.id.clone()).unwrap_or_default()
        };
        let mut ausfs = vec![
            ausf("twelve", json!({"routingIndicators": ["12"]})),
            ausf("all", json!({"groupId": "1"})),
            ausf("zero", json!({"routingIndicators": ["7", "0"]})),
        ];
        for (indicator, id) in [("0", "zero"), ("12", "twelve"), ("7", "all"), ("5", "all")] {
            assert_eq!(of(indicator, &ausfs), id, "{indicator}");
        }
        ausfs.truncate(1);
        assert_eq!(of("0", &ausfs), "twelve", "any, when none names it");
        assert_eq!(of("5", &ausfs), "");
    }

    #[test]
    fn a_cached_profile_is_compared_as_the_whole_one_3511() {
        let profile = json!({"nfType": "UDM", "nfInstanceId": "u1",
            "udmInfoList": {"1": {"supiRanges": [{"start": "1", "end": "5"}],
                                  "routingIndicators": ["12"]}}});
        let mut udm = NfInstance::new("u1", NfType::Udm);
        assert!(
            Subscriber::named("imsi-9").is_served_at(&udm),
            "says nothing"
        );
        udm.subscriber_info = of_profile(&profile);
        let kept = json!({"nfType": "UDM", "udmInfoList": profile["udmInfoList"]});
        assert_eq!(udm.subscriber_info, Some(kept));
        for (supi, routing_indicator, served) in [
            ("imsi-5", None, true),
            ("imsi-6", None, false),
            ("imsi-5", Some("12"), true),
            ("imsi-5", Some("13"), false),
            ("imsi-5", Some("0"), true),
        ] {
            let subscriber = Subscriber {
                routing_indicator,
                ..Subscriber::named(supi)
            }
            .at_a_udm();
            assert_eq!(
                subscriber.is_served_at(&udm),
                served,
                "{supi} {routing_indicator:?}"
            );
            assert_eq!((subscriber.instances())(&udm), served);
        }
        assert_eq!(of_profile(&json!({"nfType": "UDM", "udrInfo": {}})), None);
    }

    #[test]
    fn a_udr_has_the_data_sets_that_it_names_or_all_3599() {
        let served = |sets: Value, supi: &str, wanted: &str| {
            let udr = json!({"nfType": "UDR", "udrInfo": {"supportedDataSets": sets,
                "supiRanges": [{"start": "1", "end": "5"}]}});
            let subscriber = Subscriber {
                data_set: Some(wanted),
                ..Subscriber::named(supi)
            };
            let mut nf = NfInstance::new("u1", NfType::Udr);
            nf.subscriber_info = of_profile(&udr);
            let served = subscriber.is_served_by(&udr);
            assert_eq!(subscriber.is_served_at(&nf), served);
            assert_eq!((subscriber.instances())(&nf), served);
            served
        };
        for (sets, wanted, expected) in [
            (json!(null), "P_UE", true),
            (json!([]), "SUBSCRIPTION", true),
            (json!(["P_UE"]), "P_UE", true),
            (json!(["SUBSCRIPTION", "POLICY"]), "P_UE", true),
            (json!(["APPLICATION"]), "A_ALIM", true),
            (json!(["SUBSCRIPTION"]), "SUBSCRIPTION", true),
            (json!(["SUBSCRIPTION"]), "P_UE", false),
            (json!(["P_BDT", "APPLICATION"]), "P_UE", false),
            (json!(["POLICY"]), "SUBSCRIPTION", false),
            (json!(["POLICY"]), "A_ALIM", false),
            // A part is not the whole.
            (json!(["P_UE"]), "POLICY", false),
        ] {
            assert_eq!(
                served(sets.clone(), "imsi-5", wanted),
                expected,
                "{sets} {wanted}"
            );
            assert!(!served(sets, "imsi-6", wanted), "of another subscriber");
        }

        // The data and the subscriber have to be in one entry. Without any it has everything.
        let of_two = json!({"nfType": "UDR", "udrInfoList": {
            "1": {"supiRanges": [{"start": "1", "end": "5"}], "supportedDataSets": ["POLICY"]},
            "2": {"supiRanges": [{"start": "6", "end": "9"}], "supportedDataSets": ["SUBSCRIPTION"]}}});
        for (supi, data_set, expected) in [
            ("imsi-5", UE_POLICY_DATA, true),
            ("imsi-6", UE_POLICY_DATA, false),
            ("imsi-6", SUBSCRIPTION_DATA, true),
        ] {
            let subscriber = Subscriber {
                data_set: Some(data_set),
                ..Subscriber::named(supi)
            };
            assert_eq!(
                subscriber.is_served_by(&of_two),
                expected,
                "{supi} {data_set}"
            );
            assert!(subscriber.is_served_by(&json!({"nfType": "UDR"})));
        }
    }

    #[test]
    fn the_scp_is_told_the_subscriber_3511() {
        let wanted = || Wanted::new(NfType::Udm, crate::types::SbiServiceType::NudmUeau);
        let subscriber = Subscriber {
            supi: Some("imsi-1"),
            gpsi: Some("msisdn-2"),
            routing_indicator: Some("12"),
            data_set: Some(UE_POLICY_DATA),
        };
        let expected = wanted()
            .with(Factor::DataSet, "P_UE")
            .with(Factor::RoutingIndicator, "12")
            .with(Factor::Supi, "imsi-1")
            .with(Factor::Gpsi, "msisdn-2");
        assert!(subscriber.add_to(wanted()) == expected);
        assert!(Subscriber::default().add_to(wanted()) == wanted());
    }
}
