//! Who may see and use an NF: the `allowedXXX` attributes of a producer's profile and of
//! its services, against what is known of the consumer. One rule for NF discovery, status
//! notifications and access tokens (TS 33.501 §13.3.1.3, §13.4.1.1.2).
//!
//! No list of a profile is walked inside a loop over another list of it: the consumer's
//! networks are sets, its slices sorted intervals, and the verdict on the lists of the
//! profile is made once for all of its services.

use crate::nnrf_handler::{range_pattern, MAX_RANGE_PATTERNS_PER_PROFILE};
use crate::selection::listed_slices;
use nextgcore_sbi::service_list::services_of;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// PLMN IDs as `mcc-mnc`, or SNPN IDs as `mcc-mnc-nid`.
pub type Networks = BTreeSet<String>;

static NRF_PLMNS: OnceLock<Networks> = OnceLock::new();

/// Set the PLMNs of this NRF (`nrf.serving`), once, at the start.
pub fn set_nrf_plmns(plmns: Networks) {
    NRF_PLMNS.set(plmns).ok();
}

/// The PLMNs of this NRF; empty when they are not configured.
pub fn nrf_plmns() -> &'static Networks {
    static UNKNOWN: Networks = Networks::new();
    NRF_PLMNS.get().unwrap_or(&UNKNOWN)
}

/// A `PlmnId` as [`Networks`] has it.
pub fn plmn_key(plmn: &Value) -> Option<String> {
    let part = |name: &str| {
        let digits = plmn.get(name).and_then(Value::as_str);
        digits.filter(|d| !d.is_empty())
    };
    Some(format!("{}-{}", part("mcc")?, part("mnc")?))
}

/// A `PlmnIdNid` as [`Networks`] has it. Its NID is hexadecimal, in either case.
pub fn snpn_key(snpn: &Value) -> Option<String> {
    let nid = snpn.get("nid").and_then(Value::as_str)?;
    Some(format!("{}-{}", plmn_key(snpn)?, nid.to_ascii_lowercase()))
}

fn entries<'a>(v: &'a Value, name: &str) -> &'a [Value] {
    let list = v.get(name).and_then(Value::as_array);
    list.map(Vec::as_slice).unwrap_or_default()
}

/// Slices as ranges of slice differentiators per SST, sorted and apart. "No SD" is
/// `ffffff` (TS 23.003 §28.4.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Slices(BTreeMap<u64, Vec<(u32, u32)>>);

const NO_SD: u32 = 0xff_ffff;

/// The ranges of one ExtSnssai (TS 29.571 §5.4.5.1) with its SST.
fn ranges_of(slice: &Value) -> Option<(u64, Vec<(u32, u32)>)> {
    let sst = slice.get("sst").and_then(Value::as_u64)?;
    if slice.get("wildcardSd").and_then(Value::as_bool) == Some(true) {
        return Some((sst, vec![(0, NO_SD)]));
    }
    let sd = |v: &Value| u32::from_str_radix(v.as_str()?, 16).ok();
    // An `sd` that cannot be read is no slice, not the slice without an SD.
    let own = match slice.get("sd") {
        None | Some(Value::Null) => Some(NO_SD),
        Some(v) => sd(v),
    };
    let ranges = entries(slice, "sdRanges").iter().filter_map(|r| {
        let range = (sd(r.get("start")?)?, sd(r.get("end")?)?);
        (range.0 <= range.1).then_some(range)
    });
    Some((
        sst,
        own.map(|sd| (sd, sd)).into_iter().chain(ranges).collect(),
    ))
}

impl Slices {
    fn of<'a>(list: impl IntoIterator<Item = &'a Value>) -> Self {
        let mut by_sst: BTreeMap<u64, Vec<(u32, u32)>> = BTreeMap::new();
        for (sst, ranges) in list.into_iter().filter_map(ranges_of) {
            by_sst.entry(sst).or_default().extend(ranges);
        }
        for ranges in by_sst.values_mut() {
            ranges.sort_unstable();
            let mut apart: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
            for &(start, end) in ranges.iter() {
                match apart.last_mut() {
                    Some(last) if start <= last.1 => last.1 = last.1.max(end),
                    _ => apart.push((start, end)),
                }
            }
            *ranges = apart;
        }
        by_sst.retain(|_, ranges| !ranges.is_empty());
        Self(by_sst)
    }

    /// The part of these slices in `start..=end` of `sst`.
    fn within(&self, sst: u64, (start, end): (u32, u32)) -> impl Iterator<Item = (u32, u32)> + '_ {
        let ranges = self.0.get(&sst).map(Vec::as_slice).unwrap_or_default();
        let first = ranges.partition_point(|r| r.1 < start);
        let reached = ranges[first..].iter().take_while(move |r| r.0 <= end);
        reached.map(move |r| (r.0.max(start), r.1.min(end)))
    }

    /// The slices that are in both.
    fn common(&self, other: &Self) -> Self {
        let mut common = BTreeMap::new();
        for (sst, ranges) in &self.0 {
            let both: Vec<_> = ranges.iter().flat_map(|r| other.within(*sst, *r)).collect();
            if !both.is_empty() {
                common.insert(*sst, both);
            }
        }
        Self(common)
    }

    /// Whether one of these slices is in `list`.
    fn any_in(&self, list: &[Value]) -> bool {
        let mut allowed = list.iter().filter_map(ranges_of);
        allowed.any(|(sst, ranges)| ranges.iter().any(|r| self.within(sst, *r).next().is_some()))
    }
}

/// What a request says of its sender: `requester-plmn-list` and the like in discovery,
/// `requesterPlmn` in a token request, `reqPlmnList` in a subscription.
#[derive(Debug, Clone, Default)]
pub struct Claims {
    pub plmns: Vec<Value>,
    pub snpns: Vec<Value>,
    pub slices: Vec<Value>,
    pub fqdn: Option<String>,
}

/// What the NRF takes as known of a consumer. Nothing in a field: not known.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Consumer {
    plmns: Networks,
    snpns: Networks,
    slices: Slices,
    fqdn: Option<String>,
}

/// The PLMNs and SNPNs of a profile. One with neither list is of the PLMN of the NRF
/// (TS 29.510 Table 6.1.6.2.2-1, `plmnList`); `None` when that is not known either.
pub fn networks_of(profile: &Value, nrf: &Networks) -> Option<(Networks, Networks)> {
    let (plmns, snpns) = (entries(profile, "plmnList"), entries(profile, "snpnList"));
    if plmns.is_empty() && snpns.is_empty() {
        return (!nrf.is_empty()).then(|| (nrf.clone(), Networks::new()));
    }
    Some((
        plmns.iter().filter_map(plmn_key).collect(),
        snpns.iter().filter_map(snpn_key).collect(),
    ))
}

/// Whether a token request names only PLMNs and SNPNs of the consumer's registered profile.
/// TS 33.501 §13.4.1.1.2, steps 1a.2 and 1b.2: they shall match, and "if the verification
/// of the parameters in the access token request fails, the access token request is not
/// further processed". With nothing to verify them against they do not match.
pub fn is_of_networks(registered: &Value, claims: &Claims) -> bool {
    is_of_networks_with(nrf_plmns(), registered, claims)
}

fn is_of_networks_with(nrf: &Networks, registered: &Value, claims: &Claims) -> bool {
    if claims.plmns.is_empty() && claims.snpns.is_empty() {
        return true;
    }
    let Some((plmns, snpns)) = networks_of(registered, nrf) else {
        return false;
    };
    let held = |key: Option<String>, of: &Networks| key.is_some_and(|k| of.contains(&k));
    claims.plmns.iter().all(|p| held(plmn_key(p), &plmns))
        && claims.snpns.iter().all(|s| held(snpn_key(s), &snpns))
}

impl Consumer {
    /// The consumer by its registered profile, if it has one, and what its request says.
    ///
    /// Of a value the profile has, the request can only choose a part: what it says
    /// beyond is ignored, and with nothing left the value is not known. For what the
    /// profile does not have, or without a profile, the request counts. A token request
    /// is refused before this for a network beyond the profile ([`is_of_networks`]).
    pub fn new(registered: Option<&Value>, claims: &Claims) -> Self {
        Self::known_to(nrf_plmns(), registered, claims)
    }

    fn known_to(nrf: &Networks, registered: Option<&Value>, claims: &Claims) -> Self {
        let plmns: Networks = claims.plmns.iter().filter_map(plmn_key).collect();
        let snpns: Networks = claims.snpns.iter().filter_map(snpn_key).collect();
        let nothing_said = claims.plmns.is_empty() && claims.snpns.is_empty();
        let (plmns, snpns) = match registered.and_then(|p| networks_of(p, nrf)) {
            Some(held) if nothing_said => held,
            Some(held) => (&held.0 & &plmns, &held.1 & &snpns),
            None => (plmns, snpns),
        };

        let said = Slices::of(&claims.slices);
        let slices = match registered.and_then(|p| listed_slices(p, &[])) {
            Some(held) if claims.slices.is_empty() => Slices::of(held),
            Some(held) => said.common(&Slices::of(held)),
            None => said,
        };

        // The domains of `allowedNfDomains` are "within the PLMN of the NRF", and the
        // FQDN of a requester of another PLMN "shall be ignored" (Tables 6.1.6.2.3-1,
        // 6.2.3.2.3.1-1).
        let of_other_plmn = !nrf.is_empty() && !plmns.is_empty() && plmns.is_disjoint(nrf);
        let held = registered
            .and_then(|p| p.get("fqdn"))
            .and_then(Value::as_str);
        let fqdn = match (held, claims.fqdn.as_deref()) {
            _ if of_other_plmn => None,
            (Some(held), Some(said)) if !held.eq_ignore_ascii_case(said) => None,
            (held, said) => held.or(said).map(String::from),
        };
        Self {
            plmns,
            snpns,
            slices,
            fqdn,
        }
    }

    /// Whether one of `patterns` is of the consumer's domain. A pattern has to match the
    /// whole FQDN, or all of it after the first label.
    fn is_in_domain(&self, patterns: &[Value]) -> bool {
        let Some(fqdn) = self.fqdn.as_deref() else {
            return false;
        };
        // A domain name has no case: as it was given, and in lower case.
        let lower = fqdn.to_ascii_lowercase();
        let after_label = |name| str::split_once(name, '.').map(|(_, domain)| domain);
        let names = [
            Some(fqdn),
            after_label(fqdn),
            Some(&lower),
            after_label(&lower),
        ];
        let compiled = patterns.iter().filter_map(Value::as_str);
        compiled.filter_map(range_pattern).any(|p| {
            let mut names = names.iter().flatten();
            names.any(|name| p.is_match(name.as_bytes()))
        })
    }
}

/// The verdict of the `allowedXXX` lists of a profile or of a service, each `None` when
/// the list is absent.
#[derive(Debug, Clone, Copy)]
struct Lists {
    types: Option<bool>,
    plmns: Option<bool>,
    snpns: Option<bool>,
    slices: Option<bool>,
    domains: Option<bool>,
}

#[cfg(test)]
thread_local! {
    /// How many [`Access`] this thread has made.
    pub(crate) static BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether a consumer may use a producer and its services.
pub struct Access<'a> {
    nf_type: &'a str,
    consumer: &'a Consumer,
    /// The consumer shares a PLMN, or an SNPN, with the producer.
    same_plmn: bool,
    same_snpn: bool,
    /// The profile has no more domain patterns than this NRF accepts.
    domains_readable: bool,
    of_profile: Lists,
}

impl<'a> Access<'a> {
    /// The access of `consumer`, an NF of the type `nf_type`, to the NF of `profile`.
    pub fn new(profile: &Value, nf_type: &'a str, consumer: &'a Consumer) -> Self {
        Self::known_to(nrf_plmns(), profile, nf_type, consumer)
    }

    fn known_to(nrf: &Networks, profile: &Value, nf_type: &'a str, consumer: &'a Consumer) -> Self {
        #[cfg(test)]
        BUILT.with(|n| n.set(n.get() + 1));
        let held = |key: Option<String>, of: &Networks| key.is_some_and(|k| of.contains(&k));
        let (plmns, snpns) = (entries(profile, "plmnList"), entries(profile, "snpnList"));
        let same_plmn = if plmns.is_empty() && snpns.is_empty() {
            !consumer.plmns.is_disjoint(nrf)
        } else {
            plmns.iter().any(|p| held(plmn_key(p), &consumer.plmns))
        };
        let nothing = Lists {
            types: None,
            plmns: None,
            snpns: None,
            slices: None,
            domains: None,
        };
        let mut access = Self {
            nf_type,
            consumer,
            same_plmn,
            same_snpn: snpns.iter().any(|s| held(snpn_key(s), &consumer.snpns)),
            domains_readable: domain_pattern_count(profile) <= MAX_RANGE_PATTERNS_PER_PROFILE,
            of_profile: nothing,
        };
        access.of_profile = access.lists(profile);
        access
    }

    fn lists(&self, v: &Value) -> Lists {
        let verdict = |name: &str, allows: &dyn Fn(&[Value]) -> bool| match v.get(name) {
            None | Some(Value::Null) => None,
            // An empty list counts as absent (`minItems: 1`). What is no list allows none.
            Some(Value::Array(list)) => (!list.is_empty()).then(|| allows(list)),
            Some(_) => Some(false),
        };
        let consumer = self.consumer;
        let one_in = |list: &[Value], key: fn(&Value) -> Option<String>, of: &Networks| {
            list.iter().filter_map(key).any(|k| of.contains(&k))
        };
        Lists {
            types: verdict("allowedNfTypes", &|list| {
                let mut types = list.iter().filter_map(Value::as_str);
                types.any(|t| t.eq_ignore_ascii_case(self.nf_type))
            }),
            plmns: verdict("allowedPlmns", &|l| one_in(l, plmn_key, &consumer.plmns)),
            snpns: verdict("allowedSnpns", &|l| one_in(l, snpn_key, &consumer.snpns)),
            slices: verdict("allowedNssais", &|l| consumer.slices.any_in(l)),
            domains: verdict("allowedNfDomains", &|l| {
                self.domains_readable && consumer.is_in_domain(l)
            }),
        }
    }

    /// Each list of a service prevails over that of its profile (TS 29.510 Table
    /// 6.1.6.2.3-1 NOTE 5, and `allowedSnpns` there).
    fn decide(&self, of_service: Option<Lists>) -> bool {
        let of = |list: fn(&Lists) -> Option<bool>| {
            let own = of_service.as_ref().and_then(list);
            own.or_else(|| list(&self.of_profile))
        };
        // A consumer of an SNPN alone is not of a PLMN: `allowedSnpns` is for it. Table
        // 6.1.6.2.3-1, `allowedPlmns`: the "PLMN ID(s) registered in the NF Profile shall
        // be considered to be allowed".
        let of_snpn_alone = self.consumer.plmns.is_empty() && !self.consumer.snpns.is_empty();
        let by_plmn = !of_snpn_alone && (self.same_plmn || of(|l| l.plmns).unwrap_or(true));
        // Same table, `allowedSnpns`: its absence at both levels means "that no SNPN,
        // other than the SNPN(s) registered in the snpnList attribute" is allowed, and
        // those are allowed beside a list too.
        let by_snpn = self.same_snpn || of(|l| l.snpns).unwrap_or(false);
        (by_plmn || by_snpn)
            && of(|l| l.types).unwrap_or(true)
            && of(|l| l.slices).unwrap_or(true)
            && of(|l| l.domains).unwrap_or(true)
    }

    /// The consumer's NF type.
    pub fn nf_type(&self) -> &'a str {
        self.nf_type
    }

    /// Whether the consumer may use the NF by the lists of its profile alone.
    pub fn to_profile(&self) -> bool {
        self.decide(None)
    }

    /// Whether the consumer may use `service`, one of the services of the profile.
    pub fn to_service(&self, service: &Value) -> bool {
        self.decide(Some(self.lists(service)))
    }
}

/// The patterns of `allowedNfDomains` in the profile and in its services, each with its
/// JSON Pointer.
pub(crate) fn domain_patterns(profile: &Value) -> Vec<(String, String)> {
    let array = entries(profile, "nfServices").iter().enumerate();
    let array = array.map(|(n, s)| (format!("/nfServices/{n}"), s));
    let map = profile.get("nfServiceList").and_then(Value::as_object);
    let map = map.into_iter().flatten().map(|(key, s)| {
        let key = key.replace('~', "~0").replace('/', "~1");
        (format!("/nfServiceList/{key}"), s)
    });
    let mut patterns = Vec::new();
    for (at, v) in std::iter::once((String::new(), profile))
        .chain(array)
        .chain(map)
    {
        for (n, pattern) in entries(v, "allowedNfDomains").iter().enumerate() {
            if let Some(pattern) = pattern.as_str() {
                patterns.push((format!("{at}/allowedNfDomains/{n}"), pattern.to_string()));
            }
        }
    }
    patterns
}

/// How many [`domain_patterns`] has, without copying them.
fn domain_pattern_count(profile: &Value) -> usize {
    let array = entries(profile, "nfServices").iter();
    let map = profile.get("nfServiceList").and_then(Value::as_object);
    let services = array.chain(map.into_iter().flat_map(|map| map.values()));
    let lists = std::iter::once(profile).chain(services);
    lists
        .flat_map(|v| entries(v, "allowedNfDomains"))
        .filter(|pattern| pattern.is_string())
        .count()
}

/// Whether the profile or one of its services has the list `name`.
pub fn has_list(profile: &Value, name: &str) -> bool {
    let on = |v: &Value| !entries(v, name).is_empty();
    on(profile) || services_of(profile).into_iter().any(on)
}

#[cfg(test)]
#[path = "access_tests.rs"]
mod tests;
